package cfgbackup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// MaxVersionsPerTarget keeps up to 50 snapshots per device backup target.
const MaxVersionsPerTarget = 50

// Target is one enrolled device's SSH config-backup configuration.
type Target struct {
	ID            int64   `json:"id"`
	TenantID      int64   `json:"tenant_id"`
	DeviceID      int64   `json:"device_id"`
	DeviceName    string  `json:"device_name,omitempty"`
	DeviceAddress string  `json:"device_address,omitempty"`
	SSHPort       uint16  `json:"ssh_port"`
	Command       string  `json:"command"`
	IntervalHours int     `json:"interval_hours"`
	CredEnc       string  `json:"-"`
	HasCred       bool    `json:"has_credential"`
	HostKeyFP     string  `json:"host_key_fp"`
	AlertOnChange bool    `json:"alert_on_change"`
	ChannelIDs    []int64 `json:"channel_ids"`
	Enabled       bool    `json:"enabled"`
	LastRunMS     int64   `json:"last_run_ms"`
	NextRunMS     int64   `json:"next_run_ms"`
	LastStatus    string  `json:"last_status"`
	LastError     string  `json:"last_error"`
	CreatedAt     int64   `json:"created_at"`
}

// SnapshotMeta is one stored config backup version without its plaintext content.
type SnapshotMeta struct {
	ID         int64  `json:"id"`
	TenantID   int64  `json:"tenant_id"`
	TargetID   int64  `json:"target_id"`
	DeviceID   int64  `json:"device_id"`
	SHA256     string `json:"sha256"`
	SizeBytes  int    `json:"size_bytes"`
	Changed    bool   `json:"changed"`
	CapturedMS int64  `json:"captured_ms"`
}

// Service manages encrypted device config backups and their schedule.
type Service struct {
	DB        *sql.DB
	Box       *secret.Box
	PolicyFor func(tenantID int64) *policy.Policy
	Log       *slog.Logger
	// PullFn overrides SSH Pull in tests; nil uses Pull.
	PullFn func(ctx context.Context, pol *policy.Policy, addr string, port uint16, cred Credential, command string, maxBytes int) (string, string, error)
	// OnChange fires when a pulled config differs from the previous version.
	OnChange func(ctx context.Context, t Target, snap SnapshotMeta, diff DiffResult)
}

func credAAD(tenantID, targetID int64) string {
	return fmt.Sprintf("cfgbackup_cred:%d:%d", tenantID, targetID)
}

func snapAAD(tenantID, targetID, snapID int64) string {
	return fmt.Sprintf("cfgbackup_snap:%d:%d:%d", tenantID, targetID, snapID)
}

func joinIDs(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", id)
	}
	return b.String()
}

func splitIDs(s string) []int64 {
	if s == "" {
		return []int64{}
	}
	var out []int64
	for _, p := range strings.Split(s, ",") {
		var v int64
		if _, err := fmt.Sscanf(strings.TrimSpace(p), "%d", &v); err == nil && v > 0 {
			out = append(out, v)
		}
	}
	return out
}

const targetSelect = `SELECT b.id, b.tenant_id, b.device_id, d.name, d.address, b.ssh_port, b.command, b.interval_hours, b.cred_enc, b.host_key_fp, b.alert_on_change, b.channel_ids, b.enabled, b.last_run_ms, b.next_run_ms, b.last_status, b.last_error, b.created_at
FROM device_backup_targets b
JOIN snmp_devices d ON d.id = b.device_id AND d.tenant_id = b.tenant_id`

func scanTarget(sc interface{ Scan(...any) error }) (Target, error) {
	var t Target
	var port, aoc, en int
	var ch string
	err := sc.Scan(&t.ID, &t.TenantID, &t.DeviceID, &t.DeviceName, &t.DeviceAddress, &port, &t.Command, &t.IntervalHours, &t.CredEnc, &t.HostKeyFP, &aoc, &ch, &en, &t.LastRunMS, &t.NextRunMS, &t.LastStatus, &t.LastError, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Target{}, store.ErrNotFound
	}
	if err != nil {
		return Target{}, err
	}
	t.SSHPort = uint16(port)
	t.HasCred = t.CredEnc != ""
	t.AlertOnChange = aoc == 1
	t.Enabled = en == 1
	t.ChannelIDs = splitIDs(ch)
	return t, nil
}

func (s *Service) CreateTarget(ctx context.Context, t *Target, cred Credential) error {
	if err := cred.Validate(); err != nil {
		return err
	}
	if t.SSHPort == 0 {
		t.SSHPort = 22
	}
	if t.Command == "" {
		t.Command = DefaultCommand
	}
	if err := ValidateCommand(t.Command); err != nil {
		return err
	}
	if t.IntervalHours < 1 || t.IntervalHours > 720 {
		return errors.New("interval_hours must be 1-720")
	}
	t.CreatedAt = store.Now()
	t.NextRunMS = t.CreatedAt + int64(t.IntervalHours)*3600*1000
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	aoc, en := 0, 0
	if t.AlertOnChange {
		aoc = 1
	}
	if t.Enabled {
		en = 1
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO device_backup_targets(tenant_id, device_id, ssh_port, command, interval_hours, cred_enc, host_key_fp, alert_on_change, channel_ids, enabled, last_run_ms, next_run_ms, last_status, last_error, created_at)
		VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, 0, ?, '', '', ?)`,
		t.TenantID, t.DeviceID, int(t.SSHPort), t.Command, t.IntervalHours, cred.HostKeySHA256, aoc, joinIDs(t.ChannelIDs), en, t.NextRunMS, t.CreatedAt)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	cb, err := json.Marshal(cred) // #nosec G117 -- immediately encrypted with AES-256-GCM
	if err != nil {
		return err
	}
	enc, err := s.Box.Seal(string(cb), credAAD(t.TenantID, t.ID))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_backup_targets SET cred_enc=? WHERE id=? AND tenant_id=?`, enc, t.ID, t.TenantID); err != nil {
		return err
	}
	t.CredEnc, t.HasCred, t.HostKeyFP = enc, true, cred.HostKeySHA256
	return tx.Commit()
}

func (s *Service) UpdateTarget(ctx context.Context, t *Target, cred *Credential) error {
	if t.SSHPort == 0 {
		t.SSHPort = 22
	}
	if t.Command == "" {
		t.Command = DefaultCommand
	}
	if err := ValidateCommand(t.Command); err != nil {
		return err
	}
	if t.IntervalHours < 1 || t.IntervalHours > 720 {
		return errors.New("interval_hours must be 1-720")
	}
	if cred != nil {
		if err := cred.Validate(); err != nil {
			return err
		}
		cb, err := json.Marshal(*cred) // #nosec G117 -- immediately encrypted with AES-256-GCM
		if err != nil {
			return err
		}
		enc, err := s.Box.Seal(string(cb), credAAD(t.TenantID, t.ID))
		if err != nil {
			return err
		}
		t.CredEnc = enc
		if cred.HostKeySHA256 != "" {
			t.HostKeyFP = cred.HostKeySHA256
		}
	}
	aoc, en := 0, 0
	if t.AlertOnChange {
		aoc = 1
	}
	if t.Enabled {
		en = 1
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE device_backup_targets
		SET ssh_port=?, command=?, interval_hours=?, cred_enc=?, host_key_fp=?, alert_on_change=?, channel_ids=?, enabled=?
		WHERE id=? AND tenant_id=?`,
		int(t.SSHPort), t.Command, t.IntervalHours, t.CredEnc, t.HostKeyFP, aoc, joinIDs(t.ChannelIDs), en, t.ID, t.TenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	t.HasCred = t.CredEnc != ""
	return nil
}

func (s *Service) GetTarget(ctx context.Context, tenantID, id int64) (Target, error) {
	return scanTarget(s.DB.QueryRowContext(ctx, targetSelect+` WHERE b.id=? AND b.tenant_id=?`, id, tenantID))
}

func (s *Service) ListTargets(ctx context.Context, tenantID int64) ([]Target, error) {
	rows, err := s.DB.QueryContext(ctx, targetSelect+` WHERE b.tenant_id=? ORDER BY d.name, b.id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Target{}
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) DeleteTarget(ctx context.Context, tenantID, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM device_backup_targets WHERE id=? AND tenant_id=?`, id, tenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Service) ListSnapshots(ctx context.Context, tenantID, targetID int64) ([]SnapshotMeta, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, tenant_id, target_id, device_id, sha256, size_bytes, changed, captured_ms
		FROM device_config_snapshots WHERE tenant_id=? AND target_id=? ORDER BY captured_ms DESC, id DESC LIMIT ?`,
		tenantID, targetID, MaxVersionsPerTarget)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SnapshotMeta{}
	for rows.Next() {
		var m SnapshotMeta
		var ch int
		if err := rows.Scan(&m.ID, &m.TenantID, &m.TargetID, &m.DeviceID, &m.SHA256, &m.SizeBytes, &ch, &m.CapturedMS); err != nil {
			return nil, err
		}
		m.Changed = ch == 1
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetSnapshotContent decrypts and returns one snapshot's configuration text.
func (s *Service) GetSnapshotContent(ctx context.Context, tenantID, targetID, snapID int64) (SnapshotMeta, string, error) {
	var m SnapshotMeta
	var ch int
	var enc string
	err := s.DB.QueryRowContext(ctx, `SELECT id, tenant_id, target_id, device_id, sha256, size_bytes, changed, captured_ms, config_enc
		FROM device_config_snapshots WHERE tenant_id=? AND target_id=? AND id=?`,
		tenantID, targetID, snapID).Scan(&m.ID, &m.TenantID, &m.TargetID, &m.DeviceID, &m.SHA256, &m.SizeBytes, &ch, &m.CapturedMS, &enc)
	if errors.Is(err, sql.ErrNoRows) {
		return m, "", store.ErrNotFound
	}
	if err != nil {
		return m, "", err
	}
	m.Changed = ch == 1
	pt, err := s.Box.Open(enc, snapAAD(tenantID, targetID, snapID))
	if err != nil {
		return m, "", err
	}
	return m, pt, nil
}

// DiffSnapshots decrypts two versions belonging to the same tenant and target and returns their unified diff.
func (s *Service) DiffSnapshots(ctx context.Context, tenantID, targetID, fromID, toID int64) (DiffResult, error) {
	mA, oldText, err := s.GetSnapshotContent(ctx, tenantID, targetID, fromID)
	if err != nil {
		return DiffResult{}, err
	}
	mB, newText, err := s.GetSnapshotContent(ctx, tenantID, targetID, toID)
	if err != nil {
		return DiffResult{}, err
	}
	return UnifiedDiff(
		fmt.Sprintf("version-%d (%s)", mA.ID, time.UnixMilli(mA.CapturedMS).UTC().Format(time.RFC3339)),
		fmt.Sprintf("version-%d (%s)", mB.ID, time.UnixMilli(mB.CapturedMS).UTC().Format(time.RFC3339)),
		oldText, newText,
	), nil
}

// PullNow connects to targetID, verifies host key, stores the AES-256-GCM encrypted snapshot,
// prunes older versions, and fires OnChange when content changed.
func (s *Service) PullNow(ctx context.Context, tenantID, targetID int64) (SnapshotMeta, error) {
	t, err := s.GetTarget(ctx, tenantID, targetID)
	if err != nil {
		return SnapshotMeta{}, err
	}
	nowMS := store.Now()
	nextMS := nowMS + int64(t.IntervalHours)*3600*1000
	recordErr := func(e error) (SnapshotMeta, error) {
		msg := e.Error()
		if len(msg) > 256 {
			msg = msg[:256]
		}
		_, _ = s.DB.ExecContext(ctx, `UPDATE device_backup_targets SET last_run_ms=?, next_run_ms=?, last_status='failed', last_error=? WHERE id=? AND tenant_id=?`,
			nowMS, nextMS, msg, targetID, tenantID)
		return SnapshotMeta{}, e
	}

	rawCred, err := s.Box.Open(t.CredEnc, credAAD(tenantID, targetID))
	if err != nil {
		return recordErr(errors.New("cannot decrypt SSH credential"))
	}
	var cred Credential
	if err := json.Unmarshal([]byte(rawCred), &cred); err != nil {
		return recordErr(errors.New("invalid stored SSH credential"))
	}
	if t.HostKeyFP != "" {
		cred.HostKeySHA256 = t.HostKeyFP
	}
	pol := s.PolicyFor(tenantID)
	pullFn := s.PullFn
	if pullFn == nil {
		pullFn = Pull
	}
	cfgText, hostFP, err := pullFn(ctx, pol, t.DeviceAddress, t.SSHPort, cred, t.Command, DefaultMaxBytes)
	if err != nil {
		return recordErr(err)
	}

	sum := sha256.Sum256([]byte(cfgText))
	hashHex := hex.EncodeToString(sum[:])

	var prevID int64
	var prevHash string
	_ = s.DB.QueryRowContext(ctx, `SELECT id, sha256 FROM device_config_snapshots WHERE tenant_id=? AND target_id=? ORDER BY captured_ms DESC, id DESC LIMIT 1`,
		tenantID, targetID).Scan(&prevID, &prevHash)
	changed := prevID > 0 && prevHash != hashHex

	var prevText string
	if changed && s.OnChange != nil && t.AlertOnChange {
		_, prevText, _ = s.GetSnapshotContent(ctx, tenantID, targetID, prevID)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return recordErr(err)
	}
	defer tx.Rollback()
	chInt := 0
	if changed {
		chInt = 1
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO device_config_snapshots(tenant_id, target_id, device_id, sha256, size_bytes, config_enc, changed, captured_ms)
		VALUES (?, ?, ?, ?, ?, '', ?, ?)`, tenantID, targetID, t.DeviceID, hashHex, len(cfgText), chInt, nowMS)
	if err != nil {
		return recordErr(err)
	}
	snapID, _ := res.LastInsertId()
	enc, err := s.Box.Seal(cfgText, snapAAD(tenantID, targetID, snapID))
	if err != nil {
		return recordErr(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_config_snapshots SET config_enc=? WHERE id=? AND tenant_id=?`, enc, snapID, tenantID); err != nil {
		return recordErr(err)
	}
	// Pin TOFU host key fingerprint on first successful pull.
	if t.HostKeyFP == "" && hostFP != "" {
		t.HostKeyFP = hostFP
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_backup_targets SET host_key_fp=?, last_run_ms=?, next_run_ms=?, last_status='ok', last_error='' WHERE id=? AND tenant_id=?`,
		t.HostKeyFP, nowMS, nextMS, targetID, tenantID); err != nil {
		return recordErr(err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_config_snapshots WHERE tenant_id=? AND target_id=? AND id NOT IN (
		SELECT id FROM device_config_snapshots WHERE tenant_id=? AND target_id=? ORDER BY captured_ms DESC, id DESC LIMIT ?
	)`, tenantID, targetID, tenantID, targetID, MaxVersionsPerTarget); err != nil {
		return recordErr(err)
	}
	if err := tx.Commit(); err != nil {
		return recordErr(err)
	}

	meta := SnapshotMeta{
		ID: snapID, TenantID: tenantID, TargetID: targetID, DeviceID: t.DeviceID,
		SHA256: hashHex, SizeBytes: len(cfgText), Changed: changed, CapturedMS: nowMS,
	}
	if changed && s.OnChange != nil && t.AlertOnChange {
		diff := UnifiedDiff(fmt.Sprintf("version-%d", prevID), fmt.Sprintf("version-%d", snapID), prevText, cfgText)
		s.OnChange(ctx, t, meta, diff)
	}
	return meta, nil
}

// ProcessDue runs all enabled backup targets whose next_run_ms <= nowMS.
func (s *Service) ProcessDue(ctx context.Context, nowMS int64) {
	rows, err := s.DB.QueryContext(ctx, `SELECT tenant_id, id FROM device_backup_targets WHERE enabled=1 AND next_run_ms>0 AND next_run_ms<=? ORDER BY next_run_ms LIMIT 20`, nowMS)
	if err != nil {
		return
	}
	type pair struct{ tenantID, id int64 }
	var due []pair
	for rows.Next() {
		var p pair
		if rows.Scan(&p.tenantID, &p.id) == nil {
			due = append(due, p)
		}
	}
	_ = rows.Close()
	for _, p := range due {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.PullNow(ctx, p.tenantID, p.id); err != nil && s.Log != nil {
			s.Log.Warn("device config backup failed", "target_id", p.id, "error", err)
		}
	}
}

// Run polls due config backups every minute until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.ProcessDue(ctx, store.Now())
		}
	}
}
