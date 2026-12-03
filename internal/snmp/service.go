package snmp

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/secret"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

var ErrCapacity = errors.New("SNMP enrollment limit reached")

type Service struct {
	Observe   func(context.Context, int64, Device, string, Snapshot)
	Forget    func(int64, int64)
	DB        *sql.DB
	Box       *secret.Box
	Policy    func(int64) *policy.Policy
	Workers   int
	Retention time.Duration
	Log       *slog.Logger
}

type Device struct {
	Config
	ID        int64     `json:"id"`
	Version   string    `json:"version"`
	State     string    `json:"state"`
	Attempted int64     `json:"attempted_ms"`
	Measured  int64     `json:"measured_ms"`
	Snapshot  *Snapshot `json:"snapshot,omitempty"`
}

const columns = "id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,state,attempted_ms,measured_ms"

func dest(d *Device) []any {
	return []any{&d.ID, &d.Name, &d.Address, &d.Port, &d.Interval, &d.Timeout, &d.Retries, &d.WalkMode, &d.Version, &d.State, &d.Attempted, &d.Measured}
}
func aad(t, id int64, c Config) string {
	return fmt.Sprintf("snmp/%d/%d/%s/%d", t, id, c.Address, c.Port)
}
func (s *Service) allowed(t int64, addr string) bool {
	return s.Policy != nil && s.Policy(t).CheckManaged(net.ParseIP(addr)) == nil
}
func (s *Service) seal(t, id int64, c Config, cred Credential) (string, error) {
	b, err := json.Marshal(cred)
	if err != nil {
		return "", err
	}
	return s.Box.Seal(string(b), aad(t, id, c))
}
func missing(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

func (s *Service) Enroll(ctx context.Context, t int64, c Config, cred Credential) (int64, error) {
	if err := c.Validate(); err != nil {
		return 0, err
	}
	if err := cred.Validate(); err != nil {
		return 0, err
	}
	if !s.allowed(t, c.Address) {
		return 0, ErrDenied
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed)
 SELECT ?,?,?,?,?,?,?,?,?,''
 WHERE (SELECT count(*) FROM snmp_devices WHERE tenant_id=?)<128 AND (SELECT count(*) FROM snmp_devices)<2048 RETURNING id`, t, c.Name, c.Address, c.Port, c.Interval, c.Timeout, c.Retries, c.WalkMode, cred.Version, t).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrCapacity
	}
	if err != nil {
		return 0, err
	}
	sealed, err := s.seal(t, id, c, cred)
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE snmp_devices SET sealed=? WHERE tenant_id=? AND id=?", sealed, t, id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}
func (s *Service) Rotate(ctx context.Context, t, id int64, cred Credential) error {
	if err := cred.Validate(); err != nil {
		return err
	}
	var c Config
	err := s.DB.QueryRowContext(ctx, "SELECT address,port FROM snmp_devices WHERE tenant_id=? AND id=?", t, id).Scan(&c.Address, &c.Port)
	if err != nil {
		return missing(err)
	}
	if !s.allowed(t, c.Address) {
		return ErrDenied
	}
	sealed, err := s.seal(t, id, c, cred)
	if err != nil {
		return err
	}
	return s.change(ctx, "UPDATE snmp_devices SET version=?,sealed=?,revision=revision+1,due_ms=0,state='pending',failures=0 WHERE tenant_id=? AND id=?", cred.Version, sealed, t, id)
}
func (s *Service) change(ctx context.Context, q string, args ...any) error {
	r, err := s.DB.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		return store.ErrNotFound
	}
	return err
}
func (s *Service) Delete(ctx context.Context, t, id int64) error {
	err := s.change(ctx, "DELETE FROM snmp_devices WHERE tenant_id=? AND id=?", t, id)
	if err == nil && s.Forget != nil {
		s.Forget(t, id)
	}
	return err
}
func (s *Service) List(ctx context.Context, t int64, limit, offset int64) ([]Device, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+columns+" FROM snmp_devices WHERE tenant_id=? ORDER BY id LIMIT ? OFFSET ?", t, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		var d Device
		if err := rows.Scan(dest(&d)...); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
func (s *Service) Device(ctx context.Context, t, id int64) (Device, error) {
	var d Device
	var raw sql.NullString
	err := s.DB.QueryRowContext(ctx, "SELECT "+columns+",snapshot FROM snmp_devices WHERE tenant_id=? AND id=?", t, id).Scan(append(dest(&d), &raw)...)
	if err == nil && raw.Valid {
		err = json.Unmarshal([]byte(raw.String), &d.Snapshot)
	}
	return d, missing(err)
}

func (s *Service) History(ctx context.Context, t, id, index, limit, before int64) ([]Interface, error) {
	var exists int
	if err := s.DB.QueryRowContext(ctx, "SELECT 1 FROM snmp_devices WHERE tenant_id=? AND id=?", t, id).Scan(&exists); err != nil {
		return nil, missing(err)
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT sample FROM snmp_interface_samples WHERE tenant_id=? AND device_id=? AND if_index=? AND observed_ms<? ORDER BY observed_ms DESC,id DESC LIMIT ?", t, id, index, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Interface{}
	for rows.Next() {
		var raw []byte
		var i Interface
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &i); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// Each worker leases one device directly from SQLite. No polling goroutines or pending
// jobs accumulate when the workers are occupied. The lease expires after a crash.
type job struct {
	Device
	tenant, revision int64
	sealed           string
	failures         int
}

func (s *Service) claim(ctx context.Context) (job, error) {
	var j job
	now := time.Now()
	err := s.DB.QueryRowContext(ctx, `UPDATE snmp_devices SET due_ms=? WHERE id=(SELECT id FROM snmp_devices WHERE due_ms<=? ORDER BY due_ms,id LIMIT 1) RETURNING `+columns+",tenant_id,revision,sealed,failures", now.Add(time.Minute).UnixMilli(), now.UnixMilli()).Scan(append(dest(&j.Device), &j.tenant, &j.revision, &j.sealed, &j.failures)...)
	return j, err
}
func (s *Service) collect(ctx context.Context, j job) (Snapshot, string) {
	permit := func() bool {
		if !s.allowed(j.tenant, j.Address) {
			return false
		}
		var active int
		return s.DB.QueryRowContext(ctx, "SELECT 1 FROM snmp_devices WHERE tenant_id=? AND id=? AND revision=?", j.tenant, j.ID, j.revision).Scan(&active) == nil
	}
	if !permit() {
		return Snapshot{}, "policy_denied"
	}
	raw, err := s.Box.Open(j.sealed, aad(j.tenant, j.ID, j.Config))
	var c Credential
	if err != nil || json.Unmarshal([]byte(raw), &c) != nil || c.Validate() != nil {
		return Snapshot{}, "credential_error"
	}
	snap, err := Poll(ctx, j.Config, c, permit)
	switch {
	case !permit():
		return Snapshot{}, "policy_denied"
	case errors.Is(err, ErrLimit):
		return Snapshot{}, "inventory_limit"
	case err != nil:
		return Snapshot{}, "poll_failed"
	default:
		return snap, "available"
	}
}
func (s *Service) save(ctx context.Context, j job, snap Snapshot, state string) error {
	now := time.Now()
	delay := time.Duration(j.Interval) * time.Second
	failures := 0
	if state != "available" {
		failures = min(j.failures+1, 6)
		delay = max(delay, min(delay*time.Duration(1<<failures), 15*time.Minute))
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE snmp_devices SET state=?,attempted_ms=?,due_ms=?,failures=? WHERE tenant_id=? AND id=? AND revision=?", state, now.UnixMilli(), now.Add(delay).UnixMilli(), failures, j.tenant, j.ID, j.revision)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	commit := func() error {
		if err := tx.Commit(); err != nil {
			return err
		}
		if s.Observe != nil {
			s.Observe(ctx, j.tenant, j.Device, state, snap)
		}
		return nil
	}
	if state != "available" {
		return commit()
	}
	if !s.allowed(j.tenant, j.Address) {
		return ErrDenied
	}
	old := map[int]Interface{}
	if j.State == "available" {
		var raw sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT snapshot FROM snmp_devices WHERE tenant_id=? AND id=?", j.tenant, j.ID).Scan(&raw); err != nil {
			return err
		}
		if raw.Valid {
			var previous Snapshot
			if err := json.Unmarshal([]byte(raw.String), &previous); err != nil {
				return err
			}
			for _, r := range previous.Interfaces {
				old[r.Index] = r
			}
		}
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO snmp_interface_samples(tenant_id,device_id,if_index,observed_ms,sample) VALUES(?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i := range snap.Interfaces {
		r := &snap.Interfaces[i]
		if p, ok := old[r.Index]; ok {
			Rates(p, r)
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err = stmt.ExecContext(ctx, j.tenant, j.ID, r.Index, r.At, string(b)); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE snmp_devices SET snapshot=?,measured_ms=? WHERE tenant_id=? AND id=?", string(raw), now.UnixMilli(), j.tenant, j.ID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM snmp_interface_samples WHERE tenant_id=? AND device_id=? AND id<=
 (SELECT id FROM snmp_interface_samples WHERE tenant_id=? AND device_id=? ORDER BY id DESC LIMIT 1 OFFSET 32768)`, j.tenant, j.ID, j.tenant, j.ID)
	if err != nil {
		return err
	}
	return commit()
}

func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range max(1, min(s.Workers, 32)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			timer := time.NewTimer(0)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				j, err := s.claim(ctx)
				delay := time.Second
				if err == nil {
					snap, state := s.collect(ctx, j)
					if ctx.Err() != nil {
						return
					}
					err = s.save(ctx, j, snap, state)
					delay = 50 * time.Millisecond
				}
				if err != nil && !errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil && s.Log != nil {
					s.Log.Warn("SNMP worker could not update device state")
				}
				timer.Reset(delay)
			}
		}()
	}
	defer wg.Wait()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if s.Retention > 0 {
			_, err := s.DB.ExecContext(ctx, "DELETE FROM snmp_interface_samples WHERE observed_ms<?", time.Now().Add(-s.Retention).UnixMilli())
			if err != nil && ctx.Err() == nil && s.Log != nil {
				s.Log.Warn("SNMP history expiry failed")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
