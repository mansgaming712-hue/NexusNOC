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
	"sync/atomic"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

var ErrCapacity = errors.New("SNMP enrollment limit reached")

type Metrics struct {
	InFlight                                     atomic.Int64
	Polls, Failed, StoreErrors, InterfaceSamples atomic.Uint64
}
type Service struct {
	M            Metrics
	Observe      func(context.Context, int64, Device, string, Snapshot)
	Forget       func(int64, int64)
	DB           *sql.DB
	Box          *secret.Box
	Policy       func(int64) *policy.Policy
	Workers      int
	Retention    time.Duration
	AggRetention time.Duration
	Log          *slog.Logger
}

type Device struct {
	Config
	ID        int64     `json:"id"`
	SiteID    *int64    `json:"site_id,omitempty"`
	Version   string    `json:"version"`
	State     string    `json:"state"`
	Attempted int64     `json:"attempted_ms"`
	Measured  int64     `json:"measured_ms"`
	Snapshot  *Snapshot `json:"snapshot,omitempty"`
}

const columns = "id,site_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,state,attempted_ms,measured_ms"

func dest(d *Device) []any {
	return []any{&d.ID, &d.SiteID, &d.Name, &d.Address, &d.Port, &d.Interval, &d.Timeout, &d.Retries, &d.WalkMode, &d.Version, &d.State, &d.Attempted, &d.Measured}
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
func (s *Service) SetSite(ctx context.Context, t, id int64, siteID *int64) error {
	return s.change(ctx, "UPDATE snmp_devices SET site_id=? WHERE tenant_id=? AND id=?", siteID, t, id)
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
	tenant, revision, lease int64
	sealed                  string
	failures                int
}

func (s *Service) claim(ctx context.Context) (job, error) {
	var j job
	now := time.Now()
	// An idle worker can check for due work without acquiring SQLite's writer lock.
	var id int64
	if err := s.DB.QueryRowContext(ctx, "SELECT id FROM snmp_devices WHERE due_ms<=? ORDER BY due_ms,id LIMIT 1", now.UnixMilli()).Scan(&id); err != nil {
		return j, err
	}
	err := s.DB.QueryRowContext(ctx, `UPDATE snmp_devices SET due_ms=?,lease_generation=lease_generation+1 WHERE id=? AND due_ms<=? RETURNING `+columns+",tenant_id,revision,sealed,failures,lease_generation", now.Add(time.Minute).UnixMilli(), id, now.UnixMilli()).Scan(append(dest(&j.Device), &j.tenant, &j.revision, &j.sealed, &j.failures, &j.lease)...)

	return j, err
}
func (s *Service) collect(ctx context.Context, j job) (Snapshot, string) {
	permit := func() bool {
		if !s.allowed(j.tenant, j.Address) {
			return false
		}
		var active int
		return s.DB.QueryRowContext(ctx, "SELECT 1 FROM snmp_devices WHERE tenant_id=? AND id=? AND revision=? AND lease_generation=?", j.tenant, j.ID, j.revision, j.lease).Scan(&active) == nil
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
	res, err := tx.ExecContext(ctx, "UPDATE snmp_devices SET state=?,attempted_ms=?,due_ms=?,failures=?,lease_generation=lease_generation+1 WHERE tenant_id=? AND id=? AND revision=? AND lease_generation=?", state, now.UnixMilli(), now.Add(delay).UnixMilli(), failures, j.tenant, j.ID, j.revision, j.lease)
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
		s.M.Polls.Add(1)
		if state == "poll_failed" {
			s.M.Failed.Add(1)
		}
		if state == "available" {
			s.M.InterfaceSamples.Add(uint64(len(snap.Interfaces)))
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
	hourly, err := tx.PrepareContext(ctx, addHourly)
	if err != nil {
		return err
	}
	defer hourly.Close()
	for i := range snap.Interfaces {
		r := &snap.Interfaces[i]
		if p, ok := old[r.Index]; ok {
			Rates(p, r)
		}
		hour := time.UnixMilli(r.At).UTC().Truncate(time.Hour).UnixMilli()
		if _, err = hourly.ExecContext(ctx, j.tenant, j.ID, r.Index, hour, r.Name, r.Description, r.InBps, r.OutBps); err != nil {
			return err
		}
		// Addresses belong to the latest inventory; rate history only needs counters.
		sample := *r
		sample.Addresses = nil
		b, err := json.Marshal(sample)
		if err != nil {
			return err
		}
		if _, err = stmt.ExecContext(ctx, j.tenant, j.ID, r.Index, r.At, string(b)); err != nil {
			return err
		}
	}
	if snap.Health != nil {
		obs := snap.Health.Observed
		if obs == 0 {
			obs = now.UnixMilli()
		}
		hstmt, err := tx.PrepareContext(ctx, "INSERT INTO snmp_health_samples(tenant_id,device_id,metric_kind,resource,observed_ms,pct) VALUES(?,?,?,?,?,?)")
		if err != nil {
			return err
		}
		if snap.Health.CPU != nil {
			_, _ = hstmt.ExecContext(ctx, j.tenant, j.ID, "cpu", "cpu", obs, *snap.Health.CPU)
		}
		for _, pool := range snap.Health.RAM {
			if pool.Total > 0 {
				_, _ = hstmt.ExecContext(ctx, j.tenant, j.ID, "memory", pool.Name, obs, 100*float64(pool.Used)/float64(pool.Total))
			}
		}
		for _, pool := range snap.Health.Disks {
			if pool.Total > 0 {
				_, _ = hstmt.ExecContext(ctx, j.tenant, j.ID, "disk", pool.Name, obs, 100*float64(pool.Used)/float64(pool.Total))
			}
		}
		_ = hstmt.Close()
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
					s.M.InFlight.Add(1)
					snap, state := s.collect(ctx, j)
					s.M.InFlight.Add(-1)
					if ctx.Err() != nil {
						return
					}
					err = s.save(ctx, j, snap, state)
					delay = 50 * time.Millisecond
				}
				if err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, ErrDenied) && ctx.Err() == nil {
					s.M.StoreErrors.Add(1)
					if s.Log != nil {
						s.Log.Warn("SNMP worker could not update device state")
					}
				}
				timer.Reset(delay)
			}
		}()
	}
	defer wg.Wait()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if s.AggRetention > 0 {
			_, err := s.DB.ExecContext(ctx, "DELETE FROM snmp_hourly WHERE bucket_ms<?", time.Now().Add(-s.AggRetention).Truncate(time.Hour).UnixMilli())
			if err != nil && ctx.Err() == nil && s.Log != nil {
				s.Log.Warn("SNMP hourly expiry failed")
			}
			_, _ = s.DB.ExecContext(ctx, "DELETE FROM snmp_health_samples WHERE observed_ms<?", time.Now().Add(-s.AggRetention).UnixMilli())
		}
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

// Source is an enrolled device as a trap or syslog sender: who it belongs to
// and the credential it must present on traps (v2c community or v3 authPriv).
type Source struct {
	Tenant    int64
	Device    int64
	Name      string
	Address   string
	Version   string
	Community string      // v2c only; empty when the credential can't be read
	V3        *Credential // v3 only; nil when the credential can't be read
}

// Sources lists every enrolled device that is still inside its tenant's
// managed scope, with its unsealed v2c community or v3 authPriv credential.
func (s *Service) Sources(ctx context.Context) ([]Source, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT tenant_id,id,name,address,port,version,sealed FROM snmp_devices ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		var src Source
		var c Config
		var sealed string
		if err := rows.Scan(&src.Tenant, &src.Device, &src.Name, &c.Address, &c.Port, &src.Version, &sealed); err != nil {
			return nil, err
		}
		src.Address = c.Address
		if !s.allowed(src.Tenant, src.Address) {
			continue
		}
		if s.Box != nil {
			if raw, err := s.Box.Open(sealed, aad(src.Tenant, src.Device, c)); err == nil {
				var cred Credential
				if json.Unmarshal([]byte(raw), &cred) == nil {
					if src.Version == "2c" && cred.Version == "2c" {
						src.Community = cred.Community
					} else if src.Version == "3" && cred.Version == "3" {
						cp := cred
						src.V3 = &cp
					}
				}
			}
		}
		out = append(out, src)
	}
	return out, rows.Err()
}
