package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
)

// Schedule defines a recurring discovery rescan of an authorized CIDR.
type Schedule struct {
	ID            int64  `json:"id"`
	TenantID      int64  `json:"tenant_id"`
	CIDR          string `json:"cidr"`
	Ports         []int  `json:"ports"`
	IntervalHours int    `json:"interval_hours"`
	Enabled       bool   `json:"enabled"`
	LastRunMS     int64  `json:"last_run_ms"`
	NextRunMS     int64  `json:"next_run_ms"`
	LastScanID    *int64 `json:"last_scan_id,omitempty"`
	LastError     string `json:"last_error"`
	CreatedAt     int64  `json:"created_at"`
}

func scanSchedule(sc interface{ Scan(...any) error }) (Schedule, error) {
	var s Schedule
	var portsRaw string
	var en int
	var lastScan sql.NullInt64
	err := sc.Scan(&s.ID, &s.TenantID, &s.CIDR, &portsRaw, &s.IntervalHours, &en, &s.LastRunMS, &s.NextRunMS, &lastScan, &s.LastError, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Schedule{}, ErrNotFound
	}
	if err != nil {
		return Schedule{}, err
	}
	_ = json.Unmarshal([]byte(portsRaw), &s.Ports)
	s.Enabled = en == 1
	if lastScan.Valid {
		s.LastScanID = &lastScan.Int64
	}
	return s, nil
}

func validateSchedule(prefix netip.Prefix, ports []int, intervalHours int, pol *policy.Policy) (netip.Prefix, []int, error) {
	if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return prefix, nil, errors.New("enter an IPv4 or IPv6 CIDR")
	}
	prefix = prefix.Masked()
	addrs, err := Addresses(prefix)
	if err != nil {
		return prefix, nil, err
	}
	cp, err := CleanPorts(ports)
	if err != nil {
		return prefix, nil, err
	}
	if intervalHours < 1 || intervalHours > 720 {
		return prefix, nil, errors.New("interval_hours must be 1-720")
	}
	if pol == nil {
		return prefix, nil, ErrNotAllowed
	}
	allowed := false
	for _, a := range addrs {
		if pol.CheckManaged(a.AsSlice()) == nil {
			allowed = true
			break
		}
	}
	if !allowed {
		return prefix, nil, ErrNotAllowed
	}
	return prefix, cp, nil
}

func (r *Runner) CreateSchedule(ctx context.Context, tenantID int64, prefix netip.Prefix, ports []int, intervalHours int, enabled bool, pol *policy.Policy) (Schedule, error) {
	prefix, cp, err := validateSchedule(prefix, ports, intervalHours, pol)
	if err != nil {
		return Schedule{}, err
	}
	pb, _ := json.Marshal(cp)
	now := time.Now().UnixMilli()
	next := now + int64(intervalHours)*3600*1000
	en := 0
	if enabled {
		en = 1
	}
	res, err := r.DB.ExecContext(ctx, `INSERT INTO discovery_schedules(tenant_id, cidr, ports, interval_hours, enabled, last_run_ms, next_run_ms, last_error, created_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, '', ?)`, tenantID, prefix.String(), string(pb), intervalHours, en, next, now)
	if err != nil {
		return Schedule{}, err
	}
	id, _ := res.LastInsertId()
	return Schedule{
		ID: id, TenantID: tenantID, CIDR: prefix.String(), Ports: cp,
		IntervalHours: intervalHours, Enabled: enabled, NextRunMS: next, CreatedAt: now,
	}, nil
}

func (r *Runner) UpdateSchedule(ctx context.Context, tenantID, id int64, prefix netip.Prefix, ports []int, intervalHours int, enabled bool, pol *policy.Policy) (Schedule, error) {
	if _, err := r.GetSchedule(ctx, tenantID, id); err != nil {
		return Schedule{}, err
	}
	prefix, cp, err := validateSchedule(prefix, ports, intervalHours, pol)
	if err != nil {
		return Schedule{}, err
	}
	pb, _ := json.Marshal(cp)
	en := 0
	if enabled {
		en = 1
	}
	res, err := r.DB.ExecContext(ctx, `UPDATE discovery_schedules SET cidr=?, ports=?, interval_hours=?, enabled=? WHERE id=? AND tenant_id=?`,
		prefix.String(), string(pb), intervalHours, en, id, tenantID)
	if err != nil {
		return Schedule{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Schedule{}, ErrNotFound
	}
	return r.GetSchedule(ctx, tenantID, id)
}

func (r *Runner) GetSchedule(ctx context.Context, tenantID, id int64) (Schedule, error) {
	return scanSchedule(r.DB.QueryRowContext(ctx,
		`SELECT id, tenant_id, cidr, ports, interval_hours, enabled, last_run_ms, next_run_ms, last_scan_id, last_error, created_at
		 FROM discovery_schedules WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (r *Runner) ListSchedules(ctx context.Context, tenantID int64) ([]Schedule, error) {
	rows, err := r.DB.QueryContext(ctx,
		`SELECT id, tenant_id, cidr, ports, interval_hours, enabled, last_run_ms, next_run_ms, last_scan_id, last_error, created_at
		 FROM discovery_schedules WHERE tenant_id=? ORDER BY cidr`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Schedule{}
	for rows.Next() {
		s, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Runner) DeleteSchedule(ctx context.Context, tenantID, id int64) error {
	res, err := r.DB.ExecContext(ctx, `DELETE FROM discovery_schedules WHERE id=? AND tenant_id=?`, id, tenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ProcessDueSchedules runs all enabled scheduled rescans whose next_run_ms <= nowMS.
// Each tenant's current destination policy is re-checked right before launching a sweep.
func (r *Runner) ProcessDueSchedules(ctx context.Context, nowMS int64) {
	rows, err := r.DB.QueryContext(ctx,
		`SELECT id, tenant_id, cidr, ports, interval_hours, enabled, last_run_ms, next_run_ms, last_scan_id, last_error, created_at
		 FROM discovery_schedules WHERE enabled=1 AND next_run_ms>0 AND next_run_ms<=? ORDER BY next_run_ms LIMIT 20`, nowMS)
	if err != nil {
		return
	}
	var due []Schedule
	for rows.Next() {
		if s, err := scanSchedule(rows); err == nil {
			due = append(due, s)
		}
	}
	_ = rows.Close()
	for _, s := range due {
		if ctx.Err() != nil {
			return
		}
		next := nowMS + int64(s.IntervalHours)*3600*1000
		prefix, err := netip.ParsePrefix(s.CIDR)
		if err != nil {
			_, _ = r.DB.ExecContext(ctx, `UPDATE discovery_schedules SET last_run_ms=?, next_run_ms=?, last_error=? WHERE id=?`, nowMS, next, err.Error(), s.ID)
			continue
		}
		var pol *policy.Policy
		if r.PolicyFor != nil {
			pol = r.PolicyFor(s.TenantID)
		}
		sc, err := r.Start(ctx, s.TenantID, 0, prefix, s.Ports, pol)
		if err != nil {
			_, _ = r.DB.ExecContext(ctx, `UPDATE discovery_schedules SET last_run_ms=?, next_run_ms=?, last_error=? WHERE id=?`, nowMS, next, err.Error(), s.ID)
			continue
		}
		_, _ = r.DB.ExecContext(ctx, `UPDATE discovery_schedules SET last_run_ms=?, next_run_ms=?, last_scan_id=?, last_error='' WHERE id=?`, nowMS, next, sc.ID, s.ID)
	}
}
