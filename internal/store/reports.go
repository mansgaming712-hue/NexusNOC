package store

import (
	"context"
	"database/sql"
	"errors"
)

// ReportSchedule defines a recurring SLA or ISP evidence PDF emailed on a schedule.
type ReportSchedule struct {
	ID         int64  `json:"id"`
	TenantID   int64  `json:"tenant_id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`    // sla, isp
	Cadence    string `json:"cadence"` // daily, weekly, monthly
	MonitorID  *int64 `json:"monitor_id,omitempty"`
	MTRID      *int64 `json:"mtr_id,omitempty"`
	RangeDays  int    `json:"range_days"`
	EmailEnc   string `json:"-"`
	HasEmail   bool   `json:"has_email,omitempty"`
	ChannelID  *int64 `json:"channel_id,omitempty"`
	Enabled    bool   `json:"enabled"`
	LastRunMS  int64  `json:"last_run_ms"`
	NextRunMS  int64  `json:"next_run_ms"`
	LastStatus string `json:"last_status"`
	LastError  string `json:"last_error"`
	CreatedAt  int64  `json:"created_at"`
}

const reportSchedCols = `id, tenant_id, name, kind, cadence, monitor_id, mtr_id, range_days, email_enc, channel_id, enabled, last_run_ms, next_run_ms, last_status, last_error, created_at`

func scanReportSchedule(sc interface{ Scan(...any) error }) (*ReportSchedule, error) {
	var x ReportSchedule
	var mon, mtr, ch sql.NullInt64
	var en int
	err := sc.Scan(&x.ID, &x.TenantID, &x.Name, &x.Kind, &x.Cadence, &mon, &mtr, &x.RangeDays, &x.EmailEnc, &ch, &en, &x.LastRunMS, &x.NextRunMS, &x.LastStatus, &x.LastError, &x.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if mon.Valid {
		x.MonitorID = &mon.Int64
	}
	if mtr.Valid {
		x.MTRID = &mtr.Int64
	}
	if ch.Valid {
		x.ChannelID = &ch.Int64
	}
	x.Enabled = en == 1
	x.HasEmail = x.EmailEnc != ""
	return &x, nil
}

func (s *Store) CreateReportSchedule(ctx context.Context, x *ReportSchedule) error {
	x.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO report_schedules(tenant_id, name, kind, cadence, monitor_id, mtr_id, range_days, email_enc, channel_id, enabled, last_run_ms, next_run_ms, last_status, last_error, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, '', '', ?)`,
		x.TenantID, x.Name, x.Kind, x.Cadence, x.MonitorID, x.MTRID, x.RangeDays, x.EmailEnc, x.ChannelID, b2i(x.Enabled), x.NextRunMS, x.CreatedAt)
	if err != nil {
		return err
	}
	x.ID, _ = res.LastInsertId()
	x.HasEmail = x.EmailEnc != ""
	return nil
}

func (s *Store) SetReportScheduleEmail(ctx context.Context, tenantID, id int64, enc string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE report_schedules SET email_enc=? WHERE id=? AND tenant_id=?`, enc, id, tenantID))
}

func (s *Store) UpdateReportSchedule(ctx context.Context, x *ReportSchedule) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE report_schedules
		SET name=?, kind=?, cadence=?, monitor_id=?, mtr_id=?, range_days=?, channel_id=?, enabled=?, next_run_ms=?
		WHERE id=? AND tenant_id=?`,
		x.Name, x.Kind, x.Cadence, x.MonitorID, x.MTRID, x.RangeDays, x.ChannelID, b2i(x.Enabled), x.NextRunMS, x.ID, x.TenantID))
}

func (s *Store) GetReportSchedule(ctx context.Context, tenantID, id int64) (*ReportSchedule, error) {
	return scanReportSchedule(s.DB.QueryRowContext(ctx, `SELECT `+reportSchedCols+` FROM report_schedules WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) ListReportSchedules(ctx context.Context, tenantID int64) ([]ReportSchedule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+reportSchedCols+` FROM report_schedules WHERE tenant_id=? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportSchedule{}
	for rows.Next() {
		x, err := scanReportSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) DueReportSchedules(ctx context.Context, nowMS int64, limit int) ([]ReportSchedule, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+reportSchedCols+` FROM report_schedules WHERE enabled=1 AND next_run_ms>0 AND next_run_ms<=? ORDER BY next_run_ms LIMIT ?`, nowMS, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportSchedule{}
	for rows.Next() {
		x, err := scanReportSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) MarkReportRun(ctx context.Context, id, runMS, nextMS int64, status, errMsg string) error {
	if len(errMsg) > 256 {
		errMsg = errMsg[:256]
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE report_schedules SET last_run_ms=?, next_run_ms=?, last_status=?, last_error=? WHERE id=?`,
		runMS, nextMS, status, errMsg, id)
	return err
}

func (s *Store) DeleteReportSchedule(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM report_schedules WHERE id=? AND tenant_id=?`, id, tenantID))
}
