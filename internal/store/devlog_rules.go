package store

import (
	"context"
	"database/sql"
	"errors"
)

// DevlogRule matches incoming syslog messages and/or SNMP traps and opens incidents.
type DevlogRule struct {
	ID                 int64   `json:"id"`
	TenantID           int64   `json:"tenant_id"`
	Name               string  `json:"name"`
	Kind               string  `json:"kind"`         // any, syslog, trap
	MaxSeverity        int     `json:"max_severity"` // 0 (emergency) .. 7 (debug)
	DeviceID           *int64  `json:"device_id"`
	HostPattern        string  `json:"host_pattern"`
	MessageRegex       string  `json:"message_regex"`
	AlertSeverity      string  `json:"alert_severity"` // critical, warning, info
	CooldownS          int     `json:"cooldown_s"`
	ChannelIDs         []int64 `json:"channel_ids"`
	EscalationPolicyID *int64  `json:"escalation_policy_id,omitempty"`
	Enabled            bool    `json:"enabled"`
	CreatedAt          int64   `json:"created_at"`
}

const devlogRuleCols = `id, tenant_id, name, kind, max_severity, device_id, host_pattern, message_regex, alert_severity, cooldown_s, channel_ids, escalation_policy_id, enabled, created_at`

func scanDevlogRule(sc interface{ Scan(...any) error }) (*DevlogRule, error) {
	var r DevlogRule
	var dev, esc sql.NullInt64
	var ch string
	var en int
	err := sc.Scan(&r.ID, &r.TenantID, &r.Name, &r.Kind, &r.MaxSeverity, &dev, &r.HostPattern, &r.MessageRegex, &r.AlertSeverity, &r.CooldownS, &ch, &esc, &en, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if dev.Valid {
		r.DeviceID = &dev.Int64
	}
	if esc.Valid {
		r.EscalationPolicyID = &esc.Int64
	}
	r.ChannelIDs, r.Enabled = splitIDs(ch), en == 1
	return &r, nil
}

func (s *Store) CreateDevlogRule(ctx context.Context, r *DevlogRule) error {
	r.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO devlog_alert_rules(tenant_id, name, kind, max_severity, device_id, host_pattern, message_regex, alert_severity, cooldown_s, channel_ids, escalation_policy_id, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.Name, r.Kind, r.MaxSeverity, r.DeviceID, r.HostPattern, r.MessageRegex, r.AlertSeverity, r.CooldownS, joinIDs(r.ChannelIDs), r.EscalationPolicyID, b2i(r.Enabled), r.CreatedAt)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateDevlogRule(ctx context.Context, r *DevlogRule) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE devlog_alert_rules
		SET name=?, kind=?, max_severity=?, device_id=?, host_pattern=?, message_regex=?, alert_severity=?, cooldown_s=?, channel_ids=?, escalation_policy_id=?, enabled=?
		WHERE id=? AND tenant_id=?`,
		r.Name, r.Kind, r.MaxSeverity, r.DeviceID, r.HostPattern, r.MessageRegex, r.AlertSeverity, r.CooldownS, joinIDs(r.ChannelIDs), r.EscalationPolicyID, b2i(r.Enabled), r.ID, r.TenantID))
}

func (s *Store) GetDevlogRule(ctx context.Context, tenantID, id int64) (*DevlogRule, error) {
	return scanDevlogRule(s.DB.QueryRowContext(ctx, `SELECT `+devlogRuleCols+` FROM devlog_alert_rules WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) DeleteDevlogRule(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM devlog_alert_rules WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) ListDevlogRules(ctx context.Context, tenantID int64) ([]DevlogRule, error) {
	return s.queryDevlogRules(ctx, `SELECT `+devlogRuleCols+` FROM devlog_alert_rules WHERE tenant_id=? ORDER BY name`, tenantID)
}

func (s *Store) EnabledDevlogRules(ctx context.Context, tenantID int64) ([]DevlogRule, error) {
	return s.queryDevlogRules(ctx, `SELECT `+devlogRuleCols+` FROM devlog_alert_rules WHERE tenant_id=? AND enabled=1 ORDER BY id`, tenantID)
}

func (s *Store) queryDevlogRules(ctx context.Context, q string, args ...any) ([]DevlogRule, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DevlogRule{}
	for rows.Next() {
		r, err := scanDevlogRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}
