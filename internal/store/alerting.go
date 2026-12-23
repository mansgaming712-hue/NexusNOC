package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

type Channel struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	ConfigEnc string `json:"-"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
}

// CreateChannel creates a channel with an id never used before. Rules keep the
// ids of deleted channels until they are saved again, so a reused id would
// send their alerts to an unrelated channel.
func (s *Store) CreateChannel(ctx context.Context, c *Channel) error {
	if err := s.initChannelSequence(ctx); err != nil {
		return err
	}
	c.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO channels(id, tenant_id, name, kind, config_enc, enabled, created_at)
		VALUES ((SELECT max(last_id, coalesce((SELECT max(id) FROM channels), 0)) + 1 FROM object_sequences WHERE kind = 'channels'), ?, ?, ?, '', ?, ?)`,
		c.TenantID, c.Name, c.Kind, b2i(c.Enabled), c.CreatedAt)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	_, err = s.DB.ExecContext(ctx, `UPDATE object_sequences SET last_id = max(last_id, ?) WHERE kind = 'channels'`, c.ID)
	return err
}

// initChannelSequence starts the channel id sequence above every channel id
// that exists or that a rule or incident still names.
func (s *Store) initChannelSequence(ctx context.Context) error {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM object_sequences WHERE kind = 'channels'`).Scan(&n); err != nil || n > 0 {
		return err
	}
	var last int64
	if err := s.DB.QueryRowContext(ctx, `SELECT coalesce(max(id), 0) FROM channels`).Scan(&last); err != nil {
		return err
	}
	for _, q := range []string{`SELECT channel_ids FROM alert_rules WHERE channel_ids != ''`, `SELECT channel_ids FROM incidents WHERE channel_ids != ''`} {
		rows, err := s.DB.QueryContext(ctx, q)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ids string
			if err := rows.Scan(&ids); err != nil {
				rows.Close()
				return err
			}
			for _, id := range splitIDs(ids) {
				last = max(last, id)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO object_sequences(kind, last_id) VALUES ('channels', ?) ON CONFLICT(kind) DO NOTHING`, last)
	return err
}

func (s *Store) SetChannelConfig(ctx context.Context, tenantID, id int64, enc string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE channels SET config_enc = ? WHERE id = ? AND tenant_id = ?`, enc, id, tenantID))
}

func scanChannel(sc interface{ Scan(...any) error }) (*Channel, error) {
	var c Channel
	var en int
	err := sc.Scan(&c.ID, &c.TenantID, &c.Name, &c.Kind, &c.ConfigEnc, &en, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	c.Enabled = en == 1
	return &c, err
}

func (s *Store) GetChannel(ctx context.Context, tenantID, id int64) (*Channel, error) {
	return scanChannel(s.DB.QueryRowContext(ctx, `SELECT id, tenant_id, name, kind, config_enc, enabled, created_at FROM channels WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListChannels(ctx context.Context, tenantID int64) ([]Channel, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, tenant_id, name, kind, config_enc, enabled, created_at FROM channels WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Store) DeleteChannel(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM channels WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

type Rule struct {
	ID                 int64   `json:"id"`
	TenantID           int64   `json:"tenant_id"`
	Name               string  `json:"name"`
	MonitorID          *int64  `json:"monitor_id"`
	Metric             string  `json:"metric"`
	Op                 string  `json:"op"`
	Threshold          float64 `json:"threshold"`
	Window             int     `json:"window"`
	ForCount           int     `json:"for_count"`
	Severity           string  `json:"severity"`
	CooldownS          int     `json:"cooldown_s"`
	ChannelIDs         []int64 `json:"channel_ids"`
	EscalationPolicyID *int64  `json:"escalation_policy_id,omitempty"`
	Enabled            bool    `json:"enabled"`
	CreatedAt          int64   `json:"created_at"`
}

const ruleCols = `id, tenant_id, name, monitor_id, metric, op, threshold, window, for_count, severity, cooldown_s, channel_ids, enabled, created_at, escalation_policy_id`

func scanRule(sc interface{ Scan(...any) error }) (*Rule, error) {
	var r Rule
	var mon, esc sql.NullInt64
	var ch string
	var en int
	err := sc.Scan(&r.ID, &r.TenantID, &r.Name, &mon, &r.Metric, &r.Op, &r.Threshold, &r.Window, &r.ForCount, &r.Severity, &r.CooldownS, &ch, &en, &r.CreatedAt, &esc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if mon.Valid {
		r.MonitorID = &mon.Int64
	}
	if esc.Valid {
		r.EscalationPolicyID = &esc.Int64
	}
	r.ChannelIDs, r.Enabled = splitIDs(ch), en == 1
	return &r, err
}

func (s *Store) CreateRule(ctx context.Context, r *Rule) error {
	r.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO alert_rules(id, tenant_id, name, monitor_id, metric, op, threshold, window, for_count, severity, cooldown_s, channel_ids, enabled, created_at, escalation_policy_id) VALUES ((SELECT last_id+1 FROM object_sequences WHERE kind='alert_rules'), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.TenantID, r.Name, r.MonitorID, r.Metric, r.Op, r.Threshold, r.Window, r.ForCount, r.Severity, r.CooldownS, joinIDs(r.ChannelIDs), b2i(r.Enabled), r.CreatedAt, r.EscalationPolicyID)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateRule(ctx context.Context, r *Rule) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE alert_rules SET name = ?, monitor_id = ?, metric = ?, op = ?, threshold = ?, window = ?, for_count = ?, severity = ?, cooldown_s = ?, channel_ids = ?, enabled = ?, escalation_policy_id = ? WHERE id = ? AND tenant_id = ?`,
		r.Name, r.MonitorID, r.Metric, r.Op, r.Threshold, r.Window, r.ForCount, r.Severity, r.CooldownS, joinIDs(r.ChannelIDs), b2i(r.Enabled), r.EscalationPolicyID, r.ID, r.TenantID))
}

func (s *Store) GetRule(ctx context.Context, tenantID, id int64) (*Rule, error) {
	return scanRule(s.DB.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) DeleteRule(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM alert_rules WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListRules(ctx context.Context, tenantID int64) ([]Rule, error) {
	return s.queryRules(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE tenant_id = ? ORDER BY name`, tenantID)
}

// RulesForMonitor returns enabled rules of the monitor's tenant that apply to it.
func (s *Store) RulesForMonitor(ctx context.Context, tenantID, monitorID int64) ([]Rule, error) {
	return s.queryRules(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE tenant_id = ? AND enabled = 1 AND (monitor_id IS NULL OR monitor_id = ?)`, tenantID, monitorID)
}

func (s *Store) queryRules(ctx context.Context, q string, args ...any) ([]Rule, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// Incident statuses.
const (
	IncidentOpen         = "open"
	IncidentAcknowledged = "acknowledged"
	IncidentResolved     = "resolved"
)

type Incident struct {
	ID          int64    `json:"id"`
	TenantID    int64    `json:"tenant_id"`
	RuleID      *int64   `json:"rule_id"`
	MonitorID   *int64   `json:"monitor_id"`
	DeviceID    *int64   `json:"snmp_device_id,omitempty"`
	Fingerprint string   `json:"fingerprint"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	OpenedAt    int64    `json:"opened_at"`
	AckedAt     int64    `json:"acked_at"`
	AckedBy     int64    `json:"acked_by"`
	AssignedTo  int64    `json:"assigned_to"`
	ResolvedAt  int64    `json:"resolved_at"`
	LastValue   *float64 `json:"last_value"`
	// Correlation is "", CorrelationRoot, CorrelationChild, CorrelationPending or CorrelationReleased.
	Correlation    string `json:"correlation"`
	RootIncidentID *int64 `json:"root_incident_id"`
	// RootNode names the upstream node blamed for this alert ("m:<monitor id>" or "d:<SNMP device id>").
	RootNode  string `json:"root_node,omitempty"`
	RootCause string `json:"root_cause,omitempty"`
	HoldUntil int64  `json:"hold_until,omitempty"`
	// Silent is true while no notification has been sent for the incident because it was correlated.
	Silent bool `json:"silent"`
	// ChannelIDs are only set on inferred root incidents, which have no rule.
	ChannelIDs []int64 `json:"-"`
}

const incidentCols = `id, tenant_id, rule_id, monitor_id, fingerprint, title, severity, status, opened_at, acked_at, acked_by, assigned_to, resolved_at, last_value,snmp_device_id, correlation, root_incident_id, root_node, root_cause, hold_until, channel_ids, silent`

func scanIncident(sc interface{ Scan(...any) error }) (*Incident, error) {
	var x Incident
	var rule, mon, root sql.NullInt64
	var lv sql.NullFloat64
	var channels string
	var silent int
	err := sc.Scan(&x.ID, &x.TenantID, &rule, &mon, &x.Fingerprint, &x.Title, &x.Severity, &x.Status, &x.OpenedAt, &x.AckedAt, &x.AckedBy, &x.AssignedTo, &x.ResolvedAt, &lv, &x.DeviceID,
		&x.Correlation, &root, &x.RootNode, &x.RootCause, &x.HoldUntil, &channels, &silent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	x.Silent = silent == 1
	if root.Valid {
		x.RootIncidentID = &root.Int64
	}
	if channels != "" {
		x.ChannelIDs = splitIDs(channels)
	}
	if rule.Valid {
		x.RuleID = &rule.Int64
	}
	if mon.Valid {
		x.MonitorID = &mon.Int64
	}
	if lv.Valid {
		x.LastValue = &lv.Float64
	}
	return &x, err
}

// OpenIncident creates an incident unless one with the same fingerprint is
// already open (deduplication). It returns the incident and whether it is new.
func (s *Store) OpenIncident(ctx context.Context, x *Incident) (*Incident, bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	x.Status, x.OpenedAt = IncidentOpen, Now()
	res, err := tx.ExecContext(ctx, `INSERT INTO incidents(tenant_id,rule_id,monitor_id,fingerprint,title,severity,status,opened_at,last_value,snmp_device_id,correlation,root_incident_id,root_node,root_cause,hold_until,channel_ids,silent)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(tenant_id,fingerprint) WHERE status!='resolved' DO NOTHING`,
		x.TenantID, x.RuleID, x.MonitorID, x.Fingerprint, x.Title, x.Severity, x.Status, x.OpenedAt, x.LastValue, x.DeviceID,
		x.Correlation, x.RootIncidentID, x.RootNode, x.RootCause, x.HoldUntil, joinIDs(x.ChannelIDs), b2i(x.Silent))
	if err != nil {
		return nil, false, err
	}
	count, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	if count == 1 {
		x.ID, err = res.LastInsertId()
	} else {
		x, err = scanIncident(tx.QueryRowContext(ctx, `UPDATE incidents SET last_value=? WHERE tenant_id=? AND fingerprint=? AND status!='resolved' RETURNING `+incidentCols, x.LastValue, x.TenantID, x.Fingerprint))
	}
	if err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	return x, count == 1, nil
}

// OpenIncidentByFingerprint returns the unresolved incident for fp, if any.
func (s *Store) OpenIncidentByFingerprint(ctx context.Context, tenantID int64, fp string) (*Incident, error) {
	return scanIncident(s.DB.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id=? AND fingerprint = ? AND status != 'resolved'`, tenantID, fp))
}

// ActiveIncidentsLike returns the tenant's unresolved incidents whose
// fingerprint matches any of the LIKE patterns. It finds the incidents of a
// deleted monitor, rule or device, whose id columns the delete set to NULL.
func (s *Store) ActiveIncidentsLike(ctx context.Context, tenantID int64, patterns ...string) ([]Incident, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	q := `SELECT ` + incidentCols + ` FROM incidents WHERE tenant_id = ? AND status != 'resolved' AND (` + strings.TrimSuffix(strings.Repeat(`fingerprint LIKE ? OR `, len(patterns)), ` OR `) + `) ORDER BY id`
	args := []any{tenantID}
	for _, p := range patterns {
		args = append(args, p)
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		x, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) GetIncident(ctx context.Context, tenantID, id int64) (*Incident, error) {
	return scanIncident(s.DB.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListIncidents(ctx context.Context, tenantID int64, status string, limit int) ([]Incident, error) {
	q := `SELECT ` + incidentCols + ` FROM incidents WHERE tenant_id = ?`
	args := []any{tenantID}
	switch status {
	case "active":
		q += ` AND status != 'resolved'`
	case IncidentOpen, IncidentAcknowledged, IncidentResolved:
		q += ` AND status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY opened_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		x, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) AckIncident(ctx context.Context, tenantID, id, userID int64) error {
	if err := affected(s.DB.ExecContext(ctx, `UPDATE incidents SET status = 'acknowledged', acked_at = ?, acked_by = ? WHERE id = ? AND tenant_id = ? AND status = 'open'`, Now(), userID, id, tenantID)); err != nil {
		return err
	}
	_, _ = s.DB.ExecContext(ctx, `UPDATE incident_escalations SET stopped = 1 WHERE incident_id = ? AND tenant_id = ?`, id, tenantID)
	return nil
}

func (s *Store) AssignIncident(ctx context.Context, tenantID, id, userID int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE incidents SET assigned_to = ? WHERE id = ? AND tenant_id = ? AND status != 'resolved'`, userID, id, tenantID))
}

func (s *Store) ResolveIncident(ctx context.Context, tenantID, id int64) error {
	if err := affected(s.DB.ExecContext(ctx, `UPDATE incidents SET status = 'resolved', resolved_at = ? WHERE id = ? AND tenant_id = ? AND status != 'resolved'`, Now(), id, tenantID)); err != nil {
		return err
	}
	_, _ = s.DB.ExecContext(ctx, `UPDATE incident_escalations SET stopped = 1 WHERE incident_id = ? AND tenant_id = ?`, id, tenantID)
	return nil
}

type IncidentEvent struct {
	ID int64 `json:"id"`
	// TenantID must own IncidentID; an event for another tenant's incident is not written.
	TenantID   int64  `json:"-"`
	IncidentID int64  `json:"incident_id"`
	TS         int64  `json:"ts"`
	Kind       string `json:"kind"`
	Actor      string `json:"actor"`
	Message    string `json:"message"`
}

func (s *Store) AddIncidentEvent(ctx context.Context, e IncidentEvent) error {
	if e.TS == 0 {
		e.TS = Now()
	}
	return affected(s.DB.ExecContext(ctx, `INSERT INTO incident_events(incident_id, ts, kind, actor, message)
		SELECT id, ?, ?, ?, ? FROM incidents WHERE id = ? AND tenant_id = ?`, e.TS, e.Kind, e.Actor, e.Message, e.IncidentID, e.TenantID))
}

func (s *Store) IncidentEvents(ctx context.Context, tenantID, incidentID int64) ([]IncidentEvent, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT e.id, e.incident_id, e.ts, e.kind, e.actor, e.message FROM incident_events e JOIN incidents i ON i.id = e.incident_id
		WHERE i.tenant_id = ? AND e.incident_id = ? ORDER BY e.ts, e.id`, tenantID, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IncidentEvent
	for rows.Next() {
		var e IncidentEvent
		if err := rows.Scan(&e.ID, &e.IncidentID, &e.TS, &e.Kind, &e.Actor, &e.Message); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ResolvedIncidents returns incidents resolved or opened within [from, to) for MTTx.
func (s *Store) MonitorIncidentsBetween(ctx context.Context, tenantID, monitorID, from, to int64) ([]Incident, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id = ? AND monitor_id = ? AND opened_at < ? AND (resolved_at=0 OR resolved_at>=?) ORDER BY opened_at,id`, tenantID, monitorID, to, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		x, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

type Maintenance struct {
	ID         int64   `json:"id"`
	TenantID   int64   `json:"tenant_id"`
	Name       string  `json:"name"`
	StartsAt   int64   `json:"starts_at"`
	EndsAt     int64   `json:"ends_at"`
	MonitorIDs []int64 `json:"monitor_ids"`
	CreatedBy  int64   `json:"created_by"`
	CreatedAt  int64   `json:"created_at"`
}

func (s *Store) CreateMaintenance(ctx context.Context, m *Maintenance) error {
	m.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO maintenance_windows(tenant_id, name, starts_at, ends_at, monitor_ids, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		m.TenantID, m.Name, m.StartsAt, m.EndsAt, joinIDs(m.MonitorIDs), m.CreatedBy, m.CreatedAt)
	if err != nil {
		return err
	}
	m.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ListMaintenance(ctx context.Context, tenantID int64, activeAfter int64) ([]Maintenance, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, tenant_id, name, starts_at, ends_at, monitor_ids, created_by, created_at FROM maintenance_windows WHERE tenant_id = ? AND ends_at > ? ORDER BY starts_at`, tenantID, activeAfter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Maintenance
	for rows.Next() {
		var m Maintenance
		var ids string
		if err := rows.Scan(&m.ID, &m.TenantID, &m.Name, &m.StartsAt, &m.EndsAt, &ids, &m.CreatedBy, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.MonitorIDs = splitIDs(ids)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) DeleteMaintenance(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM maintenance_windows WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

// InMaintenance reports whether monitorID is covered by a window active at ts.
func (s *Store) InMaintenance(ctx context.Context, tenantID, monitorID, ts int64) (bool, error) {
	ws, err := s.ListMaintenance(ctx, tenantID, ts)
	if err != nil {
		return false, err
	}
	for _, w := range ws {
		if w.StartsAt > ts {
			continue
		}
		if len(w.MonitorIDs) == 0 {
			return true, nil
		}
		for _, id := range w.MonitorIDs {
			if id == monitorID {
				return true, nil
			}
		}
	}
	return false, nil
}

type Delivery struct {
	ID         int64  `json:"id"`
	TenantID   int64  `json:"tenant_id"`
	ChannelID  int64  `json:"channel_id"`
	IncidentID *int64 `json:"incident_id"`
	TS         int64  `json:"ts"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	Attempts   int    `json:"attempts"`
	Error      string `json:"error"`
}

func (s *Store) AddDelivery(ctx context.Context, d Delivery) error {
	if d.TS == 0 {
		d.TS = Now()
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO deliveries(tenant_id, channel_id, incident_id, ts, event, status, attempts, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		d.TenantID, d.ChannelID, d.IncidentID, d.TS, d.Event, d.Status, d.Attempts, d.Error)
	return err
}

func (s *Store) ListDeliveries(ctx context.Context, tenantID int64, limit int) ([]Delivery, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, tenant_id, channel_id, incident_id, ts, event, status, attempts, error FROM deliveries WHERE tenant_id = ? ORDER BY ts DESC LIMIT ?`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		var inc sql.NullInt64
		if err := rows.Scan(&d.ID, &d.TenantID, &d.ChannelID, &inc, &d.TS, &d.Event, &d.Status, &d.Attempts, &d.Error); err != nil {
			return nil, err
		}
		if inc.Valid {
			d.IncidentID = &inc.Int64
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
