package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// OnCallMember is one slot in an on-call schedule rotation.
// ContactEnc is AES-256-GCM sealed at rest and never serialized to JSON.
type OnCallMember struct {
	UserID     *int64 `json:"user_id,omitempty"`
	ChannelID  *int64 `json:"channel_id,omitempty"`
	Label      string `json:"label"`
	ContactEnc string `json:"-"`
	HasContact bool   `json:"has_contact,omitempty"`
}

// OnCallSchedule defines a recurring rotation across members.
type OnCallSchedule struct {
	ID            int64          `json:"id"`
	TenantID      int64          `json:"tenant_id"`
	Name          string         `json:"name"`
	Timezone      string         `json:"timezone"`
	RotationKind  string         `json:"rotation_kind"`  // daily, weekly, custom
	RotationHours int            `json:"rotation_hours"` // 1..8760
	HandoffMS     int64          `json:"handoff_ms"`
	Members       []OnCallMember `json:"members"`
	CreatedAt     int64          `json:"created_at"`
}

// OnCallOverride temporarily replaces the scheduled rotation between StartMS and EndMS.
type OnCallOverride struct {
	ID         int64  `json:"id"`
	TenantID   int64  `json:"tenant_id"`
	ScheduleID int64  `json:"schedule_id"`
	UserID     *int64 `json:"user_id,omitempty"`
	ChannelID  *int64 `json:"channel_id,omitempty"`
	Label      string `json:"label"`
	ContactEnc string `json:"-"`
	HasContact bool   `json:"has_contact,omitempty"`
	StartMS    int64  `json:"start_ms"`
	EndMS      int64  `json:"end_ms"`
	Note       string `json:"note"`
	CreatedAt  int64  `json:"created_at"`
}

// EscalationStep is one step in an escalation policy.
type EscalationStep struct {
	ID         int64  `json:"id,omitempty"`
	PolicyID   int64  `json:"policy_id,omitempty"`
	StepOrder  int    `json:"step_order"`
	DelayMin   int    `json:"delay_min"`
	TargetKind string `json:"target_kind"` // channel, schedule, user
	TargetID   int64  `json:"target_id"`
	ContactEnc string `json:"-"`
	HasContact bool   `json:"has_contact,omitempty"`
}

// EscalationPolicy defines ordered steps for unacknowledged incidents.
type EscalationPolicy struct {
	ID          int64            `json:"id"`
	TenantID    int64            `json:"tenant_id"`
	Name        string           `json:"name"`
	RepeatCount int              `json:"repeat_count"`
	Enabled     bool             `json:"enabled"`
	Steps       []EscalationStep `json:"steps"`
	CreatedAt   int64            `json:"created_at"`
}

// IncidentEscalation tracks the active escalation state of one incident.
type IncidentEscalation struct {
	IncidentID  int64 `json:"incident_id"`
	TenantID    int64 `json:"tenant_id"`
	PolicyID    int64 `json:"policy_id"`
	CurrentStep int   `json:"current_step"`
	RepeatNum   int   `json:"repeat_num"`
	NextAtMS    int64 `json:"next_at_ms"`
	Stopped     bool  `json:"stopped"`
}

// storedMember persists ContactEnc in members_json without exposing it on the API struct.
type storedMember struct {
	UserID     *int64 `json:"user_id,omitempty"`
	ChannelID  *int64 `json:"channel_id,omitempty"`
	Label      string `json:"label"`
	ContactEnc string `json:"contact_enc,omitempty"`
}

func encodeMembers(ms []OnCallMember) (string, error) {
	out := make([]storedMember, 0, len(ms))
	for _, m := range ms {
		out = append(out, storedMember{UserID: m.UserID, ChannelID: m.ChannelID, Label: m.Label, ContactEnc: m.ContactEnc})
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func decodeMembers(raw string) ([]OnCallMember, error) {
	var in []storedMember
	if raw == "" {
		return []OnCallMember{}, nil
	}
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, err
	}
	out := make([]OnCallMember, 0, len(in))
	for _, m := range in {
		out = append(out, OnCallMember{
			UserID: m.UserID, ChannelID: m.ChannelID, Label: m.Label,
			ContactEnc: m.ContactEnc, HasContact: m.ContactEnc != "",
		})
	}
	return out, nil
}

func scanOnCallSchedule(sc interface{ Scan(...any) error }) (*OnCallSchedule, error) {
	var x OnCallSchedule
	var raw string
	err := sc.Scan(&x.ID, &x.TenantID, &x.Name, &x.Timezone, &x.RotationKind, &x.RotationHours, &x.HandoffMS, &raw, &x.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	x.Members, err = decodeMembers(raw)
	return &x, err
}

func (s *Store) CreateOnCallSchedule(ctx context.Context, x *OnCallSchedule) error {
	raw, err := encodeMembers(x.Members)
	if err != nil {
		return err
	}
	x.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO oncall_schedules(tenant_id, name, timezone, rotation_kind, rotation_hours, handoff_ms, members_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		x.TenantID, x.Name, x.Timezone, x.RotationKind, x.RotationHours, x.HandoffMS, raw, x.CreatedAt)
	if err != nil {
		return err
	}
	x.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateOnCallSchedule(ctx context.Context, x *OnCallSchedule) error {
	raw, err := encodeMembers(x.Members)
	if err != nil {
		return err
	}
	return affected(s.DB.ExecContext(ctx, `UPDATE oncall_schedules
		SET name=?, timezone=?, rotation_kind=?, rotation_hours=?, handoff_ms=?, members_json=?
		WHERE id=? AND tenant_id=?`,
		x.Name, x.Timezone, x.RotationKind, x.RotationHours, x.HandoffMS, raw, x.ID, x.TenantID))
}

func (s *Store) GetOnCallSchedule(ctx context.Context, tenantID, id int64) (*OnCallSchedule, error) {
	return scanOnCallSchedule(s.DB.QueryRowContext(ctx,
		`SELECT id, tenant_id, name, timezone, rotation_kind, rotation_hours, handoff_ms, members_json, created_at
		 FROM oncall_schedules WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) ListOnCallSchedules(ctx context.Context, tenantID int64) ([]OnCallSchedule, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, tenant_id, name, timezone, rotation_kind, rotation_hours, handoff_ms, members_json, created_at
		 FROM oncall_schedules WHERE tenant_id=? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OnCallSchedule{}
	for rows.Next() {
		x, err := scanOnCallSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) DeleteOnCallSchedule(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM oncall_schedules WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) CreateOnCallOverride(ctx context.Context, x *OnCallOverride) error {
	x.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO oncall_overrides(tenant_id, schedule_id, user_id, channel_id, label, contact_enc, start_ms, end_ms, note, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.TenantID, x.ScheduleID, x.UserID, x.ChannelID, x.Label, x.ContactEnc, x.StartMS, x.EndMS, x.Note, x.CreatedAt)
	if err != nil {
		return err
	}
	x.ID, _ = res.LastInsertId()
	x.HasContact = x.ContactEnc != ""
	return nil
}

func (s *Store) SetOnCallOverrideContact(ctx context.Context, tenantID, id int64, enc string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE oncall_overrides SET contact_enc=? WHERE id=? AND tenant_id=?`, enc, id, tenantID))
}

func (s *Store) ListOnCallOverrides(ctx context.Context, tenantID, scheduleID int64) ([]OnCallOverride, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, tenant_id, schedule_id, user_id, channel_id, label, contact_enc, start_ms, end_ms, note, created_at
		 FROM oncall_overrides WHERE tenant_id=? AND schedule_id=? ORDER BY start_ms DESC, id DESC`, tenantID, scheduleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OnCallOverride{}
	for rows.Next() {
		var x OnCallOverride
		var uid, cid sql.NullInt64
		if err := rows.Scan(&x.ID, &x.TenantID, &x.ScheduleID, &uid, &cid, &x.Label, &x.ContactEnc, &x.StartMS, &x.EndMS, &x.Note, &x.CreatedAt); err != nil {
			return nil, err
		}
		if uid.Valid {
			x.UserID = &uid.Int64
		}
		if cid.Valid {
			x.ChannelID = &cid.Int64
		}
		x.HasContact = x.ContactEnc != ""
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) DeleteOnCallOverride(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM oncall_overrides WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) CreateEscalationPolicy(ctx context.Context, p *EscalationPolicy) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	p.CreatedAt = Now()
	res, err := tx.ExecContext(ctx, `INSERT INTO escalation_policies(tenant_id, name, repeat_count, enabled, created_at)
		VALUES (?, ?, ?, ?, ?)`, p.TenantID, p.Name, p.RepeatCount, b2i(p.Enabled), p.CreatedAt)
	if err != nil {
		return err
	}
	p.ID, _ = res.LastInsertId()
	for i := range p.Steps {
		st := &p.Steps[i]
		st.PolicyID = p.ID
		st.StepOrder = i
		sr, err := tx.ExecContext(ctx, `INSERT INTO escalation_steps(policy_id, step_order, delay_min, target_kind, target_id, contact_enc)
			VALUES (?, ?, ?, ?, ?, ?)`, p.ID, st.StepOrder, st.DelayMin, st.TargetKind, st.TargetID, st.ContactEnc)
		if err != nil {
			return err
		}
		st.ID, _ = sr.LastInsertId()
		st.HasContact = st.ContactEnc != ""
	}
	return tx.Commit()
}

func (s *Store) UpdateEscalationPolicy(ctx context.Context, p *EscalationPolicy) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, `UPDATE escalation_policies SET name=?, repeat_count=?, enabled=? WHERE id=? AND tenant_id=?`,
		p.Name, p.RepeatCount, b2i(p.Enabled), p.ID, p.TenantID)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM escalation_steps WHERE policy_id=?`, p.ID); err != nil {
		return err
	}
	for i := range p.Steps {
		st := &p.Steps[i]
		st.PolicyID = p.ID
		st.StepOrder = i
		sr, err := tx.ExecContext(ctx, `INSERT INTO escalation_steps(policy_id, step_order, delay_min, target_kind, target_id, contact_enc)
			VALUES (?, ?, ?, ?, ?, ?)`, p.ID, st.StepOrder, st.DelayMin, st.TargetKind, st.TargetID, st.ContactEnc)
		if err != nil {
			return err
		}
		st.ID, _ = sr.LastInsertId()
		st.HasContact = st.ContactEnc != ""
	}
	return tx.Commit()
}

func (s *Store) loadEscalationSteps(ctx context.Context, policyID int64) ([]EscalationStep, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, policy_id, step_order, delay_min, target_kind, target_id, contact_enc
		 FROM escalation_steps WHERE policy_id=? ORDER BY step_order`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EscalationStep{}
	for rows.Next() {
		var st EscalationStep
		if err := rows.Scan(&st.ID, &st.PolicyID, &st.StepOrder, &st.DelayMin, &st.TargetKind, &st.TargetID, &st.ContactEnc); err != nil {
			return nil, err
		}
		st.HasContact = st.ContactEnc != ""
		out = append(out, st)
	}
	return out, rows.Err()
}

func (s *Store) GetEscalationPolicy(ctx context.Context, tenantID, id int64) (*EscalationPolicy, error) {
	var p EscalationPolicy
	var en int
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, tenant_id, name, repeat_count, enabled, created_at FROM escalation_policies WHERE id=? AND tenant_id=?`,
		id, tenantID).Scan(&p.ID, &p.TenantID, &p.Name, &p.RepeatCount, &en, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Enabled = en == 1
	p.Steps, err = s.loadEscalationSteps(ctx, p.ID)
	return &p, err
}

func (s *Store) ListEscalationPolicies(ctx context.Context, tenantID int64) ([]EscalationPolicy, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, tenant_id, name, repeat_count, enabled, created_at FROM escalation_policies WHERE tenant_id=? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EscalationPolicy{}
	for rows.Next() {
		var p EscalationPolicy
		var en int
		if err := rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.RepeatCount, &en, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.Enabled = en == 1
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Steps, err = s.loadEscalationSteps(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) DeleteEscalationPolicy(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM escalation_policies WHERE id=? AND tenant_id=?`, id, tenantID))
}

func (s *Store) StartIncidentEscalation(ctx context.Context, e IncidentEscalation) error {
	_, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO incident_escalations(incident_id, tenant_id, policy_id, current_step, repeat_num, next_at_ms, stopped)
		VALUES (?, ?, ?, ?, ?, ?, 0)`, e.IncidentID, e.TenantID, e.PolicyID, e.CurrentStep, e.RepeatNum, e.NextAtMS)
	return err
}

func (s *Store) DueIncidentEscalations(ctx context.Context, nowMS int64, limit int) ([]IncidentEscalation, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT incident_id, tenant_id, policy_id, current_step, repeat_num, next_at_ms, stopped
		 FROM incident_escalations WHERE stopped=0 AND next_at_ms<=? ORDER BY next_at_ms LIMIT ?`, nowMS, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentEscalation{}
	for rows.Next() {
		var e IncidentEscalation
		var st int
		if err := rows.Scan(&e.IncidentID, &e.TenantID, &e.PolicyID, &e.CurrentStep, &e.RepeatNum, &e.NextAtMS, &st); err != nil {
			return nil, err
		}
		e.Stopped = st == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) AdvanceIncidentEscalation(ctx context.Context, incidentID int64, step, repeat int, nextAtMS int64, stopped bool) error {
	return affected(s.DB.ExecContext(ctx,
		`UPDATE incident_escalations SET current_step=?, repeat_num=?, next_at_ms=?, stopped=? WHERE incident_id=?`,
		step, repeat, nextAtMS, b2i(stopped), incidentID))
}

func (s *Store) StopIncidentEscalation(ctx context.Context, incidentID int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE incident_escalations SET stopped=1 WHERE incident_id=?`, incidentID)
	return err
}
