package store

import (
	"context"
	"database/sql"
	"errors"
)

// Incident correlation states.
const (
	CorrelationNone     = ""
	CorrelationRoot     = "root"     // has correlated children
	CorrelationChild    = "child"    // attached to RootIncidentID, never notified on its own
	CorrelationPending  = "pending"  // held until HoldUntil while its upstream is evaluated
	CorrelationReleased = "released" // was held or correlated, now notified on its own
)

// CorrelationSettings is a tenant's alert correlation configuration.
type CorrelationSettings struct {
	TenantID    int64   `json:"-"`
	Enabled     bool    `json:"enabled"`
	WindowS     int     `json:"window_s"`
	UseTopology bool    `json:"use_topology"`
	Anchors     []int64 `json:"anchor_device_ids"`
	UpdatedAt   int64   `json:"updated_at"`
	UpdatedBy   int64   `json:"updated_by"`
}

// CorrelationSettings returns the stored settings of a tenant. found is false
// when the tenant never saved any, and the caller applies the server default.
func (s *Store) CorrelationSettings(ctx context.Context, tenantID int64) (CorrelationSettings, bool, error) {
	c := CorrelationSettings{TenantID: tenantID}
	var en, topo int
	var anchors string
	err := s.DB.QueryRowContext(ctx, `SELECT enabled, window_s, use_topology, anchors, updated_at, updated_by FROM correlation_settings WHERE tenant_id = ?`, tenantID).
		Scan(&en, &c.WindowS, &topo, &anchors, &c.UpdatedAt, &c.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return c, false, nil
	}
	if err != nil {
		return c, false, err
	}
	c.Enabled, c.UseTopology, c.Anchors = en == 1, topo == 1, splitIDs(anchors)
	return c, true, nil
}

// SaveCorrelationSettings stores a tenant's settings.
func (s *Store) SaveCorrelationSettings(ctx context.Context, c *CorrelationSettings) error {
	c.UpdatedAt = Now()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO correlation_settings(tenant_id, enabled, window_s, use_topology, anchors, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id) DO UPDATE SET enabled = excluded.enabled, window_s = excluded.window_s, use_topology = excluded.use_topology,
		anchors = excluded.anchors, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		c.TenantID, b2i(c.Enabled), c.WindowS, b2i(c.UseTopology), joinIDs(c.Anchors), c.UpdatedAt, c.UpdatedBy)
	return err
}

// CorrelationUpdate changes how an incident is correlated.
type CorrelationUpdate struct {
	Correlation    string
	RootIncidentID *int64
	RootNode       string
	RootCause      string
	HoldUntil      int64
	Silent         bool
}

// SetIncidentCorrelation updates an unresolved incident's correlation fields.
func (s *Store) SetIncidentCorrelation(ctx context.Context, tenantID, id int64, u CorrelationUpdate) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE incidents SET correlation = ?, root_incident_id = ?, root_node = ?, root_cause = ?, hold_until = ?, silent = ?
		WHERE id = ? AND tenant_id = ? AND status != 'resolved'`, u.Correlation, u.RootIncidentID, u.RootNode, u.RootCause, u.HoldUntil, b2i(u.Silent), id, tenantID))
}

// SetIncidentSilent records whether an unresolved incident has been notified.
func (s *Store) SetIncidentSilent(ctx context.Context, tenantID, id int64, silent bool) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE incidents SET silent = ? WHERE id = ? AND tenant_id = ? AND status != 'resolved'`, b2i(silent), id, tenantID))
}

// MarkCorrelationRoot marks an unresolved standalone or released incident as a root.
func (s *Store) MarkCorrelationRoot(ctx context.Context, tenantID, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE incidents SET correlation = 'root', hold_until = 0 WHERE id = ? AND tenant_id = ? AND correlation IN ('', 'released')`, id, tenantID)
	return err
}

// MoveCorrelatedChildren re-attaches the unresolved children of one root to another root of the same tenant.
func (s *Store) MoveCorrelatedChildren(ctx context.Context, tenantID, from, to int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE incidents SET root_incident_id = ? WHERE tenant_id = ? AND root_incident_id = ? AND correlation = 'child' AND status != 'resolved' AND id != ?`, to, tenantID, from, to)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CorrelatedChildren lists every incident attached to a root, newest root history included.
func (s *Store) CorrelatedChildren(ctx context.Context, tenantID, rootID int64, limit int) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id = ? AND root_incident_id = ? ORDER BY opened_at, id LIMIT ?`, tenantID, rootID, limit)
}

// ActiveChildren lists the unresolved incidents still attached to a root as children.
func (s *Store) ActiveChildren(ctx context.Context, tenantID, rootID int64) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id = ? AND root_incident_id = ? AND correlation = 'child' AND status != 'resolved' ORDER BY opened_at, id LIMIT 1000`, tenantID, rootID)
}

// NodeRootCandidates lists unresolved incidents on a monitor or SNMP device that
// can act as a root: standalone, root or released, oldest first.
func (s *Store) NodeRootCandidates(ctx context.Context, tenantID int64, monitorID, deviceID *int64) ([]Incident, error) {
	switch {
	case monitorID != nil:
		return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id = ? AND monitor_id = ? AND status != 'resolved' AND correlation IN ('', 'root', 'released') ORDER BY opened_at, id LIMIT 20`, tenantID, *monitorID)
	case deviceID != nil:
		return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id = ? AND snmp_device_id = ? AND status != 'resolved' AND correlation IN ('', 'root', 'released') ORDER BY opened_at, id LIMIT 20`, tenantID, *deviceID)
	}
	return nil, nil
}

// CorrelationCandidates lists a tenant's unresolved incidents that a new root may
// adopt: every held incident, and standalone, released or root incidents opened at or after since.
func (s *Store) CorrelationCandidates(ctx context.Context, tenantID, since int64, limit int) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE tenant_id = ? AND status != 'resolved'
		AND (monitor_id IS NOT NULL OR snmp_device_id IS NOT NULL)
		AND (correlation = 'pending' OR (correlation IN ('', 'released', 'root') AND opened_at >= ?))
		ORDER BY opened_at, id LIMIT ?`, tenantID, since, limit)
}

// DueHeldIncidents lists held incidents of every tenant whose hold expired at
// now. It is for the background correlation sweep, which acts on each incident
// only within the incident's own tenant.
func (s *Store) DueHeldIncidents(ctx context.Context, now int64, limit int) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE correlation = 'pending' AND status != 'resolved' AND hold_until <= ? ORDER BY hold_until, id LIMIT ?`, now, limit)
}

// InferredRootPrefix starts the fingerprint of a root incident opened by correlation, not by a rule.
const InferredRootPrefix = "corr:"

// ActiveInferredRoots lists unresolved root incidents that correlation opened,
// across tenants, for the background sweep, in pages of ids after afterID.
func (s *Store) ActiveInferredRoots(ctx context.Context, afterID int64, limit int) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE rule_id IS NULL AND status != 'resolved' AND substr(fingerprint, 1, 5) = ? AND id > ? ORDER BY id LIMIT ?`, InferredRootPrefix, afterID, limit)
}

// ActiveRuleRoots lists unresolved root incidents opened by a rule, across
// tenants, for the background sweep, in pages of ids after afterID. A root
// whose rule (or monitor) was deleted since is included: nothing resolves it
// any more, and its correlated alerts must not stay hidden behind it.
func (s *Store) ActiveRuleRoots(ctx context.Context, afterID int64, limit int) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents WHERE correlation = 'root' AND status != 'resolved' AND substr(fingerprint, 1, 5) != ? AND id > ? ORDER BY id LIMIT ?`, InferredRootPrefix, afterID, limit)
}

// OrphanedChildren lists unresolved correlated children, across tenants, whose
// root incident is resolved or gone, in pages of ids after afterID. They are
// left behind when a root resolves while a child is being attached to it.
func (s *Store) OrphanedChildren(ctx context.Context, afterID int64, limit int) ([]Incident, error) {
	return s.queryIncidents(ctx, `SELECT `+incidentCols+` FROM incidents AS c WHERE c.correlation = 'child' AND c.status != 'resolved' AND c.id > ?
		AND NOT EXISTS (SELECT 1 FROM incidents AS r WHERE r.id = c.root_incident_id AND r.tenant_id = c.tenant_id AND r.status != 'resolved')
		ORDER BY c.id LIMIT ?`, afterID, limit)
}

// SNMPDeviceState is the poll state of an enrolled device.
type SNMPDeviceState struct {
	ID       int64
	State    string
	Failures int
}

// SNMPDeviceStates returns the poll state of every device of a tenant.
func (s *Store) SNMPDeviceStates(ctx context.Context, tenantID int64) ([]SNMPDeviceState, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, state, failures FROM snmp_devices WHERE tenant_id = ? ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SNMPDeviceState
	for rows.Next() {
		var d SNMPDeviceState
		if err := rows.Scan(&d.ID, &d.State, &d.Failures); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SNMPDeviceTopology is what correlation needs about an enrolled device.
type SNMPDeviceTopology struct {
	ID       int64
	Name     string
	Address  string
	Snapshot sql.NullString
}

// SNMPDeviceTopologies returns every device of a tenant with its last snapshot.
func (s *Store) SNMPDeviceTopologies(ctx context.Context, tenantID int64) ([]SNMPDeviceTopology, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, address, snapshot FROM snmp_devices WHERE tenant_id = ? ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SNMPDeviceTopology
	for rows.Next() {
		var d SNMPDeviceTopology
		if err := rows.Scan(&d.ID, &d.Name, &d.Address, &d.Snapshot); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SNMPDevicesInTenant reports which of ids are enrolled devices of the tenant.
func (s *Store) SNMPDevicesInTenant(ctx context.Context, tenantID int64, ids []int64) (map[int64]bool, error) {
	out := map[int64]bool{}
	for _, id := range ids {
		var one int
		err := s.DB.QueryRowContext(ctx, `SELECT 1 FROM snmp_devices WHERE tenant_id = ? AND id = ?`, tenantID, id).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, nil
}

func (s *Store) queryIncidents(ctx context.Context, q string, args ...any) ([]Incident, error) {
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
