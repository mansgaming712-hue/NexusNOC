package store

import (
	"context"
	"errors"
	"strings"
)

// MSP roles. They are valid only for users of an MSP tenant; migration 0014's
// triggers refuse them anywhere else.
const (
	RoleMSPAdmin    = "msp_admin"
	RoleMSPOperator = "msp_operator"
)

func init() {
	// Appended here, not in identity.go, so the MSP layer stays in one place.
	Roles = append(Roles, RoleMSPAdmin, RoleMSPOperator)
}

// IsMSPRole reports whether role is one of the MSP roles.
func IsMSPRole(role string) bool { return role == RoleMSPAdmin || role == RoleMSPOperator }

// MaxChildTenants caps how many customer tenants one MSP can have.
const MaxChildTenants = 500

var (
	// ErrNotMSP is returned when a tenant that must be an MSP is not one.
	ErrNotMSP = errors.New("tenant is not an MSP")
	// ErrChildLimit is returned when an MSP already has MaxChildTenants customers.
	ErrChildLimit = errors.New("customer tenant limit reached")
	// ErrHierarchy is returned when a change would break the MSP hierarchy rules.
	ErrHierarchy = errors.New("tenant hierarchy change refused")
)

// hierarchyErr maps the migration 0014 trigger errors to ErrHierarchy.
func hierarchyErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "tenant hierarchy") {
		return ErrHierarchy
	}
	return err
}

// childOf is the condition that tenant c is a customer of the MSP bound to the
// next placeholder. Every MSP read goes through it, so a query can only ever
// reach that MSP's own children.
const childOf = `c.parent_tenant_id = ? AND EXISTS (SELECT 1 FROM tenants p WHERE p.id = c.parent_tenant_id AND p.is_msp = 1 AND p.parent_tenant_id IS NULL)`

// childIDs selects the ids of the customers of the MSP bound to the next placeholder.
const childIDs = `(SELECT c.id FROM tenants c WHERE ` + childOf + `)`

// CreateMSP creates a top-level MSP tenant.
func (s *Store) CreateMSP(ctx context.Context, name, slug string) (*Tenant, error) {
	t, err := scanTenant(s.DB.QueryRowContext(ctx, `INSERT INTO tenants(name, slug, created_at, is_msp) VALUES (?, ?, ?, 1) RETURNING `+tenantCols,
		name, strings.ToLower(slug), Now()))
	return t, hierarchyErr(err)
}

// CreateChildTenant creates a customer tenant under mspID. The child starts
// with the MSP's target scope, so an MSP restricted to some ranges cannot
// escape the restriction through a new customer. The insert, the MSP check and
// the MaxChildTenants cap are one statement.
func (s *Store) CreateChildTenant(ctx context.Context, mspID int64, name, slug string) (*Tenant, error) {
	t, err := scanTenant(s.DB.QueryRowContext(ctx, `INSERT INTO tenants(name, slug, created_at, target_allow, parent_tenant_id, is_msp)
		SELECT ?, ?, ?, p.target_allow, p.id, 0 FROM tenants p
		WHERE p.id = ? AND p.is_msp = 1 AND p.parent_tenant_id IS NULL
		  AND (SELECT COUNT(*) FROM tenants c WHERE c.parent_tenant_id = p.id) < ?
		RETURNING `+tenantCols, name, strings.ToLower(slug), Now(), mspID, MaxChildTenants))
	if errors.Is(err, ErrNotFound) {
		if m, gerr := s.GetTenant(ctx, mspID); gerr != nil || !m.MSP || m.ParentID != nil {
			return nil, ErrNotMSP
		}
		return nil, ErrChildLimit
	}
	return t, hierarchyErr(err)
}

// ChildTenants lists the customers of mspID; none when mspID is not an MSP.
func (s *Store) ChildTenants(ctx context.Context, mspID int64) ([]Tenant, error) {
	return s.queryTenants(ctx, `SELECT `+prefixCols("c", tenantCols)+` FROM tenants c WHERE `+childOf+` ORDER BY c.name, c.id`, mspID)
}

// ChildTenant loads tenant id only if it is a customer of mspID.
func (s *Store) ChildTenant(ctx context.Context, mspID, id int64) (*Tenant, error) {
	return scanTenant(s.DB.QueryRowContext(ctx, `SELECT `+prefixCols("c", tenantCols)+` FROM tenants c WHERE c.id = ? AND `+childOf, id, mspID))
}

// CountTenantUsers counts the users of a tenant with one of roles.
func (s *Store) CountTenantUsers(ctx context.Context, tenantID int64, roles ...string) (int, error) {
	if len(roles) == 0 {
		return 0, nil
	}
	q := `SELECT COUNT(*) FROM users WHERE tenant_id = ? AND role IN (?` + strings.Repeat(",?", len(roles)-1) + `)`
	args := []any{tenantID}
	for _, r := range roles {
		args = append(args, r)
	}
	var n int
	err := s.DB.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// SetTenantHierarchy sets whether a tenant is an MSP and which MSP manages it
// (nil = none). The triggers of migration 0014 refuse a change that would break
// the rules; that comes back as ErrHierarchy. Moving a tenant under an MSP that already has MaxChildTenants
// customers returns ErrChildLimit; the cap is checked in the same statement.
func (s *Store) SetTenantHierarchy(ctx context.Context, id int64, msp bool, parent *int64) error {
	err := hierarchyErr(affected(s.DB.ExecContext(ctx, `UPDATE tenants SET is_msp = ?1, parent_tenant_id = ?2 WHERE id = ?3
		AND (?2 IS NULL OR parent_tenant_id IS ?2 OR (SELECT COUNT(*) FROM tenants c WHERE c.parent_tenant_id = ?2) < ?4)`,
		b2i(msp), parent, id, MaxChildTenants)))
	if errors.Is(err, ErrNotFound) && parent != nil {
		if _, gerr := s.GetTenant(ctx, id); gerr == nil {
			return ErrChildLimit
		}
	}
	return err
}

// TenantRollup summarises one customer tenant for its MSP. Counts only; no
// names, targets or addresses of the customer's objects.
type TenantRollup struct {
	Monitors  MonitorCounts  `json:"monitors"`
	Devices   DeviceCounts   `json:"devices"`
	Incidents IncidentCounts `json:"incidents"`
	Agents    int            `json:"agents"`
}

// MonitorCounts counts configured checks; their live state comes from the scheduler.
type MonitorCounts struct {
	Total  int `json:"total"`
	Paused int `json:"paused"`
	// Live states, filled in by the API from the scheduler.
	Up       int `json:"up"`
	Down     int `json:"down"`
	Degraded int `json:"degraded"`
	Pending  int `json:"pending"`
}

// DeviceCounts counts SNMP devices by polling state.
type DeviceCounts struct {
	Total     int `json:"total"`
	Available int `json:"available"`
	Failed    int `json:"failed"`
	Pending   int `json:"pending"`
}

// IncidentCounts counts unresolved incidents (alerts).
type IncidentCounts struct {
	Open         int `json:"open"`
	Acknowledged int `json:"acknowledged"`
	Critical     int `json:"critical"`
}

// ChildRollups returns a roll-up for every customer of mspID, keyed by tenant id.
// Each query is bounded to the MSP's children by childIDs.
func (s *Store) ChildRollups(ctx context.Context, mspID int64) (map[int64]*TenantRollup, error) {
	kids, err := s.ChildTenants(ctx, mspID)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]*TenantRollup, len(kids))
	for _, k := range kids {
		out[k.ID] = &TenantRollup{}
	}
	get := func(id int64) *TenantRollup {
		r := out[id]
		if r == nil { // a customer created between the queries
			r = &TenantRollup{}
			out[id] = r
		}
		return r
	}
	type scanFn func(func(...any) error) error
	run := func(q string, f scanFn) error {
		rows, err := s.DB.QueryContext(ctx, q, mspID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := f(rows.Scan); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	if err := run(`SELECT tenant_id, COUNT(*), COALESCE(SUM(enabled = 0), 0) FROM monitors WHERE tenant_id IN `+childIDs+` GROUP BY tenant_id`, func(scan func(...any) error) error {
		var id int64
		var total, paused int
		if err := scan(&id, &total, &paused); err != nil {
			return err
		}
		r := get(id)
		r.Monitors.Total, r.Monitors.Paused = total, paused
		return nil
	}); err != nil {
		return nil, err
	}
	if err := run(`SELECT tenant_id, state, COUNT(*) FROM snmp_devices WHERE tenant_id IN `+childIDs+` GROUP BY tenant_id, state`, func(scan func(...any) error) error {
		var id int64
		var state string
		var n int
		if err := scan(&id, &state, &n); err != nil {
			return err
		}
		r := get(id)
		r.Devices.Total += n
		switch state {
		case "available":
			r.Devices.Available += n
		case "pending":
			r.Devices.Pending += n
		default:
			r.Devices.Failed += n
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := run(`SELECT tenant_id, status, severity, COUNT(*) FROM incidents WHERE status != 'resolved' AND tenant_id IN `+childIDs+` GROUP BY tenant_id, status, severity`, func(scan func(...any) error) error {
		var id int64
		var status, severity string
		var n int
		if err := scan(&id, &status, &severity, &n); err != nil {
			return err
		}
		r := get(id)
		if status == IncidentAcknowledged {
			r.Incidents.Acknowledged += n
		} else {
			r.Incidents.Open += n
		}
		if severity == "critical" {
			r.Incidents.Critical += n
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := run(`SELECT tenant_id, COUNT(*) FROM agents WHERE revoked = 0 AND tenant_id IN `+childIDs+` GROUP BY tenant_id`, func(scan func(...any) error) error {
		var id int64
		var n int
		if err := scan(&id, &n); err != nil {
			return err
		}
		get(id).Agents = n
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// ChildIncidents lists the newest unresolved incidents across the customers of mspID.
func (s *Store) ChildIncidents(ctx context.Context, mspID int64, limit int) ([]Incident, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE status != 'resolved' AND tenant_id IN `+childIDs+` ORDER BY opened_at DESC, id DESC LIMIT ?`, mspID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		x, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// SetSessionTenant records the tenant a session has switched to (0 = the user's own). Bound to the session's user.
func (s *Store) SetSessionTenant(ctx context.Context, idHash string, userID, tenantID int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE sessions SET active_tenant_id = ? WHERE id_hash = ? AND user_id = ?`, tenantID, idHash, userID))
}

// prefixCols qualifies a comma-separated column list with a table alias.
func prefixCols(alias, cols string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = alias + "." + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}
