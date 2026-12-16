package store

import (
	"context"
	"database/sql"
	"errors"
)

// MaxTicketIntegrations caps integrations per tenant.
const MaxTicketIntegrations = 10

// ErrTicketCapacity is returned when a tenant already has MaxTicketIntegrations.
var ErrTicketCapacity = errors.New("ticket integration limit reached")

// TicketIntegration is a tenant's connection to Jira or ServiceNow. Settings
// is JSON of non-secret fields; SecretEnc holds the sealed credentials.
type TicketIntegration struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Enabled   bool   `json:"enabled"`
	Settings  string `json:"-"`
	SecretEnc string `json:"-"`
	UseEnv    bool   `json:"use_env"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

const ticketIntegrationCols = `id, tenant_id, name, kind, enabled, settings, secret_enc, use_env, created_at, updated_at`

func scanTicketIntegration(sc interface{ Scan(...any) error }) (*TicketIntegration, error) {
	var x TicketIntegration
	var en, env int
	err := sc.Scan(&x.ID, &x.TenantID, &x.Name, &x.Kind, &en, &x.Settings, &x.SecretEnc, &env, &x.CreatedAt, &x.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	x.Enabled, x.UseEnv = en == 1, env == 1
	return &x, err
}

// CreateTicketIntegration inserts x without credentials (seal them with
// SetTicketIntegrationSecret once the id is known).
func (s *Store) CreateTicketIntegration(ctx context.Context, x *TicketIntegration) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ticket_integrations WHERE tenant_id = ?`, x.TenantID).Scan(&n); err != nil {
		return err
	}
	if n >= MaxTicketIntegrations {
		return ErrTicketCapacity
	}
	x.CreatedAt = Now()
	x.UpdatedAt = x.CreatedAt
	res, err := tx.ExecContext(ctx, `INSERT INTO ticket_integrations(tenant_id, name, kind, enabled, settings, secret_enc, use_env, created_at, updated_at) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?)`,
		x.TenantID, x.Name, x.Kind, b2i(x.Enabled), x.Settings, b2i(x.UseEnv), x.CreatedAt, x.UpdatedAt)
	if err != nil {
		return err
	}
	if x.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateTicketIntegration saves name, enabled, settings and use_env.
func (s *Store) UpdateTicketIntegration(ctx context.Context, x *TicketIntegration) error {
	x.UpdatedAt = Now()
	return affected(s.DB.ExecContext(ctx, `UPDATE ticket_integrations SET name = ?, enabled = ?, settings = ?, use_env = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`,
		x.Name, b2i(x.Enabled), x.Settings, b2i(x.UseEnv), x.UpdatedAt, x.ID, x.TenantID))
}

// SetTicketIntegrationSecret stores sealed credentials ("" clears them).
func (s *Store) SetTicketIntegrationSecret(ctx context.Context, tenantID, id int64, enc string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE ticket_integrations SET secret_enc = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`, enc, Now(), id, tenantID))
}

func (s *Store) GetTicketIntegration(ctx context.Context, tenantID, id int64) (*TicketIntegration, error) {
	return scanTicketIntegration(s.DB.QueryRowContext(ctx, `SELECT `+ticketIntegrationCols+` FROM ticket_integrations WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListTicketIntegrations(ctx context.Context, tenantID int64) ([]TicketIntegration, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ticketIntegrationCols+` FROM ticket_integrations WHERE tenant_id = ? ORDER BY name, id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TicketIntegration
	for rows.Next() {
		x, err := scanTicketIntegration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) DeleteTicketIntegration(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM ticket_integrations WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

// Ticket link states.
const (
	TicketPending  = "pending"
	TicketOpen     = "open"
	TicketResolved = "resolved"
	TicketFailed   = "failed"
)

// TicketLink is the external ticket opened for one incident in one integration.
type TicketLink struct {
	ID            int64  `json:"id"`
	TenantID      int64  `json:"tenant_id"`
	IntegrationID int64  `json:"integration_id"`
	IncidentID    int64  `json:"incident_id"`
	Correlation   string `json:"-"`
	ExternalKey   string `json:"external_key"`
	ExternalID    string `json:"external_id"`
	URL           string `json:"url"`
	State         string `json:"state"`
	Attempts      int    `json:"attempts"`
	LastError     string `json:"last_error"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

const ticketLinkCols = `id, tenant_id, integration_id, incident_id, correlation, external_key, external_id, url, state, attempts, last_error, created_at, updated_at`

func scanTicketLink(sc interface{ Scan(...any) error }) (*TicketLink, error) {
	var l TicketLink
	err := sc.Scan(&l.ID, &l.TenantID, &l.IntegrationID, &l.IncidentID, &l.Correlation, &l.ExternalKey, &l.ExternalID, &l.URL, &l.State, &l.Attempts, &l.LastError, &l.CreatedAt, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &l, err
}

// ClaimTicketLink returns the link for (integration, incident), creating a
// pending one when none exists. The unique key makes this safe to call twice.
func (s *Store) ClaimTicketLink(ctx context.Context, tenantID, integrationID, incidentID int64, correlation string) (*TicketLink, error) {
	now := Now()
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO ticket_links(tenant_id, integration_id, incident_id, correlation, state, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)
		ON CONFLICT(tenant_id, integration_id, incident_id) DO NOTHING`, tenantID, integrationID, incidentID, correlation, now, now); err != nil {
		return nil, err
	}
	return s.GetTicketLink(ctx, tenantID, integrationID, incidentID)
}

func (s *Store) GetTicketLink(ctx context.Context, tenantID, integrationID, incidentID int64) (*TicketLink, error) {
	return scanTicketLink(s.DB.QueryRowContext(ctx, `SELECT `+ticketLinkCols+` FROM ticket_links WHERE tenant_id = ? AND integration_id = ? AND incident_id = ?`, tenantID, integrationID, incidentID))
}

// SaveTicketLink stores the external reference, state and error of l.
func (s *Store) SaveTicketLink(ctx context.Context, l *TicketLink) error {
	l.UpdatedAt = Now()
	return affected(s.DB.ExecContext(ctx, `UPDATE ticket_links SET external_key = ?, external_id = ?, url = ?, state = ?, attempts = ?, last_error = ?, updated_at = ? WHERE id = ? AND tenant_id = ?`,
		l.ExternalKey, l.ExternalID, l.URL, l.State, l.Attempts, l.LastError, l.UpdatedAt, l.ID, l.TenantID))
}

// TicketLinksForIncident lists an incident's tickets.
func (s *Store) TicketLinksForIncident(ctx context.Context, tenantID, incidentID int64) ([]TicketLink, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ticketLinkCols+` FROM ticket_links WHERE tenant_id = ? AND incident_id = ? ORDER BY id`, tenantID, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TicketLink
	for rows.Next() {
		l, err := scanTicketLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// TicketWork is a ticket operation the reconciler should retry.
type TicketWork struct {
	TenantID, IntegrationID, IncidentID int64
	Action                              string // "opened" or "resolved"
}

// PendingTicketWork is the scheduler loader for the ticket reconciler, across
// tenants: tickets never created (pending or failed) for incidents still
// unresolved, and open tickets whose incident has since resolved. Only rows
// last touched before 'before' and tried fewer than maxAttempts times are
// returned, from enabled integrations.
func (s *Store) PendingTicketWork(ctx context.Context, before int64, maxAttempts, limit int) ([]TicketWork, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT l.tenant_id, l.integration_id, l.incident_id,
		CASE WHEN i.status = 'resolved' THEN 'resolved' ELSE 'opened' END
		FROM ticket_links l
		JOIN incidents i ON i.id = l.incident_id AND i.tenant_id = l.tenant_id
		JOIN ticket_integrations g ON g.id = l.integration_id AND g.tenant_id = l.tenant_id AND g.enabled = 1
		WHERE l.updated_at < ? AND l.attempts < ? AND (
			(l.state IN ('pending','failed') AND i.status != 'resolved') OR
			(l.state = 'open' AND i.status = 'resolved'))
		ORDER BY l.updated_at LIMIT ?`, before, maxAttempts, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TicketWork
	for rows.Next() {
		var w TicketWork
		if err := rows.Scan(&w.TenantID, &w.IntegrationID, &w.IncidentID, &w.Action); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// TicketDelivery is one logged call to a ticket system.
type TicketDelivery struct {
	ID            int64  `json:"id"`
	TenantID      int64  `json:"tenant_id"`
	IntegrationID int64  `json:"integration_id"`
	IncidentID    *int64 `json:"incident_id"`
	TS            int64  `json:"ts"`
	Action        string `json:"action"`
	Status        string `json:"status"`
	Attempts      int    `json:"attempts"`
	ExternalKey   string `json:"external_key"`
	Error         string `json:"error"`
}

func (s *Store) AddTicketDelivery(ctx context.Context, d TicketDelivery) error {
	if d.TS == 0 {
		d.TS = Now()
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ticket_deliveries(tenant_id, integration_id, incident_id, ts, action, status, attempts, external_key, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.TenantID, d.IntegrationID, d.IncidentID, d.TS, d.Action, d.Status, d.Attempts, d.ExternalKey, d.Error)
	return err
}

// ListTicketDeliveries returns a tenant's newest deliveries; integrationID 0 means all.
func (s *Store) ListTicketDeliveries(ctx context.Context, tenantID, integrationID int64, limit int) ([]TicketDelivery, error) {
	q := `SELECT id, tenant_id, integration_id, incident_id, ts, action, status, attempts, external_key, error FROM ticket_deliveries WHERE tenant_id = ?`
	args := []any{tenantID}
	if integrationID > 0 {
		q += ` AND integration_id = ?`
		args = append(args, integrationID)
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TicketDelivery
	for rows.Next() {
		var d TicketDelivery
		var inc sql.NullInt64
		if err := rows.Scan(&d.ID, &d.TenantID, &d.IntegrationID, &inc, &d.TS, &d.Action, &d.Status, &d.Attempts, &d.ExternalKey, &d.Error); err != nil {
			return nil, err
		}
		if inc.Valid {
			d.IncidentID = &inc.Int64
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneTicketDeliveries removes delivery log rows older than before.
func (s *Store) PruneTicketDeliveries(ctx context.Context, before int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM ticket_deliveries WHERE ts < ?`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
