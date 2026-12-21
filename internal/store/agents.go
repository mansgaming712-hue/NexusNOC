package store

import (
	"context"
	"database/sql"
	"errors"
)

// Agent is a remote probe that runs a tenant's checks from another network
// (docs/agent-deployment.md). Hashes never leave the store.
type Agent struct {
	ID            int64  `json:"id"`
	TenantID      int64  `json:"tenant_id"`
	SiteID        *int64 `json:"site_id"`
	Name          string `json:"name"`
	EnrollHash    string `json:"-"`
	EnrollExpires int64  `json:"enroll_expires"`
	CredHash      string `json:"-"`
	CreatedAt     int64  `json:"created_at"`
	EnrolledAt    int64  `json:"enrolled_at"`
	LastSeen      int64  `json:"last_seen"`
	Version       string `json:"version"`
	Revoked       bool   `json:"revoked"`
}

const agentCols = `id, tenant_id, site_id, name, coalesce(enroll_hash,''), enroll_expires, coalesce(cred_hash,''), created_at, enrolled_at, last_seen, version, revoked`

func scanAgent(sc interface{ Scan(...any) error }) (*Agent, error) {
	var a Agent
	var site sql.NullInt64
	var rev int
	err := sc.Scan(&a.ID, &a.TenantID, &site, &a.Name, &a.EnrollHash, &a.EnrollExpires, &a.CredHash, &a.CreatedAt, &a.EnrolledAt, &a.LastSeen, &a.Version, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if site.Valid {
		a.SiteID = &site.Int64
	}
	a.Revoked = rev == 1
	return &a, nil
}

// CreateAgent stores a new agent with a pending enrolment token hash.
func (s *Store) CreateAgent(ctx context.Context, a *Agent) error {
	a.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO agents(tenant_id, site_id, name, enroll_hash, enroll_expires, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		a.TenantID, a.SiteID, a.Name, a.EnrollHash, a.EnrollExpires, a.CreatedAt)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ListAgents(ctx context.Context, tenantID int64) ([]Agent, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+agentCols+` FROM agents WHERE tenant_id = ? ORDER BY name, id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) GetAgent(ctx context.Context, tenantID, id int64) (*Agent, error) {
	return scanAgent(s.DB.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

// CountAgents counts a tenant's agents that are not revoked.
func (s *Store) CountAgents(ctx context.Context, tenantID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE tenant_id = ? AND revoked = 0`, tenantID).Scan(&n)
	return n, err
}

// AgentUsable reports whether id is a non-revoked agent of the tenant.
func (s *Store) AgentUsable(ctx context.Context, tenantID, id int64) bool {
	var n int
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE id = ? AND tenant_id = ? AND revoked = 0`, id, tenantID).Scan(&n)
	return n == 1
}

// EnrollAgent swaps a valid, unexpired enrolment token for a credential in
// one statement, so a token can be used once even under concurrent requests.
func (s *Store) EnrollAgent(ctx context.Context, enrollHash, credHash, version string) (*Agent, error) {
	now := Now()
	row := s.DB.QueryRowContext(ctx, `UPDATE agents SET enroll_hash = NULL, enroll_expires = 0, cred_hash = ?, enrolled_at = ?, last_seen = ?, version = ?
		WHERE enroll_hash = ? AND enroll_expires > ? AND revoked = 0 AND cred_hash IS NULL RETURNING `+agentCols,
		credHash, now, now, version, enrollHash, now)
	return scanAgent(row)
}

// AgentByCredential finds the enrolled, non-revoked agent for a credential hash.
func (s *Store) AgentByCredential(ctx context.Context, credHash string) (*Agent, error) {
	return scanAgent(s.DB.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE cred_hash = ? AND revoked = 0`, credHash))
}

func (s *Store) TouchAgent(ctx context.Context, tenantID, id int64, version string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE agents SET last_seen = ?, version = ? WHERE id = ? AND tenant_id = ?`, Now(), version, id, tenantID)
	return err
}

// RevokeAgent disables the credential and any pending enrolment token. The
// row stays so samples it reported remain attributable.
func (s *Store) RevokeAgent(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE agents SET revoked = 1, enroll_hash = NULL, enroll_expires = 0, cred_hash = NULL WHERE id = ? AND tenant_id = ? AND revoked = 0`, id, tenantID))
}

// AgentMonitors lists the enabled checks assigned to an agent.
func (s *Store) AgentMonitors(ctx context.Context, tenantID, agentID int64) ([]Monitor, error) {
	return s.queryMonitors(ctx, `SELECT `+monitorCols+` FROM monitors WHERE tenant_id = ? AND agent_id = ? AND enabled = 1 ORDER BY id`, tenantID, agentID)
}
