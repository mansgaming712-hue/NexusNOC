package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Roles, from most to least privileged.
const (
	RoleSuperAdmin  = "super_admin"
	RoleTenantAdmin = "tenant_admin"
	RoleOperator    = "operator"
	RoleAuditor     = "auditor"
	RoleViewer      = "viewer"
)

// Roles lists valid roles.
var Roles = []string{RoleSuperAdmin, RoleTenantAdmin, RoleOperator, RoleAuditor, RoleViewer}

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool {
	for _, x := range Roles {
		if x == r {
			return true
		}
	}
	return false
}

type Tenant struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	CreatedAt int64  `json:"created_at"`
	// TargetAllow lists the CIDRs this tenant may probe; empty means the
	// server-wide policy alone decides.
	TargetAllow []string `json:"target_allow"`
	// ParentID is the MSP that manages this customer tenant (nil = none).
	ParentID *int64 `json:"parent_tenant_id"`
	// MSP marks a managed service provider, which may have customer tenants.
	MSP bool `json:"msp"`
}

// tenantCols matches scanTenant.
const tenantCols = `id, name, slug, created_at, target_allow, parent_tenant_id, is_msp`

func scanTenant(sc interface{ Scan(...any) error }) (*Tenant, error) {
	var t Tenant
	var scope string
	var parent sql.NullInt64
	var msp int
	err := sc.Scan(&t.ID, &t.Name, &t.Slug, &t.CreatedAt, &scope, &parent, &msp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.TargetAllow, t.MSP = splitScope(scope), msp == 1
	if parent.Valid {
		t.ParentID = &parent.Int64
	}
	return &t, nil
}

func splitScope(s string) []string {
	f := strings.Fields(s)
	if f == nil {
		return []string{}
	}
	return f
}

// SetTenantTargets replaces a tenant's target scope.
func (s *Store) SetTenantTargets(ctx context.Context, id int64, allow []string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE tenants SET target_allow = ? WHERE id = ?`, strings.Join(allow, " "), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateTenant(ctx context.Context, name, slug string) (*Tenant, error) {
	t := &Tenant{Name: name, Slug: strings.ToLower(slug), CreatedAt: Now(), TargetAllow: []string{}}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO tenants(name, slug, created_at) VALUES (?, ?, ?)`, t.Name, t.Slug, t.CreatedAt)
	if err != nil {
		return nil, err
	}
	t.ID, _ = res.LastInsertId()
	return t, nil
}

func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	return s.queryTenants(ctx, `SELECT `+tenantCols+` FROM tenants ORDER BY id`)
}

func (s *Store) queryTenants(ctx context.Context, q string, args ...any) ([]Tenant, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Store) GetTenant(ctx context.Context, id int64) (*Tenant, error) {
	return scanTenant(s.DB.QueryRowContext(ctx, `SELECT `+tenantCols+` FROM tenants WHERE id = ?`, id))
}

type User struct {
	ID           int64  `json:"id"`
	TenantID     int64  `json:"tenant_id"`
	Email        string `json:"email"`
	Name         string `json:"name"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	MFASecretEnc string `json:"-"`
	MFAEnabled   bool   `json:"mfa_enabled"`
	FailedLogins int    `json:"-"`
	LockedUntil  int64  `json:"locked_until"`
	Disabled     bool   `json:"disabled"`
	CreatedAt    int64  `json:"created_at"`
	LastLogin    int64  `json:"last_login"`
}

const userCols = `id, tenant_id, email, name, password_hash, role, mfa_secret_enc, mfa_enabled, failed_logins, locked_until, disabled, created_at, last_login`

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	var u User
	var mfa, dis int
	err := sc.Scan(&u.ID, &u.TenantID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.MFASecretEnc, &mfa, &u.FailedLogins, &u.LockedUntil, &dis, &u.CreatedAt, &u.LastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	u.MFAEnabled, u.Disabled = mfa == 1, dis == 1
	return &u, err
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, u *User) error {
	u.CreatedAt = Now()
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	res, err := s.DB.ExecContext(ctx, `INSERT INTO users(tenant_id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		u.TenantID, u.Email, u.Name, u.PasswordHash, u.Role, u.CreatedAt)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

// UserByEmail is used only by login; it is intentionally not tenant-scoped
// because email is globally unique.
func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email = ?`, strings.ToLower(strings.TrimSpace(email))))
}

// UserByID loads a user by ID (session resolution).
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// TenantUser loads a user only if it belongs to tenantID.
func (s *Store) TenantUser(ctx context.Context, tenantID, id int64) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListUsers(ctx context.Context, tenantID int64) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE tenant_id = ? ORDER BY id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserRole(ctx context.Context, tenantID, id int64, role string, disabled bool) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE users SET role = ?, disabled = ? WHERE id = ? AND tenant_id = ?`, role, b2i(disabled), id, tenantID))
}

// SetPassword replaces the verified hash and revokes other sessions atomically.
func (s *Store) SetPassword(ctx context.Context, u *User, hash, keepSession string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, `UPDATE users SET password_hash=?,failed_logins=0,locked_until=0 WHERE id=? AND password_hash=?`, hash, u.ID, u.PasswordHash)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id_hash<>?`, u.ID, keepSession); err != nil {
		return err
	}
	// API tokens act as the user too; a password change after a compromise must cut them off as well.
	if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked=1 WHERE user_id=?`, u.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordLoginFailure counts a failed password or second-factor attempt. A lock that has already expired starts a
// fresh count, so one wrong attempt after a lockout does not lock the account again.
func (s *Store) RecordLoginFailure(ctx context.Context, id int64, lockUntil int64) (int, error) {
	now := Now()
	if _, err := s.DB.ExecContext(ctx, `UPDATE users SET
 failed_logins = CASE WHEN locked_until > 0 AND locked_until <= ? THEN 1 ELSE failed_logins + 1 END,
 locked_until = MAX(CASE WHEN locked_until > 0 AND locked_until <= ? THEN 0 ELSE locked_until END, ?)
 WHERE id = ?`, now, now, lockUntil, id); err != nil {
		return 0, err
	}
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT failed_logins FROM users WHERE id = ?`, id).Scan(&n)
	return n, err
}

func (s *Store) SetLock(ctx context.Context, id int64, until int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET locked_until = ? WHERE id = ?`, until, id)
	return err
}

// StageMFA stores an enrollment secret only while MFA is disabled.
func (s *Store) StageMFA(ctx context.Context, u *User, enc string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE users SET mfa_secret_enc=? WHERE id=? AND mfa_enabled=0 AND mfa_secret_enc=? AND password_hash=?`, enc, u.ID, u.MFASecretEnc, u.PasswordHash))
}

// SetMFA commits the verified enrollment state, recovery codes and session revocation together.
func (s *Store) SetMFA(ctx context.Context, u *User, enabled bool, hashes []string, keepSession string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	enc := ""
	if enabled {
		enc = u.MFASecretEnc
	}
	if err := affected(tx.ExecContext(ctx, `UPDATE users SET mfa_secret_enc=?,mfa_enabled=? WHERE id=? AND mfa_enabled=? AND mfa_secret_enc=? AND password_hash=?`, enc, b2i(enabled), u.ID, b2i(u.MFAEnabled), u.MFASecretEnc, u.PasswordHash)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id=?`, u.ID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)`, u.ID, h); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=? AND id_hash<>?`, u.ID, keepSession); err != nil {
		return err
	}
	return tx.Commit()
}

// RecoveryCodes returns unused code hashes with their row IDs.
func (s *Store) RecoveryCodes(ctx context.Context, userID int64) (map[int64]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at = 0`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var h string
		if err := rows.Scan(&id, &h); err != nil {
			return nil, err
		}
		out[id] = h
	}
	return out, rows.Err()
}

// UseRecoveryCode marks a code used; it fails if it was already used (race-safe).
func (s *Store) UseRecoveryCode(ctx context.Context, id int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at = 0`, Now(), id))
}

type Session struct {
	IDHash    string `json:"-"`
	UserID    int64  `json:"user_id"`
	CSRF      string `json:"-"`
	MFAOK     bool   `json:"mfa_ok"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	LastSeen  int64  `json:"last_seen"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	// ActiveTenant is the tenant chosen with an explicit switch (0 = the user's own).
	ActiveTenant int64 `json:"-"`
}

// CreateSession issues a session only for the credential state that was verified.
func (s *Store) CreateSession(ctx context.Context, u *User, x *Session) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,csrf,mfa_ok,created_at,expires_at,last_seen,ip,user_agent)
 SELECT ?,id,?,?,?,?,?,?,? FROM users WHERE id=? AND disabled=0 AND locked_until<=? AND password_hash=? AND mfa_enabled=? AND mfa_secret_enc=?`,
		x.IDHash, x.CSRF, b2i(x.MFAOK), x.CreatedAt, x.ExpiresAt, x.LastSeen, x.IP, x.UserAgent, u.ID, x.CreatedAt, u.PasswordHash, b2i(u.MFAEnabled), u.MFASecretEnc)); err != nil {
		return err
	}
	// A password alone does not clear failures when a second factor is still due: otherwise every correct password
	// would hand an attacker a fresh set of second-factor guesses.
	if x.MFAOK {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins=0,locked_until=0,last_login=? WHERE id=?`, x.CreatedAt, u.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ClearLoginFailures records a completed sign-in after the second factor.
func (s *Store) ClearLoginFailures(ctx context.Context, id int64, at int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET failed_logins=0,locked_until=0,last_login=? WHERE id=?`, at, id)
	return err
}

func (s *Store) GetSession(ctx context.Context, idHash string) (*Session, error) {
	var x Session
	var mfa int
	err := s.DB.QueryRowContext(ctx, `SELECT id_hash, user_id, csrf, mfa_ok, created_at, expires_at, last_seen, ip, user_agent, active_tenant_id FROM sessions WHERE id_hash = ?`, idHash).
		Scan(&x.IDHash, &x.UserID, &x.CSRF, &mfa, &x.CreatedAt, &x.ExpiresAt, &x.LastSeen, &x.IP, &x.UserAgent, &x.ActiveTenant)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	x.MFAOK = mfa == 1
	return &x, err
}

func (s *Store) TouchSession(ctx context.Context, idHash string, at, expires int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE sessions SET last_seen = ?, expires_at = ? WHERE id_hash = ?`, at, expires, idHash)
	return err
}

// ReserveMFAAttempt debits the pending session before verification. Concurrent requests
// and a server restart share the same persisted attempt budget.
func (s *Store) ReserveMFAAttempt(ctx context.Context, idHash string, limit int) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE sessions SET mfa_attempts=mfa_attempts+1 WHERE id_hash=? AND mfa_ok=0 AND mfa_attempts<? AND expires_at>?`, idHash, limit, Now()))
}

func (s *Store) MarkSessionMFA(ctx context.Context, idHash string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE sessions SET mfa_ok = 1 WHERE id_hash = ?`, idHash))
}

func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteUserSessions revokes every session of a user, except keep (may be "").
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64, keep string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id_hash != ?`, userID, keep)
	return err
}

func (s *Store) ListUserSessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id_hash, user_id, mfa_ok, created_at, expires_at, last_seen, ip, user_agent FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen DESC`, userID, Now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var x Session
		var mfa int
		if err := rows.Scan(&x.IDHash, &x.UserID, &mfa, &x.CreatedAt, &x.ExpiresAt, &x.LastSeen, &x.IP, &x.UserAgent); err != nil {
			return nil, err
		}
		x.MFAOK = mfa == 1
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, Now())
	return err
}

type APIToken struct {
	ID        int64    `json:"id"`
	TenantID  int64    `json:"tenant_id"`
	UserID    int64    `json:"user_id"`
	Name      string   `json:"name"`
	Prefix    string   `json:"prefix"`
	TokenHash string   `json:"-"`
	Scopes    []string `json:"scopes"`
	ExpiresAt int64    `json:"expires_at"`
	CreatedAt int64    `json:"created_at"`
	LastUsed  int64    `json:"last_used"`
	Revoked   bool     `json:"revoked"`
}

func (s *Store) CreateToken(ctx context.Context, t *APIToken) error {
	t.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO api_tokens(tenant_id, user_id, name, prefix, token_hash, scopes, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.TenantID, t.UserID, t.Name, t.Prefix, t.TokenHash, strings.Join(t.Scopes, " "), t.ExpiresAt, t.CreatedAt)
	if err != nil {
		return err
	}
	t.ID, _ = res.LastInsertId()
	return nil
}

// #nosec G101 -- a column list, not a credential
const tokenCols = `id, tenant_id, user_id, name, prefix, token_hash, scopes, expires_at, created_at, last_used, revoked`

func scanToken(sc interface{ Scan(...any) error }) (*APIToken, error) {
	var t APIToken
	var scopes string
	var rev int
	err := sc.Scan(&t.ID, &t.TenantID, &t.UserID, &t.Name, &t.Prefix, &t.TokenHash, &scopes, &t.ExpiresAt, &t.CreatedAt, &t.LastUsed, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	t.Scopes, t.Revoked = strings.Fields(scopes), rev == 1
	return &t, err
}

func (s *Store) TokenByHash(ctx context.Context, h string) (*APIToken, error) {
	return scanToken(s.DB.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE token_hash = ?`, h))
}

// TenantToken returns one token of a tenant.
func (s *Store) TenantToken(ctx context.Context, tenantID, id int64) (*APIToken, error) {
	return scanToken(s.DB.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) TouchToken(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE api_tokens SET last_used = ? WHERE id = ?`, Now(), id)
	return err
}

func (s *Store) ListTokens(ctx context.Context, tenantID int64) ([]APIToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE tenant_id = ? ORDER BY id DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Store) RevokeToken(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE api_tokens SET revoked = 1 WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

type AuditEntry struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	TS       int64  `json:"ts"`
	UserID   int64  `json:"user_id"`
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	IP       string `json:"ip"`
	Outcome  string `json:"outcome"`
}

func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	if e.TS == 0 {
		e.TS = Now()
	}
	if e.Outcome == "" {
		e.Outcome = "ok"
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO audit_log(tenant_id, ts, user_id, actor, action, target, ip, outcome) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TenantID, e.TS, e.UserID, e.Actor, e.Action, e.Target, e.IP, e.Outcome)
	return err
}

// ListAudit pages backwards from beforeID (0 = newest).
func (s *Store) ListAudit(ctx context.Context, tenantID, beforeID int64, limit int, action string) ([]AuditEntry, error) {
	if beforeID <= 0 {
		beforeID = 1 << 62
	}
	q := `SELECT id, tenant_id, ts, user_id, actor, action, target, ip, outcome FROM audit_log WHERE tenant_id = ? AND id < ?`
	args := []any{tenantID, beforeID}
	if action != "" {
		q += ` AND action LIKE ?`
		args = append(args, action+"%")
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TenantID, &e.TS, &e.UserID, &e.Actor, &e.Action, &e.Target, &e.IP, &e.Outcome); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ClaimTOTPStep records step as used. It fails when step is not newer than
// the last accepted one, which blocks replay of a code within its window.
func (s *Store) ClaimTOTPStep(ctx context.Context, userID, step int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, userID, step))
}

// UpdateUserName changes a user's display name.
func (s *Store) UpdateUserName(ctx context.Context, id int64, name string) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE users SET name = ? WHERE id = ?`, name, id))
}
