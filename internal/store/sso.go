package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// SSOGroupRole maps an identity-provider group to a NocTower role.
type SSOGroupRole struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

// SSOConfig is a tenant's single sign-on configuration as stored. Sealed
// fields (*Enc) hold ciphertext from internal/secret and never leave the
// server.
type SSOConfig struct {
	TenantID int64

	SAMLEnabled     bool
	SAMLIdPEntityID string
	SAMLIdPSSOURL   string
	SAMLIdPCerts    string // PEM, one or more certificates
	SAMLEmailAttr   string
	SAMLNameAttr    string
	SAMLGroupsAttr  string
	SAMLSPKeyEnc    string
	SAMLSPCert      string // PEM

	LDAPEnabled        bool
	LDAPURL            string
	LDAPStartTLS       bool
	LDAPAllowPlaintext bool
	LDAPCACert         string // PEM, optional
	LDAPBindDN         string
	LDAPBindPassEnc    string
	LDAPBaseDN         string
	LDAPUserFilter     string
	LDAPEmailAttr      string
	LDAPNameAttr       string
	LDAPGroupAttr      string

	GroupRoles  []SSOGroupRole
	DefaultRole string
	JIT         bool
	SSORequired bool
	// MaxRole is the role of the administrator who saved the configuration;
	// sign-ins through it never reach an account or grant a role above it.
	MaxRole   string
	UpdatedAt int64
	UpdatedBy int64

	// Domains routes "Sign in with SSO" by email domain (from sso_domains).
	Domains []string
}

const ssoCols = `tenant_id, saml_enabled, saml_idp_entity_id, saml_idp_sso_url, saml_idp_certs, saml_email_attr, saml_name_attr,
 saml_groups_attr, saml_sp_key_enc, saml_sp_cert, ldap_enabled, ldap_url, ldap_start_tls, ldap_allow_plaintext, ldap_ca_cert,
 ldap_bind_dn, ldap_bind_password_enc, ldap_base_dn, ldap_user_filter, ldap_email_attr, ldap_name_attr, ldap_group_attr,
 group_roles, default_role, jit, sso_required, max_role, updated_at, updated_by`

// SSOConfig loads a tenant's configuration; ErrNotFound when it has none.
func (s *Store) SSOConfig(ctx context.Context, tenantID int64) (*SSOConfig, error) {
	var c SSOConfig
	var saml, ldap, stls, plain, jit, req int
	var roles string
	err := s.DB.QueryRowContext(ctx, `SELECT `+ssoCols+` FROM sso_configs WHERE tenant_id = ?`, tenantID).Scan(
		&c.TenantID, &saml, &c.SAMLIdPEntityID, &c.SAMLIdPSSOURL, &c.SAMLIdPCerts, &c.SAMLEmailAttr, &c.SAMLNameAttr,
		&c.SAMLGroupsAttr, &c.SAMLSPKeyEnc, &c.SAMLSPCert, &ldap, &c.LDAPURL, &stls, &plain, &c.LDAPCACert,
		&c.LDAPBindDN, &c.LDAPBindPassEnc, &c.LDAPBaseDN, &c.LDAPUserFilter, &c.LDAPEmailAttr, &c.LDAPNameAttr, &c.LDAPGroupAttr,
		&roles, &c.DefaultRole, &jit, &req, &c.MaxRole, &c.UpdatedAt, &c.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.SAMLEnabled, c.LDAPEnabled, c.LDAPStartTLS, c.LDAPAllowPlaintext, c.JIT, c.SSORequired = saml == 1, ldap == 1, stls == 1, plain == 1, jit == 1, req == 1
	c.GroupRoles = []SSOGroupRole{}
	if roles != "" {
		if err := json.Unmarshal([]byte(roles), &c.GroupRoles); err != nil {
			return nil, err
		}
	}
	c.Domains, err = s.ssoDomains(ctx, tenantID)
	return &c, err
}

func (s *Store) ssoDomains(ctx context.Context, tenantID int64) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT domain FROM sso_domains WHERE tenant_id = ? ORDER BY domain`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ErrDomainTaken is returned when an email domain already routes to another tenant.
var ErrDomainTaken = errors.New("email domain is already used by another organization")

// SaveSSOConfig inserts or replaces a tenant's configuration and its email
// domains in one transaction.
func (s *Store) SaveSSOConfig(ctx context.Context, c *SSOConfig) error {
	roles, err := json.Marshal(c.GroupRoles)
	if err != nil {
		return err
	}
	if c.GroupRoles == nil {
		roles = []byte("[]")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO sso_configs(`+ssoCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(tenant_id) DO UPDATE SET saml_enabled=excluded.saml_enabled, saml_idp_entity_id=excluded.saml_idp_entity_id,
 saml_idp_sso_url=excluded.saml_idp_sso_url, saml_idp_certs=excluded.saml_idp_certs, saml_email_attr=excluded.saml_email_attr,
 saml_name_attr=excluded.saml_name_attr, saml_groups_attr=excluded.saml_groups_attr, saml_sp_key_enc=excluded.saml_sp_key_enc,
 saml_sp_cert=excluded.saml_sp_cert, ldap_enabled=excluded.ldap_enabled, ldap_url=excluded.ldap_url,
 ldap_start_tls=excluded.ldap_start_tls, ldap_allow_plaintext=excluded.ldap_allow_plaintext, ldap_ca_cert=excluded.ldap_ca_cert,
 ldap_bind_dn=excluded.ldap_bind_dn, ldap_bind_password_enc=excluded.ldap_bind_password_enc, ldap_base_dn=excluded.ldap_base_dn,
 ldap_user_filter=excluded.ldap_user_filter, ldap_email_attr=excluded.ldap_email_attr, ldap_name_attr=excluded.ldap_name_attr,
 ldap_group_attr=excluded.ldap_group_attr, group_roles=excluded.group_roles, default_role=excluded.default_role, jit=excluded.jit,
 sso_required=excluded.sso_required, max_role=excluded.max_role, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		c.TenantID, b2i(c.SAMLEnabled), c.SAMLIdPEntityID, c.SAMLIdPSSOURL, c.SAMLIdPCerts, c.SAMLEmailAttr, c.SAMLNameAttr,
		c.SAMLGroupsAttr, c.SAMLSPKeyEnc, c.SAMLSPCert, b2i(c.LDAPEnabled), c.LDAPURL, b2i(c.LDAPStartTLS), b2i(c.LDAPAllowPlaintext), c.LDAPCACert,
		c.LDAPBindDN, c.LDAPBindPassEnc, c.LDAPBaseDN, c.LDAPUserFilter, c.LDAPEmailAttr, c.LDAPNameAttr, c.LDAPGroupAttr,
		string(roles), c.DefaultRole, b2i(c.JIT), b2i(c.SSORequired), c.MaxRole, c.UpdatedAt, c.UpdatedBy); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sso_domains WHERE tenant_id = ?`, c.TenantID); err != nil {
		return err
	}
	for _, d := range c.Domains {
		var owner int64
		err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM sso_domains WHERE domain = ?`, d).Scan(&owner)
		if err == nil {
			return ErrDomainTaken
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sso_domains(domain, tenant_id) VALUES (?, ?)`, strings.ToLower(d), c.TenantID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteSSOConfig removes a tenant's configuration, its domains and its replay records.
func (s *Store) DeleteSSOConfig(ctx context.Context, tenantID int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := affected(tx.ExecContext(ctx, `DELETE FROM sso_configs WHERE tenant_id = ?`, tenantID)); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM sso_domains WHERE tenant_id = ?`, `DELETE FROM sso_saml_replay WHERE tenant_id = ?`} {
		if _, err := tx.ExecContext(ctx, q, tenantID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SSOTenantByDomain finds the tenant an email domain routes to.
func (s *Store) SSOTenantByDomain(ctx context.Context, domain string) (int64, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `SELECT tenant_id FROM sso_domains WHERE domain = ?`, strings.ToLower(strings.TrimSpace(domain))).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// TenantBySlug finds a tenant by its slug.
func (s *Store) TenantBySlug(ctx context.Context, slug string) (*Tenant, error) {
	var id int64
	err := s.DB.QueryRowContext(ctx, `SELECT id FROM tenants WHERE slug = ?`, strings.ToLower(strings.TrimSpace(slug))).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return s.GetTenant(ctx, id)
}

// SSORequired reports whether a tenant has disabled local password sign-in.
func (s *Store) SSORequired(ctx context.Context, tenantID int64) (bool, error) {
	var req int
	err := s.DB.QueryRowContext(ctx, `SELECT sso_required FROM sso_configs WHERE tenant_id = ? AND (saml_enabled = 1 OR ldap_enabled = 1)`, tenantID).Scan(&req)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return req == 1, err
}

// ConsumeSAMLAssertion records an assertion ID for a tenant until expiresAt.
// It returns ErrReplayed when the ID is already recorded and unexpired.
func (s *Store) ConsumeSAMLAssertion(ctx context.Context, tenantID int64, id string, expiresAt int64) error {
	now := Now()
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sso_saml_replay WHERE expires_at < ?`, now); err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO sso_saml_replay(tenant_id, assertion_id, expires_at) VALUES (?, ?, ?)`, tenantID, id, expiresAt)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrReplayed
	}
	return nil
}

// ErrReplayed is returned for an assertion ID that was already accepted.
var ErrReplayed = errors.New("assertion already used")

// UserAuthSource returns where an account comes from ('local', 'saml' or 'ldap') and its IdP subject.
func (s *Store) UserAuthSource(ctx context.Context, tenantID, userID int64) (source, subject string, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT auth_source, sso_subject FROM users WHERE id = ? AND tenant_id = ?`, userID, tenantID).Scan(&source, &subject)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return source, subject, err
}

// UserAuthSources maps every user of a tenant to its auth source.
func (s *Store) UserAuthSources(ctx context.Context, tenantID int64) (map[int64]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, auth_source FROM users WHERE tenant_id = ?`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var src string
		if err := rows.Scan(&id, &src); err != nil {
			return nil, err
		}
		out[id] = src
	}
	return out, rows.Err()
}

// ProvisionSSOUser creates a user that signs in only through the tenant's
// identity provider. Its password hash is empty, which no password verifies.
func (s *Store) ProvisionSSOUser(ctx context.Context, u *User, source, subject string) error {
	u.CreatedAt = Now()
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	u.PasswordHash = ""
	res, err := s.DB.ExecContext(ctx, `INSERT INTO users(tenant_id, email, name, password_hash, role, created_at, auth_source, sso_subject) VALUES (?, ?, ?, '', ?, ?, ?, ?)`,
		u.TenantID, u.Email, u.Name, u.Role, u.CreatedAt, source, subject)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	return nil
}

// LinkSSOUser records the identity provider and subject of an existing user
// and, when role is not empty, sets the role the provider's groups map to.
// Changing the role revokes the user's sessions so the new rights apply at once.
func (s *Store) LinkSSOUser(ctx context.Context, tenantID, userID int64, source, subject, role string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	if err := tx.QueryRowContext(ctx, `SELECT role FROM users WHERE id = ? AND tenant_id = ?`, userID, tenantID).Scan(&old); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if role == "" {
		role = old
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET auth_source = ?, sso_subject = ?, role = ? WHERE id = ? AND tenant_id = ?`, source, subject, role, userID, tenantID); err != nil {
		return err
	}
	if role != old {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
