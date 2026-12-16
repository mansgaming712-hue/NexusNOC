-- Enterprise single sign-on: one SAML and/or LDAP configuration per tenant.
-- Secrets (the LDAP service password and the SAML service-provider key) are
-- sealed with internal/secret, bound to the tenant as additional data.
CREATE TABLE sso_configs (
  tenant_id              INTEGER PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  saml_enabled           INTEGER NOT NULL DEFAULT 0,
  saml_idp_entity_id     TEXT NOT NULL DEFAULT '',
  saml_idp_sso_url       TEXT NOT NULL DEFAULT '',
  saml_idp_certs         TEXT NOT NULL DEFAULT '',
  saml_email_attr        TEXT NOT NULL DEFAULT '',
  saml_name_attr         TEXT NOT NULL DEFAULT '',
  saml_groups_attr       TEXT NOT NULL DEFAULT '',
  saml_sp_key_enc        TEXT NOT NULL DEFAULT '',
  saml_sp_cert           TEXT NOT NULL DEFAULT '',
  ldap_enabled           INTEGER NOT NULL DEFAULT 0,
  ldap_url               TEXT NOT NULL DEFAULT '',
  ldap_start_tls         INTEGER NOT NULL DEFAULT 0,
  ldap_allow_plaintext   INTEGER NOT NULL DEFAULT 0,
  ldap_ca_cert           TEXT NOT NULL DEFAULT '',
  ldap_bind_dn           TEXT NOT NULL DEFAULT '',
  ldap_bind_password_enc TEXT NOT NULL DEFAULT '',
  ldap_base_dn           TEXT NOT NULL DEFAULT '',
  ldap_user_filter       TEXT NOT NULL DEFAULT '',
  ldap_email_attr        TEXT NOT NULL DEFAULT '',
  ldap_name_attr         TEXT NOT NULL DEFAULT '',
  ldap_group_attr        TEXT NOT NULL DEFAULT '',
  group_roles            TEXT NOT NULL DEFAULT '[]',
  default_role           TEXT NOT NULL DEFAULT '',
  jit                    INTEGER NOT NULL DEFAULT 1,
  sso_required           INTEGER NOT NULL DEFAULT 0,
  -- Role of the administrator who saved the configuration: no sign-in through
  -- it may reach an account, or grant a role, above this.
  max_role               TEXT NOT NULL DEFAULT '',
  updated_at             INTEGER NOT NULL DEFAULT 0,
  updated_by             INTEGER NOT NULL DEFAULT 0
);

-- Email domains that route "Sign in with SSO" to a tenant. A domain belongs to
-- at most one tenant.
CREATE TABLE sso_domains (
  domain    TEXT PRIMARY KEY COLLATE NOCASE,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE INDEX sso_domains_tenant ON sso_domains(tenant_id);

-- IDs of accepted SAML assertions, kept until the assertion expires, so a
-- captured response cannot be posted a second time.
CREATE TABLE sso_saml_replay (
  tenant_id    INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  assertion_id TEXT NOT NULL,
  expires_at   INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, assertion_id)
);
CREATE INDEX sso_saml_replay_expiry ON sso_saml_replay(expires_at);

-- Where an account comes from: 'local' (password), 'saml' or 'ldap', and the
-- identity provider's subject for it.
ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local';
ALTER TABLE users ADD COLUMN sso_subject TEXT NOT NULL DEFAULT '';
