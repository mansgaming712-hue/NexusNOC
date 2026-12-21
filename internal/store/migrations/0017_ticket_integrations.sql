-- Ticket integrations (Jira, ServiceNow): per-tenant connection settings, the
-- ticket opened for each incident, and a delivery log of every call made.

CREATE TABLE ticket_integrations (
    id         INTEGER PRIMARY KEY,
    tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    kind       TEXT    NOT NULL CHECK (kind IN ('jira','servicenow')),
    enabled    INTEGER NOT NULL DEFAULT 1,
    -- Non-secret settings as JSON (base URL, project, mappings).
    settings   TEXT    NOT NULL DEFAULT '{}',
    -- Credentials sealed with AES-256-GCM, bound to "ticket-integration:<id>".
    secret_enc TEXT    NOT NULL DEFAULT '',
    -- 1: use the server's NEXUSNOC_JIRA_* / NEXUSNOC_SERVICENOW_* credentials.
    use_env    INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE TABLE ticket_links (
    id             INTEGER PRIMARY KEY,
    tenant_id      INTEGER NOT NULL,
    integration_id INTEGER NOT NULL,
    incident_id    INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    -- Correlation key derived from tenant, incident and fingerprint. It is
    -- written into the ticket (Jira label, ServiceNow correlation_id) so a
    -- retry finds the ticket it already created instead of opening another.
    correlation    TEXT    NOT NULL,
    external_key   TEXT    NOT NULL DEFAULT '',
    external_id    TEXT    NOT NULL DEFAULT '',
    url            TEXT    NOT NULL DEFAULT '',
    state          TEXT    NOT NULL CHECK (state IN ('pending','open','resolved','failed')),
    attempts       INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT    NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    FOREIGN KEY (tenant_id, integration_id) REFERENCES ticket_integrations(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, integration_id, incident_id)
);
CREATE INDEX ticket_links_incident ON ticket_links(tenant_id, incident_id);
CREATE INDEX ticket_links_state ON ticket_links(state, updated_at) WHERE state IN ('pending','failed','open');

-- A link may only point at an incident of its own tenant.
CREATE TRIGGER ticket_link_tenant BEFORE INSERT ON ticket_links
WHEN NOT EXISTS (SELECT 1 FROM incidents WHERE id = NEW.incident_id AND tenant_id = NEW.tenant_id)
BEGIN SELECT RAISE(ABORT, 'incident does not belong to tenant'); END;

CREATE TABLE ticket_deliveries (
    id             INTEGER PRIMARY KEY,
    tenant_id      INTEGER NOT NULL,
    integration_id INTEGER NOT NULL,
    incident_id    INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    ts             INTEGER NOT NULL,
    action         TEXT    NOT NULL CHECK (action IN ('create','comment','resolve','test')),
    status         TEXT    NOT NULL CHECK (status IN ('sent','failed','dropped','skipped','rate_limited')),
    attempts       INTEGER NOT NULL DEFAULT 0,
    external_key   TEXT    NOT NULL DEFAULT '',
    error          TEXT    NOT NULL DEFAULT '',
    FOREIGN KEY (tenant_id, integration_id) REFERENCES ticket_integrations(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ticket_deliveries_tenant ON ticket_deliveries(tenant_id, ts DESC);
CREATE INDEX ticket_deliveries_ts ON ticket_deliveries(ts);
