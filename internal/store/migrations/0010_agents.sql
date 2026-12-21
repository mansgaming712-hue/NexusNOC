-- Remote probe agents (docs/agent-deployment.md). Credentials are stored as
-- SHA-256 hashes only; the enrolment token is single-use and expires.
CREATE TABLE agents (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 site_id INTEGER REFERENCES sites(id) ON DELETE SET NULL,
 name TEXT NOT NULL,
 enroll_hash TEXT UNIQUE,
 enroll_expires INTEGER NOT NULL DEFAULT 0,
 cred_hash TEXT UNIQUE,
 created_at INTEGER NOT NULL,
 enrolled_at INTEGER NOT NULL DEFAULT 0,
 last_seen INTEGER NOT NULL DEFAULT 0,
 version TEXT NOT NULL DEFAULT '',
 revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX agents_tenant ON agents(tenant_id);
-- A check bound to an agent is never run by the server. Deleting the agent
-- row is refused while checks still point at it.
ALTER TABLE monitors ADD COLUMN agent_id INTEGER REFERENCES agents(id) ON DELETE RESTRICT;
CREATE INDEX monitors_agent ON monitors(agent_id);
