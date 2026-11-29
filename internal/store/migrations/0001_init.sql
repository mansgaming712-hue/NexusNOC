-- NexusNOC schema v1. Every tenant-owned table carries tenant_id and every
-- query filters on it.

CREATE TABLE tenants (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL,
  slug        TEXT NOT NULL UNIQUE,
  created_at  INTEGER NOT NULL
);

CREATE TABLE users (
  id             INTEGER PRIMARY KEY,
  tenant_id      INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email          TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name           TEXT NOT NULL,
  password_hash  TEXT NOT NULL,
  role           TEXT NOT NULL,
  mfa_secret_enc TEXT NOT NULL DEFAULT '',
  mfa_enabled    INTEGER NOT NULL DEFAULT 0,
  failed_logins  INTEGER NOT NULL DEFAULT 0,
  locked_until   INTEGER NOT NULL DEFAULT 0,
  disabled       INTEGER NOT NULL DEFAULT 0,
  created_at     INTEGER NOT NULL,
  last_login     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX users_tenant ON users(tenant_id);

CREATE TABLE recovery_codes (
  id        INTEGER PRIMARY KEY,
  user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sessions (
  id_hash    TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf       TEXT NOT NULL,
  mfa_ok     INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  ip         TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE api_tokens (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  prefix     TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes     TEXT NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used  INTEGER NOT NULL DEFAULT 0,
  revoked    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sites (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  location   TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX sites_tenant ON sites(tenant_id);

CREATE TABLE monitors (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  site_id    INTEGER REFERENCES sites(id) ON DELETE SET NULL,
  name       TEXT NOT NULL,
  kind       TEXT NOT NULL,
  target     TEXT NOT NULL,
  port       INTEGER NOT NULL DEFAULT 0,
  interval_s INTEGER NOT NULL,
  timeout_ms INTEGER NOT NULL,
  options    TEXT NOT NULL DEFAULT '{}',
  tags       TEXT NOT NULL DEFAULT '',
  enabled    INTEGER NOT NULL DEFAULT 1,
  demo       INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX monitors_tenant ON monitors(tenant_id);

-- Raw measurements. rtt_us is NULL when the attempt failed (never 0-filled).
CREATE TABLE samples (
  monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  ts         INTEGER NOT NULL,
  ok         INTEGER NOT NULL,
  rtt_us     INTEGER,
  error      TEXT NOT NULL DEFAULT '',
  detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX samples_monitor_ts ON samples(monitor_id, ts);
CREATE INDEX samples_ts ON samples(ts);

-- 5-minute aggregates kept longer than raw samples.
CREATE TABLE rollups (
  monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  bucket     INTEGER NOT NULL,
  sent       INTEGER NOT NULL,
  recv       INTEGER NOT NULL,
  min_us     INTEGER,
  max_us     INTEGER,
  avg_us     INTEGER,
  p95_us     INTEGER,
  PRIMARY KEY (monitor_id, bucket)
);

CREATE TABLE mtr_targets (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  target     TEXT NOT NULL,
  ipv6       INTEGER NOT NULL DEFAULT 0,
  interval_s INTEGER NOT NULL DEFAULT 2,
  max_hops   INTEGER NOT NULL DEFAULT 30,
  enabled    INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE INDEX mtr_targets_tenant ON mtr_targets(tenant_id);

CREATE TABLE mtr_snapshots (
  id        INTEGER PRIMARY KEY,
  target_id INTEGER NOT NULL REFERENCES mtr_targets(id) ON DELETE CASCADE,
  ts        INTEGER NOT NULL,
  data      TEXT NOT NULL
);
CREATE INDEX mtr_snapshots_target_ts ON mtr_snapshots(target_id, ts);

CREATE TABLE route_changes (
  id        INTEGER PRIMARY KEY,
  target_id INTEGER NOT NULL REFERENCES mtr_targets(id) ON DELETE CASCADE,
  ts        INTEGER NOT NULL,
  ttl       INTEGER NOT NULL,
  before    TEXT NOT NULL,
  after     TEXT NOT NULL,
  reason    TEXT NOT NULL
);
CREATE INDEX route_changes_target ON route_changes(target_id, ts);

CREATE TABLE channels (
  id         INTEGER PRIMARY KEY,
  tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  kind       TEXT NOT NULL,
  config_enc TEXT NOT NULL,
  enabled    INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE alert_rules (
  id          INTEGER PRIMARY KEY,
  tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  monitor_id  INTEGER REFERENCES monitors(id) ON DELETE CASCADE, -- NULL = every monitor of the tenant
  metric      TEXT NOT NULL,
  op          TEXT NOT NULL,
  threshold   REAL NOT NULL,
  window      INTEGER NOT NULL,   -- samples evaluated
  for_count   INTEGER NOT NULL,   -- consecutive breaching evaluations before firing
  severity    TEXT NOT NULL,
  cooldown_s  INTEGER NOT NULL DEFAULT 300,
  channel_ids TEXT NOT NULL DEFAULT '',
  enabled     INTEGER NOT NULL DEFAULT 1,
  created_at  INTEGER NOT NULL
);
CREATE INDEX alert_rules_tenant ON alert_rules(tenant_id);

CREATE TABLE incidents (
  id          INTEGER PRIMARY KEY,
  tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  rule_id     INTEGER REFERENCES alert_rules(id) ON DELETE SET NULL,
  monitor_id  INTEGER REFERENCES monitors(id) ON DELETE SET NULL,
  fingerprint TEXT NOT NULL,
  title       TEXT NOT NULL,
  severity    TEXT NOT NULL,
  status      TEXT NOT NULL,
  opened_at   INTEGER NOT NULL,
  acked_at    INTEGER NOT NULL DEFAULT 0,
  acked_by    INTEGER NOT NULL DEFAULT 0,
  assigned_to INTEGER NOT NULL DEFAULT 0,
  resolved_at INTEGER NOT NULL DEFAULT 0,
  last_value  REAL
);
CREATE INDEX incidents_tenant_status ON incidents(tenant_id, status);
CREATE UNIQUE INDEX incidents_open_fp ON incidents(fingerprint) WHERE status != 'resolved';

CREATE TABLE incident_events (
  id          INTEGER PRIMARY KEY,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  ts          INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  actor       TEXT NOT NULL,
  message     TEXT NOT NULL
);
CREATE INDEX incident_events_incident ON incident_events(incident_id, ts);

CREATE TABLE maintenance_windows (
  id          INTEGER PRIMARY KEY,
  tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  starts_at   INTEGER NOT NULL,
  ends_at     INTEGER NOT NULL,
  monitor_ids TEXT NOT NULL DEFAULT '', -- empty = all monitors of the tenant
  created_by  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX maintenance_tenant ON maintenance_windows(tenant_id, ends_at);

CREATE TABLE deliveries (
  id          INTEGER PRIMARY KEY,
  tenant_id   INTEGER NOT NULL,
  channel_id  INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
  ts          INTEGER NOT NULL,
  event       TEXT NOT NULL,
  status      TEXT NOT NULL,
  attempts    INTEGER NOT NULL,
  error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX deliveries_tenant ON deliveries(tenant_id, ts);

CREATE TABLE audit_log (
  id        INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL,
  ts        INTEGER NOT NULL,
  user_id   INTEGER NOT NULL DEFAULT 0,
  actor     TEXT NOT NULL,
  action    TEXT NOT NULL,
  target    TEXT NOT NULL DEFAULT '',
  ip        TEXT NOT NULL DEFAULT '',
  outcome   TEXT NOT NULL DEFAULT 'ok'
);
CREATE INDEX audit_tenant_ts ON audit_log(tenant_id, ts);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
