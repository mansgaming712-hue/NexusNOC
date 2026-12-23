-- Alert rules on syslog messages and SNMP traps (optional).

CREATE TABLE devlog_alert_rules (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id            INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                 TEXT NOT NULL,
    kind                 TEXT NOT NULL DEFAULT 'any', -- any, syslog, trap
    max_severity         INTEGER NOT NULL DEFAULT 4,  -- 0=emerg .. 7=debug
    device_id            INTEGER REFERENCES snmp_devices(id) ON DELETE SET NULL,
    host_pattern         TEXT NOT NULL DEFAULT '',
    message_regex        TEXT NOT NULL DEFAULT '',
    alert_severity       TEXT NOT NULL DEFAULT 'warning',
    cooldown_s           INTEGER NOT NULL DEFAULT 300,
    channel_ids          TEXT NOT NULL DEFAULT '',
    escalation_policy_id INTEGER REFERENCES escalation_policies(id) ON DELETE SET NULL,
    enabled              INTEGER NOT NULL DEFAULT 1,
    created_at           INTEGER NOT NULL,
    UNIQUE(tenant_id, name)
);

CREATE INDEX idx_devlog_alert_rules_tenant ON devlog_alert_rules(tenant_id, enabled);
