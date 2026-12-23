-- Capacity forecasting health history (CPU, memory, disk) and threshold alert rules.

CREATE TABLE snmp_health_samples (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   INTEGER NOT NULL,
    device_id   INTEGER NOT NULL,
    metric_kind TEXT NOT NULL, -- cpu, memory, disk
    resource    TEXT NOT NULL DEFAULT '',
    observed_ms INTEGER NOT NULL,
    pct         REAL NOT NULL,
    FOREIGN KEY(tenant_id, device_id) REFERENCES snmp_devices(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_snmp_health_series ON snmp_health_samples(tenant_id, device_id, metric_kind, resource, observed_ms DESC);
CREATE INDEX idx_snmp_health_expiry ON snmp_health_samples(observed_ms);

CREATE TABLE capacity_alert_rules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id      INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    device_id      INTEGER REFERENCES snmp_devices(id) ON DELETE SET NULL,
    metric_kind    TEXT NOT NULL DEFAULT 'any', -- any, interface, cpu, memory, disk
    threshold_pct  REAL NOT NULL DEFAULT 80,
    horizon_days   INTEGER NOT NULL DEFAULT 30,
    alert_severity TEXT NOT NULL DEFAULT 'warning',
    cooldown_s     INTEGER NOT NULL DEFAULT 3600,
    channel_ids    TEXT NOT NULL DEFAULT '',
    enabled        INTEGER NOT NULL DEFAULT 1,
    created_at     INTEGER NOT NULL,
    UNIQUE(tenant_id, name)
);

CREATE INDEX idx_capacity_rules_tenant ON capacity_alert_rules(tenant_id, enabled);
