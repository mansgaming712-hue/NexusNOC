-- Syslog messages and SNMP traps received from enrolled SNMP devices.
CREATE TABLE device_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL,
    ts_ms     INTEGER NOT NULL,
    kind      TEXT    NOT NULL CHECK (kind IN ('syslog','trap')),
    severity  INTEGER NOT NULL,
    facility  INTEGER NOT NULL DEFAULT -1,
    source    TEXT    NOT NULL,
    message   TEXT    NOT NULL,
    detail    TEXT    NOT NULL DEFAULT '[]',
    FOREIGN KEY (tenant_id, device_id) REFERENCES snmp_devices(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX device_events_tenant ON device_events(tenant_id, id DESC);
CREATE INDEX device_events_device ON device_events(tenant_id, device_id, id DESC);
CREATE INDEX device_events_ts ON device_events(ts_ms);
