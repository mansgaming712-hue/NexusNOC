-- Scheduled active discovery rescans of authorized ranges (optional).

CREATE TABLE discovery_schedules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id      INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    cidr           TEXT NOT NULL,
    ports          TEXT NOT NULL DEFAULT '[]',
    interval_hours INTEGER NOT NULL DEFAULT 24,
    enabled        INTEGER NOT NULL DEFAULT 1,
    last_run_ms    INTEGER NOT NULL DEFAULT 0,
    next_run_ms    INTEGER NOT NULL DEFAULT 0,
    last_scan_id   INTEGER,
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    UNIQUE(tenant_id, cidr)
);

CREATE INDEX idx_discovery_schedules_due ON discovery_schedules(enabled, next_run_ms);
