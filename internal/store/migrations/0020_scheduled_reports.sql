-- Scheduled PDF SLA / ISP evidence reports (optional).

CREATE TABLE report_schedules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL, -- sla, isp
    cadence     TEXT NOT NULL, -- daily, weekly, monthly
    monitor_id  INTEGER REFERENCES monitors(id) ON DELETE SET NULL,
    mtr_id      INTEGER REFERENCES mtr_targets(id) ON DELETE SET NULL,
    range_days  INTEGER NOT NULL DEFAULT 7,
    email_enc   TEXT NOT NULL DEFAULT '',
    channel_id  INTEGER REFERENCES channels(id) ON DELETE SET NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_run_ms INTEGER NOT NULL DEFAULT 0,
    next_run_ms INTEGER NOT NULL DEFAULT 0,
    last_status TEXT NOT NULL DEFAULT '',
    last_error  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    UNIQUE(tenant_id, name)
);

CREATE INDEX idx_report_schedules_due ON report_schedules(enabled, next_run_ms);
CREATE INDEX idx_report_schedules_tenant ON report_schedules(tenant_id);
