-- Escalation policies and on-call schedules (optional, off by default).

CREATE TABLE oncall_schedules (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id      INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    timezone       TEXT NOT NULL DEFAULT 'UTC',
    rotation_kind  TEXT NOT NULL DEFAULT 'weekly',
    rotation_hours INTEGER NOT NULL DEFAULT 168,
    handoff_ms     INTEGER NOT NULL,
    members_json   TEXT NOT NULL DEFAULT '[]',
    created_at     INTEGER NOT NULL,
    UNIQUE(tenant_id, name)
);

CREATE TABLE oncall_overrides (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    schedule_id INTEGER NOT NULL REFERENCES oncall_schedules(id) ON DELETE CASCADE,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    channel_id  INTEGER REFERENCES channels(id) ON DELETE SET NULL,
    label       TEXT NOT NULL DEFAULT '',
    contact_enc TEXT NOT NULL DEFAULT '',
    start_ms    INTEGER NOT NULL,
    end_ms      INTEGER NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE INDEX idx_oncall_overrides_sched ON oncall_overrides(schedule_id, start_ms, end_ms);
CREATE INDEX idx_oncall_overrides_tenant ON oncall_overrides(tenant_id);

CREATE TABLE escalation_policies (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id    INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    repeat_count INTEGER NOT NULL DEFAULT 0,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   INTEGER NOT NULL,
    UNIQUE(tenant_id, name)
);

CREATE TABLE escalation_steps (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id   INTEGER NOT NULL REFERENCES escalation_policies(id) ON DELETE CASCADE,
    step_order  INTEGER NOT NULL,
    delay_min   INTEGER NOT NULL,
    target_kind TEXT NOT NULL,
    target_id   INTEGER NOT NULL,
    contact_enc TEXT NOT NULL DEFAULT '',
    UNIQUE(policy_id, step_order)
);

CREATE TABLE incident_escalations (
    incident_id  INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
    tenant_id    INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    policy_id    INTEGER NOT NULL REFERENCES escalation_policies(id) ON DELETE CASCADE,
    current_step INTEGER NOT NULL DEFAULT 0,
    repeat_num   INTEGER NOT NULL DEFAULT 0,
    next_at_ms   INTEGER NOT NULL,
    stopped      INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_incident_escalations_due ON incident_escalations(stopped, next_at_ms);

ALTER TABLE alert_rules ADD COLUMN escalation_policy_id INTEGER REFERENCES escalation_policies(id) ON DELETE SET NULL;
