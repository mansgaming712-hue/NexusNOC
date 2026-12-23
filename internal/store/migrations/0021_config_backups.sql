-- Network device configuration backups (SSH read-only, AES-256-GCM encrypted).

CREATE TABLE device_backup_targets (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id       INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id       INTEGER NOT NULL REFERENCES snmp_devices(id) ON DELETE CASCADE,
    ssh_port        INTEGER NOT NULL DEFAULT 22,
    command         TEXT NOT NULL DEFAULT 'show running-config',
    interval_hours  INTEGER NOT NULL DEFAULT 24,
    cred_enc        TEXT NOT NULL DEFAULT '',
    host_key_fp     TEXT NOT NULL DEFAULT '',
    alert_on_change INTEGER NOT NULL DEFAULT 1,
    channel_ids     TEXT NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    last_run_ms     INTEGER NOT NULL DEFAULT 0,
    next_run_ms     INTEGER NOT NULL DEFAULT 0,
    last_status     TEXT NOT NULL DEFAULT '',
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    UNIQUE(tenant_id, device_id)
);

CREATE INDEX idx_cfgbackup_targets_due ON device_backup_targets(enabled, next_run_ms);
CREATE INDEX idx_cfgbackup_targets_tenant ON device_backup_targets(tenant_id);

CREATE TABLE device_config_snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    target_id   INTEGER NOT NULL REFERENCES device_backup_targets(id) ON DELETE CASCADE,
    device_id   INTEGER NOT NULL REFERENCES snmp_devices(id) ON DELETE CASCADE,
    sha256      TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL,
    config_enc  TEXT NOT NULL,
    changed     INTEGER NOT NULL DEFAULT 0,
    captured_ms INTEGER NOT NULL
);

CREATE INDEX idx_cfgbackup_snaps_target ON device_config_snapshots(tenant_id, target_id, captured_ms DESC, id DESC);
