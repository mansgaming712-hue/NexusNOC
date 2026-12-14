-- Active discovery scans: opt-in sweeps of an authorized CIDR.
CREATE TABLE discovery_scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id   INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    cidr        TEXT    NOT NULL,
    ports       TEXT    NOT NULL DEFAULT '[]',
    status      TEXT    NOT NULL,
    total       INTEGER NOT NULL DEFAULT 0,
    probed      INTEGER NOT NULL DEFAULT 0,
    skipped     INTEGER NOT NULL DEFAULT 0,
    found       INTEGER NOT NULL DEFAULT 0,
    created_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    started_ms  INTEGER NOT NULL,
    finished_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX discovery_scans_tenant ON discovery_scans(tenant_id, id);

CREATE TABLE discovery_hits (
    scan_id     INTEGER NOT NULL REFERENCES discovery_scans(id) ON DELETE CASCADE,
    address     TEXT    NOT NULL,
    icmp_rtt_us INTEGER,
    open_ports  TEXT    NOT NULL DEFAULT '[]',
    refused     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scan_id, address)
);
