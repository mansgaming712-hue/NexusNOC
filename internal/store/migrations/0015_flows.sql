-- NetFlow, IPFIX and sFlow exporters enrolled per tenant, and the per-minute
-- flow buckets collected from them.
CREATE TABLE flow_exporters (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id     INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name          TEXT    NOT NULL,
    address       TEXT    NOT NULL,
    sampling_rate INTEGER NOT NULL DEFAULT 0 CHECK (sampling_rate BETWEEN 0 AND 16777216),
    created_ms    INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (tenant_id, address),
    UNIQUE (tenant_id, id)
);

-- One row per minute and key among the minute's top N by bytes; rows with
-- other=1 hold the rest per exporter and interface pair, with no addresses.
CREATE TABLE flow_minutes (
    id          INTEGER PRIMARY KEY,
    tenant_id   INTEGER NOT NULL,
    exporter_id INTEGER NOT NULL,
    ts_ms       INTEGER NOT NULL,
    other       INTEGER NOT NULL DEFAULT 0 CHECK (other IN (0, 1)),
    src         TEXT    NOT NULL DEFAULT '',
    dst         TEXT    NOT NULL DEFAULT '',
    proto       INTEGER NOT NULL DEFAULT 0,
    src_port    INTEGER NOT NULL DEFAULT 0,
    dst_port    INTEGER NOT NULL DEFAULT 0,
    in_if       INTEGER NOT NULL DEFAULT 0,
    out_if      INTEGER NOT NULL DEFAULT 0,
    bytes       INTEGER NOT NULL,
    packets     INTEGER NOT NULL,
    flows       INTEGER NOT NULL,
    FOREIGN KEY (tenant_id, exporter_id) REFERENCES flow_exporters(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX flow_minutes_tenant_ts ON flow_minutes(tenant_id, ts_ms);
CREATE INDEX flow_minutes_exporter_ts ON flow_minutes(tenant_id, exporter_id, ts_ms);
CREATE INDEX flow_minutes_ts ON flow_minutes(ts_ms);
