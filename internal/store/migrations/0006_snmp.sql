CREATE TABLE snmp_devices (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 name TEXT NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL,
 interval_s INTEGER NOT NULL, timeout_s INTEGER NOT NULL, retries INTEGER NOT NULL, walk_mode TEXT NOT NULL,
 version TEXT NOT NULL, sealed TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
 state TEXT NOT NULL DEFAULT 'pending', failures INTEGER NOT NULL DEFAULT 0,
 attempted_ms INTEGER NOT NULL DEFAULT 0, measured_ms INTEGER NOT NULL DEFAULT 0, due_ms INTEGER NOT NULL DEFAULT 0,
 snapshot TEXT, UNIQUE(tenant_id,address,port), UNIQUE(tenant_id,id)
);
CREATE INDEX snmp_due ON snmp_devices(due_ms,id);
CREATE TABLE snmp_interface_samples (
 id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, device_id INTEGER NOT NULL, if_index INTEGER NOT NULL,
 observed_ms INTEGER NOT NULL, sample TEXT NOT NULL,
 FOREIGN KEY(tenant_id,device_id) REFERENCES snmp_devices(tenant_id,id) ON DELETE CASCADE
);
CREATE INDEX snmp_interface_series ON snmp_interface_samples(tenant_id,device_id,if_index,observed_ms DESC,id DESC);
CREATE INDEX snmp_device_retention ON snmp_interface_samples(tenant_id,device_id,id DESC);
CREATE INDEX snmp_sample_expiry ON snmp_interface_samples(observed_ms);
