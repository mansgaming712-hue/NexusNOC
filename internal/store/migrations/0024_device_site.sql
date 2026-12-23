-- Optional site grouping for enrolled SNMP devices (topology map).
ALTER TABLE snmp_devices ADD COLUMN site_id INTEGER REFERENCES sites(id) ON DELETE SET NULL;
CREATE INDEX idx_snmp_devices_site ON snmp_devices(tenant_id, site_id);
