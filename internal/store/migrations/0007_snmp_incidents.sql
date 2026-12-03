ALTER TABLE incidents ADD COLUMN snmp_device_id INTEGER REFERENCES snmp_devices(id) ON DELETE SET NULL;
CREATE INDEX incidents_snmp_device ON incidents(tenant_id,snmp_device_id) WHERE snmp_device_id IS NOT NULL;
CREATE TRIGGER snmp_incident_tenant BEFORE INSERT ON incidents
WHEN NEW.snmp_device_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM snmp_devices WHERE tenant_id=NEW.tenant_id AND id=NEW.snmp_device_id)
BEGIN SELECT RAISE(ABORT,'SNMP device does not belong to tenant'); END;
