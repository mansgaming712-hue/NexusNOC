-- Topology-based alert correlation.
-- correlation: '' standalone, 'root' has correlated children, 'child' attached to root_incident_id,
-- 'pending' held for up to the tenant's correlation window, 'released' held or correlated earlier and now notified on its own.
ALTER TABLE incidents ADD COLUMN correlation TEXT NOT NULL DEFAULT '' CHECK (correlation IN ('','root','child','pending','released'));
ALTER TABLE incidents ADD COLUMN root_incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL;
ALTER TABLE incidents ADD COLUMN root_node TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN root_cause TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN hold_until INTEGER NOT NULL DEFAULT 0;
-- 1 while the incident was opened without a notification because it was correlated.
ALTER TABLE incidents ADD COLUMN silent INTEGER NOT NULL DEFAULT 0;
-- Channels of an inferred root incident, which has no rule of its own.
ALTER TABLE incidents ADD COLUMN channel_ids TEXT NOT NULL DEFAULT '';
CREATE INDEX incidents_root ON incidents(tenant_id, root_incident_id) WHERE root_incident_id IS NOT NULL;
CREATE INDEX incidents_held ON incidents(hold_until) WHERE correlation = 'pending' AND status != 'resolved';
CREATE INDEX incidents_children_active ON incidents(id) WHERE correlation = 'child' AND status != 'resolved';
CREATE INDEX incidents_roots_active ON incidents(id) WHERE correlation = 'root' AND status != 'resolved';
CREATE INDEX incidents_monitor_active ON incidents(tenant_id, monitor_id) WHERE monitor_id IS NOT NULL AND status != 'resolved';

-- A root incident must belong to the same tenant and must not be the incident itself.
CREATE TRIGGER incident_root_tenant_insert BEFORE INSERT ON incidents
WHEN NEW.root_incident_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM incidents WHERE id = NEW.root_incident_id AND tenant_id = NEW.tenant_id)
BEGIN SELECT RAISE(ABORT, 'root incident does not belong to tenant'); END;
CREATE TRIGGER incident_root_tenant_update BEFORE UPDATE OF root_incident_id ON incidents
WHEN NEW.root_incident_id IS NOT NULL AND (NEW.root_incident_id = NEW.id OR NOT EXISTS(SELECT 1 FROM incidents WHERE id = NEW.root_incident_id AND tenant_id = NEW.tenant_id))
BEGIN SELECT RAISE(ABORT, 'root incident does not belong to tenant'); END;

CREATE TABLE correlation_settings (
  tenant_id    INTEGER PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  enabled      INTEGER NOT NULL,
  window_s     INTEGER NOT NULL CHECK (window_s BETWEEN 10 AND 3600),
  use_topology INTEGER NOT NULL,
  anchors      TEXT NOT NULL DEFAULT '',
  updated_at   INTEGER NOT NULL,
  updated_by   INTEGER NOT NULL DEFAULT 0
);
