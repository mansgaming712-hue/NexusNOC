-- Managed service providers: a tenant can be an MSP with child customer
-- tenants. The hierarchy is one level deep: an MSP has no parent and a
-- customer is never an MSP. The API checks every rule below first; the
-- triggers keep them true for any other writer too.
ALTER TABLE tenants ADD COLUMN parent_tenant_id INTEGER REFERENCES tenants(id) ON DELETE RESTRICT;
ALTER TABLE tenants ADD COLUMN is_msp INTEGER NOT NULL DEFAULT 0;
CREATE INDEX tenants_parent ON tenants(parent_tenant_id);

-- The tenant a browser session works in after an explicit switch (0 = the
-- user's own tenant). Re-checked on every request.
ALTER TABLE sessions ADD COLUMN active_tenant_id INTEGER NOT NULL DEFAULT 0;

CREATE TRIGGER tenants_hierarchy_insert BEFORE INSERT ON tenants
WHEN NEW.is_msp NOT IN (0, 1)
  OR (NEW.parent_tenant_id IS NOT NULL AND (NEW.is_msp != 0
    OR NOT EXISTS (SELECT 1 FROM tenants p WHERE p.id = NEW.parent_tenant_id AND p.is_msp = 1 AND p.parent_tenant_id IS NULL)))
BEGIN
  SELECT RAISE(ABORT, 'tenant hierarchy: a customer tenant needs an MSP parent and cannot itself be an MSP');
END;

CREATE TRIGGER tenants_hierarchy_update BEFORE UPDATE OF parent_tenant_id, is_msp ON tenants
WHEN NEW.is_msp NOT IN (0, 1)
  OR (NEW.parent_tenant_id IS NOT NULL AND (NEW.is_msp != 0 OR NEW.parent_tenant_id = NEW.id
    OR NOT EXISTS (SELECT 1 FROM tenants p WHERE p.id = NEW.parent_tenant_id AND p.is_msp = 1 AND p.parent_tenant_id IS NULL)
    OR EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = NEW.id AND u.role = 'super_admin')))
  OR (NEW.is_msp = 0 AND OLD.is_msp = 1 AND (
    EXISTS (SELECT 1 FROM tenants c WHERE c.parent_tenant_id = NEW.id)
    OR EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = NEW.id AND u.role IN ('msp_admin', 'msp_operator'))))
BEGIN
  SELECT RAISE(ABORT, 'tenant hierarchy: change refused');
END;

-- MSP roles exist only in MSP tenants; super admins never live in a customer
-- tenant, which an MSP could otherwise enter.
CREATE TRIGGER users_tenant_role_insert BEFORE INSERT ON users
WHEN (NEW.role IN ('msp_admin', 'msp_operator') AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = NEW.tenant_id AND t.is_msp = 1))
  OR (NEW.role = 'super_admin' AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = NEW.tenant_id AND t.parent_tenant_id IS NOT NULL))
BEGIN
  SELECT RAISE(ABORT, 'tenant hierarchy: role not allowed in this tenant');
END;

CREATE TRIGGER users_tenant_role_update BEFORE UPDATE OF role, tenant_id ON users
WHEN (NEW.role IN ('msp_admin', 'msp_operator') AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = NEW.tenant_id AND t.is_msp = 1))
  OR (NEW.role = 'super_admin' AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = NEW.tenant_id AND t.parent_tenant_id IS NOT NULL))
BEGIN
  SELECT RAISE(ABORT, 'tenant hierarchy: role not allowed in this tenant');
END;
