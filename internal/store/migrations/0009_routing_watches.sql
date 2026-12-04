CREATE TABLE routing_watches (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 prefix TEXT NOT NULL, kind TEXT NOT NULL, collector INTEGER NOT NULL, expected_asn INTEGER NOT NULL,
 due_ms INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending',
 attempted_ms INTEGER NOT NULL DEFAULT 0, observed_ms INTEGER NOT NULL DEFAULT 0,
 evidence TEXT NOT NULL DEFAULT '{}',
 UNIQUE(tenant_id,prefix,kind,collector,expected_asn)
);
CREATE INDEX routing_watches_due ON routing_watches(due_ms,id);
