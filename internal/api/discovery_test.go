package api

import (
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
	"testing"
	"time"
)

func TestDiscoveryMergesMeasuredEvidenceWithinScope(t *testing.T) {
	e := newEnv(t)
	a := e.setup()
	other := createTenantUser(t, a, "Other discovery tenant", "discovery@example.test", store.RoleTenantAdmin)
	const path = "/api/v1/inventory/discovery"
	in := map[string]any{"cidr": "192.0.2.0/24"}
	if err := e.api.Scopes.Set(1, []string{"192.0.2.9/32"}); err != nil {
		t.Fatal(err)
	}
	code, b, _ := a.do("POST", "/api/v1/monitors", map[string]any{"name": "Controlled", "kind": "icmp", "target": "192.0.2.9", "interval_s": 60})
	must(t, code, 201, b)
	id := int64(b["id"].(float64))
	now := time.Now().UnixMilli()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.st.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO samples(monitor_id,ts,ok) VALUES(?,?,1)", id, now)
	exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed,measured_ms,snapshot)
 VALUES(1,'Agent','192.0.2.9',161,60,1,0,'bulk','2c','',?,'{"interfaces":[{"index":1,"observed_ms":1,"ip_addresses":["192.0.2.9","192.0.2.111"]}]}')`, now)
	code, b, _ = a.do("POST", path, in)
	must(t, code, 200, b)
	rows := b["items"].([]any)
	if len(rows) != 1 {
		t.Fatal(rows)
	}
	row := rows[0].(map[string]any)
	if row["address"] != "192.0.2.9" || len(row["sources"].([]any)) != 3 {
		t.Fatal(row)
	}
	exec("INSERT INTO samples(monitor_id,ts,ok) VALUES(?,?,0)", id, now+1)
	code, b, _ = a.do("POST", path, in)
	must(t, code, 200, b)
	if len(b["items"].([]any)[0].(map[string]any)["sources"].([]any)) != 2 {
		t.Fatal("stale ICMP success reused")
	}
	code, b, _ = other.do("POST", path, in)
	must(t, code, 200, b)
	if b["total"] != float64(0) {
		t.Fatal("tenant leak")
	}
	code, b, _ = a.do("POST", path, in, "X-CSRF-Token", "")
	must(t, code, 403, b)
}
