package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/routing"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

type evidenceProvider struct{ at time.Time }

func (p evidenceProvider) Lookup(_ context.Context, q routing.Query) (routing.Result, error) {
	if q.Resource != "193.0.0.0/21" || q.Kind != "events" {
		return routing.Result{}, routing.ErrInvalid
	}
	return routing.Result{Provider: "Archive fixture", Status: "available", Routes: []routing.Route{{At: p.at, Type: "withdrawal", Collector: "RRC00", Peer: "fixture-peer", Prefix: q.Resource}}}, nil
}

func TestReportSourceWindowAndIsolation(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	other := createTenantUser(t, owner, "Other evidence tenant", "other-evidence@example.test", store.RoleTenantAdmin)
	code, b, _ := owner.do("POST", "/api/v1/monitors", map[string]any{"name": "TCP check", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60})
	must(t, code, 201, b)
	monitor := int64(b["id"].(float64))
	from := time.Now().UTC().Add(-time.Hour).Truncate(time.Minute).UnixMilli()
	to := from + 1800000
	at := from + 1200000
	e.api.Routing = routing.New(evidenceProvider{time.UnixMilli(at)})
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := e.st.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("INSERT INTO rollups(monitor_id,bucket,sent,recv,p95_us) VALUES(?,?,?,?,?)", monitor, from, 10, 8, 1500)
	run("INSERT INTO incidents(tenant_id,monitor_id,fingerprint,title,severity,status,opened_at,resolved_at) VALUES(1,?,'isp-fixture','Recovered link','warning','resolved',?,?)", monitor, from-30000, from+10000)
	run("INSERT INTO snmp_devices(id,tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed) VALUES(17,1,'Fixture device','192.0.2.1',161,60,1,0,'bulk','2c','')")
	run("INSERT INTO snmp_interface_samples(tenant_id,device_id,if_index,observed_ms,sample) VALUES(1,17,2,?,?)", from+20000, fmt.Sprintf(`{"index":2,"observed_ms":%d,"in_utilization_pct":0}`, from+20000))
	base := fmt.Sprintf("/api/v1/reports/isp?monitor_id=%d&from=%d&to=%d", monitor, from, to)
	path := base + "&device_id=17&if_index=2&routing_prefix=193.0.0.0/21"
	code, b, _ = other.do("GET", path, nil)
	must(t, code, 404, b)
	code, b, _ = owner.do("GET", base+"&device_id=21&if_index=2", nil)
	must(t, code, 404, b)
	code, b, _ = owner.do("GET", base+"&device_id=17", nil)
	must(t, code, 400, b)
	code, b, _ = owner.do("GET", path, nil)
	must(t, code, 200, b)
	events := b["timeline"].([]any)
	if len(events) != 4 {
		t.Fatalf("unexpected events: %v", events)
	}
	for i, s := range []string{"2 of 10 checks failed", "Resolved: Recovered link", "Ingress 0.00%, egress unavailable", "withdrawal"} {
		raw, _ := json.Marshal(events[i])
		if !strings.Contains(string(raw), s) {
			t.Errorf("event %d: %s", i, raw)
		}
	}
}
