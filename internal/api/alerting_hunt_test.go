package api

import (
	"context"
	"strconv"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/stats"
)

// A disabled monitor is not checked any more, so its rule can never see it
// recover: disabling it must resolve its incidents, as deleting it does.
func TestDisablingMonitorResolvesItsIncidents(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.setup()
	spec := map[string]any{"name": "web", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000}
	code, b, _ := a.do("POST", "/api/v1/monitors", spec)
	must(t, code, 201, b)
	tenantID, id := int64(b["tenant_id"].(float64)), int64(b["id"].(float64))
	code, b, _ = a.do("POST", "/api/v1/rules", map[string]any{"name": "down", "monitor_id": id, "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"})
	must(t, code, 201, b)
	m, err := e.st.GetMonitor(ctx, tenantID, id)
	if err != nil {
		t.Fatal(err)
	}
	e.api.Alerts.Observe(ctx, alert.Observation{Monitor: *m, Window: []stats.Sample{{Lost: true}}})
	active, _ := e.st.ListIncidents(ctx, tenantID, "active", 10)
	if len(active) != 1 {
		t.Fatalf("want one incident, got %+v", active)
	}
	path := "/api/v1/monitors/" + strconv.FormatInt(id, 10)
	spec["name"] = "web renamed" // an edit that keeps the monitor enabled leaves the incident alone
	code, b, _ = a.do("PUT", path, spec)
	must(t, code, 200, b)
	if inc, _ := e.st.ListIncidents(ctx, tenantID, "active", 10); len(inc) != 1 {
		t.Fatalf("editing an enabled monitor resolved its incident: %+v", inc)
	}
	spec["enabled"] = false
	code, b, _ = a.do("PUT", path, spec)
	must(t, code, 200, b)
	if inc, _ := e.st.ListIncidents(ctx, tenantID, "active", 10); len(inc) != 0 {
		t.Fatalf("disabling a monitor left its incident active: %+v", inc)
	}
	ev, _ := e.st.IncidentEvents(ctx, tenantID, active[0].ID)
	if len(ev) == 0 || ev[len(ev)-1].Message != "Resolved: monitor disabled" {
		t.Fatalf("timeline: %+v", ev)
	}
}
