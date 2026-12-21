package api

import (
	"context"
	"strconv"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/stats"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// An incident whose monitor or rule is deleted, or whose rule is disabled, is
// never observed again; the API must resolve it instead of leaving it active.
func TestIncidentsResolveWhenMonitorOrRuleGoes(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.setup()
	newMonitor := func(name, target string) store.Monitor {
		t.Helper()
		code, b, _ := a.do("POST", "/api/v1/monitors", map[string]any{"name": name, "kind": "tcp", "target": target, "port": 443, "interval_s": 60, "timeout_ms": 1000})
		must(t, code, 201, b)
		m, err := e.st.GetMonitor(ctx, int64(b["tenant_id"].(float64)), int64(b["id"].(float64)))
		if err != nil {
			t.Fatal(err)
		}
		return *m
	}
	web, db := newMonitor("web", "192.0.2.10"), newMonitor("db", "192.0.2.11")
	rule := map[string]any{"name": "down", "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"}
	code, b, _ := a.do("POST", "/api/v1/rules", rule)
	must(t, code, 201, b)
	rulePath := "/api/v1/rules/" + strconv.FormatInt(int64(b["id"].(float64)), 10)
	down := func(m store.Monitor) {
		e.api.Alerts.Observe(ctx, alert.Observation{Monitor: m, Window: []stats.Sample{{Lost: true}}})
	}
	active := func() []store.Incident {
		t.Helper()
		inc, err := e.st.ListIncidents(ctx, web.TenantID, "active", 10)
		if err != nil {
			t.Fatal(err)
		}
		return inc
	}
	lastEvent := func(id int64) string {
		t.Helper()
		ev, err := e.st.IncidentEvents(ctx, web.TenantID, id)
		if err != nil || len(ev) == 0 {
			t.Fatal(ev, err)
		}
		return ev[len(ev)-1].Message
	}
	down(web)
	down(db)
	opened := active()
	if len(opened) != 2 {
		t.Fatalf("want 2 active incidents, got %+v", opened)
	}
	webInc := opened[0].ID
	if *opened[0].MonitorID != web.ID {
		webInc = opened[1].ID
	}

	code, b, _ = a.do("DELETE", "/api/v1/monitors/"+strconv.FormatInt(web.ID, 10), nil)
	must(t, code, 204, b)
	if inc := active(); len(inc) != 1 || *inc[0].MonitorID != db.ID {
		t.Fatalf("deleting a monitor left its incident active: %+v", inc)
	}
	if msg := lastEvent(webInc); msg != "Resolved: monitor deleted" {
		t.Fatal(msg)
	}

	// Editing an enabled rule keeps its incidents; disabling it resolves them.
	rule["threshold"] = 0.5
	code, b, _ = a.do("PUT", rulePath, rule)
	must(t, code, 200, b)
	if len(active()) != 1 {
		t.Fatal("editing an enabled rule resolved its incident")
	}
	dbInc := active()[0].ID
	rule["enabled"] = false
	code, b, _ = a.do("PUT", rulePath, rule)
	must(t, code, 200, b)
	if inc := active(); len(inc) != 0 {
		t.Fatalf("disabling a rule left its incident active: %+v", inc)
	}
	if msg := lastEvent(dbInc); msg != "Resolved: rule disabled" {
		t.Fatal(msg)
	}

	// Deleting a rule resolves its incidents even though the delete clears rule_id.
	rule["enabled"] = true
	code, b, _ = a.do("PUT", rulePath, rule)
	must(t, code, 200, b)
	down(db)
	if len(active()) != 1 {
		t.Fatal("re-enabled rule did not fire")
	}
	dbInc = active()[0].ID
	code, b, _ = a.do("DELETE", rulePath, nil)
	must(t, code, 204, b)
	if inc := active(); len(inc) != 0 {
		t.Fatalf("deleting a rule left its incident active: %+v", inc)
	}
	if msg := lastEvent(dbInc); msg != "Resolved: rule deleted" {
		t.Fatal(msg)
	}
	code, b, _ = a.do("DELETE", rulePath, nil)
	must(t, code, 404, b)
}
