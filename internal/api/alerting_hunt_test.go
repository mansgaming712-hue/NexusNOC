package api

import (
	"context"
	"strconv"
	"strings"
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

// A rule moved to another monitor, or narrowed from every monitor to one, is
// never evaluated again on the monitors it left: their incidents must resolve.
// The incident of a monitor the rule still covers stays open.
func TestRescopingRuleResolvesIncidentsItNoLongerCovers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.setup()
	var mons []int64
	var tenantID int64
	for _, name := range []string{"a", "b", "c"} {
		code, b, _ := a.do("POST", "/api/v1/monitors", map[string]any{"name": name, "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000})
		must(t, code, 201, b)
		tenantID = int64(b["tenant_id"].(float64))
		mons = append(mons, int64(b["id"].(float64)))
	}
	rule := map[string]any{"name": "down", "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"}
	code, b, _ := a.do("POST", "/api/v1/rules", rule)
	must(t, code, 201, b)
	path := "/api/v1/rules/" + strconv.FormatInt(int64(b["id"].(float64)), 10)
	down := func(id int64) {
		m, err := e.st.GetMonitor(ctx, tenantID, id)
		if err != nil {
			t.Fatal(err)
		}
		e.api.Alerts.Observe(ctx, alert.Observation{Monitor: *m, Window: []stats.Sample{{Lost: true}}})
	}
	open := func() map[int64]bool {
		t.Helper()
		inc, err := e.st.ListIncidents(ctx, tenantID, "active", 10)
		if err != nil {
			t.Fatal(err)
		}
		out := map[int64]bool{}
		for _, x := range inc {
			out[*x.MonitorID] = true
		}
		return out
	}
	for _, id := range mons {
		down(id)
	}
	if len(open()) != 3 {
		t.Fatalf("want 3 incidents, got %v", open())
	}
	// Every monitor -> monitor a: b and c are not covered any more.
	rule["monitor_id"] = mons[0]
	code, b, _ = a.do("PUT", path, rule)
	must(t, code, 200, b)
	if got := open(); len(got) != 1 || !got[mons[0]] {
		t.Fatalf("after narrowing the rule to a: %v", got)
	}
	// Monitor a -> monitor b: a's incident resolves.
	rule["monitor_id"] = mons[1]
	code, b, _ = a.do("PUT", path, rule)
	must(t, code, 200, b)
	if got := open(); len(got) != 0 {
		t.Fatalf("after moving the rule to b: %v", got)
	}
	down(mons[1])
	// Widening to every monitor keeps b's incident.
	delete(rule, "monitor_id")
	code, b, _ = a.do("PUT", path, rule)
	must(t, code, 200, b)
	if got := open(); len(got) != 1 || !got[mons[1]] {
		t.Fatalf("after widening the rule: %v", got)
	}
	// A device metric is never evaluated on monitors.
	rule["metric"], rule["window"] = "snmp_poll_failed", 1
	code, b, _ = a.do("PUT", path, rule)
	must(t, code, 200, b)
	if got := open(); len(got) != 0 {
		t.Fatalf("after switching the rule to a device metric: %v", got)
	}
}

// Rule names and incident notes are limited in characters, as their errors
// say, not in bytes; rule names follow the shared name rule (no line breaks).
func TestRuleNamesAndNotesCountCharacters(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.setup()
	rule := func(name string) map[string]any {
		return map[string]any{"name": name, "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"}
	}
	code, b, _ := a.do("POST", "/api/v1/rules", rule(strings.Repeat("监", 100)))
	must(t, code, 201, b)
	for _, name := range []string{strings.Repeat("监", 121), "down\nrouter", "down\x00", "down\rx"} {
		if code, b, _ := a.do("POST", "/api/v1/rules", rule(name)); code != 400 {
			t.Errorf("rule name %q: %d %v", name, code, b)
		}
	}
	code, b, _ = a.do("POST", "/api/v1/monitors", map[string]any{"name": "web", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000})
	must(t, code, 201, b)
	m, err := e.st.GetMonitor(ctx, int64(b["tenant_id"].(float64)), int64(b["id"].(float64)))
	if err != nil {
		t.Fatal(err)
	}
	e.api.Alerts.Observe(ctx, alert.Observation{Monitor: *m, Window: []stats.Sample{{Lost: true}}})
	inc, _ := e.st.ListIncidents(ctx, m.TenantID, "active", 10)
	if len(inc) != 1 {
		t.Fatal(inc)
	}
	notePath := "/api/v1/incidents/" + strconv.FormatInt(inc[0].ID, 10) + "/note"
	code, b, _ = a.do("POST", notePath, map[string]any{"message": strings.Repeat("é", 4000)})
	must(t, code, 200, b)
	if code, b, _ := a.do("POST", notePath, map[string]any{"message": strings.Repeat("é", 4001)}); code != 400 {
		t.Errorf("4001-character note: %d %v", code, b)
	}
}

// Deleting a channel must not make the rules that used it impossible to save:
// the editor sends the rule's channel list back as it was. A channel that is
// gone is dropped from the rule; naming an unknown channel is still refused.
func TestRuleStaysEditableAfterItsChannelIsDeleted(t *testing.T) {
	e := newEnv(t)
	a := e.setup()
	code, ch, _ := a.do("POST", "/api/v1/channels", map[string]any{"name": "hook", "kind": "webhook", "config": map[string]any{"url": "https://hooks.example.com/x"}})
	must(t, code, 201, ch)
	chID := int64(ch["id"].(float64))
	rule := map[string]any{"name": "down", "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical", "channel_ids": []int64{chID}}
	code, b, _ := a.do("POST", "/api/v1/rules", rule)
	must(t, code, 201, b)
	path := "/api/v1/rules/" + strconv.FormatInt(int64(b["id"].(float64)), 10)
	code, b, _ = a.do("DELETE", "/api/v1/channels/"+strconv.FormatInt(chID, 10), nil)
	must(t, code, 204, b)
	rule["threshold"] = 0.5
	code, b, _ = a.do("PUT", path, rule)
	must(t, code, 200, b)
	if ids, _ := b["channel_ids"].([]any); len(ids) != 0 {
		t.Fatalf("deleted channel kept on the rule: %v", b["channel_ids"])
	}
	rule["channel_ids"] = []int64{chID + 100}
	if code, b, _ := a.do("PUT", path, rule); code != 400 {
		t.Fatalf("unknown channel accepted: %d %v", code, b)
	}
}

// The settings page sends the stored core devices back with every save. One
// that was deleted since must not make the settings impossible to save.
func TestCorrelationSettingsSaveAfterAnchorDeviceDeleted(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	dev := corrDevice(t, e.st, 1, "core-1", "192.0.2.1")
	keep := corrDevice(t, e.st, 1, "core-2", "192.0.2.2")
	code, b, _ := owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"anchor_device_ids": []int64{dev, keep}})
	must(t, code, 200, b)
	if _, err := e.st.DB.Exec(`DELETE FROM snmp_devices WHERE id = ?`, dev); err != nil {
		t.Fatal(err)
	}
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 300, "anchor_device_ids": []int64{dev, keep}})
	must(t, code, 200, b)
	if jsonString(b["anchor_device_ids"]) != "["+strconv.FormatInt(keep, 10)+"]" || b["window_s"] != float64(300) {
		t.Fatalf("settings: %v", b)
	}
	// A device that was never an anchor is still refused.
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"anchor_device_ids": []int64{keep, dev}})
	must(t, code, 400, b)
}
