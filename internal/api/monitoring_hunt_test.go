package api

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A monitor created before the first sample ever stored (every monitor of a fresh install) has all of its raw
// samples; its SLA must come from them, not from 5-minute rollups that do not exist yet, and must not claim
// retention removed anything.
func TestSLAUsesRawSamplesForMonitorOlderThanFirstSample(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	code, mon, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "fresh", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 5, "enabled": false})
	must(t, code, 201, mon)
	id := int64(mon["id"].(float64))
	created := int64(mon["created_at"].(float64))
	var rows []store.SampleRow
	for ts := created + 5000; ts < time.Now().UnixMilli()+60_000; ts += 5000 {
		rtt := int64(1000)
		rows = append(rows, store.SampleRow{TenantID: 1, MonitorID: id, TS: ts, OK: true, RTTus: &rtt})
		if len(rows) == 6 {
			break
		}
	}
	if _, err := e.st.InsertSamples(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
	to := created + 5000*7
	_, b, _ := c.do("GET", "/api/v1/monitors/"+strconv.FormatInt(id, 10)+"/sla?from=0&to="+strconv.FormatInt(to, 10), nil)
	note, _ := b["note"].(string)
	if b["source"] != "raw" || b["measured_checks"] != float64(6) || strings.Contains(note, "retention") {
		t.Fatalf("SLA of a fresh monitor ignored its raw samples: %v", b)
	}
}

// Deleting a monitor that others depend on must not leave those monitors impossible to save: the UI sends the
// stored depends_on back unchanged, and the deleted id is not even offered in the list any more.
func TestUpdateMonitorDropsDependencyOnDeletedMonitor(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	spec := func(name string, opts map[string]any) map[string]any {
		return map[string]any{"name": name, "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 30, "enabled": false, "options": opts}
	}
	code, p1, _ := c.do("POST", "/api/v1/monitors", spec("uplink-a", nil))
	must(t, code, 201, p1)
	code, p2, _ := c.do("POST", "/api/v1/monitors", spec("uplink-b", nil))
	must(t, code, 201, p2)
	a, b := strconv.FormatFloat(p1["id"].(float64), 'f', 0, 64), strconv.FormatFloat(p2["id"].(float64), 'f', 0, 64)
	code, child, _ := c.do("POST", "/api/v1/monitors", spec("server", map[string]any{"depends_on": a + "," + b}))
	must(t, code, 201, child)
	cid := strconv.FormatFloat(child["id"].(float64), 'f', 0, 64)
	code, _, _ = c.do("DELETE", "/api/v1/monitors/"+a, nil)
	if code != 204 {
		t.Fatalf("delete parent: %d", code)
	}
	// Renaming the child with its stored options must work and keep the remaining parent.
	code, out, _ := c.do("PUT", "/api/v1/monitors/"+cid, spec("server renamed", map[string]any{"depends_on": a + "," + b}))
	must(t, code, 200, out)
	if got := out["options"].(map[string]any)["depends_on"]; got != b {
		t.Fatalf("depends_on after update = %v, want %s", got, b)
	}
	// A deleted id that was not already stored is still refused.
	code, out, _ = c.do("PUT", "/api/v1/monitors/"+cid, spec("server", map[string]any{"depends_on": a}))
	if code != 400 {
		t.Fatalf("new reference to a deleted monitor: %d %v", code, out)
	}
	// And creating with a deleted id is refused.
	code, out, _ = c.do("POST", "/api/v1/monitors", spec("other", map[string]any{"depends_on": a}))
	if code != 400 {
		t.Fatalf("create with deleted parent: %d %v", code, out)
	}
}

// An incident that is still open has resolved_at 0. A report starting at the epoch (from=0, which the API accepts)
// must not list it as "Resolved" at 1970-01-01.
func TestISPReportDoesNotResolveOpenIncidentAtEpoch(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	code, mon, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "uplink", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "enabled": false})
	must(t, code, 201, mon)
	id := int64(mon["id"].(float64))
	if _, err := e.st.DB.Exec("INSERT INTO incidents(tenant_id,monitor_id,fingerprint,title,severity,status,opened_at) VALUES(1,?,'open-fixture','Link down','critical','open',?)", id, time.Now().Add(-time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	code, b, _ := c.do("GET", "/api/v1/reports/isp?from=0&monitor_id="+strconv.FormatInt(id, 10), nil)
	must(t, code, 200, b)
	for _, ev := range b["timeline"].([]any) {
		if strings.HasPrefix(ev.(map[string]any)["observation"].(string), "Resolved:") {
			t.Fatalf("open incident reported as resolved: %v", ev)
		}
	}
}

// A report period that ends later today ("today's SLA") must not count checks that have not happened yet as
// unavailable.
func TestSLADoesNotCountFutureChecks(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	code, mon, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "today", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "enabled": true})
	must(t, code, 201, mon)
	id := int64(mon["id"].(float64))
	now := time.Now().UnixMilli()
	start := now - 3600_000
	if _, err := e.st.DB.Exec("UPDATE monitors SET created_at=? WHERE id=?", start, id); err != nil {
		t.Fatal(err)
	}
	var rows []store.SampleRow
	for ts := start; ts < now; ts += 60_000 {
		rtt := int64(1000)
		rows = append(rows, store.SampleRow{TenantID: 1, MonitorID: id, TS: ts, OK: true, RTTus: &rtt})
	}
	if _, err := e.st.InsertSamples(context.Background(), rows); err != nil {
		t.Fatal(err)
	}
	q := "/api/v1/monitors/" + strconv.FormatInt(id, 10) + "/sla?from=" + strconv.FormatInt(start, 10) + "&to=" + strconv.FormatInt(now+20*3600_000, 10)
	_, b, _ := c.do("GET", q, nil)
	if a, _ := b["availability_pct"].(float64); a < 95 {
		t.Fatalf("future checks counted as unavailable: %v", b)
	}
}

// Monitor names follow the same rule as every other name: at most 120 characters (not bytes), no line breaks or
// NUL, which would end up in incident titles, notifications and CSV exports.
func TestMonitorNameRules(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	spec := func(name string) map[string]any {
		return map[string]any{"name": name, "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 30, "enabled": false}
	}
	for _, name := range []string{"edge\nrouter", "edge\x00", "edge\rrouter"} {
		if code, b, _ := c.do("POST", "/api/v1/monitors", spec(name)); code != 400 {
			t.Errorf("name %q: %d %v", name, code, b)
		}
	}
	code, b, _ := c.do("POST", "/api/v1/monitors", spec(strings.Repeat("监", 100)))
	must(t, code, 201, b)
	if code, b, _ := c.do("POST", "/api/v1/monitors", spec(strings.Repeat("监", 121))); code != 400 {
		t.Errorf("121 characters: %d %v", code, b)
	}
}
