package api

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/stats"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func corrDevice(t *testing.T, st *store.Store, tenant int64, name, addr string) int64 {
	t.Helper()
	res, err := st.DB.Exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed,state,failures) VALUES (?,?,?,161,60,5,1,'bulk','2c','','available',0)`, tenant, name, addr)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func corrIDOf(b map[string]any) string { return strconv.FormatInt(int64(b["id"].(float64)), 10) }

func corrMonitor(t *testing.T, c *client, name, target, dependsOn string) map[string]any {
	t.Helper()
	in := map[string]any{"name": name, "kind": "tcp", "target": target, "port": 443, "interval_s": 60, "timeout_ms": 1000}
	if dependsOn != "" {
		in["options"] = map[string]string{"depends_on": dependsOn}
	}
	code, b, _ := c.do("POST", "/api/v1/monitors", in)
	must(t, code, 201, b)
	return b
}

func TestCorrelationSettingsAPI(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("GET", "/api/v1/correlation/settings", nil)
	must(t, code, 200, b)
	if b["enabled"] != true || b["window_s"] != float64(120) || b["stored"] != false || b["use_topology"] != true {
		t.Fatalf("defaults: %v", b)
	}
	if lim, _ := b["limits"].(map[string]any); lim["min_window_s"] != float64(10) || lim["max_window_s"] != float64(3600) {
		t.Fatalf("limits: %v", b)
	}

	// Viewers read but cannot change the settings.
	code, b, _ = owner.do("POST", "/api/v1/users", map[string]string{"email": "view@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword})
	must(t, code, 201, b)
	viewer, _ := e.login("view@example.com", testPassword)
	code, b, _ = viewer.do("GET", "/api/v1/correlation/settings", nil)
	must(t, code, 200, b)
	code, b, _ = viewer.do("PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 300})
	must(t, code, 403, b)
	for _, p := range []string{"/api/v1/correlation/graph"} {
		code, b, _ = viewer.do("GET", p, nil)
		must(t, code, 200, b)
	}

	// Validation.
	for _, body := range []any{
		map[string]any{"window_s": 9},
		map[string]any{"window_s": 3601},
		map[string]any{"window_s": -1},
		map[string]any{"window_s": "120; DROP TABLE incidents"},
		map[string]any{"enabled": "yes"},
		map[string]any{"anchor_device_ids": []int64{-1}},
		map[string]any{"anchor_device_ids": []int64{0}},
		map[string]any{"anchor_device_ids": []string{"1 OR 1=1"}},
		map[string]any{"anchor_device_ids": []int64{999999}},
		map[string]any{"tenant_id": 2},
		map[string]any{"unknown": true},
	} {
		code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", body)
		must(t, code, 400, b)
	}
	many := make([]int64, alert.MaxCorrelationAnchors+1)
	for i := range many {
		many[i] = int64(i + 1)
	}
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"anchor_device_ids": many})
	must(t, code, 400, b)

	// An operator in another tenant may change its own tenant's settings only,
	// and cannot anchor on this tenant's device.
	operator := createTenantUser(t, owner, "Ops tenant", "ops@example.com", store.RoleOperator)
	mine := corrDevice(t, e.st, 1, "core-1", "192.0.2.1")
	code, b, _ = operator.do("PUT", "/api/v1/correlation/settings", map[string]any{"anchor_device_ids": []int64{mine}})
	must(t, code, 400, b)
	if !strings.Contains(jsonString(b), "anchor device not found") {
		t.Fatalf("cross-tenant anchor error: %v", b)
	}
	code, b, _ = operator.do("PUT", "/api/v1/correlation/settings", map[string]any{"enabled": false, "window_s": 600})
	must(t, code, 200, b)
	if b["enabled"] != false || b["window_s"] != float64(600) || b["stored"] != true {
		t.Fatalf("operator update: %v", b)
	}
	code, b, _ = owner.do("GET", "/api/v1/correlation/settings", nil)
	must(t, code, 200, b)
	if b["enabled"] != true || b["window_s"] != float64(120) {
		t.Fatalf("settings leaked across tenants: %v", b)
	}

	// Happy path with an anchor; omitted fields keep their value; ids are deduplicated.
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 300, "use_topology": false, "anchor_device_ids": []int64{mine, mine}})
	must(t, code, 200, b)
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"enabled": true})
	must(t, code, 200, b)
	if b["window_s"] != float64(300) || b["use_topology"] != false || jsonString(b["anchor_device_ids"]) != "["+strconv.FormatInt(mine, 10)+"]" {
		t.Fatalf("partial update: %v", b)
	}
	var n int
	if err := e.st.DB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='correlation.settings' AND tenant_id=1`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit entries: %d %v", n, err)
	}
	// Clearing the anchors is allowed.
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"anchor_device_ids": []int64{}})
	must(t, code, 200, b)
	if jsonString(b["anchor_device_ids"]) != "[]" {
		t.Fatalf("anchors not cleared: %v", b)
	}
	// Without a CSRF token the change is refused.
	code, b, _ = owner.do("PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 60}, "X-CSRF-Token", "")
	must(t, code, 403, b)
}

func TestMonitorDependsOnValidation(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	other := createTenantUser(t, owner, "Other", "other@example.com", store.RoleTenantAdmin)
	gw := corrMonitor(t, owner, "gateway", "192.0.2.1", "")
	sw := corrMonitor(t, owner, "switch", "192.0.2.2", "")
	foreign := corrMonitor(t, other, "foreign", "192.0.2.9", "")

	// Several parents, normalised.
	m := corrMonitor(t, owner, "server", "192.0.2.3", " "+corrIDOf(gw)+", "+corrIDOf(sw)+","+corrIDOf(gw))
	opts, _ := m["options"].(map[string]any)
	if opts["depends_on"] != corrIDOf(gw)+","+corrIDOf(sw) {
		t.Fatalf("depends_on not normalised: %v", m)
	}
	tooMany := make([]string, alert.MaxDependsOn+1)
	for i := range tooMany {
		tooMany[i] = strconv.Itoa(i + 1)
	}
	for _, dep := range []string{
		corrIDOf(foreign),          // another tenant's monitor
		"999999",                   // missing
		"1 OR 1=1",                 // injection
		"1;DROP TABLE monitors",    // injection
		"-1",                       // not an id
		"abc",                      // not an id
		strings.Join(tooMany, ","), // too many
	} {
		code, b, _ := owner.do("POST", "/api/v1/monitors", map[string]any{"name": "x", "kind": "tcp", "target": "192.0.2.4", "port": 443, "interval_s": 60, "timeout_ms": 1000, "options": map[string]string{"depends_on": dep}})
		must(t, code, 400, b)
	}
	// A monitor cannot depend on itself.
	in := map[string]any{"name": "server", "kind": "tcp", "target": "192.0.2.3", "port": 443, "interval_s": 60, "timeout_ms": 1000, "options": map[string]string{"depends_on": corrIDOf(m)}}
	code, b, _ := owner.do("PUT", "/api/v1/monitors/"+corrIDOf(m), in)
	must(t, code, 400, b)
	// An empty list removes the dependency.
	in["options"] = map[string]string{"depends_on": " "}
	code, b, _ = owner.do("PUT", "/api/v1/monitors/"+corrIDOf(m), in)
	must(t, code, 200, b)
	if opts, _ := b["options"].(map[string]any); opts["depends_on"] != nil {
		t.Fatalf("empty depends_on kept: %v", b)
	}
}

func fail2(t *testing.T, e *env, tenant int64, ids ...string) {
	t.Helper()
	ctx := context.Background()
	for _, s := range ids {
		id, _ := strconv.ParseInt(s, 10, 64)
		m, err := e.st.GetMonitor(ctx, tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			e.api.Alerts.Observe(ctx, alert.Observation{Monitor: *m, Window: []stats.Sample{{Lost: true}}})
		}
	}
}

func TestCorrelationIncidentAndGraphAPI(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	other := createTenantUser(t, owner, "Other", "other@example.com", store.RoleTenantAdmin)
	gw := corrMonitor(t, owner, "gateway", "192.0.2.1", "")
	sw := corrMonitor(t, owner, "switch", "192.0.2.2", corrIDOf(gw))
	srv := corrMonitor(t, owner, "server", "192.0.2.3", corrIDOf(sw))
	code, b, _ := owner.do("POST", "/api/v1/rules", map[string]any{"name": "down", "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"})
	must(t, code, 201, b)
	fail2(t, e, 1, corrIDOf(gw), corrIDOf(sw), corrIDOf(srv))

	code, list, _ := owner.do("GET", "/api/v1/incidents?status=all", nil)
	must(t, code, 200, list)
	byMon := map[string]map[string]any{}
	for _, it := range list["items"].([]any) {
		x := it.(map[string]any)
		if id, ok := x["monitor_id"].(float64); ok {
			byMon[strconv.FormatInt(int64(id), 10)] = x
		}
	}
	root, child := byMon[corrIDOf(gw)], byMon[corrIDOf(srv)]
	if root == nil || child == nil || root["correlation"] != "root" || child["correlation"] != "child" || child["silent"] != true {
		t.Fatalf("incidents: %v", list)
	}
	if _, leaked := child["channel_ids"]; leaked {
		t.Fatal("internal channel ids exposed")
	}

	// The root lists its children; a child points at its root and the root node.
	code, b, _ = owner.do("GET", "/api/v1/incidents/"+corrIDOf(root)+"/correlation", nil)
	must(t, code, 200, b)
	if kids, _ := b["children"].([]any); len(kids) != 2 || b["root"] != nil {
		t.Fatalf("root correlation: %v", b)
	}
	code, b, _ = owner.do("GET", "/api/v1/incidents/"+corrIDOf(child)+"/correlation", nil)
	must(t, code, 200, b)
	rootInc, _ := b["root"].(map[string]any)
	node, _ := b["root_node"].(map[string]any)
	if rootInc == nil || corrIDOf(rootInc) != corrIDOf(root) || node == nil || node["key"] != "m:"+corrIDOf(gw) || node["name"] != "gateway" || node["status"] != "down" {
		t.Fatalf("child correlation: %v", b)
	}

	// Another tenant gets 404 for the incident and sees none of the graph.
	for _, p := range []string{"/api/v1/incidents/" + corrIDOf(root) + "/correlation", "/api/v1/incidents/" + corrIDOf(child) + "/correlation"} {
		code, b, _ = other.do("GET", p, nil)
		must(t, code, 404, b)
	}
	for _, p := range []string{"/api/v1/incidents/abc/correlation", "/api/v1/incidents/-1/correlation", "/api/v1/incidents/999999/correlation", "/api/v1/incidents/1%20OR%201=1/correlation"} {
		code, b, _ = owner.do("GET", p, nil)
		if code != 404 && code != 400 {
			t.Fatalf("%s: %d %v", p, code, b)
		}
	}
	code, b, _ = other.do("GET", "/api/v1/correlation/graph", nil)
	must(t, code, 200, b)
	if nodes, _ := b["nodes"].([]any); len(nodes) != 0 {
		t.Fatalf("graph leaked across tenants: %v", b)
	}

	code, b, _ = owner.do("GET", "/api/v1/correlation/graph", nil)
	must(t, code, 200, b)
	nodes, _ := b["nodes"].([]any)
	edges, _ := b["edges"].([]any)
	if len(nodes) != 3 || len(edges) != 2 {
		t.Fatalf("graph: %v", b)
	}
	for _, it := range nodes {
		n := it.(map[string]any)
		switch n["key"] {
		case "m:" + corrIDOf(gw):
			if n["suppressed"] != false || n["status"] != "down" {
				t.Fatalf("gateway node: %v", n)
			}
		case "m:" + corrIDOf(srv):
			if n["suppressed"] != true || jsonString(n["root_causes"]) != `["m:`+corrIDOf(gw)+`"]` {
				t.Fatalf("server node: %v", n)
			}
		}
	}

	// Resolving the root by hand puts its children back under evaluation.
	code, b, _ = owner.do("POST", "/api/v1/incidents/"+corrIDOf(root)+"/resolve", nil)
	if code != 200 && code != 204 {
		t.Fatalf("resolve: %d %v", code, b)
	}
	code, b, _ = owner.do("GET", "/api/v1/incidents/"+corrIDOf(child)+"/correlation", nil)
	must(t, code, 200, b)
	inc, _ := b["incident"].(map[string]any)
	if inc["correlation"] != "pending" || inc["hold_until"] == nil {
		t.Fatalf("child after root resolved: %v", inc)
	}
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "sealed") {
		t.Fatal("secret material in correlation response")
	}
}
