package api

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/auth"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// flowV5 builds a NetFlow v5 packet with one TCP record.
func flowV5(sampling uint16, src, dst string, sport, dport, in, out uint16, packets, bytes uint32) []byte {
	b := make([]byte, 24+48)
	binary.BigEndian.PutUint16(b[0:], 5)
	binary.BigEndian.PutUint16(b[2:], 1)
	binary.BigEndian.PutUint16(b[22:], sampling)
	r := b[24:]
	s4, d4 := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(r[0:], s4[:])
	copy(r[4:], d4[:])
	binary.BigEndian.PutUint16(r[12:], in)
	binary.BigEndian.PutUint16(r[14:], out)
	binary.BigEndian.PutUint32(r[16:], packets)
	binary.BigEndian.PutUint32(r[20:], bytes)
	binary.BigEndian.PutUint16(r[32:], sport)
	binary.BigEndian.PutUint16(r[34:], dport)
	r[38] = 6
	return b
}

func flowID(b map[string]any) string {
	return strconv.FormatInt(int64(b["id"].(float64)), 10)
}

func TestFlowsAPI(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	other := createTenantUser(t, admin, "Other tenant", "other@example.com", store.RoleTenantAdmin)
	operator := createTenantUser(t, admin, "Operator tenant", "op@example.com", store.RoleOperator)
	code, b, _ := admin.do("POST", "/api/v1/users", map[string]string{"email": "view@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword})
	must(t, code, 201, b)
	viewer, _ := e.login("view@example.com", testPassword)
	if err := e.api.Scopes.Set(1, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	if err := e.api.Scopes.Set(2, []string{"198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}

	// Enrolment is validated and scope-checked.
	for _, in := range []map[string]any{
		{"name": "", "address": "192.0.2.1"},
		{"name": "x", "address": "not-an-ip"},
		{"name": "x", "address": "192.0.2.1; DROP TABLE flow_exporters"},
		{"name": "x", "address": "fe80::1%eth0"},
		{"name": "x", "address": "224.0.0.1"},
		{"name": "x", "address": "192.0.2.1", "sampling_rate": -1},
		{"name": "x", "address": "192.0.2.1", "sampling_rate": 1 << 30},
		{"name": "bad\x00name", "address": "192.0.2.1"},
		{"name": strings.Repeat("n", 129), "address": "192.0.2.1"},
	} {
		code, b, _ := admin.do("POST", "/api/v1/flows/exporters", in)
		if code != 400 {
			t.Errorf("create %v: %d %v", in, code, b)
		}
	}
	code, b, _ = admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "outside", "address": "203.0.113.9"})
	must(t, code, 403, b)
	code, b, _ = admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "edge-1", "address": "192.0.2.1"})
	must(t, code, 201, b)
	id := flowID(b)
	code, b, _ = admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "dup", "address": "192.0.2.1"})
	must(t, code, 409, b)
	code, b, _ = other.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "b-edge", "address": "198.51.100.7", "sampling_rate": 10})
	must(t, code, 201, b)
	otherID := flowID(b)
	// Tenant B may not enrol tenant A's address, which is outside its scope.
	code, b, _ = other.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "steal", "address": "192.0.2.1"})
	must(t, code, 403, b)

	// Viewers and operators read but never manage; API tokens (which cannot
	// hold snmp:manage) never manage.
	for _, c := range []*client{viewer, operator} {
		code, b, _ := c.do("GET", "/api/v1/flows/exporters", nil)
		must(t, code, 200, b)
		code, b, _ = c.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "x", "address": "192.0.2.2"})
		must(t, code, 403, b)
		code, b, _ = c.do("PUT", "/api/v1/flows/exporters/"+id, map[string]any{"name": "x"})
		must(t, code, 403, b)
		code, b, _ = c.do("DELETE", "/api/v1/flows/exporters/"+id, nil)
		must(t, code, 403, b)
	}
	code, b, _ = admin.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{string(auth.PermRead)}})
	must(t, code, 201, b)
	tc := e.client()
	tc.auth = b["token"].(string)
	code, b, _ = tc.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "tok", "address": "192.0.2.3"})
	must(t, code, 403, b)
	code, b, _ = tc.do("GET", "/api/v1/flows/top", nil)
	must(t, code, 200, b)

	// Packets from the enrolled source are attributed to tenant A; an
	// unknown source is dropped before parsing.
	ctx := context.Background()
	f := e.api.Flows
	f.Reload(ctx)
	if !f.Handle(netip.MustParseAddr("192.0.2.1"), flowV5(0, "10.0.0.1", "10.0.0.2", 40000, 443, 3, 4, 10, 15000)) {
		t.Fatal("v5 packet refused")
	}
	if !f.Handle(netip.MustParseAddr("192.0.2.1"), flowV5(0, "10.0.0.3", "10.0.0.2", 40001, 22, 3, 4, 1, 500)) {
		t.Fatal("v5 packet refused")
	}
	if f.Handle(netip.MustParseAddr("192.0.2.99"), flowV5(0, "10.9.9.9", "10.9.9.8", 1, 2, 1, 1, 1, 999999)) {
		t.Fatal("unknown exporter accepted")
	}
	// Tenant B's exporter has a configured 1:10 sampling rate.
	if !f.Handle(netip.MustParseAddr("198.51.100.7"), flowV5(0, "172.16.0.1", "172.16.0.2", 5000, 53, 1, 2, 2, 100)) {
		t.Fatal("tenant B packet refused")
	}
	f.Flush(ctx, true)
	if f.M.Unknown.Load() != 1 || f.M.Rows.Load() == 0 {
		t.Fatalf("metrics: unknown=%d rows=%d", f.M.Unknown.Load(), f.M.Rows.Load())
	}

	code, b, _ = admin.do("GET", "/api/v1/flows/exporters", nil)
	must(t, code, 200, b)
	ex := b["exporters"].([]any)
	if len(ex) != 1 {
		t.Fatalf("exporters: %v", ex)
	}
	if v := ex[0].(map[string]any); v["in_scope"] != true || v["live"].(map[string]any)["records"] != float64(2) || v["live"].(map[string]any)["protocol"] != "netflow5" {
		t.Fatalf("exporter view: %v", v)
	}

	code, b, _ = admin.do("GET", "/api/v1/flows/top?by=src", nil)
	must(t, code, 200, b)
	items := b["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["address"] != "10.0.0.1" || items[0].(map[string]any)["bytes"] != float64(15000) || b["total_bytes"] != float64(15500) {
		t.Fatalf("top src: %v", b)
	}
	code, b, _ = admin.do("GET", "/api/v1/flows/top?by=application&exporter_id="+id, nil)
	must(t, code, 200, b)
	if it := b["items"].([]any)[0].(map[string]any); it["port"] != float64(443) || it["protocol"] != float64(6) {
		t.Fatalf("top application: %v", b)
	}
	code, b, _ = admin.do("GET", "/api/v1/flows/top?by=conversation", nil)
	must(t, code, 200, b)
	if it := b["items"].([]any)[0].(map[string]any); it["a"] != "10.0.0.1" || it["b"] != "10.0.0.2" {
		t.Fatalf("top conversation: %v", b)
	}
	code, b, _ = admin.do("GET", "/api/v1/flows/bandwidth?exporter_id="+id+"&if_index=3&direction=in", nil)
	must(t, code, 200, b)
	pts := b["points"].([]any)
	if len(pts) != 1 || pts[0].(map[string]any)["bytes"] != float64(15500) || pts[0].(map[string]any)["bps"] != float64(15500*8)/60 {
		t.Fatalf("bandwidth: %v", b)
	}
	code, b, _ = admin.do("GET", "/api/v1/flows/bandwidth?exporter_id="+id+"&if_index=3&direction=out", nil)
	must(t, code, 200, b)
	if len(b["points"].([]any)) != 0 {
		t.Fatalf("out bandwidth on an inbound interface: %v", b)
	}
	code, b, _ = admin.do("GET", "/api/v1/flows/exporters/"+id+"/interfaces", nil)
	must(t, code, 200, b)
	if ifs := b["interfaces"].([]any); len(ifs) != 2 {
		t.Fatalf("interfaces: %v", ifs)
	}

	// Tenant B sees only its own traffic, scaled by its sampling rate.
	code, b, _ = other.do("GET", "/api/v1/flows/top", nil)
	must(t, code, 200, b)
	if items := b["items"].([]any); len(items) != 1 || items[0].(map[string]any)["address"] != "172.16.0.1" || b["total_bytes"] != float64(1000) {
		t.Fatalf("tenant B top: %v", b)
	}
	code, b, _ = viewer.do("GET", "/api/v1/flows/top", nil)
	must(t, code, 200, b)
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "172.16.0.1") {
		t.Fatal("tenant B flow visible to tenant A")
	}

	// Cross-tenant ids are 404, never 403.
	for _, p := range []string{
		"/api/v1/flows/exporters/" + id + "/interfaces",
		"/api/v1/flows/top?exporter_id=" + id,
		"/api/v1/flows/bandwidth?exporter_id=" + id,
	} {
		code, b, _ := other.do("GET", p, nil)
		must(t, code, 404, b)
	}
	code, b, _ = other.do("PUT", "/api/v1/flows/exporters/"+id, map[string]any{"name": "mine"})
	must(t, code, 404, b)
	code, b, _ = other.do("DELETE", "/api/v1/flows/exporters/"+id, nil)
	must(t, code, 404, b)
	code, b, _ = admin.do("DELETE", "/api/v1/flows/exporters/"+otherID, nil)
	must(t, code, 404, b)

	// Query validation, including injection attempts.
	for _, q := range []string{
		"by=" + url.QueryEscape("src; DROP TABLE flow_minutes"),
		"by=nope",
		"exporter_id=" + url.QueryEscape("1 OR 1=1"),
		"exporter_id=0",
		"exporter_id=-1",
		"from_ms=abc",
		"from_ms=10&to_ms=5",
		"from_ms=-5&to_ms=5",
		"from_ms=0&to_ms=" + strconv.FormatInt(32*24*3600*1000, 10),
		"limit=0",
		"limit=101",
		"limit=1e3",
	} {
		code, b, _ := admin.do("GET", "/api/v1/flows/top?"+q, nil)
		if code != 400 {
			t.Errorf("top %s: %d %v", q, code, b)
		}
	}
	for _, q := range []string{"if_index=3", "exporter_id=" + id + "&if_index=-1", "exporter_id=" + id + "&if_index=4294967296", "direction=both"} {
		code, b, _ := admin.do("GET", "/api/v1/flows/bandwidth?"+q, nil)
		if code != 400 {
			t.Errorf("bandwidth %s: %d %v", q, code, b)
		}
	}
	code, b, _ = admin.do("GET", "/api/v1/flows/exporters/abc/interfaces", nil)
	must(t, code, 404, b)
	code, b, _ = admin.do("GET", "/api/v1/flows/top?exporter_id=999999", nil)
	must(t, code, 404, b)

	// Updates and deletes are audited and take effect.
	code, b, _ = admin.do("PUT", "/api/v1/flows/exporters/"+id, map[string]any{"name": "edge-renamed", "sampling_rate": 100})
	must(t, code, 204, b)
	code, b, _ = admin.do("PUT", "/api/v1/flows/exporters/"+id, map[string]any{"name": "", "sampling_rate": 100})
	must(t, code, 400, b)
	code, b, _ = admin.do("GET", "/api/v1/flows/exporters", nil)
	must(t, code, 200, b)
	if v := b["exporters"].([]any)[0].(map[string]any); v["name"] != "edge-renamed" || v["sampling_rate"] != float64(100) {
		t.Fatalf("after update: %v", v)
	}
	code, b, _ = admin.do("DELETE", "/api/v1/flows/exporters/"+id, nil)
	must(t, code, 204, b)
	code, b, _ = admin.do("GET", "/api/v1/flows/top", nil)
	must(t, code, 200, b)
	if len(b["items"].([]any)) != 0 {
		t.Fatalf("buckets survive exporter delete: %v", b)
	}
	f.Reload(ctx)
	if f.Handle(netip.MustParseAddr("192.0.2.1"), flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 1, 1, 1, 1)) {
		t.Fatal("deleted exporter still accepted")
	}
	code, b, _ = admin.do("GET", "/api/v1/audit", nil)
	must(t, code, 200, b)
	raw, _ = json.Marshal(b)
	for _, want := range []string{"flow_exporter.create", "flow_exporter.update", "flow_exporter.delete"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestFlowsMutationRateLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if err := e.api.Scopes.Set(1, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	limited := false
	for i := range 40 {
		code, b, h := admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "e", "address": "192.0.2." + strconv.Itoa(i+1)})
		if code == 429 {
			if h.Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
			limited = true
			break
		}
		must(t, code, 201, b)
	}
	if !limited {
		t.Fatal("exporter changes not rate limited")
	}
}

func TestFlowsInterfaceNames(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if err := e.api.Scopes.Set(1, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	code, b, _ := admin.do("POST", "/api/v1/snmp/devices", map[string]any{"name": "edge", "address": "192.0.2.1",
		"credential": map[string]string{"version": "2c", "community": "fixture-ifname"}})
	must(t, code, 201, b)
	if _, err := e.st.DB.Exec(`UPDATE snmp_devices SET snapshot=? WHERE tenant_id=1`, `{"interfaces":[{"index":3,"name":"ge-0/0/3"}]}`); err != nil {
		t.Fatal(err)
	}
	code, b, _ = admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "edge", "address": "192.0.2.1"})
	must(t, code, 201, b)
	id := flowID(b)
	ctx := context.Background()
	e.api.Flows.Reload(ctx)
	if !e.api.Flows.Handle(netip.MustParseAddr("192.0.2.1"), flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 3, 4, 1, 100)) {
		t.Fatal("refused")
	}
	e.api.Flows.Flush(ctx, true)
	code, b, _ = admin.do("GET", "/api/v1/flows/exporters/"+id+"/interfaces", nil)
	must(t, code, 200, b)
	raw, _ := json.Marshal(b)
	if !strings.Contains(string(raw), "ge-0/0/3") || strings.Contains(string(raw), "fixture-ifname") {
		t.Fatalf("interfaces: %s", raw)
	}
}
