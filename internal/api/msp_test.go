package api

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/auth"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func idOf(t *testing.T, b map[string]any) string {
	t.Helper()
	v, ok := b["id"].(float64)
	if !ok {
		t.Fatalf("no id in %v", b)
	}
	return strconv.FormatInt(int64(v), 10)
}

func atoi(s string) int64 { v, _ := strconv.ParseInt(s, 10, 64); return v }

// newTenant creates a tenant as the super admin; body may set msp or parent_tenant_id.
func newTenant(t *testing.T, owner *client, body map[string]any) string {
	t.Helper()
	code, b, _ := owner.do("POST", "/api/v1/tenants", body)
	must(t, code, 201, b)
	return idOf(t, b)
}

// newUser creates a user in tenant tid as the super admin and signs them in.
func newUser(t *testing.T, owner *client, tid, email, role string) *client {
	t.Helper()
	code, b, _ := owner.do("POST", "/api/v1/users", map[string]string{"email": email, "name": "User " + role, "role": role, "password": testPassword}, TenantHeader, tid)
	must(t, code, 201, b)
	c, lb := owner.e.login(email, testPassword)
	if lb["_status"] != float64(200) {
		t.Fatalf("login %s: %v", email, lb)
	}
	return c
}

// enableMFA turns on TOTP for the signed-in user. The current session stays valid and verified.
func enableMFA(t *testing.T, c *client) {
	t.Helper()
	code, b, _ := c.do("POST", "/api/v1/auth/mfa/setup", map[string]any{})
	must(t, code, 200, b)
	prev, _ := auth.TOTPCode(b["secret"].(string), time.Now().Unix()/30-1)
	code, b, _ = c.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)
}

type mspFixture struct {
	e                *env
	owner            *client
	msp1, msp2       string // MSP tenants
	c1, c2           string // c1 is msp1's customer, c2 msp2's
	plain            string // a tenant outside any MSP
	m1               *client
	m1op, m1ta, m2   *client
	c1admin, c2admin *client
}

func newMSPFixture(t *testing.T) *mspFixture {
	e := newEnv(t)
	f := &mspFixture{e: e, owner: e.setup()}
	f.msp1 = newTenant(t, f.owner, map[string]any{"name": "Provider One", "msp": true})
	f.msp2 = newTenant(t, f.owner, map[string]any{"name": "Provider Two", "msp": true})
	f.c1 = newTenant(t, f.owner, map[string]any{"name": "Customer One", "parent_tenant_id": atoi(f.msp1)})
	f.c2 = newTenant(t, f.owner, map[string]any{"name": "Customer Two", "parent_tenant_id": atoi(f.msp2)})
	f.plain = newTenant(t, f.owner, map[string]any{"name": "Plain"})
	f.m1 = newUser(t, f.owner, f.msp1, "m1@example.com", store.RoleMSPAdmin)
	f.m1op = newUser(t, f.owner, f.msp1, "m1op@example.com", store.RoleMSPOperator)
	f.m1ta = newUser(t, f.owner, f.msp1, "m1ta@example.com", store.RoleTenantAdmin)
	f.m2 = newUser(t, f.owner, f.msp2, "m2@example.com", store.RoleMSPAdmin)
	f.c1admin = newUser(t, f.owner, f.c1, "c1@example.com", store.RoleTenantAdmin)
	f.c2admin = newUser(t, f.owner, f.c2, "c2@example.com", store.RoleTenantAdmin)
	return f
}

func monitorIn(t *testing.T, c *client, name string, hdr ...string) string {
	t.Helper()
	code, b, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": name, "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000}, hdr...)
	must(t, code, 201, b)
	return idOf(t, b)
}

func names(b map[string]any) string { return jsonString(b) }

func TestMSPSwitchOnlyIntoOwnCustomers(t *testing.T) {
	f := newMSPFixture(t)
	c1mon := monitorIn(t, f.c1admin, "c1-only-monitor")
	monitorIn(t, f.c2admin, "c2-only-monitor")
	monitorIn(t, f.m1, "msp1-own-monitor")

	// Without two-factor authentication an MSP admin cannot leave its own tenant.
	if code, b, _ := f.m1.do("GET", "/api/v1/monitors", nil, TenantHeader, f.c1); code != 404 {
		t.Fatalf("switch without MFA: %d %v", code, b)
	}
	if code, b, _ := f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)}); code != 403 || b["code"] != "mfa_enrollment_required" {
		t.Fatalf("session switch without MFA: %d %v", code, b)
	}
	if code, b, _ := f.m1.do("GET", "/api/v1/msp/customers", nil); code != 403 || b["code"] != "mfa_enrollment_required" {
		t.Fatalf("customer list without MFA: %d %v", code, b)
	}
	code, b, _ := f.m1.do("GET", "/api/v1/auth/tenants", nil)
	must(t, code, 200, b)
	if items := b["tenants"].([]any); len(items) != 1 || b["mfa_required"] != true {
		t.Fatalf("switchable tenants without MFA: %v", b)
	}

	enableMFA(t, f.m1)

	// Into its own customer, per request.
	code, b, _ = f.m1.do("GET", "/api/v1/monitors", nil, TenantHeader, f.c1)
	must(t, code, 200, b)
	if s := names(b); !strings.Contains(s, "c1-only-monitor") || strings.Contains(s, "msp1-own-monitor") || strings.Contains(s, "c2-only-monitor") {
		t.Fatalf("switched list: %s", s)
	}
	code, b, _ = f.m1.do("GET", "/api/v1/monitors/"+c1mon, nil, TenantHeader, f.c1)
	must(t, code, 200, b)
	created := monitorIn(t, f.m1, "made-by-msp", TenantHeader, f.c1)
	code, b, _ = f.c1admin.do("GET", "/api/v1/monitors/"+created, nil)
	must(t, code, 200, b)
	if b["monitor"].(map[string]any)["tenant_id"] != float64(atoi(f.c1)) {
		t.Fatalf("monitor made in the wrong tenant: %v", b)
	}

	// Never into a sibling MSP's customer, another MSP, a plain tenant, the platform tenant or a made-up id.
	for _, tid := range []string{f.c2, f.msp2, f.plain, "1", "9999", "0", "-3", "abc", f.c1 + "x", "+" + f.c2, f.c2 + ".0"} {
		if code, b, _ := f.m1.do("GET", "/api/v1/monitors", nil, TenantHeader, tid); code != 404 || strings.Contains(names(b), "monitor") {
			t.Errorf("header %q: %d %v", tid, code, b)
		}
		if code, b, _ := f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(tid)}); tid != "0" && atoi(tid) != 0 && code != 404 {
			t.Errorf("session switch to %q: %d %v", tid, code, b)
		}
	}
	// A plain tenant admin's header is ignored as before, and a customer admin cannot climb into its MSP.
	code, b, _ = f.c1admin.do("GET", "/api/v1/monitors", nil, TenantHeader, f.msp1)
	must(t, code, 200, b)
	if strings.Contains(names(b), "msp1-own-monitor") {
		t.Fatal("customer admin reached its MSP")
	}
	if code, b, _ := f.c1admin.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.msp1)}); code != 404 {
		t.Fatalf("customer admin switched to its MSP: %d %v", code, b)
	}

	// Switchable list: home and its own customers only.
	code, b, _ = f.m1.do("GET", "/api/v1/auth/tenants", nil)
	must(t, code, 200, b)
	if s := names(b); !strings.Contains(s, "Customer One") || strings.Contains(s, "Customer Two") || strings.Contains(s, "Plain") || strings.Contains(s, "Provider Two") {
		t.Fatalf("switchable tenants: %s", s)
	}

	// Session switch: every request then works in the customer, including the event stream's tenant.
	code, b, _ = f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)})
	must(t, code, 200, b)
	code, b, _ = f.m1.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, b)
	if b["switched"] != true || b["tenant"].(map[string]any)["name"] != "Customer One" || b["home_tenant_id"] != float64(atoi(f.msp1)) {
		t.Fatalf("me after switch: %v", b)
	}
	code, b, _ = f.m1.do("GET", "/api/v1/monitors", nil)
	must(t, code, 200, b)
	if !strings.Contains(names(b), "c1-only-monitor") {
		t.Fatalf("session switch not applied: %v", b)
	}
	// MSP-only and own-tenant-only actions stay closed while switched.
	if code, b, _ := f.m1.do("GET", "/api/v1/msp/customers", nil); code != 404 || b["code"] != "not_msp" {
		t.Fatalf("MSP view inside a customer: %d %v", code, b)
	}
	if code, b, _ := f.m1.do("POST", "/api/v1/tokens", map[string]any{"name": "x", "scopes": []string{"read"}}); code != 400 {
		t.Fatalf("token minted in a customer: %d %v", code, b)
	}
	for _, role := range []string{store.RoleMSPAdmin, store.RoleMSPOperator} {
		if code, b, _ := f.m1.do("POST", "/api/v1/users", map[string]string{"email": role + "@c1.example.com", "name": "x", "role": role, "password": testPassword}); code != 400 {
			t.Fatalf("%s created in a customer: %d %v", role, code, b)
		}
	}
	if code, b, _ := f.m1.do("POST", "/api/v1/users", map[string]string{"email": "s@c1.example.com", "name": "x", "role": store.RoleSuperAdmin, "password": testPassword}); code != 403 {
		t.Fatalf("super admin created by MSP: %d %v", code, b)
	}
	code, b, _ = f.m1.do("POST", "/api/v1/users", map[string]string{"email": "new-admin@c1.example.com", "name": "x", "role": store.RoleTenantAdmin, "password": testPassword})
	must(t, code, 201, b)
	if b["tenant_id"] != float64(atoi(f.c1)) {
		t.Fatalf("user created in the wrong tenant: %v", b)
	}
	if code, b, _ := f.m1.do("PUT", "/api/v1/tenants/"+f.c1+"/targets", map[string]any{"allow": []string{"0.0.0.0/0"}}); code != 403 {
		t.Fatalf("MSP changed a customer's scope: %d %v", code, b)
	}
	// The customer sees in its audit log that the MSP came in and acted.
	code, b, _ = f.c1admin.do("GET", "/api/v1/audit", nil)
	must(t, code, 200, b)
	if s := names(b); !strings.Contains(s, "tenant.enter") || !strings.Contains(s, "m1@example.com (MSP)") {
		t.Fatalf("customer audit: %s", s)
	}

	// The super admin moves the customer away: the saved switch stops applying at once.
	code, b, _ = f.owner.do("PUT", "/api/v1/tenants/"+f.c1+"/hierarchy", map[string]any{"msp": false, "parent_tenant_id": nil})
	must(t, code, 200, b)
	code, b, _ = f.m1.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, b)
	if b["switched"] != false || b["tenant"].(map[string]any)["id"] != float64(atoi(f.msp1)) {
		t.Fatalf("switch survived the move: %v", b)
	}
	if code, b, _ := f.m1.do("GET", "/api/v1/monitors", nil, TenantHeader, f.c1); code != 404 {
		t.Fatalf("header into a former customer: %d %v", code, b)
	}

	// API tokens never switch tenants.
	code, b, _ = f.m1.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{"read"}})
	must(t, code, 201, b)
	tc := f.e.client()
	tc.auth = b["token"].(string)
	code, b, _ = tc.do("GET", "/api/v1/monitors", nil, TenantHeader, f.c1)
	must(t, code, 200, b)
	if strings.Contains(names(b), "c1-only-monitor") {
		t.Fatal("token followed the tenant header")
	}
	if code, b, _ := tc.do("GET", "/api/v1/msp/customers", nil); code != 403 {
		t.Fatalf("token reached MSP view: %d %v", code, b)
	}

	// A session still waiting for its second factor cannot switch or read.
	pending, lb := f.e.login("m1@example.com", testPassword)
	if lb["mfa_required"] != true {
		t.Fatalf("login: %v", lb)
	}
	if code, _, _ := pending.do("GET", "/api/v1/monitors", nil, TenantHeader, f.c1); code != 401 {
		t.Fatalf("pending session read: %d", code)
	}
	if code, _, _ := pending.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)}); code != 401 {
		t.Fatalf("pending session switched: %d", code)
	}
}

func TestMSPCustomersAndOverview(t *testing.T) {
	f := newMSPFixture(t)
	enableMFA(t, f.m1)
	enableMFA(t, f.m1op)
	enableMFA(t, f.m2)
	ctx := context.Background()
	st := f.e.st
	for _, tid := range []string{f.c1, f.c2} {
		for i, sev := range []string{"critical", "warning"} {
			if _, _, err := st.OpenIncident(ctx, &store.Incident{TenantID: atoi(tid), Fingerprint: "fp" + strconv.Itoa(i), Severity: sev, Title: "incident-of-" + tid}); err != nil {
				t.Fatal(err)
			}
		}
	}
	monitorIn(t, f.c1admin, "c1-mon")
	monitorIn(t, f.c2admin, "c2-mon")

	// Customer list with roll-ups, own customers only.
	code, b, _ := f.m1.do("GET", "/api/v1/msp/customers", nil)
	must(t, code, 200, b)
	items := b["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("customers: %v", b)
	}
	c := items[0].(map[string]any)
	roll := c["rollup"].(map[string]any)
	if c["name"] != "Customer One" || roll["incidents"].(map[string]any)["open"] != float64(2) || roll["incidents"].(map[string]any)["critical"] != float64(1) || roll["monitors"].(map[string]any)["total"] != float64(1) {
		t.Fatalf("customer rollup: %v", c)
	}
	// Overview aggregates only the caller's customers.
	code, b, _ = f.m1.do("GET", "/api/v1/msp/overview", nil)
	must(t, code, 200, b)
	if s := names(b); strings.Contains(s, "incident-of-"+f.c2) || !strings.Contains(s, "incident-of-"+f.c1) || b["customers"] != float64(1) {
		t.Fatalf("overview: %s", s)
	}
	if tot := b["totals"].(map[string]any)["incidents"].(map[string]any); tot["open"] != float64(2) {
		t.Fatalf("totals: %v", tot)
	}
	if inc := b["incidents"].([]any); len(inc) != 2 || inc[0].(map[string]any)["tenant_name"] != "Customer One" {
		t.Fatalf("overview incidents: %v", inc)
	}
	if code, b, _ := f.m1.do("GET", "/api/v1/msp/overview?limit=1", nil); code != 200 || len(b["incidents"].([]any)) != 1 {
		t.Fatalf("overview limit: %d %v", code, b)
	}
	code, b, _ = f.m2.do("GET", "/api/v1/msp/overview", nil)
	must(t, code, 200, b)
	if s := names(b); strings.Contains(s, "incident-of-"+f.c1) {
		t.Fatalf("other MSP sees customer one: %s", s)
	}

	// Creating customers: the MSP admin may, its operator and tenant admin may not.
	for _, bad := range []map[string]any{{"name": ""}, {"name": strings.Repeat("x", 121)}, {"name": "a\nb"}, {"name": "ok", "parent_tenant_id": 1}, {"name": "ok", "msp": true}} {
		if code, b, _ := f.m1.do("POST", "/api/v1/msp/customers", bad); code != 400 {
			t.Errorf("bad customer %v: %d %v", bad, code, b)
		}
	}
	if code, b, _ := f.m1op.do("POST", "/api/v1/msp/customers", map[string]any{"name": "Nope"}); code != 403 {
		t.Fatalf("operator created a customer: %d %v", code, b)
	}
	if code, b, _ := f.m1op.do("GET", "/api/v1/msp/customers", nil); code != 200 {
		t.Fatalf("operator customer list: %d %v", code, b)
	}
	for _, c := range []*client{f.m1ta, f.c1admin, f.plainViewer(t)} {
		if code, b, _ := c.do("GET", "/api/v1/msp/overview", nil); code != 403 {
			t.Fatalf("non-MSP role read the overview: %d %v", code, b)
		}
	}
	// The MSP's target scope carries over to new customers, and is enforced inside them.
	code, b, _ = f.owner.do("PUT", "/api/v1/tenants/"+f.msp1+"/targets", map[string]any{"allow": []string{"198.51.100.0/24"}})
	must(t, code, 200, b)
	code, b, _ = f.m1.do("POST", "/api/v1/msp/customers", map[string]any{"name": "Customer Three"})
	must(t, code, 201, b)
	c3 := idOf(t, b)
	if jsonString(b["target_allow"]) != `["198.51.100.0/24"]` || b["parent_tenant_id"] != float64(atoi(f.msp1)) {
		t.Fatalf("new customer: %v", b)
	}
	if code, b, _ := f.m1.do("POST", "/api/v1/monitors", map[string]any{"name": "out", "kind": "tcp", "target": "203.0.113.9", "port": 443, "interval_s": 60}, TenantHeader, c3); code != 400 {
		t.Fatalf("customer escaped the MSP scope: %d %v", code, b)
	}
	if code, b, _ := f.m1.do("POST", "/api/v1/monitors", map[string]any{"name": "in", "kind": "tcp", "target": "198.51.100.7", "port": 443, "interval_s": 60}, TenantHeader, c3); code != 201 {
		t.Fatalf("in-scope monitor in a new customer: %d %v", code, b)
	}
	// The MSP audit log records the creation; the new customer's log records its origin.
	code, b, _ = f.m1.do("GET", "/api/v1/audit", nil)
	must(t, code, 200, b)
	if !strings.Contains(names(b), "msp.customer.create") {
		t.Fatalf("MSP audit: %v", b)
	}
}

// plainViewer is a viewer of the plain tenant.
func (f *mspFixture) plainViewer(t *testing.T) *client {
	return newUser(t, f.owner, f.plain, "pv"+strconv.FormatInt(time.Now().UnixNano(), 36)+"@example.com", store.RoleViewer)
}

func TestMSPRoleAndHierarchyRules(t *testing.T) {
	f := newMSPFixture(t)
	u := func(c *client, role string, hdr ...string) (int, map[string]any) {
		code, b, _ := c.do("POST", "/api/v1/users", map[string]string{"email": role + strconv.FormatInt(time.Now().UnixNano(), 36) + "@example.com", "name": "x", "role": role, "password": testPassword}, hdr...)
		return code, b
	}
	// A tenant admin of the MSP cannot hand out MSP roles (they reach every customer).
	for _, role := range []string{store.RoleMSPAdmin, store.RoleMSPOperator} {
		if code, b := u(f.m1ta, role); code != 403 {
			t.Fatalf("tenant admin granted %s: %d %v", role, code, b)
		}
	}
	if code, b := u(f.m1, store.RoleMSPOperator); code != 201 {
		t.Fatalf("msp admin adds an operator: %d %v", code, b)
	}
	if code, b := u(f.m1, store.RoleSuperAdmin); code != 403 {
		t.Fatalf("msp admin made a super admin: %d %v", code, b)
	}
	// MSP roles exist only in MSP tenants, even when a super admin asks.
	for _, tid := range []string{f.plain, f.c1, "1"} {
		if code, b := u(f.owner, store.RoleMSPAdmin, TenantHeader, tid); code != 400 {
			t.Fatalf("msp_admin in tenant %s: %d %v", tid, code, b)
		}
	}
	if code, b := u(f.owner, store.RoleSuperAdmin, TenantHeader, f.c1); code != 400 {
		t.Fatalf("super admin in a customer: %d %v", code, b)
	}
	// Promotion into an MSP role outside an MSP is refused too.
	code, b, _ := f.owner.do("GET", "/api/v1/users", nil, TenantHeader, f.c1)
	must(t, code, 200, b)
	cid := strconv.FormatInt(int64(b["items"].([]any)[0].(map[string]any)["id"].(float64)), 10)
	if code, b, _ := f.owner.do("PUT", "/api/v1/users/"+cid, map[string]any{"role": store.RoleMSPAdmin}, TenantHeader, f.c1); code != 400 {
		t.Fatalf("promoted a customer user to msp_admin: %d %v", code, b)
	}
	// A tenant admin of the MSP cannot demote or disable MSP staff above its rank.
	code, b, _ = f.owner.do("GET", "/api/v1/users", nil, TenantHeader, f.msp1)
	must(t, code, 200, b)
	for _, x := range b["items"].([]any) {
		m := x.(map[string]any)
		if store.IsMSPRole(m["role"].(string)) {
			id := strconv.FormatInt(int64(m["id"].(float64)), 10)
			if code, b, _ := f.m1ta.do("PUT", "/api/v1/users/"+id, map[string]any{"disabled": true}); code != 403 {
				t.Fatalf("tenant admin disabled %v: %d %v", m["email"], code, b)
			}
		}
	}

	// Tenant list shows the hierarchy.
	code, b, _ = f.owner.do("GET", "/api/v1/tenants", nil)
	must(t, code, 200, b)
	for _, x := range b["items"].([]any) {
		m := x.(map[string]any)
		if idOf(t, m) == f.c1 && m["parent_tenant_id"] != float64(atoi(f.msp1)) {
			t.Fatalf("c1 parent: %v", m)
		}
		if idOf(t, m) == f.msp1 && m["msp"] != true {
			t.Fatalf("msp1 flag: %v", m)
		}
	}
	// Creating tenants: a parent must be an MSP, an MSP has no parent.
	for _, body := range []map[string]any{
		{"name": "x", "parent_tenant_id": atoi(f.plain)},
		{"name": "x", "parent_tenant_id": atoi(f.c1)},
		{"name": "x", "parent_tenant_id": 9999},
		{"name": "x", "msp": true, "parent_tenant_id": atoi(f.msp1)},
	} {
		if code, b, _ := f.owner.do("POST", "/api/v1/tenants", body); code != 400 {
			t.Errorf("tenant %v: %d %v", body, code, b)
		}
	}
	// Hierarchy changes: only a super admin, by session, within the rules.
	h := func(c *client, id string, body map[string]any) (int, map[string]any) {
		code, b, _ := c.do("PUT", "/api/v1/tenants/"+id+"/hierarchy", body)
		return code, b
	}
	for _, c := range []*client{f.m1, f.m1ta, f.c1admin} {
		if code, b := h(c, f.plain, map[string]any{"msp": true}); code != 403 {
			t.Fatalf("non-super changed hierarchy: %d %v", code, b)
		}
	}
	cases := []struct {
		id   string
		body map[string]any
		want int
	}{
		{f.plain, map[string]any{"msp": false, "parent_tenant_id": atoi(f.plain)}, 400},
		{f.plain, map[string]any{"msp": false, "parent_tenant_id": atoi(f.c2)}, 400},
		{f.plain, map[string]any{"msp": true, "parent_tenant_id": atoi(f.msp1)}, 400},
		{f.msp1, map[string]any{"msp": false}, 409},                                // has customers and staff
		{"1", map[string]any{"msp": false, "parent_tenant_id": atoi(f.msp1)}, 409}, // has a super admin
		{f.c1, map[string]any{"msp": true, "parent_tenant_id": atoi(f.msp1)}, 400}, // a customer cannot be an MSP
		{"9999", map[string]any{"msp": true}, 404},
		{f.plain, map[string]any{"msp": false, "parent_tenant_id": atoi(f.msp2)}, 200},
		{f.plain, map[string]any{"msp": false}, 200},
		{f.plain, map[string]any{"msp": true}, 200},
	}
	for _, c := range cases {
		if code, b := h(f.owner, c.id, c.body); code != c.want {
			t.Errorf("hierarchy %s %v: %d %v, want %d", c.id, c.body, code, b, c.want)
		}
	}
	// API tokens cannot change the hierarchy, even a super admin's.
	code, b, _ = f.owner.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{"read"}})
	must(t, code, 201, b)
	tc := f.e.client()
	tc.auth = b["token"].(string)
	if code, b, _ := tc.do("PUT", "/api/v1/tenants/"+f.plain+"/hierarchy", map[string]any{"msp": false}); code != 403 {
		t.Fatalf("token changed hierarchy: %d %v", code, b)
	}
	// Super admins can use the MSP views from inside an MSP, not from elsewhere.
	if code, b, _ := f.owner.do("GET", "/api/v1/msp/customers", nil); code != 404 {
		t.Fatalf("super admin MSP view at home: %d %v", code, b)
	}
	if code, b, _ := f.owner.do("GET", "/api/v1/msp/customers", nil, TenantHeader, f.msp1); code != 200 || len(b["items"].([]any)) != 1 {
		t.Fatalf("super admin MSP view inside MSP: %d %v", code, b)
	}
	// Strict JSON on the new endpoints.
	for _, p := range []string{"/api/v1/auth/tenant", "/api/v1/msp/customers"} {
		if code, b, _ := f.m1.do("POST", p, map[string]any{"tenant_id": 1, "name": "x", "evil": true}); code != 400 {
			t.Errorf("unknown field on %s: %d %v", p, code, b)
		}
	}
}
