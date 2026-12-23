package api

import (
	"context"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/sso/ssotest"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/ticket"
)

// Cross-feature tests for the enterprise features working together: MSP
// staff switched into a customer act on that customer's single sign-on,
// flows, correlation and tickets with the permissions of the matching
// customer role, and nothing leaks back to the MSP tenant.

func withTickets(t *testing.T, e *env) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w := &ticket.Worker{Store: e.st, Box: e.api.Box, Policy: e.api.Policy, PolicyFor: e.api.PolicyFor, CorrelationKey: ticket.InstallationKey("k"),
		Log: e.api.Log, Backoff: time.Millisecond, Timeout: time.Second}
	w.Start(ctx, 1)
	t.Cleanup(func() { cancel(); w.Wait() })
	e.api.Tickets = w
	e.api.Alerts.Hook = w
}

func TestMSPRolesAcrossEnterpriseFeatures(t *testing.T) {
	f := newMSPFixture(t)
	withTickets(t, f.e)
	if err := f.e.api.Scopes.Set(atoi(f.c1), []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	enableMFA(t, f.m1)
	enableMFA(t, f.m1op)
	viewer := newUser(t, f.owner, f.c1, "c1-viewer@example.com", store.RoleViewer)
	auditor := newUser(t, f.owner, f.c1, "c1-auditor@example.com", store.RoleAuditor)
	in := []string{TenantHeader, f.c1}
	ldapCfg := map[string]any{"saml": map[string]any{}, "ldap": map[string]any{"enabled": true, "url": "ldaps://dc.c1.example", "bind_dn": "cn=svc,dc=c1",
		"bind_password": "c1-bind", "base_dn": "dc=c1", "user_filter": "(uid={username})"},
		"group_roles": []map[string]string{{"group": "c1-noc", "role": store.RoleOperator}}, "default_role": store.RoleViewer, "jit": true}
	ticketReq := map[string]any{"name": "C1 Jira", "kind": "jira", "settings": isoTicketSettings(), "credentials": map[string]any{"token": "c1-token"}}

	ticketReq2 := map[string]any{"name": "C1 Jira (NOC)", "kind": "jira", "settings": isoTicketSettings(), "credentials": map[string]any{"token": "c1-token"}}

	type call struct {
		who          string
		c            *client
		hdr          []string
		method, path string
		body         any
		want         int
	}
	calls := []call{
		// Single sign-on: sso:manage is a tenant admin's, so the MSP admin has it in its customer and the MSP operator does not.
		{"msp_admin", f.m1, in, "PUT", "/api/v1/sso", ldapCfg, 200},
		{"msp_admin", f.m1, in, "GET", "/api/v1/sso", nil, 200},
		{"msp_operator", f.m1op, in, "GET", "/api/v1/sso", nil, 403},
		{"viewer", viewer, nil, "GET", "/api/v1/sso", nil, 403},
		{"auditor", auditor, nil, "PUT", "/api/v1/sso", ldapCfg, 403},
		// Flows: enrolling exporters needs snmp:manage (admins); reading needs read.
		{"msp_admin", f.m1, in, "POST", "/api/v1/flows/exporters", map[string]any{"name": "c1 edge", "address": "192.0.2.1"}, 201},
		{"msp_operator", f.m1op, in, "POST", "/api/v1/flows/exporters", map[string]any{"name": "c1 core", "address": "192.0.2.2"}, 403},
		{"msp_operator", f.m1op, in, "GET", "/api/v1/flows/top", nil, 200},
		{"viewer", viewer, nil, "GET", "/api/v1/flows/exporters", nil, 200},
		{"viewer", viewer, nil, "POST", "/api/v1/flows/exporters", map[string]any{"name": "c1 core", "address": "192.0.2.2"}, 403},
		// Correlation: settings need alerts:write (operators and up).
		{"msp_operator", f.m1op, in, "PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 300}, 200},
		{"viewer", viewer, nil, "PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 60}, 403},
		{"auditor", auditor, nil, "PUT", "/api/v1/correlation/settings", map[string]any{"window_s": 60}, 403},
		{"viewer", viewer, nil, "GET", "/api/v1/correlation/graph", nil, 200},
		// Tickets: managing integrations needs alerts:write and a session.
		{"msp_admin", f.m1, in, "POST", "/api/v1/ticket-integrations", ticketReq, 201},
		{"msp_operator", f.m1op, in, "POST", "/api/v1/ticket-integrations", ticketReq2, 201},
		{"viewer", viewer, nil, "POST", "/api/v1/ticket-integrations", ticketReq, 403},
		{"auditor", auditor, nil, "POST", "/api/v1/ticket-integrations", ticketReq, 403},
		{"viewer", viewer, nil, "GET", "/api/v1/ticket-integrations", nil, 200},
	}
	for _, c := range calls {
		code, b, _ := c.c.do(c.method, c.path, c.body, c.hdr...)
		if code != c.want {
			t.Errorf("%s: %s %s answered %d, want %d: %v", c.who, c.method, c.path, code, c.want, b)
		}
	}

	// Everything the MSP staff did landed in the customer, not in the MSP's own tenant.
	ctx := context.Background()
	if cfg, err := f.e.st.SSOConfig(ctx, atoi(f.c1)); err != nil || cfg.LDAPBindDN != "cn=svc,dc=c1" {
		t.Fatalf("customer SSO configuration: %+v %v", cfg, err)
	}
	if _, err := f.e.st.SSOConfig(ctx, atoi(f.msp1)); err == nil {
		t.Fatal("the MSP tenant got the customer's SSO configuration")
	}
	set, _ := f.e.api.Alerts.CorrelationSettings(ctx, atoi(f.c1))
	if set.WindowS != 300 {
		t.Fatalf("customer correlation window %d", set.WindowS)
	}
	if home, _ := f.e.api.Alerts.CorrelationSettings(ctx, atoi(f.msp1)); home.WindowS == 300 {
		t.Fatal("the MSP tenant's correlation settings changed")
	}
	count := func(c *client, path string, hdr ...string) int {
		code, b, _ := c.do("GET", path, nil, hdr...)
		must(t, code, 200, b)
		if list, ok := b["items"].([]any); ok {
			return len(list)
		}
		if list, ok := b["exporters"].([]any); ok {
			return len(list)
		}
		return -1
	}
	if n := count(f.c1admin, "/api/v1/ticket-integrations"); n != 2 {
		t.Fatalf("customer admin sees %d ticket integrations, want 2", n)
	}
	if n := count(f.m1, "/api/v1/ticket-integrations"); n != 0 {
		t.Fatalf("MSP admin at home sees %d of the customer's ticket integrations", n)
	}
	if n := count(f.c1admin, "/api/v1/flows/exporters"); n != 1 {
		t.Fatalf("customer admin sees %d exporters, want 1", n)
	}
	if n := count(f.m1, "/api/v1/flows/exporters"); n != 0 {
		t.Fatalf("MSP admin at home sees %d of the customer's exporters", n)
	}
	// Another MSP's admin, and the customer of another MSP, see none of it.
	enableMFA(t, f.m2)
	if code, _, _ := f.m2.do("GET", "/api/v1/ticket-integrations", nil, TenantHeader, f.c1); code != 404 {
		t.Fatalf("other MSP reached the customer: %d", code)
	}
	if n := count(f.c2admin, "/api/v1/ticket-integrations"); n != 0 {
		t.Fatalf("another MSP's customer sees %d integrations", n)
	}
}

// Sign-ins through single sign-on get only the roles their tenant may hold:
// MSP roles only in an MSP tenant and only through an explicit group mapping,
// never a super admin in a customer tenant.
func TestSSOMSPRoleRules(t *testing.T) {
	f := newMSPFixture(t)
	f.e.api.Cfg.PublicURL = f.e.srv.URL
	f.e.api.spKeyGen = testSPKey
	enableMFA(t, f.m1)
	in := []string{TenantHeader, f.c1}
	cfg := func(group, role, def string) map[string]any {
		return map[string]any{"saml": map[string]any{}, "ldap": map[string]any{},
			"group_roles": []map[string]string{{"group": group, "role": role}}, "default_role": def, "jit": true}
	}
	for _, tc := range []struct {
		name string
		c    *client
		hdr  []string
		body map[string]any
		want int
	}{
		{"MSP admin maps a group to msp_operator in its own MSP", f.m1, nil, cfg("noc", store.RoleMSPOperator, store.RoleViewer), 200},
		{"MSP role as the default role", f.m1, nil, cfg("noc", store.RoleOperator, store.RoleMSPOperator), 400},
		{"MSP role in a customer tenant", f.m1, in, cfg("noc", store.RoleMSPAdmin, store.RoleViewer), 400},
		{"MSP default role in a customer tenant", f.m1, in, cfg("noc", store.RoleOperator, store.RoleMSPOperator), 400},
		{"tenant admin mapping in a customer", f.m1, in, cfg("noc", store.RoleTenantAdmin, store.RoleViewer), 200},
		{"super admin in a customer tenant", f.owner, in, cfg("noc", store.RoleSuperAdmin, store.RoleViewer), 400},
		{"MSP role in a plain tenant", f.owner, []string{TenantHeader, f.plain}, cfg("noc", store.RoleMSPAdmin, store.RoleViewer), 400},
		{"MSP admin's own role is above a tenant admin, so a tenant admin of the MSP can't map it", f.m1ta, nil, cfg("noc", store.RoleMSPOperator, store.RoleViewer), 403},
	} {
		if code, b, _ := tc.c.do("PUT", "/api/v1/sso", tc.body, tc.hdr...); code != tc.want {
			t.Errorf("%s: %d, want %d: %v", tc.name, code, tc.want, b)
		}
	}
	code, b, _ := f.m1.do("GET", "/api/v1/sso", nil, in...)
	must(t, code, 200, b)
	for _, r := range b["assignable_roles"].([]any) {
		if store.IsMSPRole(r.(string)) || r == store.RoleSuperAdmin {
			t.Fatalf("customer offers role %v: %v", r, b["assignable_roles"])
		}
	}
	code, b, _ = f.m1.do("GET", "/api/v1/sso", nil)
	must(t, code, 200, b)
	if !hasString(b["assignable_roles"], store.RoleMSPOperator) {
		t.Fatalf("MSP tenant does not offer msp_operator: %v", b["assignable_roles"])
	}

	// A directory sign-in lands in the customer with the mapped customer role.
	f.e.api.PolicyFor = func(int64) *policy.Policy { return policy.AllowAll() }
	kp, err := ssotest.NewKeyPair("ldap", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := ssotest.NewLDAPServer(&kp.TLS, true,
		ssotest.Entry{DN: "cn=svc,dc=c1", Password: "svc-secret"},
		ssotest.Entry{DN: "uid=carol,dc=c1", Password: "carol-secret", Attrs: map[string][]string{
			"uid": {"carol"}, "mail": {"carol@c1.example"}, "cn": {"Carol"}, "memberOf": {"cn=noc,dc=c1"}}},
		ssotest.Entry{DN: "uid=dan,dc=c1", Password: "dan-secret", Attrs: map[string][]string{
			"uid": {"dan"}, "mail": {"dan@c1.example"}, "cn": {"Dan"}, "memberOf": {"cn=noc,dc=c1"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.Close)
	body := cfg("noc", store.RoleTenantAdmin, "")
	body["ldap"] = map[string]any{"enabled": true, "url": "ldaps://" + dir.Addr, "ca_cert": kp.CertPEM, "bind_dn": "cn=svc,dc=c1",
		"bind_password": "svc-secret", "base_dn": "dc=c1", "user_filter": "(uid={username})"}
	code, b, _ = f.m1.do("PUT", "/api/v1/sso", body, in...)
	must(t, code, 200, b)
	login := func(user, pw string) (int, map[string]any, *client) {
		c := f.e.client()
		code, b, _ := c.do("POST", "/api/v1/sso/ldap/login", map[string]any{"tenant_id": atoi(f.c1), "username": user, "password": pw})
		if code == 200 {
			c.csrf = b["csrf"].(string)
		}
		return code, b, c
	}
	code, b, carol := login("carol", "carol-secret")
	must(t, code, 200, b)
	_, me, _ := carol.do("GET", "/api/v1/auth/me", nil)
	u := me["user"].(map[string]any)
	if u["role"] != store.RoleTenantAdmin || int64(me["tenant"].(map[string]any)["id"].(float64)) != atoi(f.c1) {
		t.Fatalf("provisioned %v in %v", u, me["tenant"])
	}
	// The provisioned customer admin can't enter other tenants.
	if code, _, _ := carol.do("GET", "/api/v1/monitors", nil, TenantHeader, f.msp1); code == 200 {
		if _, b, _ := carol.do("GET", "/api/v1/auth/me", nil, TenantHeader, f.msp1); int64(b["tenant"].(map[string]any)["id"].(float64)) != atoi(f.c1) {
			t.Fatal("customer admin acted in the MSP tenant")
		}
	}

	// A stored mapping that no longer fits the tenant (written behind the API's back) gives no MSP role at sign-in.
	if _, err := f.e.st.DB.Exec(`UPDATE sso_configs SET group_roles = ? WHERE tenant_id = ?`, `[{"group":"noc","role":"msp_admin"}]`, atoi(f.c1)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.st.DB.Exec(`UPDATE sso_configs SET max_role = ? WHERE tenant_id = ?`, store.RoleMSPAdmin, atoi(f.c1)); err != nil {
		t.Fatal(err)
	}
	code, b, _ = login("dan", "dan-secret")
	if code == 200 {
		t.Fatalf("sign-in with an MSP role in a customer tenant: %v", b)
	}
	if _, err := f.e.st.UserByEmail(context.Background(), "dan@c1.example"); err == nil {
		t.Fatal("an account was provisioned with an MSP role in a customer tenant")
	}
}

func hasString(v any, s string) bool {
	list, _ := v.([]any)
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
