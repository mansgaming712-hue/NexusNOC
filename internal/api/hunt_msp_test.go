package api

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/sso/ssotest"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// auditActions counts the action/outcome pairs of a tenant's audit log that start with prefix and whose actor
// contains actor.
func auditActions(t *testing.T, st *store.Store, tenantID int64, prefix, actor string) map[string]int {
	t.Helper()
	list, err := st.ListAudit(context.Background(), tenantID, 0, 1000, "")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, e := range list {
		if strings.HasPrefix(e.Action, prefix) && strings.Contains(e.Actor, actor) {
			out[e.Action+"/"+e.Outcome]++
		}
	}
	return out
}

// Changes to a switched user's own account (password, second factor, sessions, sign-out) belong to the user's own
// tenant's audit log: the customer the session happens to work in must not see them, and the MSP must.
func TestSwitchedAccountEventsAuditedAtHome(t *testing.T) {
	f := newMSPFixture(t)
	enableMFA(t, f.m1)
	code, b, _ := f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)})
	must(t, code, 200, b)
	code, b, _ = f.m1.do("POST", "/api/v1/auth/password", map[string]string{"current": "wrong-" + testPassword, "new": testPassword + "-new"})
	must(t, code, 403, b)
	code, b, _ = f.m1.do("POST", "/api/v1/auth/password", map[string]string{"current": testPassword, "new": testPassword + "-new"})
	must(t, code, 204, b)
	code, b, _ = f.m1.do("DELETE", "/api/v1/auth/sessions", nil)
	must(t, code, 204, b)
	code, b, _ = f.m1.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"password": "wrong", "code": "000000"})
	must(t, code, 403, b)
	code, b, _ = f.m1.do("POST", "/api/v1/auth/logout", nil)
	must(t, code, 204, b)

	if got := auditActions(t, f.e.st, atoi(f.c1), "auth.", "m1@"); len(got) != 0 {
		t.Fatalf("customer log holds the MSP user's account events: %v", got)
	}
	home := auditActions(t, f.e.st, atoi(f.msp1), "auth.", "m1@")
	for _, want := range []string{"auth.password_change/failed", "auth.password_change/ok", "auth.sessions_revoke/ok", "auth.mfa_disable/failed", "auth.logout/ok"} {
		if home[want] == 0 {
			t.Errorf("MSP log misses %s: %v", want, home)
		}
	}
}

// A tenant admin of an MSP tenant must not be able to lock the MSP's staff (who outrank it) out of signing in by
// requiring single sign-on through an identity provider that may not sign them in.
func TestSSORequiredCannotLockOutHigherRanks(t *testing.T) {
	e := newEnv(t)
	e.api.Cfg.PublicURL = e.srv.URL
	e.api.spKeyGen = testSPKey
	owner := e.setup()
	msp := newTenant(t, owner, map[string]any{"name": "Provider", "msp": true})
	mspAdmin := newUser(t, owner, msp, "boss@msp.example", store.RoleMSPAdmin)
	ta := newUser(t, owner, msp, "ta@msp.example", store.RoleTenantAdmin)
	newUser(t, owner, msp, "op@msp.example", store.RoleOperator)
	idp, err := ssotest.NewIdP("https://idp.example.test/metadata")
	if err != nil {
		t.Fatal(err)
	}
	cfg := samlConfig(idp)
	cfg["sso_required"] = true
	code, b, _ := ta.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	// The operator is within the tenant admin's IdP's reach: password sign-in is off for it.
	if _, lb := e.login("op@msp.example", testPassword); lb["_status"] != float64(403) || lb["code"] != "sso_required" {
		t.Fatalf("operator: %v", lb)
	}
	// The MSP admin is not (the IdP can never sign it in), so it keeps its password.
	if _, lb := e.login("boss@msp.example", testPassword); lb["_status"] != float64(200) {
		t.Fatalf("MSP admin locked out by a tenant admin's SSO requirement: %v", lb)
	}
	// Saved by the MSP admin, the requirement covers the MSP admin too.
	code, b, _ = mspAdmin.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	if _, lb := e.login("boss@msp.example", testPassword); lb["_status"] != float64(403) || lb["code"] != "sso_required" {
		t.Fatalf("MSP admin under its own requirement: %v", lb)
	}
}

// The 500-customer cap of an MSP also holds when a super admin moves an existing tenant under it.
func TestHierarchyMoveRespectsCustomerCap(t *testing.T) {
	f := newMSPFixture(t)
	tx, err := f.e.st.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range store.MaxChildTenants - 1 { // msp1 already has c1
		if _, err := tx.Exec(`INSERT INTO tenants(name, slug, created_at, parent_tenant_id) VALUES ('k', ?, 1, ?)`, "k-"+strconv.Itoa(i), atoi(f.msp1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	code, b, _ := f.owner.do("PUT", "/api/v1/tenants/"+f.plain+"/hierarchy", map[string]any{"msp": false, "parent_tenant_id": atoi(f.msp1)})
	if code != 409 || b["code"] != "quota" {
		t.Fatalf("move under a full MSP: %d %v", code, b)
	}
	if got, _ := f.e.st.GetTenant(context.Background(), atoi(f.plain)); got.ParentID != nil {
		t.Fatalf("moved anyway: %+v", got)
	}
	// Rewriting a customer that is already there is not a new customer.
	code, b, _ = f.owner.do("PUT", "/api/v1/tenants/"+f.c1+"/hierarchy", map[string]any{"msp": false, "parent_tenant_id": atoi(f.msp1)})
	must(t, code, 200, b)
}
