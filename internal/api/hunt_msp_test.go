package api

import (
	"context"
	"strings"
	"testing"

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
