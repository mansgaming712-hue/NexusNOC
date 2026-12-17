package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/auth"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Wrong codes sent to turn two-factor off count toward the account lockout like wrong codes at sign-in, so a stolen
// session can't guess the second factor (or, for an account without a password, take it off) without limit.
func TestMFADisableGuessesCountTowardLockout(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/auth/mfa/setup", nil)
	must(t, code, 200, b)
	sec := b["secret"].(string)
	step := time.Now().Unix() / 30
	prev, _ := auth.TOTPCode(sec, step-1)
	code, b, _ = owner.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)

	cur, _ := auth.TOTPCode(sec, step)
	next, _ := auth.TOTPCode(sec, step+1)
	wrong := "000000"
	for wrong == cur || wrong == next {
		wrong = wrong[:5] + string(rune(wrong[5]+1))
	}
	for i := 0; i < LockAfter; i++ {
		if code, b, _ := owner.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"password": testPassword, "code": wrong}); code == 200 || code == 204 {
			t.Fatalf("wrong code accepted: %d %v", code, b)
		}
	}
	u, err := e.st.UserByEmail(context.Background(), "owner@example.com")
	if err != nil || u.LockedUntil <= store.Now() {
		t.Fatalf("account not locked after %d wrong codes: %v %+v", LockAfter, err, u)
	}
	// While locked, even the right code doesn't turn two-factor off.
	if code, b, _ := owner.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"password": testPassword, "code": next}); code == 204 {
		t.Fatalf("MFA turned off while locked: %v", b)
	}
	if u, _ := e.st.UserByEmail(context.Background(), "owner@example.com"); !u.MFAEnabled {
		t.Fatal("MFA was turned off")
	}
}

// Wrong current passwords sent to the password change count toward the lockout, so a stolen session can't be used
// to guess the account's password without limit.
func TestPasswordChangeGuessesCountTowardLockout(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	for i := 0; i < LockAfter; i++ {
		code, b, _ := owner.do("POST", "/api/v1/auth/password", map[string]string{"current": "not-the-password-" + idStr(int64(i)), "new": "another-long-passphrase-77"})
		must(t, code, 403, b)
	}
	u, err := e.st.UserByEmail(context.Background(), "owner@example.com")
	if err != nil || u.LockedUntil <= store.Now() {
		t.Fatalf("account not locked after %d wrong passwords: %v %+v", LockAfter, err, u)
	}
	if code, b, _ := owner.do("POST", "/api/v1/auth/password", map[string]string{"current": testPassword, "new": "another-long-passphrase-77"}); code == 204 {
		t.Fatalf("password changed while locked: %v", b)
	}
	// The open session itself keeps working; only further guesses wait for the lock to end.
	code, b, _ := owner.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, b)
}

// A SAML sign-in that is refused must not lift the account's lockout: otherwise whoever controls a tenant's identity
// provider could keep resetting the lockout of a local super admin, or of an account that outranks the administrator
// who configured it, and go on guessing its password.
func TestRefusedSAMLSignInKeepsLockout(t *testing.T) {
	se := newSSOEnv(t)
	ctx := context.Background()
	lock := func(email string) {
		t.Helper()
		for i := 0; i < LockAfter; i++ {
			c := se.client()
			c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "wrong-password-" + idStr(int64(i))})
		}
		se.api.loginIP = newLimiter(1000, time.Minute)
		if u, _ := se.st.UserByEmail(ctx, email); u.LockedUntil <= store.Now() {
			t.Fatalf("%s not locked: %+v", email, u)
		}
	}
	se.api.loginIP = newLimiter(1000, time.Minute)

	// The owner is a local super admin; its own IdP (saved by a super admin) still can't sign it in.
	idp := se.configureSAML(t, se.owner)
	lock("owner@example.com")
	c := se.browser()
	reqID := se.startSAML(t, c, 1)
	resp, _ := idp.Response(se.assertion(1, reqID, "owner@example.com"))
	if loc := se.finishSAML(t, c, 1, resp); loc != "/#/login?sso_error="+ssoDenied {
		t.Fatalf("local super admin: %s", loc)
	}
	if u, _ := se.st.UserByEmail(ctx, "owner@example.com"); u.LockedUntil <= store.Now() {
		t.Fatalf("refused SAML sign-in lifted the super admin's lockout: %+v", u)
	}

	// A super admin in tenant A outranks the tenant admin who configured A's IdP.
	code, b, _ := se.owner.do("POST", "/api/v1/users", map[string]string{"email": "boss@a.example", "name": "Boss", "role": "super_admin", "password": testPassword},
		"X-NexusNOC-Tenant", idStr(se.aID))
	must(t, code, 201, b)
	idpA := se.configureSAML(t, se.a)
	lock("boss@a.example")
	c = se.browser()
	reqID = se.startSAML(t, c, se.aID)
	resp, _ = idpA.Response(se.assertion(se.aID, reqID, "boss@a.example"))
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/login?sso_error="+ssoDenied {
		t.Fatalf("outranking account: %s", loc)
	}
	if u, _ := se.st.UserByEmail(ctx, "boss@a.example"); u.LockedUntil <= store.Now() {
		t.Fatalf("refused SAML sign-in lifted an outranking account's lockout: %+v", u)
	}

	// An account the IdP may reach is unlocked by its SAML sign-in, as documented.
	code, b, _ = se.a.do("POST", "/api/v1/users", map[string]string{"email": "op@a.example", "name": "Op", "role": "operator", "password": testPassword})
	must(t, code, 201, b)
	lock("op@a.example")
	c = se.browser()
	reqID = se.startSAML(t, c, se.aID)
	resp, _ = idpA.Response(se.assertion(se.aID, reqID, "op@a.example", "noc-ops"))
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/" {
		t.Fatalf("allowed account: %s", loc)
	}
	if u, _ := se.st.UserByEmail(ctx, "op@a.example"); u.LockedUntil != 0 || u.FailedLogins != 0 {
		t.Fatalf("allowed SAML sign-in did not lift the lockout: %+v", u)
	}
}

// A password sign-in to a disabled account is recorded in that account's tenant, where its administrators can see it,
// like every other failed sign-in to a known account.
func TestDisabledAccountLoginAuditedInItsTenant(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/users", map[string]string{"email": "gone@example.com", "name": "Gone", "role": "operator", "password": testPassword})
	must(t, code, 201, b)
	code, b, _ = owner.do("PUT", "/api/v1/users/"+idStr(int64(b["id"].(float64))), map[string]any{"disabled": true})
	must(t, code, 200, b)
	if _, lb := e.login("gone@example.com", testPassword); lb["_status"] != float64(401) {
		t.Fatalf("disabled account signed in: %v", lb)
	}
	list, err := e.st.ListAudit(context.Background(), 1, 0, 100, "auth.login")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.Actor == "gone@example.com" && a.Outcome == "failed" {
			return
		}
	}
	t.Fatalf("sign-in to the disabled account is not in its tenant's audit log: %+v", list)
}

// Every role, signed in with a browser session, gets the permission refusal from the route guard exactly on the
// routes whose permission its role lacks (internal/auth/rbac.go, docs/api.md), and never on the others.
func TestRoleRouteMatrix(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	e.api.apiRate = newLimiter(1<<20, time.Minute)
	m, err := e.st.CreateMSP(context.Background(), "MSP", "msp-matrix")
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]int64{"tenant_admin": 1, "operator": 1, "auditor": 1, "viewer": 1, "msp_admin": m.ID, "msp_operator": m.ID}
	for role, tenant := range roles {
		email := strings.ReplaceAll(role, "_", "") + "@example.com"
		code, b, _ := owner.do("POST", "/api/v1/users", map[string]string{"email": email, "name": role, "role": role, "password": testPassword},
			"X-NexusNOC-Tenant", idStr(tenant))
		must(t, code, 201, b)
		c, lb := e.login(email, testPassword)
		if lb["_status"] != float64(200) {
			t.Fatalf("%s login: %v", role, lb)
		}
		for _, rt := range e.api.table() {
			if rt.Perm == "" || rt.Path == "/api/v1/events" || (rt.Auth != "" && rt.Auth != "session") {
				continue
			}
			path := strings.NewReplacer("{id}", "999999", "{index}", "1", "{kind}", "asn").Replace(rt.Path)
			code, b, _ := c.do(rt.Method, path, map[string]any{})
			denied := code == 403 && b["error"] == "you do not have permission for this action"
			if want := !auth.RoleHas(role, rt.Perm); denied != want {
				t.Errorf("%s %s %s: %d %v (permission refusal expected: %v)", role, rt.Method, rt.Path, code, b, want)
			}
		}
	}
}
