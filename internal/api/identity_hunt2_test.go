package api

import (
	"context"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/sso/ssotest"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Only a super admin sets a tenant's sign-in domains, which also limit the emails its identity provider may assert.
// A tenant admin who can't clear them with PUT must not be able to clear them by deleting the configuration and
// saving a new one either.
func TestSSODeleteKeepsSuperAdminDomains(t *testing.T) {
	se := newSSOEnv(t)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	cfg := samlConfig(idp)
	cfg["domains"] = []string{"a.example"}
	code, b, _ := se.owner.do("PUT", "/api/v1/sso", cfg, "X-NexusNOC-Tenant", idStr(se.aID))
	must(t, code, 200, b)

	code, b, _ = se.a.do("DELETE", "/api/v1/sso", nil)
	must(t, code, 403, b)
	if ds, err := se.st.SSOConfig(context.Background(), se.aID); err != nil || len(ds.Domains) != 1 {
		t.Fatalf("domains after refused delete: %v %+v", err, ds)
	}
	if !hasAudit(se.audit(t, se.aID, "sso.config_delete"), "tenant:"+idStr(se.aID), "denied") {
		t.Fatal("refused delete not audited")
	}

	// A super admin may delete it, and a tenant admin may delete a configuration without domains.
	code, b, _ = se.owner.do("DELETE", "/api/v1/sso", nil, "X-NexusNOC-Tenant", idStr(se.aID))
	must(t, code, 204, b)
	delete(cfg, "domains")
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	code, b, _ = se.a.do("DELETE", "/api/v1/sso", nil)
	must(t, code, 204, b)
}

// An email domain that belongs to one tenant can't be taken by another tenant's administrator creating an account
// by hand, just as another tenant's identity provider can't provision it.
func TestCreateUserRespectsOtherTenantsDomains(t *testing.T) {
	se := newSSOEnv(t)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	cfg := samlConfig(idp)
	cfg["domains"] = []string{"a-corp.example"}
	code, b, _ := se.owner.do("PUT", "/api/v1/sso", cfg, "X-NexusNOC-Tenant", idStr(se.aID))
	must(t, code, 200, b)

	user := map[string]string{"email": "newhire@A-Corp.example", "name": "New", "role": "viewer", "password": testPassword}
	code, b, _ = se.b.do("POST", "/api/v1/users", user)
	must(t, code, 400, b)
	if _, err := se.st.UserByEmail(context.Background(), "newhire@a-corp.example"); err == nil {
		t.Fatal("account created in another tenant's domain")
	}
	// The owning tenant's administrator, and a super admin, still can.
	code, b, _ = se.a.do("POST", "/api/v1/users", user)
	must(t, code, 201, b)
	user["email"] = "other@a-corp.example"
	code, b, _ = se.owner.do("POST", "/api/v1/users", user, "X-NexusNOC-Tenant", idStr(se.bID))
	must(t, code, 201, b)
	// Unclaimed domains are unaffected.
	user["email"] = "someone@unclaimed.example"
	code, b, _ = se.b.do("POST", "/api/v1/users", user)
	must(t, code, 201, b)
}

// An account created by single sign-on has no password, so a password change from its session can't be a guess and
// must not count toward the lockout, which would also block its directory sign-in.
func TestPasswordChangeWithoutPasswordDoesNotLock(t *testing.T) {
	se := newSSOEnv(t)
	se.api.PolicyFor = func(int64) *policy.Policy { return policy.AllowAll() }
	kp, _ := ssotest.NewKeyPair("ldap", "127.0.0.1")
	dir, err := ssotest.NewLDAPServer(&kp.TLS, false,
		ssotest.Entry{DN: "cn=svc,dc=a,dc=example", Password: "svc-secret"},
		ssotest.Entry{DN: "uid=bob,dc=a,dc=example", Password: "bob-secret", Attrs: map[string][]string{"uid": {"bob"}, "mail": {"bob@a.example"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.Close)
	code, b, _ := se.a.do("PUT", "/api/v1/sso", map[string]any{"saml": map[string]any{},
		"ldap": map[string]any{"enabled": true, "url": "ldap://" + dir.Addr, "start_tls": true, "ca_cert": kp.CertPEM, "bind_dn": "cn=svc,dc=a,dc=example",
			"bind_password": "svc-secret", "base_dn": "dc=a,dc=example", "user_filter": "(uid={username})"},
		"default_role": "viewer", "jit": true})
	must(t, code, 200, b)
	login := func() *client {
		t.Helper()
		c := se.client()
		code, b, _ := c.do("POST", "/api/v1/sso/ldap/login", map[string]any{"tenant_id": se.aID, "username": "bob", "password": "bob-secret"})
		must(t, code, 200, b)
		c.csrf = b["csrf"].(string)
		return c
	}
	c := login()
	for i := 0; i < LockAfter+1; i++ {
		code, b, _ := c.do("POST", "/api/v1/auth/password", map[string]string{"current": "", "new": "another-long-passphrase-77"})
		must(t, code, 403, b)
	}
	if u := mustUser(t, se.st, "bob@a.example"); u.LockedUntil > store.Now() || u.FailedLogins != 0 {
		t.Fatalf("password change on a passwordless account counted toward the lockout: %+v", u)
	}
	login()
}
