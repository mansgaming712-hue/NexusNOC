package store

import (
	"context"
	"errors"
	"testing"
)

func TestSSOConfigTenantIsolation(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "Alpha", "alpha")
	b, _ := s.CreateTenant(ctx, "Beta", "beta")
	if _, err := s.SSOConfig(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty config: %v", err)
	}
	ca := &SSOConfig{TenantID: a.ID, SAMLEnabled: true, SAMLIdPEntityID: "https://idp.alpha.test", LDAPBindPassEnc: "v1:sealed",
		GroupRoles: []SSOGroupRole{{Group: "ops", Role: RoleOperator}}, DefaultRole: RoleViewer, JIT: true, SSORequired: true,
		MaxRole: RoleTenantAdmin, Domains: []string{"Alpha.test"}}
	if err := s.SaveSSOConfig(ctx, ca); err != nil {
		t.Fatal(err)
	}
	got, err := s.SSOConfig(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.SAMLEnabled || got.SAMLIdPEntityID != "https://idp.alpha.test" || len(got.GroupRoles) != 1 || got.GroupRoles[0].Role != RoleOperator ||
		got.MaxRole != RoleTenantAdmin || !got.JIT || !got.SSORequired || len(got.Domains) != 1 || got.Domains[0] != "alpha.test" {
		t.Fatalf("round trip %+v", got)
	}
	if _, err := s.SSOConfig(ctx, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("tenant b sees a config: %v", err)
	}
	// A domain belongs to one tenant.
	if err := s.SaveSSOConfig(ctx, &SSOConfig{TenantID: b.ID, Domains: []string{"ALPHA.test"}}); !errors.Is(err, ErrDomainTaken) {
		t.Fatalf("domain theft: %v", err)
	}
	if _, err := s.SSOConfig(ctx, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("failed save left a config behind")
	}
	if id, err := s.SSOTenantByDomain(ctx, "alpha.TEST"); err != nil || id != a.ID {
		t.Fatalf("domain lookup %d %v", id, err)
	}
	if req, _ := s.SSORequired(ctx, a.ID); !req {
		t.Fatal("sso required not reported")
	}
	if req, _ := s.SSORequired(ctx, b.ID); req {
		t.Fatal("sso required leaked to tenant b")
	}
	// Required without an enabled method does not lock anyone out.
	ca.SAMLEnabled = false
	if err := s.SaveSSOConfig(ctx, ca); err != nil {
		t.Fatal(err)
	}
	if req, _ := s.SSORequired(ctx, a.ID); req {
		t.Fatal("required with no method enabled")
	}
	if tn, err := s.TenantBySlug(ctx, "ALPHA"); err != nil || tn.ID != a.ID {
		t.Fatalf("slug %v %v", tn, err)
	}
	if err := s.DeleteSSOConfig(ctx, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete other: %v", err)
	}
	if err := s.DeleteSSOConfig(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SSOTenantByDomain(ctx, "alpha.test"); !errors.Is(err, ErrNotFound) {
		t.Fatal("domain survived delete")
	}
}

func TestSAMLReplayStore(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "Alpha", "alpha")
	b, _ := s.CreateTenant(ctx, "Beta", "beta")
	exp := Now() + 60_000
	if err := s.ConsumeSAMLAssertion(ctx, a.ID, "id-1", exp); err != nil {
		t.Fatal(err)
	}
	if err := s.ConsumeSAMLAssertion(ctx, a.ID, "id-1", exp); !errors.Is(err, ErrReplayed) {
		t.Fatalf("replay: %v", err)
	}
	if err := s.ConsumeSAMLAssertion(ctx, b.ID, "id-1", exp); err != nil {
		t.Fatalf("other tenant: %v", err)
	}
	// Expired records are purged, so the table doesn't grow without bound.
	if err := s.ConsumeSAMLAssertion(ctx, a.ID, "id-old", Now()-1); err != nil {
		t.Fatal(err)
	}
	if err := s.ConsumeSAMLAssertion(ctx, a.ID, "id-2", exp); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_saml_replay WHERE assertion_id = 'id-old'`).Scan(&n)
	if n != 0 {
		t.Fatal("expired record kept")
	}
}

func TestProvisionAndLinkSSOUser(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "Alpha", "alpha")
	b, _ := s.CreateTenant(ctx, "Beta", "beta")
	u := &User{TenantID: a.ID, Email: "New@Alpha.test", Name: "New", Role: RoleViewer, PasswordHash: "ignored"}
	if err := s.ProvisionSSOUser(ctx, u, "saml", "nameid-1"); err != nil {
		t.Fatal(err)
	}
	got, err := s.UserByEmail(ctx, "new@alpha.test")
	if err != nil || got.PasswordHash != "" || got.TenantID != a.ID {
		t.Fatalf("provisioned %+v %v", got, err)
	}
	if src, sub, err := s.UserAuthSource(ctx, a.ID, u.ID); err != nil || src != "saml" || sub != "nameid-1" {
		t.Fatalf("source %s %s %v", src, sub, err)
	}
	if _, _, err := s.UserAuthSource(ctx, b.ID, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("auth source visible across tenants")
	}
	sess := &Session{IDHash: "h1", UserID: u.ID, MFAOK: true, CreatedAt: Now(), ExpiresAt: Now() + 60_000}
	if err := s.CreateSession(ctx, got, sess); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkSSOUser(ctx, b.ID, u.ID, "ldap", "x", RoleTenantAdmin); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant link: %v", err)
	}
	if err := s.LinkSSOUser(ctx, a.ID, u.ID, "saml", "nameid-1", RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "h1"); err != nil {
		t.Fatal("unchanged role dropped sessions")
	}
	if err := s.LinkSSOUser(ctx, a.ID, u.ID, "saml", "nameid-1", RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "h1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("role change kept old sessions")
	}
	got, _ = s.UserByID(ctx, u.ID)
	if got.Role != RoleOperator {
		t.Fatalf("role %s", got.Role)
	}
	srcs, err := s.UserAuthSources(ctx, a.ID)
	if err != nil || srcs[u.ID] != "saml" {
		t.Fatalf("sources %v %v", srcs, err)
	}
	if srcs, _ := s.UserAuthSources(ctx, b.ID); len(srcs) != 0 {
		t.Fatal("other tenant's users listed")
	}
}
