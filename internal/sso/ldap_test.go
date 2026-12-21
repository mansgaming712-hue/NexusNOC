package sso_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/mansgaming712-hue/nexusnoc/internal/sso"
	"github.com/mansgaming712-hue/nexusnoc/internal/sso/ssotest"
)

const (
	svcDN   = "cn=svc,dc=example,dc=com"
	aliceDN = "uid=alice,ou=people,dc=example,dc=com"
)

func directory() []ssotest.Entry {
	return []ssotest.Entry{
		{DN: svcDN, Password: "svc-secret"},
		{DN: aliceDN, Password: "alice-secret", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"alice"}, "mail": {"Alice@Example.com"}, "displayName": {"Alice Anders"},
			"memberOf": {"cn=noc-admins,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com"},
		}},
		{DN: "uid=bob,ou=people,dc=example,dc=com", Password: "bob-secret", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"bob"}, "cn": {"Bob B"}, "mail": {"bob@example.com"},
		}},
		{DN: "uid=*,ou=people,dc=example,dc=com", Password: "star-secret", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"*"}, "mail": {"star@example.com"},
		}},
		{DN: "uid=dup1,ou=people,dc=example,dc=com", Password: "x", Attrs: map[string][]string{"objectClass": {"person"}, "uid": {"dup"}}},
		{DN: "uid=dup2,ou=people,dc=example,dc=com", Password: "x", Attrs: map[string][]string{"objectClass": {"person"}, "uid": {"dup"}}},
	}
}

type ldapFixture struct {
	srv    *ssotest.LDAPServer
	client *sso.LDAPClient
	set    sso.LDAPSettings
}

func allowAll(network, address string, c syscall.RawConn) error { return nil }

func newLDAP(t *testing.T, mode string) *ldapFixture {
	t.Helper()
	kp, err := ssotest.NewKeyPair("ldap", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ssotest.NewLDAPServer(&kp.TLS, mode == "ldaps", directory()...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	set := sso.LDAPSettings{
		URL: "ldap://" + srv.Addr, CACertPEM: kp.CertPEM, BindDN: svcDN, BindPassword: "svc-secret",
		BaseDN: "dc=example,dc=com", UserFilter: "(&(objectClass=person)(uid={username}))",
	}
	switch mode {
	case "ldaps":
		set.URL = "ldaps://" + srv.Addr
	case "starttls":
		set.StartTLS = true
	case "plain":
		set.AllowPlaintext = true
	}
	return &ldapFixture{srv: srv, set: set, client: &sso.LDAPClient{Control: allowAll, Timeout: 5 * time.Second}}
}

func TestLDAPAuthenticateLDAPSAndStartTLS(t *testing.T) {
	for _, mode := range []string{"ldaps", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			f := newLDAP(t, mode)
			id, err := f.client.Authenticate(context.Background(), f.set, "alice", "alice-secret")
			if err != nil {
				t.Fatal(err)
			}
			if id.Subject != aliceDN || id.Email != "alice@example.com" || id.Name != "Alice Anders" || len(id.Groups) != 2 {
				t.Fatalf("identity %+v", id)
			}
			binds := f.srv.Binds()
			if len(binds) != 2 || binds[0] != svcDN+"|set" || binds[1] != aliceDN+"|set" {
				t.Fatalf("binds %v", binds)
			}
			// The name falls back to cn.
			id, err = f.client.Authenticate(context.Background(), f.set, "bob", "bob-secret")
			if err != nil || id.Name != "Bob B" {
				t.Fatalf("bob: %v %+v", err, id)
			}
			if err := f.client.TestConnection(context.Background(), f.set); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLDAPWrongPasswordAndUnknownUser(t *testing.T) {
	f := newLDAP(t, "ldaps")
	for _, c := range [][2]string{{"alice", "wrong"}, {"nobody", "whatever"}, {"dup", "x"}} {
		if _, err := f.client.Authenticate(context.Background(), f.set, c[0], c[1]); !errors.Is(err, sso.ErrInvalidCredentials) {
			t.Errorf("%s: %v", c[0], err)
		}
	}
}

func TestLDAPEmptyPasswordNeverSent(t *testing.T) {
	f := newLDAP(t, "ldaps")
	// The fake directory, like many real ones, treats an empty-password bind
	// as a successful anonymous bind. The client must never send one.
	for _, u := range []string{"alice", "bob"} {
		if _, err := f.client.Authenticate(context.Background(), f.set, u, ""); !errors.Is(err, sso.ErrInvalidCredentials) {
			t.Fatalf("%s with empty password: %v", u, err)
		}
	}
	if b := f.srv.Binds(); len(b) != 0 {
		t.Fatalf("binds were sent: %v", b)
	}
	// A configuration with an empty service password is refused too.
	set := f.set
	set.BindPassword = ""
	if _, err := f.client.Authenticate(context.Background(), set, "alice", "alice-secret"); !errors.Is(err, sso.ErrDirectoryUnavailable) {
		t.Fatalf("empty service password: %v", err)
	}
	for _, b := range f.srv.Binds() {
		if strings.HasSuffix(b, "|empty") {
			t.Fatalf("empty bind sent: %v", b)
		}
	}
}

func TestLDAPFilterInjection(t *testing.T) {
	f := newLDAP(t, "ldaps")
	attacks := []string{
		"*",
		"al*",
		"*)(uid=*",
		"alice)(|(uid=*",
		"*)(|(objectClass=*))(uid=x",
		"alice\\2a",
		"x)(objectClass=*",
	}
	for _, a := range attacks {
		// Every attack must fail with the generic error: none matches the
		// real user, so no bind as alice (with or without her password) happens.
		if id, err := f.client.Authenticate(context.Background(), f.set, a, "alice-secret"); !errors.Is(err, sso.ErrInvalidCredentials) {
			t.Errorf("%q: %v %+v", a, err, id)
		}
	}
	for _, b := range f.srv.Binds() {
		if strings.HasPrefix(b, aliceDN) {
			t.Fatalf("an injected username reached alice's entry: %v", f.srv.Binds())
		}
	}
	filters := f.srv.Filters()
	if len(filters) != len(attacks) {
		t.Fatalf("filters %v", filters)
	}
	for i, got := range filters {
		// The server saw each username as one literal equality value: the
		// filter keeps the template's shape, no wildcard and no extra term.
		want := "(&(objectClass=person)(uid=" + ldap.EscapeFilter(attacks[i]) + "))"
		if strings.Count(got, "(") != 3 || strings.Contains(got, "=*") {
			t.Errorf("filter %q changed shape", got)
		}
		if got != want {
			t.Errorf("filter %q, want %q", got, want)
		}
	}
	// The literal entry whose uid really is "*" can still sign in, with its own password only.
	if id, err := f.client.Authenticate(context.Background(), f.set, "*", "star-secret"); err != nil || id.Email != "star@example.com" {
		t.Fatalf("literal star user: %v %+v", err, id)
	}
}

func TestUserFilterEscapes(t *testing.T) {
	got := sso.UserFilter("(&(objectClass=user)(sAMAccountName={username}))", "a*b(c)d\\e\x00")
	want := `(&(objectClass=user)(sAMAccountName=a\2ab\28c\29d\5ce\00))`
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestValidUsername(t *testing.T) {
	for u, ok := range map[string]bool{
		"alice": true, "alice@example.com": true, "DOMAIN\\alice": true, "Ünïcødé": true,
		"": false, " alice": false, "alice ": false, "a\nb": false, "a\x00b": false, strings.Repeat("a", 257): false, "\xff": false,
	} {
		if sso.ValidUsername(u) != ok {
			t.Errorf("%q: want %v", u, ok)
		}
	}
}

func TestLDAPPlaintextPolicy(t *testing.T) {
	f := newLDAP(t, "plain")
	// Per-tenant flag alone is not enough.
	if _, err := f.client.Authenticate(context.Background(), f.set, "alice", "alice-secret"); !errors.Is(err, sso.ErrDirectoryUnavailable) {
		t.Fatalf("plaintext without server switch: %v", err)
	}
	if err := f.client.ValidateLDAP(f.set); err == nil {
		t.Fatal("plaintext validated without server switch")
	}
	// Server switch alone is not enough.
	f.client.PlaintextAllowed = true
	set := f.set
	set.AllowPlaintext = false
	if err := f.client.ValidateLDAP(set); err == nil {
		t.Fatal("plaintext validated without tenant flag")
	}
	if len(f.srv.Binds()) != 0 {
		t.Fatal("credentials were sent over plaintext")
	}
	// Both together permit it.
	if _, err := f.client.Authenticate(context.Background(), f.set, "alice", "alice-secret"); err != nil {
		t.Fatal(err)
	}
}

func TestLDAPTLSVerification(t *testing.T) {
	f := newLDAP(t, "ldaps")
	other, _ := ssotest.NewKeyPair("other-ca")
	f.set.CACertPEM = other.CertPEM
	err := f.client.TestConnection(context.Background(), f.set)
	if !errors.Is(err, sso.ErrDirectoryUnavailable) || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("untrusted certificate: %v", err)
	}
	if len(f.srv.Binds()) != 0 {
		t.Fatal("bind sent to an unverified server")
	}
	// StartTLS against a server that doesn't trust-verify fails the same way.
	g := newLDAP(t, "starttls")
	g.set.CACertPEM = other.CertPEM
	if _, err := g.client.Authenticate(context.Background(), g.set, "alice", "alice-secret"); !errors.Is(err, sso.ErrDirectoryUnavailable) {
		t.Fatalf("starttls untrusted: %v", err)
	}
	if len(g.srv.Binds()) != 0 {
		t.Fatal("bind sent before StartTLS verified")
	}
}

func TestLDAPDestinationPolicy(t *testing.T) {
	f := newLDAP(t, "ldaps")
	f.client.Control = func(network, address string, c syscall.RawConn) error {
		return errors.New("destination " + address + " not allowed by policy")
	}
	err := f.client.TestConnection(context.Background(), f.set)
	if !errors.Is(err, sso.ErrDirectoryUnavailable) || !strings.Contains(err.Error(), "policy") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("policy: %v", err)
	}
	f.client.Control = nil
	if _, err := f.client.Authenticate(context.Background(), f.set, "alice", "alice-secret"); err == nil {
		t.Fatal("nil Control dialled")
	}
}

func TestLDAPServiceAccountRefused(t *testing.T) {
	f := newLDAP(t, "ldaps")
	f.set.BindPassword = "wrong"
	if _, err := f.client.Authenticate(context.Background(), f.set, "alice", "alice-secret"); !errors.Is(err, sso.ErrDirectoryUnavailable) || errors.Is(err, sso.ErrInvalidCredentials) {
		t.Fatalf("service refused: %v", err)
	}
}

func TestValidateLDAP(t *testing.T) {
	c := &sso.LDAPClient{Control: allowAll}
	good := sso.LDAPSettings{URL: "ldaps://dc.example.com", BindDN: svcDN, BindPassword: "p", BaseDN: "dc=example,dc=com",
		UserFilter: "(sAMAccountName={username})"}
	if err := c.ValidateLDAP(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(s *sso.LDAPSettings){
		"http scheme":        func(s *sso.LDAPSettings) { s.URL = "http://dc.example.com" },
		"path":               func(s *sso.LDAPSettings) { s.URL = "ldaps://dc.example.com/dc=x?uid" },
		"userinfo":           func(s *sso.LDAPSettings) { s.URL = "ldaps://u:p@dc.example.com" },
		"ldaps and starttls": func(s *sso.LDAPSettings) { s.StartTLS = true },
		"plain ldap":         func(s *sso.LDAPSettings) { s.URL = "ldap://dc.example.com" },
		"no bind dn":         func(s *sso.LDAPSettings) { s.BindDN = "" },
		"bad bind dn":        func(s *sso.LDAPSettings) { s.BindDN = "not a dn" },
		"no base dn":         func(s *sso.LDAPSettings) { s.BaseDN = "" },
		"no placeholder":     func(s *sso.LDAPSettings) { s.UserFilter = "(uid=alice)" },
		"bad filter":         func(s *sso.LDAPSettings) { s.UserFilter = "(uid={username}" },
		"bad attribute":      func(s *sso.LDAPSettings) { s.EmailAttr = "mail)(x" },
		"bad CA":             func(s *sso.LDAPSettings) { s.CACertPEM = "nope" },
	} {
		s := good
		mod(&s)
		if err := c.ValidateLDAP(s); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	s := good
	s.URL, s.StartTLS = "ldap://dc.example.com:3389", true
	if err := c.ValidateLDAP(s); err != nil {
		t.Fatalf("starttls: %v", err)
	}
}

func TestGroupMatchesAndResolveRole(t *testing.T) {
	for _, c := range []struct {
		mapped, value string
		ok            bool
	}{
		{"NOC Admins", "noc admins", true},
		{"noc-admins", "CN=noc-admins,OU=Groups,DC=example,DC=com", true},
		{"cn=noc-admins,ou=groups,dc=example,dc=com", "cn=noc-admins,ou=groups,dc=example,dc=com", true},
		{"groups", "CN=noc-admins,OU=groups,DC=example,DC=com", false},
		{"noc", "noc-admins", false},
		{"", "", false},
	} {
		if sso.GroupMatches(c.mapped, c.value) != c.ok {
			t.Errorf("%q vs %q: want %v", c.mapped, c.value, c.ok)
		}
	}
	maps := []sso.GroupRole{{Group: "viewers", Role: "viewer"}, {Group: "noc-admins", Role: "tenant_admin"}, {Group: "ops", Role: "operator"}}
	if r, err := sso.ResolveRole([]string{"ops", "CN=noc-admins,DC=x"}, maps, "viewer"); err != nil || r != "tenant_admin" {
		t.Fatalf("highest: %v %s", err, r)
	}
	if r, err := sso.ResolveRole([]string{"unknown"}, maps, "auditor"); err != nil || r != "auditor" {
		t.Fatalf("default: %v %s", err, r)
	}
	if _, err := sso.ResolveRole([]string{"unknown"}, maps, ""); !errors.Is(err, sso.ErrNoRole) {
		t.Fatalf("no role: %v", err)
	}
	if _, err := sso.ResolveRole(nil, []sso.GroupRole{{Group: "x", Role: "root"}}, "bogus"); !errors.Is(err, sso.ErrNoRole) {
		t.Fatalf("unknown roles: %v", err)
	}
}

func TestCanGrant(t *testing.T) {
	for _, c := range []struct {
		by, role string
		ok       bool
	}{
		{"super_admin", "super_admin", true},
		{"tenant_admin", "super_admin", false},
		{"tenant_admin", "tenant_admin", true},
		{"tenant_admin", "viewer", true},
		{"operator", "tenant_admin", false},
		{"tenant_admin", "root", false},
		{"", "viewer", false},
	} {
		if sso.CanGrant(c.by, c.role) != c.ok {
			t.Errorf("%s granting %s: want %v", c.by, c.role, c.ok)
		}
	}
}

// Attribute names are case-insensitive in LDAP, and directories answer with the spelling of their schema, not with the
// one that was asked for.
func TestLDAPAttributeNamesIgnoreCase(t *testing.T) {
	f := newLDAP(t, "ldaps")
	f.set.EmailAttr, f.set.NameAttr, f.set.GroupAttr = "MAIL", "displayname", "memberof"
	id, err := f.client.Authenticate(context.Background(), f.set, "alice", "alice-secret")
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "alice@example.com" || id.Name != "Alice Anders" || len(id.Groups) != 2 {
		t.Fatalf("identity %+v", id)
	}
}

// A tenant administrator picks the directory, so its answers must not be able to fill the server's memory.
func TestLDAPAnswerSizeIsCapped(t *testing.T) {
	kp, err := ssotest.NewKeyPair("ldap", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	attrs := func(groups int, name string) map[string][]string {
		m := map[string][]string{"objectClass": {"person"}, "uid": {name}, "mail": {name + "@example.com"}}
		for i := range groups {
			m["memberOf"] = append(m["memberOf"], fmt.Sprintf("cn=group-%04d,ou=%s,dc=example,dc=com", i, strings.Repeat("x", 300)))
		}
		return m
	}
	entries := append(directory(),
		ssotest.Entry{DN: "uid=many,dc=example,dc=com", Password: "many-secret", Attrs: attrs(sso.MaxGroups, "many")},
		ssotest.Entry{DN: "uid=huge,dc=example,dc=com", Password: "huge-secret", Attrs: attrs(20*sso.MaxGroups, "huge")})
	for _, implicit := range []bool{true, false} {
		srv, err := ssotest.NewLDAPServer(&kp.TLS, implicit, entries...)
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		set := newLDAP(t, "ldaps").set
		set.URL, set.CACertPEM, set.StartTLS = map[bool]string{true: "ldaps://", false: "ldap://"}[implicit]+srv.Addr, kp.CertPEM, !implicit
		c := &sso.LDAPClient{Control: allowAll, Timeout: 5 * time.Second}
		// As many groups as are read at all still fit.
		id, err := c.Authenticate(context.Background(), set, "many", "many-secret")
		if err != nil || len(id.Groups) != sso.MaxGroups {
			t.Fatalf("implicit TLS %t: %d groups: %v", implicit, len(id.Groups), err)
		}
		if _, err := c.Authenticate(context.Background(), set, "huge", "huge-secret"); !errors.Is(err, sso.ErrDirectoryUnavailable) {
			t.Fatalf("implicit TLS %t: a 7 MB answer was accepted: %v", implicit, err)
		}
	}
}
