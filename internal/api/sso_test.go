package api

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/sso"
	"github.com/mansgaming712-hue/noctower/internal/sso/ssotest"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

var (
	spOnce          sync.Once
	spKey, spCert   string
	errSPGeneration error
)

// testSPKey generates one service-provider key pair for all tests; RSA-3072 is slow.
func testSPKey(string) (string, string, error) {
	spOnce.Do(func() { spKey, spCert, errSPGeneration = sso.GenerateSPKeyPair("test") })
	return spKey, spCert, errSPGeneration
}

// ssoEnv is a server with a public URL (needed for SAML) and three tenants:
// the owner's (super admin), tenant A with a tenant admin, tenant B with a tenant admin.
type ssoEnv struct {
	*env
	owner, a, b *client
	aID, bID    int64
	aSlug       string
}

func newSSOEnv(t *testing.T) *ssoEnv {
	t.Helper()
	e := newEnv(t)
	e.api.Cfg.PublicURL = e.srv.URL
	e.api.spKeyGen = testSPKey
	owner := e.setup()
	a := createTenantUser(t, owner, "Tenant A", "admin@a.example", store.RoleTenantAdmin)
	b := createTenantUser(t, owner, "Tenant B", "admin@b.example", store.RoleTenantAdmin)
	se := &ssoEnv{env: e, owner: owner, a: a, b: b}
	_, me, _ := a.do("GET", "/api/v1/auth/me", nil)
	tn := me["tenant"].(map[string]any)
	se.aID, se.aSlug = int64(tn["id"].(float64)), tn["slug"].(string)
	_, me, _ = b.do("GET", "/api/v1/auth/me", nil)
	se.bID = int64(me["tenant"].(map[string]any)["id"].(float64))
	return se
}

func (se *ssoEnv) audit(t *testing.T, tenantID int64, action string) []store.AuditEntry {
	t.Helper()
	list, err := se.st.ListAudit(context.Background(), tenantID, 0, 1000, action)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func hasAudit(list []store.AuditEntry, target, outcome string) bool {
	for _, a := range list {
		if strings.Contains(a.Target, target) && a.Outcome == outcome {
			return true
		}
	}
	return false
}

func samlConfig(idp *ssotest.IdP) map[string]any {
	return map[string]any{
		"saml":         map[string]any{"enabled": true, "idp_metadata_xml": idp.Metadata()},
		"ldap":         map[string]any{},
		"group_roles":  []map[string]string{{"group": "noc-ops", "role": "operator"}},
		"default_role": "viewer", "jit": true,
	}
}

// browser is a client that doesn't follow redirects, so the tests see them.
func (e *env) browser() *client {
	c := e.client()
	c.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func (c *client) form(path string, v url.Values, origin bool) (*http.Response, string) {
	c.e.t.Helper()
	req, _ := http.NewRequest("POST", c.e.srv.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin {
		req.Header.Set("Origin", c.e.srv.URL)
	} else {
		req.Header.Set("Origin", "https://idp.example.test")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// startSAML begins a sign-in and returns the AuthnRequest ID from the redirect.
func (se *ssoEnv) startSAML(t *testing.T, c *client, tenantID int64) string {
	t.Helper()
	resp, err := c.hc.Get(se.srv.URL + "/api/v1/sso/saml/" + idStr(tenantID) + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Host != "idp.example.test" {
		t.Fatalf("redirect %q", resp.Header.Get("Location"))
	}
	if loc.Query().Get("Signature") == "" || loc.Query().Get("SigAlg") == "" {
		t.Fatalf("AuthnRequest not signed: %s", loc)
	}
	raw, err := base64.StdEncoding.DecodeString(loc.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	x, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		ID          string `xml:"ID,attr"`
		Destination string `xml:"Destination,attr"`
		ACS         string `xml:"AssertionConsumerServiceURL,attr"`
	}
	if err := xml.Unmarshal(x, &req); err != nil || req.ID == "" {
		t.Fatalf("AuthnRequest %s: %v", x, err)
	}
	if req.ACS != se.srv.URL+"/api/v1/sso/saml/"+idStr(tenantID)+"/acs" {
		t.Fatalf("ACS %s", req.ACS)
	}
	return req.ID
}

// finishSAML posts a response like a browser: to the ACS (cross-site) and on
// to /acs/complete from NocTower's own page. It returns the final redirect.
func (se *ssoEnv) finishSAML(t *testing.T, c *client, tenantID int64, samlResponse string) string {
	t.Helper()
	resp, page := c.form("/api/v1/sso/saml/"+idStr(tenantID)+"/acs", url.Values{"SAMLResponse": {samlResponse}}, false)
	if resp.StatusCode != 200 || !strings.Contains(page, `action="/api/v1/sso/saml/`+idStr(tenantID)+`/acs/complete"`) ||
		!strings.Contains(page, `src="/api/v1/sso/continue.js"`) || strings.Contains(page, "<script>") {
		t.Fatalf("bounce page %d: %s", resp.StatusCode, page)
	}
	resp, _ = c.form("/api/v1/sso/saml/"+idStr(tenantID)+"/acs/complete", url.Values{"SAMLResponse": {samlResponse}}, true)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("complete status %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func (se *ssoEnv) assertion(tenantID int64, reqID, email string, groups ...string) ssotest.Assertion {
	entity, acs := sso.SAMLPaths(se.srv.URL, tenantID)
	return ssotest.Assertion{ACS: acs, Audience: entity, InResponseTo: reqID, NameID: email,
		Attributes: map[string][]string{"groups": groups, "displayName": {"Test Person"}}, SignAssertion: true}
}

func (se *ssoEnv) configureSAML(t *testing.T, c *client) *ssotest.IdP {
	t.Helper()
	idp, err := ssotest.NewIdP("https://idp.example.test/metadata")
	if err != nil {
		t.Fatal(err)
	}
	code, b, _ := c.do("PUT", "/api/v1/sso", samlConfig(idp))
	must(t, code, 200, b)
	return idp
}

func TestSSOConfigPermissions(t *testing.T) {
	se := newSSOEnv(t)
	for _, role := range []string{store.RoleViewer, store.RoleOperator, store.RoleAuditor} {
		u := se.e2(t, role)
		for _, m := range []string{"GET", "PUT", "DELETE"} {
			code, b, _ := u.do(m, "/api/v1/sso", map[string]any{})
			must(t, code, 403, b)
		}
		code, b, _ := u.do("POST", "/api/v1/sso/ldap/test", map[string]any{})
		must(t, code, 403, b)
		// The permission is not offered to these roles.
		_, me, _ := u.do("GET", "/api/v1/auth/me", nil)
		for _, p := range me["permissions"].([]any) {
			if p == "sso:manage" {
				t.Fatalf("%s holds sso:manage", role)
			}
		}
	}
	// API tokens can't carry the permission, and the routes need a browser session.
	code, tok, _ := se.a.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{"read"}})
	must(t, code, 201, tok)
	tc := se.client()
	tc.auth = tok["token"].(string)
	code, b, _ := tc.do("GET", "/api/v1/sso", nil)
	must(t, code, 403, b)
	code, b, _ = se.a.do("POST", "/api/v1/tokens", map[string]any{"name": "x", "scopes": []string{"sso:manage"}})
	if code == 201 {
		t.Fatalf("token with sso:manage created: %v", b)
	}
	// Tenant admins and super admins may.
	code, b, _ = se.a.do("GET", "/api/v1/sso", nil)
	must(t, code, 200, b)
	if b["configured"] != false || b["public_url_configured"] != true || b["can_edit_domains"] != false {
		t.Fatalf("empty config %v", b)
	}
	code, b, _ = se.owner.do("GET", "/api/v1/sso", nil)
	must(t, code, 200, b)
	if b["can_edit_domains"] != true {
		t.Fatalf("super admin %v", b)
	}
}

// e2 creates a user with role in tenant A and signs them in.
func (se *ssoEnv) e2(t *testing.T, role string) *client {
	t.Helper()
	email := role + strconv.Itoa(int(se.aID)) + "@a.example"
	code, b, _ := se.a.do("POST", "/api/v1/users", map[string]string{"email": email, "name": "U", "role": role, "password": testPassword})
	must(t, code, 201, b)
	c, lb := se.login(email, testPassword)
	if lb["_status"] != float64(200) {
		t.Fatalf("login %v", lb)
	}
	return c
}

func TestSSOConfigSecretsSealedAndHidden(t *testing.T) {
	se := newSSOEnv(t)
	cfg := map[string]any{
		"saml": map[string]any{},
		"ldap": map[string]any{"enabled": true, "url": "ldaps://dc.a.example", "bind_dn": "cn=svc,dc=a,dc=example",
			"bind_password": "svc-very-secret", "base_dn": "dc=a,dc=example", "user_filter": "(uid={username})"},
		"group_roles": []map[string]string{}, "default_role": "viewer", "jit": true,
	}
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	ldap := b["ldap"].(map[string]any)
	if ldap["bind_password_configured"] != true || ldap["enabled"] != true {
		t.Fatalf("ldap view %v", ldap)
	}
	req, _ := http.NewRequest("GET", se.srv.URL+"/api/v1/sso", nil)
	resp, err := se.a.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, leak := range []string{"svc-very-secret", "PRIVATE KEY", "v1:"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("response leaks %q: %s", leak, raw)
		}
	}
	stored, err := se.st.SSOConfig(context.Background(), se.aID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored.LDAPBindPassEnc, "v1:") || !strings.HasPrefix(stored.SAMLSPKeyEnc, "v1:") {
		t.Fatalf("secrets not sealed: %q %q", stored.LDAPBindPassEnc, stored.SAMLSPKeyEnc)
	}
	if pw, err := se.api.Box.Open(stored.LDAPBindPassEnc, ldapAAD(se.aID)); err != nil || pw != "svc-very-secret" {
		t.Fatalf("open: %v", err)
	}
	// Bound to the tenant: the ciphertext is useless in another tenant's row.
	if _, err := se.api.Box.Open(stored.LDAPBindPassEnc, ldapAAD(se.bID)); err == nil {
		t.Fatal("sealed password opens for another tenant")
	}
	// Saving again without the password keeps it...
	cfg["ldap"].(map[string]any)["bind_password"] = ""
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	if b["ldap"].(map[string]any)["bind_password_configured"] != true {
		t.Fatal("password dropped")
	}
	// ...but pointing the stored password at another directory needs it re-entered.
	cfg["ldap"].(map[string]any)["url"] = "ldaps://attacker.example"
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 400, b)
	cfg["ldap"].(map[string]any)["url"] = "ldaps://dc.a.example"
	cfg["ldap"].(map[string]any)["start_tls"] = true
	cfg["ldap"].(map[string]any)["url"] = "ldap://dc.a.example"
	code, b, _ = se.a.do("POST", "/api/v1/sso/ldap/test", cfg["ldap"])
	must(t, code, 400, b)
	if !hasAudit(se.audit(t, se.aID, "sso.config_update"), "tenant:"+idStr(se.aID), "ok") {
		t.Fatal("config change not audited")
	}
}

func TestSSORoleMappingEscalation(t *testing.T) {
	se := newSSOEnv(t)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	for _, bad := range []map[string]any{
		{"group_roles": []map[string]string{{"group": "admins", "role": "super_admin"}}},
		{"default_role": "super_admin"},
	} {
		cfg := samlConfig(idp)
		for k, v := range bad {
			cfg[k] = v
		}
		code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
		must(t, code, 403, b)
	}
	if !hasAudit(se.audit(t, se.aID, "sso.config_update"), "super_admin", "denied") {
		t.Fatal("escalation attempt not audited")
	}
	if _, err := se.st.SSOConfig(context.Background(), se.aID); err == nil {
		t.Fatal("refused config was saved")
	}
	// An operator-level admin can't exist with sso:manage, so check the
	// boundary that matters: a tenant admin may map up to tenant admin.
	cfg := samlConfig(idp)
	cfg["group_roles"] = []map[string]string{{"group": "admins", "role": "tenant_admin"}}
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	if b["max_role"] != "tenant_admin" {
		t.Fatalf("max_role %v", b["max_role"])
	}
	// A super admin may map super_admin; a tenant admin can't then resave it as is.
	cfg["group_roles"] = []map[string]string{{"group": "admins", "role": "super_admin"}}
	code, b, _ = se.owner.do("PUT", "/api/v1/sso", cfg, "X-NocTower-Tenant", idStr(se.aID))
	must(t, code, 200, b)
	if b["max_role"] != "super_admin" {
		t.Fatalf("max_role %v", b["max_role"])
	}
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 403, b)
	// Unknown roles are refused outright.
	cfg["group_roles"] = []map[string]string{{"group": "admins", "role": "root"}}
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 400, b)
}

func TestSSODomainsOnlyBySuperAdmin(t *testing.T) {
	se := newSSOEnv(t)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	cfg := samlConfig(idp)
	cfg["domains"] = []string{"a.example"}
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 403, b)
	code, b, _ = se.owner.do("PUT", "/api/v1/sso", cfg, "X-NocTower-Tenant", idStr(se.aID))
	must(t, code, 200, b)
	// The tenant admin can save other settings: omitted or unchanged domains are fine.
	delete(cfg, "domains")
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	if ds := b["domains"].([]any); len(ds) != 1 || ds[0] != "a.example" {
		t.Fatalf("domains %v", ds)
	}
	cfg["domains"] = []string{"A.example", "@a.example"}
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	cfg["domains"] = []string{}
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 403, b)
	// One domain, one tenant.
	cfg["domains"] = []string{"a.example"}
	code, b, _ = se.owner.do("PUT", "/api/v1/sso", cfg, "X-NocTower-Tenant", idStr(se.bID))
	must(t, code, 409, b)
	for _, d := range []string{"localhost", "a..example", "-a.example", "a.example/x", "a b.example"} {
		cfg["domains"] = []string{d}
		code, b, _ = se.owner.do("PUT", "/api/v1/sso", cfg, "X-NocTower-Tenant", idStr(se.bID))
		must(t, code, 400, b)
	}
}

func TestSSOConfigCrossTenant(t *testing.T) {
	se := newSSOEnv(t)
	se.configureSAML(t, se.a)
	code, b, _ := se.b.do("GET", "/api/v1/sso", nil)
	must(t, code, 200, b)
	if b["configured"] != false || b["saml"].(map[string]any)["idp_entity_id"] != "" {
		t.Fatalf("tenant B sees A's config: %v", b)
	}
	code, b, _ = se.b.do("DELETE", "/api/v1/sso", nil)
	must(t, code, 404, b)
	// A tenant admin can't reach another tenant with the super admin's header.
	code, b, _ = se.b.do("DELETE", "/api/v1/sso", nil, "X-NocTower-Tenant", idStr(se.aID))
	must(t, code, 404, b)
	if _, err := se.st.SSOConfig(context.Background(), se.aID); err != nil {
		t.Fatal("A's config was touched")
	}
	// The SP metadata of each tenant is its own, and unknown tenants are 404.
	resp, err := http.Get(se.srv.URL + "/api/v1/sso/saml/" + idStr(se.aID) + "/metadata")
	if err != nil {
		t.Fatal(err)
	}
	md, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(md), se.srv.URL+"/api/v1/sso/saml/"+idStr(se.aID)+"/acs") || strings.Contains(string(md), "PRIVATE") {
		t.Fatalf("metadata %d %s", resp.StatusCode, md)
	}
	for _, id := range []string{idStr(se.bID), "999", "abc"} {
		resp, _ := http.Get(se.srv.URL + "/api/v1/sso/saml/" + id + "/metadata")
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Fatalf("metadata for %s: %d", id, resp.StatusCode)
		}
	}
	code, b, _ = se.a.do("DELETE", "/api/v1/sso", nil)
	if code != 204 {
		t.Fatalf("delete %d %v", code, b)
	}
	if !hasAudit(se.audit(t, se.aID, "sso.config_delete"), "tenant:", "ok") {
		t.Fatal("delete not audited")
	}
}

func TestSSOConfigValidation(t *testing.T) {
	se := newSSOEnv(t)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	ldap := func(mod func(m map[string]any)) map[string]any {
		m := map[string]any{"enabled": true, "url": "ldaps://dc.a.example", "bind_dn": "cn=svc,dc=a,dc=example", "bind_password": "p",
			"base_dn": "dc=a,dc=example", "user_filter": "(uid={username})"}
		mod(m)
		return map[string]any{"saml": map[string]any{}, "ldap": m}
	}
	saml := func(mod func(m map[string]any)) map[string]any {
		m := map[string]any{"enabled": true, "idp_entity_id": idp.EntityID, "idp_sso_url": idp.SSOURL, "idp_certs": idp.Keys.CertPEM}
		mod(m)
		return map[string]any{"saml": m, "ldap": map[string]any{}}
	}
	cases := map[string]map[string]any{
		"http IdP URL":          saml(func(m map[string]any) { m["idp_sso_url"] = "http://idp.example.test/sso" }),
		"bad IdP cert":          saml(func(m map[string]any) { m["idp_certs"] = "not a certificate" }),
		"no IdP entity":         saml(func(m map[string]any) { m["idp_entity_id"] = "" }),
		"bad metadata":          saml(func(m map[string]any) { m["idp_metadata_xml"] = "<x/>" }),
		"metadata with DOCTYPE": saml(func(m map[string]any) { m["idp_metadata_xml"] = `<!DOCTYPE x [<!ENTITY e "e">]>` + idp.Metadata() }),
		"newline in attribute":  saml(func(m map[string]any) { m["email_attr"] = "mail\nx" }),
		"plaintext LDAP":        ldap(func(m map[string]any) { m["url"] = "ldap://dc.a.example" }),
		"plaintext LDAP, tenant flag only": ldap(func(m map[string]any) {
			m["url"], m["allow_plaintext"] = "ldap://dc.a.example", true
		}),
		"filter without placeholder": ldap(func(m map[string]any) { m["user_filter"] = "(uid=alice)" }),
		"filter syntax":              ldap(func(m map[string]any) { m["user_filter"] = "(uid={username}" }),
		"no service password":        ldap(func(m map[string]any) { m["bind_password"] = "" }),
		"bad scheme":                 ldap(func(m map[string]any) { m["url"] = "https://dc.a.example" }),
		"required without methods":   {"saml": map[string]any{}, "ldap": map[string]any{}, "sso_required": true},
		"unknown field":              {"saml": map[string]any{}, "ldap": map[string]any{}, "admin": true},
	}
	for name, body := range cases {
		code, b, _ := se.a.do("PUT", "/api/v1/sso", body)
		if code != 400 {
			t.Errorf("%s: %d %v", name, code, b)
		}
	}
	// With the server-wide switch, plain LDAP is allowed when the tenant opts in too.
	se.api.Cfg.LDAPAllowPlaintext = true
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cases["plaintext LDAP, tenant flag only"])
	must(t, code, 200, b)
	// SAML needs the public URL.
	se.api.Cfg.PublicURL = ""
	code, b, _ = se.a.do("PUT", "/api/v1/sso", samlConfig(idp))
	must(t, code, 400, b)
}

func TestSAMLSignInEndToEnd(t *testing.T) {
	se := newSSOEnv(t)
	idp := se.configureSAML(t, se.a)

	// Discovery by organization ID.
	code, d, _ := se.client().do("POST", "/api/v1/sso/discover", map[string]string{"identifier": se.aSlug})
	must(t, code, 200, d)
	if d["saml"] != true || d["saml_login_url"] != "/api/v1/sso/saml/"+idStr(se.aID)+"/login" {
		t.Fatalf("discover %v", d)
	}

	// A new user is provisioned with the role their group maps to.
	c := se.browser()
	reqID := se.startSAML(t, c, se.aID)
	resp, err := idp.Response(se.assertion(se.aID, reqID, "Alice@A.example", "noc-ops"))
	if err != nil {
		t.Fatal(err)
	}
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/" {
		t.Fatalf("redirect %s", loc)
	}
	code, me, _ := c.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, me)
	user := me["user"].(map[string]any)
	if user["email"] != "alice@a.example" || user["role"] != "operator" || me["mfa_pending"] != false || int64(user["tenant_id"].(float64)) != se.aID {
		t.Fatalf("me %v", me)
	}
	if me["auth_source"] != "saml" || me["password_login"] != false {
		t.Fatalf("me auth source %v %v", me["auth_source"], me["password_login"])
	}
	if _, am, _ := se.a.do("GET", "/api/v1/auth/me", nil); am["auth_source"] != "local" || am["password_login"] != true {
		t.Fatalf("admin auth source %v %v", am["auth_source"], am["password_login"])
	}
	if !hasAudit(se.audit(t, se.aID, "sso.provision"), "role:operator", "ok") || !hasAudit(se.audit(t, se.aID, "sso.login"), "saml", "ok") {
		t.Fatal("provision/login not audited")
	}
	// The session works like any other, CSRF included.
	c.csrf = me["csrf"].(string)
	code, b, _ := c.do("POST", "/api/v1/sites", map[string]string{"name": "SSO site"})
	must(t, code, 201, b)
	// The account has no password, so password sign-in fails without locking it.
	for i := 0; i < LockAfter+1; i++ {
		_, lb := se.login("alice@a.example", "")
		if lb["_status"] != float64(401) {
			t.Fatalf("password login to SSO account: %v", lb)
		}
	}
	u, _ := se.st.UserByEmail(context.Background(), "alice@a.example")
	if u.LockedUntil != 0 || u.FailedLogins != 0 {
		t.Fatalf("SSO account locked by password guesses: %+v", u)
	}

	// Group changes at the IdP change the role at the next sign-in.
	c2 := se.browser()
	reqID = se.startSAML(t, c2, se.aID)
	resp, _ = idp.Response(se.assertion(se.aID, reqID, "alice@a.example"))
	if loc := se.finishSAML(t, c2, se.aID, resp); loc != "/#/" {
		t.Fatalf("redirect %s", loc)
	}
	if !hasAudit(se.audit(t, se.aID, "sso.role_change"), "role:operator->viewer", "ok") {
		t.Fatal("role change not audited")
	}
	// ...and the older session, which carried the old rights, is gone.
	code, b, _ = c.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 401, b)

	// The same response can't be used again, by anyone.
	c3 := se.browser()
	se.startSAML(t, c3, se.aID)
	if loc := se.finishSAML(t, c3, se.aID, resp); !strings.HasPrefix(loc, "/#/login?sso_error=") {
		t.Fatalf("replayed response accepted: %s", loc)
	}
	_, me, _ = c3.do("GET", "/api/v1/auth/me", nil)
	if me["user"] != nil {
		t.Fatal("replay created a session")
	}

	// The users list shows where the account signs in.
	_, list, _ := se.a.do("GET", "/api/v1/users", nil)
	found := false
	for _, it := range list["items"].([]any) {
		m := it.(map[string]any)
		if m["email"] == "alice@a.example" {
			found = m["auth_source"] == "saml"
		} else if m["auth_source"] != "local" {
			t.Fatalf("auth source %v", m)
		}
	}
	if !found {
		t.Fatalf("users %v", list)
	}
}

func TestSAMLSignInRefusals(t *testing.T) {
	se := newSSOEnv(t)
	idp := se.configureSAML(t, se.a)
	other, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	refused := func(name string, c *client, tenantID int64, resp, wantReason string) {
		t.Helper()
		loc := se.finishSAML(t, c, tenantID, resp)
		if loc != "/#/login?sso_error="+wantReason {
			t.Errorf("%s: redirect %q, want reason %s", name, loc, wantReason)
		}
		_, me, _ := c.do("GET", "/api/v1/auth/me", nil)
		if me["user"] != nil {
			t.Errorf("%s: a session was created", name)
		}
	}
	// Login CSRF: a valid response posted into a browser that never started a sign-in.
	c := se.browser()
	reqID := se.startSAML(t, se.browser(), se.aID)
	resp, _ := idp.Response(se.assertion(se.aID, reqID, "mallory@a.example", "noc-ops"))
	refused("no state cookie", c, se.aID, resp, "no_request")

	// A response for another browser's request.
	c = se.browser()
	se.startSAML(t, c, se.aID)
	refused("other request", c, se.aID, resp, "wrong_request")

	// Unsigned and wrongly signed.
	c = se.browser()
	reqID = se.startSAML(t, c, se.aID)
	a := se.assertion(se.aID, reqID, "x@a.example", "noc-ops")
	a.SignAssertion = false
	resp, _ = idp.Response(a)
	refused("unsigned", c, se.aID, resp, "unsigned")
	c = se.browser()
	reqID = se.startSAML(t, c, se.aID)
	resp, _ = other.Response(se.assertion(se.aID, reqID, "x@a.example", "noc-ops"))
	refused("other key", c, se.aID, resp, "bad_signature")

	// Tenant A's response posted to tenant B: B has no SAML, and even when it
	// does, the audience and destination are A's.
	se.configureSAML(t, se.b)
	c = se.browser()
	reqID = se.startSAML(t, c, se.bID)
	resp, _ = idp.Response(se.assertion(se.aID, reqID, "x@a.example", "noc-ops"))
	refused("cross-tenant", c, se.bID, resp, "wrong_destination")

	sign := func(email string, groups ...string) (*client, string) {
		c := se.browser()
		reqID := se.startSAML(t, c, se.aID)
		resp, _ := idp.Response(se.assertion(se.aID, reqID, email, groups...))
		return c, resp
	}
	// A's IdP can't sign in to an account of tenant B...
	c, resp = sign("admin@b.example", "noc-ops")
	refused("account in other tenant", c, se.aID, resp, ssoDenied)
	if u, _ := se.st.UserByEmail(context.Background(), "admin@b.example"); u.TenantID != se.bID || u.Role != store.RoleTenantAdmin {
		t.Fatalf("tenant B's user changed: %+v", u)
	}
	// ...nor to the local super admin (break-glass)...
	c, resp = sign("owner@example.com", "noc-ops")
	refused("local super admin", c, se.aID, resp, ssoDenied)
	// ...nor without a valid email.
	c, resp = sign("not-an-email", "noc-ops")
	refused("no email", c, se.aID, resp, "no_email")
	if !hasAudit(se.audit(t, se.aID, "sso.login"), "reason:"+ssoDenied, "failed") {
		t.Fatal("refusal not audited")
	}
	for _, a := range se.audit(t, se.bID, "") {
		if a.Actor == "admin@b.example" && a.Action != "sso.config_update" && strings.HasPrefix(a.Action, "sso.") {
			t.Fatalf("tenant B's audit log shows A's IdP probing B's account: %+v", a)
		}
	}

	// Without JIT or a role, nobody new gets in.
	cfg := samlConfig(idp)
	cfg["default_role"] = ""
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	c, resp = sign("nogroup@a.example", "unmapped")
	refused("no role", c, se.aID, resp, "no_role")
	cfg["jit"], cfg["default_role"] = false, "viewer"
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	c, resp = sign("new@a.example", "noc-ops")
	refused("no JIT", c, se.aID, resp, "no_account")
	if _, err := se.st.UserByEmail(context.Background(), "new@a.example"); err == nil {
		t.Fatal("user provisioned with JIT off")
	}

	// SAML disabled: the login endpoint sends the browser back.
	code, b, _ = se.a.do("DELETE", "/api/v1/sso", nil)
	if code != 204 {
		t.Fatalf("delete %d %v", code, b)
	}
	r, err := se.browser().hc.Get(se.srv.URL + "/api/v1/sso/saml/" + idStr(se.aID) + "/login")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/#/login?sso_error=not_configured" {
		t.Fatalf("disabled login %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestSAMLCompleteNeedsSameOrigin(t *testing.T) {
	se := newSSOEnv(t)
	idp := se.configureSAML(t, se.a)
	c := se.browser()
	reqID := se.startSAML(t, c, se.aID)
	resp, _ := idp.Response(se.assertion(se.aID, reqID, "alice@a.example", "noc-ops"))
	r, _ := c.form("/api/v1/sso/saml/"+idStr(se.aID)+"/acs/complete", url.Values{"SAMLResponse": {resp}}, false)
	if r.Header.Get("Location") != "/#/login?sso_error=cross_origin" {
		t.Fatalf("cross-origin complete: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestSAMLTenantAdminConfigCeiling(t *testing.T) {
	se := newSSOEnv(t)
	idp := se.configureSAML(t, se.a) // saved by a tenant admin
	// A second tenant admin in A can be reached (same rank)...
	code, b, _ := se.a.do("POST", "/api/v1/users", map[string]string{"email": "peer@a.example", "name": "Peer", "role": "tenant_admin", "password": testPassword})
	must(t, code, 201, b)
	cfg := samlConfig(idp)
	cfg["group_roles"] = []map[string]string{{"group": "admins", "role": "tenant_admin"}}
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	c := se.browser()
	reqID := se.startSAML(t, c, se.aID)
	resp, _ := idp.Response(se.assertion(se.aID, reqID, "peer@a.example", "admins"))
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/" {
		t.Fatalf("peer: %s", loc)
	}
	if !hasAudit(se.audit(t, se.aID, "sso.link"), "from:local to:saml", "ok") {
		t.Fatal("link not audited")
	}
	// ...but a super admin whose home is tenant A can't, even one created by SSO.
	ctx := context.Background()
	sa := &store.User{TenantID: se.aID, Email: "boss@a.example", Name: "Boss", Role: store.RoleSuperAdmin}
	if err := se.st.ProvisionSSOUser(ctx, sa, "saml", "boss"); err != nil {
		t.Fatal(err)
	}
	c = se.browser()
	reqID = se.startSAML(t, c, se.aID)
	resp, _ = idp.Response(se.assertion(se.aID, reqID, "boss@a.example", "admins"))
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/login?sso_error="+ssoDenied {
		t.Fatalf("super admin through a tenant admin's IdP: %s", loc)
	}
	if u, _ := se.st.UserByEmail(ctx, "boss@a.example"); u.Role != store.RoleSuperAdmin {
		t.Fatalf("super admin demoted: %+v", u)
	}
}

func TestSSORequiredDisablesPasswordLogin(t *testing.T) {
	se := newSSOEnv(t)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	op := se.e2(t, store.RoleOperator)
	_ = op
	cfg := samlConfig(idp)
	cfg["sso_required"] = true
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	email := store.RoleOperator + idStr(se.aID) + "@a.example"
	_, lb := se.login(email, testPassword)
	if lb["_status"] != float64(403) || lb["code"] != "sso_required" {
		t.Fatalf("password login with SSO required: %v", lb)
	}
	// A wrong password still gets the generic answer, so nothing is revealed.
	_, lb = se.login(email, "wrong-password-xyz")
	if lb["_status"] != float64(401) {
		t.Fatalf("wrong password: %v", lb)
	}
	// Tenant B is not affected, and super admins keep password sign-in (break-glass).
	if _, lb := se.login("admin@b.example", testPassword); lb["_status"] != float64(200) {
		t.Fatalf("tenant B: %v", lb)
	}
	if _, lb := se.login("owner@example.com", testPassword); lb["_status"] != float64(200) {
		t.Fatalf("super admin: %v", lb)
	}
	// Turning SAML off lifts the requirement rather than locking everyone out.
	cfg["sso_required"], cfg["saml"] = false, map[string]any{"enabled": false}
	code, b, _ = se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)
	if _, lb := se.login(email, testPassword); lb["_status"] != float64(200) {
		t.Fatalf("after lifting: %v", lb)
	}
	if !hasAudit(se.audit(t, se.aID, "auth.login"), "", "sso_required") {
		t.Fatal("refused password login not audited")
	}
}

func TestSSODiscover(t *testing.T) {
	se := newSSOEnv(t)
	c := se.client()
	code, b, _ := c.do("POST", "/api/v1/sso/discover", map[string]string{"identifier": "someone@a.example"})
	must(t, code, 404, b)
	idp, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	cfg := samlConfig(idp)
	cfg["domains"] = []string{"a.example"}
	code, b, _ = se.owner.do("PUT", "/api/v1/sso", cfg, "X-NocTower-Tenant", idStr(se.aID))
	must(t, code, 200, b)
	for _, id := range []string{"someone@A.example", "a.example", se.aSlug} {
		code, b, _ = c.do("POST", "/api/v1/sso/discover", map[string]string{"identifier": id})
		must(t, code, 200, b)
		if int64(b["tenant_id"].(float64)) != se.aID || b["saml"] != true || b["ldap"] != false {
			t.Fatalf("%s: %v", id, b)
		}
	}
	for _, id := range []string{"x@b.example", "nope", "", strings.Repeat("a", 300)} {
		code, b, _ = c.do("POST", "/api/v1/sso/discover", map[string]string{"identifier": id})
		if code != 404 && code != 400 {
			t.Fatalf("%q: %d %v", id, code, b)
		}
	}
}

func TestSSOPublicEndpointsInput(t *testing.T) {
	se := newSSOEnv(t)
	se.configureSAML(t, se.a)
	c := se.browser()
	// Oversized and missing responses are refused before any parsing.
	r, _ := c.form("/api/v1/sso/saml/"+idStr(se.aID)+"/acs", url.Values{"SAMLResponse": {strings.Repeat("A", sso.MaxSAMLResponse+10)}}, false)
	if r.StatusCode != http.StatusSeeOther || !strings.Contains(r.Header.Get("Location"), "sso_error=malformed") {
		t.Fatalf("oversized: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r, _ = c.form("/api/v1/sso/saml/"+idStr(se.aID)+"/acs", url.Values{}, false)
	if !strings.Contains(r.Header.Get("Location"), "sso_error=malformed") {
		t.Fatalf("missing: %s", r.Header.Get("Location"))
	}
	// The bounce page escapes what it echoes.
	_, page := c.form("/api/v1/sso/saml/"+idStr(se.aID)+"/acs", url.Values{"SAMLResponse": {`"><script>alert(1)</script>`}}, false)
	if strings.Contains(page, "<script>alert") {
		t.Fatalf("bounce page reflects markup: %s", page)
	}
	resp, err := http.Get(se.srv.URL + "/api/v1/sso/continue.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("continue.js headers %v", resp.Header)
	}
	// A forged state cookie is ignored.
	c = se.browser()
	u, _ := url.Parse(se.srv.URL + "/api/v1/sso/saml/" + idStr(se.aID))
	c.hc.Jar.SetCookies(u, []*http.Cookie{{Name: samlStateCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(idStr(se.aID) + "|id-forged|9999999999999")), Path: "/api/v1/sso/saml/" + idStr(se.aID)}})
	if got := se.api.samlState(&http.Request{Header: http.Header{"Cookie": {samlStateCookie + "=" + base64.RawURLEncoding.EncodeToString([]byte("v1:forged"))}}}, se.aID); got != "" {
		t.Fatalf("forged state accepted: %s", got)
	}
}

func TestLDAPSignIn(t *testing.T) {
	se := newSSOEnv(t)
	kp, err := ssotest.NewKeyPair("ldap", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := ssotest.NewLDAPServer(&kp.TLS, true,
		ssotest.Entry{DN: "cn=svc,dc=a,dc=example", Password: "svc-secret"},
		ssotest.Entry{DN: "uid=carol,ou=people,dc=a,dc=example", Password: "carol-secret", Attrs: map[string][]string{
			"uid": {"carol"}, "mail": {"carol@a.example"}, "cn": {"Carol"}, "memberOf": {"cn=noc-ops,ou=groups,dc=a,dc=example"}}},
		ssotest.Entry{DN: "uid=bob,ou=people,dc=a,dc=example", Password: "bob-secret", Attrs: map[string][]string{
			"uid": {"bob"}, "mail": {"admin@b.example"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.Close)
	ldapCfg := map[string]any{"enabled": true, "url": "ldaps://" + dir.Addr, "ca_cert": kp.CertPEM, "bind_dn": "cn=svc,dc=a,dc=example",
		"bind_password": "svc-secret", "base_dn": "dc=a,dc=example", "user_filter": "(uid={username})"}
	cfg := map[string]any{"saml": map[string]any{}, "ldap": ldapCfg,
		"group_roles": []map[string]string{{"group": "noc-ops", "role": "operator"}}, "default_role": "viewer", "jit": true}
	code, b, _ := se.a.do("PUT", "/api/v1/sso", cfg)
	must(t, code, 200, b)

	// The default destination policy refuses loopback, so the directory is unreachable (D-005).
	code, b, _ = se.a.do("POST", "/api/v1/sso/ldap/test", ldapCfg)
	if code != 502 || !strings.Contains(b["error"].(string), "policy") {
		t.Fatalf("policy: %d %v", code, b)
	}
	if len(dir.Binds()) != 0 {
		t.Fatal("a refused destination was contacted")
	}
	se.api.PolicyFor = func(int64) *policy.Policy { return policy.AllowAll() }
	code, b, _ = se.a.do("POST", "/api/v1/sso/ldap/test", map[string]any{"enabled": true, "url": "ldaps://" + dir.Addr, "ca_cert": kp.CertPEM,
		"bind_dn": "cn=svc,dc=a,dc=example", "base_dn": "dc=a,dc=example", "user_filter": "(uid={username})"})
	must(t, code, 200, b)

	code, d, _ := se.client().do("POST", "/api/v1/sso/discover", map[string]string{"identifier": se.aSlug})
	must(t, code, 200, d)
	if d["ldap"] != true || d["saml"] != false {
		t.Fatalf("discover %v", d)
	}
	login := func(user, pw string) (int, map[string]any, *client) {
		c := se.client()
		code, b, _ := c.do("POST", "/api/v1/sso/ldap/login", map[string]any{"tenant_id": se.aID, "username": user, "password": pw})
		if code == 200 {
			c.csrf = b["csrf"].(string)
		}
		return code, b, c
	}
	code, b, c := login("carol", "carol-secret")
	must(t, code, 200, b)
	if b["mfa_required"] != false {
		t.Fatalf("login %v", b)
	}
	_, me, _ := c.do("GET", "/api/v1/auth/me", nil)
	if me["user"].(map[string]any)["email"] != "carol@a.example" || me["user"].(map[string]any)["role"] != "operator" {
		t.Fatalf("me %v", me)
	}
	src, sub, _ := se.st.UserAuthSource(context.Background(), se.aID, int64(me["user"].(map[string]any)["id"].(float64)))
	if src != "ldap" || sub != "uid=carol,ou=people,dc=a,dc=example" {
		t.Fatalf("source %s %s", src, sub)
	}
	before := len(dir.Binds())
	for _, bad := range [][2]string{{"carol", "wrong"}, {"carol", ""}, {"*", "carol-secret"}, {"carol)(uid=*", "carol-secret"}, {"nobody", "x"}} {
		code, b, _ := login(bad[0], bad[1])
		if code != 401 || b["error"] != ldapLoginFailed {
			t.Fatalf("%q: %d %v", bad, code, b)
		}
	}
	for _, bind := range dir.Binds()[before:] {
		if strings.HasSuffix(bind, "|empty") || (strings.HasPrefix(bind, "uid=carol") && !strings.HasSuffix(bind, "|set")) {
			t.Fatalf("unsafe bind %s", bind)
		}
	}
	for _, f := range dir.Filters() {
		if f == "(uid=*)" || strings.Contains(f, "(uid=*)") {
			t.Fatal("wildcard reached the directory unescaped")
		}
	}
	// A directory entry carrying another tenant's email can't take that account over.
	code, b, _ = login("bob", "bob-secret")
	must(t, code, 403, b)
	// Another tenant's ID with A's directory users gets nothing.
	code, b, _ = se.client().do("POST", "/api/v1/sso/ldap/login", map[string]any{"tenant_id": se.bID, "username": "carol", "password": "carol-secret"})
	must(t, code, 401, b)
	if !hasAudit(se.audit(t, se.aID, "sso.login"), "ldap reason:invalid_credentials", "failed") || !hasAudit(se.audit(t, se.aID, "sso.login"), "ldap", "ok") {
		t.Fatal("LDAP sign-ins not audited")
	}
	// Per-user throttling.
	var last int
	for i := 0; i < 12; i++ {
		last, _, _ = login("dave", "guess-"+strconv.Itoa(i))
	}
	if last != 429 {
		t.Fatalf("no per-user limit: %d", last)
	}
}

func TestLDAPSignInHonoursLocalMFA(t *testing.T) {
	se := newSSOEnv(t)
	se.api.PolicyFor = func(int64) *policy.Policy { return policy.AllowAll() }
	kp, _ := ssotest.NewKeyPair("ldap", "127.0.0.1")
	dir, err := ssotest.NewLDAPServer(&kp.TLS, false,
		ssotest.Entry{DN: "cn=svc,dc=a,dc=example", Password: "svc-secret"},
		ssotest.Entry{DN: "uid=admin,dc=a,dc=example", Password: "dir-secret", Attrs: map[string][]string{"uid": {"admin"}, "mail": {"admin@a.example"}, "memberOf": {"admins"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dir.Close)
	code, b, _ := se.a.do("PUT", "/api/v1/sso", map[string]any{"saml": map[string]any{},
		"ldap": map[string]any{"enabled": true, "url": "ldap://" + dir.Addr, "start_tls": true, "ca_cert": kp.CertPEM, "bind_dn": "cn=svc,dc=a,dc=example",
			"bind_password": "svc-secret", "base_dn": "dc=a,dc=example", "user_filter": "(uid={username})"},
		"group_roles": []map[string]string{{"group": "admins", "role": "tenant_admin"}}, "jit": true})
	must(t, code, 200, b)
	// The tenant admin turns on TOTP locally; an LDAP sign-in must still ask for it.
	if err := se.st.SetMFA(context.Background(), mustUser(t, se.st, "admin@a.example"), true, nil, ""); err != nil {
		t.Fatal(err)
	}
	c := se.client()
	code, b, _ = c.do("POST", "/api/v1/sso/ldap/login", map[string]any{"tenant_id": se.aID, "username": "admin", "password": "dir-secret"})
	must(t, code, 200, b)
	if b["mfa_required"] != true {
		t.Fatalf("MFA skipped: %v", b)
	}
	c.csrf = b["csrf"].(string)
	code, b, _ = c.do("GET", "/api/v1/sso", nil)
	must(t, code, 401, b)
}

func mustUser(t *testing.T, st *store.Store, email string) *store.User {
	t.Helper()
	u, err := st.UserByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// An account created by LDAP sign-in has no local password: it can turn local
// two-factor on and, with a valid code alone, off again. A local account
// still needs its password as well.
func TestPasswordlessAccountMFA(t *testing.T) {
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
	c := se.client()
	code, b, _ = c.do("POST", "/api/v1/sso/ldap/login", map[string]any{"tenant_id": se.aID, "username": "bob", "password": "bob-secret"})
	must(t, code, 200, b)
	c.csrf = b["csrf"].(string)
	code, me, _ := c.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, me)
	if me["auth_source"] != "ldap" || me["password_login"] != false {
		t.Fatalf("me %v", me)
	}
	code, b, _ = c.do("POST", "/api/v1/auth/mfa/setup", map[string]any{})
	must(t, code, 200, b)
	sec := b["secret"].(string)
	step := time.Now().Unix() / 30
	prev, _ := auth.TOTPCode(sec, step-1)
	code, b, _ = c.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)
	// A wrong code is refused even without a password.
	if code, b, _ := c.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"code": "000000"}); code != 403 {
		t.Fatalf("wrong code accepted: %d %v", code, b)
	}
	cur, _ := auth.TOTPCode(sec, step)
	code, b, _ = c.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"code": cur})
	if code != 204 {
		t.Fatalf("disable: %d %v", code, b)
	}
	if u := mustUser(t, se.st, "bob@a.example"); u.MFAEnabled {
		t.Fatal("MFA still on")
	}
}

// A tenant's identity provider can't create accounts in an email domain that
// a super admin assigned to another organization: that would take those
// addresses away from the organization that owns them.
func TestSSOJITRespectsOtherTenantsDomains(t *testing.T) {
	se := newSSOEnv(t)
	// Tenant B owns b-corp.example.
	idpB, _ := ssotest.NewIdP("https://idp.example.test/metadata")
	cfgB := samlConfig(idpB)
	cfgB["domains"] = []string{"b-corp.example"}
	code, b, _ := se.owner.do("PUT", "/api/v1/sso", cfgB, "X-NocTower-Tenant", idStr(se.bID))
	must(t, code, 200, b)
	// Tenant A's admin runs an IdP with no domain restriction.
	idp := se.configureSAML(t, se.a)
	c := se.browser()
	reqID := se.startSAML(t, c, se.aID)
	resp, _ := idp.Response(se.assertion(se.aID, reqID, "ceo@b-corp.example"))
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/login?sso_error="+ssoDenied {
		t.Fatalf("JIT into another tenant's domain: %s", loc)
	}
	if _, err := se.st.UserByEmail(context.Background(), "ceo@b-corp.example"); err == nil {
		t.Fatal("account created in another organization's domain")
	}
	if !hasAudit(se.audit(t, se.aID, "sso.login"), "reason:"+ssoDenied, "failed") {
		t.Fatal("refusal not audited")
	}
	// Unclaimed domains still provision.
	c = se.browser()
	reqID = se.startSAML(t, c, se.aID)
	resp, _ = idp.Response(se.assertion(se.aID, reqID, "new@unclaimed.example"))
	if loc := se.finishSAML(t, c, se.aID, resp); loc != "/#/" {
		t.Fatalf("unclaimed domain: %s", loc)
	}
}

// Browsers send "Origin: null" with a form POST made under the "no-referrer"
// policy every other response carries, which /acs/complete refuses. The
// bounce page must therefore use a policy under which the re-post carries
// NocTower's own origin.
func TestSAMLBouncePageReferrerPolicy(t *testing.T) {
	se := newSSOEnv(t)
	se.configureSAML(t, se.a)
	c := se.browser()
	resp, _ := c.form("/api/v1/sso/saml/"+idStr(se.aID)+"/acs", url.Values{"SAMLResponse": {"PHg+"}}, false)
	if p := resp.Header.Get("Referrer-Policy"); p != "same-origin" {
		t.Fatalf("bounce page Referrer-Policy %q: the re-post would carry Origin: null", p)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatalf("bounce page CSP %q", resp.Header.Get("Content-Security-Policy"))
	}
	// An opaque origin is still refused.
	req, _ := http.NewRequest("POST", se.srv.URL+"/api/v1/sso/saml/"+idStr(se.aID)+"/acs/complete", strings.NewReader("SAMLResponse=PHg%2B"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "null")
	r, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.Header.Get("Location") != "/#/login?sso_error=cross_origin" {
		t.Fatalf("Origin: null accepted: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}
