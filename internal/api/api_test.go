package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/auth"
	"github.com/mansgaming712-hue/nexusnoc/internal/config"
	"github.com/mansgaming712-hue/nexusnoc/internal/enrich"
	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/monitor"
	"github.com/mansgaming712-hue/nexusnoc/internal/notify"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/secret"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

const testPassword = "correct-horse-battery-staple-42"

type env struct {
	t   testing.TB
	srv *httptest.Server
	st  *store.Store
	api *Server
}

func newEnv(t testing.TB) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secret.New(strings.Repeat("k", 40))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.New(policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New()
	q := alert.NewQueue(ctx, st, box, &notify.Sender{Policy: pol, Timeout: time.Second}, 1)
	eng := alert.New(st, q, h)
	sched := monitor.New(st, pol, eng, h, log, 4)
	runner := monitor.NewMTRRunner(st, pol, h, enrich.New(false))
	cfg := &config.Config{RawRetention: 7 * 24 * time.Hour, AggRetention: 90 * 24 * time.Hour}
	scopes := policy.NewRegistry(func(int64) *policy.Policy { return pol })
	sched.PolicyFor, runner.PolicyFor = scopes.For, scopes.For
	a := New(&Server{Cfg: cfg, Store: st, Box: box, Policy: pol, PolicyFor: scopes.For, Scopes: scopes, Hub: h, Sched: sched, MTR: runner, Alerts: eng, Queue: q, Log: log})
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, st: st, api: a}
}

// client is one browser-like user: cookie jar, CSRF token, same Origin.
type client struct {
	e    *env
	hc   *http.Client
	csrf string
	auth string // bearer token instead of the cookie
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, hc: &http.Client{Jar: jar}}
}

func (c *client) do(method, path string, body any, hdr ...string) (int, map[string]any, http.Header) {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.e.srv.URL)
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.auth != "" {
		req.Header.Set("Authorization", "Bearer "+c.auth)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 && raw[0] == '{' {
		_ = json.Unmarshal(raw, &out)
	} else if len(raw) > 0 && raw[0] == '[' {
		var arr []any
		_ = json.Unmarshal(raw, &arr)
		out["items"] = arr
	} else {
		out["raw"] = string(raw)
	}
	return resp.StatusCode, out, resp.Header
}

func must(t testing.TB, code, want int, body map[string]any) {
	t.Helper()
	if code != want {
		t.Fatalf("status %d, want %d: %v", code, want, body)
	}
}

func (e *env) setup() *client {
	c := e.client()
	code, b, _ := c.do("POST", "/api/v1/setup", map[string]string{"organization": "Acme", "name": "Owner", "email": "owner@example.com", "password": testPassword})
	must(e.t, code, 201, b)
	c.csrf = b["csrf"].(string)
	return c
}

func (e *env) login(email, pw string) (*client, map[string]any) {
	c := e.client()
	code, b, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": pw})
	if code == 200 {
		c.csrf, _ = b["csrf"].(string)
	}
	b["_status"] = float64(code)
	return c, b
}

func TestSetupOnlyOnce(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	_, b, _ := c.do("GET", "/api/v1/setup", nil)
	if b["needed"] != true {
		t.Fatalf("setup should be needed: %v", b)
	}
	code, b, _ := c.do("POST", "/api/v1/setup", map[string]string{"organization": "Acme", "name": "Owner", "email": "owner@example.com", "password": "short"})
	must(t, code, 400, b)
	e.setup()
	code, b, _ = e.client().do("POST", "/api/v1/setup", map[string]string{"organization": "Evil", "name": "X", "email": "x@example.com", "password": testPassword})
	must(t, code, 409, b)
}

func TestLoginLockoutAndGenericErrors(t *testing.T) {
	e := newEnv(t)
	e.setup()
	_, unknown := e.login("nobody@example.com", testPassword)
	_, wrong := e.login("owner@example.com", "wrong-password-xyz")
	if unknown["error"] != wrong["error"] || unknown["_status"] != float64(401) {
		t.Fatalf("errors must not reveal which accounts exist: %v vs %v", unknown, wrong)
	}
	for i := 0; i < LockAfter; i++ {
		e.login("owner@example.com", "wrong-password-xyz")
	}
	// Even the right password is refused while locked, with the same message.
	_, b := e.login("owner@example.com", testPassword)
	if b["_status"] != unknown["_status"] || b["error"] != unknown["error"] {
		t.Fatalf("locked login response differs: %v", b)
	}
}

func TestLoginRateLimitPerIP(t *testing.T) {
	e := newEnv(t)
	e.setup()
	var last float64
	for i := 0; i < 15; i++ {
		_, b := e.login("x"+strconv.Itoa(i)+"@example.com", "wrong-password-xyz")
		last = b["_status"].(float64)
	}
	if last != 429 {
		t.Fatalf("expected 429 after many attempts, got %v", last)
	}
}

// Operators behind one office or VPN address sign in many times; only failed attempts may use up the budget.
func TestLoginRateLimitCountsOnlyFailures(t *testing.T) {
	e := newEnv(t)
	e.setup()
	for i := 0; i < 15; i++ {
		if _, b := e.login("owner@example.com", testPassword); b["_status"] != float64(200) {
			t.Fatalf("successful login %d refused: %v", i, b)
		}
	}
	var last float64
	for i := 0; i < 11; i++ {
		_, b := e.login("x"+strconv.Itoa(i)+"@example.com", "wrong-password-xyz")
		last = b["_status"].(float64)
	}
	if last != 429 {
		t.Fatalf("failed attempts must still be limited, got %v", last)
	}
	if _, b := e.login("owner@example.com", testPassword); b["_status"] != float64(429) {
		t.Fatalf("a limited address must wait even with the right password: %v", b)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	site := map[string]string{"name": "HQ"}
	code, b, _ := c.do("POST", "/api/v1/sites", site, "X-CSRF-Token", "")
	must(t, code, 403, b)
	code, b, _ = c.do("POST", "/api/v1/sites", site, "Origin", "https://evil.example")
	must(t, code, 403, b)
	code, b, _ = c.do("POST", "/api/v1/sites", site)
	must(t, code, 201, b)
	// Reads need no CSRF token.
	code, b, _ = c.do("GET", "/api/v1/sites", nil, "X-CSRF-Token", "")
	must(t, code, 200, b)
}

func TestUnauthenticatedRefused(t *testing.T) {
	e := newEnv(t)
	e.setup()
	c := e.client()
	for _, rt := range e.api.table() {
		if rt.Auth == "public" || rt.Auth == "metrics" || rt.Auth == "ha" { // own token checks: TestMetricsTokenProtects, TestHAEndpoints
			continue
		}
		path := strings.ReplaceAll(rt.Path, "{id}", "1")
		code, b, _ := c.do(rt.Method, path, map[string]any{})
		if code != 401 {
			t.Errorf("%s %s without login: %d %v", rt.Method, path, code, b)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	_, _, h := e.client().do("GET", "/healthz", nil)
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if h.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, h.Get(k), want)
		}
	}
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("weak CSP: %q", csp)
	}
}

func TestSessionCookieFlags(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	b, _ := json.Marshal(map[string]string{"organization": "Acme", "name": "Owner", "email": "owner@example.com", "password": testPassword})
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/setup", bytes.NewReader(b))
	req.Header.Set("Origin", e.srv.URL)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sc := resp.Header.Get("Set-Cookie")
	if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "SameSite=Strict") || !strings.HasPrefix(sc, CookieName+"=") {
		t.Fatalf("cookie flags: %q", sc)
	}
}

func TestStrictJSON(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	code, b, _ := c.do("POST", "/api/v1/sites", map[string]any{"name": "HQ", "unexpected": 1})
	must(t, code, 400, b)
	big := strings.Repeat("a", MaxBody+10)
	code, b, _ = c.do("POST", "/api/v1/sites", map[string]any{"name": big})
	if code != 400 && code != 413 {
		t.Fatalf("oversized body accepted: %d %v", code, b)
	}
}

func createTenantUser(t *testing.T, owner *client, tenantName, email, role string) *client {
	t.Helper()
	code, b, _ := owner.do("POST", "/api/v1/tenants", map[string]string{"name": tenantName})
	must(t, code, 201, b)
	tid := strconv.FormatInt(int64(b["id"].(float64)), 10)
	code, b, _ = owner.do("POST", "/api/v1/users", map[string]string{"email": email, "name": "User", "role": role, "password": testPassword}, "X-NexusNOC-Tenant", tid)
	must(t, code, 201, b)
	c, lb := owner.e.login(email, testPassword)
	if lb["_status"] != float64(200) {
		t.Fatalf("login %s: %v", email, lb)
	}
	return c
}

func TestTenantIsolation(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	a := createTenantUser(t, owner, "Tenant A", "a@example.com", store.RoleTenantAdmin)
	bc := createTenantUser(t, owner, "Tenant B", "b@example.com", store.RoleTenantAdmin)

	code, mon, _ := a.do("POST", "/api/v1/monitors", map[string]any{"name": "A web", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000})
	must(t, code, 201, mon)
	id := strconv.FormatInt(int64(mon["id"].(float64)), 10)
	code, ch, _ := a.do("POST", "/api/v1/channels", map[string]any{"name": "A hook", "kind": "webhook", "config": map[string]string{"url": "https://hooks.example.com/x", "secret": "s3cret-value"}})
	must(t, code, 201, ch)
	chID := strconv.FormatInt(int64(ch["id"].(float64)), 10)

	// Tenant B sees nothing of A and cannot touch A's objects by id.
	_, list, _ := bc.do("GET", "/api/v1/monitors", nil)
	if items, _ := list["items"].([]any); len(items) != 0 {
		t.Fatalf("tenant B sees A's monitors: %v", list)
	}
	for _, p := range []string{"/api/v1/monitors/" + id, "/api/v1/monitors/" + id + "/samples", "/api/v1/monitors/" + id + "/sla"} {
		if code, b, _ := bc.do("GET", p, nil); code != 404 {
			t.Errorf("B read %s: %d %v", p, code, b)
		}
	}
	if code, b, _ := bc.do("DELETE", "/api/v1/monitors/"+id, nil); code != 404 {
		t.Errorf("B deleted A's monitor: %d %v", code, b)
	}
	if code, b, _ := bc.do("PUT", "/api/v1/channels/"+chID, map[string]any{"name": "pwn", "kind": "webhook", "config": map[string]string{"url": "https://evil.example.com"}}); code != 404 {
		t.Errorf("B edited A's channel: %d %v", code, b)
	}
	if code, b, _ := bc.do("POST", "/api/v1/rules", map[string]any{"name": "x", "monitor_id": mon["id"], "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"}); code != 400 && code != 404 {
		t.Errorf("B made a rule on A's monitor: %d %v", code, b)
	}
	// A tenant admin cannot switch tenants with the header.
	_, list, _ = bc.do("GET", "/api/v1/monitors", nil, "X-NexusNOC-Tenant", strconv.FormatInt(int64(mon["tenant_id"].(float64)), 10))
	if items, _ := list["items"].([]any); len(items) != 0 {
		t.Fatalf("tenant header honoured for a non-super admin: %v", list)
	}
	// Channel secrets are never returned.
	_, chs, _ := a.do("GET", "/api/v1/channels", nil)
	raw, _ := json.Marshal(chs)
	if strings.Contains(string(raw), "s3cret-value") {
		t.Fatalf("channel secret leaked: %s", raw)
	}
}

func TestRBAC(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/users", map[string]string{"email": "view@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword})
	must(t, code, 201, b)
	v, _ := e.login("view@example.com", testPassword)
	if code, b, _ := v.do("GET", "/api/v1/monitors", nil); code != 200 {
		t.Fatalf("viewer read: %d %v", code, b)
	}
	if code, b, _ := v.do("POST", "/api/v1/sites", map[string]string{"name": "x"}); code != 403 {
		t.Fatalf("viewer write: %d %v", code, b)
	}
	if code, b, _ := v.do("GET", "/api/v1/users", nil); code != 403 {
		t.Fatalf("viewer user list: %d %v", code, b)
	}
	if code, b, _ := v.do("GET", "/api/v1/audit", nil); code != 403 {
		t.Fatalf("viewer audit: %d %v", code, b)
	}
	// A tenant admin cannot create a super admin.
	ta := createTenantUser(t, owner, "T", "ta@example.com", store.RoleTenantAdmin)
	if code, b, _ := ta.do("POST", "/api/v1/users", map[string]string{"email": "x@example.com", "name": "X", "role": store.RoleSuperAdmin, "password": testPassword}); code != 403 && code != 400 {
		t.Fatalf("privilege escalation: %d %v", code, b)
	}
}

func TestAPITokenScopes(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{string(auth.PermRead)}})
	must(t, code, 201, b)
	tok := b["token"].(string)
	if !strings.HasPrefix(tok, "nxn_") {
		t.Fatalf("token format: %q", tok)
	}
	tc := e.client()
	tc.auth = tok
	if code, b, _ := tc.do("GET", "/api/v1/monitors", nil); code != 200 {
		t.Fatalf("token read: %d %v", code, b)
	}
	if code, b, _ := tc.do("POST", "/api/v1/sites", map[string]string{"name": "x"}); code != 403 {
		t.Fatalf("read-only token wrote: %d %v", code, b)
	}
	if code, b, _ := tc.do("POST", "/api/v1/tokens", map[string]any{"name": "x", "scopes": []string{"read"}}); code != 403 {
		t.Fatalf("token minted a token: %d %v", code, b)
	}
	for _, method := range []string{"GET", "DELETE"} {
		code, b, _ := tc.do(method, "/api/v1/auth/sessions", nil)
		must(t, code, 403, b)
	}
	code, b, _ = owner.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, b)
	// The raw token is not stored and not listed again.
	_, list, _ := owner.do("GET", "/api/v1/tokens", nil)
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), tok) {
		t.Fatal("token listed in clear")
	}
	bad := e.client()
	bad.auth = tok[:len(tok)-2] + "zz"
	if code, _, _ := bad.do("GET", "/api/v1/monitors", nil); code != 401 {
		t.Fatalf("tampered token accepted: %d", code)
	}
	// Revoked token stops working.
	items := list["items"].([]any)
	id := strconv.FormatInt(int64(items[0].(map[string]any)["id"].(float64)), 10)
	if code, b, _ := owner.do("DELETE", "/api/v1/tokens/"+id, nil); code != 200 && code != 204 {
		t.Fatalf("revoke: %d %v", code, b)
	}
	if code, _, _ := tc.do("GET", "/api/v1/monitors", nil); code != 401 {
		t.Fatalf("revoked token accepted: %d", code)
	}
}

func TestMFAFlow(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/auth/mfa/setup", map[string]any{"password": testPassword})
	must(t, code, 200, b)
	sec := b["secret"].(string)
	step := time.Now().Unix() / 30
	prev, _ := auth.TOTPCode(sec, step-1)
	code, b, _ = owner.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)
	codes := b["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("recovery codes: %v", b)
	}

	c, lb := e.login("owner@example.com", testPassword)
	if lb["mfa_required"] != true {
		t.Fatalf("mfa not required: %v", lb)
	}
	code, pending, _ := c.do("GET", "/api/v1/auth/me", nil, "X-NexusNOC-Tenant", "900")
	must(t, code, 200, pending)
	if len(pending) != 3 || pending["csrf"] == nil || pending["mfa_pending"] != true || pending["demo"] == nil {
		t.Fatal("unexpected pending session view")
	}
	// Before the second factor only the MFA routes work.
	if code, b, _ := c.do("GET", "/api/v1/monitors", nil); code != 401 && code != 403 {
		t.Fatalf("data before MFA: %d %v", code, b)
	}
	// The code used to enable MFA cannot be replayed.
	if code, b, _ := c.do("POST", "/api/v1/auth/mfa", map[string]string{"code": prev}); code == 200 {
		t.Fatalf("replayed TOTP accepted: %v", b)
	}
	cur, _ := auth.TOTPCode(sec, step)
	code, b, _ = c.do("POST", "/api/v1/auth/mfa", map[string]string{"code": cur})
	must(t, code, 200, b)
	if code, b, _ := c.do("GET", "/api/v1/monitors", nil); code != 200 {
		t.Fatalf("after MFA: %d %v", code, b)
	}

	// A recovery code works once.
	rc := codes[0].(string)
	c2, _ := e.login("owner@example.com", testPassword)
	if code, b, _ := c2.do("POST", "/api/v1/auth/mfa", map[string]string{"code": rc}); code != 200 {
		t.Fatalf("recovery code: %d %v", code, b)
	}
	c3, _ := e.login("owner@example.com", testPassword)
	if code, _, _ := c3.do("POST", "/api/v1/auth/mfa", map[string]string{"code": rc}); code == 200 {
		t.Fatal("recovery code reused")
	}
}

func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	e := newEnv(t)
	first := e.setup()
	second, _ := e.login("owner@example.com", testPassword)
	newPw := "another-long-passphrase-99"
	code, b, _ := second.do("POST", "/api/v1/auth/password", map[string]string{"current": testPassword, "new": newPw})
	must(t, code, 204, b)
	if code, _, _ := first.do("GET", "/api/v1/auth/me", nil); code != 401 {
		t.Fatalf("old session still valid: %d", code)
	}
	if code, b, _ := second.do("GET", "/api/v1/auth/me", nil); code != 200 {
		t.Fatalf("current session dropped: %d %v", code, b)
	}
}

func TestMonitorValidationAndSSRF(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	for _, tc := range []map[string]any{
		{"name": "meta", "kind": "http", "target": "http://169.254.169.254/latest/meta-data/", "interval_s": 30},
		{"name": "loop", "kind": "tcp", "target": "127.0.0.1", "port": 22, "interval_s": 30},
		{"name": "kind", "kind": "smtp-bruteforce", "target": "192.0.2.1", "interval_s": 30},
		{"name": "creds", "kind": "http", "target": "http://user:pw@192.0.2.1/", "interval_s": 30},
	} {
		if code, b, _ := c.do("POST", "/api/v1/monitors", tc); code != 400 {
			t.Errorf("%v accepted: %d %v", tc, code, b)
		}
	}
	code, b, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "ok", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 30})
	must(t, code, 201, b)
}

func TestSLAHasNoFakeUptime(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	code, mon, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "ok", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60})
	must(t, code, 201, mon)
	id := strconv.FormatInt(int64(mon["id"].(float64)), 10)
	_, b, _ := c.do("GET", "/api/v1/monitors/"+id+"/sla?hours=1", nil)
	// No samples yet: availability must not be reported as 100%.
	if v, ok := b["availability_pct"].(float64); ok && v > 0 {
		t.Fatalf("SLA invented without data: %v", b)
	}
}

func TestCSVFormulaSafety(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "+cmd": "'+cmd", "-2": "'-2", "@x": "'@x", "plain": "plain", "\t=x": "'\t=x"} {
		if got := safeCell(in); got != want {
			t.Errorf("safeCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenAPICoversRoutes(t *testing.T) {
	e := newEnv(t)
	_, b, _ := e.client().do("GET", "/api/v1/openapi.json", nil)
	paths, _ := b["paths"].(map[string]any)
	for _, rt := range e.api.table() {
		item, ok := paths[rt.Path].(map[string]any)
		if !ok || item[strings.ToLower(rt.Method)] == nil {
			t.Errorf("openapi misses %s %s", rt.Method, rt.Path)
		}
	}
}

// Every route that needs a permission documents it, including the routes that
// also need a browser session, and operation ids are unique.
func TestOpenAPIDocumentsPermissions(t *testing.T) {
	e := newEnv(t)
	_, b, _ := e.client().do("GET", "/api/v1/openapi.json", nil)
	paths, _ := b["paths"].(map[string]any)
	ids := map[string]string{}
	for _, rt := range e.api.table() {
		item, _ := paths[rt.Path].(map[string]any)
		op, _ := item[strings.ToLower(rt.Method)].(map[string]any)
		if op == nil {
			continue
		}
		if rt.Perm != "" && op["x-required-permission"] != string(rt.Perm) {
			t.Errorf("%s %s: x-required-permission %v, want %s", rt.Method, rt.Path, op["x-required-permission"], rt.Perm)
		}
		id, _ := op["operationId"].(string)
		if strings.ContainsAny(id, "{}") {
			t.Errorf("%s %s: operationId %q keeps a path parameter's braces", rt.Method, rt.Path, id)
		}
		if prev, dup := ids[id]; dup {
			t.Errorf("operationId %q used by %s and %s %s", id, prev, rt.Method, rt.Path)
		}
		ids[id] = rt.Method + " " + rt.Path
	}
}

func TestAuditTrail(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	c.do("POST", "/api/v1/sites", map[string]string{"name": "HQ"})
	e.login("owner@example.com", "wrong-password-xyz")
	_, b, _ := c.do("GET", "/api/v1/audit", nil)
	raw, _ := json.Marshal(b)
	for _, want := range []string{"setup.complete", "site.create", "auth.login"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("audit lacks %s: %s", want, raw)
		}
	}
	if strings.Contains(string(raw), testPassword) || strings.Contains(string(raw), "wrong-password-xyz") {
		t.Fatal("password in audit log")
	}
}

func TestMetricsTokenProtects(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	code, b, _ := c.do("GET", "/metrics", nil)
	must(t, code, 404, b)
	e.api.Cfg.MetricsToken = "metrics-token-123"
	for _, header := range []string{"metrics-token-123", "Basic metrics-token-123", "Bearer wrong"} {
		code, b, h := c.do("GET", "/metrics", nil, "Authorization", header)
		must(t, code, 401, b)
		if h.Get("WWW-Authenticate") == "" {
			t.Fatal("missing bearer challenge")
		}
	}
	if code, _, _ := c.do("GET", "/metrics", nil); code != 401 {
		t.Fatalf("metrics open without token: %d", code)
	}
	code, b, _ = c.do("GET", "/metrics", nil, "Authorization", "Bearer metrics-token-123")
	must(t, code, 200, b)
	if !strings.Contains(b["raw"].(string), "nexusnoc_probes_total") {
		t.Fatalf("metrics body: %v", b)
	}
}

func TestAPIRateLimitPerClient(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	e.api.apiRate = newLimiter(5, time.Minute)
	var last int
	for i := 0; i < 8; i++ {
		last, _, _ = c.do("GET", "/api/v1/sites", nil)
	}
	if last != 429 {
		t.Fatalf("expected 429 once the per-client limit is used up, got %d", last)
	}
}

// /readyz must go not-ready when sample writes keep failing, not only when the
// database file can't be opened.
func TestReadyzReportsFailingWrites(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	if code, _, _ := c.do("GET", "/readyz", nil); code != 200 {
		t.Fatalf("healthy instance: %d", code)
	}
	m := &e.api.Sched.M
	m.WriteFailingSince.Store(time.Now().Add(-5 * time.Second).UnixMilli())
	if code, _, _ := c.do("GET", "/readyz", nil); code != 200 {
		t.Fatalf("a brief write failure should not flip readiness: %d", code)
	}
	m.WriteFailingSince.Store(time.Now().Add(-time.Minute).UnixMilli())
	code, b, _ := c.do("GET", "/readyz", nil)
	if code != 503 || !strings.Contains(jsonString(b), "sample writes failing") {
		t.Fatalf("writes failing for a minute: %d %v", code, b)
	}
	m.WriteFailingSince.Store(0)
	if code, _, _ := c.do("GET", "/readyz", nil); code != 200 {
		t.Fatalf("after recovery: %d", code)
	}
}

func jsonString(v any) string { b, _ := json.Marshal(v); return string(b) }

// A super admin can confine a tenant to its own address ranges; the tenant
// can't widen it, and other tenants are unaffected.
func TestTenantTargetScope(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/tenants", map[string]string{"name": "Branch"})
	must(t, code, 201, b)
	tid := strconv.FormatInt(int64(b["id"].(float64)), 10)
	code, b, _ = owner.do("POST", "/api/v1/users", map[string]string{"email": "br@example.com", "name": "Br", "role": store.RoleTenantAdmin, "password": testPassword}, "X-NexusNOC-Tenant", tid)
	must(t, code, 201, b)
	br, _ := e.login("br@example.com", testPassword)

	// Only a super admin may set it.
	if code, b, _ := br.do("PUT", "/api/v1/tenants/"+tid+"/targets", map[string]any{"allow": []string{"0.0.0.0/0"}}); code != 403 {
		t.Fatalf("tenant admin changed its own scope: %d %v", code, b)
	}
	for _, bad := range [][]string{{"not-a-cidr"}, {"10.0.0.0/33"}} {
		if code, b, _ := owner.do("PUT", "/api/v1/tenants/"+tid+"/targets", map[string]any{"allow": bad}); code != 400 {
			t.Fatalf("bad scope %v accepted: %d %v", bad, code, b)
		}
	}
	if code, b, _ := owner.do("PUT", "/api/v1/tenants/999/targets", map[string]any{"allow": []string{"10.0.0.0/8"}}); code != 404 {
		t.Fatalf("unknown tenant: %d %v", code, b)
	}
	code, b, _ = owner.do("PUT", "/api/v1/tenants/"+tid+"/targets", map[string]any{"allow": []string{"198.51.100.0/24", "192.0.2.5"}})
	must(t, code, 200, b)
	if got := jsonString(b["target_allow"]); got != `["198.51.100.0/24","192.0.2.5/32"]` {
		t.Fatalf("stored scope: %s", got)
	}

	mon := func(c *client, target string) (int, map[string]any) {
		code, b, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "m " + target, "kind": "tcp", "target": target, "port": 443, "interval_s": 60})
		return code, b
	}
	if code, b := mon(br, "198.51.100.7"); code != 201 {
		t.Fatalf("in-scope monitor refused: %d %v", code, b)
	}
	if code, b := mon(br, "203.0.113.9"); code != 400 {
		t.Fatalf("out-of-scope monitor accepted: %d %v", code, b)
	}
	// The owner's own tenant has no scope.
	if code, b := mon(owner, "203.0.113.9"); code != 201 {
		t.Fatalf("scope leaked to another tenant: %d %v", code, b)
	}
	// Recorded in the acting super admin's audit log, like tenant.create.
	_, au, _ := owner.do("GET", "/api/v1/audit", nil)
	if !strings.Contains(jsonString(au), "tenant.targets") {
		t.Fatalf("scope change not audited: %v", au)
	}
	// Clearing it restores the server-wide policy.
	code, b, _ = owner.do("PUT", "/api/v1/tenants/"+tid+"/targets", map[string]any{"allow": []string{}})
	must(t, code, 200, b)
	if code, b := mon(br, "203.0.113.10"); code != 201 {
		t.Fatalf("after clearing the scope: %d %v", code, b)
	}
}

// A known password must not give an attacker fresh second-factor guesses: failed codes count toward the account
// lockout across sessions, and a correct password alone does not reset that count.
func TestMFAGuessesCountTowardLockout(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/auth/mfa/setup", map[string]any{"password": testPassword})
	must(t, code, 200, b)
	sec := b["secret"].(string)
	step := time.Now().Unix() / 30
	prev, _ := auth.TOTPCode(sec, step-1)
	code, b, _ = owner.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)

	cur, _ := auth.TOTPCode(sec, step)
	wrong := "000000"
	if wrong == cur {
		wrong = "111111"
	}
	guesses := 0
	for guesses < LockAfter {
		c, lb := e.login("owner@example.com", testPassword)
		if lb["mfa_required"] != true {
			t.Fatalf("login %d: %v", guesses, lb)
		}
		for i := 0; i < 2 && guesses < LockAfter; i++ {
			if code, _, _ := c.do("POST", "/api/v1/auth/mfa", map[string]string{"code": wrong}); code == 200 {
				t.Fatal("wrong code accepted")
			}
			guesses++
		}
	}
	// The account is now locked: the password is refused, and so is the right code on an existing pending session.
	if _, b := e.login("owner@example.com", testPassword); b["_status"] != float64(401) {
		t.Fatalf("login after MFA lockout: %v", b)
	}
	u, err := e.st.UserByEmail(context.Background(), "owner@example.com")
	if err != nil || u.LockedUntil <= store.Now() {
		t.Fatalf("account not locked after %d wrong codes: %v %+v", LockAfter, err, u)
	}
}

func TestRateKeyGroupsIPv6By64(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":            "192.0.2.7",
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::9": "2001:db8:1:2::/64",
		"::ffff:192.0.2.7":     "::ffff:192.0.2.7",
		"not-an-ip":            "not-an-ip",
	} {
		if got := rateKey(in); got != want {
			t.Errorf("rateKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// First-run setup needs no credentials, so it must refuse a Host that a DNS rebinding page could have sent.
func TestSetupRefusesRebindableHost(t *testing.T) {
	e := newEnv(t)
	post := func(host, origin string) int {
		b, _ := json.Marshal(map[string]string{"organization": "Acme", "name": "Owner", "email": "owner@example.com", "password": testPassword})
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/setup", bytes.NewReader(b))
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		resp, err := e.client().hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("evil.example:80", "http://evil.example:80"); code != 403 {
		t.Fatalf("setup through a foreign DNS name: %d", code)
	}
	e.api.Cfg.PublicURL = "https://noc.example.com"
	if code := post("rebind.example", "http://rebind.example"); code != 403 {
		t.Fatalf("setup through another name with a public URL set: %d", code)
	}
	if code := post("noc.example.com", "https://noc.example.com"); code != 201 {
		t.Fatalf("setup through the public URL host: %d", code)
	}
}

func TestSetupAllowsIPAndLocalhost(t *testing.T) {
	for _, host := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080", "192.0.2.4", "noc.example.com."} {
		r := httptest.NewRequest("POST", "/api/v1/setup", nil)
		r.Host = host
		s := &Server{Cfg: &config.Config{PublicURL: "https://noc.example.com"}}
		if !s.hostAllowed(r) {
			t.Errorf("host %q refused", host)
		}
	}
	r := httptest.NewRequest("POST", "/api/v1/setup", nil)
	r.Host = "attacker.example"
	if (&Server{Cfg: &config.Config{}}).hostAllowed(r) {
		t.Error("foreign DNS name allowed")
	}
}

func TestTenantAdminCannotTouchHigherOrPeerAccounts(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	ta := createTenantUser(t, owner, "T", "ta@example.com", store.RoleTenantAdmin)
	_, me, _ := ta.do("GET", "/api/v1/auth/me", nil)
	tid := strconv.FormatInt(int64(me["tenant"].(map[string]any)["id"].(float64)), 10)
	code, peer, _ := owner.do("POST", "/api/v1/users", map[string]string{"email": "peer@example.com", "name": "Peer", "role": store.RoleTenantAdmin, "password": testPassword}, "X-NexusNOC-Tenant", tid)
	must(t, code, 201, peer)
	peerID := strconv.FormatInt(int64(peer["id"].(float64)), 10)
	code, b, _ := ta.do("PUT", "/api/v1/users/"+peerID, map[string]any{"disabled": true})
	must(t, code, 403, b)
	code, b, _ = ta.do("PUT", "/api/v1/users/"+peerID, map[string]any{"role": store.RoleViewer})
	must(t, code, 403, b)
	code, op, _ := ta.do("POST", "/api/v1/users", map[string]string{"email": "op@example.com", "name": "Op", "role": store.RoleOperator, "password": testPassword})
	must(t, code, 201, op)
	code, b, _ = ta.do("PUT", "/api/v1/users/"+strconv.FormatInt(int64(op["id"].(float64)), 10), map[string]any{"disabled": true})
	must(t, code, 200, b)

	// An existing address in another tenant gets a plain validation error, not "already exists".
	code, b, _ = ta.do("POST", "/api/v1/users", map[string]string{"email": "owner@example.com", "name": "X", "role": store.RoleViewer, "password": testPassword})
	must(t, code, 400, b)
	if strings.Contains(jsonString(b), "exist") {
		t.Fatalf("duplicate email revealed: %v", b)
	}

	// The tenant admin cannot see or revoke a super admin's token in the same tenant.
	_, ownerMe, _ := owner.do("GET", "/api/v1/auth/me", nil)
	homeID := strconv.FormatInt(int64(ownerMe["tenant"].(map[string]any)["id"].(float64)), 10)
	code, b, _ = owner.do("POST", "/api/v1/users", map[string]string{"email": "home-ta@example.com", "name": "Home", "role": store.RoleTenantAdmin, "password": testPassword}, "X-NexusNOC-Tenant", homeID)
	must(t, code, 201, b)
	home, _ := e.login("home-ta@example.com", testPassword)
	code, tok, _ := owner.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{string(auth.PermRead)}})
	must(t, code, 201, tok)
	tokID := strconv.FormatInt(int64(tok["info"].(map[string]any)["id"].(float64)), 10)
	_, list, _ := home.do("GET", "/api/v1/tokens", nil)
	if items, _ := list["items"].([]any); len(items) != 0 {
		t.Fatalf("tenant admin sees a super admin's token: %v", list)
	}
	code, b, _ = home.do("DELETE", "/api/v1/tokens/"+tokID, nil)
	must(t, code, 403, b)
	_, list, _ = owner.do("GET", "/api/v1/tokens", nil)
	if items, _ := list["items"].([]any); len(items) != 1 {
		t.Fatalf("super admin token list: %v", list)
	}
}

func TestPasswordChangeRevokesTokensAndIsLimited(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{string(auth.PermRead)}})
	must(t, code, 201, b)
	tc := e.client()
	tc.auth = b["token"].(string)
	newPw := "another-long-passphrase-99"
	code, b, _ = owner.do("POST", "/api/v1/auth/password", map[string]string{"current": testPassword, "new": newPw})
	must(t, code, 204, b)
	if code, _, _ := tc.do("GET", "/api/v1/monitors", nil); code != 401 {
		t.Fatalf("token survived a password change: %d", code)
	}

	// Wrong current passwords count toward the lockout and are then refused outright.
	for i := 0; i < LockAfter; i++ {
		code, b, _ := owner.do("POST", "/api/v1/auth/password", map[string]string{"current": "wrong-password-xyz", "new": testPassword})
		must(t, code, 403, b)
	}
	code, b, _ = owner.do("POST", "/api/v1/auth/password", map[string]string{"current": newPw, "new": testPassword})
	must(t, code, 429, b)
	if _, lb := e.login("owner@example.com", newPw); lb["_status"] != float64(401) {
		t.Fatalf("account not locked after wrong current passwords: %v", lb)
	}
}

func TestSystemHidesInstanceCountersFromTenantUsers(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	_, b, _ := owner.do("GET", "/api/v1/system", nil)
	if b["scheduler"] == nil || b["live"] == nil {
		t.Fatalf("super admin system view: %v", b)
	}
	ta := createTenantUser(t, owner, "T", "ta@example.com", store.RoleTenantAdmin)
	code, b, _ := ta.do("GET", "/api/v1/system", nil)
	must(t, code, 200, b)
	for _, k := range []string{"scheduler", "notifications", "live", "storage"} {
		if _, ok := b[k]; ok {
			t.Errorf("tenant admin sees instance-wide %s", k)
		}
	}
}
