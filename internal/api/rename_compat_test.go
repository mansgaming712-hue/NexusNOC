package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestRenameBackwardCompatibility(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	ctx := context.Background()
	handler := e.api.Handler()

	// Newly created API tokens use the nct_ prefix.
	code, b, _ := owner.do("POST", "/api/v1/tokens", map[string]any{"name": "new-tok", "scopes": []string{string(auth.PermRead)}})
	if code != 201 {
		t.Fatalf("create token: %d %v", code, b)
	}
	newTok := b["token"].(string)
	if !strings.HasPrefix(newTok, "nct_") {
		t.Fatalf("expected nct_ prefix, got %q", newTok)
	}

	// Legacy nxn_ API tokens stored by hash continue authenticating.
	_, me, _ := owner.do("GET", "/api/v1/auth/me", nil)
	u := me["user"].(map[string]any)
	uid := int64(u["id"].(float64))
	tid := int64(me["tenant"].(map[string]any)["id"].(float64))
	legacyRaw := "nxn_legacy01_" + auth.RandomToken(32)
	if err := e.st.CreateToken(ctx, &store.APIToken{
		TenantID: tid, UserID: uid, Name: "legacy-tok", Prefix: "legacy01",
		TokenHash: auth.HashToken(legacyRaw), Scopes: []string{string(auth.PermRead)},
	}); err != nil {
		t.Fatal(err)
	}
	lc := e.client()
	lc.auth = legacyRaw
	if code, body, _ := lc.do("GET", "/api/v1/monitors", nil); code != 200 {
		t.Fatalf("legacy nxn_ token rejected: %d %v", code, body)
	}

	// Legacy nexusnoc_session cookie authenticates existing browser sessions.
	parsedURL, err := url.Parse(e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var sessCookie *http.Cookie
	for _, c := range owner.hc.Jar.Cookies(parsedURL) {
		if c.Name == CookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("expected session cookie %q", CookieName)
	}
	req := httptest.NewRequest("GET", e.srv.URL+"/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: LegacyCookieName, Value: sessCookie.Value})
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)
	if rw.Code != 200 {
		t.Fatalf("legacy session cookie rejected: %d %s", rw.Code, rw.Body.String())
	}

	// Legacy X-NexusNOC-Tenant header is still accepted for switchable sessions.
	code, tb, _ := owner.do("POST", "/api/v1/tenants", map[string]string{"name": "Second"})
	if code != 201 {
		t.Fatalf("create tenant: %d %v", code, tb)
	}
	secondID := idStr(int64(tb["id"].(float64)))
	if code, body, _ := owner.do("GET", "/api/v1/auth/me", nil, LegacyTenantHeader, secondID); code != 200 {
		t.Fatalf("legacy tenant header rejected: %d %v", code, body)
	} else if int64(body["tenant"].(map[string]any)["id"].(float64)) != int64(tb["id"].(float64)) {
		t.Fatalf("legacy tenant header did not switch tenant: %v", body["tenant"])
	}

	// Logout clears both current and legacy session cookies.
	logoutReq := httptest.NewRequest("POST", e.srv.URL+"/api/v1/auth/logout", nil)
	logoutReq.Header.Set("Origin", e.srv.URL)
	logoutReq.Header.Set("X-CSRF-Token", owner.csrf)
	logoutReq.AddCookie(&http.Cookie{Name: CookieName, Value: sessCookie.Value})
	logoutRW := httptest.NewRecorder()
	handler.ServeHTTP(logoutRW, logoutReq)
	if logoutRW.Code != 204 {
		t.Fatalf("logout: %d %s", logoutRW.Code, logoutRW.Body.String())
	}
	cleared := map[string]bool{}
	for _, c := range logoutRW.Result().Cookies() {
		if c.MaxAge < 0 {
			cleared[c.Name] = true
		}
	}
	if !cleared[CookieName] || !cleared[LegacyCookieName] {
		t.Fatalf("expected both cookies cleared, got %v", cleared)
	}
}
