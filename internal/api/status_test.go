package api

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func TestStatusPublication(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	other := createTenantUser(t, admin, "Second tenant", "other@example.com", store.RoleTenantAdmin)
	operator := createTenantUser(t, admin, "Operator tenant", "op@example.com", store.RoleOperator)
	code, m, _ := admin.do("POST", "/api/v1/monitors", map[string]any{"name": "internal host", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 10, "timeout_ms": 1000})
	must(t, code, 201, m)
	id := int64(m["id"].(float64))
	path := "/api/v1/monitors/" + strconv.FormatInt(id, 10) + "/publication"
	label := map[string]string{"label": "Customer portal"}
	code, b, _ := admin.do("GET", path, nil)
	must(t, code, 200, b)
	if len(b) != 0 {
		t.Fatal("new monitor was published")
	}
	code, b, _ = operator.do("PUT", path, label)
	must(t, code, 403, b)
	code, b, _ = other.do("PUT", path, label)
	must(t, code, 404, b)
	code, b, _ = admin.do("PUT", path, label, "X-CSRF-Token", "")
	must(t, code, 403, b)
	code, b, _ = admin.do("PUT", path, label)
	must(t, code, 200, b)
	key := b["key"].(string)
	if len(key) != 32 {
		t.Fatal("invalid public key length")
	}
	public := "/api/v1/status/" + key
	check := func(want string, hasTimestamp bool) {
		t.Helper()
		code, b, h := e.client().do("GET", public, nil)
		must(t, code, 200, b)
		if b["status"] != want || (b["observed_at"] != nil) != hasTimestamp || b["label"] != "Customer portal" || b["source"] != "local_probe" || b["demo"] != false || len(b) != 5 || h.Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected public status: %v", b)
		}
	}
	check("unavailable", false)
	for _, tc := range []struct {
		age  time.Duration
		ok   bool
		want string
	}{{time.Hour, true, "unavailable"}, {time.Second * 2, false, "down"}, {time.Second, true, "up"}} {
		if _, err := e.st.InsertSamples(context.Background(), []store.SampleRow{{TenantID: int64(m["tenant_id"].(float64)), MonitorID: id, TS: time.Now().Add(-tc.age).UnixMilli(), OK: tc.ok, Error: "private diagnostics"}}); err != nil {
			t.Fatal(err)
		}
		check(tc.want, true)
	}
	code, b, _ = other.do("DELETE", path, nil)
	must(t, code, 404, b)
	code, b, _ = admin.do("PUT", path, label)
	must(t, code, 200, b)
	if b["key"] != key {
		t.Fatal("idempotent publish changed the link")
	}
	code, b, _ = admin.do("DELETE", path, nil)
	must(t, code, 204, b)
	code, b, _ = e.client().do("GET", public, nil)
	must(t, code, 404, b)
	code, b, _ = admin.do("PUT", path, label)
	must(t, code, 200, b)
	if b["key"] == key {
		t.Fatal("revoked link reused")
	}
	newKey := b["key"].(string)
	code, b, _ = admin.do("PUT", "/api/v1/monitors/"+strconv.FormatInt(id, 10), map[string]any{"name": "replacement", "kind": "tcp", "target": "192.0.2.11", "port": 443, "interval_s": 10, "timeout_ms": 1000})
	must(t, code, 200, b)
	code, b, _ = e.client().do("GET", "/api/v1/status/"+newKey, nil)
	must(t, code, 404, b)

	_, logs, _ := admin.do("GET", "/api/v1/audit?action=monitor.", nil)
	entries := logs["items"].([]any)
	found := false
	for _, entry := range entries {
		row := entry.(map[string]any)
		if row["action"] == "monitor.unpublish" {
			found = true
		}
		if strings.Contains(row["target"].(string), key) {
			t.Fatal("public link in audit log")
		}
	}
	if !found {
		t.Fatal("revocation not audited")
	}
}

func TestStatusAccessLogMasksKeys(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{Log: slog.New(slog.NewTextHandler(&buf, nil))}
	h := s.accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	const key = "fixture-private-link"
	for _, method := range []string{"HEAD", "GET", "POST"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/api/v1/status/"+key, nil))
	}
	if strings.Contains(buf.String(), key) || strings.Count(buf.String(), "/api/v1/status/{key}") != 3 {
		t.Fatal("anonymous link logging did not mask each method")
	}
}

func TestChannelTestUsesTenantBudget(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	code, body, _ := admin.do("POST", "/api/v1/channels", map[string]any{"name": "Offline", "kind": "webhook", "enabled": false, "config": map[string]string{"url": "https://offline.example.test/notify"}})
	must(t, code, 201, body)
	path := "/api/v1/channels/" + strconv.FormatInt(int64(body["id"].(float64)), 10) + "/test"
	code, body, _ = admin.do("POST", path, nil)
	must(t, code, 200, body)
	if body["status"] != "skipped" {
		t.Fatal("expected a disabled channel", body)
	}
	e.api.Alerts.Now = func() time.Time { return time.Unix(2000000000, 0) }
	for range alert.NotifyPerMinute {
		e.api.Alerts.AllowNotification(1)
	}
	code, body, header := admin.do("POST", path, nil)
	must(t, code, 429, body)
	if header.Get("Retry-After") == "" {
		t.Fatal("no retry hint")
	}
}
