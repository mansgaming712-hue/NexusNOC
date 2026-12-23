package api

import (
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestDevlogRulesAPI(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()

	code, vUser, _ := owner.do("POST", "/api/v1/users", map[string]string{
		"email": "viewer-dlr@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword,
	})
	must(t, code, 201, vUser)
	viewer := e.client()
	code, _, _ = viewer.do("POST", "/api/v1/auth/login", map[string]string{"email": "viewer-dlr@example.com", "password": testPassword})
	if code != 200 {
		t.Fatalf("viewer login: %d", code)
	}

	// Invalid regex refused.
	if code, _, _ := owner.do("POST", "/api/v1/devlog-rules", map[string]any{
		"name": "Bad regex", "kind": "syslog", "max_severity": 4, "message_regex": "[unclosed", "alert_severity": "warning",
	}); code != 400 {
		t.Fatalf("invalid regex: got %d, want 400", code)
	}

	// Viewer cannot create.
	if code, _, _ := viewer.do("POST", "/api/v1/devlog-rules", map[string]any{
		"name": "Denied", "kind": "syslog", "max_severity": 4, "alert_severity": "warning",
	}); code != 403 {
		t.Fatalf("viewer create: got %d, want 403", code)
	}

	// Create, read, update, delete.
	code, created, _ := owner.do("POST", "/api/v1/devlog-rules", map[string]any{
		"name": "Link Down Syslog", "kind": "syslog", "max_severity": 3, "host_pattern": "core",
		"message_regex": "LINK-3-UPDOWN", "alert_severity": "critical", "cooldown_s": 120,
	})
	must(t, code, 201, created)
	id := idStr(int64(created["id"].(float64)))

	code, got, _ := viewer.do("GET", "/api/v1/devlog-rules/"+id, nil)
	must(t, code, 200, got)
	if got["name"] != "Link Down Syslog" {
		t.Fatalf("unexpected rule: %v", got)
	}

	code, upd, _ := owner.do("PUT", "/api/v1/devlog-rules/"+id, map[string]any{
		"name": "Link Down Updated", "kind": "any", "max_severity": 4, "alert_severity": "warning", "enabled": false,
	})
	must(t, code, 200, upd)
	if upd["enabled"] != false {
		t.Fatalf("expected enabled=false, got %v", upd)
	}

	if code, _, _ := owner.do("DELETE", "/api/v1/devlog-rules/"+id, nil); code != 204 {
		t.Fatalf("delete: got %d, want 204", code)
	}
}
