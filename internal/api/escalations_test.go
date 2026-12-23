package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestEscalationsAndOnCallAPI(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()

	// Seed a channel and viewer user.
	code, ch, _ := owner.do("POST", "/api/v1/channels", map[string]any{
		"name": "NOC Hook", "kind": "webhook", "config": map[string]string{"url": "https://hooks.example.com/noc"},
	})
	must(t, code, 201, ch)
	chID := int64(ch["id"].(float64))

	code, vUser, _ := owner.do("POST", "/api/v1/users", map[string]string{
		"email": "viewer-esc@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword,
	})
	must(t, code, 201, vUser)
	viewer := e.client()
	code, _, _ = viewer.do("POST", "/api/v1/auth/login", map[string]string{"email": "viewer-esc@example.com", "password": testPassword})
	if code != 200 {
		t.Fatalf("viewer login: %d", code)
	}

	// Create schedule with a write-only contact secret.
	secretContact := "oncall-pager-secret@example.com"
	code, sched, _ := owner.do("POST", "/api/v1/oncall/schedules", map[string]any{
		"name": "Primary Rotation", "timezone": "UTC", "rotation_kind": "weekly", "rotation_hours": 168,
		"members": []map[string]any{
			{"label": "Alice", "channel_id": chID, "contact": secretContact},
		},
	})
	must(t, code, 201, sched)
	schedID := idStr(int64(sched["id"].(float64)))

	// Viewer cannot write schedules or escalation policies.
	if code, _, _ := viewer.do("POST", "/api/v1/oncall/schedules", map[string]any{"name": "denied"}); code != 403 {
		t.Fatalf("viewer schedule create: got %d, want 403", code)
	}
	if code, _, _ := viewer.do("POST", "/api/v1/escalations", map[string]any{"name": "denied"}); code != 403 {
		t.Fatalf("viewer escalation create: got %d, want 403", code)
	}

	// Secret contact is sealed at rest and never returned in plaintext.
	var membersJSON string
	if err := e.st.DB.QueryRow(`SELECT members_json FROM oncall_schedules WHERE id=?`, schedID).Scan(&membersJSON); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(membersJSON, secretContact) || !strings.Contains(membersJSON, "v1:") {
		t.Fatalf("contact not sealed at rest: %s", membersJSON)
	}
	code, gotSched, _ := owner.do("GET", "/api/v1/oncall/schedules/"+schedID, nil)
	must(t, code, 200, gotSched)
	gotJSON, _ := json.Marshal(gotSched)
	if strings.Contains(string(gotJSON), secretContact) {
		t.Fatalf("API leaked contact secret: %v", gotSched)
	}

	// Override becomes current_oncall immediately.
	now := time.Now().UnixMilli()
	code, ov, _ := owner.do("POST", "/api/v1/oncall/schedules/"+schedID+"/overrides", map[string]any{
		"label": "Bob Override", "channel_id": chID, "contact": "bob-secret@example.com",
		"start_ms": now - 60_000, "end_ms": now + 3_600_000,
	})
	must(t, code, 201, ov)
	code, gotSched, _ = owner.do("GET", "/api/v1/oncall/schedules/"+schedID, nil)
	must(t, code, 200, gotSched)
	cur := gotSched["current_oncall"].(map[string]any)
	if cur["label"] != "Bob Override" || cur["override"] != true {
		t.Fatalf("expected Bob Override active, got %v", cur)
	}

	// Invalid timezone rejected.
	if code, _, _ := owner.do("POST", "/api/v1/oncall/schedules", map[string]any{"name": "Bad TZ", "timezone": "Not/A_Zone"}); code != 400 {
		t.Fatalf("bad timezone: got %d, want 400", code)
	}

	// Create escalation policy and attach to alert rule.
	code, pol, _ := owner.do("POST", "/api/v1/escalations", map[string]any{
		"name": "Core Escalation", "repeat_count": 1, "enabled": true,
		"steps": []map[string]any{
			{"delay_min": 5, "target_kind": "schedule", "target_id": int64(sched["id"].(float64)), "contact": "step-secret@example.com"},
			{"delay_min": 15, "target_kind": "channel", "target_id": chID},
		},
	})
	must(t, code, 201, pol)
	polID := int64(pol["id"].(float64))

	code, rule, _ := owner.do("POST", "/api/v1/rules", map[string]any{
		"name": "Escalated rule", "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1,
		"severity": "critical", "channel_ids": []int64{chID}, "escalation_policy_id": polID,
	})
	must(t, code, 201, rule)
	if int64(rule["escalation_policy_id"].(float64)) != polID {
		t.Fatalf("rule missing escalation_policy_id: %v", rule)
	}

	// Delete override works.
	code, _, _ = owner.do("DELETE", "/api/v1/oncall/overrides/"+idStr(int64(ov["id"].(float64))), nil)
	if code != 204 {
		t.Fatalf("delete override: got %d, want 204", code)
	}
}
