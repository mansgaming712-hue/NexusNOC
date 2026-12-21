package api

import (
	"testing"
)

// A token's scopes are a set: repeating one must not store it again. Before, a list of 20,000 "read" entries was
// stored and listed back as is, so one request could make every token listing of the tenant megabytes long.
func TestTokenScopesStoredOnce(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	scopes := []string{"read", "monitors:write", "read"}
	for i := 0; i < 5000; i++ {
		scopes = append(scopes, "read")
	}
	code, b, _ := owner.do("POST", "/api/v1/tokens", map[string]any{"name": "dup", "scopes": scopes})
	must(t, code, 201, b)
	got := b["info"].(map[string]any)["scopes"].([]any)
	if len(got) != 2 || got[0] != "read" || got[1] != "monitors:write" {
		t.Fatalf("scopes stored as %d entries: %v", len(got), got[:min(len(got), 5)])
	}
	code, list, _ := owner.do("GET", "/api/v1/tokens", nil)
	items, _ := list["items"].([]any)
	if code != 200 || len(items) != 1 || len(items[0].(map[string]any)["scopes"].([]any)) != 2 {
		t.Fatalf("listed: %d %v", code, items)
	}
}
