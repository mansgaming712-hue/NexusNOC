package auth

import (
	"os"
	"strings"
	"testing"
)

// docs/api.md's "Permissions by role" table must list every permission with exactly the roles that hold it.
func TestDocsPermissionTableMatchesRoles(t *testing.T) {
	b, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	var roles []string
	documented := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if cells[0] == "Permission" {
			roles = cells[1:]
			continue
		}
		if roles == nil || !strings.HasPrefix(cells[0], "`") || len(cells) != len(roles)+1 {
			continue
		}
		perm := Permission(strings.Trim(cells[0], "`"))
		documented[string(perm)] = true
		for i, role := range roles {
			if got, want := cells[i+1] == "✓", RoleHas(role, perm); got != want {
				t.Errorf("docs/api.md: %s for %s shows %v, role grants %v", perm, role, got, want)
			}
		}
	}
	if roles == nil {
		t.Fatal("permission table not found")
	}
	for _, role := range roles {
		for _, p := range RolePermissions(role) {
			if !documented[string(p)] {
				t.Errorf("docs/api.md: permission %s (held by %s) is missing from the table", p, role)
			}
		}
	}
}
