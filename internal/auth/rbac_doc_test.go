package auth

import (
	"os"
	"strings"
	"testing"
)

// docs/api.md's "Permissions by role" table matches the role table here: every
// permission a role has is listed, with a tick for exactly the roles that have it.
func TestAPIDocPermissionTable(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	var roles []string
	doc := map[Permission]map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		switch {
		case len(cells) > 1 && cells[0] == "Permission":
			roles = cells[1:]
		case roles != nil && len(cells) == len(roles)+1 && strings.HasPrefix(cells[0], "`"):
			p := Permission(strings.Trim(cells[0], "`"))
			doc[p] = map[string]bool{}
			for i, r := range roles {
				doc[p][r] = cells[i+1] == "✓"
			}
		case roles != nil && len(doc) > 0 && !strings.HasPrefix(line, "|"):
			roles = nil
		}
	}
	if len(doc) == 0 {
		t.Fatal("permission table not found in docs/api.md")
	}
	all := map[Permission]bool{}
	for role, perms := range rolePerms {
		for _, p := range perms {
			all[p] = true
			if !doc[p][role] {
				t.Errorf("docs/api.md: %s lacks a tick for %s", p, role)
			}
		}
	}
	for p, ticks := range doc {
		if !all[p] {
			t.Errorf("docs/api.md lists unknown permission %s", p)
		}
		for role, on := range ticks {
			if on && !RoleHas(role, p) {
				t.Errorf("docs/api.md ticks %s for %s, which lacks it", p, role)
			}
		}
	}
}
