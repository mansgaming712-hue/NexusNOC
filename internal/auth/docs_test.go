package auth

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// The permission table in docs/api.md must say what rolePerms grants, for every role and permission.
func TestDocsPermissionTableMatchesRoles(t *testing.T) {
	b, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	var roles []string
	doc := map[string]map[string]bool{} // role -> permission -> granted
	for _, line := range strings.Split(string(b), "\n") {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) > 1 && cells[0] == "Permission" {
			roles = cells[1:]
			for _, r := range roles {
				doc[r] = map[string]bool{}
			}
			continue
		}
		if roles == nil || len(cells) != len(roles)+1 || !strings.HasPrefix(cells[0], "`") {
			if roles != nil && len(doc[roles[0]]) > 0 {
				break // end of the table
			}
			continue
		}
		perm := strings.Trim(cells[0], "`")
		for i, r := range roles {
			doc[r][perm] = cells[i+1] == "✓"
		}
	}
	if len(roles) != len(rolePerms) {
		t.Fatalf("docs/api.md lists roles %v, the server has %d", roles, len(rolePerms))
	}
	all := map[string]bool{}
	for _, ps := range rolePerms {
		for _, p := range ps {
			all[string(p)] = true
		}
	}
	for _, r := range roles {
		if _, ok := rolePerms[r]; !ok {
			t.Errorf("docs/api.md lists unknown role %q", r)
			continue
		}
		var missing []string
		for p := range all {
			if _, ok := doc[r][p]; !ok {
				missing = append(missing, p)
			} else if doc[r][p] != RoleHas(r, Permission(p)) {
				t.Errorf("docs/api.md: %s %s = %v, server grants %v", r, p, doc[r][p], RoleHas(r, Permission(p)))
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("docs/api.md has no row for %v (role %s)", missing, r)
		}
	}
}
