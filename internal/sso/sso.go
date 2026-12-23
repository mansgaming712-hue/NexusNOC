// Package sso implements enterprise single sign-on for NocTower: SAML 2.0
// (service-provider initiated, HTTP-Redirect request, HTTP-POST response) and
// LDAP / Active Directory password checks, plus the mapping of directory
// groups to NocTower roles.
//
// The package verifies identities only. Sessions, users, tenants and the audit
// log stay with the API, which decides what an identity may do.
package sso

import (
	"errors"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/mansgaming712-hue/noctower/internal/auth"
)

// Identity is a user as asserted by an identity provider.
type Identity struct {
	// Subject identifies the user at the provider: the SAML NameID or the LDAP entry DN.
	Subject string
	Email   string
	Name    string
	Groups  []string
}

// GroupRole maps one identity-provider group to a NocTower role.
type GroupRole struct {
	Group string
	Role  string
}

// Limits on what a configuration may hold.
const (
	MaxGroupRoles = 100
	MaxGroupLen   = 512
	MaxGroups     = 1000 // groups read from one identity; the rest are ignored
)

// ErrNoRole means none of the user's groups is mapped and there is no default role.
var ErrNoRole = errors.New("no role is mapped for this user")

// GroupMatches reports whether a group mapping applies to a group value from
// the identity provider. Matching ignores case. A mapping also matches the
// common name of a distinguished name, so "NOC Admins" matches
// "CN=NOC Admins,OU=Groups,DC=example,DC=com".
func GroupMatches(mapped, value string) bool {
	mapped, value = strings.TrimSpace(mapped), strings.TrimSpace(value)
	if mapped == "" || value == "" {
		return false
	}
	if strings.EqualFold(mapped, value) {
		return true
	}
	if !strings.Contains(value, "=") {
		return false
	}
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 {
		return false
	}
	for _, a := range dn.RDNs[0].Attributes {
		if strings.EqualFold(a.Type, "cn") && strings.EqualFold(a.Value, mapped) {
			return true
		}
	}
	return false
}

// ResolveRole picks the most privileged role that any of the user's groups
// maps to, or defaultRole when none matches. It returns ErrNoRole when neither
// gives a role, so the sign-in must be refused.
func ResolveRole(groups []string, mappings []GroupRole, defaultRole string) (string, error) {
	best := ""
	for _, m := range mappings {
		if auth.RoleRank(m.Role) <= auth.RoleRank(best) {
			continue
		}
		for _, g := range groups {
			if GroupMatches(m.Group, g) {
				best = m.Role
				break
			}
		}
	}
	if best != "" {
		return best, nil
	}
	if auth.RoleRank(defaultRole) > 0 {
		return defaultRole, nil
	}
	return "", ErrNoRole
}

// CanGrant reports whether an administrator holding role by may configure
// identity-provider sign-ins that receive role. Nobody may map a role above
// their own, so only a super admin may map anyone to super admin.
func CanGrant(by, role string) bool {
	r := auth.RoleRank(role)
	return r > 0 && r <= auth.RoleRank(by)
}
