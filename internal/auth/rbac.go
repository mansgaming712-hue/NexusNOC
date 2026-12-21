package auth

// Permission names checked by the API. Authorization is enforced server side
// on every request; the UI only hides what the server would refuse anyway.
type Permission string

const (
	PermSNMPManage     Permission = "snmp:manage"
	PermStatusPublish  Permission = "status:publish"  // session-only, tenant administration
	PermRead           Permission = "read"            // dashboards, monitors, incidents, metrics
	PermMonitorsWrite  Permission = "monitors:write"  // create/edit/delete checks and MTR targets
	PermIncidentsWrite Permission = "incidents:write" // ack, assign, note, resolve
	PermAlertsWrite    Permission = "alerts:write"    // rules, channels, maintenance
	PermUsersManage    Permission = "users:manage"    // users and roles in a tenant
	PermTokensManage   Permission = "tokens:manage"   // API tokens
	PermAuditRead      Permission = "audit:read"      // audit log
	PermTenantsManage  Permission = "tenants:manage"  // create tenants, cross-tenant view
	PermSettingsManage Permission = "settings:manage" // retention, platform settings
	PermSSOManage      Permission = "sso:manage"      // session-only, the tenant's SAML / LDAP sign-in
)

var rolePerms = map[string][]Permission{
	"super_admin":  {PermRead, PermMonitorsWrite, PermIncidentsWrite, PermAlertsWrite, PermUsersManage, PermTokensManage, PermAuditRead, PermTenantsManage, PermSettingsManage, PermStatusPublish, PermSNMPManage, PermSSOManage},
	"tenant_admin": {PermRead, PermMonitorsWrite, PermIncidentsWrite, PermAlertsWrite, PermUsersManage, PermTokensManage, PermAuditRead, PermStatusPublish, PermSNMPManage, PermSSOManage},
	"operator":     {PermRead, PermMonitorsWrite, PermIncidentsWrite, PermAlertsWrite},
	"auditor":      {PermRead, PermAuditRead},
	"viewer":       {PermRead},
}

// RoleHas reports whether role grants p.
func RoleHas(role string, p Permission) bool {
	for _, x := range rolePerms[role] {
		if x == p {
			return true
		}
	}
	return false
}

// RolePermissions lists a role's permissions (for the role page).
func RolePermissions(role string) []Permission { return append([]Permission(nil), rolePerms[role]...) }

// RoleRank orders roles so an admin cannot grant a role above their own.
func RoleRank(role string) int {
	if r := mspRank(role); r > 0 {
		return r
	}
	switch role {
	case "super_admin":
		return 7 // above the MSP roles (msp.go)
	case "tenant_admin":
		return 4
	case "operator":
		return 3
	case "auditor":
		return 2
	case "viewer":
		return 1
	}
	return 0
}

// TokenScopes are the scopes an API token may carry. A token can never do
// more than its owner's role allows: effective = scopes ∩ role permissions.
var TokenScopes = []Permission{PermRead, PermMonitorsWrite, PermIncidentsWrite, PermAlertsWrite}

// ValidScope reports whether s is a grantable token scope.
func ValidScope(s string) bool {
	for _, x := range TokenScopes {
		if string(x) == s {
			return true
		}
	}
	return false
}
