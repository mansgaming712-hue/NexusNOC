package auth

// Managed service provider (MSP) roles. An MSP tenant has child customer
// tenants; its msp_admin and msp_operator users may switch into those
// children (and only those) after multi-factor verification. The MSP layer is
// kept in this file so the base role table in rbac.go stays small.

// MSP role names. They are valid only for users of an MSP tenant (enforced by
// the API and by database triggers).
const (
	RoleMSPAdmin    = "msp_admin"
	RoleMSPOperator = "msp_operator"
)

// MSP permissions. Neither is a token scope: MSP views and tenant switching
// need a browser session.
const (
	PermMSPRead   Permission = "msp:read"   // list customer tenants, roll-ups, cross-customer overview
	PermMSPManage Permission = "msp:manage" // create customer tenants
)

func init() {
	// An MSP admin administers its own MSP tenant like a tenant admin and its customers through the switch.
	// An MSP operator works like an operator in the MSP tenant and in each customer.
	rolePerms[RoleMSPAdmin] = append(RolePermissions("tenant_admin"), PermMSPRead, PermMSPManage)
	rolePerms[RoleMSPOperator] = append(RolePermissions("operator"), PermMSPRead)
	// A super admin who has switched into an MSP tenant can use its MSP views.
	rolePerms["super_admin"] = append(rolePerms["super_admin"], PermMSPRead, PermMSPManage)
}

// IsMSPRole reports whether role belongs to an MSP tenant's staff, who may switch into that tenant's customers.
func IsMSPRole(role string) bool { return role == RoleMSPAdmin || role == RoleMSPOperator }

// mspRank places the MSP roles between super_admin and tenant_admin: both reach every customer of their MSP, so
// only a super admin or an MSP admin may grant them, and a tenant admin can neither grant nor change them.
func mspRank(role string) int {
	switch role {
	case RoleMSPAdmin:
		return 6
	case RoleMSPOperator:
		return 5
	}
	return 0
}
