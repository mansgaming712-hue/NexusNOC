package auth

import "testing"

func TestMSPRolesRankAndPermissions(t *testing.T) {
	order := []string{"super_admin", RoleMSPAdmin, RoleMSPOperator, "tenant_admin", "operator", "auditor", "viewer"}
	for i := 1; i < len(order); i++ {
		if RoleRank(order[i-1]) <= RoleRank(order[i]) {
			t.Fatalf("%s must outrank %s", order[i-1], order[i])
		}
	}
	// Neither MSP role may manage tenants or platform settings, so switching never reaches beyond the customers.
	for _, r := range []string{RoleMSPAdmin, RoleMSPOperator} {
		if RoleHas(r, PermTenantsManage) || RoleHas(r, PermSettingsManage) {
			t.Fatalf("%s has a platform permission", r)
		}
		if !RoleHas(r, PermMSPRead) || !IsMSPRole(r) {
			t.Fatalf("%s lacks msp:read", r)
		}
	}
	if !RoleHas(RoleMSPAdmin, PermMSPManage) || RoleHas(RoleMSPOperator, PermMSPManage) {
		t.Fatal("only the MSP admin creates customers")
	}
	if RoleHas(RoleMSPOperator, PermUsersManage) || !RoleHas(RoleMSPAdmin, PermUsersManage) {
		t.Fatal("MSP operator must not manage users; MSP admin must")
	}
	for _, p := range RolePermissions("tenant_admin") {
		if !RoleHas(RoleMSPAdmin, p) {
			t.Fatalf("msp_admin lacks tenant_admin permission %s", p)
		}
	}
	if !RoleHas("super_admin", PermMSPRead) || RoleHas("tenant_admin", PermMSPRead) || IsMSPRole("tenant_admin") || IsMSPRole("super_admin") {
		t.Fatal("MSP permissions leaked to other roles")
	}
	// MSP permissions are never grantable to API tokens.
	if ValidScope(string(PermMSPRead)) || ValidScope(string(PermMSPManage)) {
		t.Fatal("MSP permission is a token scope")
	}
}
