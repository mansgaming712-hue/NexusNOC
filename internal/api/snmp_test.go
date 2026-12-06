package api

import (
	"encoding/json"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
	"strconv"
	"strings"
	"testing"
)

func TestSNMPEnrollmentIsolationAndRotation(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	other := createTenantUser(t, admin, "Second SNMP tenant", "second@example.com", store.RoleTenantAdmin)
	operator := createTenantUser(t, admin, "Operator SNMP tenant", "operator@example.com", store.RoleOperator)
	const path = "/api/v1/snmp/devices"
	credential := map[string]string{"version": "2c", "community": "fixture-input-only"}
	in := map[string]any{"name": "OS fixture", "address": "192.0.2.1", "credential": credential}
	code, b, _ := admin.do("POST", path, in)
	must(t, code, 403, b)
	if err := e.api.Scopes.Set(1, []string{"192.0.2.1/32"}); err != nil {
		t.Fatal(err)
	}
	code, b, _ = operator.do("POST", path, in)
	must(t, code, 403, b)
	code, b, _ = admin.do("POST", path, in, "X-CSRF-Token", "")
	must(t, code, 403, b)
	code, b, _ = admin.do("POST", path, in)
	must(t, code, 201, b)
	id := int64(b["id"].(float64))
	device := path + "/" + strconv.FormatInt(id, 10)
	code, b, _ = admin.do("POST", path, in)
	must(t, code, 409, b)
	for _, p := range []string{device, device + "/interfaces/1/samples"} {
		code, b, _ = other.do("GET", p, nil)
		must(t, code, 404, b)
	}
	code, b, _ = other.do("PUT", device+"/credential", credential)
	must(t, code, 404, b)
	code, b, _ = other.do("DELETE", device, nil)
	must(t, code, 404, b)
	check := func(path string) {
		t.Helper()
		code, b, _ := admin.do("GET", path, nil)
		must(t, code, 200, b)
		raw, _ := json.Marshal(b)
		for _, s := range []string{"fixture-input-only", "fixture-rotated", "community", "sealed", "auth_password"} {
			if strings.Contains(string(raw), s) {
				t.Fatal("credential in API or audit response")
			}
		}
	}
	check(device)
	check(path)
	for _, resource := range []string{"/api/v1/topology", "/api/v1/inventory"} {
		check(resource)
		code, result, _ := admin.do("GET", resource, nil)
		must(t, code, 200, result)
		if len(result["items"].([]any)) == 0 {
			t.Fatal("enrolled device missing", resource)
		}
		code, result, _ = other.do("GET", resource, nil)
		must(t, code, 200, result)
		if len(result["items"].([]any)) != 0 {
			t.Fatal("cross-tenant inventory exposure", resource)
		}
	}
	var old, updated string
	if err := e.st.DB.QueryRow("SELECT sealed FROM snmp_devices WHERE id=?", id).Scan(&old); err != nil || !strings.HasPrefix(old, "v1:") || strings.Contains(old, credential["community"]) {
		t.Fatal("credential storage")
	}
	credential["community"] = "fixture-rotated"
	code, b, _ = admin.do("PUT", device+"/credential", credential)
	must(t, code, 204, b)
	if err := e.st.DB.QueryRow("SELECT sealed FROM snmp_devices WHERE id=?", id).Scan(&updated); err != nil || old == updated {
		t.Fatal("rotation did not replace ciphertext")
	}
	code, b, _ = admin.do("DELETE", device, nil)
	must(t, code, 204, b)
	code, b, _ = admin.do("GET", device, nil)
	must(t, code, 404, b)
	check("/api/v1/audit?action=snmp.")
}
