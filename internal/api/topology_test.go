package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/snmp"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestTopologyUpgradeAPI(t *testing.T) {
	e := newEnv(t)
	pol, err := policy.New(policy.Config{Allow: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	e.api.PolicyFor = func(int64) *policy.Policy { return pol }
	e.api.SNMP.Policy = func(int64) *policy.Policy { return pol }

	owner := e.setup()
	code, siteA, _ := owner.do("POST", "/api/v1/sites", map[string]string{"name": "Jakarta DC"})
	must(t, code, 201, siteA)
	siteAID := int64(siteA["id"].(float64))

	code, otherT, _ := owner.do("POST", "/api/v1/tenants", map[string]any{"name": "Other Topo Org"})
	must(t, code, 201, otherT)
	otherAdmin := newUser(t, owner, idStr(int64(otherT["id"].(float64))), "othertopo@example.com", store.RoleTenantAdmin)
	code, siteB, _ := otherAdmin.do("POST", "/api/v1/sites", map[string]string{"name": "Foreign DC"})
	must(t, code, 201, siteB)
	siteBID := int64(siteB["id"].(float64))

	// Cross-tenant site_id on enroll must be refused.
	code, _, _ = owner.do("POST", "/api/v1/snmp/devices", map[string]any{
		"name": "bad-site-dev", "address": "192.0.2.70", "site_id": siteBID,
		"credential": map[string]string{"version": "2c", "community": "ro"},
	})
	if code != 400 {
		t.Fatalf("enroll with foreign site_id got %d, want 400", code)
	}

	// Enroll device assigned to own site.
	code, dev, _ := owner.do("POST", "/api/v1/snmp/devices", map[string]any{
		"name": "core-jkt", "address": "192.0.2.71", "site_id": siteAID,
		"credential": map[string]string{"version": "2c", "community": "ro"},
	})
	must(t, code, 201, dev)
	devID := int64(dev["id"].(float64))

	// Attach snapshot with interface 1 matching LLDP local_port 1.
	operUp := uint32(1)
	inPct, outPct := 62.5, 84.0
	snap := snmp.Snapshot{
		Interfaces: []snmp.Interface{
			{Index: 1, Name: "Gi0/1", Oper: &operUp, InUtil: &inPct, OutUtil: &outPct},
		},
		Neighbors: []snmp.Neighbor{
			{LocalPort: 1, ChassisType: 4, ChassisID: "001122334455", PortType: 5, PortID: "4769302f32", Name: "edge-jkt"},
		},
	}
	rawSnap, _ := json.Marshal(snap)
	if _, err := e.st.DB.Exec(`UPDATE snmp_devices SET state='available', measured_ms=1000, snapshot=? WHERE id=?`, string(rawSnap), devID); err != nil {
		t.Fatal(err)
	}

	// Cross-tenant PUT site returns 404; own tenant with foreign site returns 400.
	code, _, _ = otherAdmin.do("PUT", fmt.Sprintf("/api/v1/snmp/devices/%d/site", devID), map[string]any{"site_id": siteBID})
	if code != 404 {
		t.Fatalf("cross-tenant set site got %d, want 404", code)
	}
	code, _, _ = owner.do("PUT", fmt.Sprintf("/api/v1/snmp/devices/%d/site", devID), map[string]any{"site_id": siteBID})
	if code != 400 {
		t.Fatalf("foreign site_id on set site got %d, want 400", code)
	}

	// Verify /api/v1/topology returns site info and enriched LLDP local interface stats.
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/topology", nil)
	resp, err := owner.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rawBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /api/v1/topology: %d %s", resp.StatusCode, string(rawBytes))
	}
	var devs []observedDevice
	if err := json.Unmarshal(rawBytes, &devs); err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].SiteName != "Jakarta DC" || devs[0].SiteID == nil || *devs[0].SiteID != siteAID {
		t.Fatalf("expected site Jakarta DC, got %+v", devs)
	}
	if len(devs[0].Neighbors) != 1 {
		t.Fatalf("expected 1 LLDP neighbor, got %+v", devs[0].Neighbors)
	}
	n := devs[0].Neighbors[0]
	if n.Interface != "Gi0/1" || n.IfIndex == nil || *n.IfIndex != 1 || n.Oper == nil || *n.Oper != 1 || n.Out == nil || *n.Out != 84.0 {
		t.Fatalf("LLDP neighbor not enriched with local interface: %+v", n)
	}
}
