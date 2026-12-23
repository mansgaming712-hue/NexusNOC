package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestCapacityAPI(t *testing.T) {
	e := newEnv(t)
	pol, err := policy.New(policy.Config{Allow: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	e.api.PolicyFor = func(int64) *policy.Policy { return pol }
	e.api.SNMP.Policy = func(int64) *policy.Policy { return pol }

	owner := e.setup()
	code, vUser, _ := owner.do("POST", "/api/v1/users", map[string]string{
		"email": "capviewer@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword,
	})
	must(t, code, 201, vUser)
	viewer := e.client()
	if code, _, _ := viewer.do("POST", "/api/v1/auth/login", map[string]string{"email": "capviewer@example.com", "password": testPassword}); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}
	code, otherT, _ := owner.do("POST", "/api/v1/tenants", map[string]any{"name": "Other Cap Org"})
	must(t, code, 201, otherT)
	otherAdmin := newUser(t, owner, idStr(int64(otherT["id"].(float64))), "othercap@example.com", store.RoleTenantAdmin)

	// Enroll a device in tenant 1.
	code, body, _ := owner.do("POST", "/api/v1/snmp/devices", map[string]any{
		"name": "core-cap-1", "address": "192.0.2.30",
		"credential": map[string]string{"version": "2c", "community": "cap-ro"},
	})
	must(t, code, 201, body)
	devID := int64(body["id"].(float64))

	// Get tenant 1 id.
	var tenantID int64
	if err := e.st.DB.QueryRow(`SELECT tenant_id FROM snmp_devices WHERE id=?`, devID).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}

	// Seed 10 days of increasing CPU/mem/disk + weekly pattern, plus a sparse interface series.
	start := time.Now().Add(-10 * 24 * time.Hour).Truncate(time.Hour)
	for h := 0; h <= 240; h += 2 {
		ts := start.Add(time.Duration(h) * time.Hour)
		day := float64(h) / 24.0
		seasonal := 0.0
		if ts.UTC().Weekday() == time.Monday || ts.UTC().Weekday() == time.Tuesday {
			seasonal = 4.0
		}
		cpu := 30.0 + 3.0*day + seasonal
		mem := 40.0 + 1.5*day
		disk := 50.0 + 1.0*day
		for _, item := range []struct {
			kind, res string
			pct       float64
		}{
			{"cpu", "cpu", cpu},
			{"memory", "RAM", mem},
			{"disk", "/", disk},
		} {
			if _, err := e.st.DB.Exec(
				`INSERT INTO snmp_health_samples(tenant_id, device_id, metric_kind, resource, observed_ms, pct) VALUES (?, ?, ?, ?, ?, ?)`,
				tenantID, devID, item.kind, item.res, ts.UnixMilli(), item.pct,
			); err != nil {
				t.Fatal(err)
			}
		}
		// Interface Gi0/1 growing steadily.
		ifSample := fmt.Sprintf(`{"name":"Gi0/1","in_utilization_pct":%.2f,"out_utilization_pct":%.2f}`, 25.0+3.5*day, 15.0+1.0*day)
		if _, err := e.st.DB.Exec(
			`INSERT INTO snmp_interface_samples(tenant_id, device_id, if_index, observed_ms, sample) VALUES (?, ?, 1, ?, ?)`,
			tenantID, devID, ts.UnixMilli(), ifSample,
		); err != nil {
			t.Fatal(err)
		}
	}
	// Sparse series with too few points must honestly report "not enough data".
	for i := 0; i < 3; i++ {
		ts := start.Add(time.Duration(i) * time.Hour).UnixMilli()
		if _, err := e.st.DB.Exec(
			`INSERT INTO snmp_health_samples(tenant_id, device_id, metric_kind, resource, observed_ms, pct) VALUES (?, ?, 'disk', '/sparse', ?, ?)`,
			tenantID, devID, ts, 45.0+float64(i),
		); err != nil {
			t.Fatal(err)
		}
	}

	// Device forecast endpoint.
	code, fBody, _ := owner.do("GET", fmt.Sprintf("/api/v1/snmp/devices/%d/forecast", devID), nil)
	must(t, code, 200, fBody)
	rawItems, _ := json.Marshal(fBody["items"])
	var items []CapacityEntry
	if err := json.Unmarshal(rawItems, &items); err != nil {
		t.Fatal(err)
	}
	if len(items) < 5 {
		t.Fatalf("expected >=5 forecast entries, got %d: %+v", len(items), items)
	}
	foundCPU, foundIface, foundSparse := false, false, false
	for _, it := range items {
		switch {
		case it.Kind == "cpu" && it.Resource == "cpu":
			foundCPU = true
			if it.Forecast.Status != "ok" || it.Forecast.DaysTo80 == nil || it.Forecast.DaysTo100 == nil {
				t.Fatalf("cpu forecast unexpected: %+v", it.Forecast)
			}
			if it.Forecast.Seasonality != "weekly" {
				t.Fatalf("expected weekly seasonality on cpu, got %q", it.Forecast.Seasonality)
			}
			if !strings.Contains(it.Forecast.Summary, "reaches 80% in about") && !strings.Contains(it.Forecast.Summary, "reaches 100% in about") {
				t.Fatalf("unexpected summary: %q", it.Forecast.Summary)
			}
		case it.Kind == "interface" && it.Resource == "Gi0/1":
			foundIface = true
			if it.Forecast.Status != "ok" || it.Forecast.DaysTo100 == nil {
				t.Fatalf("interface forecast unexpected: %+v", it.Forecast)
			}
		case it.Kind == "disk" && it.Resource == "/sparse":
			foundSparse = true
			if it.Forecast.Status != "insufficient_data" || it.Forecast.Summary != "not enough data" {
				t.Fatalf("sparse series should report not enough data, got %+v", it.Forecast)
			}
		}
	}
	if !foundCPU || !foundIface || !foundSparse {
		t.Fatalf("missing expected entries: cpu=%v iface=%v sparse=%v", foundCPU, foundIface, foundSparse)
	}

	// Cross-tenant isolation returns 404.
	code, _, _ = otherAdmin.do("GET", fmt.Sprintf("/api/v1/snmp/devices/%d/forecast", devID), nil)
	if code != 404 {
		t.Fatalf("cross-tenant device forecast got %d, want 404", code)
	}

	// Capacity report JSON, CSV, and PDF.
	code, rBody, _ := owner.do("GET", "/api/v1/reports/capacity", nil)
	must(t, code, 200, rBody)
	if arr, _ := rBody["items"].([]any); len(arr) < 5 {
		t.Fatalf("report JSON items too small: %v", rBody)
	}

	getRaw := func(c *client, path string) (int, string, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
	}
	code, ct, csvData := getRaw(owner, "/api/v1/reports/capacity?format=csv")
	if code != 200 || !strings.HasPrefix(ct, "text/csv") || !strings.Contains(csvData, "not enough data") || !strings.Contains(csvData, "core-cap-1") {
		t.Fatalf("capacity CSV bad: %d %s %q", code, ct, csvData)
	}
	code, ct, pdfData := getRaw(owner, "/api/v1/reports/capacity?format=pdf")
	if code != 200 || ct != "application/pdf" || !strings.HasPrefix(pdfData, "%PDF-1.4") {
		t.Fatalf("capacity PDF bad: %d %s len=%d", code, ct, len(pdfData))
	}

	// Viewer cannot write capacity rules (403).
	code, _, _ = viewer.do("POST", "/api/v1/capacity-rules", map[string]any{
		"name": "Viewer rule", "metric_kind": "cpu", "threshold_pct": 80, "horizon_days": 30,
	})
	if code != 403 {
		t.Fatalf("viewer create capacity rule got %d, want 403", code)
	}

	// Rule CRUD + cross-tenant 404.
	code, ruleBody, _ := owner.do("POST", "/api/v1/capacity-rules", map[string]any{
		"name": "CPU 80 in 30d", "device_id": devID, "metric_kind": "cpu",
		"threshold_pct": 80, "horizon_days": 30, "alert_severity": "warning", "cooldown_s": 3600,
	})
	must(t, code, 201, ruleBody)
	ruleID := int64(ruleBody["id"].(float64))

	code, _, _ = otherAdmin.do("PUT", fmt.Sprintf("/api/v1/capacity-rules/%d", ruleID), map[string]any{
		"name": "stolen", "metric_kind": "cpu", "threshold_pct": 80, "horizon_days": 30,
	})
	if code != 404 {
		t.Fatalf("cross-tenant update capacity rule got %d, want 404", code)
	}
	code, _, _ = otherAdmin.do("DELETE", fmt.Sprintf("/api/v1/capacity-rules/%d", ruleID), nil)
	if code != 404 {
		t.Fatalf("cross-tenant delete capacity rule got %d, want 404", code)
	}

	// EvaluateCapacityAlerts opens one incident and respects cooldown/dedup on second run.
	e.api.EvaluateCapacityAlerts(context.Background())
	e.api.EvaluateCapacityAlerts(context.Background())
	var incCount int
	if err := e.st.DB.QueryRow(`SELECT COUNT(*) FROM incidents WHERE tenant_id=? AND fingerprint LIKE 'capacity:%'`, tenantID).Scan(&incCount); err != nil {
		t.Fatal(err)
	}
	if incCount != 1 {
		t.Fatalf("expected 1 capacity alert incident, got %d", incCount)
	}

	// Resolve incident; cooldown should still prevent immediate re-opening.
	if _, err := e.st.DB.Exec(`UPDATE incidents SET status='resolved', resolved_at=? WHERE tenant_id=? AND fingerprint LIKE 'capacity:%'`, store.Now(), tenantID); err != nil {
		t.Fatal(err)
	}
	e.api.EvaluateCapacityAlerts(context.Background())
	if err := e.st.DB.QueryRow(`SELECT COUNT(*) FROM incidents WHERE tenant_id=? AND fingerprint LIKE 'capacity:%'`, tenantID).Scan(&incCount); err != nil {
		t.Fatal(err)
	}
	if incCount != 1 {
		t.Fatalf("cooldown failed: expected 1 incident, got %d", incCount)
	}
}
