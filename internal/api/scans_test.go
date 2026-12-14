package api

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/discovery"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func fakeScanProbe(_ context.Context, a netip.Addr, _ []int, _ *policy.Policy, _ time.Duration) discovery.Hit {
	h := discovery.Hit{Address: a.String(), Open: []int{}}
	if a.String() == "10.9.0.5" || a.String() == "10.9.0.6" {
		h.Open = []int{443}
	}
	return h
}

func TestActiveDiscoveryScan(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	e.api.Scans.Probe, e.api.Scans.Rate = fakeScanProbe, 1000
	a := createTenantUser(t, owner, "Tenant A", "a@example.com", store.RoleTenantAdmin)
	bc := createTenantUser(t, owner, "Tenant B", "b@example.com", store.RoleTenantAdmin)
	_, me, _ := a.do("GET", "/api/v1/auth/me", nil)
	tid := strconv.FormatInt(int64(me["tenant"].(map[string]any)["id"].(float64)), 10)

	// No authorized range yet: nothing is scanned.
	code, b, _ := a.do("POST", "/api/v1/inventory/scans", map[string]any{"cidr": "10.9.0.0/29"})
	must(t, code, 400, b)
	code, b, _ = owner.do("PUT", "/api/v1/tenants/"+tid+"/targets", map[string]any{"allow": []string{"10.9.0.0/24"}})
	if code/100 != 2 {
		t.Fatalf("set scope: %d %v", code, b)
	}

	for _, bad := range []map[string]any{{"cidr": "10.9.0.0/16"}, {"cidr": "nope"}, {"cidr": "10.9.0.0/29", "ports": []int{0}}, {"cidr": "10.9.0.0/29", "extra": 1}} {
		if code, b, _ := a.do("POST", "/api/v1/inventory/scans", bad); code != 400 {
			t.Errorf("%v: %d %v", bad, code, b)
		}
	}
	code, mon, _ := a.do("POST", "/api/v1/monitors", map[string]any{"name": "known", "kind": "icmp", "target": "10.9.0.5", "interval_s": 60})
	must(t, code, 201, mon)
	code, sc, _ := a.do("POST", "/api/v1/inventory/scans", map[string]any{"cidr": "10.9.0.0/29", "ports": []int{443}})
	must(t, code, 202, sc)
	id := strconv.FormatInt(int64(sc["id"].(float64)), 10)
	var got map[string]any
	for range 300 {
		_, got, _ = a.do("GET", "/api/v1/inventory/scans/"+id, nil)
		if got["scan"].(map[string]any)["status"] != "running" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got["scan"].(map[string]any)["status"] != "done" {
		t.Fatalf("scan %v", got)
	}
	hits := got["hits"].([]any)
	if len(hits) != 2 || hits[0].(map[string]any)["monitored"] != true || hits[1].(map[string]any)["monitored"] != false {
		t.Fatalf("hits %v", hits)
	}

	// Tenant isolation, and viewers or tokens can't scan.
	if code, _, _ := bc.do("GET", "/api/v1/inventory/scans/"+id, nil); code != 404 {
		t.Fatalf("B read A's scan: %d", code)
	}
	if code, _, _ := bc.do("DELETE", "/api/v1/inventory/scans/"+id, nil); code != 409 {
		t.Fatalf("B cancel: %d", code)
	}
	if _, l, _ := bc.do("GET", "/api/v1/inventory/scans", nil); len(l["items"].([]any)) != 0 {
		t.Fatalf("B lists A's scans: %v", l)
	}
	code, tok, _ := a.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "monitors:write"}})
	must(t, code, 201, tok)
	tc := e.client()
	tc.auth = tok["token"].(string)
	if code, _, _ := tc.do("POST", "/api/v1/inventory/scans", map[string]any{"cidr": "10.9.0.0/29"}); code != 403 {
		t.Fatalf("token started a scan: %d", code)
	}

	// Budget: six scans an hour per tenant.
	for i := 0; i < 5; i++ {
		code, b, _ := a.do("POST", "/api/v1/inventory/scans", map[string]any{"cidr": "10.9.0.1/32"})
		if code == 409 { // previous still finishing
			time.Sleep(50 * time.Millisecond)
			code, b, _ = a.do("POST", "/api/v1/inventory/scans", map[string]any{"cidr": "10.9.0.1/32"})
		}
		must(t, code, 202, b)
		sid := strconv.FormatInt(int64(b["id"].(float64)), 10)
		for range 300 {
			_, g, _ := a.do("GET", "/api/v1/inventory/scans/"+sid, nil)
			if g["scan"].(map[string]any)["status"] != "running" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if code, _, _ := a.do("POST", "/api/v1/inventory/scans", map[string]any{"cidr": "10.9.0.1/32"}); code != 429 {
		t.Fatalf("seventh scan in an hour: %d", code)
	}
}
