package api

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The live stream names its tenant first: an EventSource can't send the tenant header, so a browser tab pinned to
// one customer must be able to tell that its stream reconnected into another tenant after a switch in another tab.
func TestEventStreamNamesItsTenant(t *testing.T) {
	f := newMSPFixture(t)
	enableMFA(t, f.m1)
	code, b, _ := f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)})
	must(t, code, 200, b)
	first := func(hdr ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", f.e.srv.URL+"/api/v1/events", nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := f.m1.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("stream: %d", resp.StatusCode)
		}
		sc := bufio.NewScanner(resp.Body)
		var got []string
		for sc.Scan() && len(got) < 4 {
			if l := sc.Text(); l != "" {
				got = append(got, l)
			}
			if len(got) >= 3 {
				break
			}
		}
		if len(got) < 3 || got[1] != "event: tenant" {
			t.Fatalf("stream did not start with its tenant: %q", got)
		}
		return got[2]
	}
	if got := first(); got != "data: "+f.c1 {
		t.Fatalf("switched session stream names %q, want customer %s", got, f.c1)
	}
	if got := first(TenantHeader, f.msp1); got != "data: "+f.msp1 {
		t.Fatalf("header stream names %q, want the MSP %s", got, f.msp1)
	}
}

// Platform changes a super admin makes (tenants, their scopes and hierarchy) are about other tenants. Made while the
// super admin works inside a customer, they must not land in that customer's audit log, where its own admins and its
// MSP's staff would read another tenant's name, scope and place in the hierarchy.
func TestPlatformTenantChangesAuditedAtHome(t *testing.T) {
	f := newMSPFixture(t)
	code, me, _ := f.owner.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, me)
	home := idStr(int64(me["home_tenant_id"].(float64)))
	code, b, _ := f.owner.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)})
	must(t, code, 200, b)

	other := newTenant(t, f.owner, map[string]any{"name": "Unrelated"})
	code, b, _ = f.owner.do("PUT", "/api/v1/tenants/"+f.c2+"/targets", map[string]any{"allow": []string{"198.51.100.0/24"}})
	must(t, code, 200, b)
	code, b, _ = f.owner.do("PUT", "/api/v1/tenants/"+f.plain+"/hierarchy", map[string]any{"msp": true, "parent_tenant_id": nil})
	must(t, code, 200, b)

	code, b, _ = f.c1admin.do("GET", "/api/v1/audit?limit=500", nil)
	must(t, code, 200, b)
	if s := jsonString(b); strings.Contains(s, "tenant:"+other) || strings.Contains(s, "198.51.100.0") || strings.Contains(s, "tenant.hierarchy") {
		t.Fatalf("customer's audit log holds platform changes to other tenants: %s", s)
	}
	code, b, _ = f.owner.do("GET", "/api/v1/audit?limit=500", nil, TenantHeader, home)
	must(t, code, 200, b)
	s := jsonString(b)
	for _, want := range []string{"tenant.create", "tenant:" + other, "tenant.targets", "198.51.100.0/24", "tenant.hierarchy"} {
		if !strings.Contains(s, want) {
			t.Fatalf("super admin's own audit log lacks %q: %s", want, s)
		}
	}
}
