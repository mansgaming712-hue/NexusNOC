package api

import (
	"context"
	"net/netip"
	"testing"
)

// docs/flows.md: scope changes made in the UI or API apply to the collector
// at once, not only at its next periodic reload.
func TestFlowsScopeChangeAppliesAtOnce(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if err := e.api.Scopes.Set(1, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	code, b, _ := admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "edge", "address": "192.0.2.1"})
	must(t, code, 201, b)
	f := e.api.Flows
	f.Reload(context.Background())
	src := netip.MustParseAddr("192.0.2.1")
	if !f.Handle(src, flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 1, 2, 1, 100)) {
		t.Fatal("in-scope exporter refused")
	}
	code, b, _ = admin.do("PUT", "/api/v1/tenants/1/targets", map[string]any{"allow": []string{"198.51.100.0/24"}})
	must(t, code, 200, b)
	if f.Handle(src, flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 1, 2, 1, 100)) {
		t.Fatal("exporter outside the new scope still accepted")
	}
	code, b, _ = admin.do("PUT", "/api/v1/tenants/1/targets", map[string]any{"allow": []string{"192.0.2.0/24"}})
	must(t, code, 200, b)
	if !f.Handle(src, flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 1, 2, 1, 100)) {
		t.Fatal("exporter back inside the scope still refused")
	}
}

// A refused exporter update or removal is audited like a refused enrolment, so
// attempts at ids of another tenant or of removed exporters leave a trace.
func TestFlowsFailedChangesAudited(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if err := e.api.Scopes.Set(1, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	code, b, _ := admin.do("PUT", "/api/v1/flows/exporters/4242", map[string]any{"name": "pwn"})
	must(t, code, 404, b)
	code, b, _ = admin.do("DELETE", "/api/v1/flows/exporters/4242", nil)
	must(t, code, 404, b)
	got := auditActions(t, e.st, 1, "flow_exporter.", "")
	for _, want := range []string{"flow_exporter.update/failure", "flow_exporter.delete/failure"} {
		if got[want] != 1 {
			t.Errorf("audit %s: %v", want, got)
		}
	}
}
