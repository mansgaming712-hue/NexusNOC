package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestTicketIntegrationsAndLinks(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "A", "a")
	b, _ := s.CreateTenant(ctx, "B", "b")
	g := &TicketIntegration{TenantID: a.ID, Name: "Jira", Kind: "jira", Enabled: true, Settings: `{}`}
	if err := s.CreateTicketIntegration(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTicketIntegration(ctx, &TicketIntegration{TenantID: a.ID, Name: "Jira", Kind: "jira", Settings: `{}`}); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if err := s.CreateTicketIntegration(ctx, &TicketIntegration{TenantID: a.ID, Name: "X", Kind: "pagerduty", Settings: `{}`}); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if err := s.SetTicketIntegrationSecret(ctx, a.ID, g.ID, "sealed"); err != nil {
		t.Fatal(err)
	}
	// Tenant B can neither see nor change A's integration.
	if _, err := s.GetTicketIntegration(ctx, b.ID, g.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.SetTicketIntegrationSecret(ctx, b.ID, g.ID, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.DeleteTicketIntegration(ctx, b.ID, g.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	other := *g
	other.TenantID, other.Name = b.ID, "stolen"
	if err := s.UpdateTicketIntegration(ctx, &other); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if l, _ := s.ListTicketIntegrations(ctx, b.ID); len(l) != 0 {
		t.Fatal(l)
	}
	got, err := s.GetTicketIntegration(ctx, a.ID, g.ID)
	if err != nil || got.SecretEnc != "sealed" || got.Name != "Jira" {
		t.Fatal(got, err)
	}

	incA, _, _ := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "f", Title: "t", Severity: "critical"})
	incB, _, _ := s.OpenIncident(ctx, &Incident{TenantID: b.ID, Fingerprint: "f", Title: "t", Severity: "critical"})
	// A link can't join A's integration to B's incident, nor B's tenant to A's integration.
	if _, err := s.ClaimTicketLink(ctx, a.ID, g.ID, incB.ID, "c"); err == nil {
		t.Fatal("cross-tenant incident linked")
	}
	if _, err := s.ClaimTicketLink(ctx, b.ID, g.ID, incB.ID, "c"); err == nil {
		t.Fatal("cross-tenant integration linked")
	}
	l, err := s.ClaimTicketLink(ctx, a.ID, g.ID, incA.ID, "corr")
	if err != nil || l.State != TicketPending {
		t.Fatal(l, err)
	}
	l2, err := s.ClaimTicketLink(ctx, a.ID, g.ID, incA.ID, "other")
	if err != nil || l2.ID != l.ID || l2.Correlation != "corr" {
		t.Fatal("claim not idempotent", l2, err)
	}
	l.ExternalKey, l.State = "OPS-1", TicketOpen
	if err := s.SaveTicketLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	if ls, _ := s.TicketLinksForIncident(ctx, b.ID, incA.ID); len(ls) != 0 {
		t.Fatal("links leak across tenants")
	}
	if ls, _ := s.TicketLinksForIncident(ctx, a.ID, incA.ID); len(ls) != 1 || ls[0].ExternalKey != "OPS-1" {
		t.Fatal(ls)
	}

	// Deliveries.
	_ = s.AddTicketDelivery(ctx, TicketDelivery{TenantID: a.ID, IntegrationID: g.ID, IncidentID: &incA.ID, Action: "create", Status: "sent", TS: 100})
	_ = s.AddTicketDelivery(ctx, TicketDelivery{TenantID: a.ID, IntegrationID: g.ID, Action: "test", Status: "failed", TS: 200})
	if err := s.AddTicketDelivery(ctx, TicketDelivery{TenantID: b.ID, IntegrationID: g.ID, Action: "test", Status: "sent"}); err == nil {
		t.Fatal("delivery for another tenant's integration accepted")
	}
	if d, _ := s.ListTicketDeliveries(ctx, a.ID, 0, 10); len(d) != 2 || d[0].Action != "test" {
		t.Fatal(d)
	}
	if d, _ := s.ListTicketDeliveries(ctx, b.ID, g.ID, 10); len(d) != 0 {
		t.Fatal(d)
	}
	if n, _ := s.PruneTicketDeliveries(ctx, 150); n != 1 {
		t.Fatal(n)
	}

	// Deleting the integration removes its links and deliveries.
	if err := s.DeleteTicketIntegration(ctx, a.ID, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTicketLink(ctx, a.ID, g.ID, incA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestTicketIntegrationCap(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "A", "a")
	for i := 0; i < MaxTicketIntegrations; i++ {
		if err := s.CreateTicketIntegration(ctx, &TicketIntegration{TenantID: a.ID, Name: fmt.Sprint(i), Kind: "servicenow", Settings: `{}`}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateTicketIntegration(ctx, &TicketIntegration{TenantID: a.ID, Name: "x", Kind: "jira", Settings: `{}`}); !errors.Is(err, ErrTicketCapacity) {
		t.Fatal(err)
	}
}

func TestPendingTicketWork(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "A", "a")
	g := &TicketIntegration{TenantID: a.ID, Name: "J", Kind: "jira", Enabled: true, Settings: `{}`}
	_ = s.CreateTicketIntegration(ctx, g)
	open, _, _ := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "1", Title: "t", Severity: "critical"})
	done, _, _ := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "2", Title: "t", Severity: "critical"})
	gone, _, _ := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "3", Title: "t", Severity: "critical"})
	l1, _ := s.ClaimTicketLink(ctx, a.ID, g.ID, open.ID, "c1") // pending, open incident → opened
	l2, _ := s.ClaimTicketLink(ctx, a.ID, g.ID, done.ID, "c2") // open ticket, resolved incident → resolved
	l2.State, l2.ExternalKey = TicketOpen, "OPS-2"
	_ = s.SaveTicketLink(ctx, l2)
	l3, _ := s.ClaimTicketLink(ctx, a.ID, g.ID, gone.ID, "c3") // failed, resolved incident → nothing
	l3.State = TicketFailed
	_ = s.SaveTicketLink(ctx, l3)
	_ = s.ResolveIncident(ctx, a.ID, done.ID)
	_ = s.ResolveIncident(ctx, a.ID, gone.ID)
	_ = l1

	w, err := s.PendingTicketWork(ctx, Now()+1, 10, 100)
	if err != nil || len(w) != 2 {
		t.Fatal(w, err)
	}
	got := map[int64]string{}
	for _, x := range w {
		got[x.IncidentID] = x.Action
	}
	if got[open.ID] != "opened" || got[done.ID] != "resolved" {
		t.Fatal(got)
	}
	if w, _ := s.PendingTicketWork(ctx, 0, 10, 100); len(w) != 0 {
		t.Fatal("fresh rows returned")
	}
	if w, _ := s.PendingTicketWork(ctx, Now()+1, 0, 100); len(w) != 0 {
		t.Fatal("attempt cap ignored")
	}
	g.Enabled = false
	_ = s.UpdateTicketIntegration(ctx, g)
	if w, _ := s.PendingTicketWork(ctx, Now()+1, 10, 100); len(w) != 0 {
		t.Fatal("disabled integration returned")
	}
}
