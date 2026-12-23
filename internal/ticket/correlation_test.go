package ticket

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// A correlated (silent) alert is covered by its root incident's ticket: an
// opening or a note never files a ticket for it. It gets one when correlation
// releases it to notify on its own, or when someone asks for one.
func TestCorrelatedIncidentsGetNoTicket(t *testing.T) {
	// Started for its rate buckets; jobs run synchronously through process below.
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: "tok"})
	root := h.incident(h.tenant, "critical", "gateway down")
	child := h.incident(h.tenant, "critical", "server behind the gateway down")
	rootID := root.ID
	if err := h.st.SetIncidentCorrelation(h.ctx, h.tenant, child.ID, store.CorrelationUpdate{Correlation: store.CorrelationChild, RootIncidentID: &rootID, Silent: true}); err != nil {
		t.Fatal(err)
	}

	run := func(id int64, action string, force bool) {
		h.w.process(h.ctx, job{tenantID: h.tenant, incidentID: id, action: action, actor: "system", message: "x", force: force})
	}
	run(root.ID, ActionOpened, false)
	run(child.ID, ActionOpened, false)
	run(child.ID, ActionUpdated, false) // an acknowledgement or note on the correlated alert
	if fj.count() != 1 || h.link(g, root) == nil || h.link(g, child) != nil {
		t.Fatalf("want one ticket, for the root only: %d issues, child link %+v", fj.count(), h.link(g, child))
	}

	// Released: still failing after the root recovered, it now notifies (and files) on its own.
	if err := h.st.SetIncidentCorrelation(h.ctx, h.tenant, child.ID, store.CorrelationUpdate{Correlation: store.CorrelationReleased, RootIncidentID: &rootID, Silent: false}); err != nil {
		t.Fatal(err)
	}
	run(child.ID, ActionOpened, false)
	if fj.count() != 2 || h.link(g, child) == nil {
		t.Fatalf("released alert has no ticket: %d issues", fj.count())
	}

	// A manual request files a ticket for a correlated alert too.
	other := h.incident(h.tenant, "critical", "switch behind the gateway down")
	if err := h.st.SetIncidentCorrelation(h.ctx, h.tenant, other.ID, store.CorrelationUpdate{Correlation: store.CorrelationChild, RootIncidentID: &rootID, Silent: true}); err != nil {
		t.Fatal(err)
	}
	run(other.ID, ActionOpened, true)
	if fj.count() != 3 || h.link(g, other) == nil {
		t.Fatalf("manual request ignored: %d issues", fj.count())
	}
	// The worker's timeline entry lands in the incident's own tenant.
	ev, err := h.st.IncidentEvents(h.ctx, h.tenant, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ev {
		found = found || e.Kind == "ticket"
	}
	if !found {
		t.Fatalf("no ticket event on the root's timeline: %+v", ev)
	}
}

// A held alert that correlation released has no "opened" event: the rule that
// fired is recorded on its "held" (or "correlated") event. Its ticket still
// carries those rule details, as a ticket for any other incident does.
func TestReleasedAlertTicketHasRuleDetails(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraDataCenter), Credentials{Token: "tok-123456"})
	v := 1.0
	for i, kind := range []string{"held", "correlated"} {
		inc, _, err := h.st.OpenIncident(h.ctx, &store.Incident{TenantID: h.tenant, Fingerprint: "r9:m" + kind, Title: "leaf: down >= 1 (now 1)", Severity: "critical", LastValue: &v})
		if err != nil {
			t.Fatal(err)
		}
		_ = h.st.AddIncidentEvent(h.ctx, store.IncidentEvent{TenantID: h.tenant, IncidentID: inc.ID, Kind: kind, Actor: "system",
			Message: "Rule leaf down fired: leaf: down >= 1 (now 1) · Monitor leaf (tcp 192.0.2.7). Upstream gw is down"})
		_ = h.st.AddIncidentEvent(h.ctx, store.IncidentEvent{TenantID: h.tenant, IncidentID: inc.ID, Kind: "released", Actor: "system", Message: "Still alerting after the correlation window"})
		h.w.process(h.ctx, job{tenantID: h.tenant, incidentID: inc.ID, action: ActionOpened, actor: "system"})
		if fj.count() != i+1 {
			t.Fatalf("%s: no ticket", kind)
		}
		desc := fmt.Sprint(fj.issue(fmt.Sprintf("OPS-%d", i+1)).Fields["description"])
		if !strings.Contains(desc, "Monitor leaf (tcp 192.0.2.7)") {
			t.Fatalf("%s: ticket for a released alert lacks the rule details: %q", kind, desc)
		}
	}
}
