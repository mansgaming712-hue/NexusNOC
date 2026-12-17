package ticket

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A server stopping while an opening is being filed in the first of two
// integrations must still leave the second one a link to retry after the
// restart; otherwise that incident never gets its second ticket.
func TestShutdownMidJobKeepsLaterIntegrationsOwed(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, false)
	var hits atomic.Int64
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release)
	first := h.integration(h.tenant, KindJira, jiraSettings(slow.URL, AuthJiraDataCenter), Credentials{Token: "tok-first"})
	fj := newFakeJira(t)
	second := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraDataCenter), Credentials{Token: "tok-second"})
	ctx, cancel := context.WithCancel(h.ctx)
	h.w.Start(ctx, 1)
	inc := h.incident(h.tenant, "critical", "in flight")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	eventually(t, "request in flight", func() bool { return hits.Load() > 0 })
	cancel()
	h.w.Wait()
	if l := h.link(first, inc); l == nil || l.ExternalKey != "" || (l.State != store.TicketPending && l.State != store.TicketFailed) {
		t.Fatalf("interrupted integration: %+v", l)
	}
	l := h.link(second, inc)
	if l == nil || l.State != store.TicketFailed || !strings.Contains(l.LastError, "shutting down") {
		t.Fatalf("the second integration's ticket was lost at shutdown: %+v", l)
	}
	if fj.count() != 0 {
		t.Fatalf("filed after the stop: %d", fj.count())
	}
}
