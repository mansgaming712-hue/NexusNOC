package alert

import (
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Deleting monitors resolves their incidents (main's retire path) and must
// respect correlation: a correlated child resolves silently, a root's end
// re-checks its children, the timeline events land in the tenant, and the
// ticket hook hears about every resolution.
func TestGoneMonitorsFollowCorrelation(t *testing.T) {
	f := newCorr(t)
	h := &hookRec{}
	f.e.Hook = h
	tn := f.gw.TenantID
	sw := f.monitor(tn, "switch", "192.0.2.10", itoa(f.gw.ID))
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	f.rule(tn, nil, 2)
	f.obs(true, f.gw, sw, srv)
	f.obs(true, f.gw, sw, srv)
	root, kidSw := f.incident(tn, f.gw), f.incident(tn, sw)
	if !kidSw.Silent || root.Silent {
		t.Fatalf("setup: root %+v child %+v", root, kidSw)
	}
	before := f.msgs()

	// A correlated child's monitor is deleted: resolved, no notification, hook told.
	if err := f.st.DeleteMonitor(f.ctx, tn, sw.ID); err != nil {
		t.Fatal(err)
	}
	f.e.MonitorGone(f.ctx, tn, sw.ID)
	if f.msgs() != before {
		t.Fatalf("a correlated child notified when its monitor was deleted")
	}
	if h.count("resolved", kidSw.ID) != 1 {
		t.Fatalf("hook not told about the child: %v", h.calls)
	}
	ev, _ := f.st.IncidentEvents(f.ctx, tn, kidSw.ID)
	if len(ev) == 0 || ev[len(ev)-1].Kind != "resolved" {
		t.Fatalf("child resolution event missing: %+v", ev)
	}

	// The root's monitor is deleted: it notifies its end, the hook hears it,
	// and the server, still down, is re-checked instead of staying a child of a resolved root.
	if err := f.st.DeleteMonitor(f.ctx, tn, f.gw.ID); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateCorrelation(tn)
	f.e.MonitorGone(f.ctx, tn, f.gw.ID)
	if f.msgs() != before+1 {
		t.Fatalf("root end: %d notifications, want %d", f.msgs(), before+1)
	}
	if h.count("resolved", root.ID) != 1 {
		t.Fatalf("hook not told about the root: %v", h.calls)
	}
	ev, _ = f.st.IncidentEvents(f.ctx, tn, root.ID)
	if len(ev) == 0 || ev[len(ev)-1].Message != "Resolved: monitor deleted" {
		t.Fatalf("root resolution event missing: %+v", ev)
	}
	if x := f.incident(tn, srv); x.Status != store.IncidentResolved && x.RootIncidentID != nil && *x.RootIncidentID == root.ID && x.Correlation == store.CorrelationChild {
		t.Fatalf("child left attached to a resolved root: %+v", x)
	}
}
