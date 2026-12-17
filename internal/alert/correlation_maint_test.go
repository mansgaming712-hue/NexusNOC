package alert

import (
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func (f *corrFixture) maintenance(tenant int64, d time.Duration, monitors ...int64) store.Maintenance {
	f.t.Helper()
	now := f.e.Now().UnixMilli()
	m := store.Maintenance{TenantID: tenant, Name: "planned", StartsAt: now - 1000, EndsAt: now + d.Milliseconds(), MonitorIDs: monitors}
	if err := f.st.CreateMaintenance(f.ctx, &m); err != nil {
		f.t.Fatal(err)
	}
	return m
}

// An upstream in a maintenance window opens no incident, so the alerts behind
// it must not open an inferred root incident for it either: that would notify
// and file a ticket for a node under planned work. The held alert waits until
// the window ends and is then settled as usual.
func TestCorrelationNoInferredRootForUpstreamInMaintenance(t *testing.T) {
	f := newCorr(t)
	h := &hookRec{}
	f.e.Hook = h
	tn := f.gw.TenantID
	leaf := f.monitor(tn, "leaf", "192.0.2.51", itoa(f.gw.ID))
	f.rule(tn, &f.gw.ID, 1)
	f.rule(tn, &leaf.ID, 1)
	f.maintenance(tn, 10*time.Minute, f.gw.ID)
	f.obs(true, f.gw, leaf)
	f.obs(true, f.gw, leaf)
	for range 3 {
		f.advance(3 * time.Minute)
		f.e.SweepCorrelation(f.ctx)
		list, _ := f.st.ListIncidents(f.ctx, tn, "all", 100)
		for _, x := range list {
			if x.MonitorID != nil && *x.MonitorID == f.gw.ID {
				t.Fatalf("incident opened for a monitor in maintenance: %+v", x)
			}
		}
		if f.msgs() != 0 || len(h.calls) != 0 {
			t.Fatalf("notified or ticketed during maintenance: %d %v", f.msgs(), h.calls)
		}
		if x := f.incident(tn, leaf); x.Correlation != store.CorrelationPending || !x.Silent || x.Status == store.IncidentResolved {
			t.Fatalf("leaf should stay held while its upstream is in maintenance: %+v", x)
		}
	}
	// The maintenance window ends with the gateway still down: the alert is
	// settled as usual, through one inferred root.
	f.advance(5 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	root := f.incident(tn, f.gw)
	if root.Fingerprint != store.InferredRootPrefix+MonitorKey(f.gw.ID) || f.msgs() != 1 {
		t.Fatalf("after maintenance: %+v %d", root, f.msgs())
	}
	if x := f.incident(tn, leaf); x.Correlation != store.CorrelationChild || x.RootIncidentID == nil || *x.RootIncidentID != root.ID {
		t.Fatalf("leaf not attached after maintenance: %+v", x)
	}
	ev, _ := f.st.IncidentEvents(f.ctx, tn, f.incident(tn, leaf).ID)
	held := 0
	for _, e := range ev {
		if e.Kind == "held" {
			held++
		}
	}
	if held != 2 { // the first hold, and one line for the maintenance however many windows it lasts
		t.Fatalf("%d hold lines on the timeline", held)
	}
}

// A held alert whose own monitor went into maintenance is not released (and
// notified) while the window lasts.
func TestCorrelationHeldAlertNotReleasedInMaintenance(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	leaf := f.monitor(tn, "leaf", "192.0.2.52", itoa(f.gw.ID))
	f.rule(tn, &f.gw.ID, 3)
	f.rule(tn, &leaf.ID, 1)
	f.obs(true, f.gw, leaf) // the gateway failed once: the leaf is held
	if x := f.incident(tn, leaf); x.Correlation != store.CorrelationPending {
		t.Fatalf("setup: %+v", x)
	}
	f.maintenance(tn, 10*time.Minute, leaf.ID)
	f.obs(false, f.gw)
	f.obs(true, leaf)
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, leaf); x.Correlation != store.CorrelationPending || f.msgs() != 0 {
		t.Fatalf("released during its maintenance window: %+v %d", x, f.msgs())
	}
	f.advance(10 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, leaf); x.Correlation != store.CorrelationReleased || f.msgs() != 1 {
		t.Fatalf("not released after maintenance: %+v %d", x, f.msgs())
	}
}

// Deleting the rule of a root incident leaves that incident open with no rule
// to resolve it. Its correlated alerts must still be re-checked once its node
// answers again, instead of staying hidden until someone resolves the root.
func TestCorrelationChildOfRootWithDeletedRuleIsRechecked(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	gwRule := f.rule(tn, &f.gw.ID, 2)
	f.rule(tn, &srv.ID, 2)
	f.obs(true, f.gw, srv)
	f.obs(true, f.gw, srv)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationChild || f.msgs() != 1 {
		t.Fatalf("setup: %+v %d", x, f.msgs())
	}
	if err := f.st.DeleteRule(f.ctx, tn, gwRule.ID); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateRules(tn)
	f.obs(false, f.gw)
	f.obs(true, srv)
	f.e.SweepCorrelation(f.ctx)
	f.advance(3 * time.Minute)
	f.obs(false, f.gw)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationPending {
		t.Fatalf("child of a root whose rule was deleted is never re-checked: %+v", x)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationReleased || f.msgs() != 2 {
		t.Fatalf("still-failing child not notified: %+v, %d messages", x, f.msgs())
	}
}
