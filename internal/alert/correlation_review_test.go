package alert

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// A child whose root incident was resolved without RootResolved running (a
// root resolved concurrently with the child attaching to it) must not stay
// hidden: the sweep re-checks it and notifies it on its own if still failing.
func TestCorrelationOrphanedChildIsRechecked(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	f.rule(tn, nil, 2)
	f.obs(true, f.gw, srv)
	f.obs(true, f.gw, srv)
	root := f.incident(tn, f.gw)
	child := f.incident(tn, srv)
	if child.Correlation != store.CorrelationChild || f.msgs() != 1 {
		t.Fatalf("setup: %+v %d", child, f.msgs())
	}
	// The losing interleaving: the root is resolved and listed no children yet.
	if err := f.st.ResolveIncident(f.ctx, tn, root.ID); err != nil {
		t.Fatal(err)
	}
	f.obs(false, f.gw)
	f.obs(true, srv)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationPending || x.Status == store.IncidentResolved {
		t.Fatalf("orphaned child not re-checked: %+v", x)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationReleased || x.Silent || f.msgs() != 2 {
		t.Fatalf("orphaned child still hidden: %+v, %d messages", x, f.msgs())
	}
}

// A child attached to a root rule incident that stays open although its node
// answers again (another metric of the root keeps the rule firing) is re-checked
// after one window, instead of staying silent for as long as that rule fires.
func TestCorrelationChildOfStuckRootIsRechecked(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	f.rule(tn, &f.gw.ID, 2)
	f.rule(tn, &srv.ID, 2)
	f.obs(true, f.gw, srv)
	f.obs(true, f.gw, srv)
	root := f.incident(tn, f.gw)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationChild || f.msgs() != 1 {
		t.Fatalf("setup: %+v %d", x, f.msgs())
	}
	// The gateway answers once (its rule needs two clear samples, so it stays
	// open); the server keeps failing.
	f.obs(false, f.gw)
	f.obs(true, srv)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationChild {
		t.Fatalf("re-checked before the root had a window to recover: %+v", x)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationPending {
		t.Fatalf("child of a root whose node answers is not re-checked: %+v", x)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	x := f.incident(tn, srv)
	if x.Correlation != store.CorrelationReleased || f.msgs() != 2 || f.c.msgs[1].Incident != x.ID {
		t.Fatalf("still-failing child not notified: %+v, %d messages", x, f.msgs())
	}
	if r, _ := f.st.GetIncident(f.ctx, tn, root.ID); r.Status == store.IncidentResolved {
		t.Fatal("root incident must stay as its rule decides")
	}
}

// After a restart no monitor has been measured yet. Held alerts and inferred
// roots must not be released or resolved on that missing evidence, which
// would notify every alert behind an outage one by one.
func TestCorrelationRestartWarmUp(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	var kids []store.Monitor
	for i := 0; i < 5; i++ {
		kids = append(kids, f.monitor(tn, fmt.Sprintf("h%d", i), fmt.Sprintf("192.0.2.%d", 60+i), itoa(f.gw.ID)))
		f.rule(tn, &kids[i].ID, 1)
	}
	f.obs(true, f.gw)
	f.obs(true, kids...)
	f.obs(true, f.gw)
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	inferred := f.incident(tn, f.gw)
	if inferred.Fingerprint != store.InferredRootPrefix+MonitorKey(f.gw.ID) || f.msgs() != 1 {
		t.Fatalf("setup: %+v %d", inferred, f.msgs())
	}
	// One more alert is held when the server restarts.
	late := f.monitor(tn, "late", "192.0.2.90", itoa(f.gw.ID))
	f.rule(tn, &late.ID, 1)
	f.obs(true, late)
	if x := f.incident(tn, late); x.Correlation != store.CorrelationChild {
		t.Fatalf("late alert: %+v", x)
	}
	held := store.Incident{TenantID: tn, MonitorID: &late.ID, Fingerprint: "held-before-restart", Title: "held", Severity: "critical",
		Correlation: store.CorrelationPending, RootNode: MonitorKey(f.gw.ID), Silent: true, HoldUntil: f.e.Now().UnixMilli() - 1}
	if _, _, err := f.st.OpenIncident(f.ctx, &held); err != nil {
		t.Fatal(err)
	}

	// Restart: a new engine on the same database, nothing measured yet.
	c2 := &capture{}
	e2 := New(f.st, c2, hub.New())
	e2.Now = f.e.Now
	f.e, f.c = e2, c2
	e2.SweepCorrelation(f.ctx)
	if x, _ := f.st.GetIncident(f.ctx, tn, inferred.ID); x.Status == store.IncidentResolved {
		t.Fatal("inferred root resolved only because nothing was measured yet")
	}
	if f.msgs() != 0 {
		t.Fatalf("%d notifications right after a restart", f.msgs())
	}
	// The gateway is measured down again; after the warm-up the held alert joins the root.
	f.obs(true, f.gw)
	f.obs(true, f.gw)
	f.advance(3 * time.Minute)
	e2.SweepCorrelation(f.ctx)
	if f.msgs() != 0 {
		t.Fatalf("%d notifications for an outage that was already notified", f.msgs())
	}
	list, _ := f.st.ListIncidents(f.ctx, tn, "active", 100)
	for _, x := range list {
		if x.ID != inferred.ID && x.Correlation != store.CorrelationChild {
			t.Fatalf("alert not correlated after restart: %+v", x)
		}
	}
}

// More inferred roots than one sweep batch are all checked.
func TestCorrelationInferredRootsBeyondOneBatch(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	f.obs(false, f.gw) // the engine has been running for a while
	f.advance(3 * time.Minute)
	var last int64
	for i := 0; i < sweepBatch+3; i++ {
		x := store.Incident{TenantID: tn, Fingerprint: store.InferredRootPrefix + MonitorKey(int64(1_000_000+i)), Title: "gone", Severity: "warning", Correlation: store.CorrelationRoot}
		got, _, err := f.st.OpenIncident(f.ctx, &x)
		if err != nil {
			t.Fatal(err)
		}
		last = got.ID
	}
	f.e.SweepCorrelation(f.ctx)
	if x, _ := f.st.GetIncident(f.ctx, tn, last); x.Status != store.IncidentResolved {
		t.Fatal("inferred root past the first batch never checked")
	}
}

// Children attaching while their root recovers, in parallel: after one sweep no
// unresolved child is left attached to a resolved root. The interleaving is
// rarely hit by chance; TestCorrelationOrphanedChildIsRechecked forces it.
func TestCorrelationRootRecoveryRacesAttach(t *testing.T) {
	for round := 0; round < 5; round++ {
		f := newCorr(t)
		tn := f.gw.TenantID
		var kids []store.Monitor
		for i := 0; i < 12; i++ {
			kids = append(kids, f.monitor(tn, fmt.Sprintf("k%d", i), fmt.Sprintf("192.0.2.%d", 150+i), itoa(f.gw.ID)))
		}
		f.rule(tn, nil, 2)
		f.obs(true, f.gw, f.gw)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); f.obs(false, f.gw, f.gw) }()
		for _, k := range kids {
			wg.Add(1)
			go func(m store.Monitor) { defer wg.Done(); f.obs(true, m, m) }(k)
		}
		wg.Wait()
		f.e.SweepCorrelation(f.ctx)
		list, _ := f.st.ListIncidents(f.ctx, tn, "active", 100)
		for _, x := range list {
			if x.Correlation != store.CorrelationChild {
				continue
			}
			root, err := f.st.GetIncident(f.ctx, tn, *x.RootIncidentID)
			if err != nil || root.Status == store.IncidentResolved {
				t.Fatalf("round %d: child %d left on resolved root %+v", round, x.ID, root)
			}
		}
	}
}

// With correlation off on the server (NOCTOWER_CORRELATION_WINDOW_S=0) the
// original single-parent suppression holds exactly: no incident, no
// notification, an alert.suppressed event naming the parent, and no sweep
// work afterwards.
func TestCorrelationOffKeepsLegacySuppression(t *testing.T) {
	ctx := context.Background()
	st, e, c, m := setup(t)
	e.CorrelationWindow = 0
	if s, stored := e.CorrelationSettings(ctx, m.TenantID); s.Enabled || stored {
		t.Fatalf("server default off: %+v", s)
	}
	r := store.Rule{TenantID: m.TenantID, Name: "down", Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{1}, Enabled: true}
	_ = st.CreateRule(ctx, &r)
	child := store.Monitor{TenantID: m.TenantID, Name: "server", Kind: "tcp", Target: "192.0.2.2", Port: 22, IntervalS: 1, TimeoutMS: 1000, Enabled: true,
		Options: map[string]string{"depends_on": itoa(m.ID)}}
	_ = st.CreateMonitor(ctx, &child)
	sub, cancel := e.Hub.Subscribe(m.TenantID)
	defer cancel()
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)}) // fails once: not down yet, opens its own incident
	e.Observe(ctx, Observation{Monitor: child, Window: win(true)})
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 2 {
		t.Fatalf("parent failing once must not suppress (legacy needs two failures): %d incidents", len(inc))
	}
	_ = st.ResolveIncident(ctx, m.TenantID, mustIncident(t, st, m.TenantID, child.ID).ID)
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)}) // parent down twice in a row
	e.Observe(ctx, Observation{Monitor: child, Window: win(true)})
	inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10)
	if len(inc) != 1 || *inc[0].MonitorID != m.ID || inc[0].Correlation != store.CorrelationNone || inc[0].Silent {
		t.Fatalf("child alert not suppressed by parent: %+v", inc)
	}
	if len(c.msgs) != 2 {
		t.Fatalf("%d notifications", len(c.msgs))
	}
	found := false
	for len(sub) > 0 {
		ev := <-sub
		if strings.Contains(string(ev), `"alert.suppressed"`) && strings.Contains(string(ev), "parent gw is down") {
			found = true
		}
	}
	if !found {
		t.Fatal("no alert.suppressed event naming the parent")
	}
	e.SweepCorrelation(ctx)
	if len(c.msgs) != 2 {
		t.Fatal("sweep acted with correlation off")
	}
}

func mustIncident(t *testing.T, st *store.Store, tenant, monitorID int64) store.Incident {
	t.Helper()
	list, _ := st.ListIncidents(context.Background(), tenant, "active", 100)
	for _, x := range list {
		if x.MonitorID != nil && *x.MonitorID == monitorID {
			return x
		}
	}
	t.Fatalf("no active incident for monitor %d", monitorID)
	return store.Incident{}
}
