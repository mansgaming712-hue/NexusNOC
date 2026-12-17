package alert

import (
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A monitor's first check after a restart can come later than one correlation
// window (its interval can be longer, and first runs are spread over it). Until
// that check, the node of an inferred root says nothing about the outage: the
// root must not be resolved, with a recovery notification, only to be opened
// and notified again once the node is measured down.
func TestCorrelationInferredRootWaitsForFirstCheckAfterRestart(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	leaf := f.monitor(tn, "leaf", "192.0.2.61", itoa(f.gw.ID))
	f.rule(tn, &leaf.ID, 1)
	f.obs(true, f.gw)
	f.obs(true, leaf)
	f.obs(true, f.gw)
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	inferred := f.incident(tn, f.gw)
	if inferred.Fingerprint != store.InferredRootPrefix+MonitorKey(f.gw.ID) || f.msgs() != 1 {
		t.Fatalf("setup: %+v %d", inferred, f.msgs())
	}

	// Restart: the leaf is checked again (still down), the gateway not yet.
	c2 := &capture{}
	e2 := New(f.st, c2, hub.New())
	e2.Now = f.e.Now
	f.e, f.c = e2, c2
	e2.SweepCorrelation(f.ctx)
	f.obs(true, leaf)
	f.advance(3 * time.Minute)
	e2.SweepCorrelation(f.ctx)
	if x, _ := f.st.GetIncident(f.ctx, tn, inferred.ID); x.Status == store.IncidentResolved || f.msgs() != 0 {
		t.Fatalf("inferred root resolved before its node was checked again: %+v, %d notifications", x, f.msgs())
	}
	// The gateway answers at its first check: now the root resolves.
	f.obs(false, f.gw)
	e2.SweepCorrelation(f.ctx)
	if x, _ := f.st.GetIncident(f.ctx, tn, inferred.ID); x.Status != store.IncidentResolved || f.msgs() != 1 {
		t.Fatalf("inferred root not resolved once its node answers: %+v, %d notifications", x, f.msgs())
	}
}

// A disabled monitor is never checked, so an inferred root on it still resolves.
func TestCorrelationInferredRootOnDisabledMonitorResolves(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	leaf := f.monitor(tn, "leaf", "192.0.2.62", itoa(f.gw.ID))
	f.rule(tn, &leaf.ID, 1)
	f.obs(true, f.gw)
	f.obs(true, leaf)
	f.obs(true, f.gw)
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	inferred := f.incident(tn, f.gw)
	gw := f.gw
	gw.Enabled = false
	if err := f.st.UpdateMonitor(f.ctx, &gw); err != nil {
		t.Fatal(err)
	}
	c2 := &capture{}
	e2 := New(f.st, c2, hub.New())
	e2.Now = f.e.Now
	f.e, f.c = e2, c2
	e2.SweepCorrelation(f.ctx)
	f.advance(3 * time.Minute)
	e2.SweepCorrelation(f.ctx)
	if x, _ := f.st.GetIncident(f.ctx, tn, inferred.ID); x.Status != store.IncidentResolved {
		t.Fatalf("inferred root on a disabled monitor stays open: %+v", x)
	}
}
