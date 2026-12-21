package alert

import (
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// ruleWith is rule with its own severity, channels and cooldown.
func (f *corrFixture) ruleWith(tenant int64, mon *int64, forCount int, severity string, channels []int64, cooldownS int) store.Rule {
	f.t.Helper()
	r := store.Rule{TenantID: tenant, Name: "down " + severity, MonitorID: mon, Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: forCount,
		Severity: severity, CooldownS: cooldownS, ChannelIDs: channels, Enabled: true}
	if err := ValidRule(&r); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.CreateRule(f.ctx, &r); err != nil {
		f.t.Fatal(err)
	}
	f.e.InvalidateRules(tenant)
	return r
}

// notified reports whether some notification was sent for incident id.
func (f *corrFixture) notified(id int64) bool {
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	for _, m := range f.c.msgs {
		if m.Incident == id {
			return true
		}
		for _, c := range m.Correlated {
			if c.Incident == id {
				return true
			}
		}
	}
	return false
}

// A root whose opening notification was skipped by its rule's cooldown must
// not swallow the alerts correlated to it: nobody heard about that outage.
func TestCorrelationRootInCooldownDoesNotSwallowChildren(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	f.ruleWith(tn, &f.gw.ID, 1, "critical", []int64{1}, 600)
	f.ruleWith(tn, &srv.ID, 1, "critical", []int64{1}, 0)
	f.obs(true, f.gw)  // gateway fails: notified
	f.obs(false, f.gw) // recovers: recovery notified
	before := f.msgs()
	f.obs(true, f.gw)      // fails again within the cooldown: opening notification skipped
	f.obs(true, f.gw, srv) // the server behind it goes down and is correlated
	child := f.incident(tn, srv)
	if child.Status == store.IncidentResolved {
		t.Fatalf("server incident: %+v", child)
	}
	if !f.notified(child.ID) || f.msgs() == before {
		t.Fatalf("server outage was never notified (%d notifications, child %+v)", f.msgs(), child)
	}
}

// A critical alert behind a warning-level root, or behind a root whose rule
// notifies other channels, must still reach its own channels.
func TestCorrelationChildMoreSevereThanRootIsNotified(t *testing.T) {
	for _, tc := range []struct {
		name              string
		rootSev           string
		rootCh, childCh   []int64
		wantChildNotified bool
	}{
		{"lower severity root", "warning", []int64{1}, []int64{1}, true},
		{"root misses a channel", "critical", []int64{1}, []int64{1, 2}, true},
		{"root covers the child", "critical", []int64{1, 2}, []int64{2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCorr(t)
			tn := f.gw.TenantID
			srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
			f.ruleWith(tn, &f.gw.ID, 1, tc.rootSev, tc.rootCh, 0)
			f.ruleWith(tn, &srv.ID, 1, "critical", tc.childCh, 0)
			f.obs(true, f.gw)
			f.obs(true, f.gw, srv)
			root, child := f.incident(tn, f.gw), f.incident(tn, srv)
			if !f.notified(root.ID) {
				t.Fatal("root not notified")
			}
			got := false
			for _, m := range f.c.msgs {
				if m.Incident == child.ID {
					got = true
				}
			}
			if got != tc.wantChildNotified {
				t.Fatalf("child notified on its own = %v, want %v (%+v)", got, tc.wantChildNotified, child)
			}
			if !tc.wantChildNotified && child.Correlation != store.CorrelationChild {
				t.Fatalf("child should be correlated: %+v", child)
			}
		})
	}
}

// When held alerts settle into an inferred root opened for the first of them,
// a more severe alert held with it must not be silenced by that root.
func TestCorrelationInferredRootDoesNotSilenceMoreSevereAlert(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	a := f.monitor(tn, "a", "192.0.2.41", itoa(f.gw.ID))
	b := f.monitor(tn, "b", "192.0.2.42", itoa(f.gw.ID))
	f.ruleWith(tn, &a.ID, 1, "warning", []int64{1}, 0)
	f.ruleWith(tn, &b.ID, 1, "critical", []int64{2}, 0)
	f.obs(true, f.gw, a, b)
	f.obs(true, f.gw, a, b) // no rule watches the gateway: both held
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	xb := f.incident(tn, b)
	got := false
	for _, m := range f.c.msgs {
		if m.Incident == xb.ID {
			got = true
		}
	}
	if !got || xb.Silent {
		t.Fatalf("critical alert silenced behind a warning inferred root: %+v", xb)
	}
}
