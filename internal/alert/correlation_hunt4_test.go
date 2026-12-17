package alert

import (
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A root incident whose monitor was disabled stays open (nothing observes it
// any more), but its node no longer explains anything: the graph shows the
// alerts behind it as not suppressed. Its correlated alerts must be re-checked
// and notified if still failing, instead of staying hidden behind it forever.
func TestCorrelationChildOfRootWithDisabledMonitorIsRechecked(t *testing.T) {
	f := newCorr(t)
	h := &hookRec{}
	f.e.Hook = h
	tn := f.gw.TenantID
	srv := f.monitor(tn, "server", "192.0.2.21", itoa(f.gw.ID))
	f.rule(tn, &f.gw.ID, 2)
	f.rule(tn, &srv.ID, 2)
	f.obs(true, f.gw, srv)
	f.obs(true, f.gw, srv)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationChild || f.msgs() != 1 {
		t.Fatalf("setup: %+v %d", x, f.msgs())
	}
	gw := f.gw
	gw.Enabled = false
	if err := f.st.UpdateMonitor(f.ctx, &gw); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateCorrelation(tn)
	for range 3 {
		f.obs(true, srv)
		f.e.SweepCorrelation(f.ctx)
		f.advance(3 * time.Minute)
	}
	f.obs(true, srv)
	f.e.SweepCorrelation(f.ctx)
	x := f.incident(tn, srv)
	if x.Correlation != store.CorrelationReleased || x.Silent || f.msgs() != 2 {
		t.Fatalf("child of a root on a disabled monitor stays hidden: %+v, %d messages", x, f.msgs())
	}
	opened := 0
	for _, c := range h.calls {
		if strings.Contains(c, "/opened/") {
			opened++
		}
	}
	if opened != 2 { // the root, then the released child
		t.Fatalf("ticket hook calls: %v", h.calls)
	}
}
