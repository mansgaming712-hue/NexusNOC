package alert

import (
	"context"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

// With correlation off, a parent that was down when it was disabled is not
// checked any more; it must not keep suppressing its children's alerts.
func TestDisabledParentDoesNotSuppressDependents(t *testing.T) {
	ctx := context.Background()
	st, e, c, m := setup(t)
	off := store.CorrelationSettings{TenantID: m.TenantID, Enabled: false, WindowS: 60, UseTopology: true}
	if err := st.SaveCorrelationSettings(ctx, &off); err != nil {
		t.Fatal(err)
	}
	r := store.Rule{TenantID: m.TenantID, Name: "down", Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{1}, Enabled: true}
	_ = st.CreateRule(ctx, &r)
	child := store.Monitor{TenantID: m.TenantID, Name: "server", Kind: "tcp", Target: "192.0.2.2", Port: 22, IntervalS: 1, TimeoutMS: 1000, Enabled: true,
		Options: map[string]string{"depends_on": itoa(m.ID)}}
	_ = st.CreateMonitor(ctx, &child)
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)})
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)})
	m.Enabled = false
	if err := st.UpdateMonitor(ctx, &m); err != nil {
		t.Fatal(err)
	}
	e.MonitorDisabled(ctx, m.TenantID, m.ID)
	e.Observe(ctx, Observation{Monitor: child, Window: win(true)})
	inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10)
	if len(inc) != 1 || *inc[0].MonitorID != child.ID || len(c.msgs) != 3 {
		t.Fatalf("child of a disabled parent: incidents %+v, notifications %d", inc, len(c.msgs))
	}
}
