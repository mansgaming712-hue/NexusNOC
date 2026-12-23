package alert

import (
	"context"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/stats"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// A monitor pointed at another target (or kind, port, agent, options) measures a different path. Its anomaly
// baseline starts again, like its live window, instead of scoring the new path against the old one.
func TestAnomalyBaselineRestartsWhenMonitorIsReconfigured(t *testing.T) {
	st, e, _, m := setup(t)
	ctx := context.Background()
	r := store.Rule{TenantID: m.TenantID, Name: "anomaly", Metric: MetricAnomaly, Op: ">", Threshold: 4, Window: 1, ForCount: 1, Severity: "warning", Enabled: true}
	if err := st.CreateRule(ctx, &r); err != nil {
		t.Fatal(err)
	}
	observe := func(m store.Monitor, rtt time.Duration) {
		e.Observe(ctx, Observation{Monitor: m, Window: []stats.Sample{{At: time.Now(), RTT: rtt}}})
	}
	for range MinBaseline + 10 {
		observe(m, time.Millisecond)
	}
	moved := m
	moved.Target = "198.51.100.7"
	for range 5 {
		observe(moved, 80*time.Millisecond)
	}
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "", 10); len(inc) != 0 {
		t.Fatalf("new target scored against the old target's baseline: %v", inc[0].Title)
	}
	// The same target keeps learning: a real spike on an unchanged monitor still scores.
	for range MinBaseline + 10 {
		observe(moved, 80*time.Millisecond)
	}
	observe(moved, 900*time.Millisecond)
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "", 10); len(inc) != 1 {
		t.Fatalf("spike on an unchanged monitor not scored: %d incidents", len(inc))
	}
}
