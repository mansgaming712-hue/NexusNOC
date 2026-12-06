package alert

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/notify"
	"github.com/mansgaming712-hue/nexusnoc/internal/stats"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

type capture struct {
	mu   sync.Mutex
	msgs []notify.Message
}

func (c *capture) Dispatch(_ int64, _ []int64, _ *int64, m notify.Message) {
	c.mu.Lock()
	c.msgs = append(c.msgs, m)
	c.mu.Unlock()
}

func setup(t *testing.T) (*store.Store, *Engine, *capture, store.Monitor) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tn, _ := st.CreateTenant(ctx, "T", "t")
	m := store.Monitor{TenantID: tn.ID, Name: "gw", Kind: "icmp", Target: "192.0.2.1", IntervalS: 1, TimeoutMS: 1000, Enabled: true, Options: map[string]string{}}
	if err := st.CreateMonitor(ctx, &m); err != nil {
		t.Fatal(err)
	}
	c := &capture{}
	e := New(st, c, hub.New())
	return st, e, c, m
}

func win(lost ...bool) []stats.Sample {
	var out []stats.Sample
	for _, l := range lost {
		s := stats.Sample{RTT: 10 * time.Millisecond, Lost: l}
		if l {
			s.RTT = 0
		}
		out = append(out, s)
	}
	return out
}

func TestValueNoFakeData(t *testing.T) {
	if _, ok := Value(MetricLatencyAvg, win(true, true), 10, nil, nil); ok {
		t.Fatal("latency computed from zero successful samples")
	}
	if v, ok := Value(MetricLoss, win(true, false, false, true), 10, nil, nil); !ok || v != 50 {
		t.Fatal(v, ok)
	}
	if v, _ := Value(MetricDown, win(true, true), 2, nil, nil); v != 1 {
		t.Fatal("down not detected")
	}
	if v, _ := Value(MetricDown, win(false, true, true), 2, nil, nil); v != 1 {
		t.Fatal("window not applied")
	}
	if _, ok := Value(MetricCertDays, win(false), 1, map[string]any{}, nil); ok {
		t.Fatal("cert days without data")
	}
	b := &Baseline{}
	if _, ok := Value(MetricAnomaly, win(false), 1, nil, b); ok {
		t.Fatal("anomaly scored without baseline")
	}
	for i := 0; i < 50; i++ {
		b.Add(10 + float64(i%3))
	}
	z, ok := b.Z(40)
	if !ok || z < 10 {
		t.Fatalf("spike z=%v ok=%v", z, ok)
	}
}

func TestLifecycleHysteresisDedupRecovery(t *testing.T) {
	ctx := context.Background()
	st, e, c, m := setup(t)
	ch := store.Channel{TenantID: m.TenantID, Name: "x", Kind: "webhook", Enabled: true}
	_ = st.CreateChannel(ctx, &ch)
	r := store.Rule{TenantID: m.TenantID, Name: "down", Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 3, Severity: "critical", ChannelIDs: []int64{ch.ID}, Enabled: true}
	if err := ValidRule(&r); err != nil {
		t.Fatal(err)
	}
	_ = st.CreateRule(ctx, &r)
	obs := func(lost bool) { e.Observe(ctx, Observation{Monitor: m, Window: win(lost)}) }
	obs(true)
	obs(true)
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 0 {
		t.Fatal("fired before for_count")
	}
	obs(true)
	obs(true)
	obs(true)
	inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10)
	if len(inc) != 1 || len(c.msgs) != 1 || c.msgs[0].Event != "incident.opened" {
		t.Fatalf("incidents=%d msgs=%d", len(inc), len(c.msgs))
	}
	obs(false)
	obs(false)
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 1 {
		t.Fatal("resolved before hysteresis")
	}
	obs(false)
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 0 {
		t.Fatal("not resolved")
	}
	if len(c.msgs) != 2 || c.msgs[1].Event != "incident.resolved" {
		t.Fatal("no recovery notification")
	}
	ev, _ := st.IncidentEvents(ctx, m.TenantID, inc[0].ID)
	if len(ev) < 2 {
		t.Fatal("timeline missing events")
	}
}

func TestMaintenanceAndDependencySuppress(t *testing.T) {
	ctx := context.Background()
	st, e, c, m := setup(t)
	r := store.Rule{TenantID: m.TenantID, Name: "down", Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{1}, Enabled: true}
	_ = st.CreateRule(ctx, &r)
	now := time.Now().UnixMilli()
	mw := store.Maintenance{TenantID: m.TenantID, Name: "upgrade", StartsAt: now - 1000, EndsAt: now + 60000}
	_ = st.CreateMaintenance(ctx, &mw)
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)})
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 0 || len(c.msgs) != 0 {
		t.Fatal("alert fired during maintenance")
	}
	_ = st.DeleteMaintenance(ctx, m.TenantID, mw.ID)

	child := store.Monitor{TenantID: m.TenantID, Name: "server", Kind: "tcp", Target: "192.0.2.2", Port: 22, IntervalS: 1, TimeoutMS: 1000, Enabled: true,
		Options: map[string]string{"depends_on": itoa(m.ID)}}
	_ = st.CreateMonitor(ctx, &child)
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)}) // parent now down twice in a row, opens its own incident
	e.Observe(ctx, Observation{Monitor: child, Window: win(true)})
	inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10)
	if len(inc) != 1 || *inc[0].MonitorID != m.ID {
		t.Fatalf("child alert not suppressed by parent: %+v", inc)
	}
}

func TestTenantRateLimit(t *testing.T) {
	_, e, _, _ := setup(t)
	n := 0
	for i := 0; i < 100; i++ {
		if e.AllowNotification(1) {
			n++
		}
	}
	if n != NotifyPerMinute {
		t.Fatal(n)
	}
	if !e.AllowNotification(2) {
		t.Fatal("limit leaked across tenants")
	}
}

func itoa(i int64) string { return fmtNum(float64(i)) }

func TestNotificationTestRespectsQueueCapacity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := NewQueue(ctx, nil, nil, nil, 0)
	q.tests <- struct{}{}
	if _, err := q.DeliverTest(ctx, 1, 1, notify.Message{}); !errors.Is(err, ErrTestBusy) {
		t.Fatal(err)
	}
	<-q.tests
	for range cap(q.jobs) {
		q.jobs <- job{}
	}
	if _, err := q.DeliverTest(ctx, 1, 1, notify.Message{}); !errors.Is(err, ErrTestBusy) {
		t.Fatal(err)
	}
	if len(q.tests) != 0 {
		t.Fatal("capacity leaked on admission failure")
	}
}
