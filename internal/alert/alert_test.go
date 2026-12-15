package alert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/notify"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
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

func TestDeliveryErrorsHideDialDetail(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 8080}, Err: errors.New("connect: connection refused")}
	cases := map[string]error{
		"could not connect":                 fmt.Errorf("post: %w", refused),
		"could not resolve host":            &net.DNSError{Err: "no such host", Name: "intranet.local"},
		"timed out":                         context.DeadlineExceeded,
		"destination not allowed by policy": fmt.Errorf("x: %w", policy.ErrDenied),
		"http 404":                          errors.New("http 404"),
	}
	for want, err := range cases {
		if got := describe(err); got != want {
			t.Errorf("describe(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestQueueUsesTenantNotificationPolicy(t *testing.T) {
	base, _ := policy.New(policy.Config{})
	scoped, _ := base.Restrict([]string{"10.1.0.0/16"})
	q := &Queue{Sender: &notify.Sender{Policy: base}, PolicyFor: func(id int64) *policy.Policy {
		if id == 2 {
			return scoped
		}
		return base
	}}
	if err := q.sender(2).Policy.Check(net.ParseIP("192.168.1.10")); !errors.Is(err, policy.ErrDenied) {
		t.Fatalf("scoped tenant reached a private address outside its scope: %v", err)
	}
	if err := q.sender(2).Policy.Check(net.ParseIP("1.1.1.1")); err != nil {
		t.Fatalf("scoped tenant should still reach public chat services: %v", err)
	}
	if err := q.sender(1).Policy.Check(net.ParseIP("192.168.1.10")); err != nil {
		t.Fatalf("unscoped tenant keeps the server policy: %v", err)
	}
	if q.Sender.Policy != base {
		t.Fatal("the shared sender must not be changed")
	}
}

func TestIncidentsOfGoneMonitorRuleAndWatchResolve(t *testing.T) {
	ctx := context.Background()
	st, e, c, m := setup(t)
	r := store.Rule{TenantID: m.TenantID, Name: "down", Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{1}, Enabled: true}
	_ = st.CreateRule(ctx, &r)
	other := store.Monitor{TenantID: m.TenantID, Name: "db", Kind: "tcp", Target: "192.0.2.3", Port: 5432, IntervalS: 1, TimeoutMS: 1000, Enabled: true, Options: map[string]string{}}
	_ = st.CreateMonitor(ctx, &other)
	e.Observe(ctx, Observation{Monitor: m, Window: win(true)})
	e.Observe(ctx, Observation{Monitor: other, Window: win(true)})
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 2 || len(c.msgs) != 2 {
		t.Fatalf("incidents=%d msgs=%d", len(inc), len(c.msgs))
	}
	resolvedWith := func(fp, reason string) {
		t.Helper()
		var id int64
		var status string
		if err := st.DB.QueryRow(`SELECT id, status FROM incidents WHERE fingerprint = ? ORDER BY id DESC LIMIT 1`, fp).Scan(&id, &status); err != nil || status != store.IncidentResolved {
			t.Fatalf("%s: status %q err %v", fp, status, err)
		}
		ev, _ := st.IncidentEvents(ctx, m.TenantID, id)
		if last := ev[len(ev)-1]; last.Kind != "resolved" || last.Message != "Resolved: "+reason {
			t.Fatalf("%s: last event %+v", fp, last)
		}
	}

	// Deleting a monitor nulls the incident's monitor_id; it must still resolve.
	if err := st.DeleteMonitor(ctx, m.TenantID, m.ID); err != nil {
		t.Fatal(err)
	}
	e.MonitorGone(ctx, m.TenantID, m.ID)
	resolvedWith(Fingerprint(r.ID, m.ID), "monitor deleted")
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 1 || *inc[0].MonitorID != other.ID {
		t.Fatalf("another monitor's incident was touched: %+v", inc)
	}
	if len(c.msgs) != 3 || c.msgs[2].Event != "incident.resolved" {
		t.Fatal("no resolution notification")
	}

	// Disabling the rule resolves its remaining incidents.
	r.Enabled = false
	_ = st.UpdateRule(ctx, &r)
	e.InvalidateRules(m.TenantID)
	e.RuleGone(ctx, m.TenantID, r, "rule disabled")
	resolvedWith(Fingerprint(r.ID, other.ID), "rule disabled")
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 0 || len(c.msgs) != 4 {
		t.Fatalf("incidents=%d msgs=%d", len(inc), len(c.msgs))
	}

	// Routing incidents carry no watch id: removing the watch resolves them, and only them.
	r.Metric, r.Enabled = "bgp_rpki_invalid", true
	_ = st.UpdateRule(ctx, &r)
	rid := r.ID
	for _, w := range []int64{7, 77} {
		if _, _, err := st.OpenIncident(ctx, &store.Incident{TenantID: m.TenantID, RuleID: &rid, Fingerprint: watchPrefix(m.TenantID, w) + itoa(r.ID), Title: "bgp", Severity: "warning"}); err != nil {
			t.Fatal(err)
		}
	}
	e.ForgetWatch(m.TenantID, 7)
	resolvedWith(watchPrefix(m.TenantID, 7)+itoa(r.ID), "routing watch removed")
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 1 || inc[0].Fingerprint != watchPrefix(m.TenantID, 77)+itoa(r.ID) {
		t.Fatalf("wrong watch resolved: %+v", inc)
	}

	// Deleting the rule resolves the rest even though rule_id is now NULL.
	if err := st.DeleteRule(ctx, m.TenantID, r.ID); err != nil {
		t.Fatal(err)
	}
	e.RuleGone(ctx, m.TenantID, r, "rule deleted")
	resolvedWith(watchPrefix(m.TenantID, 77)+itoa(r.ID), "rule deleted")
}
