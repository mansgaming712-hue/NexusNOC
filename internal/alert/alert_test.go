package alert

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/stats"
	"github.com/mansgaming712-hue/noctower/internal/store"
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
	if len(inc) != 2 || len(c.msgs) != 1 {
		t.Fatalf("incidents %d, notifications %d", len(inc), len(c.msgs))
	}
	for _, x := range inc {
		if *x.MonitorID == child.ID && (x.Correlation != store.CorrelationChild || x.RootIncidentID == nil || !x.Silent) {
			t.Fatalf("child alert not correlated to the parent: %+v", x)
		}
	}

	// With correlation off, the dependency suppresses the child without an incident, as before.
	off := store.CorrelationSettings{TenantID: m.TenantID, Enabled: false, WindowS: 60, UseTopology: true}
	if err := st.SaveCorrelationSettings(ctx, &off); err != nil {
		t.Fatal(err)
	}
	e.InvalidateCorrelation(m.TenantID)
	other := store.Monitor{TenantID: m.TenantID, Name: "printer", Kind: "icmp", Target: "192.0.2.3", IntervalS: 1, TimeoutMS: 1000, Enabled: true,
		Options: map[string]string{"depends_on": itoa(m.ID) + "," + itoa(child.ID)}}
	_ = st.CreateMonitor(ctx, &other)
	e.Observe(ctx, Observation{Monitor: child, Window: win(true)})
	e.Observe(ctx, Observation{Monitor: other, Window: win(true)})
	if inc, _ := st.ListIncidents(ctx, m.TenantID, "active", 10); len(inc) != 2 || len(c.msgs) != 1 {
		t.Fatalf("legacy dependency suppression: %d incidents, %d notifications", len(inc), len(c.msgs))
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
		"could not connect":                   fmt.Errorf("post: %w", refused),
		"could not resolve host":              &net.DNSError{Err: "no such host", Name: "intranet.local"},
		"timed out":                           context.DeadlineExceeded,
		"destination not allowed by policy":   fmt.Errorf("x: %w", policy.ErrDenied),
		"http 404":                            &notify.StatusError{Code: 404},
		"smtp 550":                            &textproto.Error{Code: 550, Msg: "5.1.1 mx.internal Postfix 3.4 rejected"},
		"smtp server does not offer STARTTLS": fmt.Errorf("x: %w", notify.ErrNoSTARTTLS),
		"tls: handshake failure":              &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")},
	}
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, errors.New(`malformed HTTP response "SSH-2.0-OpenSSH_9.6"`), textproto.ProtocolError("short response: 220 ProFTPD")} {
		if got := describe(err); got != "unexpected response from server" {
			t.Errorf("describe(%v) = %q, want the generic text", err, got)
		}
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
	// NOCTOWER_ALLOW_CIDRS bounds probes, not posts to public chat services.
	allowed, _ := policy.New(policy.Config{Allow: []string{"10.0.0.0/8"}})
	for _, aq := range []*Queue{{Sender: &notify.Sender{Policy: allowed}}, {Sender: &notify.Sender{Policy: base}, PolicyFor: func(int64) *policy.Policy { return allowed }}} {
		if err := aq.sender(1).Policy.Check(net.ParseIP("52.1.2.3")); err != nil {
			t.Fatalf("allow list blocked a public notification: %v", err)
		}
		if err := aq.sender(1).Policy.Check(net.ParseIP("192.168.1.10")); !errors.Is(err, policy.ErrDenied) {
			t.Fatalf("allow list must still bound private notification targets: %v", err)
		}
	}
}

// banner listens on loopback and answers every connection with greeting and
// then reply for each line the client sends. With lazy the greeting waits for
// the client's first line, so an HTTP client has sent its request by then.
func banner(t *testing.T, greeting, reply string, lazy bool) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				sc := bufio.NewScanner(c)
				if lazy && !sc.Scan() {
					return
				}
				_, _ = io.WriteString(c, greeting)
				for sc.Scan() && reply != "" {
					_, _ = io.WriteString(c, reply)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestDeliveryErrorsHideServiceBanners(t *testing.T) {
	s := &notify.Sender{Policy: policy.AllowAll(), Timeout: 2 * time.Second, SMTPInsecure: true}
	ctx := context.Background()
	ftp := banner(t, "220 ProFTPD 1.3.5a Server (Debian) [10.0.0.5]\r\n", "500 ProFTPD 1.3.5a: command not understood\r\n", false)
	err := s.Send(ctx, notify.KindEmail, notify.Config{SMTPHost: "127.0.0.1", SMTPPort: ftp, From: "a@example.com", To: "b@example.com"}, notify.Message{})
	if err == nil || !strings.Contains(err.Error(), "ProFTPD") {
		t.Fatalf("expected the raw error to carry the banner, got %v", err)
	}
	if got := describe(err); strings.Contains(got, "ProFTPD") || got != "smtp 500" {
		t.Errorf("email to an FTP server: %q", got)
	}
	ssh := banner(t, "SSH-2.0-OpenSSH_9.6p1\r\n", "", true)
	err = s.Send(ctx, notify.KindWebhook, notify.Config{URL: fmt.Sprintf("http://127.0.0.1:%d/hook", ssh)}, notify.Message{})
	if err == nil || !strings.Contains(err.Error(), "OpenSSH") {
		t.Fatalf("expected the raw error to carry the banner, got %v", err)
	}
	if got := describe(err); got != "unexpected response from server" {
		t.Errorf("webhook to an SSH server: %q", got)
	}
	imap := banner(t, "* OK [CAPABILITY IMAP4rev1] Dovecot (Ubuntu) ready.\r\n", "", false)
	err = s.Send(ctx, notify.KindEmail, notify.Config{SMTPHost: "127.0.0.1", SMTPPort: imap, From: "a@example.com", To: "b@example.com"}, notify.Message{})
	if err == nil || !strings.Contains(err.Error(), "Dovecot") {
		t.Fatalf("expected the raw error to carry the banner, got %v", err)
	}
	if got := describe(err); got != "unexpected response from server" {
		t.Errorf("email to an IMAP server: %q", got)
	}
}

// webhookChannel creates an enabled webhook channel pointing at url.
func webhookChannel(t *testing.T, st *store.Store, box *secret.Box, tenantID int64, url string) int64 {
	t.Helper()
	ctx := context.Background()
	ch := store.Channel{TenantID: tenantID, Name: "hook", Kind: notify.KindWebhook, Enabled: true}
	if err := st.CreateChannel(ctx, &ch); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(notify.Config{URL: url})
	enc, err := box.Seal(string(raw), ChannelAAD(ch.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetChannelConfig(ctx, tenantID, ch.ID, enc); err != nil {
		t.Fatal(err)
	}
	return ch.ID
}

func statuses(t *testing.T, st *store.Store, tenantID int64) map[string]int {
	t.Helper()
	ds, err := st.ListDeliveries(context.Background(), tenantID, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, d := range ds {
		out[d.Status+":"+d.Error]++
	}
	return out
}

func TestQueueDrainsOnShutdown(t *testing.T) {
	st, _, _, m := setup(t)
	box, _ := secret.New(strings.Repeat("k", 40))
	started, release := make(chan struct{}, 10), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
	}))
	defer srv.Close()
	ch := webhookChannel(t, st, box, m.TenantID, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := NewQueue(ctx, st, box, &notify.Sender{Policy: policy.AllowAll(), Timeout: 5 * time.Second}, 1)
	q.Attempts = 1
	q.Dispatch(m.TenantID, []int64{ch, ch, ch}, nil, notify.Message{Event: "incident.opened"})
	<-started // the worker is busy and two jobs are still queued
	cancel()
	close(release)
	q.Wait()
	if got := statuses(t, st, m.TenantID); got["sent:"] != 3 || len(got) != 1 {
		t.Fatalf("queued notifications not delivered on shutdown: %v", got)
	}
}

func TestQueueRecordsDroppedAfterShutdownGrace(t *testing.T) {
	st, _, _, m := setup(t)
	box, _ := secret.New(strings.Repeat("k", 40))
	started, release := make(chan struct{}, 10), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release // answers only after the test
	}))
	defer srv.Close()
	defer close(release)
	ch := webhookChannel(t, st, box, m.TenantID, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := NewQueue(ctx, st, box, &notify.Sender{Policy: policy.AllowAll(), Timeout: 30 * time.Second}, 1)
	q.Attempts, q.ShutdownGrace = 1, 200*time.Millisecond
	q.Dispatch(m.TenantID, []int64{ch, ch, ch}, nil, notify.Message{Event: "incident.opened"})
	<-started
	begin := time.Now()
	cancel()
	q.Wait()
	if d := time.Since(begin); d > 5*time.Second {
		t.Fatalf("shutdown took %v, grace is 200ms", d)
	}
	q.Dispatch(m.TenantID, []int64{ch}, nil, notify.Message{Event: "incident.opened"})
	got := statuses(t, st, m.TenantID)
	if got["dropped:shutdown"] != 3 || got["failed:cancelled"] != 1 || len(got) != 2 {
		t.Fatalf("notifications left at shutdown must be recorded: %v", got)
	}
	if q.Dropped.Load() != 3 {
		t.Fatalf("dropped counter = %d", q.Dropped.Load())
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
