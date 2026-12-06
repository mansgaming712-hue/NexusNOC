package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/mtr"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func newStore(t *testing.T) (*store.Store, int64) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tn, _ := st.CreateTenant(context.Background(), "T", "t")
	return st, tn.ID
}

func TestSchedulerEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, tid := newStore(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	pol, _ := policy.New(policy.Config{AllowLoopback: true})
	m := store.Monitor{TenantID: tid, Name: "svc", Kind: "tcp", Target: "127.0.0.1", Port: port, IntervalS: 1, TimeoutMS: 500, Enabled: true, Options: map[string]string{}}
	if err := Validate(&m, pol); err != nil {
		t.Fatal(err)
	}
	_ = st.CreateMonitor(ctx, &m)
	r := store.Rule{TenantID: tid, Name: "down", Metric: alert.MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 2, Severity: "critical", Enabled: true}
	_ = st.CreateRule(ctx, &r)
	h := hub.New()
	events, unsub := h.Subscribe(tid)
	defer unsub()
	s := New(st, pol, alert.New(st, nil, h), h, nil, 8)
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if l := s.LiveFor(tid); len(l) == 1 && l[0].Status == "up" && l[0].Summary.Sent >= 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if l := s.LiveFor(tid); len(l) != 1 || l[0].Status != "up" || l[0].LastRTTms == nil {
		t.Fatalf("live: %+v", l)
	}
	if len(s.LiveFor(tid+1)) != 0 {
		t.Fatal("live state leaked to another tenant")
	}
	select {
	case <-events:
	case <-time.After(time.Second):
		t.Fatal("no live event")
	}
	ln.Close() // service goes down: connection refused
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if inc, _ := st.ListIncidents(ctx, tid, "active", 5); len(inc) == 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if inc, _ := st.ListIncidents(ctx, tid, "active", 5); len(inc) != 1 {
		t.Fatal("no incident after service went down")
	}
	cancel()
	<-done
	rows, _ := st.Samples(context.Background(), tid, m.ID, 0, time.Now().UnixMilli()+1, 100)
	var ok, failed int
	for _, r := range rows {
		if r.OK {
			ok++
			if r.RTTus == nil {
				t.Fatal("ok sample without rtt")
			}
		} else {
			failed++
			if r.RTTus != nil {
				t.Fatal("failed sample has an rtt")
			}
		}
	}
	if ok < 2 || failed < 2 {
		t.Fatalf("samples ok=%d failed=%d", ok, failed)
	}
}

func TestStatus(t *testing.T) {
	if status(nil) != "pending" {
		t.Fatal()
	}
}

type fakeTracer struct{}

func (fakeTracer) Round(_ context.Context, dst net.IP, maxTTL int, _ time.Duration) ([]mtr.Reply, error) {
	return []mtr.Reply{
		{TTL: 1, From: net.ParseIP("192.0.2.1"), RTT: time.Millisecond},
		{TTL: 2, Lost: true},
		{TTL: 3, From: dst, RTT: 5 * time.Millisecond, Reached: true},
	}, nil
}
func (fakeTracer) Close() error { return nil }

func TestMTRRunner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st, tid := newStore(t)
	pol, _ := policy.New(policy.Config{AllowLoopback: true})
	tg := store.MTRTarget{TenantID: tid, Name: "lo", Target: "127.0.0.1", IntervalS: 1, MaxHops: 10, Enabled: true}
	_ = st.CreateMTRTarget(ctx, &tg)
	r := NewMTRRunner(st, pol, hub.New(), nil)
	r.NewTracer = func(bool) (mtr.Tracer, error) { return fakeTracer{}, nil }
	r.SnapshotEvery = 0
	go r.Run(ctx)
	var s MTRStatus
	for i := 0; i < 40; i++ {
		var ok bool
		if s, ok = r.StatusOne(tid, tg.ID); ok && s.Snapshot != nil && s.Snapshot.Rounds >= 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	if s.Snapshot == nil || s.Snapshot.DestTTL != 3 || s.Snapshot.EndToEndLoss == nil || *s.Snapshot.EndToEndLoss != 0 {
		t.Fatalf("snapshot: %+v", s.Snapshot)
	}
	if _, ok := r.StatusOne(tid+1, tg.ID); ok {
		t.Fatal("mtr leaked across tenants")
	}
	hist, _ := st.MTRHistory(context.Background(), tid, tg.ID, 0, time.Now().UnixMilli()+1, 10)
	if len(hist) == 0 {
		t.Fatal("no snapshot saved")
	}
}

func TestMTRDeniedTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, tid := newStore(t)
	pol, _ := policy.New(policy.Config{})
	tg := store.MTRTarget{TenantID: tid, Name: "meta", Target: "169.254.169.254", IntervalS: 1, MaxHops: 10, Enabled: true}
	_ = st.CreateMTRTarget(ctx, &tg)
	r := NewMTRRunner(st, pol, nil, nil)
	r.NewTracer = func(bool) (mtr.Tracer, error) { t.Fatal("tracer opened for denied target"); return nil, nil }
	r.Reconcile(ctx)
	time.Sleep(200 * time.Millisecond)
	s, _ := r.StatusOne(tid, tg.ID)
	if s.State != "error" {
		t.Fatalf("%+v", s)
	}
}

// A tenant scope is enforced when connecting, so a hostname that resolves
// outside it (here "localhost" -> loopback) is refused even though the
// server-wide policy would allow loopback.
func TestTenantScopeAtProbeTime(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	base, _ := policy.New(policy.Config{AllowLoopback: true})
	m := store.Monitor{Name: "h", Kind: "tcp", Target: "localhost", Port: port, IntervalS: 10, TimeoutMS: 1000, Options: map[string]string{}}
	if res, err := runOnce(context.Background(), m, base); err != nil || !res.OK {
		t.Fatalf("base policy: %+v %v", res, err)
	}
	scoped, _ := base.Restrict([]string{"10.0.0.0/8"})
	res, err := runOnce(context.Background(), m, scoped)
	if err == nil && res.OK {
		t.Fatal("probe reached an address outside the tenant scope")
	}
	if msg := fmt.Sprint(err, res.Error); !strings.Contains(msg, "not allowed by policy") {
		t.Fatalf("refused for the wrong reason: %s", msg)
	}
}

func TestImmediateProbeSharesWorkerLimit(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, 4)
	for range cap(s.sem) {
		s.sem <- struct{}{}
	}
	if _, err := s.TestOnce(context.Background(), store.Monitor{}); !errors.Is(err, ErrTestBusy) {
		t.Fatal(err)
	}
	if len(s.manual) != 0 {
		t.Fatal("manual reservation leaked")
	}
	<-s.sem
	s.manual <- struct{}{}
	if _, err := s.TestOnce(context.Background(), store.Monitor{}); !errors.Is(err, ErrTestBusy) {
		t.Fatal(err)
	}
}
