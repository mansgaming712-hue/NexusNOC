package monitor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/probe"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// remoteSched returns a scheduler without a database holding one agent-run
// check with a 30 s interval.
func remoteSched(t *testing.T) (*Scheduler, store.Monitor) {
	t.Helper()
	aid := int64(7)
	m := store.Monitor{ID: 1, TenantID: 1, Name: "via agent", Kind: "tcp", Target: "10.0.0.1", Port: 443, IntervalS: 30, TimeoutMS: 1000, Enabled: true, AgentID: &aid}
	s := New(nil, nil, nil, nil, nil, 1)
	s.loops[m.ID] = s.remoteLoop(context.Background(), m)
	return s, m
}

// An agent cannot store more results than its check's schedule produces.
func TestRemoteResultsArePaced(t *testing.T) {
	s, m := remoteSched(t)
	ctx := context.Background()
	t0 := time.Now().Add(-time.Hour)
	rec := func(at time.Time) error { return s.RecordRemote(ctx, 1, 7, m.ID, at, probe.Result{OK: false}) }
	if err := rec(t0); err != nil {
		t.Fatal(err)
	}
	if err := rec(t0); !errors.Is(err, ErrStale) {
		t.Fatalf("resent result: %v", err)
	}
	for i := 1; i < 50; i++ { // a flood one second apart
		if err := rec(t0.Add(time.Duration(i) * time.Second)); i < 15 && !errors.Is(err, ErrTooFrequent) {
			t.Fatalf("result %d s after the last one: %v", i, err)
		} else if i == 15 && err != nil {
			t.Fatalf("result half an interval later refused: %v", err)
		}
	}
	if n := len(s.writes); n != 4 { // t0, +15 s, +30 s, +45 s
		t.Fatalf("stored %d results, want 4", n)
	}
}

// A result that can't be queued is refused as retryable and leaves nothing
// behind, so the agent's resend is stored rather than called a duplicate.
func TestRemoteResultBusyIsRetryable(t *testing.T) {
	s, m := remoteSched(t)
	ctx := context.Background()
	for range WriteQueue {
		s.writes <- store.SampleRow{}
	}
	at := time.Now().Add(-time.Minute)
	if err := s.RecordRemote(ctx, 1, 7, m.ID, at, probe.Result{OK: false}); !errors.Is(err, ErrBusy) {
		t.Fatalf("full queue: %v", err)
	}
	if s.M.Probes.Load() != 0 {
		t.Fatal("refused result was counted")
	}
	if live, _, _ := s.LiveOne(1, m.ID); live.Status != "pending" {
		t.Fatalf("refused result reached live state: %+v", live)
	}
	<-s.writes
	if err := s.RecordRemote(ctx, 1, 7, m.ID, at, probe.Result{OK: false}); err != nil {
		t.Fatalf("resend after a busy answer: %v", err)
	}

	// Once Run has stopped, results are refused the same way.
	s.closeMu.Lock()
	s.closed = true
	s.closeMu.Unlock()
	<-s.writes
	if err := s.RecordRemote(ctx, 1, 7, m.ID, at.Add(30*time.Second), probe.Result{OK: false}); !errors.Is(err, ErrBusy) {
		t.Fatalf("result while stopping: %v", err)
	}
}

// A replayed backlog updates history but neither opens incidents nor
// notifies as if it were happening now; fresh results still alert.
func TestRemoteBacklogDoesNotAlert(t *testing.T) {
	ctx := context.Background()
	st, tid := newStore(t)
	a := store.Agent{TenantID: tid, Name: "branch", EnrollHash: "x", EnrollExpires: time.Now().Add(time.Hour).UnixMilli()}
	if err := st.CreateAgent(ctx, &a); err != nil {
		t.Fatal(err)
	}
	m := store.Monitor{TenantID: tid, Name: "via agent", Kind: "tcp", Target: "10.0.0.1", Port: 443, IntervalS: 30, TimeoutMS: 1000, Enabled: true, Options: map[string]string{}, AgentID: &a.ID}
	if err := st.CreateMonitor(ctx, &m); err != nil {
		t.Fatal(err)
	}
	r := store.Rule{TenantID: tid, Name: "down", Metric: alert.MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 2, Severity: "critical", Enabled: true}
	if err := st.CreateRule(ctx, &r); err != nil {
		t.Fatal(err)
	}
	h := hub.New()
	s := New(st, nil, alert.New(st, nil, h), h, nil, 1)
	s.Reconcile(ctx)
	now := time.Now()
	for i := range 10 {
		at := now.Add(-2*time.Hour + time.Duration(i)*30*time.Second)
		if err := s.RecordRemote(ctx, tid, a.ID, m.ID, at, probe.Result{OK: false, Error: "refused"}); err != nil {
			t.Fatal(err)
		}
	}
	if inc, _ := st.ListIncidents(ctx, tid, "active", 5); len(inc) != 0 {
		t.Fatalf("backlog opened an incident: %+v", inc)
	}
	for _, at := range []time.Time{now.Add(-30 * time.Second), now} {
		if err := s.RecordRemote(ctx, tid, a.ID, m.ID, at, probe.Result{OK: false, Error: "refused"}); err != nil {
			t.Fatal(err)
		}
	}
	if inc, _ := st.ListIncidents(ctx, tid, "active", 5); len(inc) != 1 {
		t.Fatalf("fresh failures did not alert: %+v", inc)
	}
}

// Samples stored after the rollup window passed them are rolled up anyway.
func TestLateSamplesAreRolledUp(t *testing.T) {
	ctx := context.Background()
	st, tid := newStore(t)
	m := store.Monitor{TenantID: tid, Name: "svc", Kind: "tcp", Target: "10.0.0.1", Port: 443, IntervalS: 30, TimeoutMS: 1000, Enabled: true, Options: map[string]string{}}
	if err := st.CreateMonitor(ctx, &m); err != nil {
		t.Fatal(err)
	}
	s := New(st, nil, nil, nil, nil, 1)
	old := time.Now().Add(-3 * time.Hour).UnixMilli()
	bucket := old - old%store.RollupBucketMS
	rtt := int64(2000)
	rows := []store.SampleRow{{TenantID: tid, MonitorID: m.ID, TS: bucket + 1000, OK: true, RTTus: &rtt}, {TenantID: tid, MonitorID: m.ID, TS: bucket + 31000}}
	if _, err := st.InsertSamples(ctx, rows); err != nil {
		t.Fatal(err)
	}
	s.rollup(ctx, time.Now())
	if got, _ := st.Rollups(ctx, tid, m.ID, bucket, bucket+1); len(got) != 0 {
		t.Fatal("regular rollup reached three hours back")
	}
	s.noteWritten(rows)
	s.rollup(ctx, time.Now())
	got, err := st.Rollups(ctx, tid, m.ID, bucket, bucket+1)
	if err != nil || len(got) != 1 || got[0].Sent != 2 || got[0].Recv != 1 {
		t.Fatalf("late bucket: %+v %v", got, err)
	}
	if len(s.late) != 0 {
		t.Fatalf("late marks kept after a successful rollup: %v", s.late)
	}
}
