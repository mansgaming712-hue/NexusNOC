package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/mtr"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// Samples written long after they were measured (an agent's offline buffer, writes retried after a database
// outage) and the last buckets before a restart that lasted more than half an hour must still be rolled up:
// long-range charts, the ISP report and the SLA (once raw samples expire) read rollups only.
func TestRollupsCoverLateSamplesAndRestarts(t *testing.T) {
	st, tid := newStore(t)
	ctx := context.Background()
	m := store.Monitor{TenantID: tid, Name: "edge", Kind: "tcp", Target: "192.0.2.1", Port: 443, IntervalS: 60, TimeoutMS: 1000}
	if err := st.CreateMonitor(ctx, &m); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	bucket := func(t time.Time) int64 { ms := t.UnixMilli(); return ms - ms%store.RollupBucketMS }
	insert := func(at time.Time) {
		t.Helper()
		rtt := int64(900)
		if _, err := st.InsertSamples(ctx, []store.SampleRow{{TenantID: tid, MonitorID: m.ID, TS: at.UnixMilli(), OK: true, RTTus: &rtt}}); err != nil {
			t.Fatal(err)
		}
	}
	has := func(at time.Time) bool {
		t.Helper()
		rows, err := st.Rollups(ctx, tid, m.ID, bucket(at), bucket(at)+1)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows) == 1 && rows[0].Sent >= 1
	}

	// Before a restart: rollups were built up to three hours ago, one more sample landed in the bucket after.
	built := time.UnixMilli(bucket(now.Add(-3 * time.Hour)))
	insert(built.Add(-time.Minute))
	if _, err := st.BuildRollups(ctx, built.Add(-time.Hour).UnixMilli(), built.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	lastBeforeStop := built.Add(time.Minute)
	insert(lastBeforeStop)

	s := New(st, nil, nil, nil, nil, 1)
	s.Writer = st
	ctx2, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.writer(ctx2); close(done) }()
	s.initRollups(ctx)
	// An agent's buffered result from two hours ago arrives now.
	late := now.Add(-2 * time.Hour)
	s.writes <- store.SampleRow{TenantID: tid, MonitorID: m.ID, TS: late.UnixMilli(), OK: true, RTTus: new(int64)}
	cancel()
	<-done

	if err := s.rollup(ctx, now); err != nil {
		t.Fatal(err)
	}
	if !has(lastBeforeStop) {
		t.Error("the bucket written just before the restart was never rolled up")
	}
	if !has(late) {
		t.Error("a late agent result was never rolled up")
	}
}

// A session keeps its last 200 route changes. Once it holds 200, every new change must still reach the database
// (route history, ISP report), not only the first 200 of the session.
func TestMTRSavesRouteChangesBeyondSessionCap(t *testing.T) {
	st, tid := newStore(t)
	ctx := context.Background()
	tg := store.MTRTarget{TenantID: tid, Name: "flappy", Target: "192.0.2.9", IntervalS: 1, MaxHops: 10, Enabled: true}
	if err := st.CreateMTRTarget(ctx, &tg); err != nil {
		t.Fatal(err)
	}
	r := NewMTRRunner(st, nil, nil, nil)
	start := time.Now().Add(-time.Hour)
	change := func(i int) mtr.RouteChange {
		return mtr.RouteChange{At: start.Add(time.Duration(i) * time.Second), TTL: 2, Before: "a", After: "b", Reason: "new responder at this hop"}
	}
	var list []mtr.RouteChange
	for i := range 200 {
		list = append(list, change(i))
	}
	var saved time.Time
	saved = r.saveChanges(ctx, tg, list, saved)
	// The next round adds one change; the session drops its oldest.
	list = append(list[1:], change(200))
	saved = r.saveChanges(ctx, tg, list, saved)
	// A round without a new change saves nothing again.
	r.saveChanges(ctx, tg, list, saved)
	rows, err := st.RouteChanges(ctx, tid, tg.ID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 201 {
		t.Fatalf("stored %d route changes, want 201", len(rows))
	}
}
