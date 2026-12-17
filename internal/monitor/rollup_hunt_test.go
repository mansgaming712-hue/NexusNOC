package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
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
