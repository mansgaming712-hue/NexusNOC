package monitor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// flakyWriter refuses writes while down is set, like a locked or full disk.
type flakyWriter struct {
	mu    sync.Mutex
	down  bool
	calls int
	rows  []store.SampleRow
}

func (f *flakyWriter) InsertSamples(_ context.Context, rows []store.SampleRow) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.down {
		return 0, errors.New("database is locked")
	}
	f.rows = append(f.rows, rows...)
	return int64(len(rows)), nil
}

func (f *flakyWriter) set(down bool) { f.mu.Lock(); f.down = down; f.mu.Unlock() }
func (f *flakyWriter) stored() int   { f.mu.Lock(); defer f.mu.Unlock(); return len(f.rows) }

func shortRetry(t *testing.T) {
	min0, max0 := WriteRetryMin, WriteRetryMax
	WriteRetryMin, WriteRetryMax = 20*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { WriteRetryMin, WriteRetryMax = min0, max0 })
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

// A database outage must not lose samples: they are held and written once
// the database accepts writes again, and the failure is visible meanwhile.
func TestWriterRetriesAfterOutage(t *testing.T) {
	shortRetry(t)
	fw := &flakyWriter{down: true}
	s := New(nil, nil, nil, nil, nil, 1)
	s.Writer = fw
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.writer(ctx); close(done) }()
	for i := range 1200 {
		s.writes <- store.SampleRow{MonitorID: 1, TS: int64(i), OK: true}
	}
	waitFor(t, 3*time.Second, func() bool { return s.M.WritesFailed.Load() >= 3 })
	if s.WriteFailingFor() <= 0 {
		t.Fatal("failing duration not reported during the outage")
	}
	if s.M.WritePending.Load() == 0 {
		t.Fatal("failed writes did not appear in the retry gauge")
	}
	if fw.stored() != 0 {
		t.Fatal("rows stored while the database was down")
	}
	fw.set(false)
	waitFor(t, 3*time.Second, func() bool { return fw.stored() == 1200 })
	if s.WriteFailingFor() != 0 || s.M.WritePending.Load() != 0 {
		t.Fatalf("not healthy after recovery: failing=%v pending=%d", s.WriteFailingFor(), s.M.WritePending.Load())
	}
	if s.M.WriteDropped.Load() != 0 {
		t.Fatalf("dropped %d samples", s.M.WriteDropped.Load())
	}
	// Order is preserved.
	for i, r := range fw.rows {
		if r.TS != int64(i) {
			t.Fatalf("row %d has ts %d", i, r.TS)
		}
	}
	cancel()
	<-done
}

// Backoff keeps a dead database from being hammered.
func TestWriterBackoff(t *testing.T) {
	shortRetry(t)
	fw := &flakyWriter{down: true}
	s := New(nil, nil, nil, nil, nil, 1)
	s.Writer = fw
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.writer(ctx); close(done) }()
	stop := time.After(time.Second)
feed:
	for i := 0; ; i++ {
		select {
		case s.writes <- store.SampleRow{TS: int64(i)}:
			time.Sleep(time.Millisecond)
		case <-stop:
			break feed
		}
	}
	fw.mu.Lock()
	calls := fw.calls
	fw.mu.Unlock()
	// About 1000 samples arrived; with backoff capped at 100 ms there are at
	// most ~15 attempts in a second, not one per sample.
	if calls > 20 {
		t.Fatalf("%d write attempts in 1 s; backoff not applied", calls)
	}
	cancel()
	<-done
}

// The retry buffer is bounded: the oldest samples go first and are counted.
func TestWriterBufferBounded(t *testing.T) {
	shortRetry(t)
	fw := &flakyWriter{down: true}
	s := New(nil, nil, nil, nil, nil, 1)
	s.Writer = fw
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.writer(ctx); close(done) }()
	total := MaxPending + 700
	for i := range total {
		s.writes <- store.SampleRow{TS: int64(i)}
	}
	waitFor(t, 3*time.Second, func() bool { return s.M.WriteDropped.Load() == 700 && len(s.writes) == 0 })
	fw.set(false)
	waitFor(t, 3*time.Second, func() bool { return fw.stored() == MaxPending })
	if first := fw.rows[0].TS; first != 700 {
		t.Fatalf("oldest kept sample is %d, want 700", first)
	}
	cancel()
	<-done
}

// At shutdown pending samples get one last write; if the database still
// refuses, the loss is counted rather than hidden.
func TestWriterShutdown(t *testing.T) {
	shortRetry(t)
	for _, down := range []bool{false, true} {
		fw := &flakyWriter{down: down}
		s := New(nil, nil, nil, nil, nil, 1)
		s.Writer = fw
		ctx, cancel := context.WithCancel(context.Background())
		for i := range 300 {
			s.writes <- store.SampleRow{TS: int64(i)}
		}
		cancel()
		start := time.Now()
		s.writer(ctx)
		if time.Since(start) > 2*time.Second {
			t.Fatalf("shutdown took %v", time.Since(start))
		}
		if !down && fw.stored() != 300 {
			t.Fatalf("stored %d of 300 at shutdown", fw.stored())
		}
		if down && s.M.WriteDropped.Load() != 300 {
			t.Fatalf("dropped=%d, want 300 counted", s.M.WriteDropped.Load())
		}
	}
}

// A partially filled healthy batch has not entered the retry buffer.
func TestHealthyBatchDoesNotReportRetries(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, 1)
	s.Writer = &flakyWriter{}
	s.writes = make(chan store.SampleRow)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.writer(ctx) }()
	defer func() { cancel(); <-done }()
	s.writes <- store.SampleRow{TS: 1}
	s.writes <- store.SampleRow{TS: 2}
	if retries := s.M.WritePending.Load(); retries != 0 {
		t.Fatalf("healthy buffer reported %d retries", retries)
	}
}
