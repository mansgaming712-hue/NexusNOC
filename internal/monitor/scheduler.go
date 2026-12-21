// Package monitor runs every enabled check on its interval with bounded
// concurrency, writes samples in batches, feeds the alert engine and the live
// event hub, and runs the rollup and retention jobs.
package monitor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/probe"
	"github.com/mansgaming712-hue/nexusnoc/internal/stats"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Limits.
const (
	MinInterval  = 1 * time.Second
	MaxInterval  = 24 * time.Hour
	WindowSize   = 300 // samples kept in memory per monitor for live stats and alerting
	WriteQueue   = 20000
	BatchSize    = 500
	BatchMaxWait = time.Second
	// MaxPending caps the samples held in memory while the database refuses
	// writes; past it the oldest are dropped and counted in WriteDropped.
	MaxPending = 20 * BatchSize
)

// Retry backoff for failed sample writes (variables so tests can shorten them).
var (
	WriteRetryMin = time.Second
	WriteRetryMax = 30 * time.Second
)

// SampleWriter stores batches of samples. *store.Store implements it; tests
// substitute a failing one.
type SampleWriter interface {
	InsertSamples(ctx context.Context, rows []store.SampleRow) (int64, error)
}

// Metrics are exported on /metrics. All counters are cumulative.
type Metrics struct {
	Probes       atomic.Int64
	ProbeFails   atomic.Int64
	Missed       atomic.Int64 // ticks skipped because the previous attempt or the worker pool was still busy
	DelayTotalUS atomic.Int64 // sum of scheduling delays
	DelayMaxUS   atomic.Int64
	WritesOK     atomic.Int64
	WritesFailed atomic.Int64 // failed write attempts (each is retried with backoff)
	WriteDropped atomic.Int64 // samples lost: write queue full, retry buffer full, or database still failing at shutdown
	WritePending atomic.Int64 // samples held for retry after a failed write
	// Unix milliseconds of the first failure in the current run of failed
	// writes; 0 while writes succeed.
	WriteFailingSince atomic.Int64
	Running           atomic.Int64 // monitor loops
	InFlight          atomic.Int64
	RollupRows        atomic.Int64
	RetentionDel      atomic.Int64
}

// Live is the in-memory state of one monitor.
type Live struct {
	MonitorID int64          `json:"monitor_id"`
	TenantID  int64          `json:"-"`
	Name      string         `json:"name"`
	Kind      string         `json:"kind"`
	Target    string         `json:"target"`
	Status    string         `json:"status"` // up, down, degraded, pending, paused
	LastAt    time.Time      `json:"last_at"`
	LastOK    bool           `json:"last_ok"`
	LastRTTms *float64       `json:"last_rtt_ms"`
	LastError string         `json:"last_error,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
	Summary   stats.Summary  `json:"summary"` // over the in-memory window
	Demo      bool           `json:"demo"`
	AgentID   *int64         `json:"agent_id,omitempty"` // run by this probe agent
}

type loop struct {
	cancel context.CancelFunc
	sig    string
	ring   *stats.Ring
	mu     sync.Mutex
	live   Live
	// Remote loops belong to checks a probe agent runs: the server keeps
	// their live state and alerts but never probes the target itself.
	remote  bool
	agentID int64
	mon     store.Monitor
	iv      time.Duration
	created time.Time
	lastTS  int64      // newest accepted remote sample (Unix ms); older ones are refused
	rmu     sync.Mutex // serializes remote results so they reach Record in order
}

// StaleAfter is how many intervals an agent-run check may go without a
// result before its live status reads "stale". Missing results are never
// filled in: a gap stays a gap.
const StaleAfter = 3

// snapshot returns the live state; the caller holds l.mu.
func (l *loop) snapshot(now time.Time) Live {
	v := l.live
	if l.remote {
		last := l.created
		if !v.LastAt.IsZero() {
			last = v.LastAt
		}
		if now.Sub(last) > time.Duration(StaleAfter)*l.iv+30*time.Second {
			v.Status = "stale"
		}
	}
	return v
}

// Scheduler owns the monitor loops.
type Scheduler struct {
	wake   chan struct{}
	Store  *store.Store
	Policy *policy.Policy
	Alerts *alert.Engine
	Hub    *hub.Hub
	Log    *slog.Logger
	M      Metrics
	// PolicyFor, when set, picks the destination policy per tenant (the demo
	// tenant may probe its loopback lab; nobody else can).
	PolicyFor func(tenantID int64) *policy.Policy
	// Writer stores samples; nil means Store.
	Writer SampleWriter
	// RawRetention and AggRetention control the retention job.
	RawRetention, AggRetention time.Duration

	sem    chan struct{}
	manual chan struct{}
	writes chan store.SampleRow
	mu     sync.Mutex
	loops  map[int64]*loop
	wg     sync.WaitGroup
	// closed is set once Run has stopped its loops: no sample is queued
	// after that, so the writer's final flush sees every accepted one.
	closeMu sync.RWMutex
	closed  bool
	// late holds, per monitor, the oldest sample written after the rollup
	// window had passed it, so the next rollup run covers that bucket too.
	lateMu sync.Mutex
	late   map[int64]int64
	// rolledTo is the bucket start rollups are built up to (Unix ms); only Run's goroutine uses it.
	rolledTo int64
}

// New creates a scheduler with at most workers concurrent probe attempts.
func New(st *store.Store, pol *policy.Policy, al *alert.Engine, h *hub.Hub, log *slog.Logger, workers int) *Scheduler {
	if workers < 1 {
		workers = 64
	}
	return &Scheduler{wake: make(chan struct{}, 1), Store: st, Policy: pol, Alerts: al, Hub: h, Log: log, RawRetention: 7 * 24 * time.Hour, AggRetention: 90 * 24 * time.Hour,
		sem: make(chan struct{}, workers), manual: make(chan struct{}, max(1, workers/4)), writes: make(chan store.SampleRow, WriteQueue), loops: map[int64]*loop{}}
}

// Workers is the pool size.
func (s *Scheduler) Workers() int { return cap(s.sem) }

// QueueDepth is the number of samples waiting to be written.
func (s *Scheduler) QueueDepth() int { return len(s.writes) }

// Run blocks until ctx is cancelled, then flushes pending writes.
func (s *Scheduler) Run(ctx context.Context) {
	writerCtx, stopWriter := context.WithCancel(context.Background())
	writerDone := make(chan struct{})
	go func() { s.writer(writerCtx); close(writerDone) }()

	s.initRollups(ctx)
	s.Reconcile(ctx)
	reconcile := time.NewTicker(5 * time.Second)
	rollup := time.NewTicker(time.Minute)
	retention := time.NewTicker(time.Hour)
	defer reconcile.Stop()
	defer rollup.Stop()
	defer retention.Stop()
	s.retention(ctx)
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			for _, l := range s.loops {
				l.cancel()
			}
			s.mu.Unlock()
			s.wg.Wait()
			s.closeMu.Lock()
			s.closed = true
			s.closeMu.Unlock()
			stopWriter()
			<-writerDone
			return
		case <-reconcile.C:
			s.Reconcile(ctx)
		case <-s.wake:
			s.Reconcile(ctx)
		case <-rollup.C:
			if err := s.rollup(ctx, time.Now()); err != nil && s.Log != nil {
				s.Log.Warn("rollup failed", "err", err)
			}
		case <-retention.C:
			s.retention(ctx)
		}
	}
}

// RollupWindow is how far back each rollup run rebuilds every monitor's
// buckets. Samples written later than that (an agent's buffered backlog, or
// rows held back by a database outage) are tracked in late instead.
const RollupWindow = 30 * time.Minute

// initRollups resumes after the newest stored rollup, so the buckets a stopped
// server left unbuilt are built on the first run even after a long stop.
func (s *Scheduler) initRollups(ctx context.Context) {
	var b sql.NullInt64
	if err := s.Store.DB.QueryRowContext(ctx, `SELECT max(bucket) FROM rollups`).Scan(&b); err == nil && b.Valid {
		s.rolledTo = b.Int64
	}
}

// rollup builds the complete 5-minute buckets of the last RollupWindow, the
// older ones a restart left unbuilt, and those of monitors that got late
// samples. Buckets whose raw samples retention may already have thinned out
// are left as they are.
func (s *Scheduler) rollup(ctx context.Context, now time.Time) error {
	to := now.UnixMilli()
	from := to - RollupWindow.Milliseconds()
	if s.rolledTo > 0 && s.rolledTo < from {
		from = s.rolledTo
	}
	if s.RawRetention > 0 {
		kept := to - s.RawRetention.Milliseconds()
		from = max(from, kept+(store.RollupBucketMS-kept%store.RollupBucketMS)%store.RollupBucketMS)
	}
	var err error
	for start := from; start < to; start += RollupWindow.Milliseconds() {
		n, e := s.Store.BuildRollups(ctx, start, min(start+RollupWindow.Milliseconds(), to))
		if e != nil {
			err = e
			break
		}
		s.M.RollupRows.Add(int64(n))
	}
	if err == nil {
		s.rolledTo = to - to%store.RollupBucketMS
	}
	s.lateMu.Lock()
	late := s.late
	s.late = nil
	s.lateMu.Unlock()
	for id, from := range late {
		n, e := s.Store.BuildMonitorRollups(ctx, id, from, to)
		if e != nil {
			s.markLate(id, from) // try again next run
			if s.Log != nil {
				s.Log.Warn("late rollup failed", "monitor_id", id, "err", e)
			}
			continue
		}
		s.M.RollupRows.Add(int64(n))
	}
	return err
}

// markLate notes that monitor id has samples from ts on that the regular
// rollup window no longer covers.
func (s *Scheduler) markLate(id, ts int64) {
	s.lateMu.Lock()
	if s.late == nil {
		s.late = map[int64]int64{}
	}
	if cur, ok := s.late[id]; !ok || ts < cur {
		s.late[id] = ts
	}
	s.lateMu.Unlock()
}

// noteWritten marks the buckets of rows stored too late for the regular
// rollup window. It runs after the rows are committed, so the rollup that
// picks the mark up always sees them.
func (s *Scheduler) noteWritten(rows []store.SampleRow) {
	cut := time.Now().Add(-RollupWindow + 5*time.Minute).UnixMilli()
	for _, r := range rows {
		if r.TS < cut {
			s.markLate(r.MonitorID, r.TS)
		}
	}
}

func (s *Scheduler) retention(ctx context.Context) {
	now := time.Now()
	n, err := s.Store.Retention(ctx, now.Add(-s.RawRetention).UnixMilli(), now.Add(-s.AggRetention).UnixMilli())
	if err == nil {
		s.M.RetentionDel.Add(n)
	}
	_ = s.Store.PurgeExpiredSessions(ctx)
}

func signature(m store.Monitor) string {
	b, _ := json.Marshal([]any{m.Name, m.Kind, m.Target, m.Port, m.IntervalS, m.TimeoutMS, m.Options, m.Demo, m.Tags, m.AgentID})
	return string(b)
}

// Reconcile starts, restarts and stops loops to match the database.
func (s *Scheduler) Reconcile(ctx context.Context) {
	mons, err := s.Store.AllEnabledMonitors(ctx)
	if err != nil {
		if s.Log != nil {
			s.Log.Error("load monitors", "err", err)
		}
		return
	}
	want := map[int64]store.Monitor{}
	for _, m := range mons {
		want[m.ID] = m
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.loops {
		m, ok := want[id]
		if !ok || signature(m) != l.sig {
			l.cancel()
			delete(s.loops, id)
		}
	}
	for id, m := range want {
		if _, ok := s.loops[id]; ok {
			continue
		}
		if m.AgentID != nil {
			s.loops[id] = s.remoteLoop(ctx, m)
			continue
		}
		p, err := probe.New(probe.Spec{Kind: probe.Kind(m.Kind), Target: m.Target, Port: m.Port, Timeout: time.Duration(m.TimeoutMS) * time.Millisecond, Options: m.Options}, s.policy(m.TenantID))
		lctx, cancel := context.WithCancel(ctx)
		l := &loop{cancel: cancel, sig: signature(m), ring: stats.NewRing(WindowSize),
			live: Live{MonitorID: m.ID, TenantID: m.TenantID, Name: m.Name, Kind: m.Kind, Target: m.Target, Status: "pending", Demo: m.Demo}}
		s.loops[id] = l
		if err != nil {
			l.live.Status, l.live.LastError = "down", "invalid configuration: "+err.Error()
			cancel()
			continue
		}
		s.wg.Add(1)
		go s.run(lctx, m, p, l)
	}
}

// remoteLoop builds the passive loop of an agent-run check. It resumes after
// the newest stored sample so a resent batch is not stored twice.
func (s *Scheduler) remoteLoop(ctx context.Context, m store.Monitor) *loop {
	_, cancel := context.WithCancel(ctx)
	l := &loop{cancel: cancel, sig: signature(m), ring: stats.NewRing(WindowSize), remote: true, agentID: *m.AgentID, mon: m, iv: interval(m), created: time.Now(),
		live: Live{MonitorID: m.ID, TenantID: m.TenantID, Name: m.Name, Kind: m.Kind, Target: m.Target, Status: "pending", Demo: m.Demo, AgentID: m.AgentID}}
	if s.Store != nil {
		var ts sql.NullInt64
		if err := s.Store.DB.QueryRowContext(ctx, `SELECT max(s.ts) FROM samples s JOIN monitors m ON m.id = s.monitor_id WHERE m.id = ? AND m.tenant_id = ?`, m.ID, m.TenantID).Scan(&ts); err == nil && ts.Valid {
			l.lastTS = ts.Int64
		}
	}
	return l
}

// Remote errors returned by RecordRemote.
var (
	ErrNotAssigned = errors.New("check is not assigned to this agent")
	ErrStale       = errors.New("result is not newer than the last one stored")
	ErrTooFrequent = errors.New("result is less than half the check's interval after the previous one")
	// ErrBusy means the result was not stored and may be sent again later:
	// the write queue is full or the scheduler is shutting down.
	ErrBusy = errors.New("server busy, retry later")
)

// MaxRemoteAge bounds how old a buffered agent result may be.
const MaxRemoteAge = 7 * 24 * time.Hour

// RecordRemote stores one result reported by a probe agent. The check must
// be enabled, belong to the tenant and be assigned to that agent; results
// must arrive in time order and are refused when older than the newest one
// already stored, so a resent batch never creates duplicates, or when they
// follow it by less than half the check's interval, so an agent cannot store
// more results than its schedule produces. ErrBusy means nothing was stored
// and the result should be sent again. Results older than a few intervals
// (a buffered backlog) update history but are not fed to alerting, so a
// replay does not open or close incidents as if it were happening now.
func (s *Scheduler) RecordRemote(ctx context.Context, tenantID, agentID, monitorID int64, at time.Time, res probe.Result) error {
	s.mu.Lock()
	l, ok := s.loops[monitorID]
	s.mu.Unlock()
	if !ok || !l.remote || l.agentID != agentID || l.mon.TenantID != tenantID {
		return ErrNotAssigned
	}
	now := time.Now()
	if at.After(now.Add(time.Minute)) || at.Before(now.Add(-MaxRemoteAge)) {
		return fmt.Errorf("timestamp out of range")
	}
	ms := at.UnixMilli()
	l.rmu.Lock()
	defer l.rmu.Unlock()
	l.mu.Lock()
	last := l.lastTS
	l.mu.Unlock()
	if ms <= last {
		return ErrStale
	}
	if last > 0 && ms-last < l.iv.Milliseconds()/2 {
		return ErrTooFrequent
	}
	if !s.enqueue(sampleRow(l.mon, at, res)) {
		return ErrBusy
	}
	l.mu.Lock()
	l.lastTS = ms
	l.mu.Unlock()
	s.M.Probes.Add(1)
	if !res.OK {
		s.M.ProbeFails.Add(1)
	}
	s.observe(ctx, l.mon, l, at, res, now.Sub(at) <= time.Duration(StaleAfter)*l.iv+30*time.Second)
	return nil
}

func (s *Scheduler) policy(tenantID int64) *policy.Policy {
	if s.PolicyFor != nil {
		return s.PolicyFor(tenantID)
	}
	return s.Policy
}

// RestartTenant stops a tenant's loops so the next reconcile starts them
// again with the tenant's current policy (after its target scope changed).
func (s *Scheduler) RestartTenant(tenantID int64) {
	s.mu.Lock()
	for id, l := range s.loops {
		if l.live.TenantID == tenantID {
			l.cancel()
			delete(s.loops, id)
		}
	}
	s.mu.Unlock()
	s.Wake()
}

// Wake asks the running scheduler to reload monitors now. It never blocks
// and does nothing when Run is not running.
func (s *Scheduler) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func interval(m store.Monitor) time.Duration {
	d := time.Duration(m.IntervalS) * time.Second
	if d < MinInterval {
		d = MinInterval
	}
	if d > MaxInterval {
		d = MaxInterval
	}
	return d
}

func (s *Scheduler) run(ctx context.Context, m store.Monitor, p probe.Prober, l *loop) {
	defer s.wg.Done()
	s.M.Running.Add(1)
	defer s.M.Running.Add(-1)
	iv := interval(m)
	// Spread first runs so a restart doesn't fire every check at once.
	jitter := time.Duration(m.ID%97) * iv / 97
	next := time.Now().Add(jitter)
	timer := time.NewTimer(jitter)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		scheduled := next
		// Backpressure: wait for a worker slot, but never past the next tick.
		acquire := time.NewTimer(iv)
		select {
		case s.sem <- struct{}{}:
			acquire.Stop()
			s.attempt(ctx, m, p, l, scheduled)
			<-s.sem
		case <-acquire.C:
			s.M.Missed.Add(1)
		case <-ctx.Done():
			acquire.Stop()
			return
		}
		next = next.Add(iv)
		now := time.Now()
		for !next.After(now) { // attempt overran one or more ticks
			s.M.Missed.Add(1)
			next = next.Add(iv)
		}
		timer.Reset(time.Until(next))
	}
}

func (s *Scheduler) attempt(ctx context.Context, m store.Monitor, p probe.Prober, l *loop, scheduled time.Time) {
	start := time.Now()
	delay := start.Sub(scheduled).Microseconds()
	if delay < 0 {
		delay = 0
	}
	s.M.DelayTotalUS.Add(delay)
	for {
		cur := s.M.DelayMaxUS.Load()
		if delay <= cur || s.M.DelayMaxUS.CompareAndSwap(cur, delay) {
			break
		}
	}
	s.M.InFlight.Add(1)
	tctx, cancel := context.WithTimeout(ctx, time.Duration(m.TimeoutMS)*time.Millisecond+2*time.Second)
	res := p.Probe(tctx)
	cancel()
	s.M.InFlight.Add(-1)
	if ctx.Err() != nil {
		return // shutting down or reconfigured: don't record an artificial failure
	}
	s.M.Probes.Add(1)
	if !res.OK {
		s.M.ProbeFails.Add(1)
	}
	s.Record(ctx, m, l, start, res)
}

// Record stores one result and updates live state, alerts and the hub.
func (s *Scheduler) Record(ctx context.Context, m store.Monitor, l *loop, at time.Time, res probe.Result) {
	if !s.enqueue(sampleRow(m, at, res)) {
		s.M.WriteDropped.Add(1)
	}
	s.observe(ctx, m, l, at, res, true)
}

// enqueue hands a row to the writer without blocking. It reports false when
// the queue is full or the scheduler has stopped.
func (s *Scheduler) enqueue(row store.SampleRow) bool {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	if s.closed {
		return false
	}
	select {
	case s.writes <- row:
		return true
	default:
		return false
	}
}

func sampleRow(m store.Monitor, at time.Time, res probe.Result) store.SampleRow {
	row := store.SampleRow{TenantID: m.TenantID, MonitorID: m.ID, TS: at.UnixMilli(), OK: res.OK, Error: res.Error}
	if res.OK {
		us := res.RTT.Microseconds()
		row.RTTus = &us
	}
	if len(res.Detail) > 0 {
		if b, err := json.Marshal(res.Detail); err == nil && len(b) < 4096 {
			row.Detail = string(b)
		}
	}
	return row
}

// observe updates live state and the hub, and feeds alerting when asked.
func (s *Scheduler) observe(ctx context.Context, m store.Monitor, l *loop, at time.Time, res probe.Result, alerting bool) {
	sample := stats.Sample{At: at, Lost: !res.OK}
	if res.OK {
		sample.RTT = res.RTT
	}
	// The ring is read by LiveOne under l.mu, so it is written under the same lock.
	l.mu.Lock()
	l.ring.Add(sample)
	window := l.ring.Samples()
	sum := stats.Summarize(window)
	l.live.LastAt, l.live.LastOK, l.live.LastError, l.live.Detail, l.live.Summary = at, res.OK, res.Error, res.Detail, sum
	l.live.LastRTTms = nil
	if res.OK {
		v := float64(res.RTT) / float64(time.Millisecond)
		l.live.LastRTTms = &v
	}
	l.live.Status = status(window)
	live := l.live
	l.mu.Unlock()
	if alerting && s.Alerts != nil {
		s.Alerts.Observe(ctx, alert.Observation{Monitor: m, Window: window, Detail: res.Detail})
	}
	if s.Hub != nil {
		s.Hub.Publish(hub.Event{TenantID: m.TenantID, Type: "sample", Data: live})
	}
}

// status: down when the last two attempts failed, degraded when the recent
// window lost packets, up otherwise.
func status(w []stats.Sample) string {
	n := len(w)
	if n == 0 {
		return "pending"
	}
	if w[n-1].Lost && (n == 1 || w[n-2].Lost) {
		return "down"
	}
	recent := w
	if n > 20 {
		recent = w[n-20:]
	}
	for _, x := range recent {
		if x.Lost {
			return "degraded"
		}
	}
	return "up"
}

// writer batches samples into the database. A failed batch is kept and
// retried with exponential backoff, so a short database outage leaves no gap;
// at most MaxPending samples are held, oldest dropped first.
func (s *Scheduler) writer(ctx context.Context) {
	var w SampleWriter = s.Store
	if s.Writer != nil {
		w = s.Writer
	}
	pending := make([]store.SampleRow, 0, BatchSize)
	var backoff time.Duration
	var nextTry time.Time
	var retry <-chan time.Time // fires when the backoff after a failed write ends
	t := time.NewTicker(BatchMaxWait)
	defer t.Stop()
	add := func(r store.SampleRow) {
		if len(pending) >= MaxPending {
			drop := len(pending) - MaxPending + 1
			pending = append(pending[:0], pending[drop:]...)
			s.M.WriteDropped.Add(int64(drop))
		}
		pending = append(pending, r)
	}
	// flush writes full batches (or everything when all is set) until a write
	// fails or the backoff says to wait.
	flush := func(all bool) bool {
		for len(pending) > 0 && (all || len(pending) >= BatchSize) {
			if time.Now().Before(nextTry) {
				break
			}
			n := min(len(pending), BatchSize)
			wctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			written, err := w.InsertSamples(wctx, pending[:n])
			cancel()
			if err != nil {
				s.M.WritesFailed.Add(1)
				s.M.WriteFailingSince.CompareAndSwap(0, time.Now().UnixMilli())
				backoff = min(max(backoff*2, WriteRetryMin), WriteRetryMax)
				nextTry = time.Now().Add(backoff)
				retry = time.After(backoff)
				if s.Log != nil {
					s.Log.Error("write samples failed, will retry", "err", err, "rows", len(pending), "retry_in", backoff)
				}
				s.M.WritePending.Store(int64(len(pending)))
				return false
			}
			s.M.WritesOK.Add(written)
			s.M.WriteDropped.Add(int64(n) - written)
			s.noteWritten(pending[:n])
			pending = append(pending[:0], pending[n:]...)
			if backoff > 0 && s.Log != nil {
				s.Log.Info("sample writes recovered")
			}
			backoff, nextTry = 0, time.Time{}
			s.M.WriteFailingSince.Store(0)
		}
		if backoff > 0 {
			s.M.WritePending.Store(int64(len(pending)))
		} else {
			s.M.WritePending.Store(0)
		}
		return true
	}
	for {
		select {
		case r := <-s.writes:
			add(r)
			flush(false)
		case <-t.C:
			flush(true)
		case <-retry:
			retry = nil
			flush(true)
		case <-ctx.Done():
			for {
				select {
				case r := <-s.writes:
					add(r)
					continue
				default:
				}
				break
			}
			// One last try, ignoring the backoff; whatever still fails is lost.
			nextTry = time.Time{}
			if !flush(true) || len(pending) > 0 {
				s.M.WriteDropped.Add(int64(len(pending)))
				if s.Log != nil {
					s.Log.Error("samples lost at shutdown: database refused the final write", "rows", len(pending))
				}
				s.M.WritePending.Store(0)
			}
			return
		}
	}
}

// WriteFailingFor is how long sample writes have been failing; 0 when healthy.
func (s *Scheduler) WriteFailingFor() time.Duration {
	since := s.M.WriteFailingSince.Load()
	if since == 0 {
		return 0
	}
	return time.Since(time.UnixMilli(since))
}

// LiveFor returns live state for a tenant's monitors, sorted by name.
func (s *Scheduler) LiveFor(tenantID int64) []Live {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Live
	for _, l := range s.loops {
		l.mu.Lock()
		if l.live.TenantID == tenantID {
			out = append(out, l.snapshot(time.Now()))
		}
		l.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LiveOne returns live state of one monitor, tenant-checked.
func (s *Scheduler) LiveOne(tenantID, id int64) (Live, []stats.Sample, bool) {
	s.mu.Lock()
	l, ok := s.loops[id]
	s.mu.Unlock()
	if !ok {
		return Live{}, nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.live.TenantID != tenantID {
		return Live{}, nil, false
	}
	return l.snapshot(time.Now()), l.ring.Samples(), true
}

// ErrTestBusy signals that another attempt must wait for capacity.
var ErrTestBusy = errors.New("probe test capacity reached")

// TestOnce admits an interactive check to the same worker budget as scheduled checks.
func (s *Scheduler) TestOnce(ctx context.Context, m store.Monitor) (probe.Result, error) {
	select {
	case s.manual <- struct{}{}:
		defer func() { <-s.manual }()
	default:
		return probe.Result{}, ErrTestBusy
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return probe.Result{}, ErrTestBusy
	}
	return runOnce(ctx, m, s.policy(m.TenantID))
}

// runOnce executes one immediate probe for its caller. It records
// nothing; it only reports what happened.
func runOnce(ctx context.Context, m store.Monitor, pol *policy.Policy) (probe.Result, error) {
	p, err := probe.New(probe.Spec{Kind: probe.Kind(m.Kind), Target: m.Target, Port: m.Port, Timeout: time.Duration(m.TimeoutMS) * time.Millisecond, Options: m.Options}, pol)
	if err != nil {
		return probe.Result{}, err
	}
	return p.Probe(ctx), nil
}

// Validate checks a monitor's user-supplied fields.
func Validate(m *store.Monitor, pol *policy.Policy) error {
	if m.Name == "" || utf8.RuneCountInString(m.Name) > 120 || strings.ContainsAny(m.Name, "\x00\r\n") {
		return fmt.Errorf("name is required (max 120 characters, no line breaks)")
	}
	if m.IntervalS < int(MinInterval/time.Second) || m.IntervalS > int(MaxInterval/time.Second) {
		return fmt.Errorf("interval_s must be 1-86400")
	}
	if m.TimeoutMS < 100 || m.TimeoutMS > int(probe.MaxTimeout/time.Millisecond) {
		return fmt.Errorf("timeout_ms must be 100-30000")
	}
	if m.TimeoutMS > m.IntervalS*1000 {
		return fmt.Errorf("timeout must not exceed the interval")
	}
	if len(m.Options) > 20 {
		return fmt.Errorf("too many options")
	}
	for k, v := range m.Options {
		if len(k) > 64 || len(v) > 2048 {
			return fmt.Errorf("option %q too long", k)
		}
	}
	p, err := probe.New(probe.Spec{Kind: probe.Kind(m.Kind), Target: m.Target, Port: m.Port, Timeout: time.Duration(m.TimeoutMS) * time.Millisecond, Options: m.Options}, pol)
	if err != nil {
		return err
	}
	// A literal address is checked now so a denied target is refused when it is
	// saved. Host names are checked on every probe, after resolution and again
	// at connect time (DNS rebinding). A DNS check contacts the resolver it
	// names (without one, the system resolver of whoever runs the check).
	if d, ok := p.(*probe.DNS); ok && m.Options["server"] != "" {
		host, _, _ := net.SplitHostPort(d.Server)
		if err := pol.Check(net.ParseIP(host)); err != nil {
			return err
		}
	}
	if ip := literalIP(m.Kind, m.Target); ip != nil {
		if err := pol.Check(ip); err != nil {
			return err
		}
	}
	return nil
}

func literalIP(kind, target string) net.IP {
	host := target
	if kind == string(probe.KindHTTP) {
		u, err := url.Parse(target)
		if err != nil {
			return nil
		}
		host = u.Hostname()
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}
