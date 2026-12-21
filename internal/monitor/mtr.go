package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/enrich"
	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/mtr"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/probe"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// MTRStatus is the live state of one MTR target.
type MTRStatus struct {
	TargetID int64         `json:"target_id"`
	TenantID int64         `json:"-"`
	Name     string        `json:"name"`
	Target   string        `json:"target"`
	State    string        `json:"state"` // running, error
	Error    string        `json:"error,omitempty"`
	Snapshot *mtr.Snapshot `json:"snapshot,omitempty"`
}

type mtrLoop struct {
	cancel  context.CancelFunc
	sig     string
	mu      sync.Mutex
	status  MTRStatus
	session *mtr.Session
}

// MTRRunner runs continuous traceroutes.
type MTRRunner struct {
	slots    chan struct{}
	wake     chan struct{}
	Store    *store.Store
	Policy   *policy.Policy
	Hub      *hub.Hub
	Enricher *enrich.Enricher
	// PolicyFor, when set, picks the destination policy per tenant.
	PolicyFor func(tenantID int64) *policy.Policy
	// NewTracer is replaceable in tests.
	NewTracer func(v6 bool) (mtr.Tracer, error)
	// SnapshotEvery is how often a snapshot is persisted for history.
	SnapshotEvery time.Duration
	// RetryAfter is the first wait before retrying a target that failed to start (default 30s, doubling to 5m).
	RetryAfter time.Duration

	mu    sync.Mutex
	loops map[int64]*mtrLoop
	wg    sync.WaitGroup
}

// NewMTRRunner creates a runner.
func NewMTRRunner(st *store.Store, pol *policy.Policy, h *hub.Hub, en *enrich.Enricher) *MTRRunner {
	return &MTRRunner{slots: make(chan struct{}, store.MaxMTRTargets), wake: make(chan struct{}, 1), Store: st, Policy: pol, Hub: h, Enricher: en, SnapshotEvery: 30 * time.Second, loops: map[int64]*mtrLoop{},
		NewTracer: func(v6 bool) (mtr.Tracer, error) { return mtr.NewICMPTracer(v6) }}
}

// Run reconciles every 5 seconds until ctx is cancelled.
func (r *MTRRunner) Run(ctx context.Context) {
	r.Reconcile(ctx)
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.mu.Lock()
			for _, l := range r.loops {
				l.cancel()
			}
			r.mu.Unlock()
			r.wg.Wait()
			return
		case <-t.C:
			r.Reconcile(ctx)
		case <-r.wake:
			r.Reconcile(ctx)
		}
	}
}

func mtrSig(t store.MTRTarget) string {
	b, _ := json.Marshal([]any{t.Target, t.IPv6, t.IntervalS, t.MaxHops, t.Name})
	return string(b)
}

// Reconcile matches running loops to the database.
func (r *MTRRunner) Reconcile(ctx context.Context) {
	targets, err := r.Store.AllEnabledMTRTargets(ctx)
	if err != nil {
		return
	}
	want := map[int64]store.MTRTarget{}
	for _, t := range targets {
		want[t.ID] = t
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, l := range r.loops {
		if t, ok := want[id]; !ok || mtrSig(t) != l.sig {
			l.cancel()
			delete(r.loops, id)
		}
	}
	for id, t := range want {
		if _, ok := r.loops[id]; ok {
			continue
		}
		lctx, cancel := context.WithCancel(ctx)
		l := &mtrLoop{cancel: cancel, sig: mtrSig(t), status: MTRStatus{TargetID: t.ID, TenantID: t.TenantID, Name: t.Name, Target: t.Target, State: "starting"}}
		r.loops[id] = l
		r.wg.Add(1)
		go r.run(lctx, t, l)
	}
}

// RestartTenant cancels active rounds and re-resolves targets under the new scope.
func (r *MTRRunner) RestartTenant(tenantID int64) {
	r.mu.Lock()
	for id, l := range r.loops {
		if l.status.TenantID == tenantID {
			l.cancel()
			delete(r.loops, id)
		}
	}
	r.mu.Unlock()
	r.Wake()
}

// Wake reconciles soon.
// Wake asks the running MTR runner to reload targets now. It never blocks.
func (r *MTRRunner) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (l *mtrLoop) fail(msg string) {
	l.mu.Lock()
	l.status.State, l.status.Error = "error", msg
	l.mu.Unlock()
}

// PermissionHint explains why MTR cannot run.
const PermissionHint = "MTR needs a raw ICMP socket: run with CAP_NET_RAW (the Docker image grants it) or as root"

// run starts a target and keeps retrying, with backoff, when resolution or the tracer fails at startup: a DNS
// outage at boot must not leave the target in "error" until someone edits it.
func (r *MTRRunner) run(ctx context.Context, t store.MTRTarget, l *mtrLoop) {
	defer r.wg.Done()
	wait := r.RetryAfter
	if wait <= 0 {
		wait = 30 * time.Second
	}
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = min(wait*2, 5*time.Minute)
		}
		pol := r.Policy
		if r.PolicyFor != nil {
			pol = r.PolicyFor(t.TenantID)
		}
		ip, err := probe.Resolve(ctx, t.Target, t.IPv6, pol)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			l.fail(probe.CleanError(err))
			continue
		}
		select {
		case r.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		tr, err := r.NewTracer(t.IPv6)
		if err != nil {
			<-r.slots
			if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
				l.fail(PermissionHint)
			} else {
				l.fail(probe.CleanError(err))
			}
			continue
		}
		r.trace(ctx, t, l, ip, tr)
		tr.Close()
		<-r.slots
		return
	}
}

// trace runs rounds against a resolved target until ctx ends or the target leaves the tenant's scope.
func (r *MTRRunner) trace(ctx context.Context, t store.MTRTarget, l *mtrLoop, ip net.IP, tr mtr.Tracer) {
	sess := mtr.NewSession(t.Target, ip.String())
	l.mu.Lock()
	l.session, l.status.State, l.status.Error = sess, "running", ""
	l.mu.Unlock()
	iv := time.Duration(t.IntervalS) * time.Second
	if iv < time.Second {
		iv = time.Second
	}
	maxHops := t.MaxHops
	if maxHops < 1 || maxHops > 64 {
		maxHops = 30
	}
	tick := time.NewTicker(iv)
	defer tick.Stop()
	lastSave := time.Time{}
	var savedUpTo time.Time // newest route change stored
	for {
		if ctx.Err() != nil {
			return
		}
		if r.PolicyFor != nil {
			if err := r.PolicyFor(t.TenantID).Check(ip); err != nil {
				l.fail(probe.CleanError(err))
				return
			}
		}
		replies, err := tr.Round(ctx, ip, maxHops, minDur(iv, 2*time.Second))
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			l.fail(probe.CleanError(err))
		} else {
			sess.Record(time.Now(), replies)
			r.enrich(ctx, sess)
			snap := sess.Snapshot()
			l.mu.Lock()
			l.status.State, l.status.Error, l.status.Snapshot = "running", "", &snap
			st := l.status
			l.mu.Unlock()
			if r.Hub != nil {
				r.Hub.Publish(hub.Event{TenantID: t.TenantID, Type: "mtr", Data: st})
			}
			savedUpTo = r.saveChanges(ctx, t, snap.Changes, savedUpTo)
			if time.Since(lastSave) >= r.SnapshotEvery {
				if b, err := json.Marshal(snap); err == nil {
					_ = r.Store.SaveMTRSnapshot(ctx, t.TenantID, t.ID, time.Now().UnixMilli(), b)
				}
				lastSave = time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// saveChanges stores the route changes newer than savedUpTo and returns the newest one stored. The session keeps
// only its latest changes, so they are matched by time, not by position. A round records all its changes at once,
// with one timestamp.
func (r *MTRRunner) saveChanges(ctx context.Context, t store.MTRTarget, changes []mtr.RouteChange, savedUpTo time.Time) time.Time {
	for _, c := range changes {
		if !c.At.After(savedUpTo) {
			continue
		}
		_ = r.Store.SaveRouteChange(ctx, t.TenantID, t.ID, c.At.UnixMilli(), c.TTL, c.Before, c.After, c.Reason)
		savedUpTo = c.At
	}
	return savedUpTo
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// enrich looks up at most 3 new addresses per round to keep DNS traffic low.
func (r *MTRRunner) enrich(ctx context.Context, s *mtr.Session) {
	if r.Enricher == nil {
		return
	}
	addrs := s.Unenriched()
	if len(addrs) > 3 {
		addrs = addrs[:3]
	}
	for _, a := range addrs {
		ectx, cancel := context.WithTimeout(ctx, 2*time.Second)
		info := r.Enricher.Lookup(ectx, a)
		cancel()
		s.SetEnrichment(a, mtr.Enrichment{Hostname: info.Hostname, ASN: info.ASN, Owner: info.Owner})
	}
}

// StatusFor returns a tenant's MTR states.
func (r *MTRRunner) StatusFor(tenantID int64) []MTRStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []MTRStatus
	for _, l := range r.loops {
		l.mu.Lock()
		if l.status.TenantID == tenantID {
			out = append(out, l.status)
		}
		l.mu.Unlock()
	}
	return out
}

// StatusOne returns one target's live state, tenant-checked.
func (r *MTRRunner) StatusOne(tenantID, id int64) (MTRStatus, bool) {
	r.mu.Lock()
	l, ok := r.loops[id]
	r.mu.Unlock()
	if !ok {
		return MTRStatus{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.status.TenantID != tenantID {
		return MTRStatus{}, false
	}
	return l.status, true
}
