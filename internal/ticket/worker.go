package ticket

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// AAD is the associated data an integration's sealed credentials are bound to.
func AAD(id int64) string { return "ticket-integration:" + strconv.FormatInt(id, 10) }

// Actions a job can carry.
const (
	ActionOpened   = "opened"
	ActionUpdated  = "updated"
	ActionResolved = "resolved"
)

// Defaults for the worker.
const (
	QueueSize         = 1000             // pending jobs across shards
	DefaultAttempts   = 4                // HTTP attempts per operation
	DefaultTimeout    = 15 * time.Second // per request
	MaxRuns           = 10               // operations per ticket before the reconciler gives up
	ReconcileAfter    = 5 * time.Minute  // a failed or unfinished operation is retried after this
	CreatesPerMinute  = 30               // per tenant, so an alert storm can't flood a ticket system
	maxTests          = 2                // concurrent test connections
	maxBackoff        = 30 * time.Second
	defaultReconcile  = 2 * time.Minute
	defaultRetention  = 90 * 24 * time.Hour
	reconcileBatch    = 100
	descriptionDetail = 4000
)

// ErrBusy is returned when the test capacity is in use.
var ErrBusy = errors.New("ticket test capacity reached")

type job struct {
	tenantID, incidentID, integrationID int64
	action, actor, message              string
	force                               bool // manual request: ignore the minimum severity
}

// Worker files tickets for incident changes. Start it before use; until it
// starts, changes are recorded as dropped.
type Worker struct {
	Store *store.Store
	Box   *secret.Box
	// PolicyFor returns the tenant's destination policy; the notification
	// variant (ForNotify) is used, as for webhooks. Policy is the fallback.
	PolicyFor func(tenantID int64) *policy.Policy
	Policy    *policy.Policy
	Env       EnvCredentials
	AllowHTTP bool
	// CorrelationKey makes correlation keys unique to this installation.
	CorrelationKey []byte
	PublicURL      string
	Demo           bool
	Log            *slog.Logger

	Timeout   time.Duration // per request (DefaultTimeout)
	Attempts  int           // per operation (DefaultAttempts)
	Backoff   time.Duration // first retry delay (2 s)
	Reconcile time.Duration // reconciler period (2 min)
	Retention time.Duration // delivery log (90 days)
	Now       func() time.Time

	Sent, Failed, Dropped atomic.Int64

	shards  []chan job
	tests   chan struct{}
	started atomic.Bool
	wg      sync.WaitGroup
	// qmu guards stopped: once the worker stops, nothing more is queued
	// and what was still queued is recorded for the reconciler.
	qmu     sync.RWMutex
	stopped bool
	mu      sync.Mutex
	buckets map[int64]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Start launches shards workers and the reconciler; they stop with ctx.
// Jobs for one incident always land on the same shard, so a ticket is
// created before it is commented on or resolved.
func (w *Worker) Start(ctx context.Context, shards int) {
	if shards < 1 {
		shards = 1
	}
	if w.Timeout <= 0 {
		w.Timeout = DefaultTimeout
	}
	if w.Attempts <= 0 {
		w.Attempts = DefaultAttempts
	}
	if w.Backoff <= 0 {
		w.Backoff = 2 * time.Second
	}
	if w.Reconcile <= 0 {
		w.Reconcile = defaultReconcile
	}
	if w.Retention <= 0 {
		w.Retention = defaultRetention
	}
	w.buckets = map[int64]*bucket{}
	w.tests = make(chan struct{}, maxTests)
	w.shards = make([]chan job, shards)
	var runs sync.WaitGroup
	for i := range w.shards {
		w.shards[i] = make(chan job, max(1, QueueSize/shards))
		runs.Add(1)
		go func(jobs chan job) {
			defer runs.Done()
			w.run(ctx, jobs)
		}(w.shards[i])
	}
	w.wg.Add(2)
	go w.reconciler(ctx)
	go func() {
		defer w.wg.Done()
		<-ctx.Done()
		w.qmu.Lock()
		w.stopped = true
		w.qmu.Unlock()
		runs.Wait()
		w.drain()
	}()
	w.started.Store(true)
}

// drain records every job still queued at shutdown as dropped, leaving a
// failed link behind where a ticket is still owed, so the reconciler files it
// after the restart instead of losing it.
func (w *Worker) drain() {
	// Nothing sends or receives any more: the workers have returned and
	// send refuses once stopped is set.
	for _, ch := range w.shards {
		for len(ch) > 0 {
			w.Dropped.Add(1)
			w.recordDrop(<-ch, "server shutting down")
		}
	}
}

// send queues j without blocking; it fails when the shard is full or the
// worker has stopped.
func (w *Worker) send(j job) bool {
	if !w.started.Load() {
		return false
	}
	w.qmu.RLock()
	defer w.qmu.RUnlock()
	if w.stopped {
		return false
	}
	select {
	case w.shards[j.incidentID%int64(len(w.shards))] <- j:
		return true
	default:
		return false
	}
}

// Wait blocks until the workers have stopped.
func (w *Worker) Wait() { w.wg.Wait() }

// Pending is the number of queued jobs.
func (w *Worker) Pending() int {
	if !w.started.Load() {
		return 0
	}
	n := 0
	for _, s := range w.shards {
		n += len(s)
	}
	return n
}

// IncidentChanged queues the ticket work for an incident change without
// blocking. kind is "opened", "resolved", or any other incident event kind
// (acknowledged, assigned, note), which becomes a comment.
func (w *Worker) IncidentChanged(tenantID, incidentID int64, kind, actor, message string) {
	action := ActionUpdated
	switch kind {
	case ActionOpened, ActionResolved:
		action = kind
	}
	w.enqueue(job{tenantID: tenantID, incidentID: incidentID, action: action, actor: actor, message: message})
}

// Request queues ticket creation for an incident in one integration (0 means
// every enabled integration), ignoring the minimum severity. It reports
// whether the job was queued.
func (w *Worker) Request(tenantID, incidentID, integrationID int64) bool {
	return w.enqueue(job{tenantID: tenantID, incidentID: incidentID, integrationID: integrationID, action: ActionOpened, force: true})
}

func (w *Worker) enqueue(j job) bool {
	if w.send(j) {
		return true
	}
	reason := "ticket queue full"
	if !w.started.Load() {
		reason = "ticket worker not running"
	} else {
		w.qmu.RLock()
		if w.stopped {
			reason = "server shutting down"
		}
		w.qmu.RUnlock()
	}
	w.Dropped.Add(1)
	w.recordDrop(j, reason)
	return false
}

// recordDrop logs a dropped job and leaves a failed link behind, so the
// reconciler creates the ticket later instead of losing it.
func (w *Worker) recordDrop(j job, reason string) {
	ctx := context.Background()
	if w.Store == nil {
		return
	}
	inc, err := w.Store.GetIncident(ctx, j.tenantID, j.incidentID)
	if err != nil {
		return
	}
	list, err := w.Store.ListTicketIntegrations(ctx, j.tenantID)
	if err != nil {
		return
	}
	for _, g := range list {
		if !g.Enabled || (j.integrationID != 0 && g.ID != j.integrationID) {
			continue
		}
		id := inc.ID
		_ = w.Store.AddTicketDelivery(ctx, store.TicketDelivery{TenantID: j.tenantID, IntegrationID: g.ID, IncidentID: &id, Action: actionLog(j.action), Status: "dropped", Error: reason})
		if j.action == ActionOpened && inc.Status != store.IncidentResolved {
			// The reconciler files without checking severity, so only leave a
			// link behind for an incident that would have got a ticket.
			if set, err := ParseSettings(&g); err != nil || (!j.force && (inc.Silent || !Qualifies(inc.Severity, set.MinSeverity))) {
				continue
			}
			if l, err := w.Store.ClaimTicketLink(ctx, j.tenantID, g.ID, inc.ID, w.correlation(inc)); err == nil && l.ExternalKey == "" {
				l.State, l.LastError = store.TicketFailed, reason+"; will retry"
				_ = w.Store.SaveTicketLink(ctx, l)
			}
		}
	}
}

func actionLog(a string) string {
	switch a {
	case ActionOpened:
		return "create"
	case ActionResolved:
		return "resolve"
	}
	return "comment"
}

func (w *Worker) run(ctx context.Context, jobs chan job) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-jobs:
			if ctx.Err() != nil {
				// select picks at random when both are ready: a job taken
				// after the stop must not be run with a dead context and lost.
				w.Dropped.Add(1)
				w.recordDrop(j, "server shutting down")
				return
			}
			w.process(ctx, j)
		}
	}
}

func (w *Worker) reconciler(ctx context.Context) {
	defer w.wg.Done()
	t := time.NewTicker(w.Reconcile)
	defer t.Stop()
	lastPrune := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		w.ReconcileOnce(ctx)
		if w.now().Sub(lastPrune) > time.Hour {
			lastPrune = w.now()
			if _, err := w.Store.PruneTicketDeliveries(ctx, w.now().Add(-w.Retention).UnixMilli()); err != nil && w.Log != nil {
				w.Log.Warn("ticket delivery retention", "error", err)
			}
		}
	}
}

// ReconcileOnce queues tickets that were never created or never resolved.
func (w *Worker) ReconcileOnce(ctx context.Context) int {
	if !w.started.Load() {
		return 0
	}
	work, err := w.Store.PendingTicketWork(ctx, w.now().Add(-ReconcileAfter).UnixMilli(), MaxRuns, reconcileBatch)
	if err != nil {
		if w.Log != nil {
			w.Log.Warn("ticket reconciler", "error", err)
		}
		return 0
	}
	n := 0
	for _, x := range work {
		j := job{tenantID: x.TenantID, incidentID: x.IncidentID, integrationID: x.IntegrationID, action: x.Action, force: true}
		if !w.send(j) {
			return n // full or stopping; the rest waits for the next round
		}
		n++
	}
	return n
}

func (w *Worker) correlation(inc *store.Incident) string {
	return Correlation(w.CorrelationKey, inc.TenantID, inc.ID, inc.Fingerprint)
}

// process runs one job against every matching enabled integration.
func (w *Worker) process(ctx context.Context, j job) {
	inc, err := w.Store.GetIncident(ctx, j.tenantID, j.incidentID)
	if err != nil {
		return
	}
	list, err := w.Store.ListTicketIntegrations(ctx, j.tenantID)
	if err != nil {
		if w.Log != nil {
			w.Log.Warn("ticket integrations", "tenant", j.tenantID, "error", err)
		}
		return
	}
	for i := range list {
		g := &list[i]
		if !g.Enabled || (j.integrationID != 0 && g.ID != j.integrationID) {
			continue
		}
		if ctx.Err() != nil {
			// Stopped while an earlier integration was being called: the
			// rest is recorded like a job still queued, so a ticket owed
			// here is filed after the restart instead of being lost.
			one := j
			one.integrationID = g.ID
			w.Dropped.Add(1)
			w.recordDrop(one, "server shutting down")
			continue
		}
		w.handle(ctx, g, inc, j)
	}
}

func (w *Worker) handle(ctx context.Context, g *store.TicketIntegration, inc *store.Incident, j job) {
	set, err := ParseSettings(g)
	if err != nil {
		w.log(ctx, g, inc, actionLog(j.action), "failed", 0, "", "invalid stored settings")
		return
	}
	switch j.action {
	case ActionOpened:
		if inc.Status == store.IncidentResolved {
			return // resolved before a ticket was filed: nothing left to track
		}
		if !j.force && (inc.Silent || !Qualifies(inc.Severity, set.MinSeverity)) {
			// A correlated or held alert is covered by its root's ticket; it gets
			// its own only when released or when someone asks for one.
			return
		}
		w.ensure(ctx, g, set, inc)
	case ActionUpdated:
		if set.SkipComments {
			return
		}
		var l *store.TicketLink
		if inc.Status == store.IncidentResolved || inc.Silent || !Qualifies(inc.Severity, set.MinSeverity) {
			// Comment on an existing ticket only: a resolved incident, a
			// correlated alert or one below the minimum severity never gets a
			// new ticket from a note.
			if l, err = w.Store.GetTicketLink(ctx, inc.TenantID, g.ID, inc.ID); err != nil {
				return
			}
		} else {
			l = w.ensure(ctx, g, set, inc)
		}
		if l == nil || l.ExternalKey == "" || l.State != store.TicketOpen {
			return
		}
		text := "NocTower: " + strings.TrimSpace(j.message)
		if j.actor != "" {
			text += " (" + j.actor + ")"
		}
		w.call(ctx, g, set, inc, l, "comment", nil, func(ctx context.Context, p Provider) error {
			return p.Comment(ctx, Ref{Key: l.ExternalKey, ID: l.ExternalID, URL: l.URL}, text)
		})
	case ActionResolved:
		l, err := w.Store.GetTicketLink(ctx, inc.TenantID, g.ID, inc.ID)
		if err != nil || l.ExternalKey == "" || l.State == store.TicketResolved {
			return
		}
		msg := strings.TrimSpace(j.message)
		if msg == "" {
			msg = "Incident resolved in NocTower."
		}
		text := "NocTower: " + msg
		if j.actor != "" {
			text += " (" + j.actor + ")"
		}
		l.Attempts++
		_ = w.Store.SaveTicketLink(ctx, l)
		if w.call(ctx, g, set, inc, l, "resolve", nil, func(ctx context.Context, p Provider) error {
			return p.Resolve(ctx, Ref{Key: l.ExternalKey, ID: l.ExternalID, URL: l.URL}, text)
		}) {
			l.State, l.Attempts, l.LastError = store.TicketResolved, 0, ""
			_ = w.Store.SaveTicketLink(ctx, l)
			w.event(ctx, inc, fmt.Sprintf("Ticket %s resolved in %s", l.ExternalKey, g.Name))
		} else {
			_ = w.Store.SaveTicketLink(ctx, l)
		}
	}
}

// ensure returns the incident's ticket in g, creating it when there is none.
// It is idempotent: a ticket already recorded is reused, and after any
// earlier attempt the ticket system is searched for the correlation key
// before a new ticket is filed, so a lost response never causes a duplicate.
func (w *Worker) ensure(ctx context.Context, g *store.TicketIntegration, set Settings, inc *store.Incident) *store.TicketLink {
	l, err := w.Store.ClaimTicketLink(ctx, inc.TenantID, g.ID, inc.ID, w.correlation(inc))
	if err != nil {
		if w.Log != nil {
			w.Log.Warn("ticket link", "tenant", inc.TenantID, "incident", inc.ID, "error", err)
		}
		return nil
	}
	if l.ExternalKey != "" {
		return l
	}
	if !w.allowCreate(inc.TenantID) {
		l.State, l.LastError = store.TicketFailed, "tenant ticket limit reached; will retry"
		_ = w.Store.SaveTicketLink(ctx, l)
		w.log(ctx, g, inc, "create", "rate_limited", 0, "", "tenant ticket limit reached")
		return l
	}
	searched := l.Attempts > 0
	// Record the attempt before calling out, so a crash mid-call still makes
	// the next attempt search first.
	l.Attempts++
	_ = w.Store.SaveTicketLink(ctx, l)
	is := w.issue(ctx, inc, l.Correlation)
	var ref Ref
	ok := w.call(ctx, g, set, inc, l, "create", &ref, func(ctx context.Context, p Provider) error {
		if searched {
			r, found, err := p.Find(ctx, l.Correlation)
			if err != nil && Retryable(err) {
				return err
			}
			if found {
				ref = r
				return nil
			}
		}
		searched = true
		r, err := p.Create(ctx, is)
		ref = r
		return err
	})
	if !ok {
		l.State = store.TicketFailed
		_ = w.Store.SaveTicketLink(ctx, l)
		return l
	}
	l.ExternalKey, l.ExternalID, l.URL = ref.Key, ref.ID, ref.URL
	l.State, l.Attempts, l.LastError = store.TicketOpen, 0, ""
	if err := w.Store.SaveTicketLink(ctx, l); err != nil && w.Log != nil {
		w.Log.Error("ticket link save", "tenant", inc.TenantID, "incident", inc.ID, "error", err)
	}
	w.event(ctx, inc, fmt.Sprintf("Ticket %s opened in %s", ref.Key, g.Name))
	return l
}

// call runs op with retries and logs the delivery under the ticket's key
// (for a creation, the key in created once known). It returns success.
func (w *Worker) call(ctx context.Context, g *store.TicketIntegration, set Settings, inc *store.Incident, l *store.TicketLink, action string, created *Ref, op func(context.Context, Provider) error) bool {
	p, secrets, err := w.provider(inc.TenantID, g, set)
	attempts := 0
	if err == nil {
		attempts, err = w.retry(ctx, func(ctx context.Context) error { return op(ctx, p) })
	}
	key := ""
	if l != nil {
		key = l.ExternalKey
	}
	if err != nil {
		msg := Describe(err, secrets...)
		if l != nil {
			l.LastError = msg
		}
		w.Failed.Add(1)
		w.log(ctx, g, inc, action, "failed", attempts, key, msg)
		if w.Log != nil {
			w.Log.Warn("ticket delivery failed", "tenant", inc.TenantID, "integration", g.ID, "incident", inc.ID, "action", action, "error", msg)
		}
		return false
	}
	w.Sent.Add(1)
	if created != nil {
		key = created.Key
	}
	w.log(ctx, g, inc, action, "sent", attempts, key, "")
	return true
}

// retry runs f up to Attempts times with exponential backoff, stopping early
// on an error a retry cannot fix.
func (w *Worker) retry(ctx context.Context, f func(context.Context) error) (int, error) {
	var err error
	delay := w.Backoff
	for i := 1; i <= w.Attempts; i++ {
		cctx, cancel := context.WithTimeout(ctx, w.Timeout)
		err = f(cctx)
		cancel()
		if err == nil {
			return i, nil
		}
		if !Retryable(err) || i == w.Attempts || ctx.Err() != nil {
			return i, err
		}
		select {
		case <-ctx.Done():
			return i, ctx.Err()
		case <-time.After(delay):
		}
		delay = time.Duration(math.Min(float64(delay*3), float64(maxBackoff)))
	}
	return w.Attempts, err
}

// provider builds the provider for g with its decrypted or server credentials
// and an HTTP client bound to the tenant's notification policy. It returns
// the secret values to redact from errors.
func (w *Worker) provider(tenantID int64, g *store.TicketIntegration, set Settings) (Provider, []string, error) {
	if err := ValidateBaseURL(set.BaseURL, w.AllowHTTP); err != nil {
		return nil, nil, permanentf("%s", err.Error())
	}
	var cred Credentials
	if g.UseEnv {
		var err error
		if set, cred, err = w.Env.For(g.Kind, set); err != nil {
			return nil, nil, err
		}
	} else {
		raw, err := w.Box.Open(g.SecretEnc, AAD(g.ID))
		if err != nil {
			return nil, nil, permanentf("stored credentials could not be decrypted")
		}
		if raw == "" {
			return nil, nil, permanentf("no credentials are stored")
		}
		if err := json.Unmarshal([]byte(raw), &cred); err != nil {
			return nil, nil, permanentf("stored credentials could not be read")
		}
	}
	secrets := []string{cred.Token, cred.Password}
	pol := w.Policy
	if w.PolicyFor != nil {
		pol = w.PolicyFor(tenantID)
	}
	p, err := New(g.Kind, set, cred, notify.Client(pol.ForNotify(), w.Timeout))
	if err != nil {
		return nil, secrets, permanentf("%s", err.Error())
	}
	return p, secrets, nil
}

// Test checks an integration's connection and records the result.
func (w *Worker) Test(ctx context.Context, tenantID, integrationID int64) (store.TicketDelivery, error) {
	if !w.started.Load() {
		return store.TicketDelivery{}, errors.New("ticket worker not running")
	}
	select {
	case w.tests <- struct{}{}:
	default:
		return store.TicketDelivery{}, ErrBusy
	}
	defer func() { <-w.tests }()
	g, err := w.Store.GetTicketIntegration(ctx, tenantID, integrationID)
	if err != nil {
		return store.TicketDelivery{}, err
	}
	d := store.TicketDelivery{TenantID: tenantID, IntegrationID: g.ID, Action: "test", TS: w.now().UnixMilli()}
	set, err := ParseSettings(g)
	var secrets []string
	if err == nil {
		var p Provider
		if p, secrets, err = w.provider(tenantID, g, set); err == nil {
			cctx, cancel := context.WithTimeout(ctx, w.Timeout)
			err = p.Test(cctx)
			cancel()
		}
	}
	d.Attempts = 1
	if err != nil {
		d.Status, d.Error = "failed", Describe(err, secrets...)
	} else {
		d.Status = "sent"
	}
	_ = w.Store.AddTicketDelivery(context.WithoutCancel(ctx), d)
	return d, nil
}

// allowCreate takes one token from the tenant's ticket-creation budget.
func (w *Worker) allowCreate(tenantID int64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	b := w.buckets[tenantID]
	if b == nil {
		b = &bucket{tokens: CreatesPerMinute, last: now}
		w.buckets[tenantID] = b
	}
	b.tokens = math.Min(CreatesPerMinute, b.tokens+now.Sub(b.last).Minutes()*CreatesPerMinute)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (w *Worker) log(ctx context.Context, g *store.TicketIntegration, inc *store.Incident, action, status string, attempts int, key, msg string) {
	d := store.TicketDelivery{TenantID: g.TenantID, IntegrationID: g.ID, Action: action, Status: status, Attempts: attempts, ExternalKey: key, Error: msg, TS: w.now().UnixMilli()}
	if inc != nil {
		id := inc.ID
		d.IncidentID = &id
	}
	if err := w.Store.AddTicketDelivery(context.WithoutCancel(ctx), d); err != nil && w.Log != nil {
		w.Log.Warn("ticket delivery log", "error", err)
	}
}

func (w *Worker) event(ctx context.Context, inc *store.Incident, msg string) {
	_ = w.Store.AddIncidentEvent(context.WithoutCancel(ctx), store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "ticket", Actor: "system", Message: msg})
}

// issue builds the ticket text from the incident and its opening event.
func (w *Worker) issue(ctx context.Context, inc *store.Incident, correlation string) Issue {
	summary := "[NocTower] " + inc.Title
	if w.Demo {
		summary = "[DEMO DATA] " + summary
	}
	var b strings.Builder
	fmt.Fprintf(&b, "NocTower incident #%d\n", inc.ID)
	fmt.Fprintf(&b, "Severity: %s\n", inc.Severity)
	fmt.Fprintf(&b, "Status: %s\n", inc.Status)
	fmt.Fprintf(&b, "Opened: %s\n", time.UnixMilli(inc.OpenedAt).UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "Title: %s\n", OneLine(inc.Title))
	if inc.LastValue != nil {
		fmt.Fprintf(&b, "Last value: %s\n", strconv.FormatFloat(*inc.LastValue, 'f', -1, 64))
	}
	if evs, err := w.Store.IncidentEvents(ctx, inc.TenantID, inc.ID); err == nil {
		for _, e := range evs {
			// An alert that correlation held or attached first, and released
			// later, records the rule that fired on that event instead.
			if (e.Kind == "opened" || e.Kind == "held" || e.Kind == "correlated") && e.Message != "" {
				fmt.Fprintf(&b, "Details: %s\n", Truncate(OneLine(e.Message), descriptionDetail))
				break
			}
		}
	}
	if w.PublicURL != "" {
		fmt.Fprintf(&b, "View in NocTower: %s/#/incidents/%d\n", strings.TrimRight(w.PublicURL, "/"), inc.ID)
	}
	if w.Demo {
		b.WriteString("This ticket was filed from NocTower demo data, not from a real network.\n")
	}
	return Issue{Correlation: correlation, Summary: summary, Description: b.String(), Severity: inc.Severity}
}

// ParseSettings reads an integration's stored settings.
func ParseSettings(g *store.TicketIntegration) (Settings, error) {
	var s Settings
	if err := json.Unmarshal([]byte(g.Settings), &s); err != nil {
		return s, err
	}
	return s, nil
}
