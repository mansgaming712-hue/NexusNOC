// Package alert evaluates alert rules against measured samples and manages the
// incident lifecycle: open (deduplicated by fingerprint), notify, suppress
// during maintenance or when a parent dependency is down, and resolve with a
// recovery notification after the condition has cleared for ForCount checks.
//
// A rule only fires on data that was measured. When a metric has no data
// (for example latency while every attempt failed) the rule is not evaluated.
package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/stats"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// Metrics a rule can watch.
const (
	MetricDown       = "down"           // 1 when every sample in the window failed, else 0
	MetricLoss       = "loss_pct"       // percent of failed attempts in the window
	MetricLatencyAvg = "latency_avg_ms" // mean RTT of successful attempts
	MetricLatencyP95 = "latency_p95_ms" // 95th percentile RTT
	MetricJitter     = "jitter_ms"      // mean absolute difference of consecutive RTTs
	MetricCertDays   = "cert_days_left" // TLS checks: days until the leaf certificate expires
	MetricAnomaly    = "anomaly_z"      // z-score of the latest RTT against the monitor's EWMA baseline
)

// Metrics lists every metric.
var Metrics = append(append([]string{MetricDown, MetricLoss, MetricLatencyAvg, MetricLatencyP95, MetricJitter, MetricCertDays, MetricAnomaly}, snmpMetrics...), routingMetrics...)

// Ops lists comparison operators.
var Ops = []string{">", ">=", "<", "<="}

// Severities lists severities.
var Severities = []string{"critical", "warning", "info"}

// ValidRule checks a rule's fields.
func ValidRule(r *store.Rule) error {
	if strings.TrimSpace(r.Name) == "" || utf8.RuneCountInString(r.Name) > 120 || strings.ContainsAny(r.Name, "\x00\r\n") {
		return fmt.Errorf("name is required (max 120 characters, no line breaks)")
	}
	if !contains(Metrics, r.Metric) {
		return fmt.Errorf("metric must be one of %s", strings.Join(Metrics, ", "))
	}
	if (contains(snmpMetrics, r.Metric) || contains(routingMetrics, r.Metric)) && (r.MonitorID != nil || r.Window != 1) {
		return fmt.Errorf("device and routing rules use one observation per evaluation and cannot select a monitor")
	}
	if !contains(Ops, r.Op) {
		return fmt.Errorf("op must be one of %s", strings.Join(Ops, " "))
	}
	if !contains(Severities, r.Severity) {
		return fmt.Errorf("severity must be critical, warning or info")
	}
	if r.Window < 1 || r.Window > 1000 {
		return fmt.Errorf("window must be 1-1000 samples")
	}
	if r.ForCount < 1 || r.ForCount > 100 {
		return fmt.Errorf("for_count must be 1-100")
	}
	if r.CooldownS < 0 || r.CooldownS > 86400 {
		return fmt.Errorf("cooldown_s must be 0-86400")
	}
	if math.IsNaN(r.Threshold) || math.IsInf(r.Threshold, 0) {
		return fmt.Errorf("threshold must be a number")
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Observation is what the scheduler hands the engine after each attempt.
type Observation struct {
	Monitor store.Monitor
	Window  []stats.Sample // most recent samples, oldest first, including this one
	Detail  map[string]any // detail of the latest attempt
}

// Value computes a metric over the last n samples. ok is false when the
// metric has no measured data.
func Value(metric string, window []stats.Sample, n int, detail map[string]any, base *Baseline) (float64, bool) {
	if n > 0 && len(window) > n {
		window = window[len(window)-n:]
	}
	if len(window) == 0 {
		return 0, false
	}
	switch metric {
	case MetricDown:
		for _, s := range window {
			if !s.Lost {
				return 0, true
			}
		}
		return 1, true
	case MetricCertDays:
		switch v := detail["days_left"].(type) {
		case int:
			return float64(v), true
		case float64:
			return v, true
		}
		return 0, false
	case MetricAnomaly:
		last := window[len(window)-1]
		if last.Lost || base == nil {
			return 0, false
		}
		return base.Z(float64(last.RTT) / float64(time.Millisecond))
	}
	sum := stats.Summarize(window)
	switch metric {
	case MetricLoss:
		return sum.LossPct, true
	case MetricLatencyAvg:
		return deref(sum.AvgMs)
	case MetricLatencyP95:
		return deref(sum.P95Ms)
	case MetricJitter:
		return deref(sum.JitterMs)
	}
	return 0, false
}

func deref(p *float64) (float64, bool) {
	if p == nil {
		return 0, false
	}
	return *p, true
}

// Compare applies op.
func Compare(v float64, op string, threshold float64) bool {
	switch op {
	case ">":
		return v > threshold
	case ">=":
		return v >= threshold
	case "<":
		return v < threshold
	case "<=":
		return v <= threshold
	}
	return false
}

// Baseline is an exponentially weighted mean and variance of RTT in ms.
type Baseline struct {
	n    int
	mean float64
	vari float64
	path string // what was measured (see measuredPath); a change starts a new baseline
}

// measuredPath identifies what a monitor measures: its kind, target, port, agent and probe options. Name,
// schedule and dependencies do not change the measured RTT.
func measuredPath(m store.Monitor) string {
	opts := make(map[string]string, len(m.Options))
	for k, v := range m.Options {
		if k != "depends_on" {
			opts[k] = v
		}
	}
	b, _ := json.Marshal([]any{m.Kind, m.Target, m.Port, m.AgentID, opts})
	return string(b)
}

// BaselineAlpha weights the newest sample.
const BaselineAlpha = 0.05

// MinBaseline is how many samples a baseline needs before it scores anomalies.
const MinBaseline = 30

// Z scores x against the baseline. It needs MinBaseline samples and a non-zero spread.
func (b *Baseline) Z(x float64) (float64, bool) {
	if b.n < MinBaseline {
		return 0, false
	}
	sd := math.Sqrt(b.vari)
	if sd < 0.05 { // sub-50µs spread: z would be meaningless noise amplification
		sd = 0.05
	}
	return (x - b.mean) / sd, true
}

// Add folds x into the baseline.
func (b *Baseline) Add(x float64) {
	if b.n == 0 {
		b.mean = x
	}
	d := x - b.mean
	b.mean += BaselineAlpha * d
	b.vari = (1 - BaselineAlpha) * (b.vari + BaselineAlpha*d*d)
	b.n++
}

// IncidentHook is told when the engine opens or resolves an incident, so
// ticket integrations can follow. Implementations must not block.
type IncidentHook interface {
	IncidentChanged(tenantID, incidentID int64, kind, actor, message string)
}

// Dispatcher sends notifications asynchronously.
type Dispatcher interface {
	Dispatch(tenantID int64, channelIDs []int64, incidentID *int64, m notify.Message)
}

type ruleState struct {
	breach, clear int
	missing       int // consecutive successful SNMP polls without this metric
	lastNotified  time.Time
}

// Engine evaluates rules. Safe for concurrent use.
type Engine struct {
	Store    *store.Store
	Notifier Dispatcher
	Hub      *hub.Hub
	// Hook follows incident openings and resolutions (nil = none).
	Hook IncidentHook
	Now  func() time.Time
	// Demo marks notifications as demo data.
	Demo bool

	// CorrelationWindow is the correlation window of tenants that never saved
	// correlation settings; 0 turns correlation off for them.
	CorrelationWindow time.Duration

	mu        sync.Mutex
	state     map[string]*ruleState
	baselines map[int64]*Baseline
	failRun   map[int64]int // consecutive failures per monitor
	rules     map[int64]cachedRules
	limiter   map[int64]*bucket
	corr      correlationState
}

type cachedRules struct {
	at    time.Time
	rules []store.Rule
}

// NotifyPerMinute caps notifications per tenant (excess is recorded, not sent).
const NotifyPerMinute = 30

type bucket struct {
	tokens float64
	last   time.Time
}

// New creates an engine.
func New(st *store.Store, n Dispatcher, h *hub.Hub) *Engine {
	return &Engine{Store: st, Notifier: n, Hub: h, Now: time.Now, CorrelationWindow: DefaultCorrelationWindow,
		state: map[string]*ruleState{}, baselines: map[int64]*Baseline{}, failRun: map[int64]int{},
		rules: map[int64]cachedRules{}, limiter: map[int64]*bucket{}, corr: newCorrelationState()}
}

// InvalidateRules drops a tenant's cached rules after an API change.
func (e *Engine) InvalidateRules(tenantID int64) {
	e.mu.Lock()
	delete(e.rules, tenantID)
	e.mu.Unlock()
}

func (e *Engine) tenantRules(ctx context.Context, tenantID int64) []store.Rule {
	e.mu.Lock()
	c, ok := e.rules[tenantID]
	e.mu.Unlock()
	if ok && e.Now().Sub(c.at) < 10*time.Second {
		return c.rules
	}
	rules, err := e.Store.ListRules(ctx, tenantID)
	if err != nil {
		return c.rules
	}
	e.mu.Lock()
	e.rules[tenantID] = cachedRules{at: e.Now(), rules: rules}
	e.mu.Unlock()
	return rules
}

// Down reports whether a monitor has failed at least twice in a row.
func (e *Engine) Down(monitorID int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.failRun[monitorID] >= 2
}

// Observe evaluates every rule that applies to the observed monitor.
func (e *Engine) Observe(ctx context.Context, o Observation) {
	m := o.Monitor
	e.markStarted()
	path := measuredPath(m)
	e.mu.Lock()
	base := e.baselines[m.ID]
	if base == nil || base.path != path {
		base = &Baseline{path: path}
		e.baselines[m.ID] = base
	}
	var last stats.Sample
	if len(o.Window) > 0 {
		last = o.Window[len(o.Window)-1]
	}
	if last.Lost {
		e.failRun[m.ID]++
	} else {
		e.failRun[m.ID] = 0
	}
	e.mu.Unlock()

	for _, r := range e.tenantRules(ctx, m.TenantID) {
		if !r.Enabled || (r.MonitorID != nil && *r.MonitorID != m.ID) {
			continue
		}
		e.mu.Lock()
		v, ok := Value(r.Metric, o.Window, r.Window, o.Detail, base)
		e.mu.Unlock()
		if !ok {
			continue
		}
		e.evaluate(ctx, r, subject{TenantID: m.TenantID, Name: m.Name, Description: "Monitor " + m.Name + " (" + m.Kind + " " + m.Target + ")", Demo: m.Demo, MonitorID: &m.ID, Dependency: m.Options["depends_on"]}, v, Fingerprint(r.ID, m.ID))
	}
	// The baseline learns after scoring so a spike is judged against the past.
	if len(o.Window) > 0 && !last.Lost {
		e.mu.Lock()
		base.Add(float64(last.RTT) / float64(time.Millisecond))
		e.mu.Unlock()
	}
}

// Fingerprint identifies the incident for a rule on a monitor.
func Fingerprint(ruleID, monitorID int64) string {
	return "r" + strconv.FormatInt(ruleID, 10) + ":m" + strconv.FormatInt(monitorID, 10)
}

type subject struct {
	TenantID                      int64
	Name, Description, Dependency string
	Demo                          bool
	MonitorID, DeviceID           *int64
}

func (e *Engine) evaluate(ctx context.Context, r store.Rule, m subject, v float64, fp string) {
	e.mu.Lock()
	st := e.state[fp]
	if st == nil {
		st = &ruleState{}
		e.state[fp] = st
	}
	breach := Compare(v, r.Op, r.Threshold)
	if breach {
		st.breach++
		st.clear = 0
	} else {
		st.clear++
		st.breach = 0
	}
	fire := breach && st.breach >= r.ForCount
	recover := !breach && st.clear >= r.ForCount
	e.mu.Unlock()

	switch {
	case fire:
		e.fire(ctx, r, m, v, fp, st)
	case recover:
		e.recover(ctx, r, m, v, fp)
	}
}

func (m subject) monitorID() int64 {
	if m.MonitorID != nil {
		return *m.MonitorID
	}
	return 0
}

func (e *Engine) inMaintenance(ctx context.Context, m subject) bool {
	in, _ := e.Store.InMaintenance(ctx, m.TenantID, m.monitorID(), e.Now().UnixMilli())
	return in
}

// dependencySuppressed is the dependency check used when correlation is off:
// an alert is suppressed while every monitor it depends on is down.
func (e *Engine) dependencySuppressed(ctx context.Context, m subject) string {
	ids, err := ParseDependsOn(m.Dependency)
	if err != nil || len(ids) == 0 {
		return ""
	}
	var names []string
	for _, id := range ids {
		if id == m.monitorID() || !e.Down(id) {
			return ""
		}
		parent, err := e.Store.GetMonitor(ctx, m.TenantID, id)
		if err != nil || !parent.Enabled {
			// A disabled parent is not checked, so its last state says nothing now.
			return ""
		}
		names = append(names, parent.Name)
	}
	if len(names) == 1 {
		return "parent " + names[0] + " is down"
	}
	return "parents " + strings.Join(names, ", ") + " are down"
}

func (e *Engine) fire(ctx context.Context, r store.Rule, m subject, v float64, fp string, st *ruleState) {
	if e.inMaintenance(ctx, m) {
		e.publish(m.TenantID, "alert.suppressed", map[string]any{"rule_id": r.ID, "monitor_id": m.MonitorID, "snmp_device_id": m.DeviceID, "reason": "maintenance window", "value": v})
		return
	}
	set, _ := e.CorrelationSettings(ctx, m.TenantID)
	if key := m.key(); set.Enabled && key != "" {
		e.fireCorrelated(ctx, r, m, v, fp, st, set, key)
		return
	}
	if why := e.dependencySuppressed(ctx, m); why != "" {
		e.publish(m.TenantID, "alert.suppressed", map[string]any{"rule_id": r.ID, "monitor_id": m.MonitorID, "snmp_device_id": m.DeviceID, "reason": why, "value": v})
		return
	}
	inc, isNew, err := e.Store.OpenIncident(ctx, e.newIncident(r, m, v, fp))
	if err != nil || !isNew {
		return
	}
	e.opened(ctx, r, m, inc)
	e.notifyOpened(ctx, r, m, inc, st, nil)
}

func (e *Engine) newIncident(r store.Rule, m subject, v float64, fp string) *store.Incident {
	rid := r.ID
	title := fmt.Sprintf("%s: %s %s %s (now %s)", m.Name, r.Metric, r.Op, fmtNum(r.Threshold), fmtNum(v))
	return &store.Incident{TenantID: m.TenantID, RuleID: &rid, MonitorID: m.MonitorID, DeviceID: m.DeviceID, Fingerprint: fp, Title: title, Severity: r.Severity, LastValue: &v}
}

func (e *Engine) opened(ctx context.Context, r store.Rule, m subject, inc *store.Incident) {
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "opened", Actor: "system", Message: "Rule " + r.Name + " fired: " + inc.Title + " · " + m.Description})
	e.publish(m.TenantID, "incident.opened", inc)
	e.hook(m.TenantID, inc.ID, "opened", "")
}

// hook tells the ticket integrations about an incident that was notified on
// its own (a standalone or root incident, or a held alert released) or resolved.
// Correlated children and held alerts stay silent, so they never open a ticket.
func (e *Engine) hook(tenantID, incidentID int64, kind, msg string) {
	if e.Hook != nil {
		e.Hook.IncidentChanged(tenantID, incidentID, kind, "system", msg)
	}
}

// notifyOpened sends the opening notification of a root or standalone incident,
// listing the alerts correlated to it. It reports whether the notification
// was sent, rather than skipped by the rule's cooldown.
func (e *Engine) notifyOpened(ctx context.Context, r store.Rule, m subject, inc *store.Incident, st *ruleState, children []store.Incident) bool {
	e.StartEscalationIfConfigured(ctx, inc.TenantID, r.EscalationPolicyID, inc)
	if st != nil {
		e.mu.Lock()
		cool := r.CooldownS > 0 && !st.lastNotified.IsZero() && e.Now().Sub(st.lastNotified) < time.Duration(r.CooldownS)*time.Second
		if !cool {
			st.lastNotified = e.Now()
		}
		e.mu.Unlock()
		if cool {
			_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "notify_skipped", Actor: "system", Message: "Cooldown active; no notification sent"})
			return false
		}
	}
	e.send(ctx, m.TenantID, r.ChannelIDs, inc.ID, withChildren(notify.Message{Event: "incident.opened", Title: inc.Title, Severity: r.Severity, Status: store.IncidentOpen,
		Body: m.Description, Incident: inc.ID, At: e.Now(), Demo: e.Demo || m.Demo}, children))
	return true
}

func (e *Engine) recover(ctx context.Context, r store.Rule, m subject, v float64, fp string) {
	inc, err := e.Store.OpenIncidentByFingerprint(ctx, m.TenantID, fp)
	if err != nil {
		return
	}
	if err := e.Store.ResolveIncident(ctx, m.TenantID, inc.ID); err != nil {
		return
	}
	msg := fmt.Sprintf("Recovered: %s is %s (threshold %s %s)", r.Metric, fmtNum(v), r.Op, fmtNum(r.Threshold))
	inc.Status = store.IncidentResolved
	if inc.Silent {
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "resolved", Actor: "system", Message: msg + ". No notification: this alert was correlated and never notified on its own."})
		e.publish(m.TenantID, "incident.resolved", inc)
		e.hook(m.TenantID, inc.ID, "resolved", msg) // resolves a ticket requested by hand; a no-op otherwise
		return
	}
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "resolved", Actor: "system", Message: msg})
	e.publish(m.TenantID, "incident.resolved", inc)
	e.hook(m.TenantID, inc.ID, "resolved", msg)
	children, _ := e.Store.ActiveChildren(ctx, m.TenantID, inc.ID)
	e.send(ctx, m.TenantID, r.ChannelIDs, inc.ID, withChildren(notify.Message{Event: "incident.resolved", Title: m.Name + ": recovered", Severity: r.Severity,
		Status: store.IncidentResolved, Body: msg, Incident: inc.ID, At: e.Now(), Demo: e.Demo || m.Demo}, children))
	if len(children) > 0 {
		e.RootResolved(ctx, m.TenantID, inc.ID)
	}
}

// MonitorGone resolves the active incidents of a deleted monitor. They can no
// longer recover on their own because the monitor is not observed any more.
func (e *Engine) MonitorGone(ctx context.Context, tenantID, monitorID int64) {
	e.retire(ctx, tenantID, "monitor deleted", nil, "r%:m"+strconv.FormatInt(monitorID, 10))
}

// MonitorDisabled resolves the active incidents of a monitor that was
// disabled: it is not checked any more, so they could never recover.
func (e *Engine) MonitorDisabled(ctx context.Context, tenantID, monitorID int64) {
	e.retire(ctx, tenantID, "monitor disabled", nil, "r%:m"+strconv.FormatInt(monitorID, 10))
}

// RuleGone resolves the active incidents of a rule that was deleted or
// disabled (reason says which). r is the rule as it was, for its channels.
func (e *Engine) RuleGone(ctx context.Context, tenantID int64, r store.Rule, reason string) {
	// Fingerprints: Fingerprint for monitors, snmpPrefix and watchPrefix + rule id.
	e.retire(ctx, tenantID, reason, &r, fmt.Sprintf("r%d:m%%", r.ID), fmt.Sprintf("snmp:%d:%%:%d", tenantID, r.ID), fmt.Sprintf("bgp:%d:%%:%d", tenantID, r.ID))
}

// RuleChanged resolves the active incidents of an edited rule that it no
// longer evaluates: those of monitors it was moved away from, or all of them
// when its metric moved to another kind of subject (monitor, SNMP device or
// routing watch). Incidents the rule still covers are left to it.
func (e *Engine) RuleChanged(ctx context.Context, tenantID int64, old, cur store.Rule) {
	kind := func(r store.Rule) int {
		switch {
		case contains(snmpMetrics, r.Metric):
			return 1
		case contains(routingMetrics, r.Metric):
			return 2
		}
		return 0
	}
	if kind(old) != kind(cur) {
		e.retire(ctx, tenantID, "rule changed", &old, fmt.Sprintf("r%d:m%%", old.ID), fmt.Sprintf("snmp:%d:%%:%d", tenantID, old.ID), fmt.Sprintf("bgp:%d:%%:%d", tenantID, old.ID))
		return
	}
	if kind(cur) != 0 || cur.MonitorID == nil || (old.MonitorID != nil && *old.MonitorID == *cur.MonitorID) {
		return
	}
	keep := Fingerprint(cur.ID, *cur.MonitorID)
	e.retireIf(ctx, tenantID, "rule no longer covers this monitor", &old, func(x *store.Incident) bool { return x.Fingerprint != keep }, fmt.Sprintf("r%d:m%%", old.ID))
}

// retire resolves the tenant's active incidents whose fingerprint matches one
// of patterns (SQL LIKE), records why, and notifies like a recovery. rule
// supplies the channels when the incident's rule may already be deleted.
func (e *Engine) retire(ctx context.Context, tenantID int64, reason string, rule *store.Rule, patterns ...string) {
	e.retireIf(ctx, tenantID, reason, rule, nil, patterns...)
}

// retireIf is retire limited to the incidents match accepts (nil = all).
func (e *Engine) retireIf(ctx context.Context, tenantID int64, reason string, rule *store.Rule, match func(*store.Incident) bool, patterns ...string) {
	incs, err := e.Store.ActiveIncidentsLike(ctx, tenantID, patterns...)
	if err != nil {
		return
	}
	var roots []int64
	defer func() {
		for _, id := range roots {
			e.RootResolved(ctx, tenantID, id)
		}
	}()
	for i := range incs {
		inc := &incs[i]
		if match != nil && !match(inc) {
			continue
		}
		if err := e.Store.ResolveIncident(ctx, tenantID, inc.ID); err != nil {
			continue
		}
		e.mu.Lock()
		delete(e.state, inc.Fingerprint)
		e.mu.Unlock()
		msg := "Resolved: " + reason
		inc.Status = store.IncidentResolved
		if inc.Silent {
			// A correlated alert never notified on its own, so it doesn't notify its end either.
			_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: tenantID, IncidentID: inc.ID, Kind: "resolved", Actor: "system", Message: msg + ". No notification: this alert was correlated and never notified on its own."})
			e.publish(tenantID, "incident.resolved", inc)
			e.hook(tenantID, inc.ID, "resolved", msg)
			continue
		}
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: tenantID, IncidentID: inc.ID, Kind: "resolved", Actor: "system", Message: msg})
		e.publish(tenantID, "incident.resolved", inc)
		e.hook(tenantID, inc.ID, "resolved", msg)
		// Alerts correlated to this root are re-checked on their own, as when a root recovers.
		roots = append(roots, inc.ID)
		r := rule
		if r == nil && inc.RuleID != nil {
			r, _ = e.Store.GetRule(ctx, tenantID, *inc.RuleID)
		}
		if r != nil {
			e.send(ctx, tenantID, r.ChannelIDs, inc.ID, notify.Message{Event: "incident.resolved", Title: inc.Title + ": resolved (" + reason + ")", Severity: inc.Severity,
				Status: store.IncidentResolved, Body: msg, Incident: inc.ID, At: e.Now(), Demo: e.Demo})
		}
	}
}

// AllowNotification reserves one notification from the tenant budget shared by alerts and tests.
func (e *Engine) AllowNotification(tenantID int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()
	b := e.limiter[tenantID]
	if b == nil {
		b = &bucket{tokens: NotifyPerMinute, last: now}
		e.limiter[tenantID] = b
	}
	b.tokens = math.Min(NotifyPerMinute, b.tokens+now.Sub(b.last).Minutes()*NotifyPerMinute)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (e *Engine) send(ctx context.Context, tenantID int64, channels []int64, incidentID int64, m notify.Message) {
	if len(channels) == 0 || e.Notifier == nil {
		return
	}
	if !e.AllowNotification(tenantID) {
		for _, c := range channels {
			id := incidentID
			_ = e.Store.AddDelivery(ctx, store.Delivery{TenantID: tenantID, ChannelID: c, IncidentID: &id, Event: m.Event, Status: "rate_limited", Error: "tenant notification limit reached"})
		}
		return
	}
	id := incidentID
	e.Notifier.Dispatch(tenantID, channels, &id, m)
}

func (e *Engine) publish(tenantID int64, typ string, data any) {
	if e.Hub != nil {
		e.Hub.Publish(hub.Event{TenantID: tenantID, Type: typ, Data: data})
	}
}

func fmtNum(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
