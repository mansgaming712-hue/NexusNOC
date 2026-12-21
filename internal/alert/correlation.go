package alert

// Topology-based alert correlation.
//
// Each tenant has a dependency graph of monitors and SNMP devices: explicit
// monitor dependencies (depends_on, several parents allowed), monitors whose
// target is an enrolled device's address, and LLDP/CDP links between enrolled
// devices oriented away from operator-chosen anchor devices. An alert on a node
// that is not answering, whose every path towards this server runs through a
// node that is down, is attached to the root cause's incident as a correlated
// child and is not notified. Only the root notifies, listing its children.
//
// Alerts behind an upstream that is down, or failing once, without an open
// incident are held for the tenant's correlation window. When a root incident
// opens within it they join it; when the window ends the held alert joins an
// existing root, opens an inferred root incident for its upstream, or is
// released and notified on its own. When a root recovers, its children that
// are still open are held again for one window and then re-evaluated, so a
// child that is still failing is notified on its own instead of being lost.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/notify"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Correlation window bounds and defaults.
const (
	DefaultCorrelationWindow = 2 * time.Minute
	MinCorrelationWindowS    = 10
	MaxCorrelationWindowS    = 3600
	MaxCorrelationAnchors    = 32
	// CorrelationSweepEvery is how often held alerts and inferred roots are re-checked.
	CorrelationSweepEvery = 5 * time.Second

	settingsTTL = 10 * time.Second
	topologyTTL = 15 * time.Second
	sweepBatch  = 500
	// sweepPages bounds how many batches of roots or children one sweep walks.
	sweepPages = 20
)

type correlationState struct {
	mu       sync.Mutex
	settings map[int64]cachedSettings
	topology map[int64]cachedTopology
	locks    map[int64]*sync.Mutex
	// started is when this engine first saw a measurement or swept; monitor
	// statuses live in memory, so until a window has passed since then a
	// monitor that is not measured yet says nothing about an outage.
	started time.Time
	// rootUp is when a sweep first saw the node of an open rule root incident answering.
	rootUp map[int64]time.Time
}

func newCorrelationState() correlationState {
	return correlationState{settings: map[int64]cachedSettings{}, topology: map[int64]cachedTopology{}, locks: map[int64]*sync.Mutex{}, rootUp: map[int64]time.Time{}}
}

// markStarted records when the engine started gathering evidence.
func (e *Engine) markStarted() {
	now := e.Now()
	e.corr.mu.Lock()
	if e.corr.started.IsZero() {
		e.corr.started = now
	}
	e.corr.mu.Unlock()
}

// warmingUp reports whether the engine has run for less than one correlation
// window, so held alerts and inferred roots wait rather than be decided on
// statuses that were lost with a restart.
func (e *Engine) warmingUp(set store.CorrelationSettings) bool {
	e.corr.mu.Lock()
	started := e.corr.started
	e.corr.mu.Unlock()
	return started.IsZero() || e.Now().Sub(started) < time.Duration(set.WindowS)*time.Second
}

type cachedSettings struct {
	at     time.Time
	s      store.CorrelationSettings
	stored bool
}

type monitorInput struct {
	id      int64
	name    string
	enabled bool
	addr    netip.Addr
	parents []int64
}

type deviceInput struct {
	id        int64
	name      string
	addr      netip.Addr
	neighbors []string // lowercased LLDP system names and CDP device IDs
}

type cachedTopology struct {
	at       time.Time
	monitors []monitorInput
	devices  []deviceInput
}

// ParseDependsOn parses a monitor's depends_on option: comma-separated monitor
// ids. Duplicates are dropped; more than MaxDependsOn parents is an error.
func ParseDependsOn(s string) ([]int64, error) {
	var out []int64
	seen := map[int64]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("depends_on must be comma-separated monitor ids")
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) > MaxDependsOn {
		return nil, fmt.Errorf("depends_on allows at most %d monitors", MaxDependsOn)
	}
	return out, nil
}

// CorrelationDefaults are the settings of a tenant that never saved any.
func (e *Engine) CorrelationDefaults() store.CorrelationSettings {
	w := int(e.CorrelationWindow / time.Second)
	enabled := w > 0
	w = min(max(w, MinCorrelationWindowS), MaxCorrelationWindowS)
	if !enabled {
		w = int(DefaultCorrelationWindow / time.Second)
	}
	return store.CorrelationSettings{Enabled: enabled, WindowS: w, UseTopology: true, Anchors: []int64{}}
}

// CorrelationSettings returns a tenant's settings (cached briefly). stored is
// false when the tenant uses the server default.
func (e *Engine) CorrelationSettings(ctx context.Context, tenantID int64) (store.CorrelationSettings, bool) {
	e.corr.mu.Lock()
	c, ok := e.corr.settings[tenantID]
	e.corr.mu.Unlock()
	if ok && e.Now().Sub(c.at) < settingsTTL {
		return c.s, c.stored
	}
	s, found, err := e.Store.CorrelationSettings(ctx, tenantID)
	if err != nil {
		if ok {
			return c.s, c.stored
		}
		return e.CorrelationDefaults(), false
	}
	if !found {
		s = e.CorrelationDefaults()
	}
	s.TenantID = tenantID
	if s.Anchors == nil {
		s.Anchors = []int64{}
	}
	e.corr.mu.Lock()
	e.corr.settings[tenantID] = cachedSettings{at: e.Now(), s: s, stored: found}
	e.corr.mu.Unlock()
	return s, found
}

// InvalidateCorrelation drops a tenant's cached settings and topology after a
// change to its monitors, devices or correlation settings.
func (e *Engine) InvalidateCorrelation(tenantID int64) {
	e.corr.mu.Lock()
	delete(e.corr.settings, tenantID)
	delete(e.corr.topology, tenantID)
	e.corr.mu.Unlock()
}

func (e *Engine) tenantLock(tenantID int64) *sync.Mutex {
	e.corr.mu.Lock()
	defer e.corr.mu.Unlock()
	l := e.corr.locks[tenantID]
	if l == nil {
		l = &sync.Mutex{}
		e.corr.locks[tenantID] = l
	}
	return l
}

// targetAddr returns the IP literal a monitor checks, if its target is one.
// Host names are not resolved: correlation never sends network traffic.
func targetAddr(target string) netip.Addr {
	host := strings.TrimSpace(target)
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil {
			return netip.Addr{}
		}
		host = u.Hostname()
	} else if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}

func (e *Engine) topology(ctx context.Context, tenantID int64) (cachedTopology, error) {
	e.corr.mu.Lock()
	c, ok := e.corr.topology[tenantID]
	e.corr.mu.Unlock()
	if ok && e.Now().Sub(c.at) < topologyTTL {
		return c, nil
	}
	mons, err := e.Store.ListMonitors(ctx, tenantID)
	if err != nil {
		return c, err
	}
	devs, err := e.Store.SNMPDeviceTopologies(ctx, tenantID)
	if err != nil {
		return c, err
	}
	c = cachedTopology{at: e.Now()}
	for _, m := range mons {
		parents, _ := ParseDependsOn(m.Options["depends_on"])
		c.monitors = append(c.monitors, monitorInput{id: m.ID, name: m.Name, enabled: m.Enabled, addr: targetAddr(m.Target), parents: parents})
	}
	for _, d := range devs {
		in := deviceInput{id: d.ID, name: d.Name, addr: targetAddr(d.Address)}
		if d.Snapshot.Valid {
			var snap struct {
				CDP []struct {
					Name string `json:"device_id"`
				} `json:"cdp_neighbors"`
				LLDP []struct {
					Name string `json:"system_name"`
				} `json:"lldp_neighbors"`
			}
			if json.Unmarshal([]byte(d.Snapshot.String), &snap) == nil {
				for _, n := range snap.LLDP {
					in.neighbors = append(in.neighbors, normName(n.Name))
				}
				for _, n := range snap.CDP {
					in.neighbors = append(in.neighbors, normName(n.Name))
				}
			}
		}
		c.devices = append(c.devices, in)
	}
	e.corr.mu.Lock()
	e.corr.topology[tenantID] = c
	e.corr.mu.Unlock()
	return c, nil
}

func normName(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (e *Engine) monitorStatus(id int64, enabled bool) string {
	if !enabled {
		return StatusUnknown
	}
	e.mu.Lock()
	fr, seen := e.failRun[id]
	e.mu.Unlock()
	switch {
	case !seen:
		return StatusUnknown
	case fr >= 2:
		return StatusDown
	case fr == 1:
		return StatusSuspect
	}
	return StatusUp
}

// measured reports whether the engine has seen a check of the monitor since it started.
func (e *Engine) measured(id int64) bool {
	e.mu.Lock()
	_, seen := e.failRun[id]
	e.mu.Unlock()
	return seen
}

func deviceStatus(state string, failures int) string {
	switch state {
	case "available":
		return StatusUp
	case "poll_failed":
		if failures >= 2 {
			return StatusDown
		}
		return StatusSuspect
	}
	// pending, policy_denied, credential_error, inventory_limit: no evidence either way.
	return StatusUnknown
}

// CorrelationGraph builds a tenant's dependency graph with current statuses.
func (e *Engine) CorrelationGraph(ctx context.Context, tenantID int64) (*Graph, store.CorrelationSettings, error) {
	set, _ := e.CorrelationSettings(ctx, tenantID)
	g, err := e.graph(ctx, tenantID, set)
	return g, set, err
}

func (e *Engine) graph(ctx context.Context, tenantID int64, set store.CorrelationSettings) (*Graph, error) {
	topo, err := e.topology(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	states, err := e.Store.SNMPDeviceStates(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	stateOf := make(map[int64]store.SNMPDeviceState, len(states))
	for _, s := range states {
		stateOf[s.ID] = s
	}
	g := NewGraph()
	for _, m := range topo.monitors {
		g.AddNode(GraphNode{Key: MonitorKey(m.id), Kind: "monitor", ID: m.id, Name: m.name, Status: e.monitorStatus(m.id, m.enabled), awaiting: m.enabled && !e.measured(m.id)})
	}
	for _, d := range topo.devices {
		s := stateOf[d.id]
		g.AddNode(GraphNode{Key: DeviceKey(d.id), Kind: "snmp_device", ID: d.id, Name: d.name, Status: deviceStatus(s.State, s.Failures)})
	}
	for _, m := range topo.monitors {
		for _, p := range m.parents {
			g.AddEdge(MonitorKey(m.id), MonitorKey(p), EdgeExplicit)
		}
	}
	if set.UseTopology {
		byName := map[string][]int64{}
		for _, d := range topo.devices {
			if n := normName(d.name); n != "" {
				byName[n] = append(byName[n], d.id)
			}
		}
		seen := map[[2]string]bool{}
		var links [][2]string
		for _, d := range topo.devices {
			for _, nb := range d.neighbors {
				ids := byName[nb]
				// A name shared by several enrolled devices is ambiguous and links nothing.
				if nb == "" || len(ids) != 1 || ids[0] == d.id {
					continue
				}
				a, b := DeviceKey(d.id), DeviceKey(ids[0])
				if b < a {
					a, b = b, a
				}
				if !seen[[2]string{a, b}] {
					seen[[2]string{a, b}] = true
					links = append(links, [2]string{a, b})
				}
			}
		}
		sort.Slice(links, func(i, j int) bool {
			if links[i][0] != links[j][0] {
				return links[i][0] < links[j][0]
			}
			return links[i][1] < links[j][1]
		})
		anchors := make([]string, 0, len(set.Anchors))
		for _, a := range set.Anchors {
			anchors = append(anchors, DeviceKey(a))
		}
		g.orientLinks(links, anchors)
	}
	// A monitor on an enrolled device's address depends on that device. A device
	// with no status and nothing upstream would only hide the monitor's other
	// parents, so it is not linked.
	for _, m := range topo.monitors {
		if !m.addr.IsValid() {
			continue
		}
		for _, d := range topo.devices {
			if d.addr == m.addr {
				n := g.Node(DeviceKey(d.id))
				if n != nil && (n.Status != StatusUnknown || len(n.Parents) > 0) {
					g.AddEdge(MonitorKey(m.id), n.Key, EdgeAssociation)
				}
			}
		}
	}
	return g, nil
}

func (m subject) key() string {
	switch {
	case m.MonitorID != nil:
		return MonitorKey(*m.MonitorID)
	case m.DeviceID != nil:
		return DeviceKey(*m.DeviceID)
	}
	return ""
}

// IncidentNode returns the graph key of the monitor or device an incident is about.
func IncidentNode(x *store.Incident) string {
	switch {
	case x.MonitorID != nil:
		return MonitorKey(*x.MonitorID)
	case x.DeviceID != nil:
		return DeviceKey(*x.DeviceID)
	}
	return ""
}

func nodeName(g *Graph, key string) string {
	if n := g.Node(key); n != nil {
		return n.Name
	}
	return key
}

func (e *Engine) windowMs(set store.CorrelationSettings) int64 {
	return int64(set.WindowS) * 1000
}

func (e *Engine) fireCorrelated(ctx context.Context, r store.Rule, m subject, v float64, fp string, st *ruleState, set store.CorrelationSettings, key string) {
	inc := e.newIncident(r, m, v, fp)
	// An incident already open for this rule and node only takes the new value.
	if _, err := e.Store.OpenIncidentByFingerprint(ctx, m.TenantID, fp); err == nil {
		_, _, _ = e.Store.OpenIncident(ctx, inc)
		return
	}
	lock := e.tenantLock(m.TenantID)
	lock.Lock()
	defer lock.Unlock()
	g, err := e.graph(ctx, m.TenantID, set)
	if err != nil {
		g = NewGraph()
	}
	uncovered := false
	if a := g.Analyzer(false).Analyze(key); a.Blocked {
		root, found := e.rootIncident(ctx, m.TenantID, g, a.Roots, r.Severity, r.ChannelIDs)
		switch {
		case root != nil:
			e.openChild(ctx, r, m, inc, root, g)
			return
		case !found:
			e.openHeld(ctx, r, m, inc, g, a.Roots[0], set)
			return
		}
		// The upstream's incident has a lower severity or notifies other
		// channels: this alert is notified on its own so it reaches its own.
		uncovered = true
	}
	// The upstream may be failing but not yet confirmed down: hold the alert
	// rather than notify for what is probably part of the same outage.
	if a := g.Analyzer(true).Analyze(key); a.Blocked && !uncovered {
		e.openHeld(ctx, r, m, inc, g, a.Roots[0], set)
		return
	}
	inc, isNew, err := e.Store.OpenIncident(ctx, inc)
	if err != nil || !isNew {
		return
	}
	e.opened(ctx, r, m, inc)
	e.adopt(ctx, m.TenantID, inc, key, g, set)
	e.supersedeInferred(ctx, m.TenantID, inc, key)
	children, _ := e.Store.ActiveChildren(ctx, m.TenantID, inc.ID)
	if len(children) > 0 {
		// The cooldown is about this rule's own repeats; alerts of other
		// nodes that this incident now carries were never notified.
		st = nil
	}
	if !e.notifyOpened(ctx, r, m, inc, st, children) {
		// Skipped by the cooldown: remember it, so that an alert correlated
		// to this incident later makes it notify instead of going unheard.
		if e.Store.SetIncidentSilent(ctx, m.TenantID, inc.ID, true) == nil {
			inc.Silent = true
		}
	}
}

// severityRank orders severities from the most urgent; unknown ones come last.
func severityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return len(Severities)
}

// rootChannels returns the channels a root incident notifies: its rule's, or
// its own for an inferred root.
func (e *Engine) rootChannels(ctx context.Context, tenantID int64, root *store.Incident) []int64 {
	if root.RuleID == nil {
		return root.ChannelIDs
	}
	if r, err := e.Store.GetRule(ctx, tenantID, *root.RuleID); err == nil {
		return r.ChannelIDs
	}
	return nil
}

// incidentAudience returns the severity and channels an incident would be
// notified with on its own.
func (e *Engine) incidentAudience(ctx context.Context, tenantID int64, x *store.Incident) (string, []int64) {
	if x.RuleID != nil {
		if r, err := e.Store.GetRule(ctx, tenantID, *x.RuleID); err == nil {
			return x.Severity, r.ChannelIDs
		}
	}
	return x.Severity, x.ChannelIDs
}

// covers reports whether an alert of severity sev for channels can be folded
// into root without anyone missing it: root is at least as severe and its
// notification reaches every one of those channels.
func covers(rootSev string, rootCh []int64, sev string, channels []int64) bool {
	if severityRank(rootSev) > severityRank(sev) {
		return false
	}
	for _, c := range channels {
		if !slices.Contains(rootCh, c) {
			return false
		}
	}
	return true
}

// rootIncident finds an unresolved incident that can act as the root, for an
// alert of severity sev notifying channels, of any of roots, nearest root
// first. found reports whether some incident exists for those roots even
// when none of them covers the alert.
func (e *Engine) rootIncident(ctx context.Context, tenantID int64, g *Graph, roots []string, sev string, channels []int64) (root *store.Incident, found bool) {
	for _, k := range roots {
		n := g.Node(k)
		if n == nil {
			continue
		}
		var list []store.Incident
		if n.Kind == "monitor" {
			list, _ = e.Store.NodeRootCandidates(ctx, tenantID, &n.ID, nil)
		} else {
			list, _ = e.Store.NodeRootCandidates(ctx, tenantID, nil, &n.ID)
		}
		for i := range list {
			found = true
			if covers(list[i].Severity, e.rootChannels(ctx, tenantID, &list[i]), sev, channels) {
				return &list[i], true
			}
		}
	}
	return nil, found
}

// announceRoot sends the opening notification of a root that has not been
// notified yet (its rule's cooldown skipped it) once an alert is correlated to
// it, listing its correlated alerts, so they are not hidden behind silence.
func (e *Engine) announceRoot(ctx context.Context, tenantID int64, root *store.Incident) {
	if !root.Silent || root.Correlation == store.CorrelationChild || root.Correlation == store.CorrelationPending {
		return
	}
	if e.Store.SetIncidentSilent(ctx, tenantID, root.ID, false) != nil {
		return
	}
	root.Silent = false
	children, _ := e.Store.ActiveChildren(ctx, tenantID, root.ID)
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: root.TenantID, IncidentID: root.ID, Kind: "notified", Actor: "system",
		Message: "Notified despite the cooldown: alerts are correlated to this incident and would otherwise go unheard."})
	e.send(ctx, tenantID, e.rootChannels(ctx, tenantID, root), root.ID, withChildren(notify.Message{Event: "incident.opened", Title: root.Title, Severity: root.Severity,
		Status: root.Status, Body: "Alerts are correlated to this incident; its rule's cooldown had skipped its first notification.", Incident: root.ID, At: e.Now(), Demo: e.Demo}, children))
}

// releaseUncovered notifies on their own the children of root that it does
// not cover, after children were moved to it from another root.
func (e *Engine) releaseUncovered(ctx context.Context, tenantID int64, root *store.Incident) {
	children, err := e.Store.ActiveChildren(ctx, tenantID, root.ID)
	if err != nil {
		return
	}
	rootCh := e.rootChannels(ctx, tenantID, root)
	for i := range children {
		sev, ch := e.incidentAudience(ctx, tenantID, &children[i])
		if !covers(root.Severity, rootCh, sev, ch) {
			e.release(ctx, tenantID, &children[i], fmt.Sprintf("root cause incident #%d has a lower severity or notifies other channels", root.ID))
		}
	}
}

func rootCause(g *Graph, root *store.Incident) string {
	return fmt.Sprintf("Upstream %s is down (incident #%d: %s)", nodeName(g, IncidentNode(root)), root.ID, root.Title)
}

func (e *Engine) openChild(ctx context.Context, r store.Rule, m subject, inc, root *store.Incident, g *Graph) {
	rootID := root.ID
	inc.Correlation, inc.RootIncidentID, inc.RootNode, inc.RootCause, inc.Silent = store.CorrelationChild, &rootID, IncidentNode(root), rootCause(g, root), true
	inc, isNew, err := e.Store.OpenIncident(ctx, inc)
	if err != nil || !isNew {
		return
	}
	_ = e.Store.MarkCorrelationRoot(ctx, m.TenantID, root.ID)
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "correlated", Actor: "system",
		Message: "Rule " + r.Name + " fired: " + inc.Title + " · " + m.Description + ". " + inc.RootCause + "; attached to it without a notification."})
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: root.TenantID, IncidentID: root.ID, Kind: "correlated_child", Actor: "system",
		Message: fmt.Sprintf("Correlated alert #%d on %s: %s", inc.ID, m.Name, inc.Title)})
	e.publish(m.TenantID, "incident.correlated", inc)
	e.announceRoot(ctx, m.TenantID, root)
}

func (e *Engine) openHeld(ctx context.Context, r store.Rule, m subject, inc *store.Incident, g *Graph, rootKey string, set store.CorrelationSettings) {
	status := StatusDown
	if n := g.Node(rootKey); n != nil {
		status = n.Status
	}
	inc.Correlation, inc.RootNode, inc.Silent = store.CorrelationPending, rootKey, true
	inc.RootCause = fmt.Sprintf("Upstream %s is %s", nodeName(g, rootKey), status)
	inc.HoldUntil = e.Now().UnixMilli() + e.windowMs(set)
	inc, isNew, err := e.Store.OpenIncident(ctx, inc)
	if err != nil || !isNew {
		return
	}
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "held", Actor: "system",
		Message: fmt.Sprintf("Rule %s fired: %s · %s. %s; notification held for up to %ds while the outage is correlated.", r.Name, inc.Title, m.Description, inc.RootCause, set.WindowS)})
	e.publish(m.TenantID, "incident.correlated", inc)
}

// adopt attaches to root every held incident, and every standalone incident
// opened within the correlation window, whose alerts root explains.
func (e *Engine) adopt(ctx context.Context, tenantID int64, root *store.Incident, rootKey string, g *Graph, set store.CorrelationSettings) {
	cands, err := e.Store.CorrelationCandidates(ctx, tenantID, e.Now().UnixMilli()-e.windowMs(set), sweepBatch)
	if err != nil {
		return
	}
	an := g.Analyzer(false)
	rootCh := e.rootChannels(ctx, tenantID, root)
	adopted := 0
	for i := range cands {
		c := &cands[i]
		key := IncidentNode(c)
		if c.ID == root.ID || key == "" || key == rootKey {
			continue
		}
		if a := an.Analyze(key); !a.Blocked || !contains(a.Roots, rootKey) {
			continue
		}
		// An alert root does not cover stays as it is: held ones are then
		// released when their window ends.
		if sev, ch := e.incidentAudience(ctx, tenantID, c); !covers(root.Severity, rootCh, sev, ch) {
			continue
		}
		if e.attach(ctx, tenantID, c, root, g) {
			adopted++
		}
	}
	if adopted > 0 {
		_ = e.Store.MarkCorrelationRoot(ctx, tenantID, root.ID)
	}
}

// attach makes c a correlated child of root. A root that is attached brings its children along.
func (e *Engine) attach(ctx context.Context, tenantID int64, c, root *store.Incident, g *Graph) bool {
	rootID := root.ID
	cause := rootCause(g, root)
	if err := e.Store.SetIncidentCorrelation(ctx, tenantID, c.ID, store.CorrelationUpdate{Correlation: store.CorrelationChild, RootIncidentID: &rootID,
		RootNode: IncidentNode(root), RootCause: cause, Silent: c.Silent}); err != nil {
		return false
	}
	if c.Correlation == store.CorrelationRoot {
		if n, err := e.Store.MoveCorrelatedChildren(ctx, tenantID, c.ID, root.ID); err == nil && n > 0 {
			e.releaseUncovered(ctx, tenantID, root)
		}
	}
	_ = e.Store.MarkCorrelationRoot(ctx, tenantID, root.ID)
	msg := cause + "; attached to it."
	if !c.Silent {
		msg += " This alert had already been notified on its own."
	}
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: c.TenantID, IncidentID: c.ID, Kind: "correlated", Actor: "system", Message: msg})
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: root.TenantID, IncidentID: root.ID, Kind: "correlated_child", Actor: "system", Message: fmt.Sprintf("Correlated alert #%d: %s", c.ID, c.Title)})
	c.Correlation, c.RootIncidentID, c.RootCause, c.HoldUntil = store.CorrelationChild, &rootID, cause, 0
	e.publish(tenantID, "incident.correlated", c)
	e.announceRoot(ctx, tenantID, root)
	return true
}

// supersedeInferred hands the children of an inferred root to the rule
// incident that has now opened for the same node, and closes the inferred one.
func (e *Engine) supersedeInferred(ctx context.Context, tenantID int64, inc *store.Incident, key string) {
	old, err := e.Store.OpenIncidentByFingerprint(ctx, tenantID, store.InferredRootPrefix+key)
	if err != nil || old.ID == inc.ID {
		return
	}
	if n, err := e.Store.MoveCorrelatedChildren(ctx, tenantID, old.ID, inc.ID); err == nil && n > 0 {
		_ = e.Store.MarkCorrelationRoot(ctx, tenantID, inc.ID)
		e.releaseUncovered(ctx, tenantID, inc)
	}
	if e.Store.ResolveIncident(ctx, tenantID, old.ID) == nil {
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: old.TenantID, IncidentID: old.ID, Kind: "superseded", Actor: "system", Message: fmt.Sprintf("Replaced by rule incident #%d for the same node; its correlated alerts moved there.", inc.ID)})
		old.Status = store.IncidentResolved
		e.publish(tenantID, "incident.resolved", old)
		e.hook(tenantID, old.ID, "resolved", fmt.Sprintf("Replaced by rule incident #%d for the same node.", inc.ID))
	}
}

// RootResolved re-evaluates the children of a root that was resolved, by its
// rule or by a person. Each child still open is held for one correlation window
// and then joins another root, or is notified on its own if still failing.
func (e *Engine) RootResolved(ctx context.Context, tenantID, rootID int64) {
	lock := e.tenantLock(tenantID)
	lock.Lock()
	defer lock.Unlock()
	e.rootResolved(ctx, tenantID, rootID)
}

func (e *Engine) rootResolved(ctx context.Context, tenantID, rootID int64) {
	set, _ := e.CorrelationSettings(ctx, tenantID)
	children, err := e.Store.ActiveChildren(ctx, tenantID, rootID)
	if err != nil {
		return
	}
	for i := range children {
		e.reevaluate(ctx, tenantID, &children[i], fmt.Sprintf("Root cause incident #%d resolved; re-checking this alert", rootID), set)
	}
}

// reevaluate holds a correlated child for one window; the sweep then attaches
// it to a root again or notifies it on its own.
func (e *Engine) reevaluate(ctx context.Context, tenantID int64, c *store.Incident, cause string, set store.CorrelationSettings) bool {
	hold := e.Now().UnixMilli() + e.windowMs(set)
	if err := e.Store.SetIncidentCorrelation(ctx, tenantID, c.ID, store.CorrelationUpdate{Correlation: store.CorrelationPending, RootIncidentID: c.RootIncidentID,
		RootNode: c.RootNode, RootCause: cause, HoldUntil: hold, Silent: c.Silent}); err != nil {
		return false
	}
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: c.TenantID, IncidentID: c.ID, Kind: "reevaluating", Actor: "system",
		Message: fmt.Sprintf("%s. If it is still failing after %ds it is notified on its own.", cause, set.WindowS)})
	return true
}

// RunCorrelation re-checks held alerts and inferred roots until ctx ends.
func (e *Engine) RunCorrelation(ctx context.Context) {
	t := time.NewTicker(CorrelationSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.SweepCorrelation(ctx)
		}
	}
}

// SweepCorrelation settles held alerts whose window ended, closes inferred
// root incidents whose node answers again, and re-checks correlated children
// whose root no longer explains them.
func (e *Engine) SweepCorrelation(ctx context.Context) {
	e.markStarted()
	now := e.Now().UnixMilli()
	due, err := e.Store.DueHeldIncidents(ctx, now, sweepBatch)
	if err == nil {
		for tenantID, list := range byTenant(due) {
			e.settleHeld(ctx, tenantID, list, now)
		}
	}
	pages(ctx, e.Store.ActiveInferredRoots, func(list []store.Incident) {
		for tenantID, l := range byTenant(list) {
			e.checkInferred(ctx, tenantID, l)
		}
	})
	pages(ctx, e.Store.OrphanedChildren, func(list []store.Incident) {
		for tenantID, l := range byTenant(list) {
			e.recheckOrphans(ctx, tenantID, l)
		}
	})
	seen := map[int64]bool{}
	complete := pages(ctx, e.Store.ActiveRuleRoots, func(list []store.Incident) {
		for _, x := range list {
			seen[x.ID] = true
		}
		for tenantID, l := range byTenant(list) {
			e.checkRuleRoots(ctx, tenantID, l)
		}
	})
	if complete {
		e.corr.mu.Lock()
		for id := range e.corr.rootUp {
			if !seen[id] {
				delete(e.corr.rootUp, id)
			}
		}
		e.corr.mu.Unlock()
	}
}

// pages walks a cross-tenant list in id order, at most sweepPages batches. It
// reports whether it reached the end.
func pages(ctx context.Context, list func(context.Context, int64, int) ([]store.Incident, error), each func([]store.Incident)) bool {
	var after int64
	for range sweepPages {
		batch, err := list(ctx, after, sweepBatch)
		if err != nil {
			return false
		}
		if len(batch) > 0 {
			each(batch)
			after = batch[len(batch)-1].ID
		}
		if len(batch) < sweepBatch {
			return true
		}
	}
	return false
}

// recheckOrphans re-checks children whose root resolved without re-checking
// them, which happens when the root resolves while a child is attached to it.
func (e *Engine) recheckOrphans(ctx context.Context, tenantID int64, list []store.Incident) {
	lock := e.tenantLock(tenantID)
	lock.Lock()
	defer lock.Unlock()
	set, _ := e.CorrelationSettings(ctx, tenantID)
	for _, x := range list {
		cur, err := e.Store.GetIncident(ctx, tenantID, x.ID)
		if err != nil || cur.Status == store.IncidentResolved || cur.Correlation != store.CorrelationChild {
			continue
		}
		cause := "Root cause incident is gone; re-checking this alert"
		if cur.RootIncidentID != nil {
			root, err := e.Store.GetIncident(ctx, tenantID, *cur.RootIncidentID)
			if err == nil && root.Status != store.IncidentResolved {
				continue
			}
			cause = fmt.Sprintf("Root cause incident #%d resolved; re-checking this alert", *cur.RootIncidentID)
		}
		e.reevaluate(ctx, tenantID, cur, cause, set)
	}
}

// checkRuleRoots re-checks the children of rule root incidents whose node has
// answered for a whole window while the incident stays open, for instance
// because another metric of the same rule keeps it firing. Without this the
// children would stay hidden for as long as that rule fires.
func (e *Engine) checkRuleRoots(ctx context.Context, tenantID int64, list []store.Incident) {
	lock := e.tenantLock(tenantID)
	lock.Lock()
	defer lock.Unlock()
	set, _ := e.CorrelationSettings(ctx, tenantID)
	g, err := e.graph(ctx, tenantID, set)
	if err != nil {
		return
	}
	now := e.Now()
	window := time.Duration(set.WindowS) * time.Second
	for _, x := range list {
		n := g.Node(IncidentNode(&x))
		// A node that answers, or no longer explains anything (a disabled
		// monitor, a device that can't be polled), counts the same: alerts
		// behind it are not suppressed any more. A monitor not checked since
		// a restart is not known either way yet.
		explains := n != nil && (n.Status == StatusDown || n.Status == StatusSuspect || n.awaiting)
		e.corr.mu.Lock()
		since, ok := e.corr.rootUp[x.ID]
		switch {
		case explains:
			delete(e.corr.rootUp, x.ID)
		case !ok:
			e.corr.rootUp[x.ID] = now
		}
		e.corr.mu.Unlock()
		if explains || !ok || now.Sub(since) < window {
			continue
		}
		children, err := e.Store.ActiveChildren(ctx, tenantID, x.ID)
		if err != nil || len(children) == 0 {
			continue
		}
		name, state := nodeName(g, IncidentNode(&x)), "answers again"
		if n != nil && n.Status != StatusUp {
			state = "is " + n.Status + " and no longer explains its alerts"
		}
		moved := 0
		for i := range children {
			if e.reevaluate(ctx, tenantID, &children[i], fmt.Sprintf("Upstream %s %s while root cause incident #%d stays open; re-checking this alert", name, state, x.ID), set) {
				moved++
			}
		}
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: x.TenantID, IncidentID: x.ID, Kind: "reevaluating", Actor: "system",
			Message: fmt.Sprintf("%s %s; %d correlated alerts are re-checked and notified on their own if still failing.", name, state, moved)})
		e.corr.mu.Lock()
		delete(e.corr.rootUp, x.ID)
		e.corr.mu.Unlock()
	}
}

func byTenant(list []store.Incident) map[int64][]store.Incident {
	out := map[int64][]store.Incident{}
	for _, x := range list {
		out[x.TenantID] = append(out[x.TenantID], x)
	}
	return out
}

func (e *Engine) settleHeld(ctx context.Context, tenantID int64, list []store.Incident, now int64) {
	lock := e.tenantLock(tenantID)
	lock.Lock()
	defer lock.Unlock()
	set, _ := e.CorrelationSettings(ctx, tenantID)
	if set.Enabled && e.warmingUp(set) {
		return
	}
	g, gerr := e.graph(ctx, tenantID, set)
	for _, x := range list {
		// Every change below is scoped to the incident's own tenant.
		cur, err := e.Store.GetIncident(ctx, tenantID, x.ID)
		if err != nil || cur.Status == store.IncidentResolved || cur.Correlation != store.CorrelationPending || cur.HoldUntil > now {
			continue
		}
		key := IncidentNode(cur)
		// A node in a maintenance window notifies nothing, so neither does
		// the alert held on it: it waits for the window to end.
		if e.holdForMaintenance(ctx, tenantID, g, cur, key, set) {
			continue
		}
		if !set.Enabled || key == "" || gerr != nil {
			e.release(ctx, tenantID, cur, "correlation is off or the node no longer exists")
			continue
		}
		a := g.Analyzer(false).Analyze(key)
		if !a.Blocked {
			e.release(ctx, tenantID, cur, "its upstream is reachable")
			continue
		}
		sev, ch := e.incidentAudience(ctx, tenantID, cur)
		root, found := e.rootIncident(ctx, tenantID, g, a.Roots, sev, ch)
		if root != nil {
			e.attach(ctx, tenantID, cur, root, g)
			continue
		}
		if found {
			e.release(ctx, tenantID, cur, "its upstream's incident has a lower severity or notifies other channels")
			continue
		}
		// An upstream in maintenance opens no incident of its own, so no
		// inferred root is opened (and notified) for it either.
		if e.holdForMaintenance(ctx, tenantID, g, cur, a.Roots[0], set) {
			continue
		}
		e.openInferredRoot(ctx, tenantID, g, a.Roots[0], cur, set)
	}
}

// keyInMaintenance reports whether a graph node is covered by a maintenance
// window the way its own alerts are: a monitor by a window that lists it or
// covers the whole tenant, an SNMP device only by a whole-tenant window.
func (e *Engine) keyInMaintenance(ctx context.Context, tenantID int64, key string) bool {
	var monitorID int64
	if rest, ok := strings.CutPrefix(key, "m:"); ok {
		monitorID, _ = strconv.ParseInt(rest, 10, 64)
	} else if !strings.HasPrefix(key, "d:") {
		return false
	}
	in, _ := e.Store.InMaintenance(ctx, tenantID, monitorID, e.Now().UnixMilli())
	return in
}

// holdForMaintenance keeps x held for another window while node (its own or
// its upstream) is in a maintenance window. The timeline gets one line per
// maintenance, not one per window.
func (e *Engine) holdForMaintenance(ctx context.Context, tenantID int64, g *Graph, x *store.Incident, node string, set store.CorrelationSettings) bool {
	if node == "" || !e.keyInMaintenance(ctx, tenantID, node) {
		return false
	}
	name := node
	if g != nil {
		name = nodeName(g, node)
	}
	cause := name + " is in a maintenance window"
	if err := e.Store.SetIncidentCorrelation(ctx, tenantID, x.ID, store.CorrelationUpdate{Correlation: store.CorrelationPending, RootIncidentID: x.RootIncidentID,
		RootNode: x.RootNode, RootCause: cause, HoldUntil: e.Now().UnixMilli() + e.windowMs(set), Silent: x.Silent}); err != nil {
		return true
	}
	if x.RootCause != cause {
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: x.TenantID, IncidentID: x.ID, Kind: "held", Actor: "system",
			Message: cause + "; notification held until the maintenance window ends."})
	}
	return true
}

// release notifies a held alert on its own.
func (e *Engine) release(ctx context.Context, tenantID int64, x *store.Incident, why string) {
	if err := e.Store.SetIncidentCorrelation(ctx, tenantID, x.ID, store.CorrelationUpdate{Correlation: store.CorrelationReleased, RootIncidentID: x.RootIncidentID,
		RootNode: x.RootNode, RootCause: x.RootCause, Silent: false}); err != nil {
		return
	}
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: x.TenantID, IncidentID: x.ID, Kind: "released", Actor: "system",
		Message: "Still alerting after the correlation window and " + why + "; notified on its own."})
	x.Correlation, x.Silent, x.HoldUntil = store.CorrelationReleased, false, 0
	e.publish(tenantID, "incident.opened", x)
	e.hook(tenantID, x.ID, "opened", "")
	var channels []int64
	if x.RuleID != nil {
		if r, err := e.Store.GetRule(ctx, tenantID, *x.RuleID); err == nil {
			channels = r.ChannelIDs
		}
	}
	body := "Alert correlation held this alert, and it is still failing: " + why + "."
	if x.RootCause != "" {
		body += " Last correlation: " + x.RootCause + "."
	}
	e.send(ctx, tenantID, channels, x.ID, notify.Message{Event: "incident.opened", Title: x.Title, Severity: x.Severity, Status: x.Status, Body: body, Incident: x.ID, At: e.Now(), Demo: e.Demo})
}

// openInferredRoot opens an incident for an upstream node that is down while
// no rule incident exists for it, so the alerts behind it notify once, through
// it, instead of one by one.
func (e *Engine) openInferredRoot(ctx context.Context, tenantID int64, g *Graph, rootKey string, trigger *store.Incident, set store.CorrelationSettings) {
	n := g.Node(rootKey)
	if n == nil {
		e.release(ctx, tenantID, trigger, "its upstream no longer exists")
		return
	}
	var channels []int64
	if trigger.RuleID != nil {
		if r, err := e.Store.GetRule(ctx, tenantID, *trigger.RuleID); err == nil {
			channels = r.ChannelIDs
		}
	}
	inc := &store.Incident{TenantID: tenantID, Fingerprint: store.InferredRootPrefix + rootKey, Severity: trigger.Severity, Correlation: store.CorrelationRoot,
		Title:      fmt.Sprintf("%s is %s: root cause of correlated alerts", n.Name, n.Status),
		RootCause:  fmt.Sprintf("Inferred by alert correlation: %s is %s and alerts behind it are failing. No rule incident is open for %s.", n.Name, n.Status, n.Name),
		ChannelIDs: channels}
	id := n.ID
	if n.Kind == "monitor" {
		inc.MonitorID = &id
	} else {
		inc.DeviceID = &id
	}
	inc, isNew, err := e.Store.OpenIncident(ctx, inc)
	if err != nil {
		e.release(ctx, tenantID, trigger, "no root incident could be opened")
		return
	}
	if !isNew {
		if sev, ch := e.incidentAudience(ctx, tenantID, trigger); !covers(inc.Severity, inc.ChannelIDs, sev, ch) {
			e.release(ctx, tenantID, trigger, "its upstream's incident has a lower severity or notifies other channels")
			return
		}
		e.attach(ctx, tenantID, trigger, inc, g)
		return
	}
	_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "opened", Actor: "system", Message: inc.RootCause})
	e.publish(tenantID, "incident.opened", inc)
	e.hook(tenantID, inc.ID, "opened", "")
	e.adopt(ctx, tenantID, inc, rootKey, g, set)
	children, _ := e.Store.ActiveChildren(ctx, tenantID, inc.ID)
	e.send(ctx, tenantID, channels, inc.ID, withChildren(notify.Message{Event: "incident.opened", Title: inc.Title, Severity: inc.Severity, Status: store.IncidentOpen,
		Body: inc.RootCause, Incident: inc.ID, At: e.Now(), Demo: e.Demo}, children))
}

// checkInferred resolves inferred roots whose node is no longer failing.
func (e *Engine) checkInferred(ctx context.Context, tenantID int64, list []store.Incident) {
	lock := e.tenantLock(tenantID)
	lock.Lock()
	defer lock.Unlock()
	set, _ := e.CorrelationSettings(ctx, tenantID)
	if e.warmingUp(set) {
		return
	}
	g, err := e.graph(ctx, tenantID, set)
	if err != nil {
		return
	}
	for _, x := range list {
		n := g.Node(IncidentNode(&x))
		// A monitor not checked since a restart is not known to answer again:
		// its first check can come later than the warm-up window.
		if n != nil && (n.Status == StatusDown || n.Status == StatusSuspect || n.awaiting) {
			continue
		}
		cur, err := e.Store.GetIncident(ctx, tenantID, x.ID)
		if err != nil || cur.Status == store.IncidentResolved || e.Store.ResolveIncident(ctx, tenantID, cur.ID) != nil {
			continue
		}
		msg := "The node is no longer failing"
		if n != nil {
			msg = n.Name + " is " + n.Status + " again"
		}
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{TenantID: cur.TenantID, IncidentID: cur.ID, Kind: "resolved", Actor: "system", Message: msg})
		cur.Status = store.IncidentResolved
		e.publish(tenantID, "incident.resolved", cur)
		e.hook(tenantID, cur.ID, "resolved", msg)
		children, _ := e.Store.ActiveChildren(ctx, tenantID, cur.ID)
		title := strings.TrimSuffix(cur.Title, ": root cause of correlated alerts")
		if n != nil {
			title = n.Name + ": recovered"
		}
		e.send(ctx, tenantID, cur.ChannelIDs, cur.ID, withChildren(notify.Message{Event: "incident.resolved", Title: title, Severity: cur.Severity,
			Status: store.IncidentResolved, Body: msg, Incident: cur.ID, At: e.Now(), Demo: e.Demo}, children))
		e.rootResolved(ctx, tenantID, cur.ID)
	}
}

func withChildren(m notify.Message, children []store.Incident) notify.Message {
	if len(children) == 0 {
		return m
	}
	m.CorrelatedTotal = len(children)
	for i, c := range children {
		if i == notify.MaxCorrelatedListed {
			break
		}
		m.Correlated = append(m.Correlated, notify.CorrelatedAlert{Incident: c.ID, Title: c.Title})
	}
	return m
}
