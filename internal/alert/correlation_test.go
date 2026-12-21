package alert

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/snmp"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

type corrFixture struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	e     *Engine
	c     *capture
	clock time.Time
	mu    sync.Mutex
	gw    store.Monitor
}

func newCorr(t *testing.T) *corrFixture {
	st, e, c, gw := setup(t)
	f := &corrFixture{t: t, ctx: context.Background(), st: st, e: e, c: c, clock: time.Now(), gw: gw}
	e.Now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.clock }
	return f
}

func (f *corrFixture) advance(d time.Duration) {
	f.mu.Lock()
	f.clock = f.clock.Add(d)
	f.mu.Unlock()
}

func (f *corrFixture) monitor(tenant int64, name, target, dependsOn string) store.Monitor {
	f.t.Helper()
	m := store.Monitor{TenantID: tenant, Name: name, Kind: "icmp", Target: target, IntervalS: 1, TimeoutMS: 1000, Enabled: true, Options: map[string]string{}}
	if dependsOn != "" {
		m.Options["depends_on"] = dependsOn
	}
	if err := f.st.CreateMonitor(f.ctx, &m); err != nil {
		f.t.Fatal(err)
	}
	f.e.InvalidateCorrelation(tenant)
	return m
}

// rule watches one monitor (or all, with mon nil) for being down.
func (f *corrFixture) rule(tenant int64, mon *int64, forCount int) store.Rule {
	f.t.Helper()
	r := store.Rule{TenantID: tenant, Name: fmt.Sprintf("down %v", mon), MonitorID: mon, Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: forCount, Severity: "critical", ChannelIDs: []int64{1}, Enabled: true}
	if err := ValidRule(&r); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.CreateRule(f.ctx, &r); err != nil {
		f.t.Fatal(err)
	}
	f.e.InvalidateRules(tenant)
	return r
}

func (f *corrFixture) obs(lost bool, ms ...store.Monitor) {
	for _, m := range ms {
		f.e.Observe(f.ctx, Observation{Monitor: m, Window: win(lost)})
	}
}

func (f *corrFixture) incident(tenant int64, m store.Monitor) store.Incident {
	f.t.Helper()
	list, _ := f.st.ListIncidents(f.ctx, tenant, "all", 1000)
	var found []store.Incident
	for _, x := range list {
		if x.MonitorID != nil && *x.MonitorID == m.ID {
			found = append(found, x)
		}
	}
	if len(found) == 0 {
		f.t.Fatalf("no incident for %s", m.Name)
	}
	return found[0] // newest
}

func (f *corrFixture) msgs() int {
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	return len(f.c.msgs)
}

func ptr(v int64) *int64 { return &v }

func TestCorrelationChainChildrenAfterRoot(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	sw := f.monitor(tn, "switch", "192.0.2.10", itoa(f.gw.ID))
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(sw.ID))
	f.rule(tn, nil, 2)
	f.obs(true, f.gw, sw, srv)
	f.obs(true, f.gw, sw, srv)
	root := f.incident(tn, f.gw)
	if root.Correlation != store.CorrelationRoot || root.Silent {
		t.Fatalf("root: %+v", root)
	}
	for _, m := range []store.Monitor{sw, srv} {
		x := f.incident(tn, m)
		if x.Correlation != store.CorrelationChild || x.RootIncidentID == nil || *x.RootIncidentID != root.ID || x.RootNode != MonitorKey(f.gw.ID) || !x.Silent {
			t.Fatalf("%s not correlated to the gateway: %+v", m.Name, x)
		}
	}
	if f.msgs() != 1 {
		t.Fatalf("%d notifications for one outage", f.msgs())
	}
	ev, _ := f.st.IncidentEvents(f.ctx, tn, root.ID)
	n := 0
	for _, e := range ev {
		if e.Kind == "correlated_child" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("root timeline lists %d children", n)
	}
}

func TestCorrelationHeldChildrenJoinRootAndAreListed(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	sw := f.monitor(tn, "switch", "192.0.2.10", itoa(f.gw.ID))
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(sw.ID))
	f.rule(tn, &f.gw.ID, 3)
	f.rule(tn, &sw.ID, 1)
	f.rule(tn, &srv.ID, 1)
	f.obs(true, f.gw, sw, srv) // children fire while the gateway has failed once: held
	for _, m := range []store.Monitor{sw, srv} {
		if x := f.incident(tn, m); x.Correlation != store.CorrelationPending || x.HoldUntil == 0 {
			t.Fatalf("%s should be held: %+v", m.Name, x)
		}
	}
	if f.msgs() != 0 {
		t.Fatal("held alerts notified")
	}
	f.obs(true, f.gw, sw, srv)
	f.obs(true, f.gw, sw, srv) // gateway rule fires and adopts both
	root := f.incident(tn, f.gw)
	if f.msgs() != 1 {
		t.Fatalf("%d notifications", f.msgs())
	}
	m := f.c.msgs[0]
	if m.Incident != root.ID || m.CorrelatedTotal != 2 || len(m.Correlated) != 2 {
		t.Fatalf("root notification does not list its children: %+v", m)
	}
	for _, mon := range []store.Monitor{sw, srv} {
		if x := f.incident(tn, mon); x.Correlation != store.CorrelationChild || *x.RootIncidentID != root.ID {
			t.Fatalf("%s: %+v", mon.Name, x)
		}
	}
}

func TestCorrelationRootRecoveryReleasesChildStillDown(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	sw := f.monitor(tn, "switch", "192.0.2.10", itoa(f.gw.ID))
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	f.rule(tn, nil, 2)
	f.obs(true, f.gw, sw, srv)
	f.obs(true, f.gw, sw, srv)
	if f.msgs() != 1 {
		t.Fatalf("%d notifications", f.msgs())
	}
	// The gateway and the switch come back; the server stays down.
	f.obs(false, f.gw, sw)
	f.obs(true, srv)
	f.obs(false, f.gw, sw)
	f.obs(true, srv)
	if got := f.msgs(); got != 2 || f.c.msgs[1].Event != "incident.resolved" || f.c.msgs[1].CorrelatedTotal != 2 {
		t.Fatalf("root recovery notification: %d %+v", got, f.c.msgs[len(f.c.msgs)-1])
	}
	if x := f.incident(tn, sw); x.Status != store.IncidentResolved {
		t.Fatalf("switch should resolve: %+v", x)
	}
	x := f.incident(tn, srv)
	if x.Status == store.IncidentResolved || x.Correlation != store.CorrelationPending {
		t.Fatalf("server should be re-evaluated, not dropped: %+v", x)
	}
	f.e.SweepCorrelation(f.ctx) // window not over yet
	if f.msgs() != 2 {
		t.Fatal("released before the window ended")
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	x = f.incident(tn, srv)
	if x.Correlation != store.CorrelationReleased || x.Silent || f.msgs() != 3 || f.c.msgs[2].Event != "incident.opened" || f.c.msgs[2].Incident != x.ID {
		t.Fatalf("still-down child not opened on its own: %+v, %d messages", x, f.msgs())
	}
	f.obs(false, srv, srv)
	if f.msgs() != 4 || f.c.msgs[3].Event != "incident.resolved" {
		t.Fatal("released child recovery not notified")
	}
	// The switch, which never notified, resolved quietly.
	ev, _ := f.st.IncidentEvents(f.ctx, tn, f.incident(tn, sw).ID)
	if ev[len(ev)-1].Kind != "resolved" {
		t.Fatal("switch timeline")
	}
}

func TestCorrelationDiamondAndMultipleParents(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	left := f.monitor(tn, "uplink-a", "192.0.2.11", itoa(f.gw.ID))
	right := f.monitor(tn, "uplink-b", "192.0.2.12", itoa(f.gw.ID))
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(left.ID)+","+itoa(right.ID))
	f.rule(tn, nil, 2)
	// Only one uplink fails: the server keeps a path, so its alert is its own.
	f.obs(false, f.gw, right)
	f.obs(true, left, srv)
	f.obs(false, f.gw, right)
	f.obs(true, left, srv)
	x := f.incident(tn, srv)
	if x.Correlation != store.CorrelationNone || x.Silent {
		t.Fatalf("server has a working parent and must alert: %+v", x)
	}
	if f.msgs() != 2 {
		t.Fatalf("%d notifications", f.msgs())
	}
	// Now the gateway, on every path, goes down too: a new outage of the
	// second uplink is correlated to the gateway.
	f.obs(true, f.gw, right)
	f.obs(true, f.gw, right)
	if y := f.incident(tn, right); y.Correlation != store.CorrelationChild {
		t.Fatalf("uplink behind the gateway: %+v", y)
	}
	// The server's alert, opened within the window, was adopted by the gateway.
	if y := f.incident(tn, srv); y.Correlation != store.CorrelationChild || y.Silent {
		t.Fatalf("server should join the gateway, keeping that it was notified: %+v", y)
	}
	if f.msgs() != 3 {
		t.Fatalf("%d notifications", f.msgs())
	}
}

func TestCorrelationCycleDoesNotSwallowAlerts(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	a := f.monitor(tn, "a", "192.0.2.31", "")
	b := f.monitor(tn, "b", "192.0.2.32", itoa(a.ID))
	a.Options["depends_on"] = itoa(b.ID)
	if err := f.st.UpdateMonitor(f.ctx, &a); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateCorrelation(tn)
	f.rule(tn, nil, 2)
	f.obs(true, a, b)
	f.obs(true, a, b)
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	for _, m := range []store.Monitor{a, b} {
		if x := f.incident(tn, m); x.Silent || x.Correlation == store.CorrelationChild {
			t.Fatalf("%s swallowed by a cycle: %+v", m.Name, x)
		}
	}
	if f.msgs() != 2 {
		t.Fatalf("%d notifications", f.msgs())
	}
}

func TestCorrelationNoNotificationStorm(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	var children []store.Monitor
	for i := 0; i < 40; i++ {
		children = append(children, f.monitor(tn, fmt.Sprintf("host-%02d", i), fmt.Sprintf("192.0.2.%d", 100+i), itoa(f.gw.ID)))
	}
	f.rule(tn, &f.gw.ID, 3)
	for _, c := range children {
		f.rule(tn, &c.ID, 1)
	}
	for round := 0; round < 4; round++ {
		f.obs(true, f.gw)
		f.obs(true, children...)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if f.msgs() != 1 {
		t.Fatalf("%d notifications for one gateway outage", f.msgs())
	}
	m := f.c.msgs[0]
	if m.CorrelatedTotal != 40 || len(m.Correlated) != 40 {
		t.Fatalf("root lists %d of %d children", len(m.Correlated), m.CorrelatedTotal)
	}
	list, _ := f.st.ListIncidents(f.ctx, tn, "active", 1000)
	silent := 0
	for _, x := range list {
		if x.Silent {
			silent++
		}
	}
	if len(list) != 41 || silent != 40 {
		t.Fatalf("%d incidents, %d silent", len(list), silent)
	}
	if d, _ := f.st.ListDeliveries(f.ctx, tn, 100); len(d) != 0 {
		t.Fatalf("rate-limited or dropped deliveries recorded: %d", len(d))
	}
}

func TestCorrelationInferredRootWithoutRule(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	a := f.monitor(tn, "a", "192.0.2.41", itoa(f.gw.ID))
	b := f.monitor(tn, "b", "192.0.2.42", itoa(f.gw.ID))
	f.rule(tn, &a.ID, 1)
	f.rule(tn, &b.ID, 1)
	f.obs(true, f.gw, a, b)
	f.obs(true, f.gw, a, b) // no rule watches the gateway
	if f.msgs() != 0 {
		t.Fatal("notified before the window ended")
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	root := f.incident(tn, f.gw)
	if root.RuleID != nil || root.Correlation != store.CorrelationRoot || root.Fingerprint != store.InferredRootPrefix+MonitorKey(f.gw.ID) {
		t.Fatalf("inferred root: %+v", root)
	}
	if f.msgs() != 1 || f.c.msgs[0].CorrelatedTotal != 2 {
		t.Fatalf("%d notifications", f.msgs())
	}
	// The gateway answers again: the inferred root resolves and notifies once.
	f.obs(false, f.gw)
	f.e.SweepCorrelation(f.ctx)
	if x, _ := f.st.GetIncident(f.ctx, tn, root.ID); x.Status != store.IncidentResolved || f.msgs() != 2 {
		t.Fatalf("inferred root not resolved: %+v %d", x, f.msgs())
	}
	// A rule incident for a node replaces its inferred root.
	f.obs(true, f.gw, f.gw)
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	inferred := f.incident(tn, f.gw)
	if inferred.Fingerprint != store.InferredRootPrefix+MonitorKey(f.gw.ID) || inferred.Status == store.IncidentResolved {
		t.Fatalf("second inferred root: %+v", inferred)
	}
	f.rule(tn, &f.gw.ID, 1)
	f.obs(true, f.gw)
	real := f.incident(tn, f.gw)
	if real.RuleID == nil || real.Correlation != store.CorrelationRoot {
		t.Fatalf("rule incident should take over: %+v", real)
	}
	if x, _ := f.st.GetIncident(f.ctx, tn, inferred.ID); x.Status != store.IncidentResolved {
		t.Fatal("inferred root not superseded")
	}
	if kids, _ := f.st.ActiveChildren(f.ctx, tn, real.ID); len(kids) != 2 {
		t.Fatalf("children not moved: %d", len(kids))
	}
}

func TestCorrelationTenantIsolation(t *testing.T) {
	f := newCorr(t)
	t1 := f.gw.TenantID
	other, _ := f.st.CreateTenant(f.ctx, "Other", "other")
	t2 := other.ID
	f.rule(t1, nil, 2)
	f.rule(t2, nil, 2)
	// A forged dependency on another tenant's monitor creates no edge.
	victim := f.monitor(t2, "edge", "192.0.2.50", itoa(f.gw.ID))
	f.obs(true, f.gw, victim)
	f.obs(true, f.gw, victim)
	x := f.incident(t2, victim)
	if x.Correlation != store.CorrelationNone || x.RootIncidentID != nil || x.Silent {
		t.Fatalf("tenant 2 alert correlated across tenants: %+v", x)
	}
	if f.msgs() != 2 {
		t.Fatalf("%d notifications", f.msgs())
	}
	g, _, err := f.e.CorrelationGraph(f.ctx, t2)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes()) != 1 || len(g.Edges()) != 0 {
		t.Fatalf("tenant 2 graph sees other nodes: %+v %+v", g.Nodes(), g.Edges())
	}
	// A root incident id of another tenant is refused by the database.
	err = f.st.SetIncidentCorrelation(f.ctx, t2, x.ID, store.CorrelationUpdate{Correlation: store.CorrelationChild, RootIncidentID: ptr(f.incident(t1, f.gw).ID)})
	if err == nil {
		t.Fatal("cross-tenant root accepted")
	}
	// Settings are per tenant.
	s := store.CorrelationSettings{TenantID: t2, Enabled: false, WindowS: 30}
	if err := f.st.SaveCorrelationSettings(f.ctx, &s); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateCorrelation(t2)
	if s1, _ := f.e.CorrelationSettings(f.ctx, t1); !s1.Enabled || s1.WindowS != 120 {
		t.Fatalf("tenant 1 settings changed: %+v", s1)
	}
}

func insertDevice(t *testing.T, st *store.Store, tenant int64, name, addr, state string, failures int, snapshot string) int64 {
	t.Helper()
	var snap any
	if snapshot != "" {
		snap = snapshot
	}
	res, err := st.DB.Exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed,state,failures,snapshot) VALUES (?,?,?,161,60,5,1,'bulk','2c','',?,?,?)`,
		tenant, name, addr, state, failures, snap)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestCorrelationTopologyAndAssociation(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	core := insertDevice(t, f.st, tn, "core-1", "192.0.2.1", "poll_failed", 3, `{"interfaces":[]}`)
	access := insertDevice(t, f.st, tn, "access-7", "192.0.2.70", "poll_failed", 3, `{"interfaces":[],"lldp_neighbors":[{"local_port":1,"chassis_type":4,"chassis_id_hex":"00","port_type":5,"port_id_hex":"00","system_name":"CORE-1"}]}`)
	srv := f.monitor(tn, "file server", "192.0.2.70", "")
	f.rule(tn, &srv.ID, 1)
	pollRule := store.Rule{TenantID: tn, Name: "poll", Metric: "snmp_poll_failed", Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{1}, Enabled: true}
	if err := f.st.CreateRule(f.ctx, &pollRule); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateRules(tn)

	// Without anchors the LLDP link has no direction: the monitor depends on its own device only.
	g, _, _ := f.e.CorrelationGraph(f.ctx, tn)
	if n := g.Node(MonitorKey(srv.ID)); n == nil || len(n.Parents) != 1 || n.Parents[0] != DeviceKey(access) {
		t.Fatalf("association: %+v", n)
	}
	if len(g.Links()) != 1 {
		t.Fatalf("unoriented link: %+v", g.Links())
	}

	s := store.CorrelationSettings{TenantID: tn, Enabled: true, WindowS: 60, UseTopology: true, Anchors: []int64{core}}
	if err := f.st.SaveCorrelationSettings(f.ctx, &s); err != nil {
		t.Fatal(err)
	}
	f.e.InvalidateCorrelation(tn)
	g, _, _ = f.e.CorrelationGraph(f.ctx, tn)
	if n := g.Node(DeviceKey(access)); len(n.Parents) != 1 || n.Parents[0] != DeviceKey(core) {
		t.Fatalf("topology orientation: %+v", n)
	}
	// The core device's own alert is the root; the access switch and the server behind it are children.
	f.e.ObserveSNMP(f.ctx, tn, snmp.Device{ID: core, Config: snmp.Config{Name: "core-1", Address: "192.0.2.1"}}, "poll_failed", snmp.Snapshot{})
	f.e.ObserveSNMP(f.ctx, tn, snmp.Device{ID: access, Config: snmp.Config{Name: "access-7", Address: "192.0.2.70"}}, "poll_failed", snmp.Snapshot{})
	f.obs(true, srv, srv)
	list, _ := f.st.ListIncidents(f.ctx, tn, "active", 10)
	var root *store.Incident
	for i := range list {
		if list[i].DeviceID != nil && *list[i].DeviceID == core {
			root = &list[i]
		}
	}
	if root == nil || root.Correlation != store.CorrelationRoot {
		t.Fatalf("core root: %+v", list)
	}
	for _, x := range list {
		if x.ID != root.ID && (x.Correlation != store.CorrelationChild || *x.RootIncidentID != root.ID) {
			t.Fatalf("not correlated to the core: %+v", x)
		}
	}
	if len(list) != 3 || f.msgs() != 1 {
		t.Fatalf("%d incidents, %d notifications", len(list), f.msgs())
	}
}

func TestCorrelationConcurrentFires(t *testing.T) {
	f := newCorr(t)
	tn := f.gw.TenantID
	var kids []store.Monitor
	for i := 0; i < 16; i++ {
		kids = append(kids, f.monitor(tn, fmt.Sprintf("k%d", i), fmt.Sprintf("192.0.2.%d", 150+i), itoa(f.gw.ID)))
	}
	f.rule(tn, nil, 2)
	f.obs(true, f.gw, f.gw)
	var wg sync.WaitGroup
	for _, k := range kids {
		wg.Add(1)
		go func(m store.Monitor) {
			defer wg.Done()
			f.obs(true, m, m)
		}(k)
	}
	wg.Wait()
	root := f.incident(tn, f.gw)
	if kids, _ := f.st.ActiveChildren(f.ctx, tn, root.ID); len(kids) != 16 || f.msgs() != 1 {
		t.Fatalf("%d children, %d notifications", len(kids), f.msgs())
	}
}
