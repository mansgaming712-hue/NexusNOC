package store

import (
	"context"
	"errors"
	"testing"
)

func corrIncident(t *testing.T, st *Store, x *Incident) *Incident {
	t.Helper()
	if x.Severity == "" {
		x.Severity = "warning"
	}
	if x.Title == "" {
		x.Title = x.Fingerprint
	}
	inc, isNew, err := st.OpenIncident(context.Background(), x)
	if err != nil || !isNew {
		t.Fatalf("open %s: %v %v", x.Fingerprint, isNew, err)
	}
	return inc
}

func corrDevice(t *testing.T, st *Store, tenant int64, name string) int64 {
	t.Helper()
	res, err := st.DB.Exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed,state,failures) VALUES (?,?,'192.0.2.1',161,60,5,1,'bulk','2c','','available',0)`, tenant, name)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestCorrelationSettingsPerTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a, _ := st.CreateTenant(ctx, "A", "a")
	b, _ := st.CreateTenant(ctx, "B", "b")
	if _, found, err := st.CorrelationSettings(ctx, a.ID); err != nil || found {
		t.Fatalf("unsaved settings: %v %v", found, err)
	}
	set := CorrelationSettings{TenantID: a.ID, Enabled: true, WindowS: 300, UseTopology: true, Anchors: []int64{3, 7}, UpdatedBy: 9}
	if err := st.SaveCorrelationSettings(ctx, &set); err != nil {
		t.Fatal(err)
	}
	set.WindowS, set.Anchors = 60, nil
	if err := st.SaveCorrelationSettings(ctx, &set); err != nil {
		t.Fatal(err)
	}
	got, found, err := st.CorrelationSettings(ctx, a.ID)
	if err != nil || !found || got.WindowS != 60 || !got.Enabled || len(got.Anchors) != 0 || got.UpdatedBy != 9 {
		t.Fatalf("round trip: %+v %v %v", got, found, err)
	}
	if _, found, _ := st.CorrelationSettings(ctx, b.ID); found {
		t.Fatal("settings leaked to another tenant")
	}
	// The window is bounded in the database too.
	bad := CorrelationSettings{TenantID: b.ID, WindowS: 5}
	if err := st.SaveCorrelationSettings(ctx, &bad); err == nil {
		t.Fatal("window below 10s stored")
	}
}

func TestCorrelationLinksStayInTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a, _ := st.CreateTenant(ctx, "A", "a")
	b, _ := st.CreateTenant(ctx, "B", "b")
	rootA := corrIncident(t, st, &Incident{TenantID: a.ID, Fingerprint: "root-a"})
	rootB := corrIncident(t, st, &Incident{TenantID: b.ID, Fingerprint: "root-b"})

	// The database refuses a child whose root belongs to another tenant, on insert and on update.
	foreign := rootA.ID
	if _, _, err := st.OpenIncident(ctx, &Incident{TenantID: b.ID, Fingerprint: "x", Severity: "warning", Title: "x", Correlation: CorrelationChild, RootIncidentID: &foreign}); err == nil {
		t.Fatal("cross-tenant root accepted on insert")
	}
	childB := corrIncident(t, st, &Incident{TenantID: b.ID, Fingerprint: "child-b"})
	if _, err := st.DB.Exec(`UPDATE incidents SET root_incident_id = ? WHERE id = ?`, rootA.ID, childB.ID); err == nil {
		t.Fatal("cross-tenant root accepted on update")
	}
	if _, err := st.DB.Exec(`UPDATE incidents SET root_incident_id = id WHERE id = ?`, childB.ID); err == nil {
		t.Fatal("incident accepted as its own root")
	}

	// Store calls only change the caller's tenant.
	rb := rootB.ID
	u := CorrelationUpdate{Correlation: CorrelationChild, RootIncidentID: &rb, Silent: true}
	if err := st.SetIncidentCorrelation(ctx, a.ID, childB.ID, u); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another tenant changed the incident: %v", err)
	}
	if err := st.SetIncidentCorrelation(ctx, b.ID, childB.ID, u); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkCorrelationRoot(ctx, a.ID, rootB.ID); err != nil {
		t.Fatal(err)
	}
	if x, _ := st.GetIncident(ctx, b.ID, rootB.ID); x.Correlation != CorrelationNone {
		t.Fatal("another tenant marked the root")
	}
	if kids, _ := st.ActiveChildren(ctx, a.ID, rootB.ID); len(kids) != 0 {
		t.Fatal("children listed to another tenant")
	}
	if kids, _ := st.CorrelatedChildren(ctx, a.ID, rootB.ID, 10); len(kids) != 0 {
		t.Fatal("children listed to another tenant")
	}
	if kids, _ := st.ActiveChildren(ctx, b.ID, rootB.ID); len(kids) != 1 || kids[0].ID != childB.ID || !kids[0].Silent {
		t.Fatalf("children: %+v", kids)
	}
	otherB := corrIncident(t, st, &Incident{TenantID: b.ID, Fingerprint: "other-b"})
	if n, _ := st.MoveCorrelatedChildren(ctx, a.ID, rootB.ID, otherB.ID); n != 0 {
		t.Fatal("another tenant moved children")
	}
	if n, err := st.MoveCorrelatedChildren(ctx, b.ID, rootB.ID, otherB.ID); err != nil || n != 1 {
		t.Fatalf("move: %d %v", n, err)
	}
	if _, err := st.MoveCorrelatedChildren(ctx, b.ID, otherB.ID, rootA.ID); err == nil {
		t.Fatal("children moved to another tenant's root")
	}
	// Resolved incidents are not changed.
	if err := st.ResolveIncident(ctx, b.ID, childB.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetIncidentCorrelation(ctx, b.ID, childB.ID, CorrelationUpdate{Correlation: CorrelationPending}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolved incident changed: %v", err)
	}
}

func TestCorrelationCandidatesAndHolds(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a, _ := st.CreateTenant(ctx, "A", "a")
	b, _ := st.CreateTenant(ctx, "B", "b")
	ma := Monitor{TenantID: a.ID, Name: "a", Kind: "tcp", Target: "192.0.2.1"}
	mb := Monitor{TenantID: b.ID, Name: "b", Kind: "tcp", Target: "192.0.2.2"}
	if err := st.CreateMonitor(ctx, &ma); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateMonitor(ctx, &mb); err != nil {
		t.Fatal(err)
	}
	held := corrIncident(t, st, &Incident{TenantID: a.ID, MonitorID: &ma.ID, Fingerprint: "held", Correlation: CorrelationPending, HoldUntil: 100, Silent: true})
	later := corrIncident(t, st, &Incident{TenantID: b.ID, MonitorID: &mb.ID, Fingerprint: "later", Correlation: CorrelationPending, HoldUntil: 500, Silent: true})
	plain := corrIncident(t, st, &Incident{TenantID: a.ID, MonitorID: &ma.ID, Fingerprint: "plain"})

	due, err := st.DueHeldIncidents(ctx, 200, 10)
	if err != nil || len(due) != 1 || due[0].ID != held.ID || due[0].TenantID != a.ID {
		t.Fatalf("due: %+v %v", due, err)
	}
	if due, _ := st.DueHeldIncidents(ctx, 1000, 10); len(due) != 2 || due[1].ID != later.ID {
		t.Fatalf("due later: %+v", due)
	}
	cands, err := st.CorrelationCandidates(ctx, a.ID, 0, 10)
	if err != nil || len(cands) != 2 {
		t.Fatalf("candidates: %+v %v", cands, err)
	}
	for _, c := range cands {
		if c.TenantID != a.ID {
			t.Fatal("candidate from another tenant")
		}
	}
	if roots, _ := st.NodeRootCandidates(ctx, a.ID, &ma.ID, nil); len(roots) != 1 || roots[0].ID != plain.ID {
		t.Fatalf("held incidents cannot be roots: %+v", roots)
	}
	if roots, _ := st.NodeRootCandidates(ctx, b.ID, &ma.ID, nil); len(roots) != 0 {
		t.Fatal("root candidates from another tenant")
	}

	inferred := corrIncident(t, st, &Incident{TenantID: b.ID, Fingerprint: InferredRootPrefix + "m:1", Correlation: CorrelationRoot})
	if list, _ := st.ActiveInferredRoots(ctx, 0, 10); len(list) != 1 || list[0].ID != inferred.ID {
		t.Fatalf("inferred roots: %+v", list)
	}

	da, db := corrDevice(t, st, a.ID, "core-a"), corrDevice(t, st, b.ID, "core-b")
	owned, err := st.SNMPDevicesInTenant(ctx, a.ID, []int64{da, db, 999999})
	if err != nil || !owned[da] || owned[db] || owned[999999] {
		t.Fatalf("device ownership: %v %v", owned, err)
	}
	if topo, _ := st.SNMPDeviceTopologies(ctx, a.ID); len(topo) != 1 || topo[0].ID != da {
		t.Fatalf("topology: %+v", topo)
	}
	if states, _ := st.SNMPDeviceStates(ctx, b.ID); len(states) != 1 || states[0].ID != db || states[0].State != "available" {
		t.Fatalf("states: %+v", states)
	}
}
