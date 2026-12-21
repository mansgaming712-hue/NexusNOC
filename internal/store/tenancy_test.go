package store

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

func mustTenant(t *testing.T) func(*Tenant, error) *Tenant {
	return func(tn *Tenant, err error) *Tenant {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return tn
	}
}

func TestMSPHierarchyRules(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	plain := mustTenant(t)(st.CreateTenant(ctx, "Plain", "plain"))
	msp := mustTenant(t)(st.CreateMSP(ctx, "Provider", "provider"))
	if !msp.MSP || msp.ParentID != nil {
		t.Fatalf("msp: %+v", msp)
	}
	kid := mustTenant(t)(st.CreateChildTenant(ctx, msp.ID, "Customer", "customer"))
	if kid.ParentID == nil || *kid.ParentID != msp.ID || kid.MSP {
		t.Fatalf("child: %+v", kid)
	}

	// A plain tenant or a customer cannot have customers.
	if _, err := st.CreateChildTenant(ctx, plain.ID, "x", "x1"); !errors.Is(err, ErrNotMSP) {
		t.Fatalf("child of plain tenant: %v", err)
	}
	if _, err := st.CreateChildTenant(ctx, kid.ID, "x", "x2"); !errors.Is(err, ErrNotMSP) {
		t.Fatalf("grandchild: %v", err)
	}
	if _, err := st.CreateChildTenant(ctx, 9999, "x", "x3"); !errors.Is(err, ErrNotMSP) {
		t.Fatalf("child of missing tenant: %v", err)
	}
	// The triggers hold for writers that skip the store methods too.
	for name, q := range map[string]string{
		"child of plain":                     `INSERT INTO tenants(name, slug, created_at, parent_tenant_id) VALUES ('a', 'a', 1, ` + strconv.FormatInt(plain.ID, 10) + `)`,
		"msp with parent":                    `INSERT INTO tenants(name, slug, created_at, parent_tenant_id, is_msp) VALUES ('b', 'b', 1, ` + strconv.FormatInt(msp.ID, 10) + `, 1)`,
		"is_msp out of range":                `INSERT INTO tenants(name, slug, created_at, is_msp) VALUES ('c', 'c', 1, 2)`,
		"own parent":                         `UPDATE tenants SET parent_tenant_id = id WHERE id = ` + strconv.FormatInt(plain.ID, 10),
		"customer becomes msp":               `UPDATE tenants SET is_msp = 1 WHERE id = ` + strconv.FormatInt(kid.ID, 10),
		"msp with customers stops being one": `UPDATE tenants SET is_msp = 0 WHERE id = ` + strconv.FormatInt(msp.ID, 10),
	} {
		if _, err := st.DB.ExecContext(ctx, q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := st.SetTenantHierarchy(ctx, msp.ID, true, &msp.ID); !errors.Is(err, ErrHierarchy) {
		t.Fatalf("msp under itself: %v", err)
	}
	if err := st.SetTenantHierarchy(ctx, 9999, false, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tenant: %v", err)
	}

	// Roles: MSP roles only in an MSP tenant, super admins never in a customer.
	add := func(tenant int64, email, role string) error {
		return st.CreateUser(ctx, &User{TenantID: tenant, Email: email, Name: "x", PasswordHash: "h", Role: role})
	}
	if err := add(plain.ID, "m1@example.com", RoleMSPAdmin); err == nil {
		t.Fatal("msp_admin in a plain tenant")
	}
	if err := add(kid.ID, "m2@example.com", RoleMSPOperator); err == nil {
		t.Fatal("msp_operator in a customer tenant")
	}
	if err := add(kid.ID, "s1@example.com", RoleSuperAdmin); err == nil {
		t.Fatal("super admin in a customer tenant")
	}
	if err := add(msp.ID, "m3@example.com", RoleMSPAdmin); err != nil {
		t.Fatal(err)
	}
	if err := add(kid.ID, "ta@example.com", RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	ta, _ := st.UserByEmail(ctx, "ta@example.com")
	if err := st.UpdateUserRole(ctx, kid.ID, ta.ID, RoleMSPAdmin, false); err == nil {
		t.Fatal("promoted a customer user to msp_admin")
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE users SET tenant_id = ? WHERE id = ?`, plain.ID, mustUser(t, st, "m3@example.com").ID); err == nil {
		t.Fatal("moved an MSP admin out of the MSP")
	}
	// A tenant with super admins cannot become a customer.
	if err := add(plain.ID, "s2@example.com", RoleSuperAdmin); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTenantHierarchy(ctx, plain.ID, false, &msp.ID); !errors.Is(err, ErrHierarchy) {
		t.Fatalf("super admin tenant became a customer: %v", err)
	}
	// An MSP with staff but no customers still cannot stop being one.
	other := mustTenant(t)(st.CreateMSP(ctx, "Other MSP", "other-msp"))
	if err := add(other.ID, "m4@example.com", RoleMSPOperator); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTenantHierarchy(ctx, other.ID, false, nil); !errors.Is(err, ErrHierarchy) {
		t.Fatalf("msp with staff unmarked: %v", err)
	}
	if n, err := st.CountTenantUsers(ctx, other.ID, RoleMSPAdmin, RoleMSPOperator); err != nil || n != 1 {
		t.Fatalf("count staff: %d %v", n, err)
	}
	// Moving a plain tenant under an MSP and back works.
	free := mustTenant(t)(st.CreateTenant(ctx, "Free", "free"))
	if err := st.SetTenantHierarchy(ctx, free.ID, false, &msp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChildTenant(ctx, msp.ID, free.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTenantHierarchy(ctx, free.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChildTenant(ctx, msp.ID, free.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("still a child: %v", err)
	}
}

func mustUser(t *testing.T, st *Store, email string) *User {
	t.Helper()
	u, err := st.UserByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestChildTenantsAreScopedToTheirMSP(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	m1 := mustTenant(t)(st.CreateMSP(ctx, "MSP one", "m1"))
	m2 := mustTenant(t)(st.CreateMSP(ctx, "MSP two", "m2"))
	if err := st.SetTenantTargets(ctx, m1.ID, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	a := mustTenant(t)(st.CreateChildTenant(ctx, m1.ID, "A", "a"))
	b := mustTenant(t)(st.CreateChildTenant(ctx, m2.ID, "B", "b"))
	lone := mustTenant(t)(st.CreateTenant(ctx, "Lone", "lone"))
	// A customer starts inside its MSP's target scope.
	if len(a.TargetAllow) != 1 || a.TargetAllow[0] != "10.0.0.0/8" || len(b.TargetAllow) != 0 {
		t.Fatalf("scopes: %v %v", a.TargetAllow, b.TargetAllow)
	}
	kids, err := st.ChildTenants(ctx, m1.ID)
	if err != nil || len(kids) != 1 || kids[0].ID != a.ID {
		t.Fatalf("m1 children: %+v %v", kids, err)
	}
	for _, x := range []struct{ msp, id int64 }{{m1.ID, b.ID}, {m2.ID, a.ID}, {m1.ID, lone.ID}, {m1.ID, m2.ID}, {m1.ID, m1.ID}, {a.ID, a.ID}} {
		if _, err := st.ChildTenant(ctx, x.msp, x.id); !errors.Is(err, ErrNotFound) {
			t.Errorf("ChildTenant(%d, %d) = %v", x.msp, x.id, err)
		}
	}
	if kids, _ := st.ChildTenants(ctx, a.ID); len(kids) != 0 {
		t.Fatalf("customer lists children: %v", kids)
	}
	if kids, _ := st.ChildTenants(ctx, lone.ID); len(kids) != 0 {
		t.Fatalf("plain tenant lists children: %v", kids)
	}
}

func TestChildRollupsCountOnlyChildren(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	m1 := mustTenant(t)(st.CreateMSP(ctx, "MSP", "msp"))
	m2 := mustTenant(t)(st.CreateMSP(ctx, "Rival", "rival"))
	a := mustTenant(t)(st.CreateChildTenant(ctx, m1.ID, "A", "a"))
	empty := mustTenant(t)(st.CreateChildTenant(ctx, m1.ID, "Empty", "empty"))
	b := mustTenant(t)(st.CreateChildTenant(ctx, m2.ID, "B", "b"))
	seed := func(tenant int64) {
		for i, enabled := range []bool{true, true, false} {
			m := Monitor{TenantID: tenant, Name: "m" + strconv.Itoa(i), Kind: "tcp", Target: "192.0.2.1", Enabled: enabled, IntervalS: 60, TimeoutMS: 1000}
			if err := st.CreateMonitor(ctx, &m); err != nil {
				t.Fatal(err)
			}
		}
		for i, state := range []string{"available", "poll_failed", "pending"} {
			if _, err := st.DB.ExecContext(ctx, `INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed,state) VALUES(?,?,?,?,?,?,?,?,?,'',?)`,
				tenant, "d-"+state, "192.0.2.9", 161+i, 60, 2, 1, "bulk", "2c", state); err != nil {
				t.Fatal(err)
			}
		}
		for i, sev := range []string{"critical", "warning"} {
			if _, _, err := st.OpenIncident(ctx, &Incident{TenantID: tenant, Fingerprint: "f" + strconv.Itoa(i), Severity: sev, Title: "x"}); err != nil {
				t.Fatal(err)
			}
		}
		done, _, _ := st.OpenIncident(ctx, &Incident{TenantID: tenant, Fingerprint: "gone", Severity: "critical", Title: "old"})
		if err := st.ResolveIncident(ctx, tenant, done.ID); err != nil {
			t.Fatal(err)
		}
		acked, _, _ := st.OpenIncident(ctx, &Incident{TenantID: tenant, Fingerprint: "ack", Severity: "info", Title: "acked"})
		if err := st.AckIncident(ctx, tenant, acked.ID, 1); err != nil {
			t.Fatal(err)
		}
	}
	seed(a.ID)
	seed(b.ID)  // a rival MSP's customer
	seed(m1.ID) // the MSP's own data is not a customer's
	roll, err := st.ChildRollups(ctx, m1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(roll) != 2 || roll[b.ID] != nil || roll[m1.ID] != nil {
		t.Fatalf("rollup keys: %v", roll)
	}
	got := roll[a.ID]
	want := TenantRollup{Monitors: MonitorCounts{Total: 3, Paused: 1}, Devices: DeviceCounts{Total: 3, Available: 1, Failed: 1, Pending: 1},
		Incidents: IncidentCounts{Open: 2, Acknowledged: 1, Critical: 1}}
	if *got != want {
		t.Fatalf("rollup = %+v, want %+v", *got, want)
	}
	if *roll[empty.ID] != (TenantRollup{}) {
		t.Fatalf("empty customer: %+v", roll[empty.ID])
	}
	inc, err := st.ChildIncidents(ctx, m1.ID, 50)
	if err != nil || len(inc) != 3 {
		t.Fatalf("child incidents: %d %v", len(inc), err)
	}
	for _, x := range inc {
		if x.TenantID != a.ID || x.Status == IncidentResolved {
			t.Fatalf("foreign or resolved incident: %+v", x)
		}
	}
	if inc, _ := st.ChildIncidents(ctx, a.ID, 50); len(inc) != 0 {
		t.Fatalf("customer sees incidents as MSP: %v", inc)
	}
	if roll, _ := st.ChildRollups(ctx, a.ID); len(roll) != 0 {
		t.Fatalf("customer rollups: %v", roll)
	}
}

func TestChildTenantLimit(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	m := mustTenant(t)(st.CreateMSP(ctx, "MSP", "msp"))
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range MaxChildTenants {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tenants(name, slug, created_at, parent_tenant_id) VALUES (?, ?, 1, ?)`, "c", "c-"+strconv.Itoa(i), m.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateChildTenant(ctx, m.ID, "one more", "one-more"); !errors.Is(err, ErrChildLimit) {
		t.Fatalf("limit: %v", err)
	}
	// Moving an existing tenant under the full MSP is refused the same way.
	plain := mustTenant(t)(st.CreateTenant(ctx, "Plain", "plain"))
	if err := st.SetTenantHierarchy(ctx, plain.ID, false, &m.ID); !errors.Is(err, ErrChildLimit) {
		t.Fatalf("move under a full MSP: %v", err)
	}
	if got, _ := st.GetTenant(ctx, plain.ID); got.ParentID != nil {
		t.Fatalf("moved anyway: %+v", got)
	}
	// A customer already there keeps its place when its other fields are rewritten.
	var kid int64
	if err := st.DB.QueryRowContext(ctx, `SELECT id FROM tenants WHERE parent_tenant_id = ? LIMIT 1`, m.ID).Scan(&kid); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTenantHierarchy(ctx, kid, false, &m.ID); err != nil {
		t.Fatalf("unchanged parent: %v", err)
	}
}

func TestIncidentEventsAndSessionSwitchAreTenantBound(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a := mustTenant(t)(st.CreateTenant(ctx, "A", "a"))
	b := mustTenant(t)(st.CreateTenant(ctx, "B", "b"))
	inc, _, err := st.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "x", Severity: "warning", Title: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddIncidentEvent(ctx, IncidentEvent{TenantID: b.ID, IncidentID: inc.ID, Kind: "note", Actor: "b", Message: "injected"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant incident event: %v", err)
	}
	if err := st.AddIncidentEvent(ctx, IncidentEvent{TenantID: a.ID, IncidentID: inc.ID, Kind: "note", Actor: "a", Message: "ok"}); err != nil {
		t.Fatal(err)
	}
	ev, _ := st.IncidentEvents(ctx, a.ID, inc.ID)
	if len(ev) != 1 || ev[0].Message != "ok" {
		t.Fatalf("events: %+v", ev)
	}

	u := &User{TenantID: a.ID, Email: "u@example.com", Name: "u", PasswordHash: "h", Role: RoleViewer}
	v := &User{TenantID: b.ID, Email: "v@example.com", Name: "v", PasswordHash: "h", Role: RoleViewer}
	for _, x := range []*User{u, v} {
		if err := st.CreateUser(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateSession(ctx, u, &Session{IDHash: "sess-u", UserID: u.ID, CSRF: "c", MFAOK: true, CreatedAt: Now(), ExpiresAt: Now() + 1e6, LastSeen: Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSessionTenant(ctx, "sess-u", v.ID, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user's session switched: %v", err)
	}
	if err := st.SetSessionTenant(ctx, "sess-u", u.ID, b.ID); err != nil {
		t.Fatal(err)
	}
	if s, _ := st.GetSession(ctx, "sess-u"); s.ActiveTenant != b.ID {
		t.Fatalf("active tenant: %d", s.ActiveTenant)
	}
}
