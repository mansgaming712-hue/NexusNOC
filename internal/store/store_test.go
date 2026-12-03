package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func i64(v int64) *int64 { return &v }

func TestMigrationsIdempotent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	v1, _ := s.SchemaVersion(ctx)
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(ctx, filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	v2, _ := s2.SchemaVersion(ctx)
	ms, _ := Migrations()
	if v1 != v2 || v2 != ms[len(ms)-1].Version {
		t.Fatalf("schema version %d/%d", v1, v2)
	}
}

func TestTenantIsolation(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "Alpha", "alpha")
	b, _ := s.CreateTenant(ctx, "Beta", "beta")
	ua := &User{TenantID: a.ID, Email: "a@alpha.test", Name: "A", PasswordHash: "x", Role: RoleTenantAdmin}
	if err := s.CreateUser(ctx, ua); err != nil {
		t.Fatal(err)
	}
	m := &Monitor{TenantID: a.ID, Name: "gw", Kind: "icmp", Target: "10.0.0.1", IntervalS: 10, TimeoutMS: 1000, Enabled: true}
	if err := s.CreateMonitor(ctx, m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertSamples(ctx, []SampleRow{{TenantID: a.ID, MonitorID: m.ID, TS: 1000, OK: true, RTTus: i64(500)}}); err != nil {
		t.Fatal(err)
	}
	r := &Rule{TenantID: a.ID, Name: "down", Metric: "down", Op: ">", Threshold: 0, Window: 3, ForCount: 1, Severity: "critical", Enabled: true}
	if err := s.CreateRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	inc, _, err := s.OpenIncident(ctx, &Incident{TenantID: a.ID, RuleID: &r.ID, MonitorID: &m.ID, Fingerprint: "fp1", Title: "x", Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	ch := &Channel{TenantID: a.ID, Name: "hook", Kind: "webhook", Enabled: true}
	_ = s.CreateChannel(ctx, ch)
	mt := &MTRTarget{TenantID: a.ID, Name: "x", Target: "1.1.1.1", IntervalS: 2, MaxHops: 30, Enabled: true}
	_ = s.CreateMTRTarget(ctx, mt)
	tok := &APIToken{TenantID: a.ID, UserID: ua.ID, Name: "t", Prefix: "nx_", TokenHash: "h", Scopes: []string{"read"}}
	_ = s.CreateToken(ctx, tok)

	// Tenant B must see none of it and must not be able to change it.
	if _, err := s.GetMonitor(ctx, b.ID, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant monitor read")
	}
	if l, _ := s.ListMonitors(ctx, b.ID); len(l) != 0 {
		t.Fatal("cross-tenant monitor list")
	}
	if rows, _ := s.Samples(ctx, b.ID, m.ID, 0, 1<<62, 10); len(rows) != 0 {
		t.Fatal("cross-tenant samples")
	}
	if _, err := s.GetIncident(ctx, b.ID, inc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant incident")
	}
	if err := s.AckIncident(ctx, b.ID, inc.ID, 99); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant ack")
	}
	if err := s.DeleteMonitor(ctx, b.ID, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant delete")
	}
	if _, err := s.GetRule(ctx, b.ID, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant rule")
	}
	if _, err := s.GetChannel(ctx, b.ID, ch.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant channel")
	}
	if _, err := s.GetMTRTarget(ctx, b.ID, mt.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant mtr")
	}
	if _, err := s.TenantUser(ctx, b.ID, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant user")
	}
	if err := s.RevokeToken(ctx, b.ID, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant token revoke")
	}
	if ev, _ := s.IncidentEvents(ctx, b.ID, inc.ID); len(ev) != 0 {
		t.Fatal("cross-tenant events")
	}
	m.TenantID = b.ID
	if err := s.UpdateMonitor(ctx, m); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant update")
	}
	// Tenant A still sees its data.
	if _, err := s.GetMonitor(ctx, a.ID, m.ID); err != nil {
		t.Fatal(err)
	}
}

func TestIncidentDedupAndLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "A", "a")
	x, isNew, err := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "f", Title: "t", Severity: "warning"})
	if err != nil || !isNew {
		t.Fatal(err, isNew)
	}
	y, isNew, _ := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "f", Title: "t", Severity: "warning"})
	if isNew || y.ID != x.ID {
		t.Fatal("duplicate incident created")
	}
	if err := s.AckIncident(ctx, a.ID, x.ID, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.AckIncident(ctx, a.ID, x.ID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal("double ack allowed")
	}
	if err := s.ResolveIncident(ctx, a.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	z, isNew, _ := s.OpenIncident(ctx, &Incident{TenantID: a.ID, Fingerprint: "f", Title: "t", Severity: "warning"})
	if !isNew || z.ID == x.ID {
		t.Fatal("resolved incident reused")
	}
	if l, _ := s.ListIncidents(ctx, a.ID, "active", 10); len(l) != 1 {
		t.Fatalf("active list: %d", len(l))
	}
}

func TestRollupsAndRetention(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "A", "a")
	m := &Monitor{TenantID: a.ID, Name: "m", Kind: "tcp", Target: "x", IntervalS: 10, TimeoutMS: 1000, Enabled: true}
	_ = s.CreateMonitor(ctx, m)
	var rows []SampleRow
	for i := int64(0); i < 10; i++ {
		r := SampleRow{TenantID: a.ID, MonitorID: m.ID, TS: i * 1000, OK: i != 3}
		if r.OK {
			r.RTTus = i64((i + 1) * 100)
		}
		rows = append(rows, r)
	}
	_, _ = s.InsertSamples(ctx, rows)
	n, err := s.BuildRollups(ctx, 0, RollupBucketMS)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := s.BuildRollups(ctx, 0, RollupBucketMS); err != nil {
		t.Fatal("rollup not idempotent", err)
	}
	rs, _ := s.Rollups(ctx, a.ID, m.ID, 0, RollupBucketMS)
	if len(rs) != 1 || rs[0].Sent != 10 || rs[0].Recv != 9 || *rs[0].MinUS != 100 || *rs[0].MaxUS != 1000 || *rs[0].P95US != 1000 {
		t.Fatalf("rollup: %+v", rs)
	}
	got, _ := s.Samples(ctx, a.ID, m.ID, 0, 1<<62, 100)
	if len(got) != 10 || got[3].RTTus != nil || got[0].TS != 0 {
		t.Fatal("lost sample must have nil rtt, order oldest first")
	}
	removed, _ := s.Retention(ctx, 5000, 0)
	if removed != 5 {
		t.Fatalf("retention removed %d", removed)
	}
}

func TestMaintenanceAndRecovery(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, _ := s.CreateTenant(ctx, "A", "a")
	_ = s.CreateMaintenance(ctx, &Maintenance{TenantID: a.ID, Name: "w", StartsAt: 100, EndsAt: 200, MonitorIDs: []int64{7}})
	in, _ := s.InMaintenance(ctx, a.ID, 7, 150)
	out, _ := s.InMaintenance(ctx, a.ID, 8, 150)
	late, _ := s.InMaintenance(ctx, a.ID, 7, 250)
	if !in || out || late {
		t.Fatal(in, out, late)
	}
	u := &User{TenantID: a.ID, Email: "u@a.test", Name: "u", PasswordHash: "x", Role: RoleViewer}
	_ = s.CreateUser(ctx, u)
	if err := s.StageMFA(ctx, u, "enrollment"); err != nil {
		t.Fatal(err)
	}
	u.MFASecretEnc = "enrollment"
	if err := s.SetMFA(ctx, u, true, []string{"h1", "h2"}, ""); err != nil {
		t.Fatal(err)
	}
	codes, _ := s.RecoveryCodes(ctx, u.ID)
	var id int64
	for k := range codes {
		id = k
	}
	if err := s.UseRecoveryCode(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := s.UseRecoveryCode(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatal("recovery code reused")
	}
}
