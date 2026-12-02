package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestDelayedSamplesKeepOriginalOwner(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a, _ := st.CreateTenant(ctx, "A", "a")
	b, _ := st.CreateTenant(ctx, "B", "b")
	first := Monitor{TenantID: a.ID, Name: "first", Kind: "tcp", Target: "192.0.2.1"}
	if err := st.CreateMonitor(ctx, &first); err != nil {
		t.Fatal(err)
	}
	pending := SampleRow{TenantID: a.ID, MonitorID: first.ID, TS: 10}
	if err := st.DeleteMonitor(ctx, a.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	next := Monitor{TenantID: b.ID, Name: "next", Kind: "tcp", Target: "192.0.2.2"}
	if err := st.CreateMonitor(ctx, &next); err != nil {
		t.Fatal(err)
	}
	if next.ID <= first.ID {
		t.Fatal("recycled probe identity")
	}
	n, err := st.InsertSamples(ctx, []SampleRow{pending, {TenantID: a.ID, MonitorID: next.ID, TS: 11}, {TenantID: b.ID, MonitorID: next.ID, TS: 12, OK: true}})
	if err != nil || n != 1 {
		t.Fatalf("written %d: %v", n, err)
	}
	rows, err := st.Samples(ctx, b.ID, next.ID, 0, 100, 10)
	if err != nil || len(rows) != 1 || rows[0].TS != 12 {
		t.Fatalf("unexpected tenant samples: %v %v", rows, err)
	}
}

func TestIncidentFingerprintBelongsToTenant(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a, _ := st.CreateTenant(ctx, "First", "first")
	b, _ := st.CreateTenant(ctx, "Second", "second")
	for _, tenant := range []int64{a.ID, b.ID} {
		i, new, err := st.OpenIncident(ctx, &Incident{TenantID: tenant, Fingerprint: "same", Severity: "warning", Title: "state"})
		if err != nil || !new || i.TenantID != tenant {
			t.Fatalf("incident identity: %v %v", i, err)
		}
	}
	i, err := st.OpenIncidentByFingerprint(ctx, b.ID, "same")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ResolveIncident(ctx, b.ID, i.ID); err != nil {
		t.Fatal(err)
	}
	first, err := st.OpenIncidentByFingerprint(ctx, a.ID, "same")
	if err != nil || first.Status != IncidentOpen {
		t.Fatal("another tenant's incident changed")
	}
}

func TestMTRAdmissionAndHistory(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	a, _ := st.CreateTenant(ctx, "A", "a")
	b, _ := st.CreateTenant(ctx, "B", "b")
	target := MTRTarget{TenantID: a.ID, Name: "lab", Target: "192.0.2.1", Enabled: true, IntervalS: 10, MaxHops: 5}
	for range MaxMTRPerTenant {
		if err := st.CreateMTRTarget(ctx, &target); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateMTRTarget(ctx, &target); !errors.Is(err, ErrMTRCapacity) {
		t.Fatalf("quota: %v", err)
	}
	old := target.ID
	if err := st.DeleteMTRTarget(ctx, a.ID, old); err != nil {
		t.Fatal(err)
	}
	target.TenantID = b.ID
	if err := st.CreateMTRTarget(ctx, &target); err != nil || target.ID <= old {
		t.Fatalf("target identity %d: %v", target.ID, err)
	}
	if err := st.SaveMTRSnapshot(ctx, a.ID, target.ID, 10, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRouteChange(ctx, a.ID, target.ID, 10, 1, "old", "new", "change"); err != nil {
		t.Fatal(err)
	}
	history, err := st.MTRHistory(ctx, b.ID, target.ID, 0, 100, 10)
	if err != nil || len(history) != 0 {
		t.Fatal("unexpected snapshot", err)
	}
	changes, err := st.RouteChanges(ctx, b.ID, target.ID, 10)
	if err != nil || len(changes) != 0 {
		t.Fatal("unexpected route change", err)
	}
}

func TestMFAReservationsAreAtomic(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	tenant, _ := st.CreateTenant(ctx, "Lab", "lab")
	u := User{TenantID: tenant.ID, Email: "lab@example.test", Role: RoleViewer}
	if err := st.CreateUser(ctx, &u); err != nil {
		t.Fatal(err)
	}
	session := Session{IDHash: "fixture", UserID: u.ID, CreatedAt: Now(), ExpiresAt: Now() + 60000}
	if err := st.CreateSession(ctx, &session); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := st.ReserveMFAAttempt(ctx, session.IDHash, 5)
			if err == nil {
				allowed.Add(1)
			} else if !errors.Is(err, ErrNotFound) {
				t.Errorf("reserve: %v", err)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("reserved %d attempts", allowed.Load())
	}
}
