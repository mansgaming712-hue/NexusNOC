package discovery

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func testDB(t *testing.T) (*sql.DB, int64) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var id int64
	if err := st.DB.QueryRow(`INSERT INTO tenants(name,slug,created_at) VALUES('T','t',1) RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return st.DB, id
}

func scoped(t *testing.T, cidrs ...string) *policy.Policy {
	t.Helper()
	base, err := policy.New(policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := base.Restrict(cidrs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func wait(t *testing.T, r *Runner, tenant, id int64) Scan {
	t.Helper()
	for range 500 {
		s, _, err := r.Get(context.Background(), tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		released := r.byTenant[tenant] != id
		r.mu.Unlock()
		if s.Status != "running" && released {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan did not finish")
	return Scan{}
}

func TestAddressesAndPorts(t *testing.T) {
	a, err := Addresses(netip.MustParsePrefix("10.0.0.7/30"))
	if err != nil || len(a) != 2 || a[0].String() != "10.0.0.5" || a[1].String() != "10.0.0.6" {
		t.Fatalf("/30 = %v %v", a, err)
	}
	if a, _ := Addresses(netip.MustParsePrefix("10.0.0.0/31")); len(a) != 2 {
		t.Fatalf("/31 = %v", a)
	}
	if a, _ := Addresses(netip.MustParsePrefix("2001:db8::/126")); len(a) != 4 {
		t.Fatalf("v6 = %v", a)
	}
	if a, _ := Addresses(netip.MustParsePrefix("10.0.0.0/22")); len(a) != 1022 {
		t.Fatalf("/22 = %d", len(a))
	}
	for _, p := range []string{"10.0.0.0/21", "2001:db8::/64", "0.0.0.0/0"} {
		if _, err := Addresses(netip.MustParsePrefix(p)); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if p, err := CleanPorts(nil); err != nil || len(p) != 3 {
		t.Fatalf("default ports %v %v", p, err)
	}
	if p, err := CleanPorts([]int{80, 80, 443}); err != nil || len(p) != 2 {
		t.Fatalf("dedupe %v %v", p, err)
	}
	for _, bad := range [][]int{{0}, {65536}, {-1}, {1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		if _, err := CleanPorts(bad); !errors.Is(err, ErrBadPorts) {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestScanOnlyProbesAuthorizedAddresses(t *testing.T) {
	db, tenant := testDB(t)
	var mu sync.Mutex
	seen := map[string]bool{}
	r := &Runner{DB: db, Rate: 1000, Probe: func(_ context.Context, a netip.Addr, ports []int, _ *policy.Policy, _ time.Duration) Hit {
		mu.Lock()
		seen[a.String()] = true
		mu.Unlock()
		h := Hit{Address: a.String(), Open: []int{}}
		if a.String() == "10.9.0.5" {
			us := int64(800)
			h.RTTus, h.Open = &us, []int{ports[0]}
		}
		if a.String() == "10.9.0.6" {
			h.Refused = true
		}
		return h
	}}
	pol := scoped(t, "10.9.0.0/29")
	// Range wider than the scope: only the scoped part is probed.
	sc, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.0/28"), []int{22}, pol)
	if err != nil {
		t.Fatal(err)
	}
	if sc.Total != 14 || sc.Skipped != 7 {
		t.Fatalf("counts %+v", sc)
	}
	done := wait(t, r, tenant, sc.ID)
	if done.Status != "done" || done.Probed != 7 || done.Found != 2 {
		t.Fatalf("result %+v", done)
	}
	for a := range seen {
		if !netip.MustParsePrefix("10.9.0.0/29").Contains(netip.MustParseAddr(a)) {
			t.Fatalf("probed outside the scope: %s", a)
		}
	}
	_, hits, _ := r.Get(context.Background(), tenant, sc.ID)
	if len(hits) != 2 || hits[0].Address != "10.9.0.5" || *hits[0].RTTus != 800 || hits[0].Open[0] != 22 || !hits[1].Refused {
		t.Fatalf("hits %+v", hits)
	}
	// Another tenant can't read it.
	if _, _, err := r.Get(context.Background(), tenant+1, sc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant read: %v", err)
	}
	// Nothing authorized: refused before anything is stored.
	if _, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("192.168.5.0/24"), nil, pol); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("unauthorized range: %v", err)
	}
	if _, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.0/29"), nil, nil); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("nil policy: %v", err)
	}
	// Default policy without an allow list or scope authorizes nothing.
	open, _ := policy.New(policy.Config{})
	if _, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.0/29"), nil, open); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("unscoped policy: %v", err)
	}
}

func TestScanConcurrencyCancelAndRetention(t *testing.T) {
	db, tenant := testDB(t)
	var other int64
	if err := db.QueryRow(`INSERT INTO tenants(name,slug,created_at) VALUES('U','u',1) RETURNING id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	r := &Runner{DB: db, Rate: 1000, MaxActive: 1, Probe: func(ctx context.Context, a netip.Addr, _ []int, _ *policy.Policy, _ time.Duration) Hit {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return Hit{Address: a.String()}
	}}
	pol := scoped(t, "10.9.0.0/24")
	ctx, stop := context.WithCancel(context.Background())
	go r.Run(ctx)
	var sc Scan
	var err error
	for range 100 { // until Run has started
		if sc, err = r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.0/24"), nil, pol); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.0/24"), nil, pol); !errors.Is(err, ErrBusy) {
		t.Fatalf("second scan for tenant: %v", err)
	}
	if _, err := r.Start(context.Background(), other, 0, netip.MustParsePrefix("10.9.0.0/24"), nil, pol); !errors.Is(err, ErrServerBusy) {
		t.Fatalf("server cap: %v", err)
	}
	if err := r.Cancel(other, sc.ID); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("cross-tenant cancel: %v", err)
	}
	if err := r.Cancel(tenant, sc.ID); err != nil {
		t.Fatal(err)
	}
	if s := wait(t, r, tenant, sc.ID); s.Status != "cancelled" {
		t.Fatalf("status %s", s.Status)
	}
	close(block)
	// The slot is free, but the tenant that was refused gets it first.
	if _, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.1/32"), nil, pol); !errors.Is(err, ErrWaitTurn) {
		t.Fatalf("slot not held for the waiting tenant: %v", err)
	}
	o, err := r.Start(context.Background(), other, 0, netip.MustParsePrefix("10.9.0.1/32"), nil, pol)
	if err != nil {
		t.Fatalf("waiting tenant refused a free slot: %v", err)
	}
	wait(t, r, other, o.ID)
	for range KeepPerTenant + 3 {
		s, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.1/32"), nil, pol)
		if err != nil {
			t.Fatal(err)
		}
		wait(t, r, tenant, s.ID)
	}
	if list, _ := r.List(context.Background(), tenant); len(list) != KeepPerTenant {
		t.Fatalf("kept %d scans", len(list))
	}
	stop()
}

func TestDefaultProbeUsesPolicyAndFindsPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	allowed, err := policy.New(policy.Config{AllowLoopback: true, Allow: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	h := Default(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{openPort, closedPort}, allowed, time.Second)
	if len(h.Open) != 1 || h.Open[0] != openPort || !h.Refused {
		t.Fatalf("hit %+v", h)
	}
	// Without positive authorization nothing is sent.
	denied, _ := policy.New(policy.Config{AllowLoopback: true})
	if h := Default(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{openPort}, denied, time.Second); h.alive() {
		t.Fatalf("probed without authorization: %+v", h)
	}
}

func TestWaitingClaimExpires(t *testing.T) {
	db, tenant := testDB(t)
	r := &Runner{DB: db, Rate: 1000, MaxActive: 1, Probe: func(_ context.Context, a netip.Addr, _ []int, _ *policy.Policy, _ time.Duration) Hit {
		return Hit{Address: a.String()}
	}}
	r.active, r.byTenant = map[int64]context.CancelFunc{}, map[int64]int64{}
	r.waiting = map[int64]time.Time{tenant + 1: time.Now().Add(-WaitHold - time.Minute)}
	sc, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.9.0.1/32"), nil, scoped(t, "10.9.0.0/24"))
	if err != nil {
		t.Fatalf("stale claim held the slot: %v", err)
	}
	wait(t, r, tenant, sc.ID)
	if len(r.waiting) != 0 {
		t.Fatalf("claims left: %v", r.waiting)
	}
}
