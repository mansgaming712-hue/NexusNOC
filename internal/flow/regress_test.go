package flow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Exporters enrolled at the same time must neither fail with a locked
// database nor slip past the per-tenant cap.
func TestCreateConcurrent(t *testing.T) {
	f := newFixture(t)
	const n = MaxExportersPerTenant + 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = Create(context.Background(), f.db, f.a, "c", netip.MustParseAddr(fmt.Sprintf("10.1.%d.%d", i/200, i%200+1)), 0, 1)
		}()
	}
	wg.Wait()
	ok, capped := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrCapacity):
			capped++
		default:
			t.Fatalf("concurrent create: %v", err)
		}
	}
	if ok != MaxExportersPerTenant || capped != n-MaxExportersPerTenant {
		t.Fatalf("created %d, refused %d", ok, capped)
	}
	if got := rowCount(t, f.db, `SELECT COUNT(*) FROM flow_exporters WHERE tenant_id=?`, f.a); got != MaxExportersPerTenant {
		t.Fatalf("%d exporters stored", got)
	}
}

// Two reloads at once (an API change and the periodic refresh) must not
// let the one that read the directory first overwrite the newer one.
func TestReloadConcurrentKeepsNewest(t *testing.T) {
	old := []Exporter{{ID: 1, Tenant: 1, Address: "192.0.2.1"}}
	cur := []Exporter{{ID: 2, Tenant: 1, Address: "192.0.2.2"}}
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	c := &Collector{Exporters: func(context.Context) ([]Exporter, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			close(entered)
			<-release
			return old, nil
		}
		return cur, nil
	}}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); c.Reload(context.Background()) }()
	<-entered
	go func() { defer wg.Done(); c.Reload(context.Background()) }()
	time.Sleep(50 * time.Millisecond) // let the second reload finish first if it can
	close(release)
	wg.Wait()
	if _, ok := c.lookup(netip.MustParseAddr("192.0.2.2")); !ok {
		t.Fatal("a stale reload overwrote the newer exporter directory")
	}
	if _, ok := c.lookup(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("a removed exporter is still accepted")
	}
}
