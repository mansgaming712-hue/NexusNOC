package discovery

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

// Narrowing a tenant's target scope restarts its checks and MTR targets under the new scope. A scan that is
// already running must not go on contacting addresses the new scope no longer authorizes.
func TestRunningScanFollowsANarrowedScope(t *testing.T) {
	db, tenant := testDB(t)
	var cur atomic.Pointer[policy.Policy]
	cur.Store(scoped(t, "10.0.0.0/24"))
	var mu sync.Mutex
	var contacted []netip.Addr
	narrowed := make(chan struct{})
	r := &Runner{DB: db, Rate: 1000, Workers: 1,
		PolicyFor: func(int64) *policy.Policy { return cur.Load() },
		Probe: func(_ context.Context, a netip.Addr, _ []int, pol *policy.Policy, _ time.Duration) Hit {
			if pol.CheckManaged(net.IP(a.AsSlice())) == nil { // what Default does before sending anything
				mu.Lock()
				contacted = append(contacted, a)
				n := len(contacted)
				mu.Unlock()
				if n == 5 {
					// The super admin narrows the scope after the scan's fifth address.
					cur.Store(scoped(t, "10.0.0.1/32"))
					close(narrowed)
				}
			}
			return Hit{Address: a.String(), Open: []int{}}
		}}
	sc, err := r.Start(context.Background(), tenant, 0, netip.MustParsePrefix("10.0.0.0/24"), []int{22}, cur.Load())
	if err != nil {
		t.Fatal(err)
	}
	wait(t, r, tenant, sc.ID)
	<-narrowed
	mu.Lock()
	defer mu.Unlock()
	if len(contacted) > 6 { // the fifth address, and at most one already handed to a worker
		t.Fatalf("scan contacted %d addresses, %d of them after the scope was narrowed to 10.0.0.1/32", len(contacted), len(contacted)-5)
	}
}
