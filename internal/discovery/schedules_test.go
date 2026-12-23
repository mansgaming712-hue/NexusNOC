package discovery

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
)

func TestScheduledDiscoveryRescans(t *testing.T) {
	db, tenant := testDB(t)
	pol, err := policy.New(policy.Config{Allow: []string{"192.0.2.0/30"}})
	if err != nil {
		t.Fatal(err)
	}
	var curPol atomic.Pointer[policy.Policy]
	curPol.Store(pol)
	var probed atomic.Int32
	r := &Runner{
		DB: db, Rate: 1000, MaxActive: 2,
		PolicyFor: func(int64) *policy.Policy { return curPol.Load() },
		Probe: func(_ context.Context, a netip.Addr, _ []int, _ *policy.Policy, _ time.Duration) Hit {
			probed.Add(1)
			return Hit{Address: a.String(), Open: []int{443}}
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	time.Sleep(30 * time.Millisecond)

	// Unauthorized range refused on create.
	if _, err := r.CreateSchedule(ctx, tenant, netip.MustParsePrefix("198.51.100.0/30"), []int{443}, 24, true, pol); err == nil {
		t.Fatal("unauthorized CIDR should be refused")
	}

	// Authorized range creates schedule and triggers on ProcessDueSchedules.
	sc, err := r.CreateSchedule(ctx, tenant, netip.MustParsePrefix("192.0.2.0/30"), []int{443}, 6, true, pol)
	if err != nil {
		t.Fatal(err)
	}
	// Disabled schedule is skipped.
	dis, err := r.CreateSchedule(ctx, tenant, netip.MustParsePrefix("192.0.2.2/32"), []int{443}, 6, false, pol)
	if err != nil {
		t.Fatal(err)
	}

	r.ProcessDueSchedules(ctx, sc.NextRunMS+1000)
	time.Sleep(100 * time.Millisecond)
	if probed.Load() == 0 {
		t.Fatal("expected due authorized schedule to run probes")
	}
	gotDis, _ := r.GetSchedule(ctx, tenant, dis.ID)
	if gotDis.LastRunMS != 0 {
		t.Fatalf("disabled schedule should not run: %+v", gotDis)
	}

	// Narrow tenant policy -> rescan is refused cleanly without probing.
	before := probed.Load()
	narrow, _ := policy.New(policy.Config{Allow: []string{"203.0.113.0/30"}})
	curPol.Store(narrow)
	r.ProcessDueSchedules(ctx, sc.NextRunMS+10*3600*1000)
	time.Sleep(50 * time.Millisecond)
	if probed.Load() != before {
		t.Fatal("narrowed scope should have prevented probes")
	}
	gotSc, _ := r.GetSchedule(ctx, tenant, sc.ID)
	if gotSc.LastError == "" {
		t.Fatal("expected last_error recorded when scope no longer allows CIDR")
	}
	cancel()
	<-done
}
