package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/mtr"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func TestActiveMTRFollowsTenantScope(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st, tid := newStore(t)
	base, _ := policy.New(policy.Config{AllowLoopback: true})
	reg := policy.NewRegistry(func(int64) *policy.Policy { return base })
	target := store.MTRTarget{TenantID: tid, Name: "lab", Target: "127.0.0.1", IntervalS: 1, MaxHops: 2, Enabled: true}
	if err := st.CreateMTRTarget(ctx, &target); err != nil {
		cancel()
		t.Fatal(err)
	}
	r := NewMTRRunner(st, base, nil, nil)
	r.PolicyFor = reg.For
	r.NewTracer = func(bool) (mtr.Tracer, error) { return fakeTracer{}, nil }
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, 3*time.Second, func() bool { s, _ := r.StatusOne(tid, target.ID); return s.Snapshot != nil })
	if err := reg.Set(tid, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	r.RestartTenant(tid)
	waitFor(t, 3*time.Second, func() bool { s, _ := r.StatusOne(tid, target.ID); return s.State == "error" && s.Snapshot == nil })
	if err := reg.Set(tid, nil); err != nil {
		t.Fatal(err)
	}
	r.RestartTenant(tid)
	waitFor(t, 3*time.Second, func() bool { s, _ := r.StatusOne(tid, target.ID); return s.State == "running" && s.Snapshot != nil })
}
