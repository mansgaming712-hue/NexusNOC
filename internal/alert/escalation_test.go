package alert

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

type spyDispatcher struct {
	mu   sync.Mutex
	sent []notify.Message
}

func (s *spyDispatcher) Dispatch(_ int64, _ []int64, _ *int64, m notify.Message) {
	s.mu.Lock()
	s.sent = append(s.sent, m)
	s.mu.Unlock()
}

func (s *spyDispatcher) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

func TestResolveOnCallRotationAndOverride(t *testing.T) {
	handoff := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	sched := store.OnCallSchedule{
		RotationKind:  "daily",
		RotationHours: 24,
		HandoffMS:     handoff,
		Members: []store.OnCallMember{
			{Label: "Alice"},
			{Label: "Bob"},
			{Label: "Carol"},
		},
	}

	// Day 0 -> Alice, Day 1 -> Bob, Day 2 -> Carol, Day 3 -> Alice (wrap), Day -1 -> Carol (negative wrap).
	if got := ResolveOnCall(sched, nil, handoff); got == nil || got.Label != "Alice" || got.Override {
		t.Fatalf("day 0 = %+v, want Alice", got)
	}
	if got := ResolveOnCall(sched, nil, handoff+24*3600*1000); got == nil || got.Label != "Bob" {
		t.Fatalf("day 1 = %+v, want Bob", got)
	}
	if got := ResolveOnCall(sched, nil, handoff+2*24*3600*1000); got == nil || got.Label != "Carol" {
		t.Fatalf("day 2 = %+v, want Carol", got)
	}
	if got := ResolveOnCall(sched, nil, handoff+3*24*3600*1000); got == nil || got.Label != "Alice" {
		t.Fatalf("day 3 = %+v, want Alice", got)
	}
	if got := ResolveOnCall(sched, nil, handoff-3600*1000); got == nil || got.Label != "Carol" {
		t.Fatalf("day -1h = %+v, want Carol", got)
	}

	// Active override wins; latest created wins when overlapping.
	ovs := []store.OnCallOverride{
		{ID: 1, Label: "Dave", StartMS: handoff, EndMS: handoff + 12*3600*1000, CreatedAt: 100},
		{ID: 2, Label: "Eve", StartMS: handoff + 2*3600*1000, EndMS: handoff + 6*3600*1000, CreatedAt: 200},
	}
	if got := ResolveOnCall(sched, ovs, handoff+3*3600*1000); got == nil || got.Label != "Eve" || !got.Override {
		t.Fatalf("override overlap = %+v, want Eve (override)", got)
	}
	if got := ResolveOnCall(sched, ovs, handoff+13*3600*1000); got == nil || got.Label != "Alice" || got.Override {
		t.Fatalf("after override = %+v, want Alice", got)
	}
}

func TestEscalationLifecycleAndAckStops(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "esc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ten, err := st.CreateTenant(ctx, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	ch1 := &store.Channel{TenantID: ten.ID, Name: "Primary", Kind: "webhook", Enabled: true}
	ch2 := &store.Channel{TenantID: ten.ID, Name: "Secondary", Kind: "webhook", Enabled: true}
	if err := st.CreateChannel(ctx, ch1); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateChannel(ctx, ch2); err != nil {
		t.Fatal(err)
	}
	pol := &store.EscalationPolicy{
		TenantID: ten.ID, Name: "Tiered", RepeatCount: 0, Enabled: true,
		Steps: []store.EscalationStep{
			{DelayMin: 5, TargetKind: "channel", TargetID: ch1.ID},
			{DelayMin: 10, TargetKind: "channel", TargetID: ch2.ID},
		},
	}
	if err := st.CreateEscalationPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	spy := &spyDispatcher{}
	eng := New(st, spy, nil)

	inc, _, err := st.OpenIncident(ctx, &store.Incident{
		TenantID: ten.ID, Fingerprint: "esc-1", Title: "Core down", Severity: "critical",
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.StartEscalationIfConfigured(ctx, ten.ID, &pol.ID, inc)

	// Before 5m: nothing fires.
	eng.ProcessDueEscalations(ctx, inc.OpenedAt+4*60_000)
	if spy.count() != 0 {
		t.Fatalf("expected 0 escalations before delay, got %d", spy.count())
	}
	// At 5m: step 1 fires.
	eng.ProcessDueEscalations(ctx, inc.OpenedAt+5*60_000)
	if spy.count() != 1 {
		t.Fatalf("expected step 1 escalation, got %d", spy.count())
	}
	// At 15m: step 2 fires and stops.
	eng.ProcessDueEscalations(ctx, inc.OpenedAt+15*60_000)
	if spy.count() != 2 {
		t.Fatalf("expected step 2 escalation, got %d", spy.count())
	}
	eng.ProcessDueEscalations(ctx, inc.OpenedAt+60*60_000)
	if spy.count() != 2 {
		t.Fatalf("expected stopped after last step, got %d", spy.count())
	}

	// Ack stops further escalations.
	inc2, _, err := st.OpenIncident(ctx, &store.Incident{
		TenantID: ten.ID, Fingerprint: "esc-2", Title: "Edge down", Severity: "warning",
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.StartEscalationIfConfigured(ctx, ten.ID, &pol.ID, inc2)
	if err := st.AckIncident(ctx, ten.ID, inc2.ID, 1); err != nil {
		t.Fatal(err)
	}
	eng.ProcessDueEscalations(ctx, inc2.OpenedAt+60*60_000)
	if spy.count() != 2 {
		t.Fatalf("acked incident should not escalate, got %d total", spy.count())
	}
}
