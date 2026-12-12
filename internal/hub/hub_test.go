package hub

import (
	"strings"
	"testing"
)

func TestTenantPartitioning(t *testing.T) {
	h := New()
	a, cancelA := h.Subscribe(1)
	b, cancelB := h.Subscribe(2)
	defer cancelA()
	defer cancelB()
	h.Publish(Event{TenantID: 1, Type: "sample", Data: map[string]int{"x": 1}})
	select {
	case got := <-a:
		if !strings.Contains(string(got), `"sample"`) {
			t.Fatal(string(got))
		}
	default:
		t.Fatal("tenant 1 did not receive")
	}
	select {
	case got := <-b:
		t.Fatalf("tenant 2 received tenant 1 event: %s", got)
	default:
	}
}

func TestSlowSubscriberDrops(t *testing.T) {
	h := New()
	_, cancel := h.Subscribe(1)
	for i := 0; i < 300; i++ {
		h.Publish(Event{TenantID: 1, Type: "x"})
	}
	if h.Dropped.Load() != 44 {
		t.Fatalf("dropped %d", h.Dropped.Load())
	}
	cancel()
	cancel() // idempotent
	if h.Subscribers() != 0 {
		t.Fatal("subscriber not removed")
	}
}

func TestSubscribeLimitedCaps(t *testing.T) {
	h := New()
	_, c1, ok := h.SubscribeLimited(1, 3, 2)
	if !ok {
		t.Fatal("first subscription refused")
	}
	_, _, ok = h.SubscribeLimited(1, 3, 2)
	if !ok {
		t.Fatal("second subscription refused")
	}
	if _, _, ok := h.SubscribeLimited(1, 3, 2); ok {
		t.Fatal("per-tenant cap not applied")
	}
	if _, _, ok := h.SubscribeLimited(2, 3, 2); !ok {
		t.Fatal("other tenant refused below the total cap")
	}
	if _, _, ok := h.SubscribeLimited(3, 3, 2); ok {
		t.Fatal("total cap not applied")
	}
	c1()
	if _, _, ok := h.SubscribeLimited(1, 3, 2); !ok {
		t.Fatal("slot not freed after cancel")
	}
}
