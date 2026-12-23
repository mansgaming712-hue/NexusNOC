package alert

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

type hookRec struct {
	mu    sync.Mutex
	calls []string
}

func (h *hookRec) IncidentChanged(tenantID, incidentID int64, kind, actor, _ string) {
	h.mu.Lock()
	h.calls = append(h.calls, fmt.Sprintf("%d/%d/%s/%s", tenantID, incidentID, kind, actor))
	h.mu.Unlock()
}

func TestIncidentHook(t *testing.T) {
	ctx := context.Background()
	st, e, _, m := setup(t)
	h := &hookRec{}
	e.Hook = h
	r := store.Rule{TenantID: m.TenantID, Name: "down", Metric: MetricDown, Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", Enabled: true}
	_ = st.CreateRule(ctx, &r)
	for _, lost := range []bool{true, true, true, false, false, false, false} {
		e.Observe(ctx, Observation{Monitor: m, Window: win(lost)})
	}
	inc, _ := st.ListIncidents(ctx, m.TenantID, "", 10)
	if len(inc) != 1 {
		t.Fatalf("incidents %d", len(inc))
	}
	want := []string{fmt.Sprintf("%d/%d/opened/system", m.TenantID, inc[0].ID), fmt.Sprintf("%d/%d/resolved/system", m.TenantID, inc[0].ID)}
	if fmt.Sprint(h.calls) != fmt.Sprint(want) {
		t.Fatalf("hook calls %v, want %v", h.calls, want)
	}
}
