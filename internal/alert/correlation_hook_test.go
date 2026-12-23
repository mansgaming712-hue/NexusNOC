package alert

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

func (h *hookRec) has(call string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.calls {
		if c == call {
			return true
		}
	}
	return false
}

func (h *hookRec) count(kind string, id int64) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.calls { // tenant/incident/kind/actor
		if p := strings.Split(c, "/"); len(p) == 4 && p[1] == strconv.FormatInt(id, 10) && p[2] == kind {
			n++
		}
	}
	return n
}

// Ticket integrations follow the incident hook: only incidents that notify
// on their own (standalone, root, released or inferred roots) open tickets;
// correlated and held alerts never do.
func TestIncidentHookFollowsCorrelation(t *testing.T) {
	f := newCorr(t)
	h := &hookRec{}
	f.e.Hook = h
	tn := f.gw.TenantID
	sw := f.monitor(tn, "switch", "192.0.2.10", itoa(f.gw.ID))
	srv := f.monitor(tn, "server", "192.0.2.20", itoa(f.gw.ID))
	f.rule(tn, nil, 2)
	f.obs(true, f.gw, sw, srv)
	f.obs(true, f.gw, sw, srv)
	root := f.incident(tn, f.gw)
	kidSw, kidSrv := f.incident(tn, sw), f.incident(tn, srv)
	if !kidSw.Silent || !kidSrv.Silent {
		t.Fatalf("children not correlated: %+v %+v", kidSw, kidSrv)
	}
	if h.count("opened", root.ID) != 1 || h.count("opened", kidSw.ID) != 0 || h.count("opened", kidSrv.ID) != 0 {
		t.Fatalf("only the root may open a ticket: %v", h.calls)
	}

	// The gateway and the switch recover; the server stays down, is held for a
	// window and then released, which opens its own ticket.
	f.obs(false, f.gw, sw)
	f.obs(true, srv)
	f.obs(false, f.gw, sw)
	f.obs(true, srv)
	if h.count("resolved", root.ID) != 1 {
		t.Fatalf("root recovery not passed on: %v", h.calls)
	}
	if h.count("opened", kidSrv.ID) != 0 {
		t.Fatalf("held child opened a ticket before the window ended: %v", h.calls)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	if x := f.incident(tn, srv); x.Correlation != store.CorrelationReleased || h.count("opened", x.ID) != 1 {
		t.Fatalf("released child did not open a ticket: %+v %v", x, h.calls)
	}
	if h.count("opened", kidSw.ID) != 0 {
		t.Fatalf("a child that recovered with its root opened a ticket: %v", h.calls)
	}
	f.obs(false, srv, srv)
	if h.count("resolved", kidSrv.ID) != 1 {
		t.Fatalf("released child recovery not passed on: %v", h.calls)
	}
}

func TestIncidentHookInferredRoot(t *testing.T) {
	f := newCorr(t)
	h := &hookRec{}
	f.e.Hook = h
	tn := f.gw.TenantID
	a := f.monitor(tn, "a", "192.0.2.41", itoa(f.gw.ID))
	b := f.monitor(tn, "b", "192.0.2.42", itoa(f.gw.ID))
	f.rule(tn, &a.ID, 1)
	f.rule(tn, &b.ID, 1)
	f.obs(true, f.gw, a, b)
	f.obs(true, f.gw, a, b)
	if len(h.calls) != 0 {
		t.Fatalf("held alerts reached the ticket hook: %v", h.calls)
	}
	f.advance(3 * time.Minute)
	f.e.SweepCorrelation(f.ctx)
	root := f.incident(tn, f.gw)
	if !h.has(fmt.Sprintf("%d/%d/opened/system", tn, root.ID)) || h.count("opened", f.incident(tn, a).ID) != 0 || h.count("opened", f.incident(tn, b).ID) != 0 {
		t.Fatalf("inferred root should be the only ticket: %v", h.calls)
	}
	f.obs(false, f.gw)
	f.e.SweepCorrelation(f.ctx)
	if !h.has(fmt.Sprintf("%d/%d/resolved/system", tn, root.ID)) {
		t.Fatalf("inferred root resolution not passed on: %v", h.calls)
	}
}
