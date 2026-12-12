package api

import (
	"context"
	"fmt"
	"github.com/mansgaming712-hue/nexusnoc/internal/routing"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
	"strconv"
	"testing"
	"time"
)

type watchFixture struct {
	now   time.Time
	state string
}

func (f *watchFixture) Lookup(_ context.Context, q routing.Query) (routing.Result, error) {
	if f.state == "outage" {
		return routing.Result{}, routing.ErrUnavailable
	}
	return routing.Result{Provider: "Controlled validator", Status: "available", Produced: f.now, Kind: "rpki", Resource: q.Resource, Prefix: q.Prefix, Validation: &routing.Validation{State: f.state, Reason: "fixture verdict"}}, nil
}
func TestScheduledRoutingIncidentLifecycle(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.setup()
	other := createTenantUser(t, a, "Other routing tenant", "other-routing@example.test", store.RoleTenantAdmin)
	rule := store.Rule{TenantID: 1, Name: "RPKI observation", Metric: "bgp_rpki_invalid", Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "warning", Enabled: true}
	if err := e.st.CreateRule(ctx, &rule); err != nil {
		t.Fatal(err)
	}
	f := &watchFixture{now: time.Now().UTC(), state: "invalid"}
	watches := e.api.Watches
	watches.Routing = routing.New(f)
	watches.Routing.Now = func() time.Time { return f.now }
	const path = "/api/v1/routing/watches"
	in := map[string]any{"kind": "rpki", "prefix": "193.0.4.1/21", "expected_asn": 3333}
	status, b, _ := a.do("POST", path, in)
	must(t, status, 201, b)
	id := int64(b["id"].(float64))
	target := path + "/" + strconv.FormatInt(id, 10)
	status, b, _ = a.do("POST", path, in)
	must(t, status, 409, b)
	status, b, _ = other.do("GET", path, nil)
	must(t, status, 200, b)
	if len(b["items"].([]any)) != 0 {
		t.Fatal("watch tenant leak")
	}
	status, b, _ = other.do("DELETE", target, nil)
	must(t, status, 404, b)
	tick := func() {
		t.Helper()
		if err := watches.Tick(ctx, f.now); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		var state string
		if err := e.st.DB.QueryRow("SELECT status FROM incidents WHERE fingerprint=?", fmt.Sprintf("bgp:1:%d:%d", id, rule.ID)).Scan(&state); err != nil || state != want {
			t.Fatal(state, err)
		}
	}
	tick()
	check("open")
	tick()
	check("open")
	f.now = f.now.Add(2 * time.Hour)
	f.state = "outage"
	tick()
	check("open")
	list, err := watches.List(ctx, 1)
	if err != nil || len(list) != 1 || list[0].Status != "stale" || list[0].Prefix != "193.0.0.0/21" {
		t.Fatal(list, err)
	}
	// Serving cached evidence must not delay the next attempt after an outage.
	outage := f.now
	f.now = outage.Add(15*time.Minute - time.Second)
	f.state = "valid"
	tick()
	check("open")
	f.now = outage.Add(15 * time.Minute)
	f.state = "not_found"
	tick()
	check("open")
	list, err = watches.List(ctx, 1)
	if err != nil || len(list) != 1 || list[0].Attempted != f.now.UnixMilli() || list[0].Status != "no_evidence" {
		t.Fatal("expected retry after 15 minutes with no usable evidence", err)
	}
	f.now = f.now.Add(2 * time.Hour)
	f.state = "valid"
	tick()
	check("resolved")
	status, b, _ = a.do("DELETE", target, nil)
	must(t, status, 204, b)
}
