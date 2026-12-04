package routing

import (
	"testing"
	"time"
)

func TestWatchCountsOnlySupportedObservations(t *testing.T) {
	now := time.Now()
	from := now.Add(-time.Hour)
	w := Watch{Kind: "prefix", Prefix: "193.0.0.0/21", ASN: 3333}
	r := Result{Status: "available", Start: &from, End: &now, Visibility: []Visibility{{Prefix: w.Prefix, Peers: 10, Origins: []uint32{3333, 1103}}}}
	s := signals(w, r)
	if s.Values["bgp_unexpected_origin"] != 1 || s.Values["bgp_origin_count"] != 2 || s.Values["bgp_visible_peers"] != 10 {
		t.Fatal(s)
	}
	r.Status = "stale"
	if len(signals(w, r).Values) != 0 {
		t.Fatal("stale data evaluated")
	}
	r.Status = "available"
	r.Visibility = nil
	if len(signals(w, r).Values) != 0 {
		t.Fatal("missing RIB counted as zero")
	}
	w.Kind = "events"
	r.Routes = []Route{{Prefix: w.Prefix, Type: "withdrawal"}, {Prefix: "193.0.1.0/24", Type: "announcement"}, {Prefix: "193.0.1.0/24", Type: "announcement"}}
	r.Changes = []Change{{Prefix: w.Prefix}}
	s = signals(w, r)
	if s.Values["bgp_withdrawals"] != 1 || s.Values["bgp_more_specifics"] != 1 || s.Values["bgp_path_changes"] != 1 {
		t.Fatal(s)
	}
}
