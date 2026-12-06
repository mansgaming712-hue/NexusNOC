package routing

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/" + name + ".json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestRecordedRIPE(t *testing.T) {
	now := time.Date(2026, 12, 3, 14, 32, 0, 0, time.UTC)
	cases := []struct {
		endpoint string
		q        Query
	}{
		{"bgp-state", Query{Kind: "prefix", Resource: "193.0.0.0/21", At: "2025-01-01T00:00:00Z"}},
		{"bgp-updates", Query{Kind: "events", Resource: "84.205.64.0/24", At: "2025-01-01T08:00:00Z"}},
		{"announced-prefixes", Query{Kind: "asn", Resource: "3333", At: "2025-01-02T00:00:00Z"}},
		{"rpki-validation", Query{Kind: "rpki", Resource: "3333", Prefix: "193.0.0.0/21"}},
	}
	for _, tc := range cases {
		t.Run(tc.endpoint, func(t *testing.T) {
			d, err := decode(tc.q, tc.endpoint, fixture(t, tc.endpoint), now)
			if err != nil || d.Status != "available" {
				t.Fatal(d, err)
			}
			switch tc.q.Kind {
			case "events":
				if len(d.Routes) != 2 || d.Routes[0].Type != "announcement" || *d.Routes[0].Origin != 12654 || d.Routes[1].Type != "withdrawal" || d.Routes[1].Origin != nil {
					t.Fatal("event evidence")
				}
			case "prefix":
				if len(d.Routes) != 2 || d.Routes[0].Collector != "RRC00" || *d.Routes[0].Origin != 3333 {
					t.Fatal("RIB evidence")
				}
			case "asn":
				if len(d.Prefixes) != 7 {
					t.Fatal("prefix periods")
				}
			case "rpki":
				if d.Validation.State != "valid" {
					t.Fatal("validation")
				}
			}
		})
	}
}
func TestRPKIStatesAndFreshness(t *testing.T) {
	raw := fixture(t, "rpki-validation")
	q := Query{Kind: "rpki", Resource: "3333", Prefix: "193.0.0.0/21"}
	for wire, want := range map[string]string{"valid": "valid", "invalid_asn": "invalid", "invalid_length": "invalid", "unknown": "not_found", "unsupported": ""} {
		var e map[string]any
		if json.Unmarshal(raw, &e) != nil {
			t.Fatal()
		}
		e["data"].(map[string]any)["status"] = wire
		b, _ := json.Marshal(e)
		r, err := decode(q, "rpki-validation", b, time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
		if want == "" {
			if err == nil {
				t.Fatal("unknown status accepted")
			}
			continue
		}
		if err != nil || r.Validation.State != want || r.Status != "stale" {
			t.Fatal(r, err)
		}
	}
}

type fakeProvider struct {
	calls int
	err   error
}

func (f *fakeProvider) Lookup(ctx context.Context, q Query) (Result, error) {
	f.calls++
	return Result{Resource: q.Resource, Status: "available"}, f.err
}
func TestCacheOutageAndBudget(t *testing.T) {
	f := &fakeProvider{}
	s := New(f)
	now := time.Now()
	s.Now = func() time.Time { return now }
	q := Query{Kind: "asn", Resource: "AS3333"}
	for range 2 {
		if _, err := s.Lookup(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	if f.calls != 1 {
		t.Fatal("cache miss")
	}
	if _, err := s.Lookup(context.Background(), Query{Kind: "asn", Resource: "3334"}); !errors.Is(err, ErrLimited) {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	f.err = ErrUnavailable
	r, err := s.Lookup(context.Background(), q)
	if err != nil || r.Status != "stale" || r.Reason == "" {
		t.Fatal(r, err)
	}
	if _, err := Canonical(Query{Kind: "prefix", Resource: "127.0.0.1/32"}, now); err == nil {
		t.Fatal("private query")
	}
}
func TestLivePublicProvider(t *testing.T) {
	if os.Getenv("NEXUSNOC_TEST_RIPE") != "1" {
		t.Skip("opt-in public provider check")
	}
	p := NewRIPE()
	for _, q := range []Query{{Kind: "rpki", Resource: "3333", Prefix: "193.0.0.0/21"}, {Kind: "prefix", Resource: "193.0.0.0/21", At: "2025-01-01T00:00:00Z"}, {Kind: "events", Resource: "84.205.64.0/24", At: "2025-01-01T03:00:00Z"}, {Kind: "asn", Resource: "3333", At: "2025-01-02T00:00:00Z"}} {
		r, err := p.Lookup(context.Background(), q)
		if err != nil || !strings.HasPrefix(r.Provider, "RIPEstat") {
			t.Fatal(q.Kind, err)
		}
		t.Logf("%s status=%s routes=%d prefix periods=%d", q.Kind, r.Status, len(r.Routes), len(r.Prefixes))
		time.Sleep(time.Second)
	}
}

func TestChangeEvidenceAndWithdrawalGap(t *testing.T) {
	now := time.Now()
	a, b := uint32(3333), uint32(12654)
	row := Route{Peer: "192.0.2.1", Collector: "RRC00", Prefix: "193.0.0.0/21", At: now, Path: []uint32{1, a}, Origin: &a, Type: "announcement"}
	other := row
	other.Peer = "192.0.2.2"
	other.Origin = &b
	other.Path = []uint32{2, b}
	changed := row
	changed.At = now.Add(time.Minute)
	changed.Path = []uint32{1, b}
	changed.Origin = &b
	withdrawn := changed
	withdrawn.Type = "withdrawal"
	withdrawn.At = now.Add(2 * time.Minute)
	resumed := row
	resumed.At = now.Add(3 * time.Minute)
	events := Result{Kind: "events", Routes: []Route{resumed, withdrawn, changed, row, other}}
	summarize(&events)
	if len(events.Changes) != 1 || events.Changes[0].Kind != "origin_change" || events.Changes[0].Peer != row.Peer {
		t.Fatal(events.Changes)
	}
	rib := Result{Kind: "prefix", Routes: []Route{row, row, other}}
	summarize(&rib)
	if len(rib.Visibility) != 1 || rib.Visibility[0].Peers != 2 || len(rib.Visibility[0].Origins) != 2 {
		t.Fatal(rib.Visibility)
	}
}
