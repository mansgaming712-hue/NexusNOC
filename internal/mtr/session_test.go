package mtr

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// path builds a round where hop i answers from addrs[i] ("" = no answer) and
// the last address is the destination.
func path(rtts []float64, addrs []string, lose map[int]bool) []Reply {
	out := make([]Reply, len(addrs))
	for i, a := range addrs {
		ttl := i + 1
		if a == "" || lose[ttl] {
			out[i] = Reply{TTL: ttl, Lost: true}
			continue
		}
		out[i] = Reply{TTL: ttl, From: net.ParseIP(a), RTT: time.Duration(rtts[i] * float64(time.Millisecond)), Reached: i == len(addrs)-1}
	}
	return out
}

func TestRateLimitedIntermediateHop(t *testing.T) {
	s := NewSession("dst.test", "192.0.2.9")
	addrs := []string{"10.0.0.1", "198.51.100.1", "198.51.100.2", "192.0.2.9"}
	rtts := []float64{1, 8, 12, 15}
	for i := 0; i < 60; i++ {
		lose := map[int]bool{}
		if i%2 == 0 {
			lose[2] = true // hop 2 drops half its own replies
		}
		s.Record(time.Now(), path(rtts, addrs, lose))
	}
	snap := s.Snapshot()
	if snap.DestTTL != 4 || len(snap.Hops) != 4 {
		t.Fatalf("dest/hops wrong: %d %d", snap.DestTTL, len(snap.Hops))
	}
	h2 := snap.Hops[1]
	if h2.Summary.LossPct != 50 || !strings.Contains(h2.Note, "rate limiting") {
		t.Fatalf("hop 2 not flagged as rate limiting: %+v", h2)
	}
	if snap.EndToEndLoss == nil || *snap.EndToEndLoss != 0 {
		t.Fatalf("end-to-end loss should be 0: %v", snap.EndToEndLoss)
	}
	if !strings.HasPrefix(snap.Confidence, "high") {
		t.Fatalf("confidence: %s", snap.Confidence)
	}
	if snap.Hops[3].Summary.AvgMs == nil || *snap.Hops[3].Summary.AvgMs != 15 {
		t.Fatalf("dest avg wrong: %+v", snap.Hops[3].Summary)
	}
}

func TestForwardingLossPropagates(t *testing.T) {
	s := NewSession("dst.test", "192.0.2.9")
	addrs := []string{"10.0.0.1", "198.51.100.1", "192.0.2.9"}
	for i := 0; i < 20; i++ {
		lose := map[int]bool{}
		if i%4 == 0 {
			lose[2], lose[3] = true, true
		}
		s.Record(time.Now(), path([]float64{1, 5, 9}, addrs, lose))
	}
	snap := s.Snapshot()
	if !strings.Contains(snap.Hops[1].Note, "forwarding loss") {
		t.Fatalf("hop 2 note: %q", snap.Hops[1].Note)
	}
	if snap.EndToEndLoss == nil || *snap.EndToEndLoss != 25 {
		t.Fatalf("e2e loss: %v", snap.EndToEndLoss)
	}
}

func TestSilentHopAndECMPAndRouteChange(t *testing.T) {
	s := NewSession("dst.test", "192.0.2.9")
	for i := 0; i < 10; i++ {
		hop3 := "198.51.100.3"
		if i%2 == 1 {
			hop3 = "198.51.100.4" // ECMP alternation
		}
		s.Record(time.Now(), path([]float64{1, 0, 7, 9}, []string{"10.0.0.1", "", hop3, "192.0.2.9"}, nil))
	}
	// A brand new responder appears at hop 1.
	s.Record(time.Now(), path([]float64{1, 0, 7, 9}, []string{"10.9.9.9", "", "198.51.100.3", "192.0.2.9"}, nil))
	// Path becomes one hop longer.
	s.Record(time.Now(), path([]float64{1, 0, 7, 8, 9}, []string{"10.9.9.9", "", "198.51.100.3", "203.0.113.1", "192.0.2.9"}, nil))
	snap := s.Snapshot()
	if !strings.Contains(snap.Hops[1].Note, "does not answer") {
		t.Fatalf("silent hop note: %q", snap.Hops[1].Note)
	}
	if len(snap.Hops[2].Addrs) < 2 || !strings.Contains(snap.Hops[2].Note, "multiple responders") {
		t.Fatalf("ECMP not detected: %+v", snap.Hops[2])
	}
	var newResp, length bool
	for _, c := range snap.Changes {
		if c.TTL == 1 && c.After == "10.9.9.9" {
			newResp = true
		}
		if c.Reason == "path length changed" && c.After == "5 hops" {
			length = true
		}
	}
	if !newResp || !length {
		t.Fatalf("route changes not detected: %+v", snap.Changes)
	}
	if snap.DestTTL != 5 {
		t.Fatalf("dest ttl %d", snap.DestTTL)
	}
}

func TestEnrichment(t *testing.T) {
	s := NewSession("d", "192.0.2.9")
	s.Record(time.Now(), path([]float64{1, 2}, []string{"10.0.0.1", "192.0.2.9"}, nil))
	if got := s.Unenriched(); len(got) != 2 {
		t.Fatalf("unenriched: %v", got)
	}
	s.SetEnrichment("192.0.2.9", Enrichment{Hostname: "dst.test", ASN: "AS64500", Owner: "TEST-NET"})
	snap := s.Snapshot()
	if snap.Hops[1].Hostname != "dst.test" || snap.Hops[1].ASN != "AS64500" {
		t.Fatalf("enrichment missing: %+v", snap.Hops[1])
	}
	if !strings.HasPrefix(snap.Confidence, "low") {
		t.Fatal("1 round should be low confidence")
	}
}

func TestInnerEcho(t *testing.T) {
	ip := make([]byte, 28)
	ip[0] = 0x45
	ip[20] = 8
	ip[24], ip[25], ip[26], ip[27] = 0x12, 0x34, 0x00, 0x07
	id, seq, ok := innerEcho(ip, false)
	if !ok || id != 0x1234 || seq != 7 {
		t.Fatalf("v4 inner: %d %d %v", id, seq, ok)
	}
	if _, _, ok := innerEcho(ip[:10], false); ok {
		t.Fatal("short data accepted")
	}
	v6 := make([]byte, 48)
	v6[0] = 0x60
	v6[40] = 128
	v6[44], v6[45], v6[47] = 0xab, 0xcd, 3
	if id, seq, ok := innerEcho(v6, true); !ok || id != 0xabcd || seq != 3 {
		t.Fatal("v6 inner wrong")
	}
	ip[20] = 0 // echo reply quoted, not request
	if _, _, ok := innerEcho(ip, false); ok {
		t.Fatal("non-request accepted")
	}
}

func TestICMPTracerLoopback(t *testing.T) {
	tr, err := NewICMPTracer(false)
	if err != nil {
		t.Skipf("raw ICMP not available: %v", err)
	}
	defer tr.Close()
	replies, err := tr.Round(context.Background(), net.ParseIP("127.0.0.1"), 3, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !replies[0].Reached || replies[0].Lost {
		t.Fatalf("loopback should be reached at TTL 1: %+v", replies[0])
	}
}
