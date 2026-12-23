package mtr

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

var loopback = net.ParseIP("127.0.0.1")

func newTestTracer(t *testing.T) *ICMPTracer {
	t.Helper()
	tr, err := NewICMPTracer(false)
	if err != nil {
		t.Skipf("raw ICMP not available: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func lostIn(t *testing.T, tr *ICMPTracer, hops int) (lost int, replies []Reply) {
	t.Helper()
	replies, err := tr.Round(context.Background(), loopback, hops, 2*time.Second)
	if err != nil {
		t.Error(err)
		return hops, nil
	}
	for _, r := range replies {
		if r.Lost {
			lost++
		}
	}
	return lost, replies
}

// The kernel gives the raw socket a copy of every ICMP packet the host receives. Unrelated pings between two rounds
// must not fill its buffer and push out the replies to the next round.
func TestUnrelatedICMPBetweenRoundsCausesNoLoss(t *testing.T) {
	tr := newTestTracer(t)
	other, err := icmp.ListenPacket("ip4:icmp", "127.0.0.1")
	if err != nil {
		t.Skip(err)
	}
	defer other.Close()
	for i := 0; i < 600; i++ {
		m := icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 1, Seq: i, Data: make([]byte, 16)}}
		b, _ := m.Marshal(nil)
		if _, err := other.WriteTo(b, &net.IPAddr{IP: loopback}); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := lostIn(t, tr, 30); n != 0 {
		t.Errorf("%d of 30 probes to loopback reported lost", n)
	}
}

// The time spent sending the probes for the later TTLs is not part of the first hop's round-trip time.
func TestRTTExcludesSendingLaterProbes(t *testing.T) {
	tr := newTestTracer(t)
	n, replies := lostIn(t, tr, 64) // sending takes at least 128 ms
	if n != 0 {
		t.Fatalf("%d of 64 probes lost", n)
	}
	if replies[0].RTT > 60*time.Millisecond {
		t.Errorf("loopback round-trip time at TTL 1 reported as %v", replies[0].RTT)
	}
}

// Every session's replies are copied to every other session's socket.
func TestParallelSessionsCauseNoLoss(t *testing.T) {
	var wg sync.WaitGroup
	for s := 0; s < 12; s++ {
		tr := newTestTracer(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := 0; round < 3; round++ {
				if n, _ := lostIn(t, tr, 30); n != 0 {
					t.Errorf("%d of 30 probes to loopback reported lost", n)
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
}

// Time Exceeded and other error messages pass the kernel filter when they quote this tracer's probe, and only then.
func TestErrorMessagesReachTheRightTracer(t *testing.T) {
	tr := newTestTracer(t)
	other, err := icmp.ListenPacket("ip4:icmp", "127.0.0.1")
	if err != nil {
		t.Skip(err)
	}
	defer other.Close()
	send := func(id, seq int) {
		probe, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("NocTower-mtr")}}).Marshal(nil)
		quoted := append([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 1, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1}, probe...)
		b, _ := (&icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quoted}}).Marshal(nil)
		if _, err := other.WriteTo(b, &net.IPAddr{IP: loopback}); err != nil {
			t.Fatal(err)
		}
	}
	r := &round{dst: net.ParseIP("192.0.2.1"), out: []Reply{{TTL: 1, Lost: true}, {TTL: 2, Lost: true}},
		sent: []time.Time{time.Now(), time.Now()}, seqToTTL: map[int]int{7: 1, 8: 2}, left: 2, done: make(chan struct{})}
	tr.mu.Lock()
	tr.cur = r
	tr.mu.Unlock()
	send(tr.id^1, 7)
	send(tr.id, 8)
	deadline := time.Now().Add(2 * time.Second)
	for {
		tr.mu.Lock()
		first, second := r.out[0], r.out[1]
		tr.mu.Unlock()
		if !second.Lost {
			if !first.Lost || second.Reached || !second.From.Equal(loopback) {
				t.Fatalf("replies %+v %+v", first, second)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the error message quoting this tracer's probe never arrived")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestIPv6LoopbackRound(t *testing.T) {
	tr, err := NewICMPTracer(true)
	if err != nil {
		t.Skipf("raw ICMPv6 not available: %v", err)
	}
	defer tr.Close()
	replies, err := tr.Round(context.Background(), net.IPv6loopback, 4, 2*time.Second)
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	for _, r := range replies {
		if r.Lost || !r.Reached {
			t.Errorf("reply %+v", r)
		}
	}
}
