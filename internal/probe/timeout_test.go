package probe

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// silentTCP accepts connections and never writes, like a hung service.
func silentTCP(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// silentUDP reads datagrams and never replies.
func silentUDP(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// Every probe must give up at its timeout against a service that accepts and
// then hangs, so one stuck target can't hold a worker.
func TestProbesTimeOutOnHungServices(t *testing.T) {
	pol := localPolicy(t)
	tcp, udp := silentTCP(t), silentUDP(t)
	const timeout = 400 * time.Millisecond
	cases := map[string]Prober{}
	add := func(name string, s Spec) {
		s.Timeout = timeout
		if s.Options == nil {
			s.Options = map[string]string{}
		}
		p, err := New(s, pol)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cases[name] = p
	}
	add("http", Spec{Kind: KindHTTP, Target: "http://127.0.0.1:" + strconv.Itoa(tcp) + "/"})
	add("dns-udp", Spec{Kind: KindDNS, Target: "x.test", Options: map[string]string{"server": "127.0.0.1:" + strconv.Itoa(udp)}})
	add("dns-tcp", Spec{Kind: KindDNS, Target: "x.test", Options: map[string]string{"server": "127.0.0.1:" + strconv.Itoa(tcp), "tcp": "true"}})
	cases["tls"] = &TLS{Host: "127.0.0.1", Port: tcp, Timeout: timeout, ServerName: "lab.test", Policy: pol}
	cases["ntp"] = &NTP{Host: "127.0.0.1", Port: udp, Timeout: timeout, Policy: pol}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			r := p.Probe(context.Background())
			took := time.Since(start)
			if r.OK {
				t.Fatalf("hung service reported OK: %+v", r)
			}
			if took > timeout+500*time.Millisecond {
				t.Fatalf("took %v with a %v timeout", took, timeout)
			}
			if r.RTT != 0 {
				t.Fatalf("timed-out probe has an RTT: %+v", r)
			}
		})
	}
}

// Cancelling the context (shutdown) stops a probe early.
func TestProbeStopsOnCancel(t *testing.T) {
	pol := localPolicy(t)
	tcp := silentTCP(t)
	p, err := New(Spec{Kind: KindHTTP, Target: "http://127.0.0.1:" + strconv.Itoa(tcp) + "/", Timeout: 10 * time.Second, Options: map[string]string{}}, pol)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := p.Probe(ctx)
	if r.OK || time.Since(start) > 2*time.Second {
		t.Fatalf("probe ignored cancellation: %+v after %v", r, time.Since(start))
	}
}
