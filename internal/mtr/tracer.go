// Package mtr implements continuous traceroute (MTR-style) measurement.
//
// A Tracer sends one probe per TTL per round. A Session accumulates rounds
// into per-hop statistics, tracks which addresses answered at each TTL (ECMP),
// detects route changes, and annotates hops whose loss is most likely ICMP
// rate limiting rather than forwarding loss.
package mtr

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Reply is the outcome of one probe at one TTL.
type Reply struct {
	TTL     int           `json:"ttl"`
	From    net.IP        `json:"from,omitempty"`
	RTT     time.Duration `json:"rtt_ns"`
	Lost    bool          `json:"lost"`
	Reached bool          `json:"reached"` // reply came from the destination
}

// Tracer runs one round: probes TTL 1..maxTTL and returns one Reply per TTL.
type Tracer interface {
	Round(ctx context.Context, dst net.IP, maxTTL int, timeout time.Duration) ([]Reply, error)
	Close() error
}

// ICMPTracer sends ICMP echo requests with increasing TTL over a raw socket.
// It needs root or CAP_NET_RAW: unprivileged ping sockets do not deliver the
// Time Exceeded messages that intermediate routers send.
type ICMPTracer struct {
	v6   bool
	conn *icmp.PacketConn
	id   int
	seq  uint16

	mu  sync.Mutex
	cur *round // the round collecting replies, nil between rounds
}

// round collects the replies to one Round call. ICMPTracer.mu guards it.
type round struct {
	dst      net.IP
	out      []Reply
	sent     []time.Time
	seqToTTL map[int]int
	left     int
	done     chan struct{} // closed once every probe is answered
}

// NewICMPTracer opens a raw ICMP socket for the address family of dst.
func NewICMPTracer(v6 bool) (*ICMPTracer, error) {
	network, addr := "ip4:icmp", "0.0.0.0"
	if v6 {
		network, addr = "ip6:ipv6-icmp", "::"
	}
	c, err := icmp.ListenPacket(network, addr)
	if err != nil {
		return nil, err
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	t := &ICMPTracer{v6: v6, conn: c, id: int(binary.BigEndian.Uint16(b[:]))}
	if v6 {
		var f ipv6.ICMPFilter
		f.SetAll(true)
		f.Accept(ipv6.ICMPTypeEchoReply)
		f.Accept(ipv6.ICMPTypeTimeExceeded)
		f.Accept(ipv6.ICMPTypeDestinationUnreachable)
		_ = c.IPv6PacketConn().SetICMPFilter(&f)
	}
	if !v6 {
		t.filterOwn()
	}
	go t.read()
	return t, nil
}

// filterOwn asks the kernel to queue only answers to this IPv4 tracer's own probes, so a flood of other ICMP traffic
// can't push them out of the socket's buffer. It works on Linux only; elsewhere the error is ignored and read sorts
// the packets out alone. IPv6 sockets rely on their message type filter.
func (t *ICMPTracer) filterOwn() {
	// Offsets count from the start of the ICMP message: X holds the length of the IPv4 header in front of it. An error
	// message quotes the probe, starting with its IPv4 header, from offset 8.
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadMemShift{Off: 0},
		bpf.LoadIndirect{Off: 0, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0, SkipFalse: 2},
		bpf.LoadIndirect{Off: 4, Size: 2}, // echo reply: its own ID
		bpf.Jump{Skip: 3},
		bpf.LoadIndirect{Off: 8, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x45, SkipTrue: 2}, // unusual quoted header: let read decide
		bpf.LoadIndirect{Off: 8 + 20 + 4, Size: 2},                 // error: the ID of the quoted probe
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(t.id), SkipTrue: 1},
		bpf.RetConstant{Val: 1 << 16},
		bpf.RetConstant{Val: 0},
	})
	if err == nil {
		_ = t.conn.IPv4PacketConn().SetBPF(prog)
	}
}

// Close closes the socket, which also ends the reader.
func (t *ICMPTracer) Close() error { return t.conn.Close() }

func (t *ICMPTracer) setTTL(ttl int) error {
	if t.v6 {
		return t.conn.IPv6PacketConn().SetHopLimit(ttl)
	}
	return t.conn.IPv4PacketConn().SetTTL(ttl)
}

// Round sends one echo per TTL (spaced a few ms apart to stay gentle) and
// collects replies until all TTLs answered or timeout elapses.
func (t *ICMPTracer) Round(ctx context.Context, dst net.IP, maxTTL int, timeout time.Duration) ([]Reply, error) {
	if maxTTL < 1 || maxTTL > 64 {
		return nil, errors.New("max hops must be 1-64")
	}
	r := &round{dst: dst, out: make([]Reply, maxTTL), sent: make([]time.Time, maxTTL),
		seqToTTL: make(map[int]int, maxTTL), left: maxTTL, done: make(chan struct{})}
	for i := range r.out {
		r.out[i] = Reply{TTL: i + 1, Lost: true}
	}
	t.mu.Lock()
	t.cur = r
	t.mu.Unlock()
	// Once cur is cleared the reader no longer touches r, so its results can be returned.
	defer func() {
		t.mu.Lock()
		t.cur = nil
		t.mu.Unlock()
	}()
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if t.v6 {
		typ = ipv6.ICMPTypeEchoRequest
	}
	for ttl := 1; ttl <= maxTTL; ttl++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.seq++
		seq := int(t.seq)
		msg := icmp.Message{Type: typ, Body: &icmp.Echo{ID: t.id, Seq: seq, Data: []byte("NexusNOC-mtr")}}
		wb, err := msg.Marshal(nil)
		if err != nil {
			return nil, err
		}
		if err := t.setTTL(ttl); err != nil {
			return nil, err
		}
		t.mu.Lock()
		r.seqToTTL[seq] = ttl
		r.sent[ttl-1] = time.Now()
		t.mu.Unlock()
		if _, err := t.conn.WriteTo(wb, &net.IPAddr{IP: dst}); err != nil {
			return nil, err
		}
		time.Sleep(2 * time.Millisecond)
	}
	wait := time.NewTimer(timeout)
	defer wait.Stop()
	select {
	case <-r.done:
	case <-wait.C: // everything unanswered stays lost
	case <-ctx.Done():
	}
	return r.out, nil
}

// read takes packets off the socket for as long as it is open. The kernel hands a raw socket a copy of every ICMP
// packet the host receives, so it must be emptied between rounds too: otherwise unrelated pings fill its buffer and
// the replies to the next round are dropped. Reading while probes are still being sent also keeps the sending time
// of the later probes out of the round-trip times of the earlier ones.
func (t *ICMPTracer) read() {
	buf := make([]byte, 1500)
	for {
		n, peer, err := t.conn.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond) // don't spin on a repeating socket error
			continue
		}
		t.handle(buf[:n], peerIP(peer), time.Now())
	}
}

// handle matches one received packet to a probe of the current round.
func (t *ICMPTracer) handle(pkt []byte, from net.IP, now time.Time) {
	proto := 1
	if t.v6 {
		proto = 58
	}
	m, err := icmp.ParseMessage(proto, pkt)
	if err != nil {
		return
	}
	id, seq, ok, reached := 0, 0, false, false
	switch body := m.Body.(type) {
	case *icmp.Echo:
		if m.Type == ipv4.ICMPTypeEchoReply || m.Type == ipv6.ICMPTypeEchoReply {
			id, seq, ok, reached = body.ID, body.Seq, true, true
		}
	case *icmp.TimeExceeded:
		id, seq, ok = innerEcho(body.Data, t.v6)
	case *icmp.DstUnreach:
		id, seq, ok = innerEcho(body.Data, t.v6)
	}
	if !ok || id != t.id {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.cur
	if r == nil || (reached && !from.Equal(r.dst)) {
		return
	}
	ttl, ok := r.seqToTTL[seq]
	if !ok || !r.out[ttl-1].Lost {
		return
	}
	r.out[ttl-1] = Reply{TTL: ttl, From: from, RTT: now.Sub(r.sent[ttl-1]), Reached: reached}
	if r.left--; r.left == 0 {
		close(r.done)
	}
}

func peerIP(a net.Addr) net.IP {
	if ia, ok := a.(*net.IPAddr); ok {
		return ia.IP
	}
	return nil
}

// innerEcho extracts the ID and sequence of the echo request quoted inside an
// ICMP error message (original IP header followed by at least 8 bytes).
func innerEcho(data []byte, v6 bool) (id, seq int, ok bool) {
	off := 40
	if !v6 {
		if len(data) < 20 || data[0]>>4 != 4 {
			return 0, 0, false
		}
		off = int(data[0]&0x0f) * 4
	} else if len(data) < 40 || data[0]>>4 != 6 {
		return 0, 0, false
	}
	if len(data) < off+8 {
		return 0, 0, false
	}
	inner := data[off:]
	wantType := byte(8)
	if v6 {
		wantType = 128
	}
	if inner[0] != wantType {
		return 0, 0, false
	}
	return int(binary.BigEndian.Uint16(inner[4:6])), int(binary.BigEndian.Uint16(inner[6:8])), true
}
