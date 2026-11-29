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
	"time"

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
	return t, nil
}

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
	out := make([]Reply, maxTTL)
	sent := make([]time.Time, maxTTL)
	seqToTTL := make(map[int]int, maxTTL)
	for i := range out {
		out[i] = Reply{TTL: i + 1, Lost: true}
	}
	var typ icmp.Type = ipv4.ICMPTypeEcho
	proto := 1
	if t.v6 {
		typ, proto = ipv6.ICMPTypeEchoRequest, 58
	}
	for ttl := 1; ttl <= maxTTL; ttl++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.seq++
		seq := int(t.seq)
		seqToTTL[seq] = ttl
		msg := icmp.Message{Type: typ, Body: &icmp.Echo{ID: t.id, Seq: seq, Data: []byte("NexusNOC-mtr")}}
		wb, err := msg.Marshal(nil)
		if err != nil {
			return nil, err
		}
		if err := t.setTTL(ttl); err != nil {
			return nil, err
		}
		sent[ttl-1] = time.Now()
		if _, err := t.conn.WriteTo(wb, &net.IPAddr{IP: dst}); err != nil {
			return nil, err
		}
		time.Sleep(2 * time.Millisecond)
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = t.conn.SetReadDeadline(deadline)
	answered := 0
	buf := make([]byte, 1500)
	for answered < maxTTL {
		n, peer, err := t.conn.ReadFrom(buf)
		if err != nil {
			break // deadline: everything unanswered stays lost
		}
		now := time.Now()
		m, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		from := peerIP(peer)
		var seq int
		reached := false
		switch body := m.Body.(type) {
		case *icmp.Echo:
			if !(m.Type == ipv4.ICMPTypeEchoReply || m.Type == ipv6.ICMPTypeEchoReply) || body.ID != t.id || !from.Equal(dst) {
				continue
			}
			seq, reached = body.Seq, true
		case *icmp.TimeExceeded:
			id, s, ok := innerEcho(body.Data, t.v6)
			if !ok || id != t.id {
				continue
			}
			seq = s
		case *icmp.DstUnreach:
			id, s, ok := innerEcho(body.Data, t.v6)
			if !ok || id != t.id {
				continue
			}
			seq = s
		default:
			continue
		}
		ttl, ok := seqToTTL[seq]
		if !ok || !out[ttl-1].Lost {
			continue
		}
		out[ttl-1] = Reply{TTL: ttl, From: from, RTT: now.Sub(sent[ttl-1]), Reached: reached}
		answered++
	}
	return out, nil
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
