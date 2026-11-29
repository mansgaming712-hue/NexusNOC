package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// ICMP sends one ICMP echo request and waits for the matching reply.
//
// It first tries an unprivileged datagram ICMP socket (Linux ping_group_range,
// macOS), then a raw socket (needs root or CAP_NET_RAW).
type ICMP struct {
	Host    string
	Timeout time.Duration
	IPv6    bool
	Policy  *policy.Policy
}

var icmpSeq atomic.Uint32

// ListenICMP opens an ICMP socket, preferring unprivileged mode. The returned
// bool is true when the socket is a datagram (unprivileged) socket.
func ListenICMP(v6 bool) (*icmp.PacketConn, bool, error) {
	dgram, raw, addr := "udp4", "ip4:icmp", "0.0.0.0"
	if v6 {
		dgram, raw, addr = "udp6", "ip6:ipv6-icmp", "::"
	}
	if c, err := icmp.ListenPacket(dgram, addr); err == nil {
		return c, true, nil
	}
	c, err := icmp.ListenPacket(raw, addr)
	if err != nil {
		return nil, false, err
	}
	return c, false, nil
}

func (p *ICMP) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	ip, err := resolveAllowed(ctx, p.Host, p.IPv6, p.Policy)
	if err != nil {
		return Fail(err)
	}
	v6 := ip.To4() == nil
	conn, dgram, err := ListenICMP(v6)
	if err != nil {
		return Fail(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	seq := int(icmpSeq.Add(1) & 0xffff)
	id := os.Getpid() & 0xffff
	var typ icmp.Type = ipv4.ICMPTypeEcho
	proto := 1
	if v6 {
		typ, proto = ipv6.ICMPTypeEchoRequest, 58
	}
	msg := icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: nonce}}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return Fail(err)
	}
	var dst net.Addr = &net.IPAddr{IP: ip}
	if dgram {
		dst = &net.UDPAddr{IP: ip}
	}
	start := time.Now()
	if _, err := conn.WriteTo(wb, dst); err != nil {
		return Fail(err)
	}
	rb := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			if ctx.Err() != nil {
				return Result{OK: false, Error: "timeout"}
			}
			return Fail(err)
		}
		rtt := time.Since(start)
		rm, err := icmp.ParseMessage(proto, rb[:n])
		if err != nil {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok || !isEchoReply(rm.Type) {
			continue
		}
		// Datagram sockets rewrite the ID, so match on seq + random payload.
		if echo.Seq != seq || !bytes.Equal(echo.Data, nonce) {
			continue
		}
		if !sameIP(peer, ip) {
			continue
		}
		return Result{OK: true, RTT: rtt, Detail: map[string]any{"address": ip.String()}}
	}
}

func isEchoReply(t icmp.Type) bool {
	return t == ipv4.ICMPTypeEchoReply || t == ipv6.ICMPTypeEchoReply
}

func sameIP(a net.Addr, ip net.IP) bool {
	switch v := a.(type) {
	case *net.IPAddr:
		return v.IP.Equal(ip)
	case *net.UDPAddr:
		return v.IP.Equal(ip)
	}
	return false
}

// ErrNeedRaw is returned when a feature needs a raw ICMP socket.
var ErrNeedRaw = errors.New("raw ICMP socket required (run as root or grant CAP_NET_RAW)")
