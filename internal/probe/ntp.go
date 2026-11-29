package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

// NTP sends one SNTP client request (RFC 4330, mode 3) over UDP/123 and
// validates the reply. It is a protocol-aware UDP check: a reply only counts
// when it is a well-formed server response to our transmit timestamp.
type NTP struct {
	Host    string
	Port    int // default 123; tests override
	Timeout time.Duration
	Policy  *policy.Policy
}

const ntpEpochOffset = 2208988800 // seconds between 1900 and 1970

func toNTP(t time.Time) uint64 {
	sec := uint64(t.Unix() + ntpEpochOffset)   // #nosec G115 -- wall-clock times are after 1900
	frac := uint64(t.Nanosecond()) << 32 / 1e9 // #nosec G115 -- Nanosecond is in [0, 1e9)
	return sec<<32 | frac
}

func fromNTP(v uint64) time.Time {
	sec := int64(v>>32) - ntpEpochOffset
	nsec := int64((v & 0xffffffff) * 1e9 >> 32)
	return time.Unix(sec, nsec)
}

// ParseNTPReply validates a 48+ byte reply against the origin timestamp we sent.
func ParseNTPReply(b []byte, sent uint64) (stratum int, recv, xmit time.Time, err error) {
	if len(b) < 48 {
		return 0, recv, xmit, errors.New("short NTP reply")
	}
	mode := b[0] & 0x07
	if mode != 4 && mode != 5 {
		return 0, recv, xmit, fmt.Errorf("unexpected NTP mode %d", mode)
	}
	if binary.BigEndian.Uint64(b[24:32]) != sent {
		return 0, recv, xmit, errors.New("NTP origin timestamp mismatch")
	}
	stratum = int(b[1])
	if stratum == 0 {
		return 0, recv, xmit, errors.New("NTP kiss-of-death (stratum 0)")
	}
	if b[0]>>6 == 3 {
		return stratum, recv, xmit, errors.New("NTP server clock unsynchronized")
	}
	recv = fromNTP(binary.BigEndian.Uint64(b[32:40]))
	xmit = fromNTP(binary.BigEndian.Uint64(b[40:48]))
	return stratum, recv, xmit, nil
}

func (p *NTP) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	ip, err := resolveAllowed(ctx, p.Host, false, p.Policy)
	if err != nil {
		return Fail(err)
	}
	port := p.Port
	if port == 0 {
		port = 123
	}
	conn, err := dialer(p.Policy, p.Timeout).DialContext(ctx, "udp", net.JoinHostPort(ip.String(), fmt.Sprint(port)))
	if err != nil {
		return Fail(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)

	req := make([]byte, 48)
	req[0] = 0<<6 | 4<<3 | 3 // LI=0, VN=4, mode=3 (client)
	t1 := time.Now()
	// Random low bits make the origin timestamp unguessable for spoofed replies.
	var nonce [4]byte
	_, _ = rand.Read(nonce[:])
	sent := toNTP(t1)&^0xffffffff | uint64(binary.BigEndian.Uint32(nonce[:]))
	binary.BigEndian.PutUint64(req[40:48], sent)
	if _, err := conn.Write(req); err != nil {
		return Fail(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	t4 := time.Now()
	if err != nil {
		return Fail(err)
	}
	rtt := t4.Sub(t1)
	stratum, t2, t3, err := ParseNTPReply(buf[:n], sent)
	if err != nil {
		return Result{OK: false, RTT: rtt, Error: err.Error()}
	}
	offset := (t2.Sub(t1) + t3.Sub(t4)) / 2
	return Result{OK: true, RTT: rtt, Detail: map[string]any{
		"stratum":   stratum,
		"offset_ms": float64(offset) / float64(time.Millisecond),
		"address":   ip.String(),
	}}
}
