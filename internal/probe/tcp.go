package probe

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

// TCP measures the time to complete a TCP three-way handshake. It sends no
// payload and closes the connection immediately.
type TCP struct {
	Host    string
	Port    int
	Timeout time.Duration
	IPv6    bool
	Policy  *policy.Policy
}

func (p *TCP) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	ip, err := resolveAllowed(ctx, p.Host, p.IPv6, p.Policy)
	if err != nil {
		return Fail(err)
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(p.Port))
	d := dialer(p.Policy, p.Timeout)
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr)
	rtt := time.Since(start)
	if err != nil {
		return Fail(err)
	}
	_ = c.Close()
	return Result{OK: true, RTT: rtt, Detail: map[string]any{"address": addr}}
}
