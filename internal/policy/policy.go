// Package policy decides which destinations NexusNOC may send probes to.
//
// Every probe resolves its target first, checks each resolved address here,
// and then connects to that exact address. HTTP redirects and DNS answers are
// checked again at connect time (see Control), so a hostname that resolves to
// an allowed address once and a forbidden one later (DNS rebinding) is still
// refused.
package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// ErrDenied is wrapped by every refusal.
var ErrDenied = errors.New("destination not allowed by policy")

// Policy is an ordered allow/deny decision on IP addresses.
type Policy struct {
	// Always refused, whatever Allow says: cloud metadata, unspecified,
	// multicast, broadcast and reserved ranges.
	hardDeny []netip.Prefix
	// Refused unless covered by Allow.
	defaultDeny []netip.Prefix
	// Operator-configured allow list. Empty means "anything not denied".
	allow []netip.Prefix
	// Operator-configured extra deny list.
	deny []netip.Prefix
}

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s))
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// Config is read from the environment by the server.
type Config struct {
	Allow          []string // CIDRs; empty = allow all non-denied
	Deny           []string // extra CIDRs to refuse
	AllowLoopback  bool     // permit 127.0.0.0/8 and ::1 (demo labs, local services)
	AllowLinkLocal bool     // permit 169.254.0.0/16 and fe80::/10 (never 169.254.169.254)
}

// New builds a policy. Private RFC 1918 / ULA ranges are allowed by default
// because monitoring your own network is the main use case.
func New(c Config) (*Policy, error) {
	p := &Policy{
		hardDeny: mustPrefixes(
			"0.0.0.0/8", "169.254.169.254/32", "169.254.170.2/32", "100.100.100.200/32",
			"fd00:ec2::254/128", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
			"::/128", "ff00::/8",
		),
	}
	if !c.AllowLoopback {
		p.defaultDeny = append(p.defaultDeny, mustPrefixes("127.0.0.0/8", "::1/128")...)
	}
	if !c.AllowLinkLocal {
		p.defaultDeny = append(p.defaultDeny, mustPrefixes("169.254.0.0/16", "fe80::/10")...)
	}
	for _, s := range c.Allow {
		pf, err := parsePrefix(s)
		if err != nil {
			return nil, err
		}
		p.allow = append(p.allow, pf)
	}
	for _, s := range c.Deny {
		pf, err := parsePrefix(s)
		if err != nil {
			return nil, err
		}
		p.deny = append(p.deny, pf)
	}
	return p, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("bad address %q", s)
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	pf, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("bad CIDR %q", s)
	}
	return pf.Masked(), nil
}

func contains(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Check returns nil when probes may be sent to ip.
func (p *Policy) Check(ip net.IP) error {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid address", ErrDenied)
	}
	a = a.Unmap()
	switch {
	case contains(p.hardDeny, a):
		return fmt.Errorf("%w: %s is a reserved or metadata address", ErrDenied, a)
	case contains(p.deny, a):
		return fmt.Errorf("%w: %s is in the deny list", ErrDenied, a)
	case len(p.allow) > 0 && !contains(p.allow, a):
		return fmt.Errorf("%w: %s is not in the allow list", ErrDenied, a)
	case contains(p.defaultDeny, a) && !contains(p.allow, a):
		return fmt.Errorf("%w: %s is loopback or link-local (enable it explicitly)", ErrDenied, a)
	}
	return nil
}

// Control is a net.Dialer Control hook that enforces the policy on the exact
// address being connected to.
func (p *Policy) Control(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%w: unresolved address %q", ErrDenied, address)
	}
	return p.Check(ip)
}

// AllowAll is used only in tests.
func AllowAll() *Policy { return &Policy{} }
