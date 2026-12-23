// Package policy decides which destinations NocTower may send probes to.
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
	// Per-tenant scope set by a super admin (Restrict): when non-empty the
	// address must also be inside it.
	scope []netip.Prefix
	// scopePublic lets public addresses through outside scope (ForNotify):
	// a tenant's scope limits what it may reach on private networks, while
	// chat and webhook services live on the public internet.
	scopePublic bool
	// allowPublic lets public addresses through outside the operator allow
	// list (ForNotify): NOCTOWER_ALLOW_CIDRS bounds what may be probed, and
	// must not cut off Slack, Discord, Teams or Telegram.
	allowPublic bool
}

// ForNotify returns the policy for a tenant's outbound notifications. The
// operator allow list and a tenant scope still bound private, loopback and
// link-local destinations, but public addresses outside them are allowed, so
// a server or tenant limited to one subnet can still post to a chat service.
// The hard-deny and deny lists apply unchanged. Without an allow list or a
// scope p is returned unchanged.
func (p *Policy) ForNotify() *Policy {
	if p == nil || len(p.scope) == 0 && len(p.allow) == 0 {
		return p
	}
	c := *p
	c.scopePublic = len(p.scope) > 0
	c.allowPublic = len(p.allow) > 0
	return &c
}

var sharedAddr = netip.MustParsePrefix("100.64.0.0/10")

// isPublic reports whether a is a globally routable unicast address, checking
// any IPv4 address embedded in an IPv6 one too.
func isPublic(a netip.Addr) bool {
	if v4, ok := embeddedV4(a); ok && !isPublic(v4) {
		return false
	}
	return a.IsGlobalUnicast() && !a.IsPrivate() && !sharedAddr.Contains(a)
}

// Restrict returns a copy of p that additionally requires every address to be
// inside one of the given CIDRs. It never loosens p: the server-wide rules
// still apply. An empty list returns p unchanged.
func (p *Policy) Restrict(cidrs []string) (*Policy, error) {
	scope, err := ParseScope(cidrs)
	if err != nil {
		return nil, err
	}
	if len(scope) == 0 {
		return p, nil
	}
	c := *p
	c.scope = scope
	return &c, nil
}

// MaxScope caps the number of CIDRs in a tenant scope.
const MaxScope = 64

// ParseScope validates a tenant scope.
func ParseScope(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) > MaxScope {
		return nil, fmt.Errorf("at most %d entries", MaxScope)
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		pf, err := parsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, pf)
	}
	return out, nil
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

// CheckManaged requires positive authorization for credential-bearing traffic.
func (p *Policy) CheckManaged(ip net.IP) error {
	if p == nil {
		return ErrDenied
	}
	if err := p.Check(ip); err != nil {
		return err
	}
	a, _ := netip.AddrFromSlice(ip)
	a = a.Unmap()
	if !contains(p.allow, a) && !contains(p.scope, a) {
		return ErrDenied
	}
	return nil
}

// Check returns nil when probes may be sent to ip.
func (p *Policy) Check(ip net.IP) error {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid address", ErrDenied)
	}
	a = a.Unmap()
	// An IPv6 address can carry an IPv4 one (NAT64, 6to4, IPv4-compatible).
	// A gateway on the path may translate it, so the embedded address must
	// pass the deny rules too: 64:ff9b::a9fe:a9fe reaches 169.254.169.254.
	if v4, ok := embeddedV4(a); ok {
		switch {
		case contains(p.hardDeny, v4):
			return fmt.Errorf("%w: %s embeds %s, a reserved or metadata address", ErrDenied, a, v4)
		case contains(p.deny, v4):
			return fmt.Errorf("%w: %s embeds %s, which is in the deny list", ErrDenied, a, v4)
		case contains(p.defaultDeny, v4) && !contains(p.allow, v4):
			return fmt.Errorf("%w: %s embeds %s, a loopback or link-local address", ErrDenied, a, v4)
		}
	}
	switch {
	case contains(p.hardDeny, a):
		return fmt.Errorf("%w: %s is a reserved or metadata address", ErrDenied, a)
	case contains(p.deny, a):
		return fmt.Errorf("%w: %s is in the deny list", ErrDenied, a)
	case len(p.allow) > 0 && !contains(p.allow, a) && !(p.allowPublic && isPublic(a)):
		return fmt.Errorf("%w: %s is not in the allow list", ErrDenied, a)
	case contains(p.defaultDeny, a) && !contains(p.allow, a):
		return fmt.Errorf("%w: %s is loopback or link-local (enable it explicitly)", ErrDenied, a)
	case len(p.scope) > 0 && !contains(p.scope, a) && !(p.scopePublic && isPublic(a)):
		return fmt.Errorf("%w: %s is outside this tenant's allowed targets", ErrDenied, a)
	}
	return nil
}

var (
	nat64WKP  = netip.MustParsePrefix("64:ff9b::/96")
	nat64LU   = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour = netip.MustParsePrefix("2002::/16")
	v4Compat  = netip.MustParsePrefix("::/96")
)

// embeddedV4 returns the IPv4 address carried inside a NAT64 (RFC 6052 well-known
// prefix or RFC 8215 local-use prefix, IPv4 in the last 32 bits), 6to4
// (RFC 3056) or IPv4-compatible IPv6 address.
func embeddedV4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64WKP.Contains(a), nat64LU.Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case v4Compat.Contains(a) && a.Compare(netip.IPv6Loopback()) > 0:
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	}
	return netip.Addr{}, false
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
