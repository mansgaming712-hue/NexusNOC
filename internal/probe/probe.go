// Package probe implements active network checks: ICMP echo, TCP connect,
// HTTP(S), TLS certificate and DNS. Each probe sends a small, bounded amount
// of traffic to a target the operator configured and reports what it measured.
// Nothing here estimates a value it did not observe.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

// Kind names a probe type.
type Kind string

const (
	KindICMP Kind = "icmp"
	KindTCP  Kind = "tcp"
	KindHTTP Kind = "http"
	KindTLS  Kind = "tls"
	KindDNS  Kind = "dns"
	KindNTP  Kind = "ntp"
)

// Kinds lists every supported probe kind.
var Kinds = []Kind{KindICMP, KindTCP, KindHTTP, KindTLS, KindDNS, KindNTP}

// Result is the outcome of one probe attempt.
type Result struct {
	OK     bool           `json:"ok"`
	RTT    time.Duration  `json:"rtt_ns"`
	Error  string         `json:"error,omitempty"`
	Detail map[string]any `json:"detail,omitempty"`
}

// Fail builds a failed result from an error.
func Fail(err error) Result { return Result{OK: false, Error: CleanError(err)} }

// Prober runs one probe attempt. Implementations must honor ctx cancellation
// and never block past ctx's deadline.
type Prober interface {
	Probe(ctx context.Context) Result
}

// Spec is the user-configured definition of a check.
type Spec struct {
	Kind    Kind              `json:"kind"`
	Target  string            `json:"target"`            // host, IP, host:port or URL depending on kind
	Port    int               `json:"port,omitempty"`    // tcp, tls
	Timeout time.Duration     `json:"timeout,omitempty"` // per attempt
	Options map[string]string `json:"options,omitempty"`
}

// MaxTimeout caps any single attempt.
const MaxTimeout = 30 * time.Second

// New validates a spec and returns its prober. pol decides which resolved
// addresses may be contacted; it must not be nil.
func New(s Spec, pol *policy.Policy) (Prober, error) {
	if pol == nil {
		return nil, errors.New("destination policy is required")
	}
	if s.Timeout <= 0 {
		s.Timeout = 5 * time.Second
	}
	if s.Timeout > MaxTimeout {
		s.Timeout = MaxTimeout
	}
	target := strings.TrimSpace(s.Target)
	if target == "" {
		return nil, errors.New("target is required")
	}
	switch s.Kind {
	case KindICMP:
		if err := ValidHost(target); err != nil {
			return nil, err
		}
		return &ICMP{Host: target, Timeout: s.Timeout, IPv6: s.Options["ipv6"] == "true", Policy: pol}, nil
	case KindTCP:
		if err := ValidHost(target); err != nil {
			return nil, err
		}
		if s.Port < 1 || s.Port > 65535 {
			return nil, fmt.Errorf("tcp port must be 1-65535")
		}
		return &TCP{Host: target, Port: s.Port, Timeout: s.Timeout, IPv6: s.Options["ipv6"] == "true", Policy: pol}, nil
	case KindHTTP:
		return NewHTTP(target, s.Timeout, s.Options, pol)
	case KindTLS:
		if err := ValidHost(target); err != nil {
			return nil, err
		}
		port := s.Port
		if port == 0 {
			port = 443
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("tls port must be 1-65535")
		}
		return &TLS{Host: target, Port: port, Timeout: s.Timeout, ServerName: s.Options["server_name"], Policy: pol,
			AllowUntrusted: s.Options["allow_untrusted"] == "true"}, nil
	case KindDNS:
		return NewDNS(target, s.Timeout, s.Options, pol)
	case KindNTP:
		if err := ValidHost(target); err != nil {
			return nil, err
		}
		return &NTP{Host: target, Timeout: s.Timeout, Policy: pol}, nil
	}
	return nil, fmt.Errorf("unknown probe kind %q", s.Kind)
}

// ValidHost accepts an IP literal or a DNS hostname. It rejects anything with
// a scheme, path, port, whitespace or shell-ish characters.
func ValidHost(h string) error {
	if net.ParseIP(h) != nil {
		return nil
	}
	if len(h) > 253 {
		return errors.New("hostname too long")
	}
	labels := strings.Split(strings.TrimSuffix(h, "."), ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("invalid hostname %q", h)
		}
		for i, c := range l {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok || (c == '-' && (i == 0 || i == len(l)-1)) {
				return fmt.Errorf("invalid hostname %q", h)
			}
		}
	}
	return nil
}

// CleanError turns network errors into short, stable messages that are safe
// to show and store.
func CleanError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, policy.ErrDenied) {
		msg := err.Error()
		if i := strings.LastIndex(msg, policy.ErrDenied.Error()); i >= 0 {
			msg = msg[i:]
		}
		return msg
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "dns: name not found"
		}
		return "dns: " + dnsErr.Err
	}
	msg := err.Error()
	// Winsock reports WSAECONNREFUSED with localized text.
	const wsaeconnrefused = syscall.Errno(10061)
	switch {
	case runtime.GOOS == "windows" && errors.Is(err, wsaeconnrefused),
		errors.Is(err, syscall.ECONNREFUSED), strings.Contains(msg, "connection refused"):
		return "connection refused"
	case strings.Contains(msg, "no route to host"):
		return "no route to host"
	case strings.Contains(msg, "network is unreachable"):
		return "network unreachable"
	case strings.Contains(msg, "operation not permitted"), strings.Contains(msg, "permission denied"):
		return "not permitted (needs CAP_NET_RAW or ping_group_range)"
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// resolveAllowed resolves host (preferring IPv4 unless v6) and returns the
// first address the policy allows.
func resolveAllowed(ctx context.Context, host string, v6 bool, pol *policy.Policy) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if err := pol.Check(ip); err != nil {
			return nil, err
		}
		return ip, nil
	}
	network := "ip4"
	if v6 {
		network = "ip6"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no %s address for %s", network, host)
	}
	var lastErr error
	for _, ip := range ips {
		if lastErr = pol.Check(ip); lastErr == nil {
			return ip, nil
		}
	}
	return nil, lastErr
}

// dialer returns a net.Dialer that enforces pol on the connected address.
func dialer(pol *policy.Policy, timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: pol.Control}
}

// Resolve returns the first address of host allowed by pol.
func Resolve(ctx context.Context, host string, v6 bool, pol *policy.Policy) (net.IP, error) {
	return resolveAllowed(ctx, host, v6, pol)
}
