package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/miekg/dns"
)

// DNS sends one query to a resolver and reports rcode, answers and RTT.
type DNS struct {
	Name    string
	Type    uint16
	Server  string // host:port
	Timeout time.Duration
	Expect  string // optional value that must appear in an answer
	TCP     bool
	Policy  *policy.Policy
}

// NewDNS validates a DNS check. Options: type (A, AAAA, MX, TXT, NS, CNAME,
// SOA, CAA), server (IP or IP:port; default the first system resolver),
// expect, tcp=true.
func NewDNS(name string, timeout time.Duration, opt map[string]string, pol *policy.Policy) (*DNS, error) {
	if err := ValidHost(name); err != nil {
		return nil, err
	}
	t := strings.ToUpper(opt["type"])
	if t == "" {
		t = "A"
	}
	qt, ok := dns.StringToType[t]
	allowed := map[string]bool{"A": true, "AAAA": true, "MX": true, "TXT": true, "NS": true, "CNAME": true, "SOA": true, "CAA": true}
	if !ok || !allowed[t] {
		return nil, fmt.Errorf("unsupported record type %q", t)
	}
	server := opt["server"]
	if server == "" {
		cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil || len(cfg.Servers) == 0 {
			return nil, errors.New("no system resolver found; set server")
		}
		server = net.JoinHostPort(cfg.Servers[0], cfg.Port)
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	host, port, _ := net.SplitHostPort(server)
	if net.ParseIP(host) == nil {
		return nil, errors.New("dns server must be an IP address")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, errors.New("dns server port must be 1-65535")
	}
	return &DNS{Name: dns.Fqdn(name), Type: qt, Server: server, Timeout: timeout, Expect: opt["expect"], TCP: opt["tcp"] == "true", Policy: pol}, nil
}

func (p *DNS) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(p.Name, p.Type)
	m.RecursionDesired = true
	c := &dns.Client{Timeout: p.Timeout, Dialer: dialer(p.Policy, p.Timeout)}
	if p.TCP {
		c.Net = "tcp"
	}
	r, rtt, err := c.ExchangeContext(ctx, m, p.Server)
	if err != nil {
		return Fail(err)
	}
	answers := make([]string, 0, len(r.Answer))
	for _, rr := range r.Answer {
		answers = append(answers, answerValue(rr))
	}
	d := map[string]any{
		"rcode":   dns.RcodeToString[r.Rcode],
		"answers": answers,
		"server":  p.Server,
		"type":    dns.TypeToString[p.Type],
	}
	res := Result{OK: r.Rcode == dns.RcodeSuccess, RTT: rtt, Detail: d}
	if !res.OK {
		res.Error = "rcode " + dns.RcodeToString[r.Rcode]
	} else if len(answers) == 0 {
		res.OK = false
		res.Error = "no answers"
	} else if p.Expect != "" {
		found := false
		for _, a := range answers {
			if strings.Contains(a, p.Expect) {
				found = true
			}
		}
		if !found {
			res.OK = false
			res.Error = "expected value not in answers"
		}
	}
	return res
}

func answerValue(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.MX:
		return fmt.Sprintf("%d %s", v.Preference, v.Mx)
	case *dns.TXT:
		return strings.Join(v.Txt, "")
	case *dns.NS:
		return v.Ns
	case *dns.CNAME:
		return v.Target
	}
	parts := strings.SplitN(rr.String(), "\t", 5)
	return parts[len(parts)-1]
}
