package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/pqtls"
)

// HTTP performs one GET or HEAD request and reports status and phase timings.
// The body is read up to MaxBody bytes and never stored.
type HTTP struct {
	URL       *url.URL
	Method    string
	Timeout   time.Duration
	ExpectMin int    // inclusive status range considered healthy
	ExpectMax int    //
	Keyword   string // optional substring that must appear in the body
	Insecure  bool   // skip TLS verification (reported in detail)
	client    *http.Client
}

// MaxBody caps how much of a response body is read.
const MaxBody = 1 << 20

// NewHTTP validates options. Only http and https URLs are accepted.
// Every connection, including each redirect hop, is checked against pol at
// connect time. Environment proxies are never used, so the policy applies to
// the real destination.
func NewHTTP(raw string, timeout time.Duration, opt map[string]string, pol *policy.Policy) (*HTTP, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("url must start with http:// or https://")
	}
	if u.Host == "" || u.User != nil {
		return nil, errors.New("url must have a host and no credentials")
	}
	if err := ValidHost(u.Hostname()); err != nil {
		return nil, err
	}
	p := &HTTP{URL: u, Method: http.MethodGet, Timeout: timeout, ExpectMin: 200, ExpectMax: 399}
	if m := strings.ToUpper(opt["method"]); m == http.MethodHead {
		p.Method = m
	}
	if v := opt["expect_status"]; v != "" {
		lo, hi, err := parseRange(v)
		if err != nil {
			return nil, err
		}
		p.ExpectMin, p.ExpectMax = lo, hi
	}
	p.Keyword = opt["keyword"]
	if p.Keyword != "" && p.Method == http.MethodHead {
		return nil, errors.New("keyword needs method GET: a HEAD response has no body")
	}
	p.Insecure = opt["insecure"] == "true"
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer(pol, timeout).DialContext,
		TLSClientConfig:        httpTLS(p.Insecure), // #nosec G402 -- skipping verification is opt-in per check and shown in results
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	p.client = &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("redirect to non-http scheme refused")
			}
			return nil
		},
	}
	return p, nil
}

func parseRange(v string) (int, int, error) {
	parts := strings.SplitN(v, "-", 2)
	lo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("bad expect_status %q", v)
	}
	hi := lo
	if len(parts) == 2 {
		if hi, err = strconv.Atoi(strings.TrimSpace(parts[1])); err != nil {
			return 0, 0, fmt.Errorf("bad expect_status %q", v)
		}
	}
	if lo < 100 || hi > 599 || lo > hi {
		return 0, 0, fmt.Errorf("bad expect_status %q", v)
	}
	return lo, hi, nil
}

func (p *HTTP) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	var dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone, firstByte time.Time
	trace := &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone:              func(httptrace.DNSDoneInfo) { dnsDone = time.Now() },
		ConnectStart:         func(string, string) { connStart = time.Now() },
		ConnectDone:          func(string, string, error) { connDone = time.Now() },
		TLSHandshakeStart:    func() { tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tlsDone = time.Now() },
		GotFirstResponseByte: func() { firstByte = time.Now() },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), p.Method, p.URL.String(), nil)
	if err != nil {
		return Fail(err)
	}
	req.Header.Set("User-Agent", "NexusNOC-probe/1 (+https://github.com/mansgaming712-hue/nexusnoc)")
	start := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		return Fail(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	total := time.Since(start)

	d := map[string]any{"status": resp.StatusCode}
	phase := func(name string, a, b time.Time) {
		if !a.IsZero() && !b.IsZero() {
			d[name] = float64(b.Sub(a)) / float64(time.Millisecond)
		}
	}
	phase("dns_ms", dnsStart, dnsDone)
	phase("connect_ms", connStart, connDone)
	phase("tls_ms", tlsStart, tlsDone)
	phase("ttfb_ms", start, firstByte)
	if p.Insecure {
		d["tls_verify"] = "skipped"
	}
	if resp.TLS != nil {
		if kx, pq := pqtls.Describe(*resp.TLS); kx != "" {
			d["key_exchange"] = kx
			d["post_quantum"] = pq
		}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		c := resp.TLS.PeerCertificates[0]
		d["cert_days_left"] = int(time.Until(c.NotAfter).Hours() / 24)
	}
	res := Result{OK: true, RTT: total, Detail: d}
	if resp.StatusCode < p.ExpectMin || resp.StatusCode > p.ExpectMax {
		res.OK = false
		res.Error = fmt.Sprintf("status %d outside %d-%d", resp.StatusCode, p.ExpectMin, p.ExpectMax)
	}
	if res.OK && p.Keyword != "" && !strings.Contains(string(body), p.Keyword) {
		res.OK = false
		res.Error = "keyword not found in body"
	}
	return res
}

// httpTLS offers hybrid post-quantum key exchange first. insecure skips certificate verification (opt-in per check).
func httpTLS(insecure bool) *tls.Config {
	c := pqtls.Client(tls.VersionTLS12)
	c.InsecureSkipVerify = insecure // #nosec G402 -- opt-in per check, shown in results
	return c
}
