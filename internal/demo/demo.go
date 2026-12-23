// Package demo runs a small local lab and seeds a clearly labelled demo
// tenant that monitors it. Nothing here is fake data: every number in demo
// mode is a real measurement of these lab services on 127.0.0.1. The lab
// misbehaves on purpose (slow responses, errors, a service that goes away),
// and the UI marks the whole tenant as DEMO.
package demo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// Ports used by the lab (loopback only).
const (
	HTTPPort  = 18081
	TCPPort   = 18082
	FlakyPort = 18083
	DNSPort   = 18053
	TLSPort   = 18443
)

// Lab is the set of local services.
type Lab struct {
	Log *slog.Logger
	// FlakyCycle controls the flaky TCP service: up for Up, then down for Down.
	FlakyUp, FlakyDown time.Duration
	mu                 sync.Mutex
	closers            []func()
}

// Start launches every lab service. It returns once they listen.
func (l *Lab) Start(ctx context.Context) error {
	if l.FlakyUp == 0 {
		l.FlakyUp, l.FlakyDown = 4*time.Minute, 90*time.Second
	}
	for _, f := range []func(context.Context) error{l.http, l.tcp, l.dns, l.tls} {
		if err := f(ctx); err != nil {
			l.Close()
			return err
		}
	}
	go l.flaky(ctx)
	return nil
}

// Close stops every service.
func (l *Lab) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.closers {
		c()
	}
	l.closers = nil
}

func (l *Lab) onClose(f func()) { l.mu.Lock(); l.closers = append(l.closers, f); l.mu.Unlock() }

func addr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

func (l *Lab) http(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("NocTower demo lab: healthy\n"))
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		// Latency drifts between ~80 and ~450 ms, with occasional spikes.
		base := 80 + 120*(1+math.Sin(float64(time.Now().Unix())/90))
		if mrand.IntN(20) == 0 { // #nosec G404 -- demo latency jitter, not security
			base += 600
		}
		time.Sleep(time.Duration(base) * time.Millisecond)
		_, _ = w.Write([]byte("slow but healthy\n"))
	})
	mux.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		if mrand.IntN(8) == 0 { // #nosec G404 -- demo failure injection, not security
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	ln, err := net.Listen("tcp", addr(HTTPPort))
	if err != nil {
		return fmt.Errorf("demo lab http: %w", err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	l.onClose(func() { _ = srv.Close() })
	return nil
}

func (l *Lab) tcp(ctx context.Context) error {
	ln, err := net.Listen("tcp", addr(TCPPort))
	if err != nil {
		return fmt.Errorf("demo lab tcp: %w", err)
	}
	go acceptClose(ln)
	l.onClose(func() { _ = ln.Close() })
	return nil
}

func acceptClose(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}

// flaky listens for FlakyUp, then closes for FlakyDown, forever. Probes see
// real connection-refused failures while it is down.
func (l *Lab) flaky(ctx context.Context) {
	for ctx.Err() == nil {
		ln, err := net.Listen("tcp", addr(FlakyPort))
		if err == nil {
			go acceptClose(ln)
			select {
			case <-ctx.Done():
				_ = ln.Close()
				return
			case <-time.After(l.FlakyUp):
			}
			_ = ln.Close()
			if l.Log != nil {
				l.Log.Info("demo lab: flaky service going down on purpose", "for", l.FlakyDown.String())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(l.FlakyDown):
		}
	}
}

func (l *Lab) dns(ctx context.Context) error {
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		for _, qq := range q.Question {
			if qq.Qtype == dns.TypeA && qq.Name == "lab.noctower.test." {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.10")})
			} else {
				m.Rcode = dns.RcodeNameError
			}
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", addr(DNSPort))
	if err != nil {
		return fmt.Errorf("demo lab dns: %w", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: h}
	go func() { _ = srv.ActivateAndServe() }()
	l.onClose(func() { _ = srv.Shutdown() })
	return nil
}

// tls serves a self-signed certificate that expires in 20 days, so the demo
// shows both an untrusted chain and a certificate-expiry warning.
func (l *Lab) tls(ctx context.Context) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "lab.noctower.test"},
		DNSNames: []string{"lab.noctower.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20*24*time.Hour + time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", addr(TLSPort), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return fmt.Errorf("demo lab tls: %w", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("tls lab\n")) }), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	l.onClose(func() { _ = srv.Close() })
	return nil
}

// DemoEmail is the demo administrator's login.
const (
	DemoEmail       = "demo@noctower.local"
	LegacyDemoEmail = "demo@nexusnoc.local"
)

// ExistingDemoEmail returns the demo user's email if a demo tenant is already
// seeded (under either the current or legacy domain), or "".
func Seed(ctx context.Context, st *store.Store, password string, withMTR bool) (string, error) {
	if _, err := st.UserByEmail(ctx, DemoEmail); err == nil {
		return "", nil
	}
	if _, err := st.UserByEmail(ctx, LegacyDemoEmail); err == nil {
		return "", nil
	}
	if password == "" {
		password = "demo-" + auth.RandomToken(12)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", err
	}
	t, err := st.CreateTenant(ctx, "Demo Lab (DEMO DATA)", "demo-lab")
	if err != nil {
		return "", err
	}
	u := &store.User{TenantID: t.ID, Email: DemoEmail, Name: "Demo Admin", PasswordHash: hash, Role: store.RoleTenantAdmin}
	if err := st.CreateUser(ctx, u); err != nil {
		return "", err
	}
	site := &store.Site{TenantID: t.ID, Name: "Lab rack A", Location: "127.0.0.1 (this host)"}
	_ = st.CreateSite(ctx, site)
	sid := site.ID
	mk := func(name, kind, target string, port, iv int, opts map[string]string, tags string) *store.Monitor {
		if opts == nil {
			opts = map[string]string{}
		}
		m := &store.Monitor{TenantID: t.ID, SiteID: &sid, Name: name, Kind: kind, Target: target, Port: port, IntervalS: iv, TimeoutMS: min(iv*1000, 3000), Options: opts, Tags: tags, Enabled: true, Demo: true}
		_ = st.CreateMonitor(ctx, m)
		return m
	}
	gw := mk("Lab gateway (loopback ICMP)", "icmp", "127.0.0.1", 0, 1, nil, "core")
	mk("Web app", "http", "http://127.0.0.1:"+strconv.Itoa(HTTPPort)+"/", 0, 5, map[string]string{"keyword": "healthy", "depends_on": idStr(gw.ID)}, "web")
	slow := mk("Slow API", "http", "http://127.0.0.1:"+strconv.Itoa(HTTPPort)+"/slow", 0, 5, nil, "web")
	flakyHTTP := mk("Checkout API (flaky)", "http", "http://127.0.0.1:"+strconv.Itoa(HTTPPort)+"/flaky", 0, 3, map[string]string{"expect_status": "200"}, "web")
	mk("Database port", "tcp", "127.0.0.1", TCPPort, 5, nil, "db")
	flakyTCP := mk("Cache node (goes down on purpose)", "tcp", "127.0.0.1", FlakyPort, 2, nil, "db")
	mk("Internal DNS", "dns", "lab.noctower.test", 0, 10, map[string]string{"server": "127.0.0.1:" + strconv.Itoa(DNSPort), "type": "A", "expect": "192.0.2.10"}, "dns")
	certMon := mk("Lab TLS certificate", "tls", "127.0.0.1", TLSPort, 60, map[string]string{"server_name": "lab.noctower.test", "allow_untrusted": "true"}, "tls")

	rule := func(name string, mon *store.Monitor, metric, op string, th float64, window, forCount int, sev string) {
		r := &store.Rule{TenantID: t.ID, Name: name, Metric: metric, Op: op, Threshold: th, Window: window, ForCount: forCount, Severity: sev, CooldownS: 300, Enabled: true}
		if mon != nil {
			id := mon.ID
			r.MonitorID = &id
		}
		_ = alert.ValidRule(r)
		_ = st.CreateRule(ctx, r)
	}
	rule("Any check down", nil, alert.MetricDown, ">=", 1, 3, 1, "critical")
	rule("Slow API p95 over 400 ms", slow, alert.MetricLatencyP95, ">", 400, 20, 3, "warning")
	rule("Checkout error rate over 20%", flakyHTTP, alert.MetricLoss, ">", 20, 30, 2, "warning")
	rule("Cache node packet loss", flakyTCP, alert.MetricLoss, ">", 10, 10, 1, "warning")
	rule("Certificate expires within 30 days", certMon, alert.MetricCertDays, "<", 30, 1, 1, "warning")
	if withMTR {
		_ = st.CreateMTRTarget(ctx, &store.MTRTarget{TenantID: t.ID, Name: "Loopback path", Target: "127.0.0.1", IntervalS: 2, MaxHops: 5, Enabled: true})
	}
	_ = st.Audit(ctx, store.AuditEntry{TenantID: t.ID, Actor: "system", Action: "demo.seed", Target: "tenant:" + idStr(t.ID)})
	return password, nil
}

func idStr(i int64) string { return strconv.FormatInt(i, 10) }
