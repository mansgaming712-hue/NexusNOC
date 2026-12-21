package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/miekg/dns"
)

func localPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.New(policy.Config{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func strictPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, _ := policy.New(policy.Config{})
	return p
}

func TestValidHost(t *testing.T) {
	good := []string{"example.com", "a-b.c", "10.0.0.1", "::1", "router.local.", "_dmarc.example.com"}
	bad := []string{"", "http://x", "a b", "x;rm", "-bad.com", "a..b", "host:80", strings.Repeat("a", 64) + ".com"}
	for _, h := range good {
		if err := ValidHost(h); err != nil {
			t.Errorf("%q rejected: %v", h, err)
		}
	}
	for _, h := range bad {
		if ValidHost(h) == nil {
			t.Errorf("%q accepted", h)
		}
	}
}

func TestNewRequiresPolicy(t *testing.T) {
	if _, err := New(Spec{Kind: KindTCP, Target: "x", Port: 1}, nil); err == nil {
		t.Fatal("nil policy accepted")
	}
	if _, err := New(Spec{Kind: "smb", Target: "x"}, strictPolicy(t)); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if _, err := New(Spec{Kind: KindTCP, Target: "x", Port: 0}, strictPolicy(t)); err == nil {
		t.Fatal("port 0 accepted")
	}
}

// A loopback reply may arrive within one Windows clock tick.
func validLoopbackRTT(d time.Duration) bool {
	return d > 0 || (runtime.GOOS == "windows" && d == 0)
}

func TestTCPOpenAndRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	p, _ := New(Spec{Kind: KindTCP, Target: "127.0.0.1", Port: port, Timeout: time.Second}, localPolicy(t))
	if r := p.Probe(context.Background()); !r.OK || !validLoopbackRTT(r.RTT) || r.Detail["address"] != ln.Addr().String() {
		t.Fatalf("open port: %+v", r)
	}
	ln.Close()
	if r := p.Probe(context.Background()); r.OK || r.Error != "connection refused" {
		t.Fatalf("closed port: %+v", r)
	}
}

func TestPolicyBlocksLoopbackByDefault(t *testing.T) {
	p, _ := New(Spec{Kind: KindTCP, Target: "127.0.0.1", Port: 80, Timeout: time.Second}, strictPolicy(t))
	r := p.Probe(context.Background())
	if r.OK || !strings.Contains(r.Error, "not allowed") {
		t.Fatalf("expected policy refusal: %+v", r)
	}
	h, _ := New(Spec{Kind: KindHTTP, Target: "http://169.254.169.254/latest/meta-data/"}, localPolicy(t))
	if r := h.Probe(context.Background()); r.OK || !strings.Contains(r.Error, "not allowed") {
		t.Fatalf("metadata endpoint reachable: %+v", r)
	}
}

func TestHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte("hello healthy world"))
		case "/fail":
			w.WriteHeader(503)
		case "/meta":
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
		case "/file":
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
		}
	}))
	defer srv.Close()
	pol := localPolicy(t)
	mk := func(path string, opt map[string]string) Result {
		p, err := New(Spec{Kind: KindHTTP, Target: srv.URL + path, Timeout: 2 * time.Second, Options: opt}, pol)
		if err != nil {
			t.Fatal(err)
		}
		return p.Probe(context.Background())
	}
	if r := mk("/ok", map[string]string{"keyword": "healthy"}); !r.OK || r.Detail["status"] != 200 {
		t.Fatalf("ok: %+v", r)
	}
	if r := mk("/ok", map[string]string{"keyword": "missing"}); r.OK {
		t.Fatal("keyword check passed wrongly")
	}
	if r := mk("/fail", nil); r.OK || !strings.Contains(r.Error, "503") {
		t.Fatalf("503: %+v", r)
	}
	if r := mk("/fail", map[string]string{"expect_status": "500-599"}); !r.OK {
		t.Fatalf("expected 5xx should pass: %+v", r)
	}
	if r := mk("/meta", nil); r.OK || !strings.Contains(r.Error, "not allowed") {
		t.Fatalf("redirect to metadata followed: %+v", r)
	}
	if r := mk("/file", nil); r.OK {
		t.Fatalf("redirect to file: followed: %+v", r)
	}
	for _, bad := range []string{"ftp://x", "http://user:pw@x/", "gopher://x", "http:///nohost"} {
		if _, err := New(Spec{Kind: KindHTTP, Target: bad}, pol); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func selfSigned(t *testing.T, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab.test"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		DNSNames: []string{"lab.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: c}, pool
}

func tlsServer(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestTLSValidExpiredMismatch(t *testing.T) {
	pol := localPolicy(t)
	good, pool := selfSigned(t, time.Now().Add(30*24*time.Hour))
	port := tlsServer(t, good)
	p := &TLS{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second, ServerName: "lab.test", Roots: pool, Policy: pol}
	r := p.Probe(context.Background())
	if !r.OK || r.Detail["chain_verified"] != true || r.Detail["days_left"].(int) < 28 {
		t.Fatalf("valid cert: %+v", r)
	}
	p.ServerName = "other.test"
	if r := p.Probe(context.Background()); r.OK || !strings.Contains(r.Error, "hostname mismatch") {
		t.Fatalf("mismatch: %+v", r)
	}
	// Untrusted chain allowed on purpose: still up, but never reported as verified.
	u := &TLS{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second, ServerName: "lab.test", Roots: x509.NewCertPool(), Policy: pol, AllowUntrusted: true}
	if r := u.Probe(context.Background()); !r.OK || r.Detail["chain_verified"] != false || r.Detail["verify_error"] != "unknown authority" {
		t.Fatalf("allow untrusted: %+v", r)
	}
	u.AllowUntrusted = false
	if r := u.Probe(context.Background()); r.OK {
		t.Fatalf("untrusted must fail by default: %+v", r)
	}
	expired, epool := selfSigned(t, time.Now().Add(-time.Hour))
	eport := tlsServer(t, expired)
	e := &TLS{Host: "127.0.0.1", Port: eport, Timeout: 2 * time.Second, ServerName: "lab.test", Roots: epool, Policy: pol}
	if r := e.Probe(context.Background()); r.OK || r.Error != "certificate expired" || r.Detail["days_left"].(int) > -1+1 {
		t.Fatalf("expired: %+v", r)
	}
}

func dnsServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestDNS(t *testing.T) {
	addr := dnsServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		switch q.Name {
		case "lab.test.":
			rr, _ := dns.NewRR("lab.test. 60 IN A 192.0.2.10")
			m.Answer = append(m.Answer, rr)
		case "empty.test.":
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	pol := localPolicy(t)
	mk := func(name string, opt map[string]string) Result {
		if opt == nil {
			opt = map[string]string{}
		}
		opt["server"] = addr
		p, err := New(Spec{Kind: KindDNS, Target: name, Timeout: time.Second, Options: opt}, pol)
		if err != nil {
			t.Fatal(err)
		}
		return p.Probe(context.Background())
	}
	if r := mk("lab.test", map[string]string{"expect": "192.0.2.10"}); !r.OK {
		t.Fatalf("A record: %+v", r)
	}
	if r := mk("lab.test", map[string]string{"expect": "192.0.2.99"}); r.OK {
		t.Fatal("wrong expectation passed")
	}
	if r := mk("nope.test", nil); r.OK || r.Error != "rcode NXDOMAIN" {
		t.Fatalf("nxdomain: %+v", r)
	}
	if r := mk("empty.test", nil); r.OK || r.Error != "no answers" {
		t.Fatalf("empty: %+v", r)
	}
	if _, err := New(Spec{Kind: KindDNS, Target: "x.test", Options: map[string]string{"type": "AXFR", "server": addr}}, pol); err == nil {
		t.Fatal("AXFR accepted")
	}
	if _, err := New(Spec{Kind: KindDNS, Target: "x.test", Options: map[string]string{"server": "resolver.example"}}, pol); err == nil {
		t.Fatal("hostname server accepted")
	}
	// Strict policy refuses a loopback resolver.
	p, _ := New(Spec{Kind: KindDNS, Target: "lab.test", Timeout: time.Second, Options: map[string]string{"server": addr}}, strictPolicy(t))
	if r := p.Probe(context.Background()); r.OK {
		t.Fatal("loopback resolver allowed by strict policy")
	}
}

func ntpServer(t *testing.T, mutate func([]byte)) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil || n < 48 {
				return
			}
			resp := make([]byte, 48)
			resp[0] = 0<<6 | 4<<3 | 4
			resp[1] = 2
			copy(resp[24:32], buf[40:48])
			now := toNTP(time.Now())
			binary.BigEndian.PutUint64(resp[32:40], now)
			binary.BigEndian.PutUint64(resp[40:48], now)
			if mutate != nil {
				mutate(resp)
			}
			_, _ = pc.WriteTo(resp, a)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestNTP(t *testing.T) {
	pol := localPolicy(t)
	p := &NTP{Host: "127.0.0.1", Port: ntpServer(t, nil), Timeout: time.Second, Policy: pol}
	r := p.Probe(context.Background())
	if !r.OK || r.Detail["stratum"] != 2 {
		t.Fatalf("ntp: %+v", r)
	}
	bad := &NTP{Host: "127.0.0.1", Port: ntpServer(t, func(b []byte) { b[24] ^= 0xff }), Timeout: time.Second, Policy: pol}
	if r := bad.Probe(context.Background()); r.OK || !strings.Contains(r.Error, "mismatch") {
		t.Fatalf("spoofed origin accepted: %+v", r)
	}
	kod := &NTP{Host: "127.0.0.1", Port: ntpServer(t, func(b []byte) { b[1] = 0 }), Timeout: time.Second, Policy: pol}
	if r := kod.Probe(context.Background()); r.OK {
		t.Fatal("kiss-of-death accepted")
	}
	silent, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer silent.Close()
	to := &NTP{Host: "127.0.0.1", Port: silent.LocalAddr().(*net.UDPAddr).Port, Timeout: 200 * time.Millisecond, Policy: pol}
	if r := to.Probe(context.Background()); r.OK || r.Error != "timeout" {
		t.Fatalf("silent server: %+v", r)
	}
	if _, _, _, err := ParseNTPReply(make([]byte, 10), 0); err == nil {
		t.Fatal("short reply accepted")
	}
}

func TestICMPLoopback(t *testing.T) {
	conn, _, err := ListenICMP(false)
	if err != nil {
		t.Skipf("no ICMP socket available here: %v", err)
	}
	conn.Close()
	p, _ := New(Spec{Kind: KindICMP, Target: "127.0.0.1", Timeout: time.Second}, localPolicy(t))
	r := p.Probe(context.Background())
	if !r.OK || !validLoopbackRTT(r.RTT) || r.Detail["address"] != "127.0.0.1" {
		t.Fatalf("loopback ping failed: %+v", r)
	}
}

func TestCleanError(t *testing.T) {
	if CleanError(context.DeadlineExceeded) != "timeout" {
		t.Fatal("deadline not mapped")
	}
	if CleanError(nil) != "" {
		t.Fatal("nil error not empty")
	}
	long := strings.Repeat("x", 500)
	if len(CleanError(&net.OpError{Op: "dial", Err: errString(long)})) > 200 {
		t.Fatal("long error not truncated")
	}
	_ = strconv.Itoa
}

type errString string

func (e errString) Error() string { return string(e) }

func TestTLSAndHTTPReportPostQuantumKeyExchange(t *testing.T) {
	pol := localPolicy(t)
	cert, pool := selfSigned(t, time.Now().Add(30*24*time.Hour))
	for _, tc := range []struct {
		curve tls.CurveID
		pq    bool
	}{{tls.X25519MLKEM768, true}, {tls.X25519, false}} {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tc.curve}})
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })}
		go func() { _ = srv.Serve(ln) }()
		port := ln.Addr().(*net.TCPAddr).Port
		p := &TLS{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second, ServerName: "lab.test", Roots: pool, Policy: pol}
		r := p.Probe(context.Background())
		if !r.OK || r.Detail["key_exchange"] != tc.curve.String() || r.Detail["post_quantum"] != tc.pq {
			t.Fatalf("tls check %v: %+v", tc.curve, r)
		}
		h, err := NewHTTP("https://127.0.0.1:"+strconv.Itoa(port)+"/", 2*time.Second, map[string]string{"insecure": "true"}, pol)
		if err != nil {
			t.Fatal(err)
		}
		hr := h.Probe(context.Background())
		if !hr.OK || hr.Detail["key_exchange"] != tc.curve.String() || hr.Detail["post_quantum"] != tc.pq {
			t.Fatalf("http check %v: %+v", tc.curve, hr)
		}
		_ = srv.Close()
	}
}
