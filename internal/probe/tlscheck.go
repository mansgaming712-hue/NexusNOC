package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/pqtls"
)

// TLS performs a TLS handshake and reports the certificate's validity.
// It fails when the chain does not verify for the server name or when the
// leaf certificate has expired.
type TLS struct {
	Host       string
	Port       int
	Timeout    time.Duration
	ServerName string
	Roots      *x509.CertPool // nil = system roots (tests set this)
	Policy     *policy.Policy
	// AllowUntrusted keeps the check up when the chain does not verify (an
	// internal CA, a lab). The result still says chain_verified=false.
	AllowUntrusted bool
}

func (p *TLS) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	sni := p.ServerName
	if sni == "" && net.ParseIP(p.Host) == nil {
		sni = p.Host
	}
	ip, err := resolveAllowed(ctx, p.Host, false, p.Policy)
	if err != nil {
		return Fail(err)
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(p.Port))
	d := &tls.Dialer{
		NetDialer: dialer(p.Policy, p.Timeout),
		// Verification is done below so an invalid chain is reported, not just refused.
		Config: tlsCheckConfig(sni), // #nosec G402 -- InsecureSkipVerify is set; the chain is verified manually below
	}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr)
	rtt := time.Since(start)
	if err != nil {
		return Fail(err)
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return Result{OK: false, RTT: rtt, Error: "no certificate presented"}
	}
	leaf := st.PeerCertificates[0]
	detail := map[string]any{
		"subject":        leaf.Subject.CommonName,
		"issuer":         leaf.Issuer.CommonName,
		"not_after":      leaf.NotAfter.UTC().Format(time.RFC3339),
		"days_left":      int(time.Until(leaf.NotAfter).Hours() / 24),
		"dns_names":      leaf.DNSNames,
		"tls_version":    tls.VersionName(st.Version),
		"cipher_suite":   tls.CipherSuiteName(st.CipherSuite),
		"handshake_ms":   float64(rtt) / float64(time.Millisecond),
		"address":        addr,
		"chain_verified": false,
	}
	if kx, pq := pqtls.Describe(st); kx != "" {
		detail["key_exchange"] = kx
		detail["post_quantum"] = pq
	}
	inter := x509.NewCertPool()
	for _, ic := range st.PeerCertificates[1:] {
		inter.AddCert(ic)
	}
	opts := x509.VerifyOptions{Roots: p.Roots, Intermediates: inter, DNSName: sni}
	if sni == "" {
		opts.DNSName = p.Host
	}
	res := Result{OK: true, RTT: rtt, Detail: detail}
	if _, verr := leaf.Verify(opts); verr != nil {
		detail["verify_error"] = shortVerifyErr(verr)
		if !p.AllowUntrusted {
			res.OK = false
			res.Error = "certificate not valid: " + shortVerifyErr(verr)
		}
	} else {
		detail["chain_verified"] = true
	}
	if time.Now().After(leaf.NotAfter) {
		res.OK = false
		res.Error = "certificate expired"
	}
	return res
}

// tlsCheckConfig accepts any chain so an invalid one is reported rather than refused, and offers hybrid
// post-quantum key exchange first so the result shows whether the server supports it.
func tlsCheckConfig(sni string) *tls.Config {
	c := pqtls.Client(tls.VersionTLS10)
	c.ServerName = sni
	c.InsecureSkipVerify = true // #nosec G402 -- verified manually in Probe
	return c
}

func shortVerifyErr(err error) string {
	switch e := err.(type) {
	case x509.HostnameError:
		return "hostname mismatch"
	case x509.UnknownAuthorityError:
		return "unknown authority"
	case x509.CertificateInvalidError:
		if e.Reason == x509.Expired {
			return "expired or not yet valid"
		}
	}
	return CleanError(err)
}
