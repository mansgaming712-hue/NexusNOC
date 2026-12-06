package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
)

// Transport is the inbound web listener. Existing reverse-proxy deployments use HTTP.
type Transport struct{ Mode, CertFile, KeyFile, CAFile, ServerName string }

func WebTransport(publicURL string) (Transport, error) {
	t := Transport{Mode: os.Getenv("NEXUSNOC_TLS_MODE"), CertFile: os.Getenv("NEXUSNOC_TLS_CERT_FILE"), KeyFile: os.Getenv("NEXUSNOC_TLS_KEY_FILE"), CAFile: os.Getenv("NEXUSNOC_TLS_CA_FILE")}
	if t.Mode == "" {
		// A configured certificate means native HTTPS, and native HTTPS is always hybrid post-quantum.
		t.Mode = "http"
		if t.CertFile != "" || t.KeyFile != "" {
			t.Mode = "hybrid-required"
		}
	}
	switch t.Mode {
	case "http":
		if t.CertFile != "" || t.KeyFile != "" || t.CAFile != "" {
			return t, errors.New("certificate settings require NEXUSNOC_TLS_MODE=hybrid-required")
		}
	case "hybrid-required":
		u, err := url.Parse(publicURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return t, errors.New("hybrid TLS requires an HTTPS NEXUSNOC_PUBLIC_URL")
		}
		t.ServerName = u.Hostname()
		if t.CertFile == "" || t.KeyFile == "" {
			return t, errors.New("hybrid TLS requires NEXUSNOC_TLS_CERT_FILE and NEXUSNOC_TLS_KEY_FILE")
		}
	default:
		return t, errors.New("unknown NEXUSNOC_TLS_MODE")
	}
	return t, nil
}
func hybridConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, SessionTicketsDisabled: true}
}
func (t Transport) ServerTLS() (*tls.Config, error) {
	if t.Mode != "hybrid-required" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, err
	}
	cfg := hybridConfig()
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}
func (t Transport) ProbeTLS() (*tls.Config, error) {
	if t.Mode != "hybrid-required" {
		return nil, nil
	}
	cfg := hybridConfig()
	cfg.ServerName = t.ServerName
	if t.CAFile != "" {
		ca, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("invalid TLS probe CA bundle")
		}
	}
	return cfg, nil
}

// PlainHTTPAdvice returns a warning for an HTTP listener, or "" when none applies. Behind an HTTPS reverse proxy the
// proxy negotiates the browser's key exchange, so it must offer X25519MLKEM768 itself; on any other non-loopback
// address the dashboard is served without TLS at all.
func (t Transport) PlainHTTPAdvice(addr, publicURL string) string {
	if t.Mode != "http" {
		return ""
	}
	if u, err := url.Parse(publicURL); err == nil && u.Scheme == "https" {
		return "HTTPS is terminated by a reverse proxy: make sure it offers the X25519MLKEM768 hybrid post-quantum group, or set NEXUSNOC_TLS_CERT_FILE and NEXUSNOC_TLS_KEY_FILE for native hybrid HTTPS (docs/post-quantum-tls.md)"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() || host == "localhost" {
		return ""
	}
	return "the dashboard is served over plain HTTP on a non-loopback address: set NEXUSNOC_TLS_CERT_FILE and NEXUSNOC_TLS_KEY_FILE for hybrid post-quantum HTTPS, or put it behind a proxy that offers X25519MLKEM768 (docs/post-quantum-tls.md)"
}
