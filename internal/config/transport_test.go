package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWebTransportConfiguration(t *testing.T) {
	for _, name := range []string{"MODE", "CERT_FILE", "KEY_FILE", "CA_FILE"} {
		t.Setenv("NEXUSNOC_TLS_"+name, "")
	}
	if tr, err := WebTransport("http://localhost"); err != nil || tr.Mode != "http" {
		t.Fatal(tr, err)
	}
	t.Setenv("NEXUSNOC_TLS_CERT_FILE", "missing-cert")
	if _, err := WebTransport("https://localhost"); err == nil {
		t.Fatal("certificate silently ignored")
	}
	t.Setenv("NEXUSNOC_TLS_MODE", "hybrid-required")
	if _, err := WebTransport("https://localhost"); err == nil {
		t.Fatal("missing key accepted")
	}
	t.Setenv("NEXUSNOC_TLS_KEY_FILE", "missing-key")
	for _, url := range []string{"http://localhost", "https://", "https://user:password@localhost"} {
		if _, err := WebTransport(url); err == nil {
			t.Fatalf("accepted %q", url)
		}
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUSNOC_TLS_CA_FILE", path)
	tr, err := WebTransport("https://noc.example.test:8443")
	if err != nil || tr.ServerName != "noc.example.test" {
		t.Fatal(tr, err)
	}
	if _, err := tr.ProbeTLS(); err == nil {
		t.Fatal("accepted invalid CA")
	}
	if _, err := tr.ServerTLS(); err == nil {
		t.Fatal("accepted missing keypair")
	}
	t.Setenv("NEXUSNOC_TLS_MODE", "hybird-required")
	if _, err := WebTransport("https://localhost"); err == nil {
		t.Fatal("accepted unknown TLS mode")
	}
}

func TestCertificateEnablesHybridAndPlainHTTPAdvice(t *testing.T) {
	for _, name := range []string{"MODE", "CERT_FILE", "KEY_FILE", "CA_FILE"} {
		t.Setenv("NEXUSNOC_TLS_"+name, "")
	}
	t.Setenv("NEXUSNOC_TLS_CERT_FILE", "tls.crt")
	t.Setenv("NEXUSNOC_TLS_KEY_FILE", "tls.key")
	if tr, err := WebTransport("https://noc.example.test"); err != nil || tr.Mode != "hybrid-required" {
		t.Fatalf("a certificate without a mode must select hybrid HTTPS: %+v %v", tr, err)
	}
	if tr, _ := WebTransport("https://noc.example.test"); tr.PlainHTTPAdvice(":8443", "https://noc.example.test") != "" {
		t.Fatal("hybrid listener warned about plain HTTP")
	}
	t.Setenv("NEXUSNOC_TLS_MODE", "http")
	if _, err := WebTransport("https://noc.example.test"); err == nil {
		t.Fatal("explicit http mode accepted a certificate")
	}
	plain := Transport{Mode: "http"}
	for addr, warn := range map[string]bool{"127.0.0.1:8080": false, "[::1]:8080": false, "localhost:8080": false, ":8080": true, "0.0.0.0:8080": true, "192.0.2.10:8080": true} {
		if got := plain.PlainHTTPAdvice(addr, ""); (got != "") != warn {
			t.Errorf("%s: advice %q", addr, got)
		}
	}
	if plain.PlainHTTPAdvice("127.0.0.1:8080", "https://noc.example.test") == "" {
		t.Error("no advice for a TLS-terminating proxy")
	}
}
