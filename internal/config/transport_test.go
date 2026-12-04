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
