package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLegacyEnvFallbackAndPrecedence(t *testing.T) {
	t.Setenv("NOCTOWER_ADDR", "")
	t.Setenv("NEXUSNOC_ADDR", ":19090")
	t.Setenv("NOCTOWER_LOG_LEVEL", "debug")
	t.Setenv("NEXUSNOC_LOG_LEVEL", "error")
	t.Setenv("NOCTOWER_WORKERS", "")
	t.Setenv("NEXUSNOC_WORKERS", "64")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Addr != ":19090" {
		t.Errorf("Addr = %q, want :19090 from legacy NEXUSNOC_ADDR", cfg.Addr)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug (NOCTOWER_* must override NEXUSNOC_*)", cfg.LogLevel)
	}
	if cfg.Workers != 64 {
		t.Errorf("Workers = %d, want 64 from legacy NEXUSNOC_WORKERS", cfg.Workers)
	}
	if !slices.Contains(cfg.DeprecatedEnv, "NEXUSNOC_ADDR") || !slices.Contains(cfg.DeprecatedEnv, "NEXUSNOC_WORKERS") {
		t.Errorf("DeprecatedEnv = %v, expected NEXUSNOC_ADDR and NEXUSNOC_WORKERS", cfg.DeprecatedEnv)
	}
	if slices.Contains(cfg.DeprecatedEnv, "NEXUSNOC_LOG_LEVEL") {
		t.Errorf("DeprecatedEnv = %v, should not warn when NOCTOWER_LOG_LEVEL overrides NEXUSNOC_LOG_LEVEL", cfg.DeprecatedEnv)
	}
}

func TestLegacyTLSEnvFallback(t *testing.T) {
	t.Setenv("NOCTOWER_TLS_MODE", "")
	t.Setenv("NOCTOWER_TLS_CERT_FILE", "")
	t.Setenv("NOCTOWER_TLS_KEY_FILE", "")
	t.Setenv("NEXUSNOC_TLS_MODE", "hybrid-required")
	t.Setenv("NEXUSNOC_TLS_CERT_FILE", "/tmp/cert.pem")
	t.Setenv("NEXUSNOC_TLS_KEY_FILE", "/tmp/key.pem")

	tr, err := WebTransport("https://noc.example.test")
	if err != nil {
		t.Fatalf("WebTransport: %v", err)
	}
	if tr.Mode != "hybrid-required" || tr.CertFile != "/tmp/cert.pem" || tr.KeyFile != "/tmp/key.pem" {
		t.Fatalf("unexpected transport: %+v", tr)
	}
}

func TestResolveDBPath(t *testing.T) {
	dir := t.TempDir()
	p, legacy := ResolveDBPath(dir)
	if legacy || filepath.Base(p) != "noctower.db" {
		t.Fatalf("fresh dir: got (%q, %v), want noctower.db, false", p, legacy)
	}

	old := filepath.Join(dir, "nexusnoc.db")
	if err := os.WriteFile(old, []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, legacy = ResolveDBPath(dir)
	if !legacy || p != old {
		t.Fatalf("legacy dir: got (%q, %v), want (%q, true)", p, legacy, old)
	}

	next := filepath.Join(dir, "noctower.db")
	if err := os.WriteFile(next, []byte("next"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, legacy = ResolveDBPath(dir)
	if legacy || p != next {
		t.Fatalf("both present: got (%q, %v), want (%q, false)", p, legacy, next)
	}
}
