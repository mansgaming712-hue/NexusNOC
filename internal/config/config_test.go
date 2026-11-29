package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndSecret(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXUSNOC_DATA_DIR", dir)
	t.Setenv("NEXUSNOC_PUBLIC_URL", "https://noc.example.test")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.CookieSecure {
		t.Fatal("https public URL must imply secure cookies")
	}
	gen, err := c.EnsureSecret()
	if err != nil || !gen || len(c.SecretKey) < 32 {
		t.Fatal(gen, err)
	}
	st, _ := os.Stat(filepath.Join(dir, "secret.key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", st.Mode())
	}
	first := c.SecretKey
	c2, _ := Load()
	if gen, _ := c2.EnsureSecret(); gen || c2.SecretKey != first {
		t.Fatal("key not reused")
	}
}

func TestLoadRejects(t *testing.T) {
	t.Setenv("NEXUSNOC_WORKERS", "0")
	t.Setenv("NEXUSNOC_DEMO", "maybe")
	if _, err := Load(); err == nil {
		t.Fatal("bad values accepted")
	}
	t.Setenv("NEXUSNOC_WORKERS", "")
	t.Setenv("NEXUSNOC_DEMO", "")
	for k, v := range map[string]string{"NEXUSNOC_TRUSTED_PROXIES": "10.0.0.1,not-a-proxy", "NEXUSNOC_LOG_LEVEL": "loud"} {
		t.Setenv(k, v)
		if _, err := Load(); err == nil {
			t.Fatalf("%s=%q accepted", k, v)
		}
		t.Setenv(k, "")
	}
	t.Setenv("NEXUSNOC_TRUSTED_PROXIES", "10.0.0.1,172.18.0.0/16")
	if _, err := Load(); err != nil {
		t.Fatalf("valid proxies refused: %v", err)
	}
	t.Setenv("NEXUSNOC_TRUSTED_PROXIES", "")
	t.Setenv("NEXUSNOC_SECRET_KEY", "short")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.EnsureSecret(); err == nil {
		t.Fatal("short key accepted")
	}
}
