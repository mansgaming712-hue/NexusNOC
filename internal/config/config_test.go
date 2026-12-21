package config

import (
	"os"
	"path/filepath"
	"strings"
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
	checkKeyAccess(t, filepath.Join(dir, "secret.key"))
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
	for k, v := range map[string]string{"NEXUSNOC_TRUSTED_PROXIES": "10.0.0.1,not-a-proxy", "NEXUSNOC_LOG_LEVEL": "loud",
		"NEXUSNOC_ADDR": "8080"} {
		t.Setenv(k, v)
		if _, err := Load(); err == nil {
			t.Fatalf("%s=%q accepted", k, v)
		}
		t.Setenv(k, "")
	}
	for _, v := range []string{"garbage", "127.0.0.1:99999", "127.0.0.1:-1"} {
		t.Setenv("NEXUSNOC_ADDR", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "NEXUSNOC_ADDR") {
			t.Fatalf("NEXUSNOC_ADDR=%q: %v", v, err)
		}
	}
	for _, v := range []string{":8080", "127.0.0.1:0", "[::1]:8443"} {
		t.Setenv("NEXUSNOC_ADDR", v)
		if _, err := Load(); err != nil {
			t.Fatalf("NEXUSNOC_ADDR=%q refused: %v", v, err)
		}
	}
	t.Setenv("NEXUSNOC_ADDR", "")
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

func TestConcurrentKeyInitialization(t *testing.T) {
	dir := t.TempDir()
	type result struct {
		key       string
		generated bool
		err       error
	}
	results := make(chan result, 8)
	start := make(chan struct{})
	for range cap(results) {
		go func() {
			<-start
			c := Config{DataDir: dir}
			made, err := c.EnsureSecret()
			results <- result{c.SecretKey, made, err}
		}()
	}
	close(start)
	var first string
	var winners int
	for range cap(results) {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if first == "" {
			first = r.key
		}
		if len(first) < 32 || r.key != first {
			t.Fatal("inconsistent encryption keys")
		}
		if r.generated {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("generated %d keys", winners)
	}
	checkKeyAccess(t, filepath.Join(dir, "secret.key"))
}

func TestExistingKeyPreservedAndProtected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")
	const fixture = "existing-key-for-local-upgrade-test-only"
	if err := os.WriteFile(path, []byte(fixture+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := Config{DataDir: dir}
	made, err := c.EnsureSecret()
	if err != nil || made || c.SecretKey != fixture {
		t.Fatal("existing key was not preserved", err)
	}
	checkKeyAccess(t, path)
}

func TestHAConfig(t *testing.T) {
	tok := strings.Repeat("t", 32)
	key := strings.Repeat("k", 40)
	for name, env := range map[string]map[string]string{
		"bad role":   {"NEXUSNOC_HA_ROLE": "leader", "NEXUSNOC_HA_PEER": "https://b.example", "NEXUSNOC_HA_TOKEN": tok, "NEXUSNOC_SECRET_KEY": key},
		"no peer":    {"NEXUSNOC_HA_ROLE": "primary", "NEXUSNOC_HA_TOKEN": tok, "NEXUSNOC_SECRET_KEY": key},
		"short tok":  {"NEXUSNOC_HA_ROLE": "standby", "NEXUSNOC_HA_PEER": "https://b.example", "NEXUSNOC_HA_TOKEN": "short", "NEXUSNOC_SECRET_KEY": key},
		"no key":     {"NEXUSNOC_HA_ROLE": "standby", "NEXUSNOC_HA_PEER": "https://b.example", "NEXUSNOC_HA_TOKEN": tok},
		"bad checks": {"NEXUSNOC_HA_ROLE": "standby", "NEXUSNOC_HA_PEER": "https://b.example", "NEXUSNOC_HA_TOKEN": tok, "NEXUSNOC_SECRET_KEY": key, "NEXUSNOC_HA_FAILOVER_CHECKS": "1"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil {
			t.Errorf("%s accepted", name)
		}
		for k := range env {
			t.Setenv(k, "")
		}
	}
	t.Setenv("NEXUSNOC_HA_ROLE", "standby")
	t.Setenv("NEXUSNOC_HA_PEER", "https://b.example")
	t.Setenv("NEXUSNOC_HA_TOKEN", tok)
	t.Setenv("NEXUSNOC_SECRET_KEY", key)
	c, err := Load()
	if err != nil || c.HARole != "standby" || c.HASync.Seconds() != 30 || c.HAFailAfter != 3 {
		t.Fatalf("valid HA config: %+v %v", c, err)
	}
}

func TestDeviceEventListeners(t *testing.T) {
	for _, env := range []map[string]string{
		{"NEXUSNOC_SYSLOG_ADDR": "5514"},
		{"NEXUSNOC_TRAP_ADDR": ":0"},
		{"NEXUSNOC_TRAP_ADDR": ":70000"},
		{"NEXUSNOC_SYSLOG_ADDR": ":5514", "NEXUSNOC_TRAP_ADDR": ":5514"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil {
			t.Errorf("%v accepted", env)
		}
		for k := range env {
			t.Setenv(k, "")
		}
	}
	t.Setenv("NEXUSNOC_SYSLOG_ADDR", "127.0.0.1:5514")
	t.Setenv("NEXUSNOC_TRAP_ADDR", ":9162")
	c, err := Load()
	if err != nil || c.SyslogAddr != "127.0.0.1:5514" || c.TrapAddr != ":9162" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestFlowListeners(t *testing.T) {
	c, err := Load()
	if err != nil || len(c.FlowListen) != 0 || c.FlowTopN != 200 {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, env := range []map[string]string{
		{"NEXUSNOC_FLOW_LISTEN": "2055"},
		{"NEXUSNOC_FLOW_LISTEN": ":0"},
		{"NEXUSNOC_FLOW_LISTEN": ":2055,:2055"},
		{"NEXUSNOC_FLOW_LISTEN": ":5514", "NEXUSNOC_SYSLOG_ADDR": ":5514"},
		{"NEXUSNOC_FLOW_LISTEN": ":1,:2,:3,:4,:5,:6,:7,:8,:9"},
		{"NEXUSNOC_FLOW_TOP_N": "5"},
		{"NEXUSNOC_FLOW_TOP_N": "many"},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		if _, err := Load(); err == nil {
			t.Errorf("%v accepted", env)
		}
		for k := range env {
			t.Setenv(k, "")
		}
	}
	t.Setenv("NEXUSNOC_FLOW_LISTEN", ":2055, 127.0.0.1:6343")
	t.Setenv("NEXUSNOC_FLOW_TOP_N", "500")
	c, err = Load()
	if err != nil || len(c.FlowListen) != 2 || c.FlowListen[1] != "127.0.0.1:6343" || c.FlowTopN != 500 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestCorrelationWindow(t *testing.T) {
	t.Setenv("NEXUSNOC_DATA_DIR", t.TempDir())
	c, err := Load()
	if err != nil || c.CorrelationWindow.Seconds() != 120 {
		t.Fatalf("default window: %v %v", c, err)
	}
	for v, want := range map[string]float64{"0": 0, "10": 10, "3600": 3600} {
		t.Setenv("NEXUSNOC_CORRELATION_WINDOW_S", v)
		c, err := Load()
		if err != nil || c.CorrelationWindow.Seconds() != want {
			t.Fatalf("%s: %v %v", v, c.CorrelationWindow, err)
		}
	}
	for _, v := range []string{"1", "9", "3601", "-1", "2m", "abc"} {
		t.Setenv("NEXUSNOC_CORRELATION_WINDOW_S", v)
		if _, err := Load(); err == nil {
			t.Errorf("NEXUSNOC_CORRELATION_WINDOW_S=%s accepted", v)
		}
	}
}

// Probe ranges are checked when the configuration loads, so a bad value stops
// the server before anything else starts (an HA standby included) and the
// message names the variable.
func TestLoadRejectsBadProbeRanges(t *testing.T) {
	for k, v := range map[string]string{"NEXUSNOC_ALLOW_CIDRS": "10.0.0.0/8,bogus", "NEXUSNOC_DENY_CIDRS": "10.0.0.0/33"} {
		t.Setenv(k, v)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), k) {
			t.Fatalf("%s=%q: got %v, want an error naming the variable", k, v, err)
		}
		t.Setenv(k, "")
	}
	t.Setenv("NEXUSNOC_ALLOW_CIDRS", "10.0.0.0/8, 192.0.2.7 ,2001:db8::/32")
	t.Setenv("NEXUSNOC_DENY_CIDRS", "10.9.0.0/16")
	if _, err := Load(); err != nil {
		t.Fatalf("valid ranges refused: %v", err)
	}
}

// NEXUSNOC_PUBLIC_URL is the base of links (SAML endpoints, ticket links), so
// a query, fragment or user info would end up inside every built URL.
func TestPublicURLShape(t *testing.T) {
	for _, v := range []string{"https://noc.example.test/?x=1", "https://noc.example.test/#/x", "https://user:pw@noc.example.test", "http://noc.example.test?"} {
		t.Setenv("NEXUSNOC_PUBLIC_URL", v)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "NEXUSNOC_PUBLIC_URL") {
			t.Fatalf("NEXUSNOC_PUBLIC_URL=%q: got %v, want an error naming the variable", v, err)
		}
	}
	for _, v := range []string{"https://noc.example.test", "https://noc.example.test/", "https://noc.example.test:8443/nexusnoc"} {
		t.Setenv("NEXUSNOC_PUBLIC_URL", v)
		if _, err := Load(); err != nil {
			t.Fatalf("NEXUSNOC_PUBLIC_URL=%q refused: %v", v, err)
		}
	}
}
