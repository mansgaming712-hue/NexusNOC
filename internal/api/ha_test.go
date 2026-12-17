package api

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/ha"
)

func TestHAEndpoints(t *testing.T) {
	e := newEnv(t)
	e.setup()
	tok := strings.Repeat("h", 40)
	get := func(path, bearer string) (int, []byte) {
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	// Off by default: the endpoints don't exist, even with a token configured.
	if code, _ := get("/api/v1/ha/snapshot", tok); code != 404 {
		t.Fatalf("HA off: %d", code)
	}
	e.api.Cfg.HAToken, e.api.HARole, e.api.Cfg.DataDir = tok, ha.RolePrimary, t.TempDir()
	for _, bad := range []string{"", "wrong", tok + "x"} {
		if code, _ := get("/api/v1/ha/snapshot", bad); code != 401 {
			t.Fatalf("token %q: %d", bad, code)
		}
	}
	// A session cookie or API token is not the HA token.
	if code, _ := get("/api/v1/ha/status", "nxn_x"); code != 401 {
		t.Fatalf("other credential: %d", code)
	}
	code, b := get("/api/v1/ha/status", tok)
	if code != 200 || !strings.Contains(string(b), `"active":true`) {
		t.Fatalf("status %d %s", code, b)
	}
	code, b = get("/api/v1/ha/snapshot", tok)
	if code != 200 {
		t.Fatalf("snapshot %d", code)
	}
	p := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ha.Verify(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	// Temporary snapshot files are removed.
	if left, _ := filepath.Glob(filepath.Join(e.api.Cfg.DataDir, ".ha-snapshot-*")); len(left) != 0 {
		t.Fatalf("snapshot left behind: %v", left)
	}
	// Guessing is rate limited per address.
	limited := false
	for range 20 {
		if code, _ := get("/api/v1/ha/status", "guess"); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("HA token guesses not rate limited")
	}
}

// Shutting the server down ends open live-update streams at once, so a
// graceful shutdown with a browser open does not wait out its whole timeout.
func TestShutdownEndsAndRefusesLiveStreams(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/events", nil)
	resp, err := admin.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("stream: %d", resp.StatusCode)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(ended) }()
	start := time.Now()
	e.api.CloseStreams()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatalf("live stream still open %v after CloseStreams", time.Since(start))
	}
	// A stream opened afterwards ends at once too.
	req, _ = http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/events", nil)
	if resp, err = admin.hc.Do(req); err == nil {
		done := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, resp.Body); resp.Body.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stream opened after shutdown stays open")
		}
	}
}
