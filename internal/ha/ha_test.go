package ha

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

var token = strings.Repeat("s", 40)

func TestPeerURLAndToken(t *testing.T) {
	for _, ok := range []string{"https://b.example", "https://10.0.0.2:8443/", "http://127.0.0.1:8080", "http://localhost:9"} {
		if err := CheckPeerURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://b.example", "ftp://b", "https://u:p@b", "https://b/x", "https://b?x=1", "b.example", ""} {
		if CheckPeerURL(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if !TokenOK(token, token) || TokenOK(token+"x", token) || TokenOK("", "") || TokenOK(token, "") {
		t.Fatal("token comparison")
	}
}

// primary serves a real snapshot of a migrated store and a readiness switch.
func primary(t *testing.T) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.DB.Exec(`INSERT INTO tenants(name,slug,created_at) VALUES('Acme','acme',1)`); err != nil {
		t.Fatal(err)
	}
	up := &atomic.Bool{}
	up.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			if !up.Load() {
				w.WriteHeader(503)
			}
		case "/api/v1/ha/snapshot":
			if !TokenOK(Bearer(r), token) {
				w.WriteHeader(401)
				return
			}
			p, err := Snapshot(r.Context(), st.DB, t.TempDir())
			if err != nil {
				w.WriteHeader(500)
				return
			}
			http.ServeFile(w, r, p)
		case "/api/v1/ha/status":
			_, _ = w.Write([]byte(`{"role":"promoted","active":true}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, up
}

func TestStandbyPullsAndTakesOver(t *testing.T) {
	srv, up := primary(t)
	db := filepath.Join(t.TempDir(), "noctower.db")
	sb := &Standby{Peer: srv.URL, Token: token, DBPath: db, Sync: 20 * time.Millisecond, Check: 10 * time.Millisecond, FailAfter: 3}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- sb.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("took over while the primary was ready: %v", err)
	default:
	}
	up.Store(false)
	if err := <-done; err != nil {
		t.Fatalf("expected takeover, got %v", err)
	}
	if err := Verify(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var name string
	if err := st.DB.QueryRow(`SELECT name FROM tenants`).Scan(&name); err != nil || name != "Acme" {
		t.Fatalf("snapshot content %q %v", name, err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(db); fi.Mode().Perm() != 0o600 {
			t.Fatalf("snapshot mode %v", fi.Mode())
		}
	}
}

func TestStandbyNeverTakesOverWithoutData(t *testing.T) {
	srv, up := primary(t)
	up.Store(false)
	// Wrong token: no snapshot arrives, so it must not take over.
	sb := &Standby{Peer: srv.URL, Token: strings.Repeat("x", 40), DBPath: filepath.Join(t.TempDir(), "n.db"), Sync: 10 * time.Millisecond, Check: 5 * time.Millisecond, FailAfter: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := sb.Run(ctx); err == nil || sb.Synced() {
		t.Fatalf("took over without a snapshot: %v", err)
	}
}

func TestVerifyRejectsGarbage(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.db")
	_ = os.WriteFile(p, []byte("not a database"), 0o600)
	if Verify(context.Background(), p) == nil {
		t.Fatal("garbage accepted")
	}
}

func TestStandbyHandlerAndFence(t *testing.T) {
	h := httptest.NewServer(StandbyHandler(token))
	defer h.Close()
	get := func(path, tok string) int {
		req, _ := http.NewRequest("GET", h.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if get("/healthz", "") != 200 || get("/readyz", "") != 503 || get("/api/v1/monitors", "") != 503 || get("/api/v1/ha/status", "wrong") != 401 || get("/api/v1/ha/status", token) != 200 {
		t.Fatal("standby handler")
	}
	st, err := PeerStatus(context.Background(), Client(time.Second), h.URL, token)
	if err != nil || st.Active || st.Role != RoleStandby {
		t.Fatalf("passive status %+v %v", st, err)
	}
	// A primary whose peer reports active stops.
	srv, _ := primary(t)
	stopped := make(chan Status, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	Fence(ctx, Client(time.Second), srv.URL, token, 10*time.Millisecond, func(s Status) { stopped <- s })
	select {
	case s := <-stopped:
		if !s.Active {
			t.Fatal("fenced on inactive peer")
		}
	default:
		t.Fatal("primary did not stop with an active peer")
	}
}

// A primary that hangs while serving a snapshot must not hold up a takeover.
func TestTakeoverWhileSnapshotHangs(t *testing.T) {
	srv, up := primary(t)
	var hang atomic.Bool
	release := make(chan struct{})
	defer close(release)
	wedged := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ha/snapshot" && hang.Load() {
			w.Header().Set("Content-Length", "1000000")
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer wedged.Close()
	db := filepath.Join(t.TempDir(), "noctower.db")
	sb := &Standby{Peer: wedged.URL, Token: token, DBPath: db, Sync: 20 * time.Millisecond, Check: 20 * time.Millisecond, FailAfter: 3, Client: Client(30 * time.Minute)}
	if err := sb.Pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	hang.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- sb.Run(ctx) }()
	time.Sleep(100 * time.Millisecond) // a pull is now stuck mid-transfer
	up.Store(false)
	start := time.Now()
	if err := <-done; err != nil {
		t.Fatalf("expected takeover, got %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("takeover took %v with a hung snapshot pull", d)
	}
	if err := Verify(context.Background(), db); err != nil {
		t.Fatalf("earlier snapshot damaged: %v", err)
	}
}

func TestPullGivesUpWhenStalled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	sb := &Standby{Peer: srv.URL, Token: token, DBPath: filepath.Join(t.TempDir(), "n.db"), PullIdle: 50 * time.Millisecond, Client: Client(30 * time.Minute)}
	start := time.Now()
	err := sb.Pull(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stalled") || time.Since(start) > 2*time.Second {
		t.Fatalf("stalled pull: %v after %v", err, time.Since(start))
	}
	if sb.Synced() {
		t.Fatal("synced from a partial transfer")
	}
}

// A primary stopped while it served a snapshot, or a standby stopped while it
// downloaded one, left a whole copy of the database in the data directory for
// good. RemoveStale clears those and nothing else.
func TestRemoveStaleSnapshotFiles(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	snap, err := Snapshot(context.Background(), st.DB, dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, incomingPrefix)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	keep := []string{"noctower.db", "noctower.db-wal", "secret.key", ".key-init-123", ".ha-incoming-dir"}
	for _, n := range keep {
		if strings.HasSuffix(n, "-dir") || strings.HasPrefix(n, ".key-init-") {
			if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RemoveStale(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(snap)); !os.IsNotExist(err) {
		t.Errorf("snapshot directory left behind: %v", err)
	}
	if _, err := os.Stat(f.Name()); !os.IsNotExist(err) {
		t.Errorf("partial download left behind: %v", err)
	}
	for _, n := range keep {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s removed: %v", n, err)
		}
	}
	if err := RemoveStale(filepath.Join(dir, "missing")); err != nil {
		t.Errorf("missing data directory: %v", err)
	}
}
