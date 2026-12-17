package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

func TestCheckServerURL(t *testing.T) {
	for _, ok := range []string{"https://noc.example.com", "https://noc.example.com/", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		if _, err := CheckServerURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "noc.example.com", "http://noc.example.com", "http://10.0.0.1", "ftp://x", "https://user:pw@noc.example.com", "https://noc.example.com/?x=1", "http://127.0.0.1.example.com"} {
		if _, err := CheckServerURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func newTestAgent(t *testing.T, dir string, max int) *Agent {
	t.Helper()
	a, err := New(Config{Server: "https://noc.example.com", StateDir: dir, Policy: policy.AllowAll(), MaxBuffered: max})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestBufferSurvivesRestartAndIsBounded(t *testing.T) {
	dir := t.TempDir()
	a := newTestAgent(t, dir, 3)
	for i := int64(1); i <= 5; i++ {
		a.add(Result{MonitorID: 7, TS: i})
	}
	if a.Pending() != 3 || a.dropped != 2 || a.pending[0].TS != 3 {
		t.Fatalf("bounded buffer: %d pending, %d dropped, first %v", a.Pending(), a.dropped, a.pending)
	}
	b := newTestAgent(t, dir, 3)
	if b.Pending() != 3 || b.pending[0].TS != 3 || b.pending[2].TS != 5 {
		t.Fatalf("restart lost or reordered results: %v", b.pending)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(dir, bufferFile))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("buffer mode %v %v", st.Mode(), err)
		}
	}
}

func TestPrivateFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	p := filepath.Join(t.TempDir(), "credential")
	if err := writePrivate(p, []byte("nna_x")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode %v", st.Mode())
	}
}

func TestEnrollNeedsToken(t *testing.T) {
	a := newTestAgent(t, t.TempDir(), 0)
	if err := a.Enroll(t.Context()); err == nil {
		t.Fatal("enrolled without a token")
	}
}

func TestFlatDetail(t *testing.T) {
	d := flatDetail(map[string]any{"days_left": 12, "ok": true, "nested": map[string]any{"a": 1}, "s": "v"})
	if d["days_left"] != float64(12) || d["ok"] != true || d["s"] != "v" || d["nested"] != nil {
		t.Fatalf("flat detail %v", d)
	}
}

func TestSendAppendsAckInsteadOfRewriting(t *testing.T) {
	var got atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b ResultBatch
		_ = json.NewDecoder(r.Body).Decode(&b)
		got.Add(int64(len(b.Results)))
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	a, err := New(Config{Server: srv.URL, StateDir: dir, Policy: policy.AllowAll(), Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	a.cred = CredentialPrefix + "x"
	for i := int64(1); i <= 5; i++ {
		a.add(Result{MonitorID: 7, TS: i})
	}
	if n, err := a.Send(t.Context()); n != 5 || err != nil || a.Pending() != 0 || got.Load() != 5 {
		t.Fatalf("send: %d %v, %d pending, server got %d", n, err, a.Pending(), got.Load())
	}
	a.add(Result{MonitorID: 7, TS: 6})
	b, _ := os.ReadFile(filepath.Join(dir, bufferFile))
	if lines := strings.Count(string(b), "\n"); lines != 7 || !strings.Contains(string(b), `{"ack":5}`) {
		t.Fatalf("buffer file was rewritten, not appended to:\n%s", b)
	}
	r := newTestAgent(t, dir, 0)
	if r.Pending() != 1 || r.pending[0].TS != 6 {
		t.Fatalf("restart after ack: %v", r.pending)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, bufferFile)); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("buffer not compacted on load:\n%s", b)
	}
}

// A busy or rate-limited server keeps results in the buffer for the next try.
func TestSendKeepsResultsWhenServerBusy(t *testing.T) {
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"busy"}`))
	}))
	defer srv.Close()
	a, err := New(Config{Server: srv.URL, StateDir: t.TempDir(), Policy: policy.AllowAll()})
	if err != nil {
		t.Fatal(err)
	}
	a.cred = CredentialPrefix + "x"
	a.add(Result{MonitorID: 7, TS: 1})
	a.add(Result{MonitorID: 7, TS: 2})
	for _, status = range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		if n, err := a.Send(t.Context()); err == nil || n != 0 || a.Pending() != 2 {
			t.Fatalf("status %d: sent %d, err %v, %d still buffered", status, n, err, a.Pending())
		}
	}
}
