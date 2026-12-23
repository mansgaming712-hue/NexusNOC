// Package ha provides active/passive high availability for two NocTower nodes.
//
// The primary serves a consistent database snapshot to the standby over an
// authenticated HTTPS endpoint. The standby pulls a snapshot on a fixed
// interval and watches the primary's readiness; after a number of failed
// checks in a row it takes over with its latest snapshot. A primary that finds
// its peer active stops, so two nodes don't stay active after a partition
// heals. Data written on the primary after the last snapshot is lost on
// failover.
package ha

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // snapshot verification
)

// Roles.
const (
	RolePrimary  = "primary"
	RoleStandby  = "standby"
	RolePromoted = "promoted" // a standby that took over
	MinTokenLen  = 32
)

// Status is what a node reports to its peer.
type Status struct {
	Role   string `json:"role"`
	Active bool   `json:"active"`
}

// CheckPeerURL accepts https URLs, and http only for a loopback host.
func CheckPeerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("NOCTOWER_HA_PEER must be a plain https:// URL of the other node")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); h == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return errors.New("NOCTOWER_HA_PEER must use https (http only for a loopback address)")
}

// TokenOK compares a presented bearer token with the configured one in
// constant time.
func TokenOK(presented, want string) bool {
	if want == "" || presented == "" {
		return false
	}
	a, b := sha256.Sum256([]byte(presented)), sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// Bearer extracts a bearer token from r.
func Bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") && len(h) < 512 {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// Client returns an HTTP client for peer calls: no redirects, bounded time.
func Client(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// PeerStatus asks the peer for its status.
func PeerStatus(ctx context.Context, c *http.Client, peer, token string) (Status, error) {
	var st Status
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(peer, "/")+"/api/v1/ha/status", nil)
	if err != nil {
		return st, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return st, fmt.Errorf("peer status: HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&st)
	return st, err
}

// Snapshot writes a consistent copy of db to a new private file in dir and
// returns its path. The caller removes it.
func Snapshot(ctx context.Context, db *sql.DB, dir string) (string, error) {
	tmp, err := os.MkdirTemp(dir, snapshotPrefix)
	if err != nil {
		return "", err
	}
	path := filepath.Join(tmp, "snapshot.db")
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, path); err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	return path, nil
}

// Prefixes of the temporary files HA writes into the data directory.
const (
	snapshotPrefix = ".ha-snapshot-"
	incomingPrefix = ".ha-incoming-"
)

// RemoveStale deletes snapshot copies and partial downloads that a node
// stopped in the middle of (a crash, or a shutdown that did not wait for a
// slow transfer) left in dir. Each is a whole copy of the database, so
// without this every interrupted transfer kept one on disk for good. Call it
// before the node serves or pulls snapshots.
func RemoveStale(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	for _, e := range entries {
		n := e.Name()
		if (e.IsDir() && strings.HasPrefix(n, snapshotPrefix)) || (!e.IsDir() && strings.HasPrefix(n, incomingPrefix)) {
			errs = append(errs, os.RemoveAll(filepath.Join(dir, n)))
		}
	}
	return errors.Join(errs...)
}

// Standby pulls snapshots from the primary and decides when to take over.
type Standby struct {
	Peer      string
	Token     string
	DBPath    string
	Sync      time.Duration // snapshot interval
	Check     time.Duration // readiness check interval
	FailAfter int           // failed checks in a row before taking over
	// PullIdle aborts a snapshot pull that receives nothing for this long;
	// 0 means Sync, but at least 2 minutes (the primary writes the snapshot
	// before it answers). Large snapshots still arrive as long as they keep
	// moving.
	PullIdle time.Duration
	Client   *http.Client
	Log      *slog.Logger

	synced atomic.Bool
}

// Synced reports whether a snapshot has been received in this run.
func (s *Standby) Synced() bool { return s.synced.Load() }

// Run returns nil when the standby should take over, or ctx's error.
func (s *Standby) Run(ctx context.Context) error {
	if s.Client == nil {
		s.Client = Client(5 * time.Minute)
	}
	if s.FailAfter < 2 {
		s.FailAfter = 2
	}
	// Pulls run beside the readiness checks, at most one at a time, so a
	// primary that hangs while serving a snapshot can't delay a takeover.
	pctx, cancelPulls := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancelPulls(); wg.Wait() }()
	pulled := make(chan struct{}, 1)
	pulling := false
	pull := func() {
		if pulling {
			return
		}
		pulling = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Pull(pctx); err != nil {
				s.log("ha: snapshot pull failed", "error", err)
			} else {
				s.log("ha: snapshot received")
			}
			pulled <- struct{}{}
		}()
	}
	pull()
	syncTick := time.NewTicker(s.Sync)
	defer syncTick.Stop()
	check := time.NewTicker(s.Check)
	defer check.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pulled:
			pulling = false
		case <-syncTick.C:
			if fails == 0 {
				pull()
			}
		case <-check.C:
			if s.ready(ctx) {
				fails = 0
				continue
			}
			fails++
			s.log("ha: primary not ready", "failed_checks", fails)
			if fails >= s.FailAfter {
				if !s.Synced() {
					s.log("ha: not taking over: no snapshot received from the primary yet")
					continue
				}
				return nil
			}
		}
	}
}

func (s *Standby) log(msg string, args ...any) {
	if s.Log != nil {
		s.Log.Warn(msg, args...)
	}
}

func (s *Standby) ready(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.Peer, "/")+"/readyz", nil)
	if err != nil {
		return false
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode == 200
}

// Pull fetches one snapshot, verifies it and replaces DBPath with it. It gives
// up when the primary sends nothing for PullIdle.
func (s *Standby) Pull(ctx context.Context) error {
	idle := s.PullIdle
	if idle <= 0 {
		idle = max(s.Sync, 2*time.Minute)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var stalled atomic.Bool
	timer := time.AfterFunc(idle, func() { stalled.Store(true); cancel() })
	defer timer.Stop()
	err := s.pull(ctx, &progress{t: timer, idle: idle})
	if err != nil && stalled.Load() {
		return fmt.Errorf("snapshot transfer stalled for %v: %w", idle, err)
	}
	return err
}

// progress pushes back the idle timer whenever snapshot bytes arrive.
type progress struct {
	r    io.Reader
	t    *time.Timer
	idle time.Duration
}

func (p *progress) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.t.Reset(p.idle)
	}
	return n, err
}

func (s *Standby) pull(ctx context.Context, prog *progress) error {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.Peer, "/")+"/api/v1/ha/snapshot", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	prog.r = resp.Body
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	dir := filepath.Dir(s.DBPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, incomingPrefix)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := io.Copy(f, prog); err != nil {
		f.Close()
		return err
	}
	prog.t.Stop() // the transfer is done; verifying may take a while
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := Verify(ctx, tmp); err != nil {
		return err
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		_ = os.Remove(s.DBPath + sfx)
	}
	if err := os.Rename(tmp, s.DBPath); err != nil {
		return err
	}
	s.synced.Store(true)
	return nil
}

// Verify checks that path is an intact NocTower database.
func Verify(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var res string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check`).Scan(&res); err != nil {
		return fmt.Errorf("snapshot check: %w", err)
	}
	if res != "ok" {
		return errors.New("snapshot failed its integrity check")
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('tenants','users','monitors')`).Scan(&n); err != nil || n != 3 {
		return errors.New("snapshot is not a NocTower database")
	}
	return nil
}

// StandbyHandler answers while the node is passive: health is fine, readiness
// and everything else report that this node is a standby.
func StandbyHandler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "ok\n")
		case "/api/v1/ha/status":
			if !TokenOK(Bearer(r), token) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Status{Role: RoleStandby, Active: false})
		default:
			w.Header().Set("Retry-After", "30")
			http.Error(w, "this NocTower node is a standby", http.StatusServiceUnavailable)
		}
	})
}

// Fence watches the peer from an active primary and calls stop when the peer
// reports itself active, so two nodes don't both stay active.
func Fence(ctx context.Context, c *http.Client, peer, token string, every time.Duration, stop func(Status)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			st, err := PeerStatus(cctx, c, peer, token)
			cancel()
			if err == nil && st.Active {
				stop(st)
				return
			}
		}
	}
}
