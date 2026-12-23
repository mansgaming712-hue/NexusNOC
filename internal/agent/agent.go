package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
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
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/pqtls"
	"github.com/mansgaming712-hue/noctower/internal/probe"
)

// Config configures an agent.
type Config struct {
	// Server is the base URL of the NocTower server. It must be https://,
	// except http://localhost style loopback addresses for testing.
	Server string
	// StateDir holds the credential and the result buffer.
	StateDir string
	// EnrollToken is used once, when StateDir has no credential yet.
	EnrollToken string
	// Policy is this agent's own destination policy. The tenant scope the
	// server sends narrows it further; it is never loosened.
	Policy *policy.Policy
	// MaxBuffered caps results kept while the server is unreachable; the
	// oldest are dropped beyond it. 0 means 100000.
	MaxBuffered int
	Version     string
	Log         *slog.Logger
	// Client is used for requests; nil builds one (tests inject their own).
	Client *http.Client
	// Flush is how often buffered results are sent; 0 means 5 seconds.
	Flush time.Duration
}

// Agent runs checks assigned by the server and reports their results.
type Agent struct {
	cfg  Config
	base *url.URL
	cred string

	mu      sync.Mutex
	pending []Result
	head    uint64 // results ever removed from the front of pending
	dropped int64
	dead    int // buffer file lines (results and acks) no longer pending
	checks  map[int64]*running
}

type running struct {
	sig    string
	cancel context.CancelFunc
}

const (
	credFile   = "credential"
	bufferFile = "buffer.jsonl"
	// compactMin is the fewest dead lines worth rewriting the buffer file for.
	compactMin = 1024
)

// ackRecord is a buffer file line that removes results from the front, so a
// sent batch costs one appended line instead of a rewrite of the whole file.
type ackRecord struct {
	Ack int `json:"ack"`
}

var ackPrefix = []byte(`{"ack":`)

// ErrRevoked means the server no longer accepts this agent's credential.
var ErrRevoked = errors.New("agent credential rejected by the server (revoked?)")

// CheckServerURL refuses plain HTTP unless the host is a loopback address, so
// the credential and results never cross a network unencrypted.
func CheckServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("server must be a URL like https://noc.example.com")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("server must use https:// (plain http is allowed only for a loopback address)")
		}
	default:
		return nil, errors.New("server must use https://")
	}
	return u, nil
}

// New prepares an agent: it validates the configuration and loads the saved
// credential and result buffer.
func New(cfg Config) (*Agent, error) {
	base, err := CheckServerURL(cfg.Server)
	if err != nil {
		return nil, err
	}
	if cfg.Policy == nil {
		return nil, errors.New("destination policy is required")
	}
	if cfg.StateDir == "" {
		return nil, errors.New("state directory is required")
	}
	if cfg.MaxBuffered <= 0 {
		cfg.MaxBuffered = 100000
	}
	if cfg.Flush <= 0 {
		cfg.Flush = 5 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSClientConfig: pqtls.Client(tls.VersionTLS12), ForceAttemptHTTP2: true,
		}}
	}
	// Never follow a redirect: it could carry the credential elsewhere.
	c := *cfg.Client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg.Client = &c
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, base: base, checks: map[int64]*running{}}
	if b, err := os.ReadFile(filepath.Join(cfg.StateDir, credFile)); err == nil {
		a.cred = strings.TrimSpace(string(b))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := a.loadBuffer(); err != nil {
		return nil, err
	}
	if a.dead > 0 {
		// Start from a clean file: no acked results or torn last line.
		if err := a.saveBufferLocked(); err != nil {
			return nil, err
		}
		a.dead = 0
	}
	return a, nil
}

func (a *Agent) url(p string) string { return a.base.String() + p }

func (a *Agent) do(ctx context.Context, method, path string, body, out any, authed bool) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.url(path), rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-NocTower-Agent-Version", a.cfg.Version)
	if authed {
		req.Header.Set("Authorization", "Bearer "+a.cred)
	}
	resp, err := a.cfg.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return resp.StatusCode, fmt.Errorf("server answered %d: %s", resp.StatusCode, e.Error)
	}
	if out != nil {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// Enroll exchanges the enrolment token for a credential and saves it with
// owner-only permissions. It does nothing when a credential exists.
func (a *Agent) Enroll(ctx context.Context) error {
	if a.cred != "" {
		return nil
	}
	if !strings.HasPrefix(a.cfg.EnrollToken, EnrollPrefix) {
		return errors.New("no saved credential: set an enrolment token (nne_…) from Admin > Agents")
	}
	var out EnrollResponse
	if _, err := a.do(ctx, http.MethodPost, "/api/v1/agent/enroll", EnrollRequest{Token: a.cfg.EnrollToken, Version: a.cfg.Version}, &out, false); err != nil {
		return fmt.Errorf("enrolment failed: %w", err)
	}
	if !strings.HasPrefix(out.Credential, CredentialPrefix) {
		return errors.New("enrolment failed: server sent no credential")
	}
	if err := writePrivate(filepath.Join(a.cfg.StateDir, credFile), []byte(out.Credential+"\n")); err != nil {
		return fmt.Errorf("save credential: %w", err)
	}
	a.cred = out.Credential
	a.cfg.Log.Info("enrolled", "agent_id", out.AgentID, "name", out.Name)
	return nil
}

// writePrivate replaces path atomically with an owner-only file.
func writePrivate(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Run enrols if needed, then polls assignments and sends results until ctx
// ends or the server rejects the credential.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.Enroll(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- a.sender(ctx) }()
	poll := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			a.stopAll()
			return nil
		case err := <-errc:
			a.stopAll()
			return err
		case <-time.After(poll):
		}
		next, err := a.Sync(ctx)
		if errors.Is(err, ErrRevoked) {
			a.stopAll()
			return err
		}
		if err != nil {
			a.cfg.Log.Warn("fetch assignments", "err", err)
			next = 30 * time.Second
		}
		poll = next
	}
}

// Sync fetches the assignments once and starts, restarts or stops checks to
// match. It returns how long to wait before the next poll.
func (a *Agent) Sync(ctx context.Context) (time.Duration, error) {
	var as Assignments
	code, err := a.do(ctx, http.MethodGet, "/api/v1/agent/assignments", nil, &as, true)
	if code == http.StatusUnauthorized {
		return 0, ErrRevoked
	}
	if err != nil {
		return 0, err
	}
	pol, err := a.cfg.Policy.Restrict(as.Scope)
	if err != nil {
		return 0, fmt.Errorf("tenant scope: %w", err)
	}
	scope, _ := json.Marshal(as.Scope)
	want := map[int64]Check{}
	for _, c := range as.Checks {
		want[c.ID] = c
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, r := range a.checks {
		c, ok := want[id]
		if !ok || r.sig != sig(c, scope) {
			r.cancel()
			delete(a.checks, id)
		}
	}
	for id, c := range want {
		if _, ok := a.checks[id]; ok {
			continue
		}
		p, err := probe.New(probe.Spec{Kind: probe.Kind(c.Kind), Target: c.Target, Port: c.Port, Timeout: time.Duration(c.TimeoutMS) * time.Millisecond, Options: c.Options}, pol)
		cctx, cancel := context.WithCancel(ctx)
		a.checks[id] = &running{sig: sig(c, scope), cancel: cancel}
		if err != nil {
			// Report the refusal as a failed result so the operator sees why.
			a.addLocked(Result{MonitorID: id, TS: time.Now().UnixMilli(), Error: "agent refused this check: " + err.Error()})
			cancel()
			continue
		}
		go a.runCheck(cctx, c, p)
	}
	poll := time.Duration(as.PollS) * time.Second
	if poll < 5*time.Second || poll > 10*time.Minute {
		poll = 30 * time.Second
	}
	return poll, nil
}

func sig(c Check, scope []byte) string {
	b, _ := json.Marshal([]any{c, string(scope)})
	return string(b)
}

func (a *Agent) stopAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, r := range a.checks {
		r.cancel()
		delete(a.checks, id)
	}
}

func (a *Agent) runCheck(ctx context.Context, c Check, p probe.Prober) {
	iv := time.Duration(c.IntervalS) * time.Second
	if iv < time.Second {
		iv = time.Second
	}
	timer := time.NewTimer(time.Duration(c.ID%97) * iv / 97)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		start := time.Now()
		tctx, cancel := context.WithTimeout(ctx, time.Duration(c.TimeoutMS)*time.Millisecond+2*time.Second)
		res := p.Probe(tctx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		r := Result{MonitorID: c.ID, TS: start.UnixMilli(), OK: res.OK, Error: truncate(res.Error, MaxErrorLen), Detail: flatDetail(res.Detail)}
		if res.OK {
			us := res.RTT.Microseconds()
			r.RTTus = &us
			r.Error = ""
		}
		a.add(r)
		timer.Reset(time.Until(start.Add(iv)))
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// flatDetail keeps the scalar detail values the server accepts.
func flatDetail(d map[string]any) map[string]any {
	if len(d) == 0 {
		return nil
	}
	out := map[string]any{}
	for k, v := range d {
		if len(out) >= MaxDetailKeys || len(k) > 64 {
			break
		}
		switch t := v.(type) {
		case bool, float64:
			out[k] = t
		case int:
			out[k] = float64(t)
		case int64:
			out[k] = float64(t)
		case string:
			out[k] = truncate(t, MaxDetailValue)
		}
	}
	return out
}

func (a *Agent) add(r Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.addLocked(r)
}

func (a *Agent) addLocked(r Result) {
	a.pending = append(a.pending, r)
	if err := a.appendBuffer(r); err != nil {
		a.cfg.Log.Warn("buffer write", "err", err)
	}
	if over := len(a.pending) - a.cfg.MaxBuffered; over > 0 {
		a.dropped += int64(over)
		a.cfg.Log.Warn("result buffer full: oldest results dropped", "dropped", over)
		if err := a.dropFrontLocked(over); err != nil {
			a.cfg.Log.Warn("buffer write", "err", err)
		}
	}
}

// dropFrontLocked removes k results from the front of pending and records
// that in the buffer file with an ack line. The file is rewritten only once
// its dead lines outnumber the pending ones, so the cost stays proportional
// to the results added rather than to the buffer size.
func (a *Agent) dropFrontLocked(k int) error {
	a.pending = a.pending[k:]
	if len(a.pending) == 0 {
		a.pending = nil
	}
	a.head += uint64(k)
	a.dead += k + 1
	err := a.appendBuffer(ackRecord{Ack: k})
	if err == nil && a.dead < max(len(a.pending), compactMin) {
		return nil
	}
	// Compact, or repair the file if the ack line couldn't be written.
	if err := a.saveBufferLocked(); err != nil {
		return err
	}
	a.dead = 0
	return nil
}

func (a *Agent) appendBuffer(v any) error {
	f, err := os.OpenFile(filepath.Join(a.cfg.StateDir, bufferFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(v)
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (a *Agent) saveBufferLocked() error {
	var buf bytes.Buffer
	for _, r := range a.pending {
		b, _ := json.Marshal(r)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return writePrivate(filepath.Join(a.cfg.StateDir, bufferFile), buf.Bytes())
}

func (a *Agent) loadBuffer() error {
	f, err := os.Open(filepath.Join(a.cfg.StateDir, bufferFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	lines := 0
	for sc.Scan() {
		lines++
		if bytes.HasPrefix(sc.Bytes(), ackPrefix) {
			var ack ackRecord
			if json.Unmarshal(sc.Bytes(), &ack) == nil && ack.Ack > 0 {
				a.pending = a.pending[min(ack.Ack, len(a.pending)):]
			}
			continue
		}
		var r Result
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.MonitorID > 0 {
			a.pending = append(a.pending, r)
		}
	}
	if over := len(a.pending) - a.cfg.MaxBuffered; over > 0 {
		a.pending = a.pending[over:]
	}
	a.dead = lines - len(a.pending)
	return nil // a torn last line after a crash is skipped
}

// Pending reports how many results wait to be sent.
func (a *Agent) Pending() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.pending)
}

func (a *Agent) sender(ctx context.Context) error {
	t := time.NewTicker(a.cfg.Flush)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		for {
			n, err := a.Send(ctx)
			if errors.Is(err, ErrRevoked) {
				return err
			}
			if err != nil {
				a.cfg.Log.Warn("send results", "err", err, "pending", a.Pending())
				break
			}
			if n < MaxBatch {
				break
			}
		}
	}
}

// Send uploads one batch of buffered results, oldest first, and returns how
// many left the buffer. Results stay buffered when the server can't be
// reached; ones it refuses are logged and dropped.
func (a *Agent) Send(ctx context.Context) (int, error) {
	a.mu.Lock()
	n := min(len(a.pending), MaxBatch)
	batch := append([]Result(nil), a.pending[:n]...)
	end := a.head + uint64(n)
	a.mu.Unlock()
	if n == 0 {
		return 0, nil
	}
	var out ResultsResponse
	code, err := a.do(ctx, http.MethodPost, "/api/v1/agent/results", ResultBatch{Version: a.cfg.Version, Results: batch}, &out, true)
	switch {
	case code == http.StatusUnauthorized:
		return 0, ErrRevoked
	case err != nil && (code == http.StatusBadRequest || code == http.StatusRequestEntityTooLarge):
		a.cfg.Log.Error("server refused a result batch; dropping it", "err", err, "results", n)
	case err != nil:
		return 0, err
	default:
		for _, rj := range out.Rejected {
			if rj.Index >= 0 && rj.Index < n {
				a.cfg.Log.Warn("result refused", "monitor_id", batch[rj.Index].MonitorID, "err", rj.Error)
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Results dropped for space while the batch was in flight are already gone.
	if end > a.head {
		if k := min(int(end-a.head), len(a.pending)); k > 0 {
			return n, a.dropFrontLocked(k)
		}
	}
	return n, nil
}
