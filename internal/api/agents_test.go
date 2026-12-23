package api

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/agent"
	"github.com/mansgaming712-hue/noctower/internal/policy"
)

// enrolAgent creates an agent through the admin API and enrols it, returning
// its id and credential.
func enrolAgent(t *testing.T, owner *client, name string) (int64, string) {
	t.Helper()
	code, b, _ := owner.do("POST", "/api/v1/agents", map[string]any{"name": name})
	must(t, code, 201, b)
	tok := b["enroll_token"].(string)
	id := int64(b["agent"].(map[string]any)["id"].(float64))
	ac := owner.e.client()
	code, b, _ = ac.do("POST", "/api/v1/agent/enroll", map[string]string{"token": tok, "version": "test"})
	must(t, code, 200, b)
	cred := b["credential"].(string)
	if !strings.HasPrefix(cred, agent.CredentialPrefix) {
		t.Fatalf("credential format %q", cred)
	}
	// Single use.
	if code, b, _ := ac.do("POST", "/api/v1/agent/enroll", map[string]string{"token": tok}); code != 401 {
		t.Fatalf("enrolment token reused: %d %v", code, b)
	}
	return id, cred
}

func agentMonitor(t *testing.T, owner *client, agentID int64, target string) int64 {
	t.Helper()
	code, b, _ := owner.do("POST", "/api/v1/monitors", map[string]any{"name": "via agent " + target, "kind": "tcp", "target": target, "port": 443, "interval_s": 30, "agent_id": agentID})
	must(t, code, 201, b)
	return int64(b["id"].(float64))
}

func TestAgentEnrolAssignAndReport(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	aid, cred := enrolAgent(t, owner, "Branch office")
	mid := agentMonitor(t, owner, aid, "10.1.2.3")
	e.api.Sched.Reconcile(context.Background())

	ac := e.client()
	ac.auth = cred
	code, b, _ := ac.do("GET", "/api/v1/agent/assignments", nil)
	must(t, code, 200, b)
	checks := b["checks"].([]any)
	if len(checks) != 1 || int64(checks[0].(map[string]any)["id"].(float64)) != mid {
		t.Fatalf("assignments %v", b)
	}
	now := time.Now().UnixMilli()
	rtt := int64(1500)
	code, b, _ = ac.do("POST", "/api/v1/agent/results", agent.ResultBatch{Results: []agent.Result{
		{MonitorID: mid, TS: now - 60_000, OK: true, RTTus: &rtt},
		{MonitorID: mid, TS: now - 30_000, OK: false, Error: "connection refused"},
		{MonitorID: mid, TS: now - 30_000, OK: false, Error: "resent"},              // duplicate
		{MonitorID: mid, TS: now - 20_000, OK: false, Error: "too soon"},            // under half the 30 s interval
		{MonitorID: mid + 999, TS: now, OK: false},                                  // not assigned
		{MonitorID: mid, TS: now, OK: true},                                         // ok without rtt
		{MonitorID: mid, TS: now + 3_600_000, OK: false},                            // from the future
		{MonitorID: mid, TS: now, OK: false, Detail: map[string]any{"x": []any{1}}}, // nested detail
	}})
	must(t, code, 200, b)
	if b["accepted"] != float64(2) || b["duplicate"] != float64(1) || len(b["rejected"].([]any)) != 5 {
		t.Fatalf("results %v", b)
	}
	code, b, _ = owner.do("GET", "/api/v1/monitors/"+strconv.FormatInt(mid, 10), nil)
	must(t, code, 200, b)
	live := b["live"].(map[string]any)
	if live["last_ok"] != false || live["last_error"] != "connection refused" {
		t.Fatalf("live state not fed by agent: %v", live)
	}

	// The test endpoint runs on the server, so it refuses agent checks.
	if code, b, _ := owner.do("POST", "/api/v1/monitors/test", map[string]any{"kind": "tcp", "target": "10.1.2.3", "port": 443, "agent_id": aid}); code != 400 {
		t.Fatalf("server-side test of an agent check: %d %v", code, b)
	}

	// Revocation stops the credential at once.
	code, b, _ = owner.do("DELETE", "/api/v1/agents/"+strconv.FormatInt(aid, 10), nil)
	must(t, code, 204, b)
	if code, b, _ := ac.do("GET", "/api/v1/agent/assignments", nil); code != 401 {
		t.Fatalf("revoked agent still served: %d %v", code, b)
	}
	if code, b, _ := owner.do("POST", "/api/v1/monitors", map[string]any{"name": "x", "kind": "tcp", "target": "10.1.2.4", "port": 1, "agent_id": aid}); code != 400 {
		t.Fatalf("check assigned to a revoked agent: %d %v", code, b)
	}
}

func TestAgentTenantIsolation(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	_, credA := enrolAgent(t, owner, "A")
	other := createTenantUser(t, owner, "Other", "other@example.com", "tenant_admin")
	bid, _ := enrolAgent(t, other, "B")
	midB := agentMonitor(t, other, bid, "10.9.9.9")
	e.api.Sched.Reconcile(context.Background())

	// Agent A can't report on tenant B's check.
	ac := e.client()
	ac.auth = credA
	code, b, _ := ac.do("POST", "/api/v1/agent/results", agent.ResultBatch{Results: []agent.Result{{MonitorID: midB, TS: time.Now().UnixMilli(), OK: false}}})
	must(t, code, 200, b)
	if b["accepted"] != float64(0) {
		t.Fatalf("cross-tenant result accepted: %v", b)
	}
	// Tenant A can't assign its check to tenant B's agent or see it.
	if code, b, _ := owner.do("POST", "/api/v1/monitors", map[string]any{"name": "x", "kind": "tcp", "target": "10.1.1.1", "port": 1, "agent_id": bid}); code != 400 {
		t.Fatalf("cross-tenant agent assignment: %d %v", code, b)
	}
	if code, b, _ := owner.do("DELETE", "/api/v1/agents/"+strconv.FormatInt(bid, 10), nil); code != 404 {
		t.Fatalf("cross-tenant revoke: %d %v", code, b)
	}
	_, b, _ = owner.do("GET", "/api/v1/agents", nil)
	if strings.Contains(jsonString(b), `"B"`) || strings.Contains(jsonString(b), "hash") {
		t.Fatalf("agent list leaks: %v", b)
	}
}

func TestAgentAuthAndCredentialIssuance(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	ac := e.client()
	for _, h := range []string{"", "nct_abc", "nna_wrong", "Basic x"} {
		ac.auth = strings.TrimPrefix(h, "Basic ")
		if code, b, _ := ac.do("GET", "/api/v1/agent/assignments", nil); code != 401 {
			t.Fatalf("auth %q: %d %v", h, code, b)
		}
	}
	// A session cookie is not an agent credential.
	if code, b, _ := owner.do("GET", "/api/v1/agent/assignments", nil); code != 401 {
		t.Fatalf("session reached agent endpoint: %d %v", code, b)
	}
	// API tokens can't mint agent credentials; only a browser session can.
	code, b, _ := owner.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "monitors:write"}})
	must(t, code, 201, b)
	tc := e.client()
	tc.auth = b["token"].(string)
	if code, b, _ := tc.do("POST", "/api/v1/agents", map[string]any{"name": "x"}); code != 403 {
		t.Fatalf("token created an agent: %d %v", code, b)
	}
	// A bad enrolment token is refused and the endpoint is rate limited.
	limited := false
	for i := 0; i < 15; i++ {
		code, _, _ := ac.do("POST", "/api/v1/agent/enroll", map[string]string{"token": "nne_guess" + strconv.Itoa(i)})
		if code == 429 {
			limited = true
			break
		}
		if code != 401 {
			t.Fatalf("bad enrolment token: %d", code)
		}
	}
	if !limited {
		t.Fatal("enrolment guesses are not rate limited")
	}
}

func TestAgentScopeValidation(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	aid, _ := enrolAgent(t, owner, "A")
	for _, target := range []string{"169.254.169.254", "127.0.0.1", "224.0.0.1"} {
		if code, b, _ := owner.do("POST", "/api/v1/monitors", map[string]any{"name": "x", "kind": "tcp", "target": target, "port": 80, "agent_id": aid}); code != 400 {
			t.Fatalf("agent check to %s allowed: %d %v", target, code, b)
		}
	}
}

// The real agent client against the real server: enrol, run a check, report.
func TestAgentClientEndToEnd(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/agents", map[string]any{"name": "e2e"})
	must(t, code, 201, b)
	tok := b["enroll_token"].(string)
	aid := int64(b["agent"].(map[string]any)["id"].(float64))
	// A loopback port nothing listens on: the check fails fast, stays off
	// the network and is reported as down.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	e.api.AgentBase, _ = policy.New(policy.Config{AllowLoopback: true})
	code, b, _ = owner.do("POST", "/api/v1/monitors", map[string]any{"name": "e2e", "kind": "tcp", "target": "127.0.0.1", "port": port, "interval_s": 30, "timeout_ms": 1000, "agent_id": aid})
	must(t, code, 201, b)
	mid := int64(b["id"].(float64))
	e.api.Sched.Reconcile(context.Background())

	pol, _ := policy.New(policy.Config{AllowLoopback: true})
	dir := t.TempDir()
	cl, err := agent.New(agent.Config{Server: e.srv.URL, StateDir: dir, EnrollToken: tok, Policy: pol, Version: "e2e",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := cl.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Wait for the first attempt (timeout 5 s at most) and send it.
	deadline := time.Now().Add(15 * time.Second)
	for cl.Pending() == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if n, err := cl.Send(ctx); err != nil || n == 0 {
		t.Fatalf("send: %d %v", n, err)
	}
	_, b, _ = owner.do("GET", "/api/v1/monitors/"+strconv.FormatInt(mid, 10), nil)
	if live, _ := b["live"].(map[string]any); live == nil || live["status"] == "pending" {
		t.Fatalf("agent result did not reach the server: %v", b)
	}
	// A second agent process re-uses the saved credential without a token.
	cl2, err := agent.New(agent.Config{Server: e.srv.URL, StateDir: dir, Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl2.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cl2.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
}

// An agent can't flood a check with backdated results, and a tenant's agents
// share a per-minute budget of result rows.
func TestAgentResultFloodAndQuota(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	aid, cred := enrolAgent(t, owner, "Flood")
	mid := agentMonitor(t, owner, aid, "10.1.2.3")
	e.api.Sched.Reconcile(context.Background())
	ac := e.client()
	ac.auth = cred
	base := time.Now().Add(-10 * time.Minute).UnixMilli()
	batch := make([]agent.Result, agent.MaxBatch)
	for i := range batch {
		batch[i] = agent.Result{MonitorID: mid, TS: base + int64(i)*1000, OK: false}
	}
	code, b, _ := ac.do("POST", "/api/v1/agent/results", agent.ResultBatch{Results: batch})
	must(t, code, 200, b)
	// A 30 s check: one result per 15 s at most, the rest refused (not dropped silently).
	if b["accepted"] != float64(34) || len(b["rejected"].([]any)) != agent.MaxBatch-34 {
		t.Fatalf("flood: accepted %v, rejected %d", b["accepted"], len(b["rejected"].([]any)))
	}

	e.api.agentRows = newQuota(3, time.Minute)
	now := time.Now().UnixMilli()
	two := []agent.Result{{MonitorID: mid, TS: now - 30_000, OK: false}, {MonitorID: mid, TS: now, OK: false}}
	code, b, _ = ac.do("POST", "/api/v1/agent/results", agent.ResultBatch{Results: two})
	must(t, code, 200, b)
	code, b, hdr := ac.do("POST", "/api/v1/agent/results", agent.ResultBatch{Results: two})
	if code != 429 || hdr.Get("Retry-After") == "" {
		t.Fatalf("tenant row quota: %d %v", code, b)
	}
}

// Results the scheduler can no longer store are answered with a retryable
// status, so the agent keeps them instead of deleting them.
func TestAgentResultsRefusedWhileStopping(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	aid, cred := enrolAgent(t, owner, "Late")
	mid := agentMonitor(t, owner, aid, "10.1.2.3")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.api.Sched.Run(ctx); close(done) }()
	time.Sleep(200 * time.Millisecond) // first reconcile
	cancel()
	<-done
	ac := e.client()
	ac.auth = cred
	code, b, hdr := ac.do("POST", "/api/v1/agent/results", agent.ResultBatch{Results: []agent.Result{{MonitorID: mid, TS: time.Now().UnixMilli(), OK: false}}})
	if code != 503 || hdr.Get("Retry-After") == "" {
		t.Fatalf("result after the scheduler stopped: %d %v", code, b)
	}
}

// Shutting the HTTP server down ends open live streams at once instead of
// waiting out the shutdown timeout.
func TestShutdownEndsLiveStreams(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	e.srv.Config.RegisterOnShutdown(e.api.CloseStreams)
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/events", nil)
	req.Header.Set("Origin", e.srv.URL)
	resp, err := owner.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("events: %d", resp.StatusCode)
	}
	first := make([]byte, 64)
	if _, err := resp.Body.Read(first); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := e.srv.Config.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown with an open stream: %v after %v", err, time.Since(start))
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("stream did not end cleanly: %v", err)
	}
}
