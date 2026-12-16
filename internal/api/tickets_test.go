package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/config"
	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/notify"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/secret"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
	"github.com/mansgaming712-hue/nexusnoc/internal/ticket"
)

// miniJira is a small fake of the Jira Cloud REST API.
type miniJira struct {
	srv      *httptest.Server
	mu       sync.Mutex
	auth     []string
	issues   []string // labels of each created issue
	comments int
	done     int
}

func newMiniJira(t *testing.T) *miniJira {
	j := &miniJira{}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.auth = append(j.auth, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		p := strings.TrimPrefix(r.URL.Path, "/rest/api/3")
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case p == "/myself" || p == "/project/OPS":
			_, _ = io.WriteString(w, `{"key":"OPS","accountId":"1"}`)
		case r.Method == "POST" && p == "/issue":
			f := body["fields"].(map[string]any)
			j.issues = append(j.issues, fmt.Sprint(f["labels"]))
			n := len(j.issues)
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"id":"%d","key":"OPS-%d"}`, 10000+n, n)
		case p == "/search/jql":
			_, _ = io.WriteString(w, `{"issues":[]}`)
		case strings.HasSuffix(p, "/comment"):
			j.comments++
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"id":"1"}`)
		case r.Method == "GET" && strings.HasSuffix(p, "/transitions"):
			_, _ = io.WriteString(w, `{"transitions":[{"id":"31","name":"Done","to":{"name":"Done"}}]}`)
		case r.Method == "POST" && strings.HasSuffix(p, "/transitions"):
			j.done++
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"errorMessages":["not found"]}`)
		}
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *miniJira) counts() (issues, comments, done int, auth []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.issues), j.comments, j.done, append([]string(nil), j.auth...)
}

type ticketEnv struct {
	*env
	worker *ticket.Worker
}

// newTicketEnv is newEnv plus a running ticket worker. The destination
// policy allows loopback so the fake ticket systems are reachable; metadata
// addresses stay refused.
func newTicketEnv(t *testing.T, envCreds ticket.EnvCredentials) *ticketEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secret.New(strings.Repeat("k", 40))
	pol, _ := policy.New(policy.Config{AllowLoopback: true})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New()
	q := alert.NewQueue(ctx, st, box, &notify.Sender{Policy: pol, Timeout: time.Second}, 1)
	eng := alert.New(st, q, h)
	scopes := policy.NewRegistry(func(int64) *policy.Policy { return pol })
	w := &ticket.Worker{Store: st, Box: box, Policy: pol, PolicyFor: scopes.For, AllowHTTP: true, Env: envCreds, CorrelationKey: ticket.InstallationKey("k"),
		PublicURL: "https://noc.example.com", Log: log, Backoff: 5 * time.Millisecond, Timeout: 3 * time.Second}
	w.Start(ctx, 2)
	eng.Hook = w
	cfg := &config.Config{RawRetention: 7 * 24 * time.Hour, AggRetention: 90 * 24 * time.Hour}
	cfg.Tickets.AllowHTTP = true
	a := New(&Server{Cfg: cfg, Store: st, Box: box, Policy: pol, PolicyFor: scopes.For, Scopes: scopes, Hub: h, Alerts: eng, Queue: q, Log: log, Tickets: w})
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(func() {
		srv.Close()
		cancel()
		w.Wait()
		_ = st.Close()
	})
	return &ticketEnv{env: &env{t: t, srv: srv, st: st, api: a}, worker: w}
}

func (e *ticketEnv) tenantID(name string) int64 {
	var id int64
	if err := e.st.DB.QueryRow(`SELECT id FROM tenants WHERE name = ?`, name).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *ticketEnv) incident(tenant int64, sev string) int64 {
	inc, _, err := e.st.OpenIncident(context.Background(), &store.Incident{TenantID: tenant, Fingerprint: fmt.Sprint(time.Now().UnixNano()), Title: "core down", Severity: sev})
	if err != nil {
		e.t.Fatal(err)
	}
	return inc.ID
}

func jiraReq(base, token string) map[string]any {
	return map[string]any{"name": "Jira", "kind": "jira",
		"settings":    map[string]any{"base_url": base, "auth": "cloud", "username": "noc@example.com", "project_key": "OPS"},
		"credentials": map[string]any{"token": token}}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTicketIntegrationLifecycle(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	const token = "jira-api-token-secret-1"
	code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, token))
	must(t, code, 201, b)
	id := int64(b["id"].(float64))
	ids := strconv.FormatInt(id, 10)
	raw, _ := json.Marshal(b)
	if b["credentials_configured"] != true || strings.Contains(string(raw), token) || strings.Contains(string(raw), "secret_enc") {
		t.Fatalf("view: %s", raw)
	}
	set := b["settings"].(map[string]any)
	if set["issue_type"] != "Task" || set["min_severity"] != "warning" {
		t.Fatalf("defaults: %v", set)
	}

	code, b, _ = owner.do("POST", "/api/v1/ticket-integrations/"+ids+"/test", nil)
	must(t, code, 200, b)
	if b["status"] != "sent" {
		t.Fatalf("test: %v", b)
	}

	// Settings change on the same endpoint keeps the stored token.
	code, b, _ = owner.do("PUT", "/api/v1/ticket-integrations/"+ids, map[string]any{"name": "Jira OPS",
		"settings": map[string]any{"base_url": j.srv.URL + "/", "auth": "cloud", "username": "noc@example.com", "project_key": "OPS", "issue_type": "Incident", "resolve_transition": "Done"}})
	must(t, code, 200, b)

	tid := e.tenantID("Acme")
	inc := e.incident(tid, "critical")
	incs := strconv.FormatInt(inc, 10)
	code, b, _ = owner.do("POST", "/api/v1/incidents/"+incs+"/tickets", map[string]any{"integration_id": id})
	must(t, code, 202, b)
	waitFor(t, "ticket", func() bool {
		_, b, _ := owner.do("GET", "/api/v1/incidents/"+incs+"/tickets", nil)
		items, _ := b["items"].([]any)
		return len(items) == 1 && items[0].(map[string]any)["state"] == "open"
	})
	_, b, _ = owner.do("GET", "/api/v1/incidents/"+incs+"/tickets", nil)
	link := b["items"].([]any)[0].(map[string]any)
	if link["external_key"] != "OPS-1" || link["url"] != j.srv.URL+"/browse/OPS-1" || link["integration_name"] != "Jira OPS" || link["kind"] != "jira" {
		t.Fatalf("link: %v", link)
	}
	if _, ok := link["correlation"]; ok {
		t.Fatal("correlation exposed")
	}

	must(t, func() int {
		c, _, _ := owner.do("POST", "/api/v1/incidents/"+incs+"/note", map[string]string{"message": "Looking"})
		return c
	}(), 200, nil)
	must(t, func() int { c, _, _ := owner.do("POST", "/api/v1/incidents/"+incs+"/resolve", nil); return c }(), 200, nil)
	waitFor(t, "resolve", func() bool { _, _, d, _ := j.counts(); return d == 1 })
	issues, comments, _, auths := j.counts()
	if issues != 1 || comments != 2 {
		t.Fatalf("issues %d comments %d", issues, comments)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("noc@example.com:"+token))
	for _, a := range auths {
		if a != want {
			t.Fatalf("auth %q", a)
		}
	}
	// A resolved incident gets no new ticket.
	code, b, _ = owner.do("POST", "/api/v1/incidents/"+incs+"/tickets", map[string]any{})
	must(t, code, 409, b)

	code, b, _ = owner.do("GET", "/api/v1/ticket-deliveries?integration_id="+ids, nil)
	must(t, code, 200, b)
	if n := len(b["items"].([]any)); n != 4 { // test, create, comment, resolve (comment + transition)
		t.Fatalf("deliveries %d: %v", n, b)
	}
	for _, path := range []string{"/api/v1/ticket-integrations", "/api/v1/ticket-integrations/" + ids, "/api/v1/ticket-deliveries", "/api/v1/audit"} {
		_, b, _ := owner.do("GET", path, nil)
		raw, _ := json.Marshal(b)
		if strings.Contains(string(raw), token) || strings.Contains(string(raw), want[6:]) {
			t.Fatalf("secret in %s", path)
		}
	}
	_, b, _ = owner.do("GET", "/api/v1/audit", nil)
	raw, _ = json.Marshal(b)
	for _, a := range []string{"ticket_integration.create", "ticket_integration.update", "ticket_integration.test", "incident.ticket_request"} {
		if !strings.Contains(string(raw), a) {
			t.Errorf("audit lacks %s", a)
		}
	}
	code, b, _ = owner.do("DELETE", "/api/v1/ticket-integrations/"+ids, nil)
	must(t, code, 204, b)
	code, b, _ = owner.do("GET", "/api/v1/ticket-integrations/"+ids, nil)
	must(t, code, 404, b)
}

func TestTicketAlertEngineHook(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "tok-hook"))
	must(t, code, 201, b)
	// The worker hook is called by the engine; simulate the engine's call.
	inc := e.incident(e.tenantID("Acme"), "critical")
	e.worker.IncidentChanged(e.tenantID("Acme"), inc, "opened", "system", "")
	waitFor(t, "ticket", func() bool { n, _, _, _ := j.counts(); return n == 1 })
	// Below the minimum severity: no ticket.
	low := e.incident(e.tenantID("Acme"), "info")
	e.worker.IncidentChanged(e.tenantID("Acme"), low, "opened", "system", "")
	time.Sleep(100 * time.Millisecond)
	if n, _, _, _ := j.counts(); n != 1 {
		t.Fatalf("issues %d", n)
	}
}

func TestTicketPermissions(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	admin := createTenantUser(t, owner, "Beta", "admin@beta.example", "tenant_admin")
	code, b, _ := admin.do("POST", "/api/v1/users", map[string]string{"email": "viewer@beta.example", "name": "V", "role": "viewer", "password": testPassword})
	must(t, code, 201, b)
	code, b, _ = admin.do("POST", "/api/v1/users", map[string]string{"email": "op@beta.example", "name": "O", "role": "operator", "password": testPassword})
	must(t, code, 201, b)
	viewer, _ := e.login("viewer@beta.example", testPassword)
	operator, _ := e.login("op@beta.example", testPassword)

	code, b, _ = admin.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "beta-token"))
	must(t, code, 201, b)
	ids := strconv.FormatInt(int64(b["id"].(float64)), 10)
	inc := strconv.FormatInt(e.incident(e.tenantID("Beta"), "critical"), 10)

	// Viewers read but never change.
	if code, _, _ := viewer.do("GET", "/api/v1/ticket-integrations", nil); code != 200 {
		t.Fatalf("viewer list %d", code)
	}
	for _, c := range []struct{ m, p string }{
		{"POST", "/api/v1/ticket-integrations"}, {"PUT", "/api/v1/ticket-integrations/" + ids}, {"DELETE", "/api/v1/ticket-integrations/" + ids},
		{"POST", "/api/v1/ticket-integrations/" + ids + "/test"}, {"POST", "/api/v1/incidents/" + inc + "/tickets"},
	} {
		if code, b, _ := viewer.do(c.m, c.p, map[string]any{}); code != 403 {
			t.Fatalf("viewer %s %s: %d %v", c.m, c.p, code, b)
		}
	}
	// Operators hold alerts:write and incidents:write.
	if code, b, _ := operator.do("POST", "/api/v1/incidents/"+inc+"/tickets", map[string]any{}); code != 202 {
		t.Fatalf("operator request: %d %v", code, b)
	}
	// API tokens can't manage integrations (browser-only routes), even with alerts:write.
	code, b, _ = admin.do("POST", "/api/v1/tokens", map[string]any{"name": "ci", "scopes": []string{"read", "alerts:write", "incidents:write"}})
	must(t, code, 201, b)
	tc := e.client()
	tc.auth = b["token"].(string)
	if code, _, _ := tc.do("GET", "/api/v1/ticket-integrations", nil); code != 200 {
		t.Fatalf("token read %d", code)
	}
	for _, c := range []struct{ m, p string }{{"POST", "/api/v1/ticket-integrations"}, {"PUT", "/api/v1/ticket-integrations/" + ids}, {"DELETE", "/api/v1/ticket-integrations/" + ids}, {"POST", "/api/v1/ticket-integrations/" + ids + "/test"}} {
		if code, b, _ := tc.do(c.m, c.p, jiraReq(j.srv.URL, "x")); code != 403 {
			t.Fatalf("token %s %s: %d %v", c.m, c.p, code, b)
		}
	}
}

func TestTicketTenantIsolation(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	a := createTenantUser(t, owner, "Alpha", "a@alpha.example", "tenant_admin")
	bc := createTenantUser(t, owner, "Bravo", "b@bravo.example", "tenant_admin")
	code, b, _ := a.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "alpha-token"))
	must(t, code, 201, b)
	ids := strconv.FormatInt(int64(b["id"].(float64)), 10)
	incA := strconv.FormatInt(e.incident(e.tenantID("Alpha"), "critical"), 10)
	code, b, _ = a.do("POST", "/api/v1/incidents/"+incA+"/tickets", map[string]any{})
	must(t, code, 202, b)
	waitFor(t, "ticket", func() bool { n, _, _, _ := j.counts(); return n == 1 })

	for _, c := range []struct {
		m, p string
		body any
	}{
		{"GET", "/api/v1/ticket-integrations/" + ids, nil},
		{"PUT", "/api/v1/ticket-integrations/" + ids, map[string]any{"enabled": false}},
		{"DELETE", "/api/v1/ticket-integrations/" + ids, nil},
		{"POST", "/api/v1/ticket-integrations/" + ids + "/test", nil},
		{"GET", "/api/v1/incidents/" + incA + "/tickets", nil},
		{"POST", "/api/v1/incidents/" + incA + "/tickets", map[string]any{}},
	} {
		if code, b, _ := bc.do(c.m, c.p, c.body); code != 404 {
			t.Fatalf("other tenant %s %s: %d %v", c.m, c.p, code, b)
		}
	}
	// Bravo can't point its own incident at Alpha's integration either.
	incB := strconv.FormatInt(e.incident(e.tenantID("Bravo"), "critical"), 10)
	if code, b, _ := bc.do("POST", "/api/v1/incidents/"+incB+"/tickets", map[string]any{"integration_id": json.Number(ids)}); code != 404 {
		t.Fatalf("foreign integration: %d %v", code, b)
	}
	for _, p := range []string{"/api/v1/ticket-integrations", "/api/v1/ticket-deliveries", "/api/v1/ticket-deliveries?integration_id=" + ids} {
		_, b, _ := bc.do("GET", p, nil)
		if items, _ := b["items"].([]any); len(items) != 0 {
			t.Fatalf("%s leaks: %v", p, b)
		}
	}
	if code, b, _ := a.do("GET", "/api/v1/ticket-integrations/"+ids, nil); code != 200 || b["enabled"] != true {
		t.Fatalf("alpha's integration changed: %d %v", code, b)
	}
}

func TestTicketValidation(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	with := func(f func(m map[string]any)) map[string]any {
		m := jiraReq(j.srv.URL, "tok-validate")
		f(m)
		return m
	}
	set := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["settings"].(map[string]any)[k] = v }
	}
	for name, body := range map[string]any{
		"no name":         with(func(m map[string]any) { m["name"] = "" }),
		"bad kind":        with(func(m map[string]any) { m["kind"] = "zendesk" }),
		"no settings":     with(func(m map[string]any) { delete(m, "settings") }),
		"userinfo":        with(set("base_url", "https://u:p@acme.atlassian.net")),
		"js url":          with(set("base_url", "javascript:alert(1)")),
		"jql injection":   with(set("project_key", `OPS" OR 1=1 --`)),
		"control chars":   with(set("issue_type", "Task\u0007")),
		"unknown setting": with(set("webhook", "https://x.example")),
		"no token":        with(func(m map[string]any) { delete(m, "credentials") }),
		"header split":    with(func(m map[string]any) { m["credentials"] = map[string]any{"token": "a\r\nHost: evil"} }),
		"unknown field":   with(func(m map[string]any) { m["secret_enc"] = "x" }),
		"env and creds":   with(func(m map[string]any) { m["use_env"] = true }),
	} {
		if code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", body); code != 400 {
			t.Errorf("%s: %d %v", name, code, b)
		}
	}
	// http is refused unless NEXUSNOC_TICKETS_ALLOW_HTTP is set.
	e.api.Cfg.Tickets.AllowHTTP = false
	if code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "t")); code != 400 || !strings.Contains(fmt.Sprint(b), "https") {
		t.Fatalf("http accepted: %d %v", code, b)
	}
	e.api.Cfg.Tickets.AllowHTTP = true

	// Capacity.
	for i := 0; i < store.MaxTicketIntegrations; i++ {
		body := jiraReq(j.srv.URL, "t")
		body["name"] = fmt.Sprint("J", i)
		code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", body)
		must(t, code, 201, b)
	}
	code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "t"))
	must(t, code, 409, b)
}

func TestTicketCredentialsCannotBeRedirected(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	attacker := newMiniJira(t)
	code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "stored-token-xyz"))
	must(t, code, 201, b)
	ids := strconv.FormatInt(int64(b["id"].(float64)), 10)
	move := map[string]any{"settings": map[string]any{"base_url": attacker.srv.URL, "auth": "cloud", "username": "noc@example.com", "project_key": "OPS"}}
	code, b, _ = owner.do("PUT", "/api/v1/ticket-integrations/"+ids, move)
	must(t, code, 400, b)
	move["settings"].(map[string]any)["base_url"] = j.srv.URL
	move["settings"].(map[string]any)["auth"] = "datacenter"
	code, b, _ = owner.do("PUT", "/api/v1/ticket-integrations/"+ids, move)
	must(t, code, 400, b)
	if code, b, _ := owner.do("PUT", "/api/v1/ticket-integrations/"+ids, map[string]any{"kind": "servicenow"}); code != 400 {
		t.Fatalf("kind changed: %d %v", code, b)
	}
	owner.do("POST", "/api/v1/ticket-integrations/"+ids+"/test", nil)
	if _, _, _, a := attacker.counts(); len(a) != 0 {
		t.Fatal("credentials sent to the new URL")
	}
	// With new credentials the move is fine.
	move["settings"].(map[string]any)["base_url"] = attacker.srv.URL
	move["settings"].(map[string]any)["auth"] = "cloud"
	move["credentials"] = map[string]any{"token": "new-token"}
	code, b, _ = owner.do("PUT", "/api/v1/ticket-integrations/"+ids, move)
	must(t, code, 200, b)
}

func TestTicketMetadataTargetRefused(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	body := jiraReq("http://169.254.169.254", "metadata-token")
	code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", body)
	must(t, code, 201, b)
	ids := strconv.FormatInt(int64(b["id"].(float64)), 10)
	code, b, _ = owner.do("POST", "/api/v1/ticket-integrations/"+ids+"/test", nil)
	must(t, code, 200, b)
	if b["status"] != "failed" || b["error"] != "destination not allowed by policy" {
		t.Fatalf("metadata reached: %v", b)
	}
}

func TestTicketServerCredentials(t *testing.T) {
	j := newMiniJira(t)
	e := newTicketEnv(t, ticket.EnvCredentials{JiraURL: j.srv.URL, JiraUser: "svc@example.com", JiraToken: "server-token-777"})
	owner := e.setup() // super admin
	admin := createTenantUser(t, owner, "Gamma", "admin@gamma.example", "tenant_admin")
	envReq := func(base string) map[string]any {
		return map[string]any{"name": "Corp Jira", "kind": "jira", "use_env": true,
			"settings": map[string]any{"base_url": base, "auth": "cloud", "project_key": "OPS"}}
	}
	if code, b, _ := admin.do("POST", "/api/v1/ticket-integrations", envReq(j.srv.URL)); code != 403 {
		t.Fatalf("tenant admin used server credentials: %d %v", code, b)
	}
	other := newMiniJira(t)
	if code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", envReq(other.srv.URL)); code != 400 {
		t.Fatalf("server credentials sent elsewhere: %d %v", code, b)
	}
	code, b, _ := owner.do("POST", "/api/v1/ticket-integrations", envReq(j.srv.URL), "X-NexusNOC-Tenant", strconv.FormatInt(e.tenantID("Gamma"), 10))
	must(t, code, 201, b)
	if b["use_env"] != true || b["credentials_configured"] != true {
		t.Fatalf("%v", b)
	}
	ids := strconv.FormatInt(int64(b["id"].(float64)), 10)
	code, b, _ = owner.do("POST", "/api/v1/ticket-integrations/"+ids+"/test", nil, "X-NexusNOC-Tenant", strconv.FormatInt(e.tenantID("Gamma"), 10))
	must(t, code, 200, b)
	if b["status"] != "sent" {
		t.Fatalf("%v", b)
	}
	_, _, _, auths := j.counts()
	if auths[len(auths)-1] != "Basic "+base64.StdEncoding.EncodeToString([]byte("svc@example.com:server-token-777")) {
		t.Fatalf("auth %q", auths[len(auths)-1])
	}
	// The tenant admin may see it but neither change nor delete it.
	if code, b, _ := admin.do("PUT", "/api/v1/ticket-integrations/"+ids, map[string]any{"enabled": false}); code != 403 {
		t.Fatalf("%d %v", code, b)
	}
	if code, b, _ := admin.do("DELETE", "/api/v1/ticket-integrations/"+ids, nil); code != 403 {
		t.Fatalf("%d %v", code, b)
	}
	if code, b, _ := admin.do("PUT", "/api/v1/ticket-integrations/"+ids, map[string]any{"use_env": false, "credentials": map[string]any{"token": "x"}}); code != 403 {
		t.Fatalf("%d %v", code, b)
	}
}

// Manual ticket requests are limited per tenant, so an API token can't keep
// the shared ticket queue full and push other tenants' work out of it.
func TestTicketManualRequestRateLimit(t *testing.T) {
	e := newTicketEnv(t, ticket.EnvCredentials{})
	owner := e.setup()
	j := newMiniJira(t)
	admin := createTenantUser(t, owner, "Delta", "admin@delta.example", "tenant_admin")
	code, b, _ := admin.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "delta-token"))
	must(t, code, 201, b)
	inc := strconv.FormatInt(e.incident(e.tenantID("Delta"), "critical"), 10)
	limited := false
	for i := 0; i < 40; i++ {
		code, b, h := admin.do("POST", "/api/v1/incidents/"+inc+"/tickets", map[string]any{})
		if code == 429 {
			if h.Get("Retry-After") == "" || i < 30 {
				t.Fatalf("limited after %d requests: %v", i, b)
			}
			limited = true
			break
		}
		must(t, code, 202, b)
	}
	if !limited {
		t.Fatal("manual ticket requests are not rate limited")
	}
	// Another tenant has its own budget.
	other := createTenantUser(t, owner, "Epsilon", "admin@epsilon.example", "tenant_admin")
	code, b, _ = other.do("POST", "/api/v1/ticket-integrations", jiraReq(j.srv.URL, "eps-token"))
	must(t, code, 201, b)
	incE := strconv.FormatInt(e.incident(e.tenantID("Epsilon"), "critical"), 10)
	if code, b, _ := other.do("POST", "/api/v1/incidents/"+incE+"/tickets", map[string]any{}); code != 202 {
		t.Fatalf("other tenant limited: %d %v", code, b)
	}
	// Still one ticket for the incident however often it was requested.
	waitFor(t, "tickets", func() bool { c, _, _, _ := j.counts(); return c >= 2 })
	waitFor(t, "queue drained", func() bool { return e.worker.Pending() == 0 })
	time.Sleep(200 * time.Millisecond)
	if c, _, _, _ := j.counts(); c != 2 {
		t.Fatalf("issues %d, want one per tenant", c)
	}
}
