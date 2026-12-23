package ticket

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	box    *secret.Box
	w      *Worker
	tenant int64
	logs   *syncBuf
}

func newHarness(t *testing.T, cfg policy.Config, start bool) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	box, err := secret.New(strings.Repeat("s", 40))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := st.CreateTenant(ctx, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuf{}
	w := &Worker{Store: st, Box: box, Policy: pol, AllowHTTP: true, CorrelationKey: []byte("install-key"), PublicURL: "https://noc.example.com",
		Log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), Backoff: 5 * time.Millisecond, Timeout: 3 * time.Second}
	if start {
		w.Start(ctx, 2)
	}
	t.Cleanup(func() {
		cancel()
		w.Wait()
		_ = st.Close()
	})
	return &harness{t: t, ctx: ctx, st: st, box: box, w: w, tenant: tn.ID, logs: logs}
}

func (h *harness) integration(tenant int64, kind string, set Settings, cred Credentials) *store.TicketIntegration {
	h.t.Helper()
	set.Defaults(kind)
	if err := Validate(kind, set, cred, false, true); err != nil {
		h.t.Fatal(err)
	}
	raw, _ := json.Marshal(set)
	g := &store.TicketIntegration{TenantID: tenant, Name: fmt.Sprintf("%s-%d", kind, testIncSeq.Add(1)), Kind: kind, Enabled: true, Settings: string(raw)}
	if err := h.st.CreateTicketIntegration(h.ctx, g); err != nil {
		h.t.Fatal(err)
	}
	b, _ := json.Marshal(cred)
	enc, err := h.box.Seal(string(b), AAD(g.ID))
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.st.SetTicketIntegrationSecret(h.ctx, tenant, g.ID, enc); err != nil {
		h.t.Fatal(err)
	}
	g.SecretEnc = enc
	return g
}

var testIncSeq atomic.Int64

func (h *harness) incident(tenant int64, sev, title string) *store.Incident {
	h.t.Helper()
	v := 42.5
	inc, isNew, err := h.st.OpenIncident(h.ctx, &store.Incident{TenantID: tenant, Fingerprint: fmt.Sprintf("r1:m%d", testIncSeq.Add(1)), Title: title, Severity: sev, LastValue: &v})
	if err != nil || !isNew {
		h.t.Fatalf("open incident %q: isNew=%v err=%v", title, isNew, err)
	}
	_ = h.st.AddIncidentEvent(h.ctx, store.IncidentEvent{TenantID: inc.TenantID, IncidentID: inc.ID, Kind: "opened", Actor: "system", Message: "Rule Down fired · Monitor core (tcp 192.0.2.1)"})
	return inc
}

func (h *harness) link(g *store.TicketIntegration, inc *store.Incident) *store.TicketLink {
	l, err := h.st.GetTicketLink(h.ctx, g.TenantID, g.ID, inc.ID)
	if err != nil {
		return nil
	}
	return l
}

func (h *harness) deliveries() []store.TicketDelivery {
	d, err := h.st.ListTicketDeliveries(h.ctx, h.tenant, 0, 1000)
	if err != nil {
		h.t.Fatal(err)
	}
	return d
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func jiraSettings(base, auth string) Settings {
	s := Settings{BaseURL: base, Auth: auth, ProjectKey: "OPS", IssueType: "Incident", ResolveTransition: "Done", MinSeverity: "warning"}
	if auth == AuthJiraCloud {
		s.Username = "noc@example.com"
	}
	return s
}

func TestJiraCloudLifecycle(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	const token = "cloud-api-token-123"
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: token})
	inc := h.incident(h.tenant, "critical", "core: down >= 1 (now 1)\n{noformat}injected")

	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	eventually(t, "ticket", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketOpen })
	l := h.link(g, inc)
	if l.ExternalKey != "OPS-1" || l.URL != fj.srv.URL+"/browse/OPS-1" || l.ExternalID == "" {
		t.Fatalf("link %+v", l)
	}
	is := fj.issue("OPS-1")
	if got := is.Fields["summary"]; got != "[NocTower] core: down >= 1 (now 1) {noformat}injected" {
		t.Fatalf("summary %q", got)
	}
	if p := is.Fields["priority"].(map[string]any)["name"]; p != "Highest" {
		t.Fatalf("priority %v", p)
	}
	if it := is.Fields["issuetype"].(map[string]any)["name"]; it != "Incident" {
		t.Fatalf("issuetype %v", it)
	}
	labels := fmt.Sprint(is.Fields["labels"])
	if !strings.Contains(labels, l.Correlation) || !strings.Contains(labels, "nexusnoc") {
		t.Fatalf("labels %s", labels)
	}
	desc, _ := json.Marshal(is.Fields["description"])
	if !strings.Contains(string(desc), `"type":"doc"`) || !strings.Contains(string(desc), "https://noc.example.com/#/incidents/") || !strings.Contains(string(desc), "Monitor core") {
		t.Fatalf("description %s", desc)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("noc@example.com:"+token))
	for _, a := range fj.authHeaders() {
		if a != want {
			t.Fatalf("auth header %q", a)
		}
	}

	// Updates become comments, in order, then the resolve comment and transition.
	h.w.IncidentChanged(h.tenant, inc.ID, "acknowledged", "Alice", "Acknowledged by Alice")
	h.w.IncidentChanged(h.tenant, inc.ID, "note", "Alice", "Rebooting the switch")
	h.w.IncidentChanged(h.tenant, inc.ID, "resolved", "system", "Recovered: down is 0")
	_ = h.st.ResolveIncident(h.ctx, h.tenant, inc.ID)
	eventually(t, "resolved", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketResolved })
	is = fj.issue("OPS-1")
	if len(is.Comments) != 3 || fmt.Sprint(is.Transitions) != "[31]" || is.Status != "done" {
		t.Fatalf("comments %d transitions %v status %s", len(is.Comments), is.Transitions, is.Status)
	}
	c, _ := json.Marshal(is.Comments[1])
	if !strings.Contains(string(c), "NocTower: Rebooting the switch (Alice)") {
		t.Fatalf("comment %s", c)
	}
	var sent int
	for _, d := range h.deliveries() {
		if d.Status != "sent" || d.IntegrationID != g.ID {
			t.Fatalf("delivery %+v", d)
		}
		sent++
	}
	if sent != 4 {
		t.Fatalf("deliveries %d", sent)
	}
	ev, _ := h.st.IncidentEvents(h.ctx, h.tenant, inc.ID)
	if !strings.Contains(fmt.Sprint(ev), "Ticket OPS-1 opened") || !strings.Contains(fmt.Sprint(ev), "Ticket OPS-1 resolved") {
		t.Fatalf("timeline %v", ev)
	}
	// A repeated opening never files a second ticket.
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	if !h.w.Request(h.tenant, inc.ID, 0) {
		t.Fatal("request not queued")
	}
	time.Sleep(100 * time.Millisecond)
	if fj.count() != 1 {
		t.Fatalf("duplicate tickets: %d", fj.count())
	}
}

func TestJiraDataCenterUsesPATAndInertMarkup(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	const pat = "datacenter-pat-456"
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraDataCenter), Credentials{Token: pat})
	inc := h.incident(h.tenant, "warning", "edge {noformat}[evil|https://evil.example] loss")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	eventually(t, "ticket", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketOpen })
	is := fj.issue("OPS-1")
	desc := fmt.Sprint(is.Fields["description"])
	if !strings.HasPrefix(desc, "{noformat}\n") || !strings.HasSuffix(desc, "\n{noformat}") || strings.Count(desc, "{noformat}") != 2 {
		t.Fatalf("description not inert: %q", desc)
	}
	if p := is.Fields["priority"].(map[string]any)["name"]; p != "High" {
		t.Fatalf("priority %v", p)
	}
	for _, a := range fj.authHeaders() {
		if a != "Bearer "+pat {
			t.Fatalf("auth header %q", a)
		}
	}
	h.w.IncidentChanged(h.tenant, inc.ID, "resolved", "system", "")
	eventually(t, "resolved", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketResolved })
}

func TestServiceNowLifecycle(t *testing.T) {
	for _, auth := range []string{AuthBasic, AuthOAuth} {
		t.Run(auth, func(t *testing.T) {
			h := newHarness(t, policy.Config{AllowLoopback: true}, true)
			fs := newFakeSNOW(t)
			set := Settings{BaseURL: fs.srv.URL + "/", Auth: auth, AssignmentGroup: "Network Operations", MinSeverity: "info"}
			cred := Credentials{Token: "oauth-token-789"}
			want := "Bearer oauth-token-789"
			if auth == AuthBasic {
				set.Username, cred = "svc.nexusnoc", Credentials{Password: "sn-password-000"}
				want = "Basic " + base64.StdEncoding.EncodeToString([]byte("svc.nexusnoc:sn-password-000"))
			}
			g := h.integration(h.tenant, KindServiceNow, set, cred)
			inc := h.incident(h.tenant, "critical", strings.Repeat("x", 300))
			h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
			eventually(t, "ticket", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketOpen })
			l := h.link(g, inc)
			if l.ExternalKey != "INC0000001" || !strings.Contains(l.URL, "/nav_to.do?uri=incident.do%3Fsys_id%3D") {
				t.Fatalf("link %+v", l)
			}
			h.w.IncidentChanged(h.tenant, inc.ID, "note", "Bob", "see [code]<img src=x onerror=alert(1)>[/code]")
			h.w.IncidentChanged(h.tenant, inc.ID, "resolved", "Bob", "Resolved manually by Bob")
			eventually(t, "resolved", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketResolved })
			recs, patches, auths := fs.snapshot()
			r := recs[0]
			if len(recs) != 1 || r["impact"] != "1" || r["urgency"] != "1" || r["assignment_group"] != "Network Operations" || r["correlation_id"] != l.Correlation ||
				len([]rune(r["short_description"])) != 160 || !strings.Contains(r["description"], "Severity: critical") {
				t.Fatalf("record %v", r)
			}
			if len(patches) != 2 || strings.Contains(patches[0]["work_notes"], "[code]") || !strings.Contains(patches[0]["work_notes"], "(Bob)") {
				t.Fatalf("work note %v", patches)
			}
			if p := patches[1]; p["state"] != "6" || p["close_code"] != "Solved (Permanently)" || !strings.Contains(p["close_notes"], "Resolved manually by Bob") {
				t.Fatalf("resolve %v", p)
			}
			for _, a := range auths {
				if a != want {
					t.Fatalf("auth header %q", a)
				}
			}
		})
	}
}

func TestRetryAndIdempotency(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: "tok-retry"})

	// Two server errors, then success: one ticket, three attempts.
	fj.failCreate = 2
	a := h.incident(h.tenant, "critical", "a")
	h.w.IncidentChanged(h.tenant, a.ID, "opened", "system", "")
	eventually(t, "ticket a", func() bool { l := h.link(g, a); return l != nil && l.State == store.TicketOpen })
	if fj.count() != 1 {
		t.Fatalf("issues %d", fj.count())
	}
	d := h.deliveries()
	if len(d) != 1 || d[0].Attempts != 3 || d[0].Status != "sent" || d[0].ExternalKey != "OPS-1" {
		t.Fatalf("delivery %+v", d)
	}

	// The ticket is created but the answer is lost: the retry finds it by
	// its correlation label instead of filing a second one.
	fj.loseCreate = 1
	b := h.incident(h.tenant, "critical", "b")
	h.w.IncidentChanged(h.tenant, b.ID, "opened", "system", "")
	eventually(t, "ticket b", func() bool { l := h.link(g, b); return l != nil && l.State == store.TicketOpen })
	if fj.count() != 2 || h.link(g, b).ExternalKey != "OPS-2" {
		t.Fatalf("issues %d link %+v", fj.count(), h.link(g, b))
	}
	if fj.searchCalls == 0 {
		t.Fatal("retry did not search first")
	}
}

func TestPermanentFailureIsNotRetriedAndHidesSecrets(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	fj.badCreate = true
	const token = "very-secret-token-abc"
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: token})
	inc := h.incident(h.tenant, "critical", "x")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	eventually(t, "failure", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketFailed })
	if fj.createCalls != 1 {
		t.Fatalf("a 400 was retried: %d calls", fj.createCalls)
	}
	l := h.link(g, inc)
	d := h.deliveries()
	basic := base64.StdEncoding.EncodeToString([]byte("noc@example.com:" + token))
	for _, s := range []string{l.LastError, d[0].Error, h.logs.String()} {
		if strings.Contains(s, token) || strings.Contains(s, basic) {
			t.Fatalf("secret leaked: %s", s)
		}
	}
	if !strings.Contains(d[0].Error, "http 400") || !strings.Contains(d[0].Error, "priority: Field 'priority' cannot be set.") || d[0].Attempts != 1 {
		t.Fatalf("delivery %+v", d[0])
	}
}

func TestMetadataAddressRefused(t *testing.T) {
	for _, cfg := range []policy.Config{{}, {AllowLinkLocal: true, AllowLoopback: true}} {
		h := newHarness(t, cfg, true)
		for _, base := range []string{"http://169.254.169.254", "http://169.254.170.2:8080", "http://100.100.100.200"} {
			g := h.integration(h.tenant, KindServiceNow, Settings{BaseURL: base, Auth: AuthBasic, Username: "u", MinSeverity: "info"}, Credentials{Password: "pw-metadata"})
			d, err := h.w.Test(h.ctx, h.tenant, g.ID)
			if err != nil || d.Status != "failed" || d.Error != "destination not allowed by policy" {
				t.Fatalf("%s: %+v %v", base, d, err)
			}
			inc := h.incident(h.tenant, "critical", "x")
			h.w.Request(h.tenant, inc.ID, g.ID)
			eventually(t, "refusal", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketFailed })
			if l := h.link(g, inc); l.LastError != "destination not allowed by policy" {
				t.Fatalf("%s: %+v", base, l)
			}
		}
	}
	// Loopback is refused by default too, at connect time.
	h := newHarness(t, policy.Config{}, true)
	fj := newFakeJira(t)
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraDataCenter), Credentials{Token: "x-token"})
	if d, _ := h.w.Test(h.ctx, h.tenant, g.ID); d.Error != "destination not allowed by policy" || len(fj.authHeaders()) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestTestConnection(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: "tok-test"})
	d, err := h.w.Test(h.ctx, h.tenant, g.ID)
	if err != nil || d.Status != "sent" {
		t.Fatalf("%+v %v", d, err)
	}
	set := jiraSettings(fj.srv.URL, AuthJiraCloud)
	set.ProjectKey = "NOPE"
	g2 := h.integration(h.tenant, KindJira, set, Credentials{Token: "tok-test"})
	if d, _ := h.w.Test(h.ctx, h.tenant, g2.ID); d.Status != "failed" || !strings.Contains(d.Error, "http 404") {
		t.Fatalf("%+v", d)
	}
	// Another tenant's integration is not found.
	other, _ := h.st.CreateTenant(h.ctx, "Other", "other")
	if _, err := h.w.Test(h.ctx, other.ID, g.ID); err != store.ErrNotFound {
		t.Fatalf("cross-tenant test: %v", err)
	}
	fs := newFakeSNOW(t)
	g3 := h.integration(h.tenant, KindServiceNow, Settings{BaseURL: fs.srv.URL, Auth: AuthOAuth, MinSeverity: "info"}, Credentials{Token: "t"})
	if d, _ := h.w.Test(h.ctx, h.tenant, g3.ID); d.Status != "sent" {
		t.Fatalf("%+v", d)
	}
}

func TestTenantIsolationAndSeverity(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	other, _ := h.st.CreateTenant(h.ctx, "Other", "other")
	gOther := h.integration(other.ID, KindJira, jiraSettings(fj.srv.URL, AuthJiraDataCenter), Credentials{Token: "other-token"})
	set := jiraSettings(fj.srv.URL, AuthJiraDataCenter)
	set.MinSeverity = "critical"
	g := h.integration(h.tenant, KindJira, set, Credentials{Token: "mine"})

	inc := h.incident(h.tenant, "warning", "below threshold")
	// A change reported under the wrong tenant does nothing.
	h.w.IncidentChanged(other.ID, inc.ID, "opened", "system", "")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	h.w.IncidentChanged(h.tenant, inc.ID, "note", "x", "note")
	time.Sleep(150 * time.Millisecond)
	if fj.count() != 0 || h.link(g, inc) != nil || h.link(gOther, inc) != nil {
		t.Fatalf("ticket filed: %d", fj.count())
	}
	// A manual request ignores the minimum severity, in its own tenant only.
	h.w.Request(other.ID, inc.ID, 0)
	h.w.Request(h.tenant, inc.ID, g.ID)
	eventually(t, "manual ticket", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketOpen })
	time.Sleep(100 * time.Millisecond)
	if fj.count() != 1 {
		t.Fatalf("issues %d", fj.count())
	}
	for _, a := range fj.authHeaders() {
		if a != "Bearer mine" {
			t.Fatalf("other tenant's credentials used: %q", a)
		}
	}
	// Disabled integrations are skipped.
	g.Enabled = false
	_ = h.st.UpdateTicketIntegration(h.ctx, g)
	inc2 := h.incident(h.tenant, "critical", "disabled")
	h.w.IncidentChanged(h.tenant, inc2.ID, "opened", "system", "")
	time.Sleep(100 * time.Millisecond)
	if h.link(g, inc2) != nil {
		t.Fatal("disabled integration used")
	}
}

func TestDroppedJobsAreReconciled(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, false) // not started: every job is dropped
	fj := newFakeJira(t)
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: "tok-drop"})
	inc := h.incident(h.tenant, "critical", "dropped")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	if h.w.Dropped.Load() != 1 {
		t.Fatal("not counted as dropped")
	}
	l := h.link(g, inc)
	if l == nil || l.State != store.TicketFailed {
		t.Fatalf("link %+v", l)
	}
	if d := h.deliveries(); len(d) != 1 || d[0].Status != "dropped" {
		t.Fatalf("%+v", d)
	}
	// A dropped opening below the minimum severity leaves nothing for the
	// reconciler, which files without checking severity.
	low := h.incident(h.tenant, "info", "below minimum")
	h.w.IncidentChanged(h.tenant, low.ID, "opened", "system", "")
	if h.link(g, low) != nil {
		t.Fatal("dropped low-severity incident would get a ticket")
	}
	h.w.Start(h.ctx, 1)
	if n := h.w.ReconcileOnce(h.ctx); n != 0 {
		t.Fatalf("reconciled a fresh failure: %d", n)
	}
	h.w.Now = func() time.Time { return time.Now().Add(ReconcileAfter + time.Minute) }
	if n := h.w.ReconcileOnce(h.ctx); n != 1 {
		t.Fatalf("reconciled %d", n)
	}
	eventually(t, "ticket", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketOpen })
	// A resolve that never reached the ticket system is retried too.
	_ = h.st.ResolveIncident(h.ctx, h.tenant, inc.ID)
	if n := h.w.ReconcileOnce(h.ctx); n != 1 {
		t.Fatalf("reconciled %d", n)
	}
	eventually(t, "resolved", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketResolved })
	if fj.count() != 1 {
		t.Fatalf("issues %d", fj.count())
	}
}

func TestCreateRateLimit(t *testing.T) {
	w := &Worker{buckets: map[int64]*bucket{}}
	now := time.Unix(1000, 0)
	w.Now = func() time.Time { return now }
	for i := 0; i < CreatesPerMinute; i++ {
		if !w.allowCreate(1) {
			t.Fatalf("refused at %d", i)
		}
	}
	if w.allowCreate(1) {
		t.Fatal("budget exceeded")
	}
	if !w.allowCreate(2) {
		t.Fatal("another tenant limited")
	}
	now = now.Add(2 * time.Second)
	if !w.allowCreate(1) {
		t.Fatal("budget did not refill")
	}
}

func TestJiraResolveWithoutTransition(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	fj.noDone = true
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: "t-1234"})
	inc := h.incident(h.tenant, "critical", "x")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	h.w.IncidentChanged(h.tenant, inc.ID, "resolved", "system", "")
	eventually(t, "failed resolve", func() bool {
		l := h.link(g, inc)
		return l != nil && strings.Contains(l.LastError, "transition")
	})
	if l := h.link(g, inc); l.State != store.TicketOpen {
		t.Fatalf("%+v", l)
	}
	// Closed by hand in Jira meanwhile: counts as resolved.
	fj.mu.Lock()
	fj.issues["OPS-1"].Status = "done"
	fj.mu.Unlock()
	h.w.IncidentChanged(h.tenant, inc.ID, "resolved", "system", "")
	eventually(t, "resolved", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketResolved })
}

// A resolve that fails on the transition and is retried must not post the
// resolution note again on every attempt.
func TestJiraResolveRetryPostsOneComment(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	fj := newFakeJira(t)
	fj.failTrans = 2
	g := h.integration(h.tenant, KindJira, jiraSettings(fj.srv.URL, AuthJiraCloud), Credentials{Token: "t-1234"})
	inc := h.incident(h.tenant, "critical", "x")
	h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	eventually(t, "ticket opened", func() bool { l := h.link(g, inc); return l != nil && l.ExternalKey != "" })
	before := len(fj.issue("OPS-1").Comments)
	for i := 0; i < 3; i++ {
		h.w.IncidentChanged(h.tenant, inc.ID, "resolved", "system", "")
		eventually(t, "resolve attempt", func() bool {
			l := h.link(g, inc)
			return l != nil && (l.State == store.TicketResolved || l.LastError != "")
		})
		if l := h.link(g, inc); l.State == store.TicketResolved {
			break
		}
	}
	eventually(t, "resolved", func() bool { l := h.link(g, inc); return l != nil && l.State == store.TicketResolved })
	is := fj.issue("OPS-1")
	if n := len(is.Comments) - before; n != 1 || is.Status != "done" {
		t.Fatalf("%d resolution comments, status %s", n, is.Status)
	}
}
