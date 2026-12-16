package ticket

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A {noformat} split around another one must not survive stripping: one
// pass would join "{no" and "format}" into a macro that ends the block.
func TestJiraNoformatNestedCannotEscape(t *testing.T) {
	j := &jira{c: &client{}, s: Settings{Auth: AuthJiraDataCenter}}
	out, _ := j.text("a {no{noformat}format}[evil|https://evil.example] {NO{noformat x}FORMAT} {no{no{noformat}format}format}").(string)
	if n := strings.Count(strings.ToLower(out), "{noformat"); n != 2 {
		t.Fatalf("%d noformat macros in %q", n, out)
	}
	if !strings.HasPrefix(out, "{noformat}\n") || !strings.HasSuffix(out, "\n{noformat}") {
		t.Fatalf("%q", out)
	}
	if s := snowText("[co[code]de]<a href=x>y</a>[/co[/code]de]"); strings.Contains(strings.ToLower(s), "[code]") || strings.Contains(strings.ToLower(s), "[/code]") {
		t.Fatalf("servicenow code tag survived: %q", s)
	}
}

// A secret split by a control character, or echoed near the 200-character
// cut of a remote error, must not reach the delivery log even in part.
func TestRedactionIsNotDefeatedByCleaningOrTruncation(t *testing.T) {
	if got := Redact("token sec\x00ret-value-1 seen", "secret-value-1"); strings.Contains(got, "secret") {
		t.Fatalf("control character rejoined the secret: %q", got)
	}
	if got := Redact("pass is a  b  c  d", "a  b  c  d"); strings.Contains(got, "a b c d") {
		t.Fatalf("folded whitespace rejoined the secret: %q", got)
	}
	const tok = "tok-ABCDEFGHIJKLMNOP"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"errorMessages":["` + strings.Repeat("x", 180) + ` Bearer ` + tok + `"]}`))
	}))
	defer srv.Close()
	p, err := New(KindJira, Settings{BaseURL: srv.URL, Auth: AuthJiraDataCenter, ProjectKey: "OPS"}, Credentials{Token: tok}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	err = p.Test(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	if msg := Describe(err, tok); strings.Contains(msg, "tok-ABC") || strings.Contains(err.Error(), "tok-ABC") {
		t.Fatalf("partial secret leaked: %q", msg)
	}
}

// Jobs still queued when the server stops are recorded, and a ticket still
// owed leaves a failed link for the reconciler instead of vanishing; nothing
// is queued after the stop.
func TestShutdownRecordsQueuedJobs(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, false)
	var hits atomic.Int64
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select { // hang until the client gives up
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	g := h.integration(h.tenant, KindJira, jiraSettings(srv.URL, AuthJiraDataCenter), Credentials{Token: "tok-shutdown"})
	ctx, cancel := context.WithCancel(h.ctx)
	h.w.Start(ctx, 1)
	busy := h.incident(h.tenant, "critical", "in flight")
	h.w.IncidentChanged(h.tenant, busy.ID, "opened", "system", "")
	eventually(t, "request in flight", func() bool { return hits.Load() > 0 })
	queued := []*store.Incident{h.incident(h.tenant, "critical", "queued 1"), h.incident(h.tenant, "warning", "queued 2")}
	for _, inc := range queued {
		h.w.IncidentChanged(h.tenant, inc.ID, "opened", "system", "")
	}
	cancel()
	h.w.Wait()
	for _, inc := range queued {
		l := h.link(g, inc)
		if l == nil || l.State != store.TicketFailed || !strings.Contains(l.LastError, "shutting down") {
			t.Fatalf("queued job lost at shutdown: %+v", l)
		}
	}
	// The interrupted creation counts as an attempt, so the retry searches first.
	if l := h.link(g, busy); l == nil || l.Attempts < 1 || l.ExternalKey != "" {
		t.Fatalf("in-flight link %+v", l)
	}
	late := h.incident(h.tenant, "critical", "after stop")
	if h.w.Request(h.tenant, late.ID, g.ID) {
		t.Fatal("queued after the worker stopped")
	}
	if l := h.link(g, late); l == nil || l.State != store.TicketFailed {
		t.Fatalf("late job lost: %+v", l)
	}
	if h.w.Pending() != 0 {
		t.Fatalf("pending %d", h.w.Pending())
	}
	dropped := 0
	for _, d := range h.deliveries() {
		if d.Status == "dropped" {
			dropped++
		}
	}
	if dropped != 3 || h.w.Dropped.Load() != 3 {
		t.Fatalf("dropped deliveries %d, counter %d", dropped, h.w.Dropped.Load())
	}
}

// Credentials never follow a redirect, and IPv6 forms of metadata addresses
// are refused at connect time.
func TestRedirectAndIPv6MetadataRefused(t *testing.T) {
	h := newHarness(t, policy.Config{AllowLoopback: true}, true)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()
	g := h.integration(h.tenant, KindJira, jiraSettings(redir.URL, AuthJiraDataCenter), Credentials{Token: "tok-redirect"})
	d, err := h.w.Test(h.ctx, h.tenant, g.ID)
	if err != nil || d.Status != "failed" || !strings.Contains(d.Error, "redirect") {
		t.Fatalf("%+v %v", d, err)
	}
	// IPv6 metadata forms (fd00:ec2::254, NAT64 64:ff9b::a9fe:a9fe) are
	// covered in the policy tests; this host may have no IPv6 stack to dial.
	for _, base := range []string{"http://[::ffff:169.254.169.254]", "http://[::ffff:100.100.100.200]:8080"} {
		g := h.integration(h.tenant, KindServiceNow, Settings{BaseURL: base, Auth: AuthBasic, Username: "u", MinSeverity: "info"}, Credentials{Password: "pw-v6"})
		d, err := h.w.Test(h.ctx, h.tenant, g.ID)
		if err != nil || d.Error != "destination not allowed by policy" {
			t.Fatalf("%s: %+v %v", base, d, err)
		}
	}
	pol, _ := policy.New(policy.Config{AllowLinkLocal: true, AllowLoopback: true})
	for _, a := range []string{"fd00:ec2::254", "64:ff9b::a9fe:a9fe", "::ffff:169.254.169.254"} {
		if pol.ForNotify().Check(net.ParseIP(a)) == nil {
			t.Fatalf("%s allowed", a)
		}
	}
}
