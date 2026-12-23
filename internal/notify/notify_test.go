package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
)

func sender(t *testing.T) *Sender {
	p, _ := policy.New(policy.Config{AllowLoopback: true})
	return &Sender{Policy: p, Timeout: 2 * time.Second}
}

func TestWebhookSigned(t *testing.T) {
	var got []byte
	var sig, ts string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		sig, ts = r.Header.Get("X-NocTower-Signature"), r.Header.Get("X-NocTower-Timestamp")
	}))
	defer srv.Close()
	s := sender(t)
	m := Message{Event: "incident.opened", Title: "gw down", Severity: "critical", Incident: 4}
	if err := s.Send(context.Background(), KindWebhook, Config{URL: srv.URL, Secret: "k"}, m); err != nil {
		t.Fatal(err)
	}
	if sig != "sha256="+Sign("k", ts, got) {
		t.Fatal("signature mismatch")
	}
	var back Message
	if json.Unmarshal(got, &back) != nil || back.Incident != 4 {
		t.Fatal(string(got))
	}
}

func TestChatFormatsAndRetry(t *testing.T) {
	var calls atomic.Int32
	var last string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		last = r.URL.Path + " " + string(b)
		if calls.Add(1) == 1 {
			w.WriteHeader(502)
		}
	}))
	defer srv.Close()
	s := sender(t)
	s.TelegramBase = srv.URL
	n, err := s.Retry(context.Background(), KindTelegram, Config{BotToken: "123:abc", ChatID: "42"}, Message{Title: "x", Severity: "warning", Demo: true}, 3)
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if !strings.Contains(last, "/bot123:abc/sendMessage") || !strings.Contains(last, "[DEMO DATA]") {
		t.Fatal(last)
	}
	_ = s.Send(context.Background(), KindDiscord, Config{URL: srv.URL}, Message{Title: "@everyone hi"})
	if !strings.Contains(last, `"allowed_mentions":{"parse":[]}`) {
		t.Fatal("discord mentions not disabled: " + last)
	}
}

func TestPolicyBlocksMetadataWebhook(t *testing.T) {
	s := sender(t)
	n, err := s.Retry(context.Background(), KindWebhook, Config{URL: "http://169.254.169.254/x"}, Message{}, 3)
	if err == nil || n != 1 || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("metadata webhook: n=%d err=%v", n, err)
	}
}

func TestNoRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", 302)
	}))
	defer srv.Close()
	if err := sender(t).Send(context.Background(), KindWebhook, Config{URL: srv.URL}, Message{}); err == nil {
		t.Fatal("redirect followed")
	}
}

func TestValidate(t *testing.T) {
	bad := []struct {
		k string
		c Config
	}{
		{KindSlack, Config{URL: "http://hooks.example/x"}},
		{KindWebhook, Config{URL: "ftp://x"}},
		{KindWebhook, Config{URL: "https://u:p@x/"}},
		{KindTelegram, Config{BotToken: "a/b", ChatID: "1"}},
		{KindEmail, Config{SMTPHost: "m", SMTPPort: 587, From: "a@b", To: "x@y\r\nBcc: z@q"}},
		{"pager", Config{}},
	}
	for _, b := range bad {
		if Validate(b.k, b.c) == nil {
			t.Errorf("%s %+v accepted", b.k, b.c)
		}
	}
	if Validate(KindEmail, Config{SMTPHost: "m", SMTPPort: 587, From: "a@b.c", To: "x@y.z,w@v.u"}) != nil {
		t.Fatal("valid email refused")
	}
}

func TestWebhookReachesPostQuantumOnlyServer(t *testing.T) {
	var kx tls.CurveID
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { kx = r.TLS.CurveID }))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	defer srv.Close()
	s := sender(t)
	// The test server's certificate isn't trusted by the sender, so trust it for this request only.
	tr := srv.Client().Transport.(*http.Transport)
	cfg := s.client()
	cfg.Transport.(*http.Transport).TLSClientConfig.RootCAs = tr.TLSClientConfig.RootCAs
	req, _ := http.NewRequest("POST", srv.URL, nil)
	resp, err := cfg.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if kx != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %v", kx)
	}
}

func TestFailedSendDoesNotPrintChannelURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close() // nothing listens there now, so the POST fails to connect
	// url.Error would print the normalized URL, which is not the same string
	// as the configured one: the query below is the secret of a Slack-style hook.
	hook := strings.Replace(addr, "http://", "HTTP://", 1) + "/services/T0/B0/SeCrEtToKeN?x=1"
	err := sender(t).Send(context.Background(), KindSlack, Config{URL: hook}, Message{Title: "t"})
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "SeCrEtToKeN") || strings.Contains(strings.ToLower(err.Error()), "/services/") {
		t.Fatalf("error leaks the channel URL: %v", err)
	}
	if err := sender(t).Send(context.Background(), KindSlack, Config{URL: "http://[::1"}, Message{}); err == nil || strings.Contains(err.Error(), "::1") {
		t.Fatalf("bad URL error should not echo it: %v", err)
	}
}

func TestTextListsCorrelatedAlerts(t *testing.T) {
	m := Message{Event: "incident.opened", Title: "core down", Severity: "critical", Status: "open"}
	if strings.Contains(text(m), "Correlated") {
		t.Fatal("empty correlation list printed")
	}
	for i := range 12 {
		m.Correlated = append(m.Correlated, CorrelatedAlert{Incident: int64(i + 1), Title: fmt.Sprintf("edge %d\nInjected: line", i)})
	}
	m.CorrelatedTotal = 40
	out := text(m)
	if !strings.Contains(out, "Correlated alerts (40): edge 0 Injected: line;") || !strings.HasSuffix(out, "and 30 more") {
		t.Fatalf("correlated text: %q", out)
	}
	if strings.Count(out, "\n") != strings.Count(text(Message{Event: m.Event, Title: m.Title, Severity: m.Severity, Status: m.Status}), "\n")+1 {
		t.Fatalf("child titles broke lines: %q", out)
	}
	raw, _ := json.Marshal(m)
	if !strings.Contains(string(raw), `"correlated_total":40`) || !strings.Contains(string(raw), `"correlated":[{"incident_id":1,`) {
		t.Fatalf("webhook payload: %s", raw)
	}
}
