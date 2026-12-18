package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// Slack reads <...> in message text as mentions and links, so text taken
// from devices (interface and sensor names) or monitor names could ping a
// whole channel or show a disguised link. Like Discord's, Slack messages are
// sent inert: &, < and > are escaped as Slack documents.
func TestSlackTextIsEscaped(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	m := Message{Title: "sw1 · interface <!channel> & <https://evil.example|login>", Severity: "critical", Body: "<@U123>",
		Correlated: []CorrelatedAlert{{Incident: 2, Title: "<!here>"}}}
	if err := sender(t).Send(context.Background(), KindSlack, Config{URL: srv.URL}, m); err != nil {
		t.Fatal(err)
	}
	var got struct{ Text string }
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	want := "[CRITICAL] sw1 · interface &lt;!channel&gt; &amp; &lt;https://evil.example|login&gt;\n&lt;@U123&gt;\nCorrelated alerts (1): &lt;!here&gt;"
	if got.Text != want {
		t.Fatalf("slack text:\n%s\nwant:\n%s", got.Text, want)
	}
}

// Discord refuses a message whose content is over 2,000 characters and
// Telegram one over 4,096 (HTTP 400), so a root notification of a large
// outage, a long check URL or long device names lost the whole message. The
// text is cut to fit instead.
func TestChatTextFitsServiceLimits(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	long := strings.Repeat("路由器-edge-switch-", 12) // 192 characters
	m := Message{Event: "incident.opened", Title: long + ": down >= 1", Severity: "critical",
		Body: "Monitor x (http https://example.com/health?sig=" + strings.Repeat("ab", 1500) + ")"}
	for i := range 12 {
		m.Correlated = append(m.Correlated, CorrelatedAlert{Incident: int64(i), Title: long + "😀: down >= 1 (now 1)"})
	}
	s := sender(t)
	s.TelegramBase = srv.URL
	for _, c := range []struct {
		kind, field string
		max         int
	}{{KindDiscord, "content", 2000}, {KindTelegram, "text", 4096}} {
		if err := s.Send(context.Background(), c.kind, Config{URL: srv.URL, BotToken: "1:a", ChatID: "2"}, m); err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		text, _ := got[c.field].(string)
		if n := len(utf16.Encode([]rune(text))); n > c.max || !utf8.ValidString(text) || !strings.HasPrefix(text, "[CRITICAL] "+long) {
			t.Fatalf("%s: %d UTF-16 units (max %d): %.80q", c.kind, n, c.max, text)
		}
	}
}
