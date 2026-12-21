package notify

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"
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
		kind, field, prefix string
		max                 int
	}{{KindDiscord, "content", `\[CRITICAL\] 路由器-edge`, 2000}, {KindTelegram, "text", "[CRITICAL] " + long, 4096}} {
		if err := s.Send(context.Background(), c.kind, Config{URL: srv.URL, BotToken: "1:a", ChatID: "2"}, m); err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		text, _ := got[c.field].(string)
		if n := len(utf16.Encode([]rune(text))); n > c.max || !utf8.ValidString(text) || !strings.HasPrefix(text, c.prefix) {
			t.Fatalf("%s: %d UTF-16 units (max %d): %.80q", c.kind, n, c.max, text)
		}
	}
}

// fakeSMTP accepts one plain-text session (no STARTTLS, no 8BITMIME or
// SMTPUTF8) and returns the DATA it received.
func fakeSMTP(t *testing.T) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		tp := textproto.NewConn(c)
		_ = tp.PrintfLine("220 fake ESMTP")
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0]); cmd {
			case "EHLO":
				_ = tp.PrintfLine("250-fake")
				_ = tp.PrintfLine("250 HELP")
			case "DATA":
				_ = tp.PrintfLine("354 go ahead")
				b, _ := tp.ReadDotBytes()
				out <- string(b)
				_ = tp.PrintfLine("250 queued")
			case "QUIT":
				_ = tp.PrintfLine("221 bye")
				return
			default:
				_ = tp.PrintfLine("250 ok")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, out
}

// Mail headers must be ASCII (RFC 5322) and lines at most 998 octets (RFC
// 5321); 8-bit text needs a transfer encoding when the relay doesn't offer
// 8BITMIME. A monitor named in Chinese or a long check URL produced a raw
// UTF-8 Subject and over-long, unencoded body lines that relays may refuse
// and mail clients show garbled.
func TestEmailEncodesNonASCIIAndLongLines(t *testing.T) {
	port, data := fakeSMTP(t)
	s := sender(t)
	s.SMTPInsecure = true
	title := strings.Repeat("核心路由器", 24) + " Jakarta: down >= 1"
	body := "Monitor 核心路由器 (http https://example.com/health?sig=" + strings.Repeat("a", 1500) + ")"
	if err := s.Send(context.Background(), KindEmail, Config{SMTPHost: "127.0.0.1", SMTPPort: port, From: "noc@example.com", To: "ops@example.com"},
		Message{Event: "incident.opened", Title: title, Severity: "critical", Body: body}); err != nil {
		t.Fatal(err)
	}
	raw := <-data
	for i, line := range strings.Split(raw, "\n") {
		if len(line) > 998 {
			t.Fatalf("line %d is %d octets", i, len(line))
		}
		for _, b := range []byte(line) {
			if b >= 0x80 {
				t.Fatalf("8-bit octet in line %d: %q", i, line)
			}
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || subj != "[CRITICAL] "+title {
		t.Fatalf("subject %q (%v)", subj, err)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil || msg.Header.Get("Content-Transfer-Encoding") != "quoted-printable" || !strings.Contains(string(text), body) {
		t.Fatalf("body (%s, %v):\n%s", msg.Header.Get("Content-Transfer-Encoding"), err, text)
	}
}

// Discord renders masked links ([text](url)) in webhook content, so a monitor
// name or an interface name reported by a device such as
// "[Reset your password](https://evil.example)" showed as a disguised link,
// the case escaped for Slack. The brackets are now escaped, and a backslash in
// the name can't cancel the escape. Nothing else is escaped: Discord keeps a
// backslash inside a URL as part of the link, so the check URL in the body
// must reach it unchanged.
func TestDiscordMarkdownIsEscaped(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	send := func(m Message) string {
		t.Helper()
		if err := sender(t).Send(context.Background(), KindDiscord, Config{URL: srv.URL}, m); err != nil {
			t.Fatal(err)
		}
		var got struct{ Content string }
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		return got.Content
	}
	m := Message{Title: `sw1 · [Reset your password](https://evil.example) \[x\](https://evil.example)`, Severity: "critical",
		Body: "http https://edge-sw_01.example.com/health#top (status 500)"}
	want := `\[CRITICAL\] sw1 · \[Reset your password\](https://evil.example) \\\[x\\\](https://evil.example)` + "\n" +
		"http https://edge-sw_01.example.com/health#top (status 500)"
	if got := send(m); got != want {
		t.Fatalf("discord content:\n%s\nwant:\n%s", got, want)
	}
	// Cut at the limit, the text must not end in half an escape ("\…"), which Discord would show as a backslash.
	for pad := range 3 {
		m := Message{Title: strings.Repeat("a", 1989+pad) + strings.Repeat("[", 20), Severity: "info"}
		got := send(m)
		if n := len(utf16.Encode([]rune(got))); n > 2000 || !strings.HasSuffix(got, "…") || strings.HasSuffix(got, `\…`) {
			t.Fatalf("pad %d: %d units, ends %q", pad, n, got[max(0, len(got)-12):])
		}
	}
}
