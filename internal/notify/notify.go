// Package notify delivers incident notifications to Slack, Discord, Microsoft
// Teams, Telegram, email (SMTP) and generic signed webhooks.
//
// Deliveries run on a bounded worker pool with per-attempt timeouts and
// retries. Every outbound connection goes through the destination policy, so
// a webhook URL cannot be pointed at cloud metadata or loopback services.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/pqtls"
)

// Kinds of channel.
const (
	KindWebhook  = "webhook"
	KindSlack    = "slack"
	KindDiscord  = "discord"
	KindTeams    = "teams"
	KindTelegram = "telegram"
	KindEmail    = "email"
)

// Kinds lists supported channel kinds.
var Kinds = []string{KindWebhook, KindSlack, KindDiscord, KindTeams, KindTelegram, KindEmail}

// Config is a channel's decrypted configuration.
type Config struct {
	URL      string `json:"url,omitempty"`       // webhook, slack, discord, teams
	Secret   string `json:"secret,omitempty"`    // webhook HMAC key
	BotToken string `json:"bot_token,omitempty"` // telegram
	ChatID   string `json:"chat_id,omitempty"`   // telegram
	SMTPHost string `json:"smtp_host,omitempty"`
	SMTPPort int    `json:"smtp_port,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"` // comma-separated
}

// Validate checks a configuration for its kind.
func Validate(kind string, c Config) error {
	switch kind {
	case KindWebhook, KindSlack, KindDiscord, KindTeams:
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil {
			return errors.New("url must be http(s) with a host and no credentials")
		}
		if kind != KindWebhook && u.Scheme != "https" {
			return errors.New(kind + " webhooks must use https")
		}
	case KindTelegram:
		if c.BotToken == "" || c.ChatID == "" || strings.ContainsAny(c.BotToken, "/?#") {
			return errors.New("telegram needs bot_token and chat_id")
		}
	case KindEmail:
		if c.SMTPHost == "" || c.From == "" || c.To == "" {
			return errors.New("email needs smtp_host, from and to")
		}
		if c.SMTPPort == 0 {
			return errors.New("email needs smtp_port")
		}
		for _, a := range append(strings.Split(c.To, ","), c.From) {
			if strings.ContainsAny(a, "\r\n") || !strings.Contains(a, "@") {
				return errors.New("invalid email address")
			}
		}
	default:
		return fmt.Errorf("unknown channel kind %q", kind)
	}
	return nil
}

// Errors whose text NocTower wrote itself, so it may be shown to a tenant as is.
var (
	ErrNoSTARTTLS = errors.New("smtp server does not offer STARTTLS")
	ErrRedirect   = errors.New("redirects are not followed")
	ErrBadURL     = errors.New("invalid channel URL")
)

// StatusError is a non-2xx HTTP reply from a channel's endpoint.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("http %d", e.Code) }

// Message is a rendered notification.
type Message struct {
	Event    string    `json:"event"` // incident.opened, incident.resolved, test
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	Body     string    `json:"body"`
	Incident int64     `json:"incident_id"`
	At       time.Time `json:"at"`
	Demo     bool      `json:"demo,omitempty"`
	// Correlated lists alerts suppressed because this incident is their root cause.
	Correlated []CorrelatedAlert `json:"correlated,omitempty"`
	// CorrelatedTotal counts them when the list was cut to MaxCorrelatedListed.
	CorrelatedTotal int `json:"correlated_total,omitempty"`
}

// CorrelatedAlert is one correlated child incident in a root notification.
type CorrelatedAlert struct {
	Incident int64  `json:"incident_id"`
	Title    string `json:"title"`
}

// MaxCorrelatedListed bounds the children carried in one notification.
const MaxCorrelatedListed = 50

var oneLine = strings.NewReplacer("\r", " ", "\n", " ")

// slackEscape escapes the three characters Slack treats as control characters in message text.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// discordEscape backslash-escapes the brackets of Discord's masked links ([text](url)), and the backslash itself so a
// name can't cancel an escape, so text taken from monitors and devices can't show a disguised link. Nothing else is
// escaped: Discord keeps a backslash inside a URL as part of the link, so escaping "-", "_", "#" or parentheses would
// break the check URLs and host names that messages carry.
var discordEscape = strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`)

// discordText is m's text escaped for Discord and cut to its limit, without leaving half an escape before the "…".
func discordText(m Message) string {
	s := fit(discordEscape.Replace(text(m)), discordMax)
	if cut, ok := strings.CutSuffix(s, "…"); ok && (len(cut)-len(strings.TrimRight(cut, `\`)))%2 == 1 {
		s = cut[:len(cut)-1] + "…"
	}
	return s
}

// textChildren is how many children chat and mail messages name.
const textChildren = 10

// Longest text Discord (content) and Telegram (text) accept; longer messages are refused with HTTP 400.
const (
	discordMax  = 2000
	telegramMax = 4096
)

// fit cuts s to at most max UTF-16 code units (the unit chat services count in), ending it with "…" when cut.
func fit(s string, max int) string {
	if len(utf16.Encode([]rune(s))) <= max {
		return s
	}
	n := 0
	for i, r := range s {
		n += utf16.RuneLen(r)
		if n > max-1 {
			return s[:i] + "…"
		}
	}
	return s
}

// Sender delivers to one channel.
type Sender struct {
	Policy  *policy.Policy
	Timeout time.Duration
	// TelegramBase is overridable in tests.
	TelegramBase string
	// SMTPInsecure allows unauthenticated plain SMTP to a local relay (tests/labs).
	SMTPInsecure bool
}

func (s *Sender) client() *http.Client { return Client(s.Policy, s.Timeout) }

// Client returns an HTTP client for user-supplied destinations: every socket
// it opens is checked against p at connect time (so DNS rebinding and cloud
// metadata addresses are refused), environment proxies are ignored, redirects
// are not followed and hybrid post-quantum key exchange is offered first.
func Client(p *policy.Policy, timeout time.Duration) *http.Client {
	if p == nil {
		p = deny
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DialContext:       (&net.Dialer{Timeout: timeout, Control: p.Control}).DialContext,
			TLSClientConfig:   pqtls.Client(tls.VersionTLS12),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirect },
	}
}

// deny refuses every address; it stands in for a missing policy so a nil
// policy can never mean "no checks".
var deny = func() *policy.Policy {
	p, _ := policy.New(policy.Config{Allow: []string{"255.255.255.255/32"}})
	return p
}()

func (s *Sender) postJSON(ctx context.Context, rawURL string, body any, headers map[string]string) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(b))
	if err != nil {
		return ErrBadURL
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NocTower-notify/1")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sig, ok := headers["X-NocTower-Signature"]; ok && sig == "" {
		req.Header.Set("X-NocTower-Signature", "")
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &StatusError{Code: resp.StatusCode}
	}
	return nil
}

// withoutURL drops the request URL from a client error. The URL of a webhook,
// Slack or Telegram channel is itself the credential, and url.Error prints it.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", strings.ToLower(ue.Op), ue.Err)
	}
	return err
}

// Sign computes the webhook signature: hex(HMAC-SHA256(secret, timestamp + "." + body)).
func Sign(secret, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func text(m Message) string {
	icon := map[string]string{"critical": "[CRITICAL]", "warning": "[WARNING]", "info": "[INFO]"}[m.Severity]
	if m.Event == "incident.resolved" {
		icon = "[RESOLVED]"
	}
	t := strings.TrimSpace(icon + " " + m.Title)
	if m.Demo {
		t = "[DEMO DATA] " + t
	}
	if m.Body != "" {
		t += "\n" + m.Body
	}
	if total := max(m.CorrelatedTotal, len(m.Correlated)); total > 0 {
		names := make([]string, 0, textChildren)
		for i, c := range m.Correlated {
			if i == textChildren {
				break
			}
			names = append(names, oneLine.Replace(c.Title))
		}
		t += fmt.Sprintf("\nCorrelated alerts (%d): %s", total, strings.Join(names, "; "))
		if total > len(names) {
			t += fmt.Sprintf(" and %d more", total-len(names))
		}
	}
	return t
}

// Send delivers one message once (no retry).
func (s *Sender) Send(ctx context.Context, kind string, c Config, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	switch kind {
	case KindWebhook:
		body, _ := json.Marshal(m)
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		h := map[string]string{"X-NocTower-Event": m.Event, "X-NocTower-Timestamp": ts}
		if c.Secret != "" {
			h["X-NocTower-Signature"] = "sha256=" + Sign(c.Secret, ts, body)
		}
		return s.postJSON(ctx, c.URL, json.RawMessage(body), h)
	case KindSlack:
		// Slack reads <...> as mentions and links; escaped, the text stays literal.
		return s.postJSON(ctx, c.URL, map[string]string{"text": slackEscape.Replace(text(m))}, nil)
	case KindDiscord:
		return s.postJSON(ctx, c.URL, map[string]any{"content": discordText(m), "allowed_mentions": map[string]any{"parse": []string{}}}, nil)
	case KindTeams:
		return s.postJSON(ctx, c.URL, map[string]string{"text": text(m)}, nil)
	case KindTelegram:
		base := s.TelegramBase
		if base == "" {
			base = "https://api.telegram.org"
		}
		return s.postJSON(ctx, base+"/bot"+url.PathEscape(c.BotToken)+"/sendMessage", map[string]any{"chat_id": c.ChatID, "text": fit(text(m), telegramMax), "disable_web_page_preview": true}, nil)
	case KindEmail:
		return s.sendMail(ctx, c, m)
	}
	return fmt.Errorf("unknown channel kind %q", kind)
}

func (s *Sender) sendMail(ctx context.Context, c Config, m Message) error {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, c.SMTPHost)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("smtp host: %w", err)
	}
	if err := s.Policy.Check(ips[0].IP); err != nil {
		return err
	}
	addr := net.JoinHostPort(ips[0].IP.String(), strconv.Itoa(c.SMTPPort))
	conn, err := (&net.Dialer{Timeout: s.Timeout, Control: s.Policy.Control}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var cl *smtp.Client
	if c.SMTPPort == 465 {
		tc := tls.Client(conn, smtpTLS(c.SMTPHost))
		cl, err = smtp.NewClient(tc, c.SMTPHost)
	} else {
		cl, err = smtp.NewClient(conn, c.SMTPHost)
	}
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer cl.Close()
	if c.SMTPPort != 465 {
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(smtpTLS(c.SMTPHost)); err != nil {
				return err
			}
		} else if !s.SMTPInsecure {
			return ErrNoSTARTTLS
		}
	}
	if c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.SMTPHost)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return err
	}
	to := strings.Split(c.To, ",")
	for _, r := range to {
		if err := cl.Rcpt(strings.TrimSpace(r)); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	// Headers must be ASCII and lines short: the subject is RFC 2047-encoded and the body quoted-printable, so
	// non-Latin names and long URLs reach relays without 8BITMIME or SMTPUTF8 intact.
	subject := mime.QEncoding.Encode("utf-8", strings.NewReplacer("\r", " ", "\n", " ").Replace(text(Message{Event: m.Event, Severity: m.Severity, Title: m.Title, Demo: m.Demo})))
	subject = strings.ReplaceAll(subject, "?= =?", "?=\r\n =?") // fold between encoded words
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nDate: %s\r\n\r\n",
		c.From, c.To, subject, time.Now().UTC().Format(time.RFC1123Z))
	qp := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(qp, strings.ReplaceAll(text(m), "\n", "\r\n")+"\r\n"); err != nil {
		return err
	}
	if err := qp.Close(); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// SendMailWithAttachment sends an email with a base64-encoded attachment (for
// example a PDF report), enforcing the same destination policy, TLS, and
// STARTTLS rules as alert emails.
func (s *Sender) SendMailWithAttachment(ctx context.Context, c Config, subject, body, filename, contentType string, data []byte) error {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, c.SMTPHost)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("smtp host: %w", err)
	}
	if err := s.Policy.Check(ips[0].IP); err != nil {
		return err
	}
	addr := net.JoinHostPort(ips[0].IP.String(), strconv.Itoa(c.SMTPPort))
	conn, err := (&net.Dialer{Timeout: s.Timeout, Control: s.Policy.Control}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var cl *smtp.Client
	if c.SMTPPort == 465 {
		tc := tls.Client(conn, smtpTLS(c.SMTPHost))
		cl, err = smtp.NewClient(tc, c.SMTPHost)
	} else {
		cl, err = smtp.NewClient(conn, c.SMTPHost)
	}
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer cl.Close()
	if c.SMTPPort != 465 {
		if has, _ := cl.Extension("STARTTLS"); has {
			if err := cl.StartTLS(smtpTLS(c.SMTPHost)); err != nil {
				return err
			}
		} else if !s.SMTPInsecure {
			return ErrNoSTARTTLS
		}
	}
	if c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.SMTPHost)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return err
	}
	for _, r := range strings.Split(c.To, ",") {
		if err := cl.Rcpt(strings.TrimSpace(r)); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	var rb [12]byte
	_, _ = rand.Read(rb[:])
	boundary := "noctower-" + hex.EncodeToString(rb[:])
	safeFile := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, filename)
	if safeFile == "" {
		safeFile = "report.pdf"
	}
	encSubj := mime.QEncoding.Encode("utf-8", strings.NewReplacer("\r", " ", "\n", " ").Replace(subject))
	encSubj = strings.ReplaceAll(encSubj, "?= =?", "?=\r\n =?")
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=%q\r\nDate: %s\r\n\r\n",
		c.From, c.To, encSubj, boundary, time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(w, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	qp := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(qp, strings.ReplaceAll(body, "\n", "\r\n")+"\r\n"); err != nil {
		return err
	}
	if err := qp.Close(); err != nil {
		return err
	}
	fmt.Fprintf(w, "\r\n--%s\r\nContent-Type: %s; name=%q\r\nContent-Disposition: attachment; filename=%q\r\nContent-Transfer-Encoding: base64\r\n\r\n",
		boundary, contentType, safeFile, safeFile)
	b64 := base64.StdEncoding.EncodeToString(data)
	for i := 0; i < len(b64); i += 76 {
		end := min(i+76, len(b64))
		if _, err := io.WriteString(w, b64[i:end]+"\r\n"); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "--%s--\r\n", boundary); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// Retry sends with up to attempts tries and exponential backoff. It returns
// the number of attempts made and the last error.
func (s *Sender) Retry(ctx context.Context, kind string, c Config, m Message, attempts int) (int, error) {
	var err error
	backoff := time.Second
	for i := 1; i <= attempts; i++ {
		if err = s.Send(ctx, kind, c, m); err == nil {
			return i, nil
		}
		if errors.Is(err, policy.ErrDenied) || i == attempts {
			return i, err
		}
		select {
		case <-ctx.Done():
			return i, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 3
	}
	return attempts, err
}

// smtpTLS verifies the relay's certificate for host and offers hybrid post-quantum key exchange first.
func smtpTLS(host string) *tls.Config {
	c := pqtls.Client(tls.VersionTLS12)
	c.ServerName = host
	return c
}
