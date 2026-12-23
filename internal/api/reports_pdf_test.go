package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func startFakeSMTP(t *testing.T) (port int, received func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var got string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				rd := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "220 fake.local ESMTP\r\n")
				var dataMode bool
				var buf strings.Builder
				for {
					line, err := rd.ReadString('\n')
					if err != nil {
						return
					}
					if dataMode {
						if line == ".\r\n" {
							mu.Lock()
							got = buf.String()
							mu.Unlock()
							dataMode = false
							_, _ = io.WriteString(conn, "250 ok\r\n")
							continue
						}
						buf.WriteString(line)
						continue
					}
					up := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
						_, _ = io.WriteString(conn, "250 fake.local\r\n")
					case strings.HasPrefix(up, "MAIL "), strings.HasPrefix(up, "RCPT "):
						_, _ = io.WriteString(conn, "250 ok\r\n")
					case up == "DATA":
						dataMode = true
						_, _ = io.WriteString(conn, "354 end with dot\r\n")
					case up == "QUIT":
						_, _ = io.WriteString(conn, "221 bye\r\n")
						return
					default:
						_, _ = io.WriteString(conn, "250 ok\r\n")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

func TestPDFReportsAndSchedules(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()

	code, mon, _ := owner.do("POST", "/api/v1/monitors", map[string]any{
		"name": "Edge Gateway", "kind": "tcp", "target": "192.0.2.1", "port": 443, "interval_s": 60, "timeout_ms": 1000,
	})
	must(t, code, 201, mon)
	monID := int64(mon["id"].(float64))

	// Download SLA PDF directly.
	fetchPDF := func(path string) []byte {
		u, err := url.Parse(e.srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", e.srv.URL+path, nil)
		for _, c := range owner.hc.Jar.Cookies(u) {
			req.AddCookie(c)
		}
		rw := httptest.NewRecorder()
		e.api.Handler().ServeHTTP(rw, req)
		if rw.Code != 200 || !strings.HasPrefix(rw.Header().Get("Content-Type"), "application/pdf") {
			t.Fatalf("GET %s: code=%d ct=%q body=%s", path, rw.Code, rw.Header().Get("Content-Type"), rw.Body.String())
		}
		b := rw.Body.Bytes()
		if !bytes.HasPrefix(b, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(b, []byte("%%EOF\n")) {
			t.Fatalf("GET %s: invalid PDF framing", path)
		}
		return b
	}
	_ = fetchPDF("/api/v1/reports/sla?format=pdf")
	_ = fetchPDF("/api/v1/reports/isp?monitor_id=" + strconv.FormatInt(monID, 10) + "&format=pdf")

	// Start fake local SMTP and allow loopback only for this test.
	smtpPort, received := startFakeSMTP(t)
	smtpPass := "super-secret-smtp-pw"
	code, rs, _ := owner.do("POST", "/api/v1/report-schedules", map[string]any{
		"name": "Weekly SLA", "kind": "sla", "cadence": "weekly",
		"email_config": map[string]any{
			"smtp_host": "127.0.0.1", "smtp_port": smtpPort, "username": "mailer", "password": smtpPass,
			"from": "noc@example.com", "to": "ops@example.com",
		},
	})
	must(t, code, 201, rs)
	rsID := idStr(int64(rs["id"].(float64)))

	// Verify email settings are sealed at rest and never returned in API JSON.
	var enc string
	if err := e.st.DB.QueryRow(`SELECT email_enc FROM report_schedules WHERE id=?`, rsID).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, smtpPass) {
		t.Fatalf("email_enc not sealed: %q", enc)
	}
	rawJSON, _ := json.Marshal(rs)
	if strings.Contains(string(rawJSON), smtpPass) {
		t.Fatalf("API leaked SMTP password: %s", rawJSON)
	}

	// Default policy refuses loopback SMTP (SSRF protection).
	e.api.Cfg.SMTPInsecure = true
	e.api.ProcessDueReports(context.Background(), time.Now().Add(8*24*time.Hour).UnixMilli())
	if received() != "" {
		t.Fatal("default policy should have blocked loopback SMTP")
	}

	// With loopback explicitly allowed, scheduled PDF email delivers with PDF attachment.
	// Use a no-auth relay schedule because net/smtp.PlainAuth refuses to send passwords over cleartext TCP.
	code, rs2, _ := owner.do("POST", "/api/v1/report-schedules", map[string]any{
		"name": "Weekly SLA Relay", "kind": "sla", "cadence": "weekly",
		"email_config": map[string]any{
			"smtp_host": "127.0.0.1", "smtp_port": smtpPort,
			"from": "noc@example.com", "to": "ops@example.com",
		},
	})
	must(t, code, 201, rs2)
	allowLoop, err := policy.New(policy.Config{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	e.api.PolicyFor = func(int64) *policy.Policy { return allowLoop }
	e.api.ProcessDueReports(context.Background(), time.Now().Add(30*24*time.Hour).UnixMilli())
	mail := received()
	if !strings.Contains(mail, "application/pdf") || !strings.Contains(mail, "Content-Transfer-Encoding: base64") {
		var st, le string
		_ = e.st.DB.QueryRow(`SELECT last_status, last_error FROM report_schedules WHERE id=?`, int64(rs2["id"].(float64))).Scan(&st, &le)
		t.Fatalf("expected PDF attachment in SMTP mail (status=%q err=%q), got:\n%s", st, le, mail)
	}

	// Viewer cannot create report schedules.
	code, vUser, _ := owner.do("POST", "/api/v1/users", map[string]string{
		"email": "viewer-rs@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword,
	})
	must(t, code, 201, vUser)
	viewer := e.client()
	if code, _, _ := viewer.do("POST", "/api/v1/auth/login", map[string]string{"email": "viewer-rs@example.com", "password": testPassword}); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}
	if code, _, _ := viewer.do("POST", "/api/v1/report-schedules", map[string]any{"name": "Denied", "kind": "sla", "cadence": "daily"}); code != 403 {
		t.Fatalf("viewer create schedule: got %d, want 403", code)
	}
}
