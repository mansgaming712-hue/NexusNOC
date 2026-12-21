package ticket

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

func TestValidate(t *testing.T) {
	jira := func(f func(*Settings, *Credentials)) error {
		s := Settings{BaseURL: "https://acme.atlassian.net", Auth: AuthJiraCloud, Username: "a@b.c", ProjectKey: "OPS"}
		s.Defaults(KindJira)
		c := Credentials{Token: "tok"}
		f(&s, &c)
		return Validate(KindJira, s, c, false, false)
	}
	snow := func(f func(*Settings, *Credentials)) error {
		s := Settings{BaseURL: "https://acme.service-now.com", Auth: AuthBasic, Username: "svc"}
		s.Defaults(KindServiceNow)
		c := Credentials{Password: "pw"}
		f(&s, &c)
		return Validate(KindServiceNow, s, c, false, false)
	}
	if err := jira(func(*Settings, *Credentials) {}); err != nil {
		t.Fatal(err)
	}
	if err := snow(func(*Settings, *Credentials) {}); err != nil {
		t.Fatal(err)
	}
	bad := map[string]error{
		"http":             jira(func(s *Settings, _ *Credentials) { s.BaseURL = "http://acme.atlassian.net" }),
		"userinfo":         jira(func(s *Settings, _ *Credentials) { s.BaseURL = "https://u:p@acme.atlassian.net" }),
		"query":            jira(func(s *Settings, _ *Credentials) { s.BaseURL = "https://acme.atlassian.net/?x=1" }),
		"relative":         jira(func(s *Settings, _ *Credentials) { s.BaseURL = "acme.atlassian.net" }),
		"dotdot":           jira(func(s *Settings, _ *Credentials) { s.BaseURL = "https://acme.atlassian.net/a/../b" }),
		"scheme":           jira(func(s *Settings, _ *Credentials) { s.BaseURL = "file:///etc/passwd" }),
		"jql injection":    jira(func(s *Settings, _ *Credentials) { s.ProjectKey = `OPS" OR project != "X` }),
		"lower key":        jira(func(s *Settings, _ *Credentials) { s.ProjectKey = "ops" }),
		"cloud no email":   jira(func(s *Settings, _ *Credentials) { s.Username = "admin" }),
		"no token":         jira(func(_ *Settings, c *Credentials) { c.Token = "" }),
		"newline token":    jira(func(_ *Settings, c *Credentials) { c.Token = "a\r\nX-Evil: 1" }),
		"control":          jira(func(s *Settings, _ *Credentials) { s.IssueType = "Task\x1b[31m" }),
		"bidi":             jira(func(s *Settings, _ *Credentials) { s.ResolveTransition = "Done‮" }),
		"snow field":       jira(func(s *Settings, _ *Credentials) { s.CloseCode = "x" }),
		"auth":             jira(func(s *Settings, _ *Credentials) { s.Auth = AuthBasic }),
		"severity":         jira(func(s *Settings, _ *Credentials) { s.MinSeverity = "major" }),
		"priority key":     jira(func(s *Settings, _ *Credentials) { s.Priority = map[string]string{"major": "High"} }),
		"snow priority":    snow(func(s *Settings, _ *Credentials) { s.Priority = map[string]string{"critical": "1^ORactive=true"} }),
		"snow state":       snow(func(s *Settings, _ *Credentials) { s.ResolvedState = "6^state=7" }),
		"snow no password": snow(func(_ *Settings, c *Credentials) { c.Password = "" }),
		"snow oauth":       snow(func(s *Settings, _ *Credentials) { s.Auth = AuthOAuth }),
		"jira field":       snow(func(s *Settings, _ *Credentials) { s.ProjectKey = "OPS" }),
		"long group":       snow(func(s *Settings, _ *Credentials) { s.AssignmentGroup = strings.Repeat("g", 101) }),
	}
	for name, err := range bad {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if Validate("pagerduty", Settings{}, Credentials{}, false, true) == nil {
		t.Error("unknown kind accepted")
	}
	// Server credentials: no secret needed in the request.
	s := Settings{BaseURL: "https://jira.corp.example", Auth: AuthJiraDataCenter, ProjectKey: "OPS"}
	s.Defaults(KindJira)
	if err := Validate(KindJira, s, Credentials{}, true, false); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBaseURL("http://127.0.0.1:8080/jira", true); err != nil {
		t.Fatal(err)
	}
}

func TestQualifies(t *testing.T) {
	for _, c := range []struct {
		sev, min string
		want     bool
	}{{"critical", "warning", true}, {"warning", "warning", true}, {"info", "warning", false}, {"warning", "critical", false}, {"info", "info", true}} {
		if Qualifies(c.sev, c.min) != c.want {
			t.Errorf("%+v", c)
		}
	}
}

func TestCorrelation(t *testing.T) {
	k := InstallationKey("server-secret")
	a := Correlation(k, 1, 2, "r:m")
	if !correlationRe.MatchString(a) || a != Correlation(k, 1, 2, "r:m") {
		t.Fatal(a)
	}
	if a == Correlation(k, 2, 2, "r:m") || a == Correlation(k, 1, 3, "r:m") || a == Correlation(InstallationKey("other"), 1, 2, "r:m") {
		t.Fatal("correlation collides")
	}
}

func TestSameEndpoint(t *testing.T) {
	if !SameEndpoint("https://Acme.atlassian.net/", "https://acme.atlassian.net") {
		t.Fatal("same endpoint rejected")
	}
	for _, b := range []string{"http://acme.atlassian.net", "https://acme.atlassian.net.evil.example", "https://acme.atlassian.net:444", "https://acme.atlassian.net/other"} {
		if SameEndpoint("https://acme.atlassian.net", b) {
			t.Fatalf("%s matched", b)
		}
	}
}

func TestEnvCredentials(t *testing.T) {
	e := EnvCredentials{JiraURL: "https://jira.corp.example", JiraUser: "noc@corp.example", JiraToken: "env-token",
		ServiceNowURL: "https://corp.service-now.com", ServiceNowUser: "svc", ServiceNowPassword: "env-pw"}
	if !e.Available(KindJira) || !e.Available(KindServiceNow) || (EnvCredentials{}).Available(KindJira) {
		t.Fatal("available")
	}
	s, c, err := e.For(KindJira, Settings{BaseURL: "https://jira.corp.example/", Auth: AuthJiraCloud})
	if err != nil || c.Token != "env-token" || s.Username != "noc@corp.example" {
		t.Fatal(s, c, err)
	}
	if _, _, err := e.For(KindJira, Settings{BaseURL: "https://attacker.example", Auth: AuthJiraCloud}); err == nil || !errors.Is(err, ErrPermanent) {
		t.Fatalf("env credentials sent elsewhere: %v", err)
	}
	if _, c, err := e.For(KindServiceNow, Settings{BaseURL: "https://corp.service-now.com", Auth: AuthBasic}); err != nil || c.Password != "env-pw" {
		t.Fatal(c, err)
	}
	if _, _, err := e.For(KindServiceNow, Settings{BaseURL: "https://corp.service-now.com", Auth: AuthOAuth}); err == nil {
		t.Fatal("oauth without token accepted")
	}
}

func TestDescribeAndRetryable(t *testing.T) {
	denied := &net.OpError{Op: "dial", Err: fmt.Errorf("%w: 169.254.169.254 is a reserved or metadata address", policy.ErrDenied)}
	if Describe(denied) != "destination not allowed by policy" || Retryable(denied) {
		t.Fatal(Describe(denied))
	}
	refused := &net.OpError{Op: "dial", Err: errors.New("connect: connection refused 10.0.0.5:22")}
	if Describe(refused) != "could not connect" || !Retryable(refused) {
		t.Fatal(Describe(refused))
	}
	he := &HTTPError{Status: 401, Message: "Basic c2VjcmV0 is wrong for secret-token"}
	d := Describe(he, "secret-token", "c2VjcmV0")
	if strings.Contains(d, "secret-token") || strings.Contains(d, "c2VjcmV0") || !strings.Contains(d, "401") {
		t.Fatal(d)
	}
	for code, want := range map[int]bool{400: false, 401: false, 404: false, 408: true, 429: true, 500: true, 503: true} {
		if Retryable(&HTTPError{Status: code}) != want {
			t.Errorf("%d", code)
		}
	}
	if Retryable(permanentf("x")) {
		t.Fatal("permanent retried")
	}
}

func TestTextHelpers(t *testing.T) {
	if got := OneLine("a\r\n b\x00‮ c\t"); got != "a b c" {
		t.Fatalf("%q", got)
	}
	if got := Truncate("héllo wörld", 5); got != "héll…" {
		t.Fatalf("%q", got)
	}
	if got := Clean("x\x07y\nz\xff"); got != "xy\nz�" {
		t.Fatalf("%q", got)
	}
	if got := Redact(strings.Repeat("a", 400)); len([]rune(got)) != 300 {
		t.Fatal(len(got))
	}
}
