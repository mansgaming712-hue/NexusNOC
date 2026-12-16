// Package ticket opens, comments on and resolves tickets in Jira and
// ServiceNow for NexusNOC incidents.
//
// A Provider speaks to one ticket system. The Worker turns incident changes
// into provider calls on a bounded, sharded queue so the alert engine never
// waits on a ticket system, retries with backoff, and records every call in
// the delivery log. Every request goes through the tenant's destination
// policy at connect time (no cloud metadata, DNS-rebinding safe), and
// credentials are sealed at rest and never returned or logged.
package ticket

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

// Kinds of ticket system.
const (
	KindJira       = "jira"
	KindServiceNow = "servicenow"
)

// Kinds lists supported ticket systems.
var Kinds = []string{KindJira, KindServiceNow}

// Authentication modes.
const (
	AuthJiraCloud      = "cloud"      // Jira Cloud: account email + API token, HTTP Basic, REST v3
	AuthJiraDataCenter = "datacenter" // Jira Server / Data Center: personal access token, Bearer, REST v2
	AuthBasic          = "basic"      // ServiceNow: user name + password, HTTP Basic
	AuthOAuth          = "oauth"      // ServiceNow: OAuth access token, Bearer
)

// Severities in increasing order of importance.
var severityRank = map[string]int{"info": 1, "warning": 2, "critical": 3}

// Qualifies reports whether an incident of severity sev reaches min.
func Qualifies(sev, min string) bool {
	if min == "" {
		min = "warning"
	}
	return severityRank[sev] >= severityRank[min] && severityRank[sev] > 0
}

// Settings are an integration's non-secret fields.
type Settings struct {
	BaseURL string `json:"base_url"`
	Auth    string `json:"auth"`
	// Username is the Jira Cloud account email or the ServiceNow user name.
	Username string `json:"username,omitempty"`

	// Jira.
	ProjectKey        string `json:"project_key,omitempty"`
	IssueType         string `json:"issue_type,omitempty"`
	ResolveTransition string `json:"resolve_transition,omitempty"` // transition id or name; empty only comments

	// ServiceNow.
	AssignmentGroup string `json:"assignment_group,omitempty"` // sys_id or exact name
	CloseCode       string `json:"close_code,omitempty"`
	ResolvedState   string `json:"resolved_state,omitempty"` // incident state value, 6 = Resolved

	// Priority maps an incident severity (critical, warning, info) to a Jira
	// priority name or a ServiceNow impact and urgency (1-3). An empty value
	// leaves the field to the ticket system's default.
	Priority map[string]string `json:"priority,omitempty"`
	// MinSeverity is the lowest incident severity that opens a ticket.
	MinSeverity string `json:"min_severity"`
	// SkipComments stops acknowledgements, assignments and notes from
	// being copied to the ticket as comments.
	SkipComments bool `json:"skip_comments,omitempty"`
}

// Credentials are an integration's secrets. They are sealed at rest and
// never returned by the API.
type Credentials struct {
	Token    string `json:"token,omitempty"`    // Jira API token or PAT, ServiceNow OAuth token
	Password string `json:"password,omitempty"` // ServiceNow basic auth
}

// Empty reports whether no credential was given.
func (c Credentials) Empty() bool { return c.Token == "" && c.Password == "" }

// Defaults fills unset fields with the documented defaults.
func (s *Settings) Defaults(kind string) {
	s.BaseURL = strings.TrimRight(strings.TrimSpace(s.BaseURL), "/")
	if s.MinSeverity == "" {
		s.MinSeverity = "warning"
	}
	switch kind {
	case KindJira:
		if s.Auth == "" {
			s.Auth = AuthJiraCloud
		}
		if s.IssueType == "" {
			s.IssueType = "Task"
		}
		if s.Priority == nil {
			s.Priority = map[string]string{"critical": "Highest", "warning": "High", "info": "Medium"}
		}
	case KindServiceNow:
		if s.Auth == "" {
			s.Auth = AuthBasic
		}
		if s.CloseCode == "" {
			s.CloseCode = "Solved (Permanently)"
		}
		if s.ResolvedState == "" {
			s.ResolvedState = "6"
		}
		if s.Priority == nil {
			s.Priority = map[string]string{"critical": "1", "warning": "2", "info": "3"}
		}
	}
}

var (
	jiraProjectRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,19}$`)
	digitsRe      = regexp.MustCompile(`^[0-9]{1,3}$`)
	snowLevelRe   = regexp.MustCompile(`^[1-3]$`)
)

// Validate checks settings and, unless useEnv, the credentials for kind.
func Validate(kind string, s Settings, c Credentials, useEnv, allowHTTP bool) error {
	if kind != KindJira && kind != KindServiceNow {
		return fmt.Errorf("kind must be jira or servicenow")
	}
	if err := ValidateBaseURL(s.BaseURL, allowHTTP); err != nil {
		return err
	}
	if _, ok := severityRank[s.MinSeverity]; !ok {
		return errors.New("min_severity must be critical, warning or info")
	}
	if err := plain("username", s.Username, 254); err != nil {
		return err
	}
	for k, v := range s.Priority {
		if _, ok := severityRank[k]; !ok {
			return fmt.Errorf("priority keys must be critical, warning or info")
		}
		if err := plain("priority", v, 60); err != nil {
			return err
		}
	}
	if len(c.Token) > 4096 || len(c.Password) > 1024 || strings.ContainsAny(c.Token+c.Password, "\r\n\x00") {
		return errors.New("credentials are too long or contain line breaks")
	}
	switch kind {
	case KindJira:
		if s.Auth != AuthJiraCloud && s.Auth != AuthJiraDataCenter {
			return errors.New("jira auth must be cloud or datacenter")
		}
		if !jiraProjectRe.MatchString(s.ProjectKey) {
			return errors.New("project_key must be an upper-case Jira project key such as OPS")
		}
		if strings.TrimSpace(s.IssueType) == "" {
			return errors.New("issue_type is required")
		}
		if err := plain("issue_type", s.IssueType, 60); err != nil {
			return err
		}
		if err := plain("resolve_transition", s.ResolveTransition, 60); err != nil {
			return err
		}
		if s.AssignmentGroup != "" || s.CloseCode != "" || s.ResolvedState != "" {
			return errors.New("assignment_group, close_code and resolved_state are ServiceNow settings")
		}
		if !useEnv {
			if s.Auth == AuthJiraCloud && !strings.Contains(s.Username, "@") {
				return errors.New("jira cloud needs the account email as username")
			}
			if c.Token == "" {
				return errors.New("jira needs an API token (cloud) or personal access token (datacenter)")
			}
		}
	case KindServiceNow:
		if s.Auth != AuthBasic && s.Auth != AuthOAuth {
			return errors.New("servicenow auth must be basic or oauth")
		}
		if s.ProjectKey != "" || s.IssueType != "" || s.ResolveTransition != "" {
			return errors.New("project_key, issue_type and resolve_transition are Jira settings")
		}
		if err := plain("assignment_group", s.AssignmentGroup, 100); err != nil {
			return err
		}
		if strings.TrimSpace(s.CloseCode) == "" {
			return errors.New("close_code is required")
		}
		if err := plain("close_code", s.CloseCode, 80); err != nil {
			return err
		}
		if !digitsRe.MatchString(s.ResolvedState) {
			return errors.New("resolved_state must be the numeric incident state (6 = Resolved)")
		}
		for _, v := range s.Priority {
			if v != "" && !snowLevelRe.MatchString(v) {
				return errors.New("servicenow priority values must be 1, 2 or 3 (impact and urgency)")
			}
		}
		if !useEnv {
			if s.Auth == AuthBasic && (strings.TrimSpace(s.Username) == "" || c.Password == "") {
				return errors.New("servicenow basic auth needs username and password")
			}
			if s.Auth == AuthOAuth && c.Token == "" {
				return errors.New("servicenow oauth needs an access token")
			}
		}
	}
	return nil
}

// plain rejects control characters and values longer than max runes.
func plain(field, v string, max int) error {
	if utf8.RuneCountInString(v) > max || !utf8.ValidString(v) {
		return fmt.Errorf("%s must be at most %d characters", field, max)
	}
	for _, r := range v {
		if unicode.IsControl(r) || isBidi(r) {
			return fmt.Errorf("%s contains control characters", field)
		}
	}
	return nil
}

// ValidateBaseURL accepts an absolute https URL (http only with allowHTTP)
// with a host, an optional path (Jira under a context path) and nothing else.
func ValidateBaseURL(raw string, allowHTTP bool) error {
	if raw == "" || len(raw) > 500 {
		return errors.New("base_url is required (max 500 characters)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return errors.New("base_url must be an absolute URL such as https://example.atlassian.net")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return errors.New("base_url must use https")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "?") || strings.HasSuffix(raw, "#") {
		return errors.New("base_url must not contain credentials, a query or a fragment")
	}
	if strings.ContainsAny(raw, " \t\r\n\\") || strings.Contains(u.Path, "..") {
		return errors.New("base_url contains invalid characters")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("base_url has an invalid port")
		}
	}
	return nil
}

// SameEndpoint reports whether a and b name the same scheme, host, port and
// path, ignoring case in the host and a trailing slash.
func SameEndpoint(a, b string) bool {
	ua, err1 := url.Parse(strings.TrimRight(a, "/"))
	ub, err2 := url.Parse(strings.TrimRight(b, "/"))
	if err1 != nil || err2 != nil || ua.Host == "" {
		return false
	}
	return ua.Scheme == ub.Scheme && strings.EqualFold(ua.Host, ub.Host) && ua.EscapedPath() == ub.EscapedPath()
}

// Correlation is the key written into a ticket so a retry can find it. It is
// keyed with a per-installation secret, so two installations sharing one
// ticket system never adopt each other's tickets.
func Correlation(key []byte, tenantID, incidentID int64, fingerprint string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%d|%d|%s", tenantID, incidentID, fingerprint)
	return "nexusnoc-" + hex.EncodeToString(m.Sum(nil))[:32]
}

// InstallationKey derives the correlation key from the server's secret key,
// so both nodes of a high-availability pair compute the same keys.
func InstallationKey(secretKey string) []byte {
	m := hmac.New(sha256.New, []byte(secretKey))
	m.Write([]byte("nexusnoc-ticket-correlation-v1"))
	return m.Sum(nil)
}

var correlationRe = regexp.MustCompile(`^nexusnoc-[0-9a-f]{32}$`)

// Issue is what a provider files.
type Issue struct {
	Correlation string
	Summary     string
	Description string
	Severity    string
}

// Ref identifies a filed ticket.
type Ref struct {
	Key string // Jira issue key or ServiceNow number
	ID  string // Jira issue id or ServiceNow sys_id
	URL string // browser link
}

// Provider is one ticket system.
type Provider interface {
	// Find looks up a ticket by its correlation key.
	Find(ctx context.Context, correlation string) (Ref, bool, error)
	Create(ctx context.Context, is Issue) (Ref, error)
	Comment(ctx context.Context, ref Ref, text string) error
	// Resolve closes the ticket with text as the resolution note.
	Resolve(ctx context.Context, ref Ref, text string) error
	// Test checks the URL, credentials and project or table access.
	Test(ctx context.Context) error
}

// HTTPError is a non-2xx answer from a ticket system.
type HTTPError struct {
	Status  int
	Message string // the system's own error text, cleaned and capped
}

func (e *HTTPError) Error() string {
	s := "http " + strconv.Itoa(e.Status)
	switch e.Status {
	case 401:
		s += " (authentication failed)"
	case 403:
		s += " (permission denied)"
	case 404:
		s += " (not found)"
	case 429:
		s += " (rate limited)"
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}

// ErrPermanent wraps failures a retry cannot fix.
var ErrPermanent = errors.New("permanent")

type permanent struct{ msg string }

func (p permanent) Error() string { return p.msg }
func (p permanent) Unwrap() error { return ErrPermanent }

func permanentf(format string, a ...any) error { return permanent{fmt.Sprintf(format, a...)} }

// Retryable reports whether err may succeed on a later attempt: timeouts,
// connection failures, rate limiting and server errors.
func Retryable(err error) bool {
	if err == nil || errors.Is(err, policy.ErrDenied) || errors.Is(err, ErrPermanent) || errors.Is(err, context.Canceled) {
		return false
	}
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status == 429 || he.Status == 408 || he.Status >= 500
	}
	return true
}

// Describe turns an error into text a tenant may see. Network failures are
// reported by kind only, as for notification channels, so a test connection
// can't be used to map ports; known secrets are removed.
func Describe(err error, secrets ...string) string {
	var dns *net.DNSError
	var op *net.OpError
	var ne net.Error
	var he *HTTPError
	var s string
	switch {
	case err == nil:
		return ""
	case errors.Is(err, policy.ErrDenied):
		s = "destination not allowed by policy"
	case errors.As(err, &he):
		s = he.Error()
	case errors.Is(err, ErrPermanent):
		s = err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		s = "timed out"
	case errors.Is(err, context.Canceled):
		s = "cancelled"
	case errors.As(err, &dns):
		s = "could not resolve host"
	case errors.As(err, &op):
		s = "could not connect"
	default:
		var ue *url.Error
		if errors.As(err, &ue) {
			s = "request failed: " + strings.ToLower(ue.Op)
			if strings.Contains(ue.Err.Error(), "redirects are not followed") {
				s = "the server answered with a redirect; check base_url"
			} else if strings.Contains(strings.ToLower(ue.Err.Error()), "certificate") || strings.Contains(ue.Err.Error(), "tls:") {
				s = "TLS handshake or certificate verification failed"
			}
		} else {
			s = err.Error()
		}
	}
	return Redact(s, secrets...)
}

// Redact strips control characters from s, removes each secret (4+
// characters) and caps the result at 300 characters. Cleaning comes first so
// a secret split by a control character or extra whitespace can't be joined
// back together after the replacement.
func Redact(s string, secrets ...string) string {
	s = OneLine(s)
	for _, v := range secrets {
		if len(v) < 4 {
			continue
		}
		s = strings.ReplaceAll(s, v, "[redacted]")
		if f := OneLine(v); len(f) >= 4 && f != v {
			s = strings.ReplaceAll(s, f, "[redacted]")
		}
	}
	return Truncate(s, 300)
}

func isBidi(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}

// Clean makes text safe to send: valid UTF-8, no control characters other
// than newline and tab, no bidirectional overrides.
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r == '\r' || unicode.IsControl(r) || isBidi(r) {
			return -1
		}
		return r
	}, s)
}

// OneLine cleans s and folds it onto one line.
func OneLine(s string) string {
	return strings.Join(strings.Fields(Clean(s)), " ")
}

// Truncate cuts s to at most max runes, marking the cut with an ellipsis.
func Truncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}
