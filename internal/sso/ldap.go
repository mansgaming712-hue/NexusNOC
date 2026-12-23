package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// LDAPSettings is a tenant's directory configuration.
type LDAPSettings struct {
	URL            string // ldaps://host[:port] or ldap://host[:port]
	StartTLS       bool   // upgrade an ldap:// connection with StartTLS
	AllowPlaintext bool   // permit ldap:// without StartTLS (needs the server-wide switch too)
	CACertPEM      string // trust these CAs instead of the system roots
	BindDN         string // service account used to find users
	BindPassword   string
	BaseDN         string
	UserFilter     string // must contain {username}, e.g. (&(objectClass=user)(sAMAccountName={username}))
	EmailAttr      string // default mail
	NameAttr       string // default displayName, then cn
	GroupAttr      string // default memberOf
}

// Placeholder is replaced by the escaped username in UserFilter.
const Placeholder = "{username}"

// Errors returned by LDAP sign-in.
var (
	// ErrInvalidCredentials covers an unknown user, an ambiguous match, an
	// empty password and a wrong password alike, so callers can't tell them apart.
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrDirectoryUnavailable means the directory could not be reached or the
	// service account was refused.
	ErrDirectoryUnavailable = errors.New("directory unavailable")
)

// LDAPClient signs users in against a directory.
type LDAPClient struct {
	// Control is applied to every connection attempt (the destination policy,
	// see internal/policy). It must not be nil.
	Control func(network, address string, c syscall.RawConn) error
	// Timeout bounds the connection and each operation (default 10 s).
	Timeout time.Duration
	// PlaintextAllowed is the server-wide switch (NOCTOWER_LDAP_ALLOW_PLAINTEXT)
	// without which no configuration may use plain ldap://.
	PlaintextAllowed bool
}

// maxDirectoryBytes caps what one sign-in or connection test reads from a directory. A tenant's administrator picks the
// directory, so without a cap one hostile server could fill the memory every tenant shares. The groups that are read at
// all (MaxGroups of MaxGroupLen bytes) take about half of it.
const maxDirectoryBytes = 1 << 20

var errDirectoryTooLarge = errors.New("the directory sent more than 1 MiB")

// cappedConn fails once more than left bytes have been read from it.
type cappedConn struct {
	net.Conn
	left int
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errDirectoryTooLarge
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

type ldapTarget struct {
	hostPort, host string
	tls            bool
}

func parseLDAPURL(s string) (*ldapTarget, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("URL must look like ldaps://host:636 or ldap://host:389")
	}
	t := &ldapTarget{host: u.Hostname()}
	port := u.Port()
	switch u.Scheme {
	case "ldaps":
		t.tls = true
		if port == "" {
			port = "636"
		}
	case "ldap":
		if port == "" {
			port = "389"
		}
	default:
		return nil, errors.New("URL scheme must be ldaps or ldap")
	}
	if t.host == "" {
		return nil, errors.New("URL needs a host")
	}
	t.hostPort = net.JoinHostPort(t.host, port)
	return t, nil
}

// ValidateLDAP checks a configuration without contacting the directory.
func (c *LDAPClient) ValidateLDAP(s LDAPSettings) error {
	t, err := parseLDAPURL(s.URL)
	if err != nil {
		return err
	}
	if t.tls && s.StartTLS {
		return errors.New("use either ldaps:// or StartTLS, not both")
	}
	if !t.tls && !s.StartTLS {
		if !s.AllowPlaintext || !c.PlaintextAllowed {
			return errors.New("plain ldap:// sends passwords in clear text; use ldaps:// or StartTLS (plain LDAP needs NOCTOWER_LDAP_ALLOW_PLAINTEXT=true and the per-tenant insecure flag)")
		}
	}
	if s.CACertPEM != "" {
		if _, err := ParseCertificates(s.CACertPEM); err != nil {
			return fmt.Errorf("CA certificate: %w", err)
		}
	}
	if strings.TrimSpace(s.BindDN) == "" || s.BindPassword == "" {
		return errors.New("a service account DN and password are required")
	}
	for name, dn := range map[string]string{"bind DN": s.BindDN, "base DN": s.BaseDN} {
		if _, err := ldap.ParseDN(dn); err != nil || strings.TrimSpace(dn) == "" {
			return fmt.Errorf("%s is not a valid distinguished name", name)
		}
	}
	if err := checkFilter(s.UserFilter); err != nil {
		return err
	}
	for _, a := range []string{s.EmailAttr, s.NameAttr, s.GroupAttr} {
		if a != "" && !validAttr(a) {
			return fmt.Errorf("attribute name %q is not valid", a)
		}
	}
	return nil
}

func checkFilter(f string) error {
	if len(f) > 1024 || strings.Count(f, Placeholder) == 0 {
		return errors.New("user filter must contain " + Placeholder)
	}
	if _, err := ldap.CompileFilter(strings.ReplaceAll(f, Placeholder, "x")); err != nil {
		return errors.New("user filter is not a valid LDAP filter")
	}
	return nil
}

func validAttr(a string) bool {
	if len(a) > 128 {
		return false
	}
	for i, r := range a {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && (r >= '0' && r <= '9' || r == '-' || r == '.' || r == ';')) {
			return false
		}
	}
	return a != ""
}

// UserFilter builds the search filter for a username. The username is
// escaped (RFC 4515), so it can only ever be compared as a literal value and
// can't add wildcards or filter terms.
func UserFilter(template, username string) string {
	return strings.ReplaceAll(template, Placeholder, ldap.EscapeFilter(username))
}

// ValidUsername refuses empty, oversized, non-UTF-8 and control-character usernames.
func ValidUsername(u string) bool {
	if u == "" || len(u) > 256 || !utf8.ValidString(u) {
		return false
	}
	for _, r := range u {
		if unicode.IsControl(r) {
			return false
		}
	}
	return strings.TrimSpace(u) == u
}

func (c *LDAPClient) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 10 * time.Second
}

func (c *LDAPClient) dial(ctx context.Context, s LDAPSettings) (*ldap.Conn, error) {
	if c.Control == nil {
		return nil, errors.New("no destination policy")
	}
	t, err := parseLDAPURL(s.URL)
	if err != nil {
		return nil, err
	}
	if !t.tls && !s.StartTLS && (!s.AllowPlaintext || !c.PlaintextAllowed) {
		return nil, errors.New("plaintext LDAP is not allowed")
	}
	tc := &tls.Config{ServerName: t.host, MinVersion: tls.VersionTLS12}
	if s.CACertPEM != "" {
		certs, err := ParseCertificates(s.CACertPEM)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		for _, ca := range certs {
			pool.AddCert(ca)
		}
		tc.RootCAs = pool
	}
	d := &net.Dialer{Timeout: c.timeout(), Control: c.Control}
	raw, err := d.DialContext(ctx, "tcp", t.hostPort)
	if err != nil {
		return nil, err
	}
	// One deadline for the whole exchange: a slow or silent directory can't hold a login request open.
	_ = raw.SetDeadline(time.Now().Add(3 * c.timeout()))
	var nc net.Conn = &cappedConn{Conn: raw, left: maxDirectoryBytes}
	if t.tls {
		tconn := tls.Client(nc, tc)
		hctx, cancel := context.WithTimeout(ctx, c.timeout())
		err := tconn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		nc = tconn
	}
	l := ldap.NewConn(nc, t.tls)
	l.Start()
	l.SetTimeout(c.timeout())
	if s.StartTLS {
		if err := l.StartTLS(tc); err != nil {
			_ = l.Close()
			return nil, err
		}
	}
	return l, nil
}

// TestConnection connects and binds as the service account.
func (c *LDAPClient) TestConnection(ctx context.Context, s LDAPSettings) error {
	if err := c.ValidateLDAP(s); err != nil {
		return err
	}
	l, err := c.dial(ctx, s)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrDirectoryUnavailable, dialReason(err))
	}
	defer l.Close()
	if err := l.Bind(s.BindDN, s.BindPassword); err != nil {
		return fmt.Errorf("%w: the service account was refused", ErrDirectoryUnavailable)
	}
	return nil
}

// dialReason describes a connection failure without echoing addresses or
// directory messages back to the caller.
func dialReason(err error) string {
	var ne net.Error
	switch {
	case strings.Contains(err.Error(), "not allowed by policy"):
		return "the destination policy refuses this address"
	case errors.As(err, &ne) && ne.Timeout():
		return "timed out"
	case strings.Contains(err.Error(), "certificate"), strings.Contains(err.Error(), "tls"):
		return "TLS verification failed"
	}
	return "could not connect"
}

// Authenticate finds the user with the service account, then binds as that
// user with the given password. An empty password is refused before anything
// is sent: many directories treat a simple bind with an empty password as an
// anonymous bind and report success.
func (c *LDAPClient) Authenticate(ctx context.Context, s LDAPSettings, username, password string) (*Identity, error) {
	if password == "" || len(password) > 1024 || !ValidUsername(username) {
		return nil, ErrInvalidCredentials
	}
	if err := c.ValidateLDAP(s); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDirectoryUnavailable, err)
	}
	l, err := c.dial(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrDirectoryUnavailable, dialReason(err))
	}
	defer l.Close()
	if err := l.Bind(s.BindDN, s.BindPassword); err != nil {
		return nil, fmt.Errorf("%w: the service account was refused", ErrDirectoryUnavailable)
	}
	emailAttr, nameAttr, groupAttr := or(s.EmailAttr, "mail"), or(s.NameAttr, "displayName"), or(s.GroupAttr, "memberOf")
	secs := int(c.timeout() / time.Second)
	req := ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, secs, false,
		UserFilter(s.UserFilter, username), []string{emailAttr, nameAttr, "cn", groupAttr}, nil)
	res, err := l.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("%w: search failed", ErrDirectoryUnavailable)
	}
	if len(res.Entries) != 1 || strings.TrimSpace(res.Entries[0].DN) == "" {
		return nil, ErrInvalidCredentials
	}
	e := res.Entries[0]
	if err := l.Bind(e.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("%w: user bind failed", ErrDirectoryUnavailable)
	}
	// A directory answers with the attribute names of its schema ("memberOf"), whatever the spelling asked for.
	id := &Identity{Subject: e.DN, Email: strings.ToLower(strings.TrimSpace(e.GetEqualFoldAttributeValue(emailAttr))), Name: e.GetEqualFoldAttributeValue(nameAttr)}
	if id.Name == "" {
		id.Name = e.GetEqualFoldAttributeValue("cn")
	}
	for _, g := range e.GetEqualFoldAttributeValues(groupAttr) {
		if len(id.Groups) >= MaxGroups {
			break
		}
		if len(g) <= MaxGroupLen {
			id.Groups = append(id.Groups, g)
		}
	}
	return id, nil
}

func or(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
