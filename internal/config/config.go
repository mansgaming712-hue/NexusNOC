// Package config reads NexusNOC's settings from environment variables.
// Secrets come only from the environment or from files named by *_FILE
// variables; they are never written to logs.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
)

// Config holds runtime settings.
type Config struct {
	Transport      Transport
	Addr           string
	DataDir        string
	PublicURL      string
	CookieSecure   bool
	SecretKey      string `json:"-"`
	SecretKeyFile  string // where the generated key lives when none was given
	Demo           bool
	Workers        int
	SNMPWorkers    int
	RawRetention   time.Duration
	AggRetention   time.Duration
	AllowLoopback  bool
	AllowLinkLocal bool
	Allow, Deny    []string
	ASNLookup      bool
	TrustedProxies []string
	MetricsToken   string `json:"-"`
	// High availability (see docs/high-availability.md).
	HARole      string
	HAPeer      string
	HAToken     string `json:"-"`
	HASync      time.Duration
	HACheck     time.Duration
	HAFailAfter int
	// UDP listeners for syslog and SNMP traps; empty means off.
	SyslogAddr   string
	TrapAddr     string
	LogLevel     string
	SMTPInsecure bool
	// LDAPAllowPlaintext permits tenants to use plain ldap:// without StartTLS
	// (each tenant must also opt in). Off by default.
	LDAPAllowPlaintext bool

	// UDP listeners for NetFlow, IPFIX and sFlow (see docs/flows.md); empty means off.
	FlowListen []string
	FlowTopN   int
	// CorrelationWindow is the alert correlation window of tenants without
	// their own setting; 0 turns correlation off for them.
	CorrelationWindow time.Duration
	// Ticket integrations (see docs/tickets.md).
	Tickets TicketEnv
}

// TicketEnv holds server-wide ticket-system credentials and switches. A
// super admin can let an integration use these instead of stored credentials;
// they are only ever sent to the URL configured next to them.
type TicketEnv struct {
	AllowHTTP          bool
	JiraURL            string
	JiraUser           string
	JiraToken          string `json:"-"`
	ServiceNowURL      string
	ServiceNowUser     string
	ServiceNowPassword string `json:"-"`
	ServiceNowToken    string `json:"-"`
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func envBool(k string, def bool) (bool, error) {
	v := env(k, "")
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def, fmt.Errorf("%s must be true or false", k)
	}
	return b, nil
}

func envInt(k string, def, lo, hi int) (int, error) {
	v := env(k, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return def, fmt.Errorf("%s must be an integer %d-%d", k, lo, hi)
	}
	return n, nil
}

func list(k string) []string {
	var out []string
	for _, s := range strings.Split(env(k, ""), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func secretFrom(k string) (string, error) {
	if f := env(k+"_FILE", ""); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-provided path
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", k, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return env(k, ""), nil
}

// Load reads the environment.
func Load() (*Config, error) {
	c := &Config{
		Addr:      env("NEXUSNOC_ADDR", ":8080"),
		DataDir:   env("NEXUSNOC_DATA_DIR", "./data"),
		PublicURL: strings.TrimRight(env("NEXUSNOC_PUBLIC_URL", ""), "/"),
		LogLevel:  env("NEXUSNOC_LOG_LEVEL", "info"),
		Allow:     list("NEXUSNOC_ALLOW_CIDRS"),
		Deny:      list("NEXUSNOC_DENY_CIDRS"),
	}
	var errs []error
	var err error
	add := func(e error) {
		if e != nil {
			errs = append(errs, e)
		}
	}
	c.Demo, err = envBool("NEXUSNOC_DEMO", false)
	add(err)
	c.AllowLoopback, err = envBool("NEXUSNOC_ALLOW_LOOPBACK", false)
	add(err)
	c.AllowLinkLocal, err = envBool("NEXUSNOC_ALLOW_LINK_LOCAL", false)
	add(err)
	c.ASNLookup, err = envBool("NEXUSNOC_ASN_LOOKUP", true)
	add(err)
	c.SMTPInsecure, err = envBool("NEXUSNOC_SMTP_ALLOW_PLAINTEXT", false)
	add(err)
	c.LDAPAllowPlaintext, err = envBool("NEXUSNOC_LDAP_ALLOW_PLAINTEXT", false)
	add(err)
	c.SNMPWorkers, err = envInt("NEXUSNOC_SNMP_WORKERS", 2, 1, 32)
	add(err)
	c.Workers, err = envInt("NEXUSNOC_WORKERS", 128, 1, 4096)
	add(err)
	corr, err := envInt("NEXUSNOC_CORRELATION_WINDOW_S", 120, 0, 3600)
	add(err)
	if corr > 0 && corr < 10 {
		add(errors.New("NEXUSNOC_CORRELATION_WINDOW_S must be 0 (off) or 10 to 3600"))
	}
	c.CorrelationWindow = time.Duration(corr) * time.Second
	raw, err := envInt("NEXUSNOC_RETENTION_RAW_DAYS", 7, 1, 365)
	add(err)
	agg, err := envInt("NEXUSNOC_RETENTION_AGG_DAYS", 90, 1, 3650)
	add(err)
	c.RawRetention, c.AggRetention = time.Duration(raw)*24*time.Hour, time.Duration(agg)*24*time.Hour
	if agg < raw {
		add(errors.New("NEXUSNOC_RETENTION_AGG_DAYS must be >= NEXUSNOC_RETENTION_RAW_DAYS"))
	}
	// The probe ranges are parsed again by policy.New; checking them here stops
	// a bad value before anything starts and names the variable.
	if _, perr := policy.New(policy.Config{Allow: c.Allow}); perr != nil {
		add(fmt.Errorf("NEXUSNOC_ALLOW_CIDRS: %w", perr))
	}
	if _, perr := policy.New(policy.Config{Deny: c.Deny}); perr != nil {
		add(fmt.Errorf("NEXUSNOC_DENY_CIDRS: %w", perr))
	}
	c.TrustedProxies = list("NEXUSNOC_TRUSTED_PROXIES")
	for _, p := range c.TrustedProxies {
		if _, perr := netip.ParsePrefix(p); perr != nil {
			if _, aerr := netip.ParseAddr(p); aerr != nil {
				add(fmt.Errorf("NEXUSNOC_TRUSTED_PROXIES: %q is not an address or CIDR", p))
			}
		}
	}
	var lvl slog.Level
	if lerr := lvl.UnmarshalText([]byte(c.LogLevel)); lerr != nil {
		add(errors.New("NEXUSNOC_LOG_LEVEL must be debug, info, warn or error"))
	}
	c.MetricsToken, err = secretFrom("NEXUSNOC_METRICS_TOKEN")
	add(err)
	c.SecretKey, err = secretFrom("NEXUSNOC_SECRET_KEY")
	add(err)
	c.HARole, c.HAPeer = strings.ToLower(env("NEXUSNOC_HA_ROLE", "")), env("NEXUSNOC_HA_PEER", "")
	c.HAToken, err = secretFrom("NEXUSNOC_HA_TOKEN")
	add(err)
	syncS, err := envInt("NEXUSNOC_HA_SYNC_S", 30, 10, 3600)
	add(err)
	checkS, err := envInt("NEXUSNOC_HA_CHECK_S", 10, 2, 300)
	add(err)
	c.HASync, c.HACheck = time.Duration(syncS)*time.Second, time.Duration(checkS)*time.Second
	c.HAFailAfter, err = envInt("NEXUSNOC_HA_FAILOVER_CHECKS", 3, 2, 60)
	add(err)
	add(listenAddr("NEXUSNOC_ADDR", c.Addr))
	c.SyslogAddr, c.TrapAddr = env("NEXUSNOC_SYSLOG_ADDR", ""), env("NEXUSNOC_TRAP_ADDR", "")
	add(udpAddr("NEXUSNOC_SYSLOG_ADDR", c.SyslogAddr))
	add(udpAddr("NEXUSNOC_TRAP_ADDR", c.TrapAddr))
	if c.SyslogAddr != "" && c.SyslogAddr == c.TrapAddr {
		add(errors.New("NEXUSNOC_SYSLOG_ADDR and NEXUSNOC_TRAP_ADDR must differ"))
	}
	c.FlowListen = list("NEXUSNOC_FLOW_LISTEN")
	add(flowListen(c.FlowListen, c.SyslogAddr, c.TrapAddr))
	c.FlowTopN, err = envInt("NEXUSNOC_FLOW_TOP_N", 200, 10, 5000)
	add(err)
	switch c.HARole {
	case "":
	case "primary", "standby":
		if c.HAPeer == "" {
			add(errors.New("NEXUSNOC_HA_PEER is required with NEXUSNOC_HA_ROLE"))
		}
		if len(c.HAToken) < 32 {
			add(errors.New("NEXUSNOC_HA_TOKEN must be at least 32 characters with NEXUSNOC_HA_ROLE"))
		}
		if c.SecretKey == "" {
			add(errors.New("NEXUSNOC_HA_ROLE needs the same NEXUSNOC_SECRET_KEY (or NEXUSNOC_SECRET_KEY_FILE) on both nodes"))
		}
	default:
		add(errors.New("NEXUSNOC_HA_ROLE must be primary or standby"))
	}
	add(c.loadTickets())
	c.Transport, err = WebTransport(c.PublicURL)
	add(err)
	secure := strings.HasPrefix(c.PublicURL, "https://")
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add(errors.New("NEXUSNOC_PUBLIC_URL must be an http(s) URL"))
		} else if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(c.PublicURL, "#") {
			// Links (SAML endpoints, ticket links) are built by appending to it.
			add(errors.New("NEXUSNOC_PUBLIC_URL must not contain user info, a query or a fragment"))
		}
	}
	c.CookieSecure, err = envBool("NEXUSNOC_COOKIE_SECURE", secure)
	add(err)
	if c.Transport.Mode == "hybrid-required" && !c.CookieSecure {
		add(errors.New("hybrid TLS requires secure session cookies"))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

func (c *Config) loadTickets() error {
	var errs []error
	t := &c.Tickets
	var err error
	t.AllowHTTP, err = envBool("NEXUSNOC_TICKETS_ALLOW_HTTP", false)
	errs = append(errs, err)
	t.JiraURL = strings.TrimRight(env("NEXUSNOC_JIRA_URL", ""), "/")
	t.JiraUser = env("NEXUSNOC_JIRA_USER", "")
	t.JiraToken, err = secretFrom("NEXUSNOC_JIRA_TOKEN")
	errs = append(errs, err)
	t.ServiceNowURL = strings.TrimRight(env("NEXUSNOC_SERVICENOW_URL", ""), "/")
	t.ServiceNowUser = env("NEXUSNOC_SERVICENOW_USER", "")
	t.ServiceNowPassword, err = secretFrom("NEXUSNOC_SERVICENOW_PASSWORD")
	errs = append(errs, err)
	t.ServiceNowToken, err = secretFrom("NEXUSNOC_SERVICENOW_TOKEN")
	errs = append(errs, err)
	for _, kv := range [][2]string{{"NEXUSNOC_JIRA_URL", t.JiraURL}, {"NEXUSNOC_SERVICENOW_URL", t.ServiceNowURL}} {
		name, v := kv[0], kv[1]
		if v == "" {
			continue
		}
		u, perr := url.Parse(v)
		if perr != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && !(t.AllowHTTP && u.Scheme == "http")) {
			errs = append(errs, fmt.Errorf("%s must be an https URL without credentials, query or fragment", name))
		}
	}
	if t.JiraToken != "" && t.JiraURL == "" {
		errs = append(errs, errors.New("NEXUSNOC_JIRA_TOKEN needs NEXUSNOC_JIRA_URL"))
	}
	if (t.ServiceNowPassword != "" || t.ServiceNowToken != "") && t.ServiceNowURL == "" {
		errs = append(errs, errors.New("NEXUSNOC_SERVICENOW_PASSWORD and NEXUSNOC_SERVICENOW_TOKEN need NEXUSNOC_SERVICENOW_URL"))
	}
	// A user name is only sent with its secret; one set alone would be ignored without a word.
	if t.JiraUser != "" && t.JiraToken == "" {
		errs = append(errs, errors.New("NEXUSNOC_JIRA_USER needs NEXUSNOC_JIRA_TOKEN"))
	}
	if t.ServiceNowUser != "" && t.ServiceNowPassword == "" && t.ServiceNowToken == "" {
		errs = append(errs, errors.New("NEXUSNOC_SERVICENOW_USER needs NEXUSNOC_SERVICENOW_PASSWORD"))
	}
	if t.ServiceNowPassword != "" && t.ServiceNowUser == "" {
		errs = append(errs, errors.New("NEXUSNOC_SERVICENOW_PASSWORD needs NEXUSNOC_SERVICENOW_USER"))
	}
	return errors.Join(errs...)
}

// EnsureSecret makes sure a secret key exists. If none was configured it
// generates one into DataDir/secret.key with private access and reuses it on restart.
func (c *Config) EnsureSecret() (generated bool, err error) {
	if c.SecretKey != "" {
		if len(c.SecretKey) < 32 {
			return false, errors.New("NEXUSNOC_SECRET_KEY must be at least 32 characters")
		}
		return false, nil
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return false, err
	}
	c.SecretKeyFile = filepath.Join(c.DataDir, "secret.key")
	key, err := readGeneratedKey(c.SecretKeyFile)
	if err == nil {
		c.SecretKey = key
		return false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	// Publish a complete key without replacing one installed by another starter.
	dir, err := os.MkdirTemp(c.DataDir, ".key-init-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	staging := filepath.Join(dir, "key")
	buf := make([]byte, 48)
	if _, err := rand.Read(buf); err != nil {
		return false, err
	}
	key = base64.RawURLEncoding.EncodeToString(buf)
	f, err := newPrivateKeyFile(staging)
	if err != nil {
		return false, err
	}
	_, err = f.WriteString(key + "\n")
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return false, errors.Join(err, closeErr)
	}
	if err := publishNewKey(staging, c.SecretKeyFile); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return false, err
		}
		key, err := readGeneratedKey(c.SecretKeyFile)
		if err != nil {
			return false, err
		}
		c.SecretKey = key
		return false, nil
	}
	c.SecretKey = key
	return true, nil
}

func readGeneratedKey(path string) (string, error) {
	if err := restrictKeyFile(path); err != nil {
		return "", err
	}
	b, err := readKeyFile(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(b))
	if len(key) < 32 {
		return "", errors.New(path + " is too short")
	}
	return key, nil
}

// flowListen checks the flow listener addresses: at most 8, each host:port,
// none repeated or shared with the syslog and trap listeners.
func flowListen(addrs []string, syslog, trap string) error {
	if len(addrs) > 8 {
		return errors.New("NEXUSNOC_FLOW_LISTEN takes at most 8 addresses")
	}
	seen := map[string]bool{}
	for _, a := range addrs {
		if err := udpAddr("NEXUSNOC_FLOW_LISTEN", a); err != nil {
			return err
		}
		if seen[a] || a == syslog || a == trap {
			return fmt.Errorf("NEXUSNOC_FLOW_LISTEN address %s is used twice", a)
		}
		seen[a] = true
	}
	return nil
}

// listenAddr checks the HTTP listen address before anything starts, so a typo
// stops the server with the variable's name instead of after the database opened.
func listenAddr(name, v string) error {
	_, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("%s must be host:port (for example :8080): %w", name, err)
	}
	if n, err := strconv.Atoi(port); err == nil && (n < 0 || n > 65535) {
		return fmt.Errorf("%s needs a port between 0 and 65535", name)
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// udpAddr checks a host:port listen address with a numeric port.
func udpAddr(name, v string) error {
	if v == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(v)
	if err != nil {
		return fmt.Errorf("%s must be host:port (for example :5514): %w", name, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%s needs a port between 1 and 65535", name)
	}
	return nil
}
