// Package api serves the NocTower REST API (/api/v1), the live event stream,
// health and metrics endpoints, and the embedded web UI.
//
// Every handler resolves the caller (session cookie or API token), checks the
// required permission server side, and scopes every query to the caller's
// tenant. Cookie-authenticated writes need the session's CSRF token.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/cfgbackup"
	"github.com/mansgaming712-hue/noctower/internal/config"
	"github.com/mansgaming712-hue/noctower/internal/devlog"
	"github.com/mansgaming712-hue/noctower/internal/discovery"
	"github.com/mansgaming712-hue/noctower/internal/flow"
	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/monitor"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/routing"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/snmp"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/ticket"
)

// Server wires the API to the rest of the system.
type Server struct {
	Watches       *routing.Watches
	Routing       *routing.Service
	routingRate   *limiter
	discoveryRate *limiter
	Cfg           *config.Config
	Store         *store.Store
	Box           *secret.Box
	Policy        *policy.Policy
	Hub           *hub.Hub
	SNMP          *snmp.Service
	Sched         *monitor.Scheduler
	MTR           *monitor.MTRRunner
	Alerts        *alert.Engine
	Queue         *alert.Queue
	Log           *slog.Logger
	Static        fs.FS // built web UI; nil serves a placeholder
	// PolicyFor picks the destination policy per tenant (nil = Policy).
	PolicyFor func(tenantID int64) *policy.Policy
	// Scopes holds per-tenant target scopes; nil disables the scope endpoint.
	Scopes *policy.Registry
	// RawSocket reports whether this process can open raw ICMP sockets (MTR).
	RawSocket bool
	// AgentBase is the destination policy agent-run checks are validated
	// against before the tenant scope narrows it (nil = default rules).
	AgentBase *policy.Policy
	// HARole is "primary" or "promoted" when high availability is on.
	HARole string
	// Scans runs opt-in active discovery; New creates one when nil.
	Scans *discovery.Runner
	// DevLog receives syslog and SNMP traps; New creates one when nil.
	DevLog *devlog.Receiver
	// Flows collects NetFlow, IPFIX and sFlow; New creates one when nil.
	Flows *flow.Collector
	// Tickets files Jira and ServiceNow tickets for incidents (nil = off).
	Tickets *ticket.Worker
	// ConfigBackups pulls encrypted SSH running configs from enrolled devices.
	ConfigBackups *cfgbackup.Service

	started   time.Time
	trusted   []netip.Prefix
	loginIP   *limiter
	apiRate   *limiter
	snmpRate  *limiter
	agentRate *limiter
	agentRows *quota // agent result rows per tenant
	scanRate  *limiter
	haRate    *limiter
	// Single sign-on (sso.go).
	ssoUserRate     *limiter
	ssoDiscoverRate *limiter
	ssoTestRate     *limiter
	spKeyGen        func(commonName string) (keyPEM, certPEM string, err error) // nil = sso.GenerateSPKeyPair
	// liveRecheckSwitched overrides LiveRecheckSwitched (tests).
	liveRecheckSwitched time.Duration
	flowRate            *limiter
	// ticketRate bounds connection tests per tenant.
	ticketRate *limiter
	// ticketReqRate bounds manual ticket requests per tenant, so a token
	// can't keep the shared ticket queue full and crowd out other tenants.
	ticketReqRate *limiter
	// streamsDone is closed when the HTTP server starts shutting down, so
	// live streams end instead of holding the shutdown open.
	streamsDone chan struct{}
	streamsOnce sync.Once
}

// Session lifetimes.
const (
	SessionIdle      = 12 * time.Hour
	SessionAbsolute  = 7 * 24 * time.Hour
	CookieName       = "noctower_session"
	LegacyCookieName = "nexusnoc_session"
	MaxBody          = 1 << 20
	LockAfter        = 5
	LockFor          = 15 * time.Minute
)

// New builds a server.
func New(s *Server) *Server {
	s.started = time.Now()
	s.streamsDone = make(chan struct{})
	if s.Routing == nil {
		s.Routing = routing.New(routing.NewRIPE())
	}
	if s.Store != nil {
		s.Watches = &routing.Watches{DB: s.Store.DB, Routing: s.Routing}
		if s.Alerts != nil {
			s.Watches.Observe = s.Alerts.ObserveRouting
			s.Watches.Forget = s.Alerts.ForgetWatch
		}
	}
	s.discoveryRate = newLimiter(12, time.Minute)
	s.routingRate = newLimiter(30, time.Minute)
	if s.SNMP == nil && s.Store != nil {
		s.SNMP = &snmp.Service{DB: s.Store.DB, Box: s.Box, Policy: s.policy, Workers: s.Cfg.SNMPWorkers, Retention: s.Cfg.RawRetention, AggRetention: s.Cfg.AggRetention, Log: s.Log}
	}
	for _, p := range s.Cfg.TrustedProxies {
		if pr, err := netip.ParsePrefix(p); err == nil {
			s.trusted = append(s.trusted, pr)
		} else if a, err := netip.ParseAddr(p); err == nil {
			s.trusted = append(s.trusted, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	s.loginIP = newLimiter(10, 5*time.Minute)
	s.snmpRate = newLimiter(24, time.Minute)
	s.apiRate = newLimiter(1200, time.Minute)
	s.agentRate = newLimiter(120, time.Minute)
	s.agentRows = newQuota(MaxAgentRowsPerTenant, time.Minute)
	s.scanRate = newLimiter(6, time.Hour)
	s.haRate = newLimiter(12, time.Minute)
	s.ssoUserRate = newLimiter(10, 15*time.Minute)
	s.ssoDiscoverRate = newLimiter(30, 5*time.Minute)
	s.ssoTestRate = newLimiter(12, time.Minute)
	s.flowRate = newLimiter(24, time.Minute)
	s.ticketRate = newLimiter(10, time.Minute)
	s.ticketReqRate = newLimiter(30, time.Minute)
	if s.Scans == nil && s.Store != nil {
		s.Scans = &discovery.Runner{DB: s.Store.DB, Log: s.Log, PolicyFor: s.policy}
	}
	if s.DevLog == nil && s.Store != nil && s.SNMP != nil {
		s.DevLog = &devlog.Receiver{DB: s.Store.DB, Sources: s.SNMP.Sources, Retention: s.Cfg.RawRetention, Log: s.Log}
		if s.Alerts != nil {
			s.DevLog.OnEvent = s.Alerts.ObserveDeviceEvent
		}
	}
	if s.Flows == nil && s.Store != nil {
		db := s.Store.DB
		s.Flows = &flow.Collector{DB: db, Retention: s.Cfg.RawRetention, TopN: s.Cfg.FlowTopN, Log: s.Log,
			Exporters: func(ctx context.Context) ([]flow.Exporter, error) { return flow.Enrolled(ctx, db, s.flowAllowed) }}
	}
	if s.ConfigBackups == nil && s.Store != nil && s.Box != nil {
		s.ConfigBackups = &cfgbackup.Service{DB: s.Store.DB, Box: s.Box, PolicyFor: s.policy, Log: s.Log}
		s.ConfigBackups.OnChange = func(_ context.Context, t cfgbackup.Target, snap cfgbackup.SnapshotMeta, diff cfgbackup.DiffResult) {
			s.notifyConfigChange(t, snap, diff)
		}
	}
	return s
}

type ctxKey int

const principalKey ctxKey = 1

// principal is the authenticated caller.
type principal struct {
	User     *store.User
	TenantID int64
	Session  *store.Session
	Token    *store.APIToken
}

func (p *principal) actor() string {
	if p.Token != nil {
		return p.User.Email + " (token " + p.Token.Prefix + ")"
	}
	if p.switched() && auth.IsMSPRole(p.User.Role) {
		return p.User.Email + " (MSP)"
	}
	return p.User.Email
}

func (p *principal) can(perm auth.Permission) bool {
	if p.User == nil || !auth.RoleHas(p.User.Role, perm) {
		return false
	}
	if p.Token != nil {
		for _, s := range p.Token.Scopes {
			if s == string(perm) {
				return true
			}
		}
		return false
	}
	return true
}

func getP(r *http.Request) *principal { p, _ := r.Context().Value(principalKey).(*principal); return p }

func (s *Server) policy(tenantID int64) *policy.Policy {
	if s.PolicyFor != nil {
		return s.PolicyFor(tenantID)
	}
	return s.Policy
}

// ---------- responses ----------

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: msg, Code: code})
}

func bad(w http.ResponseWriter, msg string) { fail(w, http.StatusBadRequest, "invalid_request", msg) }

func notFound(w http.ResponseWriter) { fail(w, http.StatusNotFound, "not_found", "not found") }

func internal(w http.ResponseWriter, s *Server, err error) {
	if s.Log != nil {
		s.Log.Error("internal error", "err", err)
	}
	fail(w, http.StatusInternalServerError, "internal", "internal error")
}

func storeErr(w http.ResponseWriter, s *Server, err error) {
	if errors.Is(err, store.ErrNotFound) {
		notFound(w)
		return
	}
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
		fail(w, http.StatusConflict, "conflict", "already exists")
		return
	}
	internal(w, s, err)
}

// decode reads a JSON body strictly: size-limited, unknown fields refused.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		fail(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			fail(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
			return false
		}
		bad(w, "invalid JSON: "+trimErr(err))
		return false
	}
	if dec.More() {
		bad(w, "invalid JSON: trailing data")
		return false
	}
	return true
}

func trimErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id, err == nil && id > 0
}

func queryInt(r *http.Request, k string, def, lo, hi int64) int64 {
	v, err := strconv.ParseInt(r.URL.Query().Get(k), 10, 64)
	if err != nil {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ---------- client IP and rate limiting ----------

// rateKey groups IPv6 clients by their /64, the block one subscriber usually controls, so rotating addresses
// inside it does not reset the rate limits. IPv4 addresses are used as they are.
func rateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if !s.isTrusted(a) {
		return a.String()
	}
	// Walk X-Forwarded-For from the right, skipping trusted proxies. A proxy may append its own header line instead
	// of extending the last one, so every line counts, in order: the first may be the client's own claim.
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		v := strings.TrimSpace(parts[i])
		c, err := netip.ParseAddr(v)
		if err != nil {
			// Some proxies write the client's port too.
			ap, perr := netip.ParseAddrPort(v)
			if perr != nil {
				break
			}
			c = ap.Addr()
		}
		if !s.isTrusted(c) {
			return c.String()
		}
	}
	return a.String()
}

func (s *Server) isTrusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
	last   time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, hits: map[string][]time.Time{}}
}

// allow records a hit for key and reports whether it is within the limit.
func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.last) > l.window { // periodic cleanup bounds memory
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > l.window {
				delete(l.hits, k)
			}
		}
		l.last = now
	}
	h := l.hits[key]
	cut := 0
	for cut < len(h) && now.Sub(h[cut]) > l.window {
		cut++
	}
	h = h[cut:]
	if len(h) >= l.max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}

// quota counts units (not requests) per key in fixed windows.
type quota struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	used   map[string]*quotaWindow
}

type quotaWindow struct {
	start time.Time
	n     int
}

func newQuota(max int, window time.Duration) *quota {
	return &quota{max: max, window: window, used: map[string]*quotaWindow{}}
}

// take uses n units of key's budget and reports whether they fitted; nothing
// is used when they don't.
func (q *quota) take(key string, n int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	w := q.used[key]
	if w == nil || now.Sub(w.start) >= q.window {
		for k, v := range q.used { // bounds memory
			if now.Sub(v.start) >= q.window {
				delete(q.used, k)
			}
		}
		w = &quotaWindow{start: now}
		q.used[key] = w
	}
	if w.n+n > q.max {
		return false
	}
	w.n += n
	return true
}

// CloseStreams ends every live event stream. Register it with
// http.Server.RegisterOnShutdown: Shutdown does not cancel request contexts,
// so without it an open dashboard holds the shutdown until its timeout.
func (s *Server) CloseStreams() {
	s.streamsOnce.Do(func() {
		if s.streamsDone != nil {
			close(s.streamsDone)
		}
	})
}

// refund removes the most recent hit for key, so an attempt that turned out legitimate doesn't use up the budget.
func (l *limiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.hits[key]; len(h) > 0 {
		l.hits[key] = h[:len(h)-1]
	}
}

// ---------- middleware ----------

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		if s.Cfg.CookieSecure {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				if s.Log != nil {
					s.Log.Error("panic", "value", fmt.Sprint(v), "stack", string(debug.Stack()))
				}
				fail(w, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && !s.apiRate.allow(rateKey(s.clientIP(r))) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: 200}
		next.ServeHTTP(sw, r)
		if s.Log != nil && (sw.code >= 400 || r.Method != http.MethodGet) && r.URL.Path != "/api/v1/events" {
			// Query strings are not logged: they could carry identifiers users consider private.
			path := r.URL.Path
			if strings.HasPrefix(path, "/api/v1/status/") {
				path = "/api/v1/status/{key}"
			}
			s.Log.Info("http", "method", r.Method, "path", path, "status", sw.code, "ms", time.Since(start).Milliseconds(), "ip", s.clientIP(r))
		}
	})
}

// sameOrigin checks Origin/Referer on cookie-authenticated writes, in
// addition to the CSRF token.
func (s *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		o = r.Header.Get("Referer")
	}
	if o == "" {
		return true // non-browser client; the CSRF token still applies
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	if s.Cfg.PublicURL != "" {
		pu, _ := url.Parse(s.Cfg.PublicURL)
		if pu != nil && strings.EqualFold(pu.Host, u.Host) && pu.Scheme == u.Scheme {
			return true
		}
		// With a public URL configured, a page served under any other DNS name (a rebinding attack's own name) is
		// not this server, even when its Origin matches the Host it sent.
		if !s.hostAllowed(r) {
			return false
		}
	}
	return strings.EqualFold(u.Host, r.Host)
}

// hostAllowed reports whether the request's Host is the configured public host, localhost or an IP literal. DNS
// rebinding needs a name the attacker controls, so these cannot be rebound to this server.
func (s *Server) hostAllowed(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if s.Cfg.PublicURL != "" {
		if pu, err := url.Parse(s.Cfg.PublicURL); err == nil && pu.Hostname() != "" && strings.EqualFold(pu.Hostname(), host) {
			return true
		}
	}
	return false
}

func unsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// authenticate resolves the caller from a bearer token or session cookie.
func (s *Server) authenticate(r *http.Request) (*principal, string) {
	ctx := r.Context()
	if h := r.Header.Get("Authorization"); h != "" {
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || (!strings.HasPrefix(tok, "nct_") && !strings.HasPrefix(tok, "nxn_")) {
			return nil, "invalid authorization header"
		}
		t, err := s.Store.TokenByHash(ctx, auth.HashToken(tok))
		if err != nil || t.Revoked || (t.ExpiresAt > 0 && t.ExpiresAt < store.Now()) {
			return nil, "invalid or expired token"
		}
		u, err := s.Store.TenantUser(ctx, t.TenantID, t.UserID)
		if err != nil || u.Disabled {
			return nil, "invalid or expired token"
		}
		_ = s.Store.TouchToken(ctx, t.ID)
		return &principal{User: u, TenantID: t.TenantID, Token: t}, ""
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		c, err = r.Cookie(LegacyCookieName)
	}
	if err != nil || c.Value == "" {
		return nil, "authentication required"
	}
	sess, err := s.Store.GetSession(ctx, auth.HashToken(c.Value))
	now := store.Now()
	if err != nil || sess.ExpiresAt < now || now-sess.CreatedAt > SessionAbsolute.Milliseconds() {
		return nil, "session expired"
	}
	u, err := s.Store.UserByID(ctx, sess.UserID)
	if err != nil || u.Disabled {
		return nil, "session expired"
	}
	if now-sess.LastSeen > 60_000 {
		_ = s.Store.TouchSession(ctx, sess.IDHash, now, min(now+SessionIdle.Milliseconds(), sess.CreatedAt+SessionAbsolute.Milliseconds()))
	}
	tenant, ok := s.sessionTenant(ctx, r, u, sess)
	if !ok {
		return nil, errTenantDenied
	}
	return &principal{User: u, TenantID: tenant, Session: sess}, ""
}

// guardOpt wraps a handler with authentication, MFA, CSRF and permission checks.
func (s *Server) guardOpt(perm auth.Permission, allowPendingMFA bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, why := s.authenticate(r)
		if p == nil {
			if why == errTenantDenied {
				// A tenant the caller may not enter answers like any other object of another tenant.
				fail(w, http.StatusNotFound, "not_found", errTenantDenied)
				return
			}
			fail(w, http.StatusUnauthorized, "unauthenticated", why)
			return
		}
		if p.Session != nil {
			if !p.Session.MFAOK && !allowPendingMFA {
				fail(w, http.StatusUnauthorized, "mfa_required", "multi-factor verification required")
				return
			}
			if unsafeMethod(r.Method) {
				if !auth.EqualHash(r.Header.Get("X-CSRF-Token"), p.Session.CSRF) || !s.sameOrigin(r) {
					fail(w, http.StatusForbidden, "csrf", "missing or invalid CSRF token")
					return
				}
			}
		}
		if perm != "" && !p.can(perm) {
			fail(w, http.StatusForbidden, "forbidden", "you do not have permission for this action")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	}
}

func (s *Server) audit(r *http.Request, action, target, outcome string) {
	p := getP(r)
	e := store.AuditEntry{Action: action, Target: target, IP: s.clientIP(r), Outcome: outcome}
	if p != nil {
		e.TenantID, e.UserID, e.Actor = p.TenantID, p.User.ID, p.actor()
	}
	_ = s.Store.Audit(context.WithoutCancel(r.Context()), e)
}

// ---------- routing ----------

// Handler returns the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	var h http.Handler = mux
	h = s.rateLimit(h)
	h = s.accessLog(h)
	h = s.recoverer(h)
	h = s.headers(h)
	return h
}

// route is one API endpoint. auth: "public" (no login), "" (login needed).
type route struct {
	Method, Path string
	Perm         auth.Permission
	PendingMFA   bool // reachable before the second factor is verified
	H            http.HandlerFunc
	Auth         string
}

func (s *Server) table() []route {
	return []route{
		{"GET", "/healthz", "", false, s.healthz, "public"},
		{"GET", "/readyz", "", false, s.readyz, "public"},
		{"GET", "/metrics", "", false, s.metrics, "metrics"},
		{"GET", "/api/v1/ha/status", "", false, s.haStatus, "ha"},
		{"GET", "/api/v1/ha/snapshot", "", false, s.haSnapshot, "ha"},
		{"POST", "/api/v1/inventory/discovery", auth.PermMonitorsWrite, false, s.discover, "session"},
		{"GET", "/api/v1/inventory", auth.PermRead, false, s.inventory, ""},
		{"GET", "/api/v1/inventory/scans", auth.PermMonitorsWrite, false, s.listScans, "session"},
		{"POST", "/api/v1/inventory/scans", auth.PermMonitorsWrite, false, s.startScan, "session"},
		{"GET", "/api/v1/inventory/scans/{id}", auth.PermMonitorsWrite, false, s.getScan, "session"},
		{"DELETE", "/api/v1/inventory/scans/{id}", auth.PermMonitorsWrite, false, s.cancelScan, "session"},
		{"GET", "/api/v1/inventory/scan-schedules", auth.PermMonitorsWrite, false, s.listScanSchedules, "session"},
		{"POST", "/api/v1/inventory/scan-schedules", auth.PermMonitorsWrite, false, s.createScanSchedule, "session"},
		{"PUT", "/api/v1/inventory/scan-schedules/{id}", auth.PermMonitorsWrite, false, s.updateScanSchedule, "session"},
		{"DELETE", "/api/v1/inventory/scan-schedules/{id}", auth.PermMonitorsWrite, false, s.deleteScanSchedule, "session"},
		{"GET", "/api/v1/topology", auth.PermRead, false, s.topology, ""},
		{"GET", "/api/v1/routing/watches", auth.PermRead, false, s.listWatches, ""},
		{"POST", "/api/v1/routing/watches", auth.PermAlertsWrite, false, s.addWatch, "session"},
		{"DELETE", "/api/v1/routing/watches/{id}", auth.PermAlertsWrite, false, s.removeWatch, "session"},
		{"GET", "/api/v1/routing/{kind}", auth.PermRead, false, s.routingLookup, ""},
		{"GET", "/api/v1/snmp/devices", auth.PermRead, false, s.snmpList, ""},
		{"GET", "/api/v1/device-events", auth.PermRead, false, s.deviceEvents, ""},
		{"GET", "/api/v1/devlog-rules", auth.PermRead, false, s.listDevlogRules, ""},
		{"POST", "/api/v1/devlog-rules", auth.PermAlertsWrite, false, s.createDevlogRule, ""},
		{"GET", "/api/v1/devlog-rules/{id}", auth.PermRead, false, s.getDevlogRule, ""},
		{"PUT", "/api/v1/devlog-rules/{id}", auth.PermAlertsWrite, false, s.updateDevlogRule, ""},
		{"DELETE", "/api/v1/devlog-rules/{id}", auth.PermAlertsWrite, false, s.deleteDevlogRule, ""},
		{"GET", "/api/v1/flows/exporters", auth.PermRead, false, s.flowExporters, ""},
		{"POST", "/api/v1/flows/exporters", auth.PermSNMPManage, false, s.createFlowExporter, "session"},
		{"PUT", "/api/v1/flows/exporters/{id}", auth.PermSNMPManage, false, s.updateFlowExporter, "session"},
		{"DELETE", "/api/v1/flows/exporters/{id}", auth.PermSNMPManage, false, s.deleteFlowExporter, "session"},
		{"GET", "/api/v1/flows/exporters/{id}/interfaces", auth.PermRead, false, s.flowInterfaces, ""},
		{"GET", "/api/v1/flows/top", auth.PermRead, false, s.flowTop, ""},
		{"GET", "/api/v1/flows/bandwidth", auth.PermRead, false, s.flowBandwidth, ""},
		{"GET", "/api/v1/config-backups", auth.PermRead, false, s.listConfigBackups, ""},
		{"POST", "/api/v1/config-backups", auth.PermSNMPManage, false, s.createConfigBackup, "session"},
		{"GET", "/api/v1/config-backups/{id}", auth.PermRead, false, s.getConfigBackup, ""},
		{"PUT", "/api/v1/config-backups/{id}", auth.PermSNMPManage, false, s.updateConfigBackup, "session"},
		{"POST", "/api/v1/config-backups/{id}/pull", auth.PermSNMPManage, false, s.pullConfigBackup, "session"},
		{"GET", "/api/v1/config-backups/{id}/versions/{ver}", auth.PermRead, false, s.getConfigBackupVersion, ""},
		{"GET", "/api/v1/config-backups/{id}/diff", auth.PermRead, false, s.diffConfigBackup, ""},
		{"DELETE", "/api/v1/config-backups/{id}", auth.PermSNMPManage, false, s.deleteConfigBackup, "session"},
		{"POST", "/api/v1/snmp/devices", auth.PermSNMPManage, false, s.snmpEnroll, "session"},
		{"GET", "/api/v1/snmp/devices/{id}", auth.PermRead, false, s.snmpDevice, ""},
		{"PUT", "/api/v1/snmp/devices/{id}/credential", auth.PermSNMPManage, false, s.snmpRotate, "session"},
		{"PUT", "/api/v1/snmp/devices/{id}/site", auth.PermSNMPManage, false, s.snmpSetSite, "session"},
		{"DELETE", "/api/v1/snmp/devices/{id}", auth.PermSNMPManage, false, s.snmpDelete, "session"},
		{"GET", "/api/v1/snmp/devices/{id}/interfaces/{index}/hourly", auth.PermRead, false, s.snmpHourly, ""},
		{"GET", "/api/v1/snmp/devices/{id}/interfaces/{index}/samples", auth.PermRead, false, s.snmpHistory, ""},
		{"GET", "/api/v1/snmp/devices/{id}/forecast", auth.PermRead, false, s.deviceForecast, ""},
		{"GET", "/api/v1/status/{key}", "", false, s.publicStatus, "public"},
		{"GET", "/api/v1/monitors/{id}/publication", auth.PermStatusPublish, false, s.publication, ""},
		{"PUT", "/api/v1/monitors/{id}/publication", auth.PermStatusPublish, false, s.publishStatus, ""},
		{"DELETE", "/api/v1/monitors/{id}/publication", auth.PermStatusPublish, false, s.unpublishStatus, ""},
		{"GET", "/api/v1/openapi.json", "", false, s.openapi, "public"},
		{"GET", "/api/v1/setup", "", false, s.setupStatus, "public"},
		{"POST", "/api/v1/setup", "", false, s.setup, "public"},
		{"POST", "/api/v1/auth/login", "", false, s.login, "public"},
		{"POST", "/api/v1/sso/discover", "", false, s.ssoDiscover, "public"},
		{"POST", "/api/v1/sso/ldap/login", "", false, s.ldapLogin, "public"},
		{"GET", "/api/v1/sso/continue.js", "", false, s.ssoContinueJS, "public"},
		{"GET", "/api/v1/sso/saml/{tenant}/metadata", "", false, s.samlMetadata, "public"},
		{"GET", "/api/v1/sso/saml/{tenant}/login", "", false, s.samlLogin, "public"},
		{"POST", "/api/v1/sso/saml/{tenant}/acs", "", false, s.samlACS, "public"},
		{"POST", "/api/v1/sso/saml/{tenant}/acs/complete", "", false, s.samlComplete, "public"},
		{"GET", "/api/v1/sso", auth.PermSSOManage, false, s.ssoGet, "session"},
		{"PUT", "/api/v1/sso", auth.PermSSOManage, false, s.ssoPut, "session"},
		{"DELETE", "/api/v1/sso", auth.PermSSOManage, false, s.ssoDelete, "session"},
		{"POST", "/api/v1/sso/ldap/test", auth.PermSSOManage, false, s.ssoLDAPTest, "session"},
		{"POST", "/api/v1/auth/mfa", "", true, s.mfaVerify, "session"},
		{"POST", "/api/v1/auth/logout", "", true, s.logout, "session"},
		{"GET", "/api/v1/auth/me", "", true, s.me, ""},
		{"POST", "/api/v1/auth/password", "", false, s.changePassword, "session"},
		{"POST", "/api/v1/auth/mfa/setup", "", false, s.mfaSetup, "session"},
		{"POST", "/api/v1/auth/mfa/enable", "", false, s.mfaEnable, "session"},
		{"POST", "/api/v1/auth/mfa/disable", "", false, s.mfaDisable, "session"},
		{"GET", "/api/v1/auth/sessions", "", false, s.listSessions, "session"},
		{"DELETE", "/api/v1/auth/sessions", "", false, s.revokeOtherSessions, "session"},
		{"GET", "/api/v1/overview", auth.PermRead, false, s.overview, ""},
		{"GET", "/api/v1/events", auth.PermRead, false, s.events, ""},
		{"GET", "/api/v1/system", auth.PermRead, false, s.system, ""},
		{"GET", "/api/v1/sites", auth.PermRead, false, s.listSites, ""},
		{"POST", "/api/v1/sites", auth.PermMonitorsWrite, false, s.createSite, ""},
		{"DELETE", "/api/v1/sites/{id}", auth.PermMonitorsWrite, false, s.deleteSite, ""},
		{"GET", "/api/v1/monitors", auth.PermRead, false, s.listMonitors, ""},
		{"POST", "/api/v1/monitors", auth.PermMonitorsWrite, false, s.createMonitor, ""},
		{"POST", "/api/v1/monitors/test", auth.PermMonitorsWrite, false, s.testMonitorSpec, ""},
		{"GET", "/api/v1/monitors/{id}", auth.PermRead, false, s.getMonitor, ""},
		{"PUT", "/api/v1/monitors/{id}", auth.PermMonitorsWrite, false, s.updateMonitor, ""},
		{"DELETE", "/api/v1/monitors/{id}", auth.PermMonitorsWrite, false, s.deleteMonitor, ""},
		{"GET", "/api/v1/monitors/{id}/samples", auth.PermRead, false, s.monitorSamples, ""},
		{"GET", "/api/v1/monitors/{id}/rollups", auth.PermRead, false, s.monitorRollups, ""},
		{"GET", "/api/v1/monitors/{id}/sla", auth.PermRead, false, s.monitorSLA, ""},
		{"GET", "/api/v1/mtr", auth.PermRead, false, s.listMTR, ""},
		{"POST", "/api/v1/mtr", auth.PermMonitorsWrite, false, s.createMTR, ""},
		{"GET", "/api/v1/mtr/{id}", auth.PermRead, false, s.getMTR, ""},
		{"DELETE", "/api/v1/mtr/{id}", auth.PermMonitorsWrite, false, s.deleteMTR, ""},
		{"GET", "/api/v1/mtr/{id}/history", auth.PermRead, false, s.mtrHistory, ""},
		{"GET", "/api/v1/mtr/{id}/changes", auth.PermRead, false, s.mtrChanges, ""},
		{"GET", "/api/v1/incidents", auth.PermRead, false, s.listIncidents, ""},
		{"GET", "/api/v1/incidents/{id}", auth.PermRead, false, s.getIncident, ""},
		{"POST", "/api/v1/incidents/{id}/ack", auth.PermIncidentsWrite, false, s.ackIncident, ""},
		{"POST", "/api/v1/incidents/{id}/assign", auth.PermIncidentsWrite, false, s.assignIncident, ""},
		{"POST", "/api/v1/incidents/{id}/note", auth.PermIncidentsWrite, false, s.noteIncident, ""},
		{"POST", "/api/v1/incidents/{id}/resolve", auth.PermIncidentsWrite, false, s.resolveIncident, ""},
		{"GET", "/api/v1/incidents/{id}/correlation", auth.PermRead, false, s.withAlerts(s.incidentCorrelation), ""},
		{"GET", "/api/v1/correlation/settings", auth.PermRead, false, s.withAlerts(s.getCorrelationSettings), ""},
		{"PUT", "/api/v1/correlation/settings", auth.PermAlertsWrite, false, s.withAlerts(s.putCorrelationSettings), ""},
		{"GET", "/api/v1/correlation/graph", auth.PermRead, false, s.withAlerts(s.correlationGraph), ""},
		{"GET", "/api/v1/rules", auth.PermRead, false, s.listRules, ""},
		{"POST", "/api/v1/rules", auth.PermAlertsWrite, false, s.createRule, ""},
		{"PUT", "/api/v1/rules/{id}", auth.PermAlertsWrite, false, s.updateRule, ""},
		{"DELETE", "/api/v1/rules/{id}", auth.PermAlertsWrite, false, s.deleteRule, ""},
		{"GET", "/api/v1/oncall/schedules", auth.PermRead, false, s.listOnCallSchedules, ""},
		{"POST", "/api/v1/oncall/schedules", auth.PermAlertsWrite, false, s.createOnCallSchedule, ""},
		{"GET", "/api/v1/oncall/schedules/{id}", auth.PermRead, false, s.getOnCallSchedule, ""},
		{"PUT", "/api/v1/oncall/schedules/{id}", auth.PermAlertsWrite, false, s.updateOnCallSchedule, ""},
		{"DELETE", "/api/v1/oncall/schedules/{id}", auth.PermAlertsWrite, false, s.deleteOnCallSchedule, ""},
		{"POST", "/api/v1/oncall/schedules/{id}/overrides", auth.PermAlertsWrite, false, s.createOnCallOverride, ""},
		{"DELETE", "/api/v1/oncall/overrides/{id}", auth.PermAlertsWrite, false, s.deleteOnCallOverride, ""},
		{"GET", "/api/v1/escalations", auth.PermRead, false, s.listEscalations, ""},
		{"POST", "/api/v1/escalations", auth.PermAlertsWrite, false, s.createEscalation, ""},
		{"GET", "/api/v1/escalations/{id}", auth.PermRead, false, s.getEscalation, ""},
		{"PUT", "/api/v1/escalations/{id}", auth.PermAlertsWrite, false, s.updateEscalation, ""},
		{"DELETE", "/api/v1/escalations/{id}", auth.PermAlertsWrite, false, s.deleteEscalation, ""},
		{"GET", "/api/v1/channels", auth.PermRead, false, s.listChannels, ""},
		{"POST", "/api/v1/channels", auth.PermAlertsWrite, false, s.createChannel, ""},
		{"PUT", "/api/v1/channels/{id}", auth.PermAlertsWrite, false, s.updateChannel, ""},
		{"DELETE", "/api/v1/channels/{id}", auth.PermAlertsWrite, false, s.deleteChannel, ""},
		{"POST", "/api/v1/channels/{id}/test", auth.PermAlertsWrite, false, s.testChannel, ""},
		{"GET", "/api/v1/deliveries", auth.PermRead, false, s.listDeliveries, ""},
		{"GET", "/api/v1/ticket-integrations", auth.PermRead, false, s.listTicketIntegrations, ""},
		{"POST", "/api/v1/ticket-integrations", auth.PermAlertsWrite, false, s.createTicketIntegration, "session"},
		{"GET", "/api/v1/ticket-integrations/{id}", auth.PermRead, false, s.getTicketIntegration, ""},
		{"PUT", "/api/v1/ticket-integrations/{id}", auth.PermAlertsWrite, false, s.updateTicketIntegration, "session"},
		{"DELETE", "/api/v1/ticket-integrations/{id}", auth.PermAlertsWrite, false, s.deleteTicketIntegration, "session"},
		{"POST", "/api/v1/ticket-integrations/{id}/test", auth.PermAlertsWrite, false, s.testTicketIntegration, "session"},
		{"GET", "/api/v1/ticket-deliveries", auth.PermRead, false, s.listTicketDeliveries, ""},
		{"GET", "/api/v1/incidents/{id}/tickets", auth.PermRead, false, s.incidentTickets, ""},
		{"POST", "/api/v1/incidents/{id}/tickets", auth.PermIncidentsWrite, false, s.requestIncidentTicket, ""},
		{"GET", "/api/v1/maintenance", auth.PermRead, false, s.listMaintenance, ""},
		{"POST", "/api/v1/maintenance", auth.PermAlertsWrite, false, s.createMaintenance, ""},
		{"DELETE", "/api/v1/maintenance/{id}", auth.PermAlertsWrite, false, s.deleteMaintenance, ""},
		{"GET", "/api/v1/users", auth.PermUsersManage, false, s.listUsers, ""},
		{"POST", "/api/v1/users", auth.PermUsersManage, false, s.createUser, ""},
		{"PUT", "/api/v1/users/{id}", auth.PermUsersManage, false, s.updateUser, ""},
		{"GET", "/api/v1/roles", auth.PermRead, false, s.roles, ""},
		{"GET", "/api/v1/tokens", auth.PermTokensManage, false, s.listTokens, ""},
		{"POST", "/api/v1/tokens", auth.PermTokensManage, false, s.createToken, ""},
		{"DELETE", "/api/v1/tokens/{id}", auth.PermTokensManage, false, s.revokeToken, ""},
		{"GET", "/api/v1/audit", auth.PermAuditRead, false, s.listAudit, ""},
		{"GET", "/api/v1/tenants", auth.PermTenantsManage, false, s.listTenants, ""},
		{"POST", "/api/v1/tenants", auth.PermTenantsManage, false, s.createTenant, ""},
		{"PUT", "/api/v1/tenants/{id}/targets", auth.PermTenantsManage, false, s.setTenantTargets, ""},
		{"PUT", "/api/v1/tenants/{id}/hierarchy", auth.PermTenantsManage, false, s.setTenantHierarchy, "session"},
		{"GET", "/api/v1/auth/tenants", "", false, s.switchableTenants, "session"},
		{"POST", "/api/v1/auth/tenant", "", false, s.switchTenant, "session"},
		{"GET", "/api/v1/msp/customers", auth.PermMSPRead, false, s.mspCustomers, "session"},
		{"POST", "/api/v1/msp/customers", auth.PermMSPManage, false, s.mspCreateCustomer, "session"},
		{"GET", "/api/v1/msp/overview", auth.PermMSPRead, false, s.mspOverview, "session"},
		{"GET", "/api/v1/reports/sla", auth.PermRead, false, s.slaReport, ""},
		{"GET", "/api/v1/reports/isp", auth.PermRead, false, s.ispReport, ""},
		{"GET", "/api/v1/reports/capacity", auth.PermRead, false, s.capacityReport, ""},
		{"GET", "/api/v1/capacity-rules", auth.PermRead, false, s.listCapacityRules, ""},
		{"POST", "/api/v1/capacity-rules", auth.PermAlertsWrite, false, s.createCapacityRule, ""},
		{"PUT", "/api/v1/capacity-rules/{id}", auth.PermAlertsWrite, false, s.updateCapacityRule, ""},
		{"DELETE", "/api/v1/capacity-rules/{id}", auth.PermAlertsWrite, false, s.deleteCapacityRule, ""},
		{"GET", "/api/v1/report-schedules", auth.PermRead, false, s.listReportSchedules, ""},
		{"POST", "/api/v1/report-schedules", auth.PermAlertsWrite, false, s.createReportSchedule, ""},
		{"GET", "/api/v1/report-schedules/{id}", auth.PermRead, false, s.getReportSchedule, ""},
		{"PUT", "/api/v1/report-schedules/{id}", auth.PermAlertsWrite, false, s.updateReportSchedule, ""},
		{"DELETE", "/api/v1/report-schedules/{id}", auth.PermAlertsWrite, false, s.deleteReportSchedule, ""},
		{"POST", "/api/v1/report-schedules/{id}/run", auth.PermAlertsWrite, false, s.runReportSchedule, ""},
		{"GET", "/api/v1/agents", auth.PermRead, false, s.listAgents, ""},
		{"POST", "/api/v1/agents", auth.PermTokensManage, false, s.createAgent, "session"},
		{"DELETE", "/api/v1/agents/{id}", auth.PermTokensManage, false, s.revokeAgent, "session"},
		{"POST", "/api/v1/agent/enroll", "", false, s.agentEnroll, "public"},
		{"GET", "/api/v1/agent/assignments", "", false, s.agentAssignments, "agent"},
		{"POST", "/api/v1/agent/results", "", false, s.agentResults, "agent"},
	}
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) routes(mux *http.ServeMux) {
	for _, rt := range s.table() {
		h := rt.H
		if rt.Auth == "agent" {
			h = s.agentGuard(rt.H)
		} else if rt.Auth != "public" && rt.Auth != "metrics" && rt.Auth != "ha" {
			if rt.Auth == "session" {
				h = func(w http.ResponseWriter, r *http.Request) {
					if getP(r).Session == nil {
						fail(w, http.StatusForbidden, "forbidden", "a browser session is required")
						return
					}
					rt.H(w, r)
				}
			}
			h = s.guardOpt(rt.Perm, rt.PendingMFA, h)
		}
		mux.HandleFunc(rt.Method+" "+rt.Path, h)
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { notFound(w) })
	mux.HandleFunc("/", s.static)
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if s.Static == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "NocTower API is running. The web UI was not built into this binary (run `make web`).\n")
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	if p == "" {
		p = "index.html"
	}
	if f, err := s.Static.Open(p); err == nil {
		st, _ := f.Stat()
		_ = f.Close()
		if st != nil && !st.IsDir() {
			if strings.HasPrefix(p, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, s.Static, p) // #nosec G703 -- embedded fs.FS; Open rejects ".." and absolute paths
			return
		}
	}
	// SPA fallback for client-side routes.
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFileFS(w, r, s.Static, "index.html")
}
