package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/version"
)

var emailRe = regexp.MustCompile(`^[^\s@<>"']{1,64}@[^\s@<>"']{1,190}\.[A-Za-z]{2,}$`)

func validEmail(e string) bool { return len(e) <= 254 && emailRe.MatchString(e) }

func cleanName(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len([]rune(s)) > max || strings.ContainsAny(s, "\x00\r\n") {
		return "", false
	}
	return s, true
}

func (s *Server) setupStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, map[string]any{"needed": n == 0, "demo": s.Cfg.Demo, "version": version.Version})
}

type setupReq struct {
	Organization string `json:"organization"`
	Name         string `json:"name"`
	Email        string `json:"email"`
	Password     string `json:"password"`
}

var setupLock = make(chan struct{}, 1)

// setup creates the first organisation and super admin. It works only while
// no user exists, so it cannot be used to take over an installed system.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if !s.loginIP.allow("setup:" + rateKey(s.clientIP(r))) {
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many attempts")
		return
	}
	if !s.sameOrigin(r) {
		fail(w, http.StatusForbidden, "csrf", "cross-origin request refused")
		return
	}
	// Setup needs no credentials, so a page reached under another DNS name (DNS rebinding) must not be able to run it.
	if !s.hostAllowed(r) {
		fail(w, http.StatusForbidden, "host_not_allowed", "open setup through the NOCTOWER_PUBLIC_URL host, localhost or the server's IP address")
		return
	}
	var req setupReq
	if !decode(w, r, &req) {
		return
	}
	org, ok1 := cleanName(req.Organization, 120)
	name, ok2 := cleanName(req.Name, 120)
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if !ok1 || !ok2 || !validEmail(req.Email) {
		bad(w, "organization, name and a valid email are required")
		return
	}
	if err := auth.PasswordPolicy(req.Password, req.Email); err != nil {
		bad(w, err.Error())
		return
	}
	setupLock <- struct{}{}
	defer func() { <-setupLock }()
	ctx := r.Context()
	if n, err := s.Store.CountUsers(ctx); err != nil || n > 0 {
		fail(w, http.StatusConflict, "already_set_up", "setup has already been completed")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		internal(w, s, err)
		return
	}
	t, err := s.Store.CreateTenant(ctx, org, slugify(org))
	if err != nil {
		storeErr(w, s, err)
		return
	}
	u := &store.User{TenantID: t.ID, Email: req.Email, Name: name, PasswordHash: hash, Role: store.RoleSuperAdmin}
	if err := s.Store.CreateUser(ctx, u); err != nil {
		storeErr(w, s, err)
		return
	}
	_ = s.Store.Audit(ctx, store.AuditEntry{TenantID: t.ID, UserID: u.ID, Actor: u.Email, Action: "setup.complete", Target: "tenant:" + strconv.FormatInt(t.ID, 10), IP: s.clientIP(r)})
	csrf, err := s.startSession(w, r, u, true)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 201, map[string]any{"csrf": csrf})
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	x := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if x == "" {
		x = "org"
	}
	if len(x) > 40 {
		x = x[:40]
	}
	return x + "-" + strings.ToLower(auth.RandomToken(3))
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User, mfaOK bool) (string, error) {
	raw := auth.RandomToken(32)
	csrf := auth.RandomToken(24)
	now := store.Now()
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	if err := s.Store.CreateSession(r.Context(), u, &store.Session{IDHash: auth.HashToken(raw), UserID: u.ID, CSRF: csrf, MFAOK: mfaOK,
		CreatedAt: now, ExpiresAt: now + SessionIdle.Milliseconds(), LastSeen: now, IP: s.clientIP(r), UserAgent: ua}); err != nil {
		return "", err
	}
	// Secure follows NOCTOWER_PUBLIC_URL (https => Secure) or NOCTOWER_COOKIE_SECURE.
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: raw, // #nosec G124 -- Secure is configuration-driven, see above
		Path: "/", HttpOnly: true, Secure: s.Cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode, MaxAge: int(SessionAbsolute / time.Second)})
	return csrf, nil
}

type loginReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

const loginFailed = "invalid email or password"

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.loginIP.allow("login:" + rateKey(ip)) {
		w.Header().Set("Retry-After", "300")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts; try again in a few minutes")
		return
	}
	if !s.sameOrigin(r) {
		fail(w, http.StatusForbidden, "csrf", "cross-origin request refused")
		return
	}
	var req loginReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	if len(req.Password) > 1024 {
		fail(w, http.StatusUnauthorized, "invalid_credentials", loginFailed)
		return
	}
	u, err := s.Store.UserByEmail(ctx, req.Email)
	if err != nil || u.Disabled {
		auth.VerifyDummy(req.Password) // equalise timing for unknown accounts
		tenant := int64(0)
		if err == nil {
			tenant = u.TenantID // a disabled account: its administrators see the attempt
		}
		s.auditAnon(ctx, tenant, req.Email, "auth.login", ip, "failed")
		fail(w, http.StatusUnauthorized, "invalid_credentials", loginFailed)
		return
	}
	if u.PasswordHash == "" {
		// Accounts created by single sign-on have no password. Refuse like an
		// unknown account, without counting a failure, so guessing can't lock
		// them out of their identity provider sign-in.
		auth.VerifyDummy(req.Password)
		s.auditAnon(ctx, u.TenantID, u.Email, "auth.login", ip, "failed")
		fail(w, http.StatusUnauthorized, "invalid_credentials", loginFailed)
		return
	}
	now := store.Now()
	if u.LockedUntil > now {
		auth.VerifyDummy(req.Password)
		s.auditAnon(ctx, u.TenantID, u.Email, "auth.login", ip, "locked")
		fail(w, http.StatusUnauthorized, "invalid_credentials", loginFailed)
		return
	}
	ok, err := auth.VerifyPassword(req.Password, u.PasswordHash)
	if err != nil || !ok {
		n, _ := s.Store.RecordLoginFailure(ctx, u.ID, 0)
		if n >= LockAfter {
			_ = s.Store.SetLock(ctx, u.ID, now+LockFor.Milliseconds())
			s.auditAnon(ctx, u.TenantID, u.Email, "auth.lockout", ip, "locked")
		}
		s.auditAnon(ctx, u.TenantID, u.Email, "auth.login", ip, "failed")
		fail(w, http.StatusUnauthorized, "invalid_credentials", loginFailed)
		return
	}
	// A tenant that requires single sign-on refuses password sign-in, except
	// for super admins (the break-glass accounts). This is checked only after
	// the password, so it reveals nothing about accounts to a guesser.
	if u.Role != store.RoleSuperAdmin {
		required, err := s.ssoRequiredFor(ctx, u)
		if err != nil {
			internal(w, s, err)
			return
		}
		if required {
			s.loginIP.refund("login:" + rateKey(ip))
			s.auditAnon(ctx, u.TenantID, u.Email, "auth.login", ip, "sso_required")
			fail(w, http.StatusForbidden, "sso_required", "your organization signs in with single sign-on")
			return
		}
	}
	csrf, err := s.startSession(w, r, u, !u.MFAEnabled)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusUnauthorized, "invalid_credentials", loginFailed)
		return
	}
	if err != nil {
		internal(w, s, err)
		return
	}
	// Only failed attempts count against the address budget: operators sharing one office or VPN address must not
	// lock each other out by signing in. With MFA the refund waits for the second factor.
	if !u.MFAEnabled {
		s.loginIP.refund("login:" + rateKey(ip))
	}
	outcome := "ok"
	if u.MFAEnabled {
		outcome = "mfa_pending"
	}
	s.auditAnon(ctx, u.TenantID, u.Email, "auth.login", ip, outcome)
	writeJSON(w, 200, map[string]any{"csrf": csrf, "mfa_required": u.MFAEnabled})
}

func (s *Server) auditAnon(ctx context.Context, tenantID int64, actor, action, ip, outcome string) {
	if len(actor) > 254 {
		actor = actor[:254]
	}
	_ = s.Store.Audit(context.WithoutCancel(ctx), store.AuditEntry{TenantID: tenantID, Actor: actor, Action: action, IP: ip, Outcome: outcome})
}

type codeReq struct {
	Code string `json:"code"`
}

// MFATries is how many second-factor attempts one session may make. Failed attempts also count toward the account
// lockout (LockAfter), together with failed passwords, so signing in again does not reset the budget.
const MFATries = 5

func (s *Server) mfaVerify(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Session == nil {
		bad(w, "MFA verification applies to browser sessions")
		return
	}
	if p.Session.MFAOK {
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	var req codeReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	now := store.Now()
	if p.User.LockedUntil > now {
		s.audit(r, "auth.mfa", "", "locked")
		fail(w, http.StatusUnauthorized, "unauthenticated", "too many attempts; sign in again")
		return
	}
	if err := s.Store.ReserveMFAAttempt(ctx, p.Session.IDHash, MFATries); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			internal(w, s, err)
			return
		}
		s.audit(r, "auth.mfa", "", "too_many_attempts")
		fail(w, http.StatusUnauthorized, "unauthenticated", "too many attempts; sign in again")
		return
	}
	if s.checkSecondFactor(ctx, p.User, req.Code) {
		if err := s.Store.MarkSessionMFA(ctx, p.Session.IDHash); err != nil {
			storeErr(w, s, err)
			return
		}
		_ = s.Store.ClearLoginFailures(ctx, p.User.ID, now)
		s.loginIP.refund("login:" + rateKey(s.clientIP(r)))
		s.audit(r, "auth.mfa", "", "ok")
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	if n, _ := s.Store.RecordLoginFailure(ctx, p.User.ID, 0); n >= LockAfter {
		_ = s.Store.SetLock(ctx, p.User.ID, now+LockFor.Milliseconds())
		s.audit(r, "auth.lockout", "", "locked")
	}
	s.audit(r, "auth.mfa", "", "failed")
	fail(w, http.StatusUnauthorized, "invalid_code", "invalid code")
}

// checkSecondFactor accepts a current TOTP code (once) or an unused recovery code.
func (s *Server) checkSecondFactor(ctx context.Context, u *store.User, code string) bool {
	code = strings.TrimSpace(code)
	if !u.MFAEnabled || code == "" || len(code) > 64 {
		return false
	}
	if len(code) == 6 && strings.Trim(code, "0123456789") == "" {
		secret, err := s.Box.Open(u.MFASecretEnc, mfaAAD(u.ID))
		if err != nil {
			return false
		}
		if step, ok := auth.VerifyTOTP(secret, code, time.Now()); ok {
			return s.Store.ClaimTOTPStep(ctx, u.ID, step) == nil
		}
		return false
	}
	h := auth.HashToken(auth.NormalizeRecoveryCode(code))
	codes, err := s.Store.RecoveryCodes(ctx, u.ID)
	if err != nil {
		return false
	}
	for id, stored := range codes {
		if auth.EqualHash(h, stored) {
			return s.Store.UseRecoveryCode(ctx, id) == nil
		}
	}
	return false
}

func mfaAAD(userID int64) string { return "mfa:" + strconv.FormatInt(userID, 10) }

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Session != nil {
		_ = s.Store.DeleteSession(r.Context(), p.Session.IDHash)
	}
	for _, name := range []string{CookieName, LegacyCookieName} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", // #nosec G124 -- clears the cookie; Secure is configuration-driven
			HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	}
	s.auditAccount(r, "auth.logout", "", "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Session != nil && !p.Session.MFAOK {
		writeJSON(w, 200, map[string]any{"mfa_pending": true, "csrf": p.Session.CSRF, "demo": s.Cfg.Demo})
		return
	}
	t, _ := s.Store.GetTenant(r.Context(), p.TenantID)
	perms := []auth.Permission{}
	for _, x := range auth.RolePermissions(p.User.Role) {
		if p.can(x) {
			perms = append(perms, x)
		}
	}
	out := map[string]any{"user": p.User, "tenant": t, "permissions": perms, "demo": s.Cfg.Demo, "version": version.Version,
		"mfa_pending": p.Session != nil && !p.Session.MFAOK, "home_tenant_id": p.User.TenantID, "switched": p.switched()}
	if p.Session != nil {
		out["csrf"] = p.Session.CSRF
	}
	// Where the account signs in, so the interface can hide the password
	// form from accounts that only sign in through single sign-on.
	src, _, err := s.Store.UserAuthSource(r.Context(), p.User.TenantID, p.User.ID)
	if err != nil || src == "" {
		src = "local"
	}
	out["auth_source"], out["password_login"] = src, p.User.PasswordHash != ""
	writeJSON(w, 200, out)
}

type passwordReq struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Token != nil {
		fail(w, http.StatusForbidden, "forbidden", "API tokens cannot change passwords")
		return
	}
	var req passwordReq
	if !decode(w, r, &req) {
		return
	}
	// An account created by single sign-on has no password to check, so nothing here is a guess: refuse it without
	// counting toward the lockout, which would also block its directory sign-in.
	if p.User.PasswordHash == "" {
		fail(w, http.StatusForbidden, "forbidden", "this account signs in with single sign-on and has no password")
		return
	}
	if !s.passwordAttempt(w, p) {
		return
	}
	if ok, _ := auth.VerifyPassword(req.Current, p.User.PasswordHash); !ok {
		s.passwordFailed(r, p)
		s.auditAccount(r, "auth.password_change", "", "failed")
		fail(w, http.StatusForbidden, "invalid_credentials", "current password is wrong")
		return
	}
	s.loginIP.refund(passwordKey(p))
	if err := auth.PasswordPolicy(req.New, p.User.Email); err != nil {
		bad(w, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		internal(w, s, err)
		return
	}
	ctx := r.Context()
	if err := s.Store.SetPassword(ctx, p.User, hash, p.Session.IDHash); err != nil {
		internal(w, s, err)
		return
	}
	s.auditAccount(r, "auth.password_change", "", "ok")
	w.WriteHeader(http.StatusNoContent)
}

func passwordKey(p *principal) string { return "pw:" + strconv.FormatInt(p.User.ID, 10) }

// passwordAttempt limits password re-checks by a signed-in user (password change, turning MFA off) the way sign-in
// is limited, so a stolen session cannot guess the password at full speed. A locked account is refused outright.
func (s *Server) passwordAttempt(w http.ResponseWriter, p *principal) bool {
	if !s.loginIP.allow(passwordKey(p)) || p.User.LockedUntil > store.Now() {
		w.Header().Set("Retry-After", "300")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; try again in a few minutes")
		return false
	}
	return true
}

// passwordFailed counts a wrong password from a signed-in user toward the account lockout.
func (s *Server) passwordFailed(r *http.Request, p *principal) {
	ctx := r.Context()
	if n, _ := s.Store.RecordLoginFailure(ctx, p.User.ID, 0); n >= LockAfter {
		_ = s.Store.SetLock(ctx, p.User.ID, store.Now()+LockFor.Milliseconds())
		s.auditAccount(r, "auth.lockout", "", "locked")
	}
}

func (s *Server) mfaSetup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Token != nil {
		fail(w, http.StatusForbidden, "forbidden", "API tokens cannot manage MFA")
		return
	}
	if p.User.MFAEnabled {
		fail(w, http.StatusConflict, "conflict", "MFA is already enabled")
		return
	}
	secret := auth.NewTOTPSecret()
	enc, err := s.Box.Seal(secret, mfaAAD(p.User.ID))
	if err != nil {
		internal(w, s, err)
		return
	}
	if err := s.Store.StageMFA(r.Context(), p.User, enc); err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, map[string]any{"secret": secret, "uri": auth.TOTPURI(secret, p.User.Email, "NocTower")})
}

func (s *Server) mfaEnable(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Token != nil || p.User.MFAEnabled || p.User.MFASecretEnc == "" {
		fail(w, http.StatusConflict, "conflict", "start MFA setup first")
		return
	}
	var req codeReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	secret, err := s.Box.Open(p.User.MFASecretEnc, mfaAAD(p.User.ID))
	if err != nil {
		internal(w, s, err)
		return
	}
	step, ok := auth.VerifyTOTP(secret, strings.TrimSpace(req.Code), time.Now())
	if !ok || s.Store.ClaimTOTPStep(ctx, p.User.ID, step) != nil {
		fail(w, http.StatusBadRequest, "invalid_code", "invalid code; check your authenticator's clock")
		return
	}
	codes := auth.NewRecoveryCodes(10)
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashToken(auth.NormalizeRecoveryCode(c))
	}
	if err := s.Store.SetMFA(ctx, p.User, true, hashes, p.Session.IDHash); err != nil {
		storeErr(w, s, err)
		return
	}
	s.auditAccount(r, "auth.mfa_enable", "", "ok")
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

type mfaDisableReq struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (s *Server) mfaDisable(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Token != nil || !p.User.MFAEnabled {
		fail(w, http.StatusConflict, "conflict", "MFA is not enabled")
		return
	}
	var req mfaDisableReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	if !s.passwordAttempt(w, p) {
		return
	}
	// An account created by directory (LDAP) sign-in has no local password;
	// for it the second factor alone confirms the change.
	passwordOK := p.User.PasswordHash == ""
	if !passwordOK {
		passwordOK, _ = auth.VerifyPassword(req.Password, p.User.PasswordHash)
	}
	if !passwordOK || !s.checkSecondFactor(ctx, p.User, req.Code) {
		s.passwordFailed(r, p)
		s.auditAccount(r, "auth.mfa_disable", "", "failed")
		fail(w, http.StatusForbidden, "invalid_credentials", "password or code is wrong")
		return
	}
	s.loginIP.refund(passwordKey(p))
	_ = s.Store.ClearLoginFailures(ctx, p.User.ID, store.Now())
	if err := s.Store.SetMFA(ctx, p.User, false, nil, p.Session.IDHash); err != nil {
		storeErr(w, s, err)
		return
	}
	s.auditAccount(r, "auth.mfa_disable", "", "ok")
	w.WriteHeader(http.StatusNoContent)
}

type sessionView struct {
	Current   bool   `json:"current"`
	Created   int64  `json:"created_at"`
	LastSeen  int64  `json:"last_seen"`
	ExpiresAt int64  `json:"expires_at"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	list, err := s.Store.ListUserSessions(r.Context(), p.User.ID)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := []sessionView{}
	for _, x := range list {
		out = append(out, sessionView{Current: p.Session != nil && x.IDHash == p.Session.IDHash, Created: x.CreatedAt, LastSeen: x.LastSeen, ExpiresAt: x.ExpiresAt, IP: x.IP, UserAgent: x.UserAgent})
	}
	writeJSON(w, 200, out)
}

func (s *Server) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	keep := ""
	if p.Session != nil {
		keep = p.Session.IDHash
	}
	if err := s.Store.DeleteUserSessions(r.Context(), p.User.ID, keep); err != nil {
		internal(w, s, err)
		return
	}
	s.auditAccount(r, "auth.sessions_revoke", "", "ok")
	w.WriteHeader(http.StatusNoContent)
}
