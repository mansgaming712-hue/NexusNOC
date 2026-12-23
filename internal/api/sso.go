package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/sso"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// Single sign-on (docs/sso.md). Each tenant may configure a SAML 2.0 identity
// provider and/or an LDAP directory. A verified identity is mapped to a local
// account by email inside the configuring tenant only, and gets the same
// session cookie as a password sign-in.

const (
	samlStateCookie = "noctower_saml"
	samlStateTTL    = 10 * time.Minute
	maxSSOField     = 1024
	maxSSOPEM       = 64 << 10
	maxSSODomains   = 20
	// ssoDenied is what users see, and what the tenant's audit log records,
	// for every refusal that would otherwise reveal accounts in other tenants.
	ssoDenied = "account_not_allowed"
)

func samlKeyAAD(tenantID int64) string { return "sso-saml-key:" + idStr(tenantID) }
func ldapAAD(tenantID int64) string    { return "sso-ldap:" + idStr(tenantID) }

const samlStateAAD = "sso-saml-state"

// ---------- configuration ----------

type ssoSAMLIn struct {
	Enabled        bool   `json:"enabled"`
	IdPMetadataXML string `json:"idp_metadata_xml,omitempty"`
	IdPEntityID    string `json:"idp_entity_id"`
	IdPSSOURL      string `json:"idp_sso_url"`
	IdPCerts       string `json:"idp_certs"`
	EmailAttr      string `json:"email_attr"`
	NameAttr       string `json:"name_attr"`
	GroupsAttr     string `json:"groups_attr"`
}

type ssoLDAPIn struct {
	Enabled        bool   `json:"enabled"`
	URL            string `json:"url"`
	StartTLS       bool   `json:"start_tls"`
	AllowPlaintext bool   `json:"allow_plaintext"`
	CACert         string `json:"ca_cert"`
	BindDN         string `json:"bind_dn"`
	BindPassword   string `json:"bind_password,omitempty"` // empty keeps the stored password
	BaseDN         string `json:"base_dn"`
	UserFilter     string `json:"user_filter"`
	EmailAttr      string `json:"email_attr"`
	NameAttr       string `json:"name_attr"`
	GroupAttr      string `json:"group_attr"`
}

type ssoConfigIn struct {
	SAML        ssoSAMLIn            `json:"saml"`
	LDAP        ssoLDAPIn            `json:"ldap"`
	GroupRoles  []store.SSOGroupRole `json:"group_roles"`
	DefaultRole string               `json:"default_role"`
	JIT         bool                 `json:"jit"`
	SSORequired bool                 `json:"sso_required"`
	Domains     *[]string            `json:"domains,omitempty"` // nil keeps the current domains
}

type ssoSAMLOut struct {
	Enabled     bool   `json:"enabled"`
	IdPEntityID string `json:"idp_entity_id"`
	IdPSSOURL   string `json:"idp_sso_url"`
	IdPCerts    string `json:"idp_certs"`
	EmailAttr   string `json:"email_attr"`
	NameAttr    string `json:"name_attr"`
	GroupsAttr  string `json:"groups_attr"`
	SPEntityID  string `json:"sp_entity_id"`
	SPACSURL    string `json:"sp_acs_url"`
	SPCert      string `json:"sp_cert"`
}

type ssoLDAPOut struct {
	Enabled                bool   `json:"enabled"`
	URL                    string `json:"url"`
	StartTLS               bool   `json:"start_tls"`
	AllowPlaintext         bool   `json:"allow_plaintext"`
	CACert                 string `json:"ca_cert"`
	BindDN                 string `json:"bind_dn"`
	BindPasswordConfigured bool   `json:"bind_password_configured"`
	BaseDN                 string `json:"base_dn"`
	UserFilter             string `json:"user_filter"`
	EmailAttr              string `json:"email_attr"`
	NameAttr               string `json:"name_attr"`
	GroupAttr              string `json:"group_attr"`
}

type ssoConfigOut struct {
	Configured  bool                 `json:"configured"`
	SAML        ssoSAMLOut           `json:"saml"`
	LDAP        ssoLDAPOut           `json:"ldap"`
	GroupRoles  []store.SSOGroupRole `json:"group_roles"`
	DefaultRole string               `json:"default_role"`
	JIT         bool                 `json:"jit"`
	SSORequired bool                 `json:"sso_required"`
	Domains     []string             `json:"domains"`
	MaxRole     string               `json:"max_role"`
	UpdatedAt   int64                `json:"updated_at"`
	// Server facts the screen needs.
	PublicURLConfigured  bool     `json:"public_url_configured"`
	LDAPPlaintextAllowed bool     `json:"ldap_plaintext_allowed"`
	CanEditDomains       bool     `json:"can_edit_domains"`
	AssignableRoles      []string `json:"assignable_roles"`
}

func (s *Server) ssoView(ctx context.Context, p *principal, c *store.SSOConfig, configured bool) ssoConfigOut {
	out := ssoConfigOut{
		Configured: configured,
		SAML: ssoSAMLOut{Enabled: c.SAMLEnabled, IdPEntityID: c.SAMLIdPEntityID, IdPSSOURL: c.SAMLIdPSSOURL, IdPCerts: c.SAMLIdPCerts,
			EmailAttr: c.SAMLEmailAttr, NameAttr: c.SAMLNameAttr, GroupsAttr: c.SAMLGroupsAttr, SPCert: c.SAMLSPCert},
		LDAP: ssoLDAPOut{Enabled: c.LDAPEnabled, URL: c.LDAPURL, StartTLS: c.LDAPStartTLS, AllowPlaintext: c.LDAPAllowPlaintext,
			CACert: c.LDAPCACert, BindDN: c.LDAPBindDN, BindPasswordConfigured: c.LDAPBindPassEnc != "", BaseDN: c.LDAPBaseDN,
			UserFilter: c.LDAPUserFilter, EmailAttr: c.LDAPEmailAttr, NameAttr: c.LDAPNameAttr, GroupAttr: c.LDAPGroupAttr},
		GroupRoles: c.GroupRoles, DefaultRole: c.DefaultRole, JIT: c.JIT, SSORequired: c.SSORequired, Domains: c.Domains,
		MaxRole: c.MaxRole, UpdatedAt: c.UpdatedAt,
		PublicURLConfigured: s.Cfg.PublicURL != "", LDAPPlaintextAllowed: s.Cfg.LDAPAllowPlaintext,
		CanEditDomains: p.can(auth.PermTenantsManage), AssignableRoles: []string{},
	}
	if out.GroupRoles == nil {
		out.GroupRoles = []store.SSOGroupRole{}
	}
	if out.Domains == nil {
		out.Domains = []string{}
	}
	if s.Cfg.PublicURL != "" {
		out.SAML.SPEntityID, out.SAML.SPACSURL = sso.SAMLPaths(s.Cfg.PublicURL, c.TenantID)
	}
	t, _ := s.Store.GetTenant(ctx, c.TenantID)
	for _, r := range store.Roles {
		if sso.CanGrant(p.User.Role, r) && ssoRoleFits(t, r) == "" {
			out.AssignableRoles = append(out.AssignableRoles, r)
		}
	}
	return out
}

// ssoRoleFits applies the tenant's own role rules to a role that sign-ins of
// tenant t receive, as for users created by hand: MSP roles only in an MSP
// tenant, never a super admin in a customer tenant (its MSP could enter it).
// It returns why the role does not fit, or "".
func ssoRoleFits(t *store.Tenant, role string) string {
	switch {
	case t == nil:
		return "unknown tenant"
	case store.IsMSPRole(role) && !t.MSP:
		return "MSP roles can only be given in a managed service provider tenant"
	case role == store.RoleSuperAdmin && t.ParentID != nil:
		return "a customer tenant cannot have super admins"
	}
	return ""
}

func (s *Server) ssoGet(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	c, err := s.Store.SSOConfig(r.Context(), p.TenantID)
	configured := err == nil
	if errors.Is(err, store.ErrNotFound) {
		c, err = &store.SSOConfig{TenantID: p.TenantID, JIT: true}, nil
	}
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, s.ssoView(r.Context(), p, c, configured))
}

// ssoText trims a configuration string and refuses control characters and oversized values.
func ssoText(v string, max int) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) > max || strings.ContainsAny(v, "\x00\r\n") {
		return "", false
	}
	return v, true
}

// ssoPEM accepts PEM text (newlines allowed) up to maxSSOPEM.
func ssoPEM(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if len(v) > maxSSOPEM || strings.ContainsRune(v, 0) {
		return "", false
	}
	if v != "" {
		v += "\n"
	}
	return v, true
}

func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeDomains(in []string) ([]string, bool) {
	out := []string{}
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
		if !validDomain(d) {
			return nil, false
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out, len(out) <= maxSSODomains
}

func (s *Server) ldapClient(tenantID int64) *sso.LDAPClient {
	c := &sso.LDAPClient{Timeout: 10 * time.Second, PlaintextAllowed: s.Cfg.LDAPAllowPlaintext}
	// Directory connections go through the tenant's destination policy (D-005), like notifications.
	if pol := s.policy(tenantID).ForNotify(); pol != nil {
		c.Control = pol.Control
	}
	return c
}

// ldapSettings turns an LDAP section into settings, using the stored service
// password when none is given. The stored password is only reused while the
// directory it was entered for is unchanged, so an administrator who doesn't
// know it can't point the server at another host to learn it.
func (s *Server) ldapSettings(in ssoLDAPIn, old *store.SSOConfig) (sso.LDAPSettings, string, error) {
	var bad error
	field := func(v string) string {
		t, ok := ssoText(v, maxSSOField)
		if !ok && bad == nil {
			bad = errors.New("LDAP fields must be single lines of at most 1024 characters")
		}
		return t
	}
	st := sso.LDAPSettings{URL: field(in.URL), StartTLS: in.StartTLS, AllowPlaintext: in.AllowPlaintext, BindDN: field(in.BindDN),
		BaseDN: field(in.BaseDN), UserFilter: field(in.UserFilter), EmailAttr: field(in.EmailAttr), NameAttr: field(in.NameAttr), GroupAttr: field(in.GroupAttr)}
	ca, ok := ssoPEM(in.CACert)
	if !ok {
		return st, "", errors.New("CA certificate is too large")
	}
	st.CACertPEM = ca
	if bad != nil {
		return st, "", bad
	}
	if len(in.BindPassword) > 1024 {
		return st, "", errors.New("service account password is too long")
	}
	st.BindPassword = in.BindPassword
	if st.URL == "" && st.BindDN == "" {
		// Clearing the directory settings drops the stored password too.
		return st, st.BindPassword, nil
	}
	if st.BindPassword == "" && old != nil && old.LDAPBindPassEnc != "" {
		same := old.LDAPURL == st.URL && old.LDAPBindDN == st.BindDN && old.LDAPStartTLS == st.StartTLS &&
			old.LDAPAllowPlaintext == st.AllowPlaintext && old.LDAPCACert == st.CACertPEM
		if !same {
			return st, "", errors.New("enter the service account password again when you change the directory URL, TLS settings or bind DN")
		}
		pw, err := s.Box.Open(old.LDAPBindPassEnc, ldapAAD(old.TenantID))
		if err != nil {
			return st, "", err
		}
		st.BindPassword = pw
	}
	return st, st.BindPassword, nil
}

func (s *Server) ssoPut(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	ctx := r.Context()
	var in ssoConfigIn
	if !decode(w, r, &in) {
		return
	}
	old, err := s.Store.SSOConfig(ctx, p.TenantID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internal(w, s, err)
		return
	}
	c := &store.SSOConfig{TenantID: p.TenantID}
	if old != nil {
		cp := *old
		c = &cp
	}
	target := "tenant:" + idStr(p.TenantID)
	tenant, err := s.Store.GetTenant(ctx, p.TenantID)
	if err != nil {
		storeErr(w, s, err)
		return
	}

	// Role mapping: nobody maps a role above their own, and every role must be
	// one this tenant may hold.
	if len(in.GroupRoles) > sso.MaxGroupRoles {
		bad(w, fmt.Sprintf("at most %d group mappings", sso.MaxGroupRoles))
		return
	}
	roles := make([]store.SSOGroupRole, 0, len(in.GroupRoles))
	for _, m := range in.GroupRoles {
		g, ok := cleanName(m.Group, sso.MaxGroupLen)
		if !ok || !store.ValidRole(m.Role) {
			bad(w, "each group mapping needs a group name and a valid role")
			return
		}
		if !sso.CanGrant(p.User.Role, m.Role) {
			s.audit(r, "sso.config_update", target+" map:"+m.Role, "denied")
			fail(w, http.StatusForbidden, "forbidden", "you cannot map a group to a role above your own")
			return
		}
		if why := ssoRoleFits(tenant, m.Role); why != "" {
			bad(w, why)
			return
		}
		roles = append(roles, store.SSOGroupRole{Group: g, Role: m.Role})
	}
	if in.DefaultRole != "" {
		if !store.ValidRole(in.DefaultRole) {
			bad(w, "default role is not valid")
			return
		}
		if !sso.CanGrant(p.User.Role, in.DefaultRole) {
			s.audit(r, "sso.config_update", target+" default:"+in.DefaultRole, "denied")
			fail(w, http.StatusForbidden, "forbidden", "you cannot set a default role above your own")
			return
		}
		if why := ssoRoleFits(tenant, in.DefaultRole); why != "" {
			bad(w, why)
			return
		}
		// MSP staff reach every customer, so nobody becomes MSP staff by
		// default: only an explicit group mapping grants an MSP role.
		if store.IsMSPRole(in.DefaultRole) {
			bad(w, "the default role cannot be an MSP role; map a directory group to it instead")
			return
		}
	}
	c.GroupRoles, c.DefaultRole, c.JIT, c.SSORequired = roles, in.DefaultRole, in.JIT, in.SSORequired

	// Email domains route other people's sign-ins, so only platform administrators set them.
	if in.Domains != nil {
		ds, ok := normalizeDomains(*in.Domains)
		if !ok {
			bad(w, fmt.Sprintf("domains must be up to %d valid domain names like example.com", maxSSODomains))
			return
		}
		if !slices.Equal(ds, c.Domains) && !p.can(auth.PermTenantsManage) {
			s.audit(r, "sso.config_update", target+" domains", "denied")
			fail(w, http.StatusForbidden, "forbidden", "only a super admin can change sign-in domains")
			return
		}
		c.Domains = ds
	}

	// SAML.
	sm := in.SAML
	if strings.TrimSpace(sm.IdPMetadataXML) != "" {
		md, err := sso.ParseIdPMetadata([]byte(sm.IdPMetadataXML))
		if err != nil {
			bad(w, "IdP metadata: "+err.Error())
			return
		}
		sm.IdPEntityID, sm.IdPSSOURL, sm.IdPCerts = md.EntityID, md.SSOURL, md.CertsPEM
	}
	var ok [5]bool
	c.SAMLIdPEntityID, ok[0] = ssoText(sm.IdPEntityID, maxSSOField)
	c.SAMLIdPSSOURL, ok[1] = ssoText(sm.IdPSSOURL, 2048)
	c.SAMLEmailAttr, ok[2] = ssoText(sm.EmailAttr, 256)
	c.SAMLNameAttr, ok[3] = ssoText(sm.NameAttr, 256)
	c.SAMLGroupsAttr, ok[4] = ssoText(sm.GroupsAttr, 256)
	certs, okc := ssoPEM(sm.IdPCerts)
	if !okc || slices.Contains(ok[:], false) {
		bad(w, "SAML fields must be single lines of reasonable length")
		return
	}
	c.SAMLIdPCerts = certs
	c.SAMLEnabled = sm.Enabled
	if c.SAMLSPKeyEnc == "" && (sm.Enabled || s.Cfg.PublicURL != "") {
		gen := s.spKeyGen
		if gen == nil {
			gen = sso.GenerateSPKeyPair
		}
		key, cert, err := gen("NocTower tenant " + idStr(p.TenantID))
		if err != nil {
			internal(w, s, err)
			return
		}
		if c.SAMLSPKeyEnc, err = s.Box.Seal(key, samlKeyAAD(p.TenantID)); err != nil {
			internal(w, s, err)
			return
		}
		c.SAMLSPCert = cert
	}
	if c.SAMLEnabled {
		if s.Cfg.PublicURL == "" {
			bad(w, "SAML needs NOCTOWER_PUBLIC_URL so the identity provider knows where to send users back")
			return
		}
		if _, err := s.samlProvider(ctx, c); err != nil {
			bad(w, "SAML: "+err.Error())
			return
		}
	}

	// LDAP.
	ls, pw, err := s.ldapSettings(in.LDAP, old)
	if err != nil {
		bad(w, err.Error())
		return
	}
	if in.LDAP.Enabled {
		if err := s.ldapClient(p.TenantID).ValidateLDAP(ls); err != nil {
			bad(w, "LDAP: "+err.Error())
			return
		}
	}
	c.LDAPEnabled, c.LDAPURL, c.LDAPStartTLS, c.LDAPAllowPlaintext, c.LDAPCACert = in.LDAP.Enabled, ls.URL, ls.StartTLS, ls.AllowPlaintext, ls.CACertPEM
	c.LDAPBindDN, c.LDAPBaseDN, c.LDAPUserFilter = ls.BindDN, ls.BaseDN, ls.UserFilter
	c.LDAPEmailAttr, c.LDAPNameAttr, c.LDAPGroupAttr = ls.EmailAttr, ls.NameAttr, ls.GroupAttr
	c.LDAPBindPassEnc = ""
	if pw != "" {
		if c.LDAPBindPassEnc, err = s.Box.Seal(pw, ldapAAD(p.TenantID)); err != nil {
			internal(w, s, err)
			return
		}
	}

	if c.SSORequired && !c.SAMLEnabled && !c.LDAPEnabled {
		bad(w, "enable SAML or LDAP before requiring single sign-on")
		return
	}
	c.MaxRole, c.UpdatedAt, c.UpdatedBy = p.User.Role, store.Now(), p.User.ID
	if err := s.Store.SaveSSOConfig(ctx, c); err != nil {
		if errors.Is(err, store.ErrDomainTaken) {
			fail(w, http.StatusConflict, "domain_taken", "a domain is already used by another organization")
			return
		}
		internal(w, s, err)
		return
	}
	s.audit(r, "sso.config_update", fmt.Sprintf("%s saml:%t ldap:%t required:%t jit:%t mappings:%d", target, c.SAMLEnabled, c.LDAPEnabled, c.SSORequired, c.JIT, len(c.GroupRoles)), "ok")
	saved, err := s.Store.SSOConfig(ctx, p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, s.ssoView(ctx, p, saved, true))
}

func (s *Server) ssoDelete(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	// Deleting drops the sign-in domains too, which only a super admin may change (they also limit what the IdP may
	// assert): otherwise a delete and a fresh save would lift the domain limit that PUT refuses to lift.
	c, err := s.Store.SSOConfig(r.Context(), p.TenantID)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if len(c.Domains) > 0 && !p.can(auth.PermTenantsManage) {
		s.audit(r, "sso.config_delete", "tenant:"+idStr(p.TenantID), "denied")
		fail(w, http.StatusForbidden, "forbidden", "only a super admin can remove a configuration with sign-in domains")
		return
	}
	if err := s.Store.DeleteSSOConfig(r.Context(), p.TenantID); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "sso.config_delete", "tenant:"+idStr(p.TenantID), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ssoLDAPTest(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if !s.ssoTestRate.allow(idStr(p.TenantID)) {
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many tests; try again in a minute")
		return
	}
	var in ssoLDAPIn
	if !decode(w, r, &in) {
		return
	}
	old, err := s.Store.SSOConfig(r.Context(), p.TenantID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internal(w, s, err)
		return
	}
	ls, _, err := s.ldapSettings(in, old)
	if err != nil {
		bad(w, err.Error())
		return
	}
	client := s.ldapClient(p.TenantID)
	if err := client.ValidateLDAP(ls); err != nil {
		bad(w, "LDAP: "+err.Error())
		return
	}
	if err := client.TestConnection(r.Context(), ls); err != nil {
		s.audit(r, "sso.ldap_test", "tenant:"+idStr(p.TenantID), "failed")
		fail(w, http.StatusBadGateway, "directory_unavailable", err.Error())
		return
	}
	s.audit(r, "sso.ldap_test", "tenant:"+idStr(p.TenantID), "ok")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- discovery ----------

func (s *Server) ssoDiscover(w http.ResponseWriter, r *http.Request) {
	if !s.ssoDiscoverRate.allow(rateKey(s.clientIP(r))) {
		w.Header().Set("Retry-After", "300")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; try again in a few minutes")
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	id := strings.ToLower(strings.TrimSpace(req.Identifier))
	if id == "" || len(id) > 254 {
		bad(w, "enter your work email or organization ID")
		return
	}
	var tenantID int64
	var err error
	if at := strings.LastIndexByte(id, '@'); at >= 0 || strings.Contains(id, ".") {
		tenantID, err = s.Store.SSOTenantByDomain(ctx, id[at+1:])
	} else {
		var t *store.Tenant
		if t, err = s.Store.TenantBySlug(ctx, id); err == nil {
			tenantID = t.ID
		}
	}
	var c *store.SSOConfig
	if err == nil {
		c, err = s.Store.SSOConfig(ctx, tenantID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internal(w, s, err)
		return
	}
	samlOK := c != nil && c.SAMLEnabled && s.Cfg.PublicURL != ""
	if c == nil || (!samlOK && !c.LDAPEnabled) {
		fail(w, http.StatusNotFound, "sso_not_configured", "single sign-on is not set up for this email or organization")
		return
	}
	out := map[string]any{"tenant_id": tenantID, "saml": samlOK, "ldap": c.LDAPEnabled}
	if samlOK {
		out["saml_login_url"] = "/api/v1/sso/saml/" + idStr(tenantID) + "/login"
	}
	writeJSON(w, 200, out)
}

// ---------- SAML ----------

type samlReplay struct {
	st       *store.Store
	tenantID int64
	ctx      context.Context
}

func (c samlReplay) Consume(id string, expiresAt time.Time) error {
	err := c.st.ConsumeSAMLAssertion(c.ctx, c.tenantID, id, expiresAt.UnixMilli())
	if errors.Is(err, store.ErrReplayed) {
		return sso.ErrReplayed
	}
	return err
}

func (s *Server) samlProvider(ctx context.Context, c *store.SSOConfig) (*sso.SAMLProvider, error) {
	key, err := s.Box.Open(c.SAMLSPKeyEnc, samlKeyAAD(c.TenantID))
	if err != nil {
		return nil, err
	}
	return sso.NewSAMLProvider(sso.SAMLSettings{IdPEntityID: c.SAMLIdPEntityID, IdPSSOURL: c.SAMLIdPSSOURL, IdPCertsPEM: c.SAMLIdPCerts,
		EmailAttr: c.SAMLEmailAttr, NameAttr: c.SAMLNameAttr, GroupsAttr: c.SAMLGroupsAttr},
		key, c.SAMLSPCert, s.Cfg.PublicURL, c.TenantID, samlReplay{st: s.Store, tenantID: c.TenantID, ctx: context.WithoutCancel(ctx)}, nil)
}

// samlConfig loads the configuration for a SAML endpoint's {tenant}.
func (s *Server) samlConfig(r *http.Request) (*store.SSOConfig, bool) {
	id, ok := pathID(r, "tenant")
	if !ok || s.Cfg.PublicURL == "" {
		return nil, false
	}
	c, err := s.Store.SSOConfig(r.Context(), id)
	if err != nil || c.SAMLSPKeyEnc == "" {
		return nil, false
	}
	return c, true
}

func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request) {
	c, ok := s.samlConfig(r)
	if !ok {
		notFound(w)
		return
	}
	key, err := s.Box.Open(c.SAMLSPKeyEnc, samlKeyAAD(c.TenantID))
	if err != nil {
		internal(w, s, err)
		return
	}
	md, err := sso.ServiceProviderMetadata(key, c.SAMLSPCert, s.Cfg.PublicURL, c.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(md)
}

// ssoFailRedirect sends the browser back to the sign-in page with a reason code.
func ssoFailRedirect(w http.ResponseWriter, r *http.Request, reason string) {
	http.Redirect(w, r, "/#/login?sso_error="+reason, http.StatusSeeOther)
}

func (s *Server) samlCookie(w http.ResponseWriter, tenantID int64, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: samlStateCookie, Value: value, // #nosec G124 -- Secure is configuration-driven, as for the session cookie
		Path: "/api/v1/sso/saml/" + idStr(tenantID), HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

// samlLogin starts a sign-in: it binds a new AuthnRequest ID to this browser
// with a sealed, short-lived cookie and sends the browser to the IdP.
func (s *Server) samlLogin(w http.ResponseWriter, r *http.Request) {
	c, ok := s.samlConfig(r)
	if !ok || !c.SAMLEnabled {
		ssoFailRedirect(w, r, "not_configured")
		return
	}
	sp, err := s.samlProvider(r.Context(), c)
	if err != nil {
		s.logger().Error("saml provider", "tenant", c.TenantID, "err", err)
		ssoFailRedirect(w, r, "not_configured")
		return
	}
	u, reqID, err := sp.AuthnRequest()
	if err != nil {
		internal(w, s, err)
		return
	}
	exp := time.Now().Add(samlStateTTL).UnixMilli()
	sealed, err := s.Box.Seal(idStr(c.TenantID)+"|"+reqID+"|"+strconv.FormatInt(exp, 10), samlStateAAD)
	if err != nil {
		internal(w, s, err)
		return
	}
	s.samlCookie(w, c.TenantID, base64.RawURLEncoding.EncodeToString([]byte(sealed)), int(samlStateTTL/time.Second))
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// samlState returns the request ID this browser is waiting on for tenantID.
func (s *Server) samlState(r *http.Request, tenantID int64) string {
	ck, err := r.Cookie(samlStateCookie)
	if err != nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(ck.Value)
	if err != nil {
		return ""
	}
	v, err := s.Box.Open(string(raw), samlStateAAD)
	if err != nil {
		return ""
	}
	parts := strings.Split(v, "|")
	if len(parts) != 3 || parts[0] != idStr(tenantID) {
		return ""
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().UnixMilli() > exp {
		return ""
	}
	return parts[1]
}

// The IdP posts the response cross-site, so the SameSite=Strict state cookie
// is not sent with it. This page re-posts the response from NocTower's own
// origin, where the cookie is sent, to /acs/complete. continue.js submits it;
// without JavaScript the user presses the button.
var samlBounce = template.Must(template.New("bounce").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Signing in - NocTower</title><script src="/api/v1/sso/continue.js" defer></script></head>
<body><form id="sso-form" method="post" action="{{.Action}}">
<input type="hidden" name="SAMLResponse" value="{{.Response}}">
<p>Signing you in...</p><noscript><button type="submit">Continue</button></noscript>
</form></body></html>`))

func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "tenant")
	if !ok {
		notFound(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, sso.MaxSAMLResponse+16<<10)
	if err := r.ParseForm(); err != nil {
		ssoFailRedirect(w, r, "malformed")
		return
	}
	resp := r.PostForm.Get("SAMLResponse")
	if resp == "" || len(resp) > sso.MaxSAMLResponse {
		ssoFailRedirect(w, r, "malformed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The re-post must carry this origin in its Origin header, which
	// /acs/complete checks. Under the site-wide "no-referrer" policy browsers
	// send "Origin: null" with a form POST, so this page uses "same-origin":
	// the real origin goes to NocTower itself and nothing goes elsewhere.
	w.Header().Set("Referrer-Policy", "same-origin")
	_ = samlBounce.Execute(w, map[string]string{"Action": "/api/v1/sso/saml/" + idStr(id) + "/acs/complete", "Response": resp})
}

func (s *Server) ssoContinueJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(`document.addEventListener("DOMContentLoaded",function(){var f=document.getElementById("sso-form");if(f){f.submit();}});` + "\n"))
}

func (s *Server) samlComplete(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := pathID(r, "tenant")
	if !ok {
		notFound(w)
		return
	}
	if !s.sameOrigin(r) {
		ssoFailRedirect(w, r, "cross_origin")
		return
	}
	ip := s.clientIP(r)
	if !s.loginIP.allow("login:" + rateKey(ip)) {
		ssoFailRedirect(w, r, "rate_limited")
		return
	}
	reqID := s.samlState(r, tenantID)
	s.samlCookie(w, tenantID, "", -1) // one response per started sign-in
	r.Body = http.MaxBytesReader(w, r.Body, sso.MaxSAMLResponse+16<<10)
	if err := r.ParseForm(); err != nil {
		ssoFailRedirect(w, r, "malformed")
		return
	}
	ctx := r.Context()
	c, ok := s.samlConfig(r)
	if !ok || !c.SAMLEnabled {
		ssoFailRedirect(w, r, "not_configured")
		return
	}
	sp, err := s.samlProvider(ctx, c)
	if err != nil {
		s.logger().Error("saml provider", "tenant", tenantID, "err", err)
		ssoFailRedirect(w, r, "not_configured")
		return
	}
	ident, err := sp.ParseResponse(r.PostForm.Get("SAMLResponse"), reqID)
	if err != nil {
		reason := "invalid"
		var se *sso.SAMLError
		if errors.As(err, &se) {
			reason = se.Reason
		}
		s.logger().Warn("saml response refused", "tenant", tenantID, "reason", reason, "err", errors.Unwrap(err))
		s.auditSSO(ctx, tenantID, 0, "", "sso.login", "saml reason:"+reason, ip, "failed")
		ssoFailRedirect(w, r, reason)
		return
	}
	u, reason := s.ssoSignIn(ctx, ip, c, ident, "saml")
	if u == nil {
		ssoFailRedirect(w, r, reason)
		return
	}
	// The IdP did the authentication, including any second factor it requires, so the local TOTP step is skipped.
	if _, err := s.startSession(w, r, u, true); err != nil {
		s.logger().Error("sso session", "err", err)
		s.auditSSO(ctx, tenantID, u.ID, u.Email, "sso.login", "saml reason:"+ssoDenied, ip, "failed")
		ssoFailRedirect(w, r, ssoDenied)
		return
	}
	s.loginIP.refund("login:" + rateKey(ip))
	s.auditSSO(ctx, tenantID, u.ID, u.Email, "sso.login", "saml", ip, "ok")
	http.Redirect(w, r, "/#/", http.StatusSeeOther)
}

// ---------- LDAP ----------

type ldapLoginReq struct {
	TenantID int64  `json:"tenant_id"`
	Username string `json:"username"`
	Password string `json:"password"`
}

const ldapLoginFailed = "invalid username or password"

func (s *Server) ldapLogin(w http.ResponseWriter, r *http.Request) {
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
	var req ldapLoginReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	userKey := idStr(req.TenantID) + ":" + strings.ToLower(req.Username)
	if len(userKey) > 300 || !s.ssoUserRate.allow(userKey) {
		w.Header().Set("Retry-After", "900")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts; try again in a few minutes")
		return
	}
	c, err := s.Store.SSOConfig(ctx, req.TenantID)
	if err != nil || !c.LDAPEnabled {
		fail(w, http.StatusUnauthorized, "invalid_credentials", ldapLoginFailed)
		return
	}
	settings, _, err := s.ldapSettings(ssoLDAPIn{URL: c.LDAPURL, StartTLS: c.LDAPStartTLS, AllowPlaintext: c.LDAPAllowPlaintext, CACert: c.LDAPCACert,
		BindDN: c.LDAPBindDN, BaseDN: c.LDAPBaseDN, UserFilter: c.LDAPUserFilter, EmailAttr: c.LDAPEmailAttr, NameAttr: c.LDAPNameAttr,
		GroupAttr: c.LDAPGroupAttr}, c)
	if err != nil {
		internal(w, s, err)
		return
	}
	ident, err := s.ldapClient(c.TenantID).Authenticate(ctx, settings, req.Username, req.Password)
	if err != nil {
		actor, _ := cleanName(req.Username, 120)
		if errors.Is(err, sso.ErrInvalidCredentials) {
			s.auditSSO(ctx, c.TenantID, 0, actor, "sso.login", "ldap reason:invalid_credentials", ip, "failed")
			fail(w, http.StatusUnauthorized, "invalid_credentials", ldapLoginFailed)
			return
		}
		s.logger().Warn("ldap sign-in", "tenant", c.TenantID, "err", err)
		s.auditSSO(ctx, c.TenantID, 0, actor, "sso.login", "ldap reason:directory_unavailable", ip, "failed")
		fail(w, http.StatusBadGateway, "directory_unavailable", "the directory could not be reached; try again later")
		return
	}
	u, reason := s.ssoSignIn(ctx, ip, c, ident, "ldap")
	if u == nil {
		fail(w, http.StatusForbidden, "sso_denied", "this directory account cannot sign in here ("+reason+")")
		return
	}
	// LDAP only checks a password, so a local second factor still applies.
	csrf, err := s.startSession(w, r, u, !u.MFAEnabled)
	if err != nil {
		s.logger().Error("sso session", "err", err)
		s.auditSSO(ctx, c.TenantID, u.ID, u.Email, "sso.login", "ldap reason:"+ssoDenied, ip, "failed")
		fail(w, http.StatusForbidden, "sso_denied", "this directory account cannot sign in here ("+ssoDenied+")")
		return
	}
	s.ssoUserRate.refund(userKey)
	outcome := "ok"
	if u.MFAEnabled {
		outcome = "mfa_pending"
	} else {
		s.loginIP.refund("login:" + rateKey(ip))
	}
	s.auditSSO(ctx, c.TenantID, u.ID, u.Email, "sso.login", "ldap", ip, outcome)
	writeJSON(w, 200, map[string]any{"csrf": csrf, "mfa_required": u.MFAEnabled})
}

// ---------- shared sign-in ----------

func (s *Server) auditSSO(ctx context.Context, tenantID, userID int64, actor, action, target, ip, outcome string) {
	if len(actor) > 254 {
		actor = actor[:254]
	}
	if len(target) > 300 {
		target = target[:300]
	}
	_ = s.Store.Audit(context.WithoutCancel(ctx), store.AuditEntry{TenantID: tenantID, UserID: userID, Actor: actor, Action: action, Target: target, IP: ip, Outcome: outcome})
}

func (s *Server) logger() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

func toSSOMappings(in []store.SSOGroupRole) []sso.GroupRole {
	out := make([]sso.GroupRole, len(in))
	for i, m := range in {
		out[i] = sso.GroupRole{Group: m.Group, Role: m.Role}
	}
	return out
}

// ssoSignIn maps a verified identity to an account of the configuring tenant,
// creating it (JIT) or updating its role from the group mapping. It returns
// nil and a reason code when the sign-in must be refused; refusals are audited.
//
// The identity provider is trusted only inside its own tenant and only up to
// the role of the administrator who configured it (c.MaxRole): it can never
// reach an account of another tenant, an account that outranks that
// administrator, or a local super admin (the break-glass accounts).
func (s *Server) ssoSignIn(ctx context.Context, ip string, c *store.SSOConfig, id *sso.Identity, source string) (*store.User, string) {
	deny := func(actor string, userID int64, reason, detail string) (*store.User, string) {
		if detail != "" {
			s.logger().Info("sso sign-in refused", "tenant", c.TenantID, "source", source, "reason", detail)
		}
		s.auditSSO(ctx, c.TenantID, userID, actor, "sso.login", source+" reason:"+reason, ip, "failed")
		return nil, reason
	}
	email := strings.ToLower(strings.TrimSpace(id.Email))
	if !validEmail(email) {
		return deny(id.Subject, 0, "no_email", "")
	}
	if len(c.Domains) > 0 && !slices.Contains(c.Domains, email[strings.LastIndexByte(email, '@')+1:]) {
		return deny(email, 0, "email_domain", "")
	}
	ceiling := auth.RoleRank(c.MaxRole)
	role, err := sso.ResolveRole(id.Groups, toSSOMappings(c.GroupRoles), c.DefaultRole)
	if err != nil {
		return deny(email, 0, "no_role", "")
	}
	if auth.RoleRank(role) > ceiling {
		return deny(email, 0, "no_role", "mapped role above the configuring administrator's")
	}
	// The tenant may have changed since the mapping was saved (no longer an
	// MSP, or moved under one): its role rules still hold.
	tenant, err := s.Store.GetTenant(ctx, c.TenantID)
	if err != nil {
		return deny(email, 0, ssoDenied, "tenant: "+err.Error())
	}
	if why := ssoRoleFits(tenant, role); why != "" {
		return deny(email, 0, "no_role", why)
	}
	subject := id.Subject
	if len(subject) > 1024 {
		subject = subject[:1024]
	}
	u, err := s.Store.UserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		if !c.JIT {
			return deny(email, 0, "no_account", "")
		}
		// An email domain claimed by another organization (sso_domains) is
		// that organization's: another tenant's identity provider must not
		// create accounts in it, which would take the addresses for good.
		owner, err := s.Store.SSOTenantByDomain(ctx, email[strings.LastIndexByte(email, '@')+1:])
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return deny(email, 0, ssoDenied, "domain lookup: "+err.Error())
		}
		if err == nil && owner != c.TenantID {
			return deny(email, 0, ssoDenied, "email domain belongs to another tenant")
		}
		name, ok := cleanName(id.Name, 120)
		if !ok {
			name = email[:strings.IndexByte(email, '@')]
		}
		nu := &store.User{TenantID: c.TenantID, Email: email, Name: name, Role: role}
		if err := s.Store.ProvisionSSOUser(ctx, nu, source, subject); err != nil {
			return deny(email, 0, ssoDenied, "provision: "+err.Error())
		}
		s.auditSSO(ctx, c.TenantID, nu.ID, email, "sso.provision", "user:"+idStr(nu.ID)+" role:"+role+" via:"+source, ip, "ok")
		u, err = s.Store.TenantUser(ctx, c.TenantID, nu.ID)
		if err != nil {
			return deny(email, nu.ID, ssoDenied, "reload: "+err.Error())
		}
		return u, ""
	}
	if err != nil {
		return deny(email, 0, ssoDenied, "lookup: "+err.Error())
	}
	// The same reason for every refusal below, so the tenant's administrators
	// can't use their IdP to learn about accounts elsewhere.
	if u.TenantID != c.TenantID {
		return deny(email, 0, ssoDenied, "account belongs to another tenant")
	}
	if u.Disabled {
		return deny(email, u.ID, ssoDenied, "account disabled")
	}
	// A lockout guards the local password and second factor. LDAP sign-in
	// can lead to the local second factor, so it respects the lockout; a
	// SAML sign-in uses neither, so it lifts it, but only once every check
	// below has passed: a refused sign-in must not reset the lockout.
	locked := u.LockedUntil > store.Now()
	if locked && source != "saml" {
		return deny(email, u.ID, ssoDenied, "account locked")
	}
	if auth.RoleRank(u.Role) > ceiling {
		return deny(email, u.ID, ssoDenied, "account outranks the configuring administrator")
	}
	src, oldSubject, err := s.Store.UserAuthSource(ctx, c.TenantID, u.ID)
	if err != nil {
		return deny(email, u.ID, ssoDenied, "auth source: "+err.Error())
	}
	if u.Role == store.RoleSuperAdmin && src == "local" {
		return deny(email, u.ID, ssoDenied, "local super admin accounts sign in with their password")
	}
	if locked {
		if err := s.Store.ClearLoginFailures(ctx, u.ID, store.Now()); err != nil {
			return deny(email, u.ID, ssoDenied, "unlock: "+err.Error())
		}
	}
	if err := s.Store.LinkSSOUser(ctx, c.TenantID, u.ID, source, subject, role); err != nil {
		return deny(email, u.ID, ssoDenied, "link: "+err.Error())
	}
	if src != source || oldSubject != subject {
		s.auditSSO(ctx, c.TenantID, u.ID, email, "sso.link", "user:"+idStr(u.ID)+" from:"+src+" to:"+source, ip, "ok")
	}
	if role != u.Role {
		s.auditSSO(ctx, c.TenantID, u.ID, email, "sso.role_change", "user:"+idStr(u.ID)+" role:"+u.Role+"->"+role, ip, "ok")
	}
	u, err = s.Store.TenantUser(ctx, c.TenantID, u.ID)
	if err != nil {
		return deny(email, 0, ssoDenied, "reload: "+err.Error())
	}
	return u, ""
}
