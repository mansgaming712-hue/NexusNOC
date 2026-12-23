package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// Managed service provider (MSP) layer.
//
// A tenant can be an MSP with customer (child) tenants. Its msp_admin and
// msp_operator users may act inside those customers, and only those, by
// switching tenant: per request with the X-NocTower-Tenant header, or for the
// whole browser session with POST /api/v1/auth/tenant. Switching needs a
// session whose user has two-factor authentication turned on and verified.
// Super admins keep their existing switch into any tenant.

// TenantHeader selects the tenant a single request acts in.
const (
	TenantHeader       = "X-NocTower-Tenant"
	LegacyTenantHeader = "X-NexusNOC-Tenant"
)

// errTenantDenied is authenticate's reason when the requested tenant is not one the caller may enter.
const errTenantDenied = "tenant not found"

// MaxOverviewIncidents bounds the incident list of the cross-customer overview.
const MaxOverviewIncidents = 100

func (p *principal) switched() bool { return p.User != nil && p.TenantID != p.User.TenantID }

// canSwitch reports whether a role may ever act outside its own tenant.
func canSwitch(role string) bool { return role == store.RoleSuperAdmin || auth.IsMSPRole(role) }

// canEnter reports whether u's session may act in tenant id: its own tenant always; any tenant for a super admin
// with a verified session; for MSP staff with two-factor on and verified, only a customer of their own MSP tenant.
func (s *Server) canEnter(ctx context.Context, u *store.User, sess *store.Session, id int64) bool {
	if id == u.TenantID {
		return true
	}
	if sess == nil || !sess.MFAOK || id <= 0 {
		return false
	}
	switch {
	case u.Role == store.RoleSuperAdmin:
		_, err := s.Store.GetTenant(ctx, id)
		return err == nil
	case auth.IsMSPRole(u.Role) && u.MFAEnabled:
		_, err := s.Store.ChildTenant(ctx, u.TenantID, id)
		return err == nil
	}
	return false
}

// sessionTenant picks the tenant a browser session acts in. The header wins over the session's saved switch. A
// header naming a tenant the caller may not enter refuses the request (ok=false) instead of silently acting in the
// caller's own tenant; a header from a role that can never switch is ignored, as before. A saved switch that no
// longer holds (the customer moved, MFA turned off) falls back to the user's own tenant and is cleared.
func (s *Server) sessionTenant(ctx context.Context, r *http.Request, u *store.User, sess *store.Session) (int64, bool) {
	home := u.TenantID
	if !sess.MFAOK || !canSwitch(u.Role) {
		return home, true
	}
	v := r.Header.Get(TenantHeader)
	if v == "" {
		v = r.Header.Get(LegacyTenantHeader)
	}
	if v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || !s.canEnter(ctx, u, sess, id) {
			return 0, false
		}
		return id, true
	}
	if sess.ActiveTenant > 0 && sess.ActiveTenant != home {
		if s.canEnter(ctx, u, sess, sess.ActiveTenant) {
			return sess.ActiveTenant, true
		}
		_ = s.Store.SetSessionTenant(ctx, sess.IDHash, u.ID, 0)
	}
	return home, true
}

type tenantChoice struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	MSP      bool   `json:"msp"`
	ParentID *int64 `json:"parent_tenant_id"`
	Home     bool   `json:"home"`
	Current  bool   `json:"current"`
}

func choice(t store.Tenant, p *principal) tenantChoice {
	return tenantChoice{ID: t.ID, Name: t.Name, MSP: t.MSP, ParentID: t.ParentID, Home: t.ID == p.User.TenantID, Current: t.ID == p.TenantID}
}

// switchableTenants lists the tenants this session may switch to: its own first, then every tenant for a super
// admin, or the MSP's customers for MSP staff.
func (s *Server) switchableTenants(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	ctx := r.Context()
	home, err := s.Store.GetTenant(ctx, p.User.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := []tenantChoice{choice(*home, p)}
	var others []store.Tenant
	switch {
	case p.User.Role == store.RoleSuperAdmin:
		others, err = s.Store.ListTenants(ctx)
	case auth.IsMSPRole(p.User.Role) && p.User.MFAEnabled:
		others, err = s.Store.ChildTenants(ctx, home.ID)
	}
	if err != nil {
		internal(w, s, err)
		return
	}
	for _, t := range others {
		if t.ID != home.ID {
			out = append(out, choice(t, p))
		}
	}
	writeJSON(w, 200, map[string]any{"tenants": out, "current": p.TenantID, "home": home.ID,
		"mfa_required": auth.IsMSPRole(p.User.Role) && !p.User.MFAEnabled})
}

// switchTenant saves the tenant this browser session works in. 0 or the user's own tenant switches back.
func (s *Server) switchTenant(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req struct {
		TenantID int64 `json:"tenant_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	target := req.TenantID
	if target == 0 {
		target = p.User.TenantID
	}
	if auth.IsMSPRole(p.User.Role) && !p.User.MFAEnabled && target != p.User.TenantID {
		fail(w, http.StatusForbidden, "mfa_enrollment_required", "turn on two-factor authentication to work in customer tenants")
		return
	}
	if !s.canEnter(ctx, p.User, p.Session, target) {
		s.auditIn(r, p.User.TenantID, "tenant.switch", "tenant:"+idStr(req.TenantID), "denied")
		notFound(w)
		return
	}
	saved := target
	if target == p.User.TenantID {
		saved = 0
	}
	if err := s.Store.SetSessionTenant(ctx, p.Session.IDHash, p.User.ID, saved); err != nil {
		storeErr(w, s, err)
		return
	}
	t, err := s.Store.GetTenant(ctx, target)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	// Both sides see the switch: the user's own tenant and the tenant entered.
	s.auditIn(r, p.User.TenantID, "tenant.switch", "tenant:"+idStr(target), "ok")
	if target != p.User.TenantID {
		s.auditIn(r, target, "tenant.enter", "user:"+idStr(p.User.ID), "ok")
	}
	writeJSON(w, 200, map[string]any{"tenant": t, "switched": target != p.User.TenantID})
}

// auditIn writes an audit entry into a named tenant's log for the current caller.
func (s *Server) auditIn(r *http.Request, tenantID int64, action, target, outcome string) {
	p := getP(r)
	e := store.AuditEntry{TenantID: tenantID, Action: action, Target: target, IP: s.clientIP(r), Outcome: outcome}
	if p != nil {
		e.UserID, e.Actor = p.User.ID, p.actor()
	}
	_ = s.Store.Audit(context.WithoutCancel(r.Context()), e)
}

// auditAccount records a change to the caller's own account (password, second factor, sessions, sign-out) in the
// user's own tenant, not in the tenant a switched session happens to work in: it is about the person, and the
// customer must not see an MSP user's account events.
func (s *Server) auditAccount(r *http.Request, action, target, outcome string) {
	p := getP(r)
	if p == nil || p.User == nil {
		s.audit(r, action, target, outcome)
		return
	}
	s.auditIn(r, p.User.TenantID, action, target, outcome)
}

// auditPlatform records a platform change (a tenant created, its scope or place in the hierarchy changed) in the
// super admin's own tenant. It is about other tenants, so it must not land in a tenant the admin is switched into,
// whose own admins (and MSP staff) read its audit log.
func (s *Server) auditPlatform(r *http.Request, action, target, outcome string) {
	s.auditAccount(r, action, target, outcome)
}

// ssoRequiredFor reports whether u's tenant requires single sign-on for u. An account that outranks the
// administrator who saved the configuration (an MSP admin, under a requirement set by the MSP tenant's tenant admin)
// can never be signed in by that identity provider, so the requirement does not take its password away: a lower
// role must not be able to lock a higher one out.
func (s *Server) ssoRequiredFor(ctx context.Context, u *store.User) (bool, error) {
	required, err := s.Store.SSORequired(ctx, u.TenantID)
	if err != nil || !required {
		return false, err
	}
	c, err := s.Store.SSOConfig(ctx, u.TenantID)
	if err != nil {
		return false, err
	}
	ceiling := auth.RoleRank(c.MaxRole)
	return ceiling == 0 || auth.RoleRank(u.Role) <= ceiling, nil
}

// mspProvider returns the MSP tenant the caller acts for: the tenant it is working in, which must be a top-level
// MSP. MSP staff also need two-factor authentication turned on.
func (s *Server) mspProvider(w http.ResponseWriter, r *http.Request) (*store.Tenant, bool) {
	p := getP(r)
	if auth.IsMSPRole(p.User.Role) && !p.User.MFAEnabled {
		fail(w, http.StatusForbidden, "mfa_enrollment_required", "turn on two-factor authentication to manage customer tenants")
		return nil, false
	}
	t, err := s.Store.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		storeErr(w, s, err)
		return nil, false
	}
	if !t.MSP || t.ParentID != nil {
		fail(w, http.StatusNotFound, "not_msp", "this tenant is not a managed service provider")
		return nil, false
	}
	return t, true
}

type customerView struct {
	store.Tenant
	Rollup store.TenantRollup `json:"rollup"`
}

// customers lists the MSP's customer tenants with roll-up counts.
func (s *Server) mspCustomers(w http.ResponseWriter, r *http.Request) {
	msp, ok := s.mspProvider(w, r)
	if !ok {
		return
	}
	list, roll, err := s.customerRollups(r.Context(), msp.ID)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := make([]customerView, 0, len(list))
	for _, t := range list {
		out = append(out, customerView{Tenant: t, Rollup: *roll[t.ID]})
	}
	writeJSON(w, 200, out)
}

func (s *Server) customerRollups(ctx context.Context, mspID int64) ([]store.Tenant, map[int64]*store.TenantRollup, error) {
	list, err := s.Store.ChildTenants(ctx, mspID)
	if err != nil {
		return nil, nil, err
	}
	roll, err := s.Store.ChildRollups(ctx, mspID)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range list {
		x := roll[t.ID]
		if x == nil {
			x = &store.TenantRollup{}
			roll[t.ID] = x
		}
		if s.Sched == nil {
			continue
		}
		for _, l := range s.Sched.LiveFor(t.ID) {
			switch l.Status {
			case "up":
				x.Monitors.Up++
			case "down":
				x.Monitors.Down++
			case "degraded":
				x.Monitors.Degraded++
			default:
				x.Monitors.Pending++
			}
		}
	}
	return list, roll, nil
}

// mspCreateCustomer creates a customer tenant under the caller's MSP. The customer starts with the MSP's target
// scope; a super admin can change it afterwards.
func (s *Server) mspCreateCustomer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required (at most 120 characters, one line)")
		return
	}
	msp, ok := s.mspProvider(w, r)
	if !ok {
		return
	}
	t, err := s.Store.CreateChildTenant(r.Context(), msp.ID, name, slugify(name))
	if !s.childCreated(w, r, t, err) {
		return
	}
	s.audit(r, "msp.customer.create", "tenant:"+idStr(t.ID), "ok")
	s.auditIn(r, t.ID, "tenant.create", "tenant:"+idStr(t.ID)+" parent:"+idStr(msp.ID), "ok")
	writeJSON(w, 201, t)
}

// childCreated finishes creating a customer tenant: maps errors and loads its scope into the policy registry.
func (s *Server) childCreated(w http.ResponseWriter, r *http.Request, t *store.Tenant, err error) bool {
	switch {
	case errors.Is(err, store.ErrNotMSP):
		bad(w, "the parent tenant is not a managed service provider")
		return false
	case errors.Is(err, store.ErrChildLimit):
		fail(w, http.StatusConflict, "quota", "customer tenant limit reached ("+strconv.Itoa(store.MaxChildTenants)+")")
		return false
	case err != nil:
		storeErr(w, s, err)
		return false
	}
	if s.Scopes != nil {
		if err := s.Scopes.Set(t.ID, t.TargetAllow); err != nil {
			internal(w, s, err)
			return false
		}
	}
	return true
}

type overviewIncident struct {
	store.Incident
	TenantName string `json:"tenant_name"`
}

// mspOverview aggregates the MSP's customers: totals and the newest unresolved incidents across them. It reads only
// the caller MSP's children.
func (s *Server) mspOverview(w http.ResponseWriter, r *http.Request) {
	msp, ok := s.mspProvider(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	list, roll, err := s.customerRollups(ctx, msp.ID)
	if err != nil {
		internal(w, s, err)
		return
	}
	names := make(map[int64]string, len(list))
	var total store.TenantRollup
	attention := []map[string]any{}
	for _, t := range list {
		names[t.ID] = t.Name
		x := roll[t.ID]
		total.Monitors.Total += x.Monitors.Total
		total.Monitors.Paused += x.Monitors.Paused
		total.Monitors.Up += x.Monitors.Up
		total.Monitors.Down += x.Monitors.Down
		total.Monitors.Degraded += x.Monitors.Degraded
		total.Monitors.Pending += x.Monitors.Pending
		total.Devices.Total += x.Devices.Total
		total.Devices.Available += x.Devices.Available
		total.Devices.Failed += x.Devices.Failed
		total.Devices.Pending += x.Devices.Pending
		total.Incidents.Open += x.Incidents.Open
		total.Incidents.Acknowledged += x.Incidents.Acknowledged
		total.Incidents.Critical += x.Incidents.Critical
		total.Agents += x.Agents
		if x.Monitors.Down > 0 || x.Devices.Failed > 0 || x.Incidents.Open > 0 {
			attention = append(attention, map[string]any{"tenant_id": t.ID, "name": t.Name, "monitors_down": x.Monitors.Down,
				"devices_failed": x.Devices.Failed, "incidents_open": x.Incidents.Open, "incidents_critical": x.Incidents.Critical})
		}
	}
	sort.SliceStable(attention, func(i, j int) bool {
		a, b := attention[i], attention[j]
		if a["incidents_critical"].(int) != b["incidents_critical"].(int) {
			return a["incidents_critical"].(int) > b["incidents_critical"].(int)
		}
		return a["monitors_down"].(int)+a["devices_failed"].(int) > b["monitors_down"].(int)+b["devices_failed"].(int)
	})
	inc, err := s.Store.ChildIncidents(ctx, msp.ID, int(queryInt(r, "limit", 50, 1, MaxOverviewIncidents)))
	if err != nil {
		internal(w, s, err)
		return
	}
	incidents := make([]overviewIncident, 0, len(inc))
	for _, x := range inc {
		if n, ok := names[x.TenantID]; ok { // only customers listed above
			incidents = append(incidents, overviewIncident{Incident: x, TenantName: n})
		}
	}
	writeJSON(w, 200, map[string]any{"msp": map[string]any{"id": msp.ID, "name": msp.Name}, "customers": len(list),
		"totals": total, "attention": attention, "incidents": incidents})
}

// setTenantHierarchy lets a super admin mark a tenant as an MSP or place it under one.
func (s *Server) setTenantHierarchy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	var req struct {
		MSP      bool   `json:"msp"`
		ParentID *int64 `json:"parent_tenant_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	cur, err := s.Store.GetTenant(ctx, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if req.ParentID != nil {
		switch {
		case req.MSP:
			bad(w, "an MSP cannot have a parent tenant")
			return
		case *req.ParentID == id:
			bad(w, "a tenant cannot be its own parent")
			return
		}
		parent, err := s.Store.GetTenant(ctx, *req.ParentID)
		if err != nil || !parent.MSP || parent.ParentID != nil {
			bad(w, "the parent tenant must be a managed service provider")
			return
		}
		if n, err := s.Store.CountTenantUsers(ctx, id, store.RoleSuperAdmin); err != nil || n > 0 {
			fail(w, http.StatusConflict, "conflict", "a tenant with super admins cannot become a customer tenant")
			return
		}
	}
	if cur.MSP && !req.MSP {
		kids, err := s.Store.ChildTenants(ctx, id)
		if err != nil {
			internal(w, s, err)
			return
		}
		staff, err := s.Store.CountTenantUsers(ctx, id, store.RoleMSPAdmin, store.RoleMSPOperator)
		if err != nil {
			internal(w, s, err)
			return
		}
		if len(kids) > 0 || staff > 0 {
			fail(w, http.StatusConflict, "conflict", "move its customers and change its MSP users' roles first")
			return
		}
	}
	if req.MSP && !cur.MSP {
		if n, err := s.Store.ChildTenants(ctx, id); err == nil && len(n) > 0 {
			fail(w, http.StatusConflict, "conflict", "tenant already has customers")
			return
		}
	}
	if err := s.Store.SetTenantHierarchy(ctx, id, req.MSP, req.ParentID); err != nil {
		if errors.Is(err, store.ErrHierarchy) {
			fail(w, http.StatusConflict, "conflict", "this change would break the MSP hierarchy")
			return
		}
		if errors.Is(err, store.ErrChildLimit) {
			fail(w, http.StatusConflict, "quota", "customer tenant limit reached ("+strconv.Itoa(store.MaxChildTenants)+")")
			return
		}
		storeErr(w, s, err)
		return
	}
	parent := "none"
	if req.ParentID != nil {
		parent = idStr(*req.ParentID)
	}
	s.auditPlatform(r, "tenant.hierarchy", "tenant:"+idStr(id)+" msp:"+strconv.FormatBool(req.MSP)+" parent:"+parent, "ok")
	t, err := s.Store.GetTenant(ctx, id)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, t)
}

// roleAllowedHere checks the tenant-specific role rules: MSP roles only in an MSP tenant, super admins never in a
// customer tenant (an MSP could enter it).
func (s *Server) roleAllowedHere(ctx context.Context, w http.ResponseWriter, tenantID int64, role string) bool {
	if !store.IsMSPRole(role) && role != store.RoleSuperAdmin {
		return true
	}
	t, err := s.Store.GetTenant(ctx, tenantID)
	if err != nil {
		storeErr(w, s, err)
		return false
	}
	if store.IsMSPRole(role) && !t.MSP {
		bad(w, "MSP roles can only be given in a managed service provider tenant")
		return false
	}
	if role == store.RoleSuperAdmin && t.ParentID != nil {
		bad(w, "a customer tenant cannot have super admins")
		return false
	}
	return true
}
