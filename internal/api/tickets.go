package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/ticket"
)

// ticketIntegrationView is an integration as the API shows it: settings, and
// whether credentials are set, never the credentials themselves.
type ticketIntegrationView struct {
	store.TicketIntegration
	Settings              ticket.Settings `json:"settings"`
	CredentialsConfigured bool            `json:"credentials_configured"`
}

func (s *Server) ticketView(g *store.TicketIntegration) ticketIntegrationView {
	v := ticketIntegrationView{TicketIntegration: *g, CredentialsConfigured: g.SecretEnc != ""}
	v.Settings, _ = ticket.ParseSettings(g)
	if g.UseEnv {
		v.CredentialsConfigured = s.Tickets != nil && s.Tickets.Env.Available(g.Kind)
	}
	return v
}

type ticketIntegrationReq struct {
	Name        string              `json:"name"`
	Kind        string              `json:"kind"`
	Enabled     *bool               `json:"enabled"`
	Settings    *ticket.Settings    `json:"settings"`
	Credentials *ticket.Credentials `json:"credentials"`
	UseEnv      *bool               `json:"use_env"`
}

func (s *Server) ticketsReady(w http.ResponseWriter) bool {
	if s.Tickets == nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "ticket integrations are not running on this server")
		return false
	}
	return true
}

func (s *Server) allowHTTPTickets() bool { return s.Cfg != nil && s.Cfg.Tickets.AllowHTTP }

// checkEnvUse enforces who may use the server's own ticket credentials and
// that they only go to the URL configured next to them.
func (s *Server) checkEnvUse(w http.ResponseWriter, p *principal, kind string, set ticket.Settings) bool {
	if p.User.Role != store.RoleSuperAdmin {
		fail(w, http.StatusForbidden, "forbidden", "only a super admin can use the server's ticket credentials")
		return false
	}
	env := s.Tickets.Env
	if !env.Available(kind) {
		bad(w, "no server credentials are configured for "+kind)
		return false
	}
	if _, _, err := env.For(kind, set); err != nil {
		bad(w, ticket.Describe(err))
		return false
	}
	return true
}

func (s *Server) sealTicketCredentials(ctx context.Context, tenantID, id int64, c ticket.Credentials) error {
	enc := ""
	if !c.Empty() {
		b, _ := json.Marshal(c) // #nosec G117 -- marshalled only to be encrypted by the secret box below
		var err error
		if enc, err = s.Box.Seal(string(b), ticket.AAD(id)); err != nil {
			return err
		}
	}
	return s.Store.SetTicketIntegrationSecret(ctx, tenantID, id, enc)
}

func (s *Server) listTicketIntegrations(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListTicketIntegrations(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := []ticketIntegrationView{}
	for i := range list {
		out = append(out, s.ticketView(&list[i]))
	}
	writeJSON(w, 200, out)
}

func (s *Server) getTicketIntegration(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	g, err := s.Store.GetTicketIntegration(r.Context(), getP(r).TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, s.ticketView(g))
}

func (s *Server) createTicketIntegration(w http.ResponseWriter, r *http.Request) {
	if !s.ticketsReady(w) {
		return
	}
	p := getP(r)
	var req ticketIntegrationReq
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required (max 120 characters)")
		return
	}
	if req.Kind != ticket.KindJira && req.Kind != ticket.KindServiceNow {
		bad(w, "kind must be jira or servicenow")
		return
	}
	if req.Settings == nil {
		bad(w, "settings are required")
		return
	}
	set := *req.Settings
	set.Defaults(req.Kind)
	useEnv := req.UseEnv != nil && *req.UseEnv
	var cred ticket.Credentials
	if req.Credentials != nil {
		cred = *req.Credentials
	}
	if useEnv && !cred.Empty() {
		bad(w, "send either credentials or use_env, not both")
		return
	}
	if err := ticket.Validate(req.Kind, set, cred, useEnv, s.allowHTTPTickets()); err != nil {
		bad(w, err.Error())
		return
	}
	if useEnv && !s.checkEnvUse(w, p, req.Kind, set) {
		return
	}
	raw, _ := json.Marshal(set)
	g := &store.TicketIntegration{TenantID: p.TenantID, Name: name, Kind: req.Kind, Enabled: req.Enabled == nil || *req.Enabled, Settings: string(raw), UseEnv: useEnv}
	if err := s.Store.CreateTicketIntegration(r.Context(), g); err != nil {
		if errors.Is(err, store.ErrTicketCapacity) {
			fail(w, http.StatusConflict, "limit", "a tenant can have at most "+strconv.Itoa(store.MaxTicketIntegrations)+" ticket integrations")
			return
		}
		storeErr(w, s, err)
		return
	}
	if !useEnv {
		if err := s.sealTicketCredentials(r.Context(), p.TenantID, g.ID, cred); err != nil {
			_ = s.Store.DeleteTicketIntegration(r.Context(), p.TenantID, g.ID)
			internal(w, s, err)
			return
		}
	}
	g, err := s.Store.GetTicketIntegration(r.Context(), p.TenantID, g.ID)
	if err != nil {
		internal(w, s, err)
		return
	}
	s.audit(r, "ticket_integration.create", "ticket_integration:"+idStr(g.ID), "ok")
	writeJSON(w, 201, s.ticketView(g))
}

// updateTicketIntegration changes name, enabled, settings and credentials.
// Credentials are write-only: omitted, they are kept, but a new base URL or
// authentication mode needs them sent again, so stored secrets can never be
// redirected to another server.
func (s *Server) updateTicketIntegration(w http.ResponseWriter, r *http.Request) {
	if !s.ticketsReady(w) {
		return
	}
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	g, err := s.Store.GetTicketIntegration(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req ticketIntegrationReq
	if !decode(w, r, &req) {
		return
	}
	if req.Kind != "" && req.Kind != g.Kind {
		bad(w, "kind cannot be changed; create a new integration")
		return
	}
	useEnv := g.UseEnv
	if req.UseEnv != nil {
		useEnv = *req.UseEnv
	}
	if (g.UseEnv || useEnv) && p.User.Role != store.RoleSuperAdmin {
		fail(w, http.StatusForbidden, "forbidden", "only a super admin can change an integration that uses the server's ticket credentials")
		return
	}
	if req.Name != "" {
		name, ok := cleanName(req.Name, 120)
		if !ok {
			bad(w, "invalid name")
			return
		}
		g.Name = name
	}
	if req.Enabled != nil {
		g.Enabled = *req.Enabled
	}
	old, _ := ticket.ParseSettings(g)
	set := old
	if req.Settings != nil {
		set = *req.Settings
		set.Defaults(g.Kind)
	}
	newCred := req.Credentials != nil && !req.Credentials.Empty()
	if useEnv && newCred {
		bad(w, "send either credentials or use_env, not both")
		return
	}
	var cred ticket.Credentials
	switch {
	case newCred:
		cred = *req.Credentials
	case !useEnv:
		moved := !ticket.SameEndpoint(old.BaseURL, set.BaseURL) || old.Auth != set.Auth
		if moved || g.UseEnv || g.SecretEnc == "" {
			bad(w, "enter the credentials again when you change base_url, auth or credential source")
			return
		}
		raw, err := s.Box.Open(g.SecretEnc, ticket.AAD(g.ID))
		if err != nil || json.Unmarshal([]byte(raw), &cred) != nil {
			bad(w, "stored credentials could not be read; enter them again")
			return
		}
	}
	if err := ticket.Validate(g.Kind, set, cred, useEnv, s.allowHTTPTickets()); err != nil {
		bad(w, err.Error())
		return
	}
	if useEnv && !s.checkEnvUse(w, p, g.Kind, set) {
		return
	}
	raw, _ := json.Marshal(set)
	g.Settings, g.UseEnv = string(raw), useEnv
	if err := s.Store.UpdateTicketIntegration(r.Context(), g); err != nil {
		storeErr(w, s, err)
		return
	}
	if newCred || useEnv {
		if err := s.sealTicketCredentials(r.Context(), p.TenantID, g.ID, cred); err != nil {
			internal(w, s, err)
			return
		}
	}
	g, err = s.Store.GetTicketIntegration(r.Context(), p.TenantID, id)
	if err != nil {
		internal(w, s, err)
		return
	}
	outcome := "ok"
	if newCred {
		outcome = "ok credentials_replaced"
	}
	s.audit(r, "ticket_integration.update", "ticket_integration:"+idStr(id), outcome)
	writeJSON(w, 200, s.ticketView(g))
}

func (s *Server) deleteTicketIntegration(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	g, err := s.Store.GetTicketIntegration(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if g.UseEnv && p.User.Role != store.RoleSuperAdmin {
		fail(w, http.StatusForbidden, "forbidden", "only a super admin can remove an integration that uses the server's ticket credentials")
		return
	}
	if err := s.Store.DeleteTicketIntegration(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "ticket_integration.delete", "ticket_integration:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testTicketIntegration(w http.ResponseWriter, r *http.Request) {
	if !s.ticketsReady(w) {
		return
	}
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetTicketIntegration(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	if !s.ticketRate.allow(strconv.FormatInt(p.TenantID, 10)) {
		w.Header().Set("Retry-After", "60")
		s.audit(r, "ticket_integration.test", "ticket_integration:"+idStr(id), "rate_limited")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many connection tests; try again in a minute")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	d, err := s.Tickets.Test(ctx, p.TenantID, id)
	switch {
	case errors.Is(err, ticket.ErrBusy):
		w.Header().Set("Retry-After", "5")
		fail(w, http.StatusTooManyRequests, "busy", "another connection test is running; try again shortly")
		return
	case errors.Is(err, store.ErrNotFound):
		notFound(w)
		return
	case err != nil:
		fail(w, http.StatusServiceUnavailable, "unavailable", "ticket worker unavailable")
		return
	}
	s.audit(r, "ticket_integration.test", "ticket_integration:"+idStr(id), d.Status)
	writeJSON(w, 200, d)
}

func (s *Server) listTicketDeliveries(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListTicketDeliveries(r.Context(), getP(r).TenantID, queryInt(r, "integration_id", 0, 0, 1<<62), int(queryInt(r, "limit", 100, 1, 1000)))
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

type ticketLinkView struct {
	store.TicketLink
	IntegrationName string `json:"integration_name"`
	Kind            string `json:"kind"`
}

func (s *Server) incidentTickets(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetIncident(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	links, err := s.Store.TicketLinksForIncident(r.Context(), p.TenantID, id)
	if err != nil {
		internal(w, s, err)
		return
	}
	gs, err := s.Store.ListTicketIntegrations(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	byID := map[int64]store.TicketIntegration{}
	for _, g := range gs {
		byID[g.ID] = g
	}
	out := []ticketLinkView{}
	for _, l := range links {
		if !strings.HasPrefix(l.URL, "https://") && !strings.HasPrefix(l.URL, "http://") {
			l.URL = ""
		}
		g := byID[l.IntegrationID]
		out = append(out, ticketLinkView{TicketLink: l, IntegrationName: g.Name, Kind: g.Kind})
	}
	writeJSON(w, 200, out)
}

// requestIncidentTicket files (or finds) the incident's ticket now, in one
// integration or every enabled one, whatever the minimum severity.
func (s *Server) requestIncidentTicket(w http.ResponseWriter, r *http.Request) {
	if !s.ticketsReady(w) {
		return
	}
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	var req struct {
		IntegrationID int64 `json:"integration_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	inc, err := s.Store.GetIncident(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if inc.Status == store.IncidentResolved {
		fail(w, http.StatusConflict, "conflict", "the incident is resolved")
		return
	}
	if req.IntegrationID < 0 {
		bad(w, "invalid integration_id")
		return
	}
	enabled := 0
	if req.IntegrationID > 0 {
		g, err := s.Store.GetTicketIntegration(r.Context(), p.TenantID, req.IntegrationID)
		if err != nil {
			storeErr(w, s, err)
			return
		}
		if g.Enabled {
			enabled = 1
		}
	} else {
		gs, err := s.Store.ListTicketIntegrations(r.Context(), p.TenantID)
		if err != nil {
			internal(w, s, err)
			return
		}
		for _, g := range gs {
			if g.Enabled {
				enabled++
			}
		}
	}
	if enabled == 0 {
		fail(w, http.StatusConflict, "conflict", "no enabled ticket integration")
		return
	}
	if !s.ticketReqRate.allow(strconv.FormatInt(p.TenantID, 10)) {
		w.Header().Set("Retry-After", "60")
		s.audit(r, "incident.ticket_request", "incident:"+idStr(id), "rate_limited")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many ticket requests; try again in a minute")
		return
	}
	if !s.Tickets.Request(p.TenantID, id, req.IntegrationID) {
		fail(w, http.StatusServiceUnavailable, "unavailable", "the ticket queue is full; the ticket will be retried automatically")
		return
	}
	s.audit(r, "incident.ticket_request", "incident:"+idStr(id), "queued")
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": true})
}
