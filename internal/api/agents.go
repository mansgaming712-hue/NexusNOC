package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/mansgaming712-hue/noctower/internal/agent"
	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/monitor"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/probe"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// Agent limits.
const (
	MaxAgentsPerTenant = 200
	EnrollTTL          = 24 * time.Hour
	agentPollS         = 30
	// MaxAgentRowsPerTenant caps the results all of a tenant's agents may
	// upload per minute (1000 one-second checks, or a backlog replay).
	MaxAgentRowsPerTenant = 60000
)

const agentKey ctxKey = 2

func getAgent(r *http.Request) *store.Agent {
	a, _ := r.Context().Value(agentKey).(*store.Agent)
	return a
}

// agentPolicy is the policy a check run by an agent is validated against:
// the default destination rules (metadata and reserved ranges always refused,
// loopback and link-local refused unless allowed) narrowed by the tenant's
// target scope. The server's own allow and deny lists describe the server's
// network, not the agent's, so they do not apply; the agent enforces its own
// local policy as well.
func (s *Server) agentPolicy(ctx context.Context, tenantID int64) (*policy.Policy, []string, error) {
	base := s.AgentBase
	if base == nil {
		var err error
		if base, err = policy.New(policy.Config{}); err != nil {
			return nil, nil, err
		}
	}
	t, err := s.Store.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	p, err := base.Restrict(t.TargetAllow)
	return p, t.TargetAllow, err
}

func cleanText(v string, maxLen int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if len(v) > maxLen {
		v = v[:maxLen]
	}
	return strings.ToValidUTF8(v, "")
}

// ---------- admin ----------

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAgents(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req struct {
		Name   string `json:"name"`
		SiteID *int64 `json:"site_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 80)
	if !ok {
		bad(w, "name is required (max 80 characters)")
		return
	}
	if req.SiteID != nil && !s.Store.SiteInTenant(r.Context(), p.TenantID, *req.SiteID) {
		bad(w, "site not found")
		return
	}
	if n, err := s.Store.CountAgents(r.Context(), p.TenantID); err != nil || n >= MaxAgentsPerTenant {
		if err != nil {
			internal(w, s, err)
			return
		}
		fail(w, http.StatusConflict, "quota", fmt.Sprintf("agent limit reached for this tenant (%d)", MaxAgentsPerTenant))
		return
	}
	tok := agent.EnrollPrefix + auth.RandomToken(32)
	a := &store.Agent{TenantID: p.TenantID, SiteID: req.SiteID, Name: name, EnrollHash: auth.HashToken(tok), EnrollExpires: time.Now().Add(EnrollTTL).UnixMilli()}
	if err := s.Store.CreateAgent(r.Context(), a); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "agent.create", "agent:"+idStr(a.ID), "ok")
	writeJSON(w, 201, map[string]any{"agent": a, "enroll_token": tok})
}

func (s *Server) revokeAgent(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.RevokeAgent(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "agent.revoke", "agent:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- agent endpoints ----------

func (s *Server) agentAudit(r *http.Request, a *store.Agent, action, outcome string) {
	e := store.AuditEntry{Action: action, IP: s.clientIP(r), Outcome: outcome}
	if a != nil {
		e.TenantID, e.Actor, e.Target = a.TenantID, "agent:"+a.Name, "agent:"+idStr(a.ID)
	}
	_ = s.Store.Audit(context.WithoutCancel(r.Context()), e)
}

// agentGuard authenticates a probe agent by its bearer credential. Cookies
// are never read here, so these endpoints need no CSRF protection.
func (s *Server) agentGuard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(tok, agent.CredentialPrefix) || len(tok) > 200 {
			fail(w, http.StatusUnauthorized, "unauthenticated", "agent credential required")
			return
		}
		a, err := s.Store.AgentByCredential(r.Context(), auth.HashToken(tok))
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				internal(w, s, err)
				return
			}
			fail(w, http.StatusUnauthorized, "unauthenticated", "invalid or revoked agent credential")
			return
		}
		if !s.agentRate.allow("agent:" + idStr(a.ID)) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, "rate_limited", "too many requests from this agent")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), agentKey, a)))
	}
}

func (s *Server) agentEnroll(w http.ResponseWriter, r *http.Request) {
	key := "enroll:" + rateKey(s.clientIP(r))
	if !s.loginIP.allow(key) {
		w.Header().Set("Retry-After", "300")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many enrolment attempts")
		return
	}
	var req agent.EnrollRequest
	if !decode(w, r, &req) {
		return
	}
	if !strings.HasPrefix(req.Token, agent.EnrollPrefix) || len(req.Token) > 200 {
		s.agentAudit(r, nil, "agent.enroll", "denied")
		fail(w, http.StatusUnauthorized, "unauthenticated", "invalid or expired enrolment token")
		return
	}
	cred := agent.CredentialPrefix + auth.RandomToken(32)
	a, err := s.Store.EnrollAgent(r.Context(), auth.HashToken(req.Token), auth.HashToken(cred), cleanText(req.Version, agent.MaxVersionLen))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			internal(w, s, err)
			return
		}
		s.agentAudit(r, nil, "agent.enroll", "denied")
		fail(w, http.StatusUnauthorized, "unauthenticated", "invalid or expired enrolment token")
		return
	}
	s.loginIP.refund(key)
	s.agentAudit(r, a, "agent.enroll", "ok")
	writeJSON(w, 200, agent.EnrollResponse{AgentID: a.ID, Name: a.Name, Credential: cred})
}

func (s *Server) touchAgent(ctx context.Context, a *store.Agent, version string) {
	version = cleanText(version, agent.MaxVersionLen)
	if version == "" {
		version = a.Version
	}
	if store.Now()-a.LastSeen > 15_000 || version != a.Version {
		_ = s.Store.TouchAgent(ctx, a.TenantID, a.ID, version)
	}
}

func (s *Server) agentAssignments(w http.ResponseWriter, r *http.Request) {
	a := getAgent(r)
	ver := r.Header.Get("X-NocTower-Agent-Version")
	if ver == "" {
		ver = r.Header.Get("X-NexusNOC-Agent-Version")
	}
	s.touchAgent(r.Context(), a, ver)
	mons, err := s.Store.AgentMonitors(r.Context(), a.TenantID, a.ID)
	if err != nil {
		internal(w, s, err)
		return
	}
	_, scope, err := s.agentPolicy(r.Context(), a.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := agent.Assignments{AgentID: a.ID, Scope: emptyIfNil(scope), Checks: []agent.Check{}, PollS: agentPollS}
	for _, m := range mons {
		out.Checks = append(out.Checks, agent.Check{ID: m.ID, Kind: m.Kind, Target: m.Target, Port: m.Port, IntervalS: m.IntervalS, TimeoutMS: m.TimeoutMS, Options: m.Options})
	}
	writeJSON(w, 200, out)
}

// validResult checks one agent-reported result. The agent is trusted only
// as far as its own tenant: it can report on its own checks, nothing else.
func validResult(x *agent.Result) error {
	if x.MonitorID <= 0 || x.TS <= 0 {
		return errors.New("monitor_id and ts are required")
	}
	if x.OK {
		if x.RTTus == nil || *x.RTTus < 0 || *x.RTTus > agent.MaxRTTus {
			return errors.New("ok results need rtt_us between 0 and 60000000")
		}
		if x.Error != "" {
			return errors.New("ok results carry no error")
		}
	} else if x.RTTus != nil {
		return errors.New("failed results carry no rtt_us")
	}
	if len(x.Error) > agent.MaxErrorLen {
		return errors.New("error text too long")
	}
	if len(x.Detail) > agent.MaxDetailKeys {
		return errors.New("too many detail keys")
	}
	for k, v := range x.Detail {
		if k == "" || len(k) > 64 {
			return errors.New("bad detail key")
		}
		switch t := v.(type) {
		case bool, float64:
		case string:
			if len(t) > agent.MaxDetailValue {
				return errors.New("detail value too long")
			}
		default:
			return errors.New("detail values must be strings, numbers or booleans")
		}
	}
	return nil
}

func (s *Server) agentResults(w http.ResponseWriter, r *http.Request) {
	a := getAgent(r)
	var req agent.ResultBatch
	if !decode(w, r, &req) {
		return
	}
	if len(req.Results) > agent.MaxBatch {
		bad(w, fmt.Sprintf("at most %d results per request", agent.MaxBatch))
		return
	}
	if !s.agentRows.take("tenant:"+idStr(a.TenantID), len(req.Results)) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many results for this tenant; send them again later")
		return
	}
	s.touchAgent(r.Context(), a, req.Version)
	out := agent.ResultsResponse{Rejected: []agent.Rejected{}}
	for i := range req.Results {
		x := &req.Results[i]
		if err := validResult(x); err != nil {
			out.Rejected = append(out.Rejected, agent.Rejected{Index: i, Error: err.Error()})
			continue
		}
		res := probe.Result{OK: x.OK, Error: strings.ToValidUTF8(x.Error, ""), Detail: x.Detail}
		if x.RTTus != nil {
			res.RTT = time.Duration(*x.RTTus) * time.Microsecond
		}
		err := s.Sched.RecordRemote(r.Context(), a.TenantID, a.ID, x.MonitorID, time.UnixMilli(x.TS), res)
		switch {
		case err == nil:
			out.Accepted++
		case errors.Is(err, monitor.ErrStale):
			out.Duplicate++
		case errors.Is(err, monitor.ErrBusy):
			// Nothing from here on was stored. The agent keeps the whole
			// batch and resends it; what was stored comes back as duplicates.
			w.Header().Set("Retry-After", "5")
			fail(w, http.StatusServiceUnavailable, "busy", "server busy; send the results again later")
			return
		default:
			out.Rejected = append(out.Rejected, agent.Rejected{Index: i, Error: err.Error()})
		}
	}
	writeJSON(w, 200, out)
}
