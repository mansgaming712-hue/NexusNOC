package api

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/flow"
)

// maxFlowRange is the longest time range a flow report covers.
const maxFlowRange = 31 * 24 * time.Hour

// flowAllowed reports whether a tenant may enrol an exporter at a: the
// address must be positively authorized by NEXUSNOC_ALLOW_CIDRS or the
// tenant's target scope, the same rule as SNMP devices.
func (s *Server) flowAllowed(t int64, a netip.Addr) bool {
	return s.policy(t).CheckManaged(net.IP(a.AsSlice())) == nil
}

func (s *Server) flowEnrolled(r *http.Request) ([]flow.Exporter, error) {
	return flow.List(r.Context(), s.Store.DB, getP(r).TenantID)
}

func (s *Server) flowMutation(w http.ResponseWriter, r *http.Request) bool {
	if s.flowRate.allow(idStr(getP(r).TenantID)) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	fail(w, 429, "rate_limited", "flow exporter changes are rate limited")
	return false
}

func (s *Server) flowError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, flow.ErrInvalid):
		bad(w, err.Error())
	case errors.Is(err, flow.ErrCapacity):
		fail(w, 409, "exporter_limit", "flow exporter limit reached")
	case errors.Is(err, flow.ErrDuplicate):
		fail(w, 409, "conflict", err.Error())
	default:
		storeErr(w, s, err)
	}
}

type flowExporterView struct {
	flow.Exporter
	InScope bool       `json:"in_scope"`
	Live    *flow.Live `json:"live"`
}

// flowExporters lists the tenant's exporters with what the collector has
// seen from each since it started.
func (s *Server) flowExporters(w http.ResponseWriter, r *http.Request) {
	list, err := s.flowEnrolled(r)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	out := make([]flowExporterView, 0, len(list))
	for _, e := range list {
		v := flowExporterView{Exporter: e}
		if a, err := netip.ParseAddr(e.Address); err == nil {
			v.InScope = s.flowAllowed(e.Tenant, a)
		}
		if s.Flows != nil {
			v.Live = s.Flows.Live(e.ID)
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{
		"exporters": out,
		"listening": s.Flows != nil && s.Flows.Listening.Load() > 0,
		"top_n":     s.Cfg.FlowTopN,
		"limit":     flow.MaxExportersPerTenant,
	})
}

func (s *Server) createFlowExporter(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name         string `json:"name"`
		Address      string `json:"address"`
		SamplingRate int64  `json:"sampling_rate"`
	}
	if !s.flowMutation(w, r) || !decode(w, r, &in) {
		return
	}
	name, err := flow.ValidName(in.Name)
	if err != nil {
		s.flowError(w, err)
		return
	}
	addr, err := flow.ParseAddress(in.Address)
	if err != nil {
		s.flowError(w, err)
		return
	}
	if err := flow.ValidRate(in.SamplingRate); err != nil {
		s.flowError(w, err)
		return
	}
	t := getP(r).TenantID
	if !s.flowAllowed(t, addr) {
		fail(w, 403, "destination_denied", "a flow exporter needs an address explicitly allowed by NEXUSNOC_ALLOW_CIDRS or inside the tenant's target scope")
		return
	}
	id, err := flow.Create(r.Context(), s.Store.DB, t, name, addr, in.SamplingRate, time.Now().UnixMilli())
	if err != nil {
		s.audit(r, "flow_exporter.create", addr.String(), "failure")
		s.flowError(w, err)
		return
	}
	s.audit(r, "flow_exporter.create", idStr(id), "success")
	if s.Flows != nil {
		s.Flows.Reload(r.Context())
	}
	writeJSON(w, 201, map[string]int64{"id": id})
}

func (s *Server) updateFlowExporter(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	var in struct {
		Name         string `json:"name"`
		SamplingRate int64  `json:"sampling_rate"`
	}
	if !s.flowMutation(w, r) || !decode(w, r, &in) {
		return
	}
	name, err := flow.ValidName(in.Name)
	if err != nil {
		s.flowError(w, err)
		return
	}
	if err := flow.ValidRate(in.SamplingRate); err != nil {
		s.flowError(w, err)
		return
	}
	if err := flow.Update(r.Context(), s.Store.DB, getP(r).TenantID, id, name, in.SamplingRate); err != nil {
		s.audit(r, "flow_exporter.update", idStr(id), "failure")
		s.flowError(w, err)
		return
	}
	s.audit(r, "flow_exporter.update", idStr(id), "success")
	if s.Flows != nil {
		s.Flows.Reload(r.Context())
	}
	w.WriteHeader(204)
}

func (s *Server) deleteFlowExporter(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if !s.flowMutation(w, r) {
		return
	}
	if err := flow.Delete(r.Context(), s.Store.DB, getP(r).TenantID, id); err != nil {
		s.audit(r, "flow_exporter.delete", idStr(id), "failure")
		s.flowError(w, err)
		return
	}
	s.audit(r, "flow_exporter.delete", idStr(id), "success")
	if s.Flows != nil {
		s.Flows.Reload(r.Context())
	}
	w.WriteHeader(204)
}

// flowParams reads and validates the query parameters shared by the flow
// reports. Invalid values are refused rather than clamped.
type flowParams struct {
	from, to int64
	exporter flow.Exporter
}

func (s *Server) flowQuery(w http.ResponseWriter, r *http.Request) (flowParams, bool) {
	var p flowParams
	q := r.URL.Query()
	now := time.Now().UnixMilli()
	num := func(k string, def int64) (int64, bool) {
		v := q.Get(k)
		if v == "" {
			return def, true
		}
		n, err := strconv.ParseInt(v, 10, 64)
		return n, err == nil
	}
	var ok1, ok2 bool
	p.to, ok1 = num("to_ms", now)
	p.from, ok2 = num("from_ms", p.to-time.Hour.Milliseconds())
	switch {
	case !ok1 || !ok2:
		bad(w, "from_ms and to_ms must be Unix times in milliseconds")
		return p, false
	case p.from < 0 || p.to <= p.from:
		bad(w, "from_ms must be before to_ms")
		return p, false
	case p.to-p.from > maxFlowRange.Milliseconds():
		bad(w, "the time range can be at most 31 days")
		return p, false
	}
	if v := q.Get("exporter_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			bad(w, "exporter_id must be a positive integer")
			return p, false
		}
		e, err := flow.Get(r.Context(), s.Store.DB, getP(r).TenantID, id)
		if err != nil {
			storeErr(w, s, err)
			return p, false
		}
		p.exporter = e
	}
	return p, true
}

func (s *Server) flowTop(w http.ResponseWriter, r *http.Request) {
	p, ok := s.flowQuery(w, r)
	if !ok {
		return
	}
	by := r.URL.Query().Get("by")
	if by == "" {
		by = flow.BySource
	}
	if !flow.ValidBy(by) {
		bad(w, "by must be src, dst, conversation or application")
		return
	}
	limit := int64(20)
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 || n > 100 {
			bad(w, "limit must be 1 to 100")
			return
		}
		limit = n
	}
	res, err := flow.Top(r.Context(), s.Store.DB, getP(r).TenantID, flow.TopQuery{By: by, From: p.from, To: p.to, Exporter: p.exporter.ID, Limit: int(limit)})
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) flowBandwidth(w http.ResponseWriter, r *http.Request) {
	p, ok := s.flowQuery(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	bq := flow.BandwidthQuery{From: p.from, To: p.to, Exporter: p.exporter.ID, IfIndex: -1, Direction: "in"}
	if v := q.Get("if_index"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > 0xffffffff {
			bad(w, "if_index must be 0 to 4294967295")
			return
		}
		if p.exporter.ID == 0 {
			bad(w, "if_index needs exporter_id")
			return
		}
		bq.IfIndex = n
	}
	switch d := q.Get("direction"); d {
	case "", "in":
	case "out":
		bq.Direction = d
	default:
		bad(w, "direction must be in or out")
		return
	}
	res, err := flow.Bandwidth(r.Context(), s.Store.DB, getP(r).TenantID, bq)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) flowInterfaces(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	e, err := flow.Get(r.Context(), s.Store.DB, getP(r).TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	q := r.URL.Query()
	q.Del("exporter_id")
	r.URL.RawQuery = q.Encode()
	p, ok := s.flowQuery(w, r)
	if !ok {
		return
	}
	list, err := flow.Interfaces(r.Context(), s.Store.DB, getP(r).TenantID, e, p.from, p.to)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, map[string]any{"interfaces": list})
}
