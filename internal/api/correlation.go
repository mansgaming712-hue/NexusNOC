package api

import (
	"net/http"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// withAlerts answers 503 when the server runs without an alert engine.
func (s *Server) withAlerts(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Alerts == nil {
			fail(w, http.StatusServiceUnavailable, "unavailable", "alerting is not running")
			return
		}
		h(w, r)
	}
}

func (s *Server) invalidateCorrelation(tenantID int64) {
	if s.Alerts != nil {
		s.Alerts.InvalidateCorrelation(tenantID)
	}
}

type correlationSettingsView struct {
	store.CorrelationSettings
	// Stored is false while the tenant uses the server default (NOCTOWER_CORRELATION_WINDOW_S).
	Stored bool           `json:"stored"`
	Limits map[string]int `json:"limits"`
}

func correlationLimits() map[string]int {
	return map[string]int{"min_window_s": alert.MinCorrelationWindowS, "max_window_s": alert.MaxCorrelationWindowS, "max_anchors": alert.MaxCorrelationAnchors}
}

func (s *Server) getCorrelationSettings(w http.ResponseWriter, r *http.Request) {
	set, stored := s.Alerts.CorrelationSettings(r.Context(), getP(r).TenantID)
	writeJSON(w, 200, correlationSettingsView{CorrelationSettings: set, Stored: stored, Limits: correlationLimits()})
}

type correlationSettingsReq struct {
	Enabled     *bool    `json:"enabled"`
	WindowS     *int     `json:"window_s"`
	UseTopology *bool    `json:"use_topology"`
	Anchors     *[]int64 `json:"anchor_device_ids"`
}

func (s *Server) putCorrelationSettings(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req correlationSettingsReq
	if !decode(w, r, &req) {
		return
	}
	// Fields left out keep their current value.
	s.Alerts.InvalidateCorrelation(p.TenantID)
	set, _ := s.Alerts.CorrelationSettings(r.Context(), p.TenantID)
	if req.Enabled != nil {
		set.Enabled = *req.Enabled
	}
	if req.WindowS != nil {
		if *req.WindowS < alert.MinCorrelationWindowS || *req.WindowS > alert.MaxCorrelationWindowS {
			bad(w, "window_s must be 10-3600 seconds")
			return
		}
		set.WindowS = *req.WindowS
	}
	if req.UseTopology != nil {
		set.UseTopology = *req.UseTopology
	}
	if req.Anchors != nil {
		anchors := *req.Anchors
		if len(anchors) > alert.MaxCorrelationAnchors {
			bad(w, "at most 32 anchor devices")
			return
		}
		seen := map[int64]bool{}
		clean := []int64{}
		for _, id := range anchors {
			if id <= 0 {
				bad(w, "anchor_device_ids must be SNMP device ids")
				return
			}
			if !seen[id] {
				seen[id] = true
				clean = append(clean, id)
			}
		}
		owned, err := s.Store.SNMPDevicesInTenant(r.Context(), p.TenantID, clean)
		if err != nil {
			internal(w, s, err)
			return
		}
		// Anchors already saved: one deleted since is dropped instead of making
		// the settings impossible to save (a new missing one is still refused).
		stored := map[int64]bool{}
		for _, id := range set.Anchors {
			stored[id] = true
		}
		kept := []int64{}
		for _, id := range clean {
			if !owned[id] {
				if stored[id] {
					continue
				}
				// Another tenant's device reads the same as a missing one.
				bad(w, "anchor device not found")
				return
			}
			kept = append(kept, id)
		}
		set.Anchors = kept
	}
	set.TenantID, set.UpdatedBy = p.TenantID, p.User.ID
	if err := s.Store.SaveCorrelationSettings(r.Context(), &set); err != nil {
		internal(w, s, err)
		return
	}
	s.Alerts.InvalidateCorrelation(p.TenantID)
	s.audit(r, "correlation.settings", "tenant:"+idStr(p.TenantID), "ok")
	writeJSON(w, 200, correlationSettingsView{CorrelationSettings: set, Stored: true, Limits: correlationLimits()})
}

type graphNodeView struct {
	alert.GraphNode
	// Reachable: a path to this server runs through nodes that are not down.
	Reachable bool `json:"reachable"`
	// Suppressed: alerts on this node are explained by RootCauses.
	Suppressed bool     `json:"suppressed"`
	RootCauses []string `json:"root_causes"`
}

func (s *Server) correlationGraph(w http.ResponseWriter, r *http.Request) {
	g, set, err := s.Alerts.CorrelationGraph(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	an := g.Analyzer(false)
	nodes := []graphNodeView{}
	for _, n := range g.Nodes() {
		v := graphNodeView{GraphNode: n, Reachable: an.Reachable(n.Key), RootCauses: []string{}}
		if v.Parents == nil {
			v.Parents = []string{}
		}
		if a := an.Analyze(n.Key); a.Blocked && n.Status != alert.StatusUp {
			v.Suppressed, v.RootCauses = true, a.Roots
		}
		nodes = append(nodes, v)
	}
	writeJSON(w, 200, map[string]any{"settings": set, "nodes": nodes, "edges": emptyIfNil(g.Edges()), "links": emptyIfNil(g.Links()), "truncated": g.Truncated})
}

type rootNodeView struct {
	Key    string `json:"key"`
	Kind   string `json:"kind"`
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

func (s *Server) incidentCorrelation(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	ctx := r.Context()
	inc, err := s.Store.GetIncident(ctx, p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var root *store.Incident
	if inc.RootIncidentID != nil {
		if x, err := s.Store.GetIncident(ctx, p.TenantID, *inc.RootIncidentID); err == nil {
			root = x
		}
	}
	children, err := s.Store.CorrelatedChildren(ctx, p.TenantID, inc.ID, 500)
	if err != nil {
		internal(w, s, err)
		return
	}
	var node *rootNodeView
	if inc.RootNode != "" {
		if g, _, err := s.Alerts.CorrelationGraph(ctx, p.TenantID); err == nil {
			if n := g.Node(inc.RootNode); n != nil {
				node = &rootNodeView{Key: n.Key, Kind: n.Kind, ID: n.ID, Name: n.Name, Status: n.Status}
			}
		}
	}
	writeJSON(w, 200, map[string]any{"incident": inc, "root": root, "root_node": node, "children": emptyIfNil(children)})
}
