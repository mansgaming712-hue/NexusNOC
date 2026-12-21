package api

import (
	"errors"
	"net/http"
	"net/netip"

	"github.com/mansgaming712-hue/nexusnoc/internal/discovery"
)

type scanHit struct {
	discovery.Hit
	Monitored bool `json:"monitored"`
}

// startScan begins an opt-in active sweep of an authorized range.
func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CIDR  string `json:"cidr"`
		Ports []int  `json:"ports"`
	}
	if !decode(w, r, &in) {
		return
	}
	prefix, err := netip.ParsePrefix(in.CIDR)
	if err != nil || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		bad(w, "enter an IPv4 or IPv6 CIDR")
		return
	}
	p := getP(r)
	if !s.scanRate.allow(idStr(p.TenantID)) {
		w.Header().Set("Retry-After", "600")
		fail(w, 429, "rate_limited", "scan budget reached; try again later")
		return
	}
	sc, err := s.Scans.Start(r.Context(), p.TenantID, p.User.ID, prefix, in.Ports, s.policy(p.TenantID))
	switch {
	case errors.Is(err, discovery.ErrTooLarge), errors.Is(err, discovery.ErrBadPorts), errors.Is(err, discovery.ErrNotAllowed):
		s.scanRate.refund(idStr(p.TenantID))
		bad(w, err.Error())
		return
	case errors.Is(err, discovery.ErrBusy), errors.Is(err, discovery.ErrServerBusy), errors.Is(err, discovery.ErrWaitTurn), errors.Is(err, discovery.ErrShuttingDown):
		s.scanRate.refund(idStr(p.TenantID))
		if errors.Is(err, discovery.ErrServerBusy) || errors.Is(err, discovery.ErrWaitTurn) {
			w.Header().Set("Retry-After", "60")
		}
		fail(w, http.StatusConflict, "busy", err.Error())
		return
	case err != nil:
		storeErr(w, s, err)
		return
	}
	s.audit(r, "inventory.scan.start", sc.CIDR, "success")
	writeJSON(w, http.StatusAccepted, sc)
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	list, err := s.Scans.List(r.Context(), getP(r).TenantID)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	t := getP(r).TenantID
	sc, hits, err := s.Scans.Get(r.Context(), t, id)
	if errors.Is(err, discovery.ErrNotFound) {
		notFound(w)
		return
	}
	if err != nil {
		storeErr(w, s, err)
		return
	}
	monitored := map[string]bool{}
	rows, err := s.Store.DB.QueryContext(r.Context(), `SELECT target FROM monitors WHERE tenant_id=?`, t)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	for rows.Next() {
		var target string
		if rows.Scan(&target) == nil {
			if a, err := netip.ParseAddr(target); err == nil {
				monitored[a.Unmap().String()] = true
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		storeErr(w, s, err)
		return
	}
	out := make([]scanHit, 0, len(hits))
	for _, h := range hits {
		out = append(out, scanHit{h, monitored[h.Address]})
	}
	writeJSON(w, 200, map[string]any{"scan": sc, "hits": out})
}

func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	t := getP(r).TenantID
	// Another tenant's scan, or none, is "not found"; only an own scan that has finished is a conflict.
	if _, _, err := s.Scans.Get(r.Context(), t, id); err != nil {
		if errors.Is(err, discovery.ErrNotFound) {
			notFound(w)
			return
		}
		storeErr(w, s, err)
		return
	}
	if err := s.Scans.Cancel(t, id); err != nil {
		fail(w, http.StatusConflict, "not_running", err.Error())
		return
	}
	s.audit(r, "inventory.scan.cancel", idStr(id), "success")
	w.WriteHeader(http.StatusNoContent)
}
