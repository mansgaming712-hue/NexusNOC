package api

import (
	"errors"
	"github.com/mansgaming712-hue/nexusnoc/internal/routing"
	"net/http"
)

func (s *Server) listWatches(w http.ResponseWriter, r *http.Request) {
	items, err := s.Watches.List(r.Context(), getP(r).TenantID)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, items)
}
func (s *Server) addWatch(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Prefix    string `json:"prefix"`
		Kind      string `json:"kind"`
		Expected  uint32 `json:"expected_asn"`
		Collector int    `json:"collector"`
	}
	if !decode(w, r, &in) {
		return
	}
	id, err := s.Watches.Add(r.Context(), getP(r).TenantID, routing.Watch{Prefix: in.Prefix, Kind: in.Kind, ASN: in.Expected, Collector: in.Collector})
	switch {
	case errors.Is(err, routing.ErrInvalid):
		bad(w, "enter a supported public prefix, ASN and collector")
	case errors.Is(err, routing.ErrWatchLimit):
		fail(w, 409, "watch_limit", "watch already exists or watch capacity reached")
	case err != nil:
		storeErr(w, s, err)
	default:
		s.audit(r, "routing.watch.add", idStr(id), "success")
		writeJSON(w, 201, map[string]int64{"id": id})
	}
}
func (s *Server) removeWatch(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	found, err := s.Watches.Remove(r.Context(), getP(r).TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if !found {
		notFound(w)
		return
	}
	s.audit(r, "routing.watch.remove", idStr(id), "success")
	w.WriteHeader(http.StatusNoContent)
}
