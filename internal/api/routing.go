package api

import (
	"errors"
	"github.com/mansgaming712-hue/nexusnoc/internal/routing"
	"net/http"
	"strconv"
)

func (s *Server) routingLookup(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	q := routing.Query{Kind: r.PathValue("kind"), Resource: params.Get("resource"), Prefix: params.Get("prefix"), At: params.Get("at")}
	if v := params.Get("collector"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			bad(w, "invalid collector number")
			return
		}
		q.Collector = n
	}
	if !s.routingRate.allow(idStr(getP(r).TenantID)) {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "rate_limited", "tenant routing lookup budget reached")
		return
	}
	result, err := s.Routing.Lookup(r.Context(), q)
	switch {
	case errors.Is(err, routing.ErrInvalid):
		bad(w, "enter a public prefix or assigned ASN and a valid observation time")
	case errors.Is(err, routing.ErrLimited):
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "provider_limited", "public routing provider budget reached")
	case err != nil:
		fail(w, 502, "provider_unavailable", "public routing observations are unavailable")
	default:
		writeJSON(w, 200, result)
	}
}
