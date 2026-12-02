package api

import (
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/mansgaming712-hue/nexusnoc/internal/auth"
)

func (s *Server) publicStatus(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if len(key) != 32 {
		notFound(w)
		return
	}
	p, err := s.Store.PublicStatus(r.Context(), key, time.Now())
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) publication(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	p, err := s.Store.Publication(r.Context(), getP(r).TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) publishStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if !decode(w, r, &req) {
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" || len(label) > 100 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		bad(w, "public label must contain 1 to 100 bytes without control characters")
		return
	}
	p, err := s.Store.Publish(r.Context(), getP(r).TenantID, id, auth.RandomToken(24), label)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "monitor.publish", idStr(id), "success")
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) unpublishStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.Unpublish(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "monitor.unpublish", idStr(id), "success")
	w.WriteHeader(http.StatusNoContent)
}
