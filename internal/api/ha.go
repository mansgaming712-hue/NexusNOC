package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/mansgaming712-hue/nexusnoc/internal/ha"
)

// haAllowed authenticates the peer node. HA endpoints don't exist unless the
// node runs with a role and a token.
func (s *Server) haAllowed(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if s.HARole == "" || s.Cfg.HAToken == "" {
		notFound(w)
		return false
	}
	key := "ha:" + rateKey(s.clientIP(r))
	if !s.haRate.allow(key) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return false
	}
	if !ha.TokenOK(ha.Bearer(r), s.Cfg.HAToken) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ha"`)
		fail(w, http.StatusUnauthorized, "unauthenticated", "HA token required")
		return false
	}
	return true
}

func (s *Server) haStatus(w http.ResponseWriter, r *http.Request) {
	if !s.haAllowed(w, r) {
		return
	}
	writeJSON(w, 200, ha.Status{Role: s.HARole, Active: true})
}

// haSnapshot streams a consistent copy of the database to the standby.
func (s *Server) haSnapshot(w http.ResponseWriter, r *http.Request) {
	if !s.haAllowed(w, r) {
		return
	}
	dir := s.Cfg.DataDir
	if dir == "" {
		dir = os.TempDir()
	}
	path, err := ha.Snapshot(r.Context(), s.Store.DB, dir)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	defer os.RemoveAll(filepath.Dir(path))
	f, err := os.Open(path) // #nosec G304 -- path created above
	if err != nil {
		storeErr(w, s, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.WriteHeader(200)
	_, _ = io.Copy(w, f)
}
