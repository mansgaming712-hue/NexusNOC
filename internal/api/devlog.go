package api

import (
	"net/http"

	"github.com/mansgaming712-hue/nexusnoc/internal/devlog"
)

// deviceEvents lists the syslog messages and SNMP traps received from the
// tenant's enrolled SNMP devices, newest first.
func (s *Server) deviceEvents(w http.ResponseWriter, r *http.Request) {
	f := devlog.Filter{
		Device:      queryInt(r, "device_id", 0, 0, 1<<62),
		MaxSeverity: int(queryInt(r, "max_severity", -1, -1, 7)),
		Before:      queryInt(r, "before_id", 0, 0, 1<<62),
		Limit:       int(queryInt(r, "limit", 100, 1, 500)),
	}
	switch k := r.URL.Query().Get("kind"); k {
	case "", devlog.KindSyslog, devlog.KindTrap:
		f.Kind = k
	default:
		bad(w, "kind must be syslog or trap")
		return
	}
	list, err := devlog.List(r.Context(), s.Store.DB, getP(r).TenantID, f)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":    list,
		"listening": map[string]bool{"syslog": s.DevLog != nil && s.DevLog.Syslog.Load(), "trap": s.DevLog != nil && s.DevLog.Trap.Load()},
	})
}
