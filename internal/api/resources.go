package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/monitor"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/probe"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func idStr(id int64) string { return strconv.FormatInt(id, 10) }

func emptyIfNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// ---------- sites ----------

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListSites(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Location string `json:"location"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	if !ok || len(req.Location) > 200 {
		bad(w, "name is required (max 120 characters)")
		return
	}
	site := &store.Site{TenantID: getP(r).TenantID, Name: name, Location: strings.TrimSpace(req.Location)}
	if err := s.Store.CreateSite(r.Context(), site); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "site.create", "site:"+idStr(site.ID), "ok")
	writeJSON(w, 201, site)
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteSite(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "site.delete", "site:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- monitors ----------

type monitorReq struct {
	SiteID    *int64            `json:"site_id"`
	AgentID   *int64            `json:"agent_id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	Target    string            `json:"target"`
	Port      int               `json:"port"`
	IntervalS int               `json:"interval_s"`
	TimeoutMS int               `json:"timeout_ms"`
	Options   map[string]string `json:"options"`
	Tags      string            `json:"tags"`
	Enabled   *bool             `json:"enabled"`
}

func (s *Server) monitorFromReq(ctx context.Context, w http.ResponseWriter, tenantID int64, req monitorReq, m *store.Monitor) bool {
	// Parents this monitor already had: one deleted since is dropped on save instead of making the monitor
	// impossible to edit (a new reference to a missing monitor is still refused).
	stored := map[int64]bool{}
	if ids, err := alert.ParseDependsOn(m.Options["depends_on"]); err == nil {
		for _, id := range ids {
			stored[id] = true
		}
	}
	m.TenantID, m.Name, m.Kind, m.Target, m.Port = tenantID, strings.TrimSpace(req.Name), req.Kind, strings.TrimSpace(req.Target), req.Port
	m.IntervalS, m.TimeoutMS, m.Options, m.Tags = req.IntervalS, req.TimeoutMS, req.Options, strings.TrimSpace(req.Tags)
	if m.IntervalS == 0 {
		m.IntervalS = 30
	}
	if m.TimeoutMS == 0 {
		m.TimeoutMS = min(5000, m.IntervalS*1000)
	}
	if m.Options == nil {
		m.Options = map[string]string{}
	}
	if req.Enabled != nil {
		m.Enabled = *req.Enabled
	}
	if len(m.Tags) > 200 {
		bad(w, "tags too long")
		return false
	}
	if req.SiteID != nil && !s.Store.SiteInTenant(ctx, tenantID, *req.SiteID) {
		bad(w, "site not found")
		return false
	}
	m.SiteID = req.SiteID
	if dep, ok := m.Options["depends_on"]; ok {
		ids, err := alert.ParseDependsOn(dep)
		if err != nil {
			bad(w, err.Error())
			return false
		}
		kept := ids[:0]
		for _, id := range ids {
			if id == m.ID {
				bad(w, "depends_on must list other monitors, not this one")
				return false
			}
			if _, err := s.Store.GetMonitor(ctx, tenantID, id); err != nil {
				if errors.Is(err, store.ErrNotFound) && stored[id] {
					continue
				}
				bad(w, "depends_on monitor not found")
				return false
			}
			kept = append(kept, id)
		}
		ids = kept
		if len(ids) == 0 {
			delete(m.Options, "depends_on")
		} else {
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = idStr(id)
			}
			m.Options["depends_on"] = strings.Join(parts, ",")
		}
	}
	pol := s.policy(tenantID)
	m.AgentID = nil
	if req.AgentID != nil {
		if !s.Store.AgentUsable(ctx, tenantID, *req.AgentID) {
			bad(w, "agent not found or revoked")
			return false
		}
		ap, _, err := s.agentPolicy(ctx, tenantID)
		if err != nil {
			internal(w, s, err)
			return false
		}
		pol, m.AgentID = ap, req.AgentID
	}
	if err := monitor.Validate(m, pol); err != nil {
		bad(w, err.Error())
		return false
	}
	return true
}

type monitorView struct {
	store.Monitor
	Live *monitor.Live `json:"live,omitempty"`
}

func (s *Server) listMonitors(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	list, err := s.Store.ListMonitors(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	live := map[int64]monitor.Live{}
	for _, l := range s.Sched.LiveFor(p.TenantID) {
		live[l.MonitorID] = l
	}
	out := make([]monitorView, 0, len(list))
	for _, m := range list {
		v := monitorView{Monitor: m}
		if l, ok := live[m.ID]; ok {
			v.Live = &l
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) createMonitor(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req monitorReq
	if !decode(w, r, &req) {
		return
	}
	m := &store.Monitor{Enabled: true}
	if !s.monitorFromReq(r.Context(), w, p.TenantID, req, m) {
		return
	}
	if n, _ := s.Store.CountMonitors(r.Context(), p.TenantID); n >= 5000 {
		fail(w, http.StatusConflict, "quota", "monitor limit reached for this tenant (5000)")
		return
	}
	if err := s.Store.CreateMonitor(r.Context(), m); err != nil {
		storeErr(w, s, err)
		return
	}
	s.Sched.Wake()
	s.invalidateCorrelation(p.TenantID)
	s.audit(r, "monitor.create", "monitor:"+idStr(m.ID), "ok")
	writeJSON(w, 201, m)
}

func (s *Server) getMonitor(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	m, err := s.Store.GetMonitor(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	out := map[string]any{"monitor": m}
	if l, win, ok := s.Sched.LiveOne(p.TenantID, id); ok {
		out["live"] = l
		pts := make([]map[string]any, 0, len(win))
		for _, x := range win {
			pt := map[string]any{"t": x.At.UnixMilli(), "ok": !x.Lost}
			if !x.Lost {
				pt["ms"] = float64(x.RTT) / float64(time.Millisecond)
			}
			pts = append(pts, pt)
		}
		out["recent"] = pts
	}
	writeJSON(w, 200, out)
}

func (s *Server) updateMonitor(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.Store.GetMonitor(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req monitorReq
	if !decode(w, r, &req) {
		return
	}
	wasEnabled := cur.Enabled
	if !s.monitorFromReq(r.Context(), w, p.TenantID, req, cur) {
		return
	}
	if err := s.Store.UpdateMonitor(r.Context(), cur); err != nil {
		storeErr(w, s, err)
		return
	}
	s.Sched.Wake()
	s.invalidateCorrelation(p.TenantID)
	if wasEnabled && !cur.Enabled && s.Alerts != nil {
		s.Alerts.MonitorDisabled(context.WithoutCancel(r.Context()), p.TenantID, id)
	}
	s.audit(r, "monitor.update", "monitor:"+idStr(id), "ok")
	writeJSON(w, 200, cur)
}

func (s *Server) deleteMonitor(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	tenantID := getP(r).TenantID
	if err := s.Store.DeleteMonitor(r.Context(), tenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.Sched.Wake()
	s.invalidateCorrelation(tenantID)
	if s.Alerts != nil {
		s.Alerts.MonitorGone(context.WithoutCancel(r.Context()), tenantID, id)
	}
	s.audit(r, "monitor.delete", "monitor:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// testMonitorSpec runs one attempt of an unsaved check and returns what it measured.
func (s *Server) testMonitorSpec(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req monitorReq
	if !decode(w, r, &req) {
		return
	}
	if req.Name == "" {
		req.Name = "test"
	}
	if req.AgentID != nil {
		bad(w, "a test runs from this server; checks assigned to an agent are run by that agent")
		return
	}
	m := &store.Monitor{}
	if !s.monitorFromReq(r.Context(), w, p.TenantID, req, m) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(m.TimeoutMS)*time.Millisecond+2*time.Second)
	defer cancel()
	res, err := s.Sched.TestOnce(ctx, *m)
	if errors.Is(err, monitor.ErrTestBusy) {
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, "busy", err.Error())
		return
	}
	if err != nil {
		bad(w, err.Error())
		return
	}
	s.audit(r, "monitor.test", m.Kind+":"+m.Target, "ok")
	out := map[string]any{"ok": res.OK, "error": res.Error, "detail": res.Detail}
	if res.OK {
		out["rtt_ms"] = float64(res.RTT) / float64(time.Millisecond)
	}
	writeJSON(w, 200, out)
}

func (s *Server) timeRange(r *http.Request, defSpan time.Duration) (int64, int64) {
	now := time.Now().UnixMilli()
	to := queryInt(r, "to", now+1, 0, now+86_400_000)
	from := queryInt(r, "from", to-defSpan.Milliseconds(), 0, to)
	return from, to
}

// maxCSVSamples bounds a samples CSV export: a day of one-second checks.
const maxCSVSamples = 86400

func (s *Server) monitorSamples(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetMonitor(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	from, to := s.timeRange(r, time.Hour)
	csvOut := r.URL.Query().Get("format") == "csv"
	limit := int(queryInt(r, "limit", 5000, 1, 50000))
	if csvOut {
		// An export is the whole range (a day of one-second checks), not the newest page of it.
		limit = int(queryInt(r, "limit", maxCSVSamples, 1, maxCSVSamples))
	}
	rows, err := s.Store.Samples(r.Context(), p.TenantID, id, from, to, limit)
	if err != nil {
		internal(w, s, err)
		return
	}
	if csvOut {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="monitor-`+idStr(id)+`-samples.csv"`)
		cw := newCSV(w)
		cw.row("timestamp_utc", "ok", "rtt_ms", "error")
		for _, x := range rows {
			rtt := ""
			if x.RTTus != nil {
				rtt = strconv.FormatFloat(float64(*x.RTTus)/1000, 'f', 3, 64)
			}
			cw.row(time.UnixMilli(x.TS).UTC().Format(time.RFC3339Nano), strconv.FormatBool(x.OK), rtt, x.Error)
		}
		cw.flush()
		s.audit(r, "export.samples", "monitor:"+idStr(id), "ok")
		return
	}
	writeJSON(w, 200, emptyIfNil(rows))
}

func (s *Server) monitorRollups(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	// Another tenant's id answers 404 like every other object lookup, not an empty list.
	if _, err := s.Store.GetMonitor(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	from, to := s.timeRange(r, 24*time.Hour)
	rows, err := s.Store.Rollups(r.Context(), p.TenantID, id, from, to)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(rows))
}

// SLA is availability over a range. Gaps (no measurement) never count as up.
type SLA struct {
	MonitorID       int64    `json:"monitor_id"`
	Name            string   `json:"name"`
	From            int64    `json:"from"`
	To              int64    `json:"to"`
	Expected        int64    `json:"expected_checks"`
	Measured        int64    `json:"measured_checks"`
	Successful      int64    `json:"successful_checks"`
	AvailabilityPct *float64 `json:"availability_pct"`    // successful / expected (gaps count as unavailable)
	MeasuredUptime  *float64 `json:"measured_uptime_pct"` // successful / measured
	CoveragePct     *float64 `json:"coverage_pct"`        // measured / expected
	Source          string   `json:"source"`
	Note            string   `json:"note,omitempty"`
}

func pct(a, b int64) *float64 {
	if b <= 0 {
		return nil
	}
	v := float64(a) * 100 / float64(b)
	if v > 100 {
		v = 100
	}
	return &v
}

func (s *Server) computeSLA(ctx context.Context, m store.Monitor, from, to int64) SLA {
	start := max(from, m.CreatedAt)
	out := SLA{MonitorID: m.ID, Name: m.Name, From: from, To: to}
	if start >= to {
		out.Note = "monitor did not exist in this range"
		return out
	}
	iv := int64(max(m.IntervalS, 1)) * 1000
	// Checks that have not happened yet are not expected.
	out.Expected = max(min(to, time.Now().UnixMilli())-start, 0) / iv
	var c store.Counts
	// Raw samples are complete from the retention cutoff on, and from the oldest one still stored. A monitor
	// created before the first sample ever written starts before that oldest sample yet lost nothing.
	rawFrom := int64(-1)
	if oldest := s.Store.OldestSample(ctx); oldest > 0 {
		rawFrom = oldest
	}
	if s.Sched != nil && s.Sched.RawRetention > 0 {
		if cut := time.Now().Add(-s.Sched.RawRetention).UnixMilli(); rawFrom < 0 || cut < rawFrom {
			rawFrom = cut
		}
	}
	if rawFrom >= 0 && start >= rawFrom {
		c, _ = s.Store.CountSamples(ctx, m.TenantID, m.ID, start, to)
	} else {
		// Rollups up to the first bucket whose raw samples are all kept, raw samples after it: the newest
		// minutes are not rolled up yet.
		cut := to
		if rawFrom >= 0 {
			cut = min(to, rawFrom+(store.RollupBucketMS-rawFrom%store.RollupBucketMS)%store.RollupBucketMS)
		}
		c, _ = s.Store.CountRollups(ctx, m.TenantID, m.ID, start-start%store.RollupBucketMS, cut)
		if cut < to {
			rc, _ := s.Store.CountSamples(ctx, m.TenantID, m.ID, cut, to)
			c.Sent, c.OK = c.Sent+rc.Sent, c.OK+rc.OK
		}
		out.Note = "computed from 5-minute rollups (raw samples for this range were removed by retention)"
	}
	out.Measured, out.Successful, out.Source = c.Sent, c.OK, c.Source
	if out.Expected < out.Measured {
		out.Expected = out.Measured
	}
	out.AvailabilityPct, out.MeasuredUptime, out.CoveragePct = pct(c.OK, out.Expected), pct(c.OK, c.Sent), pct(c.Sent, out.Expected)
	if !m.Enabled {
		out.Note = strings.TrimSpace(out.Note + " monitor is paused; paused time counts as not measured")
	}
	return out
}

func (s *Server) monitorSLA(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	m, err := s.Store.GetMonitor(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	from, to := s.timeRange(r, 30*24*time.Hour)
	writeJSON(w, 200, s.computeSLA(r.Context(), *m, from, to))
}

// ---------- MTR ----------

func (s *Server) listMTR(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	list, err := s.Store.ListMTRTargets(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	st := map[int64]monitor.MTRStatus{}
	for _, x := range s.MTR.StatusFor(p.TenantID) {
		st[x.TargetID] = x
	}
	out := []map[string]any{}
	for _, t := range list {
		v := map[string]any{"target": t}
		if x, ok := st[t.ID]; ok {
			v["state"], v["error"] = x.State, x.Error
			if x.Snapshot != nil {
				v["rounds"], v["dest_ttl"], v["end_to_end_loss_pct"], v["changes"] = x.Snapshot.Rounds, x.Snapshot.DestTTL, x.Snapshot.EndToEndLoss, len(x.Snapshot.Changes)
			}
		} else if !t.Enabled {
			v["state"] = "paused"
		} else {
			v["state"] = "pending"
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) createMTR(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req struct {
		Name      string `json:"name"`
		Target    string `json:"target"`
		IPv6      bool   `json:"ipv6"`
		IntervalS int    `json:"interval_s"`
		MaxHops   int    `json:"max_hops"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	req.Target = strings.TrimSpace(req.Target)
	if !ok {
		bad(w, "name is required")
		return
	}
	if err := probe.ValidHost(req.Target); err != nil {
		bad(w, err.Error())
		return
	}
	// An address literal names its own family; the IPv6 flag only chooses
	// how a hostname is resolved. A mismatch would trace with the wrong
	// socket and fail on every round.
	if ip := net.ParseIP(req.Target); ip != nil {
		req.IPv6 = ip.To4() == nil
	}
	if req.IntervalS == 0 {
		req.IntervalS = 2
	}
	if req.MaxHops == 0 {
		req.MaxHops = 30
	}
	if req.IntervalS < 1 || req.IntervalS > 300 || req.MaxHops < 1 || req.MaxHops > 64 {
		bad(w, "interval_s must be 1-300 and max_hops 1-64")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if _, err := probe.Resolve(ctx, req.Target, req.IPv6, s.policy(p.TenantID)); err != nil {
		bad(w, probe.CleanError(err))
		return
	}
	t := &store.MTRTarget{TenantID: p.TenantID, Name: name, Target: req.Target, IPv6: req.IPv6, IntervalS: req.IntervalS, MaxHops: req.MaxHops, Enabled: true}
	if err := s.Store.CreateMTRTarget(r.Context(), t); err != nil {
		if errors.Is(err, store.ErrMTRCapacity) {
			fail(w, http.StatusConflict, "mtr_capacity", err.Error())
			return
		}
		storeErr(w, s, err)
		return
	}
	s.MTR.Wake()
	s.audit(r, "mtr.create", "mtr:"+idStr(t.ID), "ok")
	writeJSON(w, 201, t)
}

func (s *Server) getMTR(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	t, err := s.Store.GetMTRTarget(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	out := map[string]any{"target": t}
	if st, ok := s.MTR.StatusOne(p.TenantID, id); ok {
		out["status"] = st
	}
	writeJSON(w, 200, out)
}

func (s *Server) deleteMTR(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteMTRTarget(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.MTR.Wake()
	s.audit(r, "mtr.delete", "mtr:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) mtrHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetMTRTarget(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	from, to := s.timeRange(r, 6*time.Hour)
	rows, err := s.Store.MTRHistory(r.Context(), getP(r).TenantID, id, from, to, int(queryInt(r, "limit", 200, 1, 2000)))
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(rows))
}

func (s *Server) mtrChanges(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetMTRTarget(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	rows, err := s.Store.RouteChanges(r.Context(), getP(r).TenantID, id, int(queryInt(r, "limit", 200, 1, 2000)))
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(rows))
}

// ---------- incidents ----------

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListIncidents(r.Context(), getP(r).TenantID, r.URL.Query().Get("status"), int(queryInt(r, "limit", 100, 1, 1000)))
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	inc, err := s.Store.GetIncident(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	ev, err := s.Store.IncidentEvents(r.Context(), p.TenantID, id)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, map[string]any{"incident": inc, "events": emptyIfNil(ev)})
}

func (s *Server) incidentAction(w http.ResponseWriter, r *http.Request, kind string, do func(ctx context.Context, p *principal, id int64) (string, error)) {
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
	msg, err := do(r.Context(), p, id)
	if err != nil {
		if err == store.ErrNotFound {
			fail(w, http.StatusConflict, "conflict", "incident is not in a state that allows this")
			return
		}
		if strings.HasPrefix(err.Error(), "bad:") {
			bad(w, strings.TrimPrefix(err.Error(), "bad:"))
			return
		}
		internal(w, s, err)
		return
	}
	_ = s.Store.AddIncidentEvent(r.Context(), store.IncidentEvent{TenantID: p.TenantID, IncidentID: id, Kind: kind, Actor: p.actor(), Message: msg})
	if s.Tickets != nil {
		s.Tickets.IncidentChanged(p.TenantID, id, kind, p.User.Name, msg)
	}
	inc, _ := s.Store.GetIncident(r.Context(), p.TenantID, id)
	s.Hub.Publish(hubEvent(p.TenantID, "incident.updated", inc))
	s.audit(r, "incident."+kind, "incident:"+idStr(id), "ok")
	writeJSON(w, 200, inc)
}

type errStr string

func (e errStr) Error() string { return string(e) }

func (s *Server) ackIncident(w http.ResponseWriter, r *http.Request) {
	s.incidentAction(w, r, "acknowledged", func(ctx context.Context, p *principal, id int64) (string, error) {
		return "Acknowledged by " + p.User.Name, s.Store.AckIncident(ctx, p.TenantID, id, p.User.ID)
	})
}

func (s *Server) assignIncident(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	s.incidentAction(w, r, "assigned", func(ctx context.Context, p *principal, id int64) (string, error) {
		u, err := s.Store.TenantUser(ctx, p.TenantID, req.UserID)
		if err != nil {
			return "", errStr("bad:user not found in this tenant")
		}
		return "Assigned to " + u.Name, s.Store.AssignIncident(ctx, p.TenantID, id, u.ID)
	})
}

func (s *Server) noteIncident(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Message string `json:"message"`
	}
	if !decode(w, r, &req) {
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" || utf8.RuneCountInString(msg) > 4000 {
		bad(w, "message is required (max 4000 characters)")
		return
	}
	s.incidentAction(w, r, "note", func(context.Context, *principal, int64) (string, error) { return msg, nil })
}

func (s *Server) resolveIncident(w http.ResponseWriter, r *http.Request) {
	s.incidentAction(w, r, "resolved", func(ctx context.Context, p *principal, id int64) (string, error) {
		if err := s.Store.ResolveIncident(ctx, p.TenantID, id); err != nil {
			return "", err
		}
		// Alerts correlated to this incident are re-checked instead of staying hidden.
		if s.Alerts != nil {
			s.Alerts.RootResolved(context.WithoutCancel(ctx), p.TenantID, id)
		}
		return "Resolved manually by " + p.User.Name, nil
	})
}

// ---------- rules ----------

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListRules(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

type ruleReq struct {
	Name               string  `json:"name"`
	MonitorID          *int64  `json:"monitor_id"`
	Metric             string  `json:"metric"`
	Op                 string  `json:"op"`
	Threshold          float64 `json:"threshold"`
	Window             int     `json:"window"`
	ForCount           int     `json:"for_count"`
	Severity           string  `json:"severity"`
	CooldownS          int     `json:"cooldown_s"`
	ChannelIDs         []int64 `json:"channel_ids"`
	EscalationPolicyID *int64  `json:"escalation_policy_id"`
	Enabled            *bool   `json:"enabled"`
}

func (s *Server) ruleFromReq(ctx context.Context, w http.ResponseWriter, tenantID int64, req ruleReq, rule *store.Rule) bool {
	// Channels the rule already had: one deleted since is dropped on save instead of making the rule
	// impossible to edit (a new reference to a missing channel is still refused).
	stored := map[int64]bool{}
	for _, c := range rule.ChannelIDs {
		stored[c] = true
	}
	rule.TenantID, rule.Name, rule.MonitorID, rule.Metric, rule.Op, rule.Threshold = tenantID, strings.TrimSpace(req.Name), req.MonitorID, req.Metric, req.Op, req.Threshold
	rule.Window, rule.ForCount, rule.Severity, rule.CooldownS, rule.ChannelIDs = req.Window, req.ForCount, req.Severity, req.CooldownS, req.ChannelIDs
	rule.EscalationPolicyID = req.EscalationPolicyID
	if rule.EscalationPolicyID != nil && *rule.EscalationPolicyID > 0 {
		if _, err := s.Store.GetEscalationPolicy(ctx, tenantID, *rule.EscalationPolicyID); err != nil {
			bad(w, "escalation policy not found")
			return false
		}
	} else {
		rule.EscalationPolicyID = nil
	}
	if rule.Window == 0 {
		rule.Window = 10
	}
	if rule.ForCount == 0 {
		rule.ForCount = 3
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if err := alert.ValidRule(rule); err != nil {
		bad(w, err.Error())
		return false
	}
	if rule.MonitorID != nil {
		if _, err := s.Store.GetMonitor(ctx, tenantID, *rule.MonitorID); err != nil {
			bad(w, "monitor not found")
			return false
		}
	}
	if len(rule.ChannelIDs) > 20 {
		bad(w, "at most 20 channels per rule")
		return false
	}
	kept := make([]int64, 0, len(rule.ChannelIDs))
	for _, c := range rule.ChannelIDs {
		if _, err := s.Store.GetChannel(ctx, tenantID, c); err != nil {
			if errors.Is(err, store.ErrNotFound) && stored[c] {
				continue
			}
			bad(w, "channel "+idStr(c)+" not found")
			return false
		}
		kept = append(kept, c)
	}
	if len(kept) != len(rule.ChannelIDs) {
		rule.ChannelIDs = kept
	}
	return true
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req ruleReq
	if !decode(w, r, &req) {
		return
	}
	rule := &store.Rule{Enabled: true}
	if !s.ruleFromReq(r.Context(), w, p.TenantID, req, rule) {
		return
	}
	if err := s.Store.CreateRule(r.Context(), rule); err != nil {
		storeErr(w, s, err)
		return
	}
	s.Alerts.InvalidateRules(p.TenantID)
	s.audit(r, "rule.create", "rule:"+idStr(rule.ID), "ok")
	writeJSON(w, 201, rule)
}

func (s *Server) updateRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.Store.GetRule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req ruleReq
	if !decode(w, r, &req) {
		return
	}
	before := *cur
	wasEnabled := cur.Enabled
	if !s.ruleFromReq(r.Context(), w, p.TenantID, req, cur) {
		return
	}
	if err := s.Store.UpdateRule(r.Context(), cur); err != nil {
		storeErr(w, s, err)
		return
	}
	s.Alerts.InvalidateRules(p.TenantID)
	if wasEnabled && !cur.Enabled {
		s.Alerts.RuleGone(context.WithoutCancel(r.Context()), p.TenantID, *cur, "rule disabled")
	} else if cur.Enabled {
		s.Alerts.RuleChanged(context.WithoutCancel(r.Context()), p.TenantID, before, *cur)
	}
	s.audit(r, "rule.update", "rule:"+idStr(id), "ok")
	writeJSON(w, 200, cur)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	rule, err := s.Store.GetRule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if err := s.Store.DeleteRule(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.Alerts.InvalidateRules(p.TenantID)
	s.Alerts.RuleGone(context.WithoutCancel(r.Context()), p.TenantID, *rule, "rule deleted")
	s.audit(r, "rule.delete", "rule:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- channels ----------

type channelView struct {
	store.Channel
	Summary string `json:"summary"` // non-secret description, e.g. the webhook host
}

func channelSummary(kind string, c notify.Config) string {
	switch kind {
	case notify.KindEmail:
		return c.To + " via " + c.SMTPHost
	case notify.KindTelegram:
		return "chat " + c.ChatID
	}
	if i := strings.Index(c.URL, "://"); i >= 0 {
		rest := c.URL[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	return ""
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListChannels(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := []channelView{}
	for _, c := range list {
		v := channelView{Channel: c}
		if raw, err := s.Box.Open(c.ConfigEnc, alert.ChannelAAD(c.ID)); err == nil {
			var cfg notify.Config
			if json.Unmarshal([]byte(raw), &cfg) == nil {
				v.Summary = channelSummary(c.Kind, cfg)
			}
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

type channelReq struct {
	Name    string        `json:"name"`
	Kind    string        `json:"kind"`
	Config  notify.Config `json:"config"`
	Enabled *bool         `json:"enabled"`
}

func (s *Server) sealChannel(ctx context.Context, tenantID, id int64, cfg notify.Config) error {
	b, _ := json.Marshal(cfg) // #nosec G117 -- marshalled only to be encrypted by the secret box below
	enc, err := s.Box.Seal(string(b), alert.ChannelAAD(id))
	if err != nil {
		return err
	}
	return s.Store.SetChannelConfig(ctx, tenantID, id, enc)
}

func (s *Server) createChannel(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req channelReq
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required")
		return
	}
	if err := notify.Validate(req.Kind, req.Config); err != nil {
		bad(w, err.Error())
		return
	}
	c := &store.Channel{TenantID: p.TenantID, Name: name, Kind: req.Kind, Enabled: req.Enabled == nil || *req.Enabled}
	if err := s.Store.CreateChannel(r.Context(), c); err != nil {
		storeErr(w, s, err)
		return
	}
	if err := s.sealChannel(r.Context(), p.TenantID, c.ID, req.Config); err != nil {
		_ = s.Store.DeleteChannel(r.Context(), p.TenantID, c.ID)
		internal(w, s, err)
		return
	}
	s.audit(r, "channel.create", "channel:"+idStr(c.ID), "ok")
	writeJSON(w, 201, channelView{Channel: *c, Summary: channelSummary(c.Kind, req.Config)})
}

// updateChannel replaces name/enabled, and the config only when one is sent
// (secrets are write-only and never returned).
func (s *Server) updateChannel(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	c, err := s.Store.GetChannel(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req struct {
		Name    string         `json:"name"`
		Config  *notify.Config `json:"config"`
		Enabled *bool          `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Name != "" {
		name, ok := cleanName(req.Name, 120)
		if !ok {
			bad(w, "invalid name")
			return
		}
		c.Name = name
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.Config != nil {
		if err := notify.Validate(c.Kind, *req.Config); err != nil {
			bad(w, err.Error())
			return
		}
		if err := s.sealChannel(r.Context(), p.TenantID, id, *req.Config); err != nil {
			internal(w, s, err)
			return
		}
	}
	if _, err := s.Store.DB.ExecContext(r.Context(), `UPDATE channels SET name = ?, enabled = ? WHERE id = ? AND tenant_id = ?`, c.Name, boolInt(c.Enabled), id, p.TenantID); err != nil {
		internal(w, s, err)
		return
	}
	s.audit(r, "channel.update", "channel:"+idStr(id), "ok")
	writeJSON(w, 200, c)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteChannel(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "channel.delete", "channel:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetChannel(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if !s.Alerts.AllowNotification(p.TenantID) {
		w.Header().Set("Retry-After", "2")
		s.audit(r, "channel.test", "channel:"+idStr(id), "rate_limited")
		fail(w, http.StatusTooManyRequests, "rate_limited", "tenant notification limit reached")
		return
	}
	d, err := s.Queue.DeliverTest(ctx, p.TenantID, id, notify.Message{Event: "test", Title: "NocTower test notification", Severity: "info", Status: "test",
		Body: "Sent by " + p.User.Name + " from the channel settings page.", At: time.Now(), Demo: s.Cfg.Demo})
	if errors.Is(err, alert.ErrTestBusy) {
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, "busy", err.Error())
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "notification worker unavailable")
		return
	}
	s.audit(r, "channel.test", "channel:"+idStr(id), d.Status)
	writeJSON(w, 200, d)
}

func (s *Server) listDeliveries(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListDeliveries(r.Context(), getP(r).TenantID, int(queryInt(r, "limit", 100, 1, 1000)))
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

// ---------- maintenance ----------

func (s *Server) listMaintenance(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListMaintenance(r.Context(), getP(r).TenantID, store.Now()-7*24*3600*1000)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

func (s *Server) createMaintenance(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req struct {
		Name       string  `json:"name"`
		StartsAt   int64   `json:"starts_at"`
		EndsAt     int64   `json:"ends_at"`
		MonitorIDs []int64 `json:"monitor_ids"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	if !ok || req.EndsAt <= req.StartsAt || req.EndsAt-req.StartsAt > 30*24*3600*1000 || req.EndsAt < store.Now() {
		bad(w, "name, and a future window of at most 30 days, are required")
		return
	}
	for _, id := range req.MonitorIDs {
		if _, err := s.Store.GetMonitor(r.Context(), p.TenantID, id); err != nil {
			bad(w, "monitor "+idStr(id)+" not found")
			return
		}
	}
	m := &store.Maintenance{TenantID: p.TenantID, Name: name, StartsAt: req.StartsAt, EndsAt: req.EndsAt, MonitorIDs: req.MonitorIDs, CreatedBy: p.User.ID}
	if err := s.Store.CreateMaintenance(r.Context(), m); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "maintenance.create", "maintenance:"+idStr(m.ID), "ok")
	writeJSON(w, 201, m)
}

func (s *Server) deleteMaintenance(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteMaintenance(r.Context(), getP(r).TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "maintenance.delete", "maintenance:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// ---------- users, roles, tokens ----------

// userRow is a user as listed to administrators, with where the account signs in.
type userRow struct {
	store.User
	AuthSource string `json:"auth_source"` // local, saml or ldap
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	tenant := getP(r).TenantID
	list, err := s.Store.ListUsers(r.Context(), tenant)
	if err != nil {
		internal(w, s, err)
		return
	}
	sources, err := s.Store.UserAuthSources(r.Context(), tenant)
	if err != nil {
		internal(w, s, err)
		return
	}
	out := make([]userRow, 0, len(list))
	for _, u := range list {
		src := sources[u.ID]
		if src == "" {
			src = "local"
		}
		out = append(out, userRow{User: u, AuthSource: src})
	}
	writeJSON(w, 200, out)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	name, ok := cleanName(req.Name, 120)
	if !ok || !validEmail(req.Email) || !store.ValidRole(req.Role) {
		bad(w, "name, a valid email and a valid role are required")
		return
	}
	if auth.RoleRank(req.Role) > auth.RoleRank(p.User.Role) {
		fail(w, http.StatusForbidden, "forbidden", "you cannot grant a role above your own")
		return
	}
	if !s.roleAllowedHere(r.Context(), w, p.TenantID, req.Role) {
		return
	}
	// An email domain that another tenant owns (sso_domains) is that organization's, as for single sign-on
	// provisioning: an administrator elsewhere must not take its addresses. Same answer as a used address.
	owner, err := s.Store.SSOTenantByDomain(r.Context(), req.Email[strings.LastIndexByte(req.Email, '@')+1:])
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internal(w, s, err)
		return
	}
	if err == nil && owner != p.TenantID && !p.can(auth.PermTenantsManage) {
		bad(w, "this email cannot be used")
		return
	}
	if err := auth.PasswordPolicy(req.Password, req.Email); err != nil {
		bad(w, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		internal(w, s, err)
		return
	}
	u := &store.User{TenantID: p.TenantID, Email: req.Email, Name: name, Role: req.Role, PasswordHash: hash}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		// Emails are unique across all tenants; saying "already exists" would tell a tenant admin which addresses
		// have accounts in other tenants.
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			bad(w, "this email cannot be used")
			return
		}
		storeErr(w, s, err)
		return
	}
	s.audit(r, "user.create", "user:"+idStr(u.ID)+" role:"+u.Role, "ok")
	writeJSON(w, 201, u)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	u, err := s.Store.TenantUser(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req struct {
		Role     string `json:"role"`
		Disabled *bool  `json:"disabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if u.ID == p.User.ID {
		fail(w, http.StatusForbidden, "forbidden", "you cannot change your own role or disable yourself")
		return
	}
	// Below super admin, peers are off limits too: one tenant admin must not disable or demote another.
	if rank, own := auth.RoleRank(u.Role), auth.RoleRank(p.User.Role); rank > own || (rank == own && p.User.Role != store.RoleSuperAdmin) {
		fail(w, http.StatusForbidden, "forbidden", "you cannot change a user at or above your own role")
		return
	}
	role := u.Role
	if req.Role != "" {
		if !store.ValidRole(req.Role) || auth.RoleRank(req.Role) > auth.RoleRank(p.User.Role) {
			fail(w, http.StatusForbidden, "forbidden", "invalid role or above your own")
			return
		}
		if req.Role != u.Role && !s.roleAllowedHere(r.Context(), w, p.TenantID, req.Role) {
			return
		}
		role = req.Role
	}
	disabled := u.Disabled
	if req.Disabled != nil {
		disabled = *req.Disabled
	}
	if err := s.Store.UpdateUserRole(r.Context(), p.TenantID, id, role, disabled); err != nil {
		storeErr(w, s, err)
		return
	}
	if disabled || role != u.Role {
		_ = s.Store.DeleteUserSessions(r.Context(), id, "") // force re-login with the new rights
	}
	s.audit(r, "user.update", "user:"+idStr(id)+" role:"+role+" disabled:"+strconv.FormatBool(disabled), "ok")
	u.Role, u.Disabled = role, disabled
	writeJSON(w, 200, u)
}

func (s *Server) roles(w http.ResponseWriter, r *http.Request) {
	out := []map[string]any{}
	for _, role := range store.Roles {
		out = append(out, map[string]any{"role": role, "permissions": auth.RolePermissions(role)})
	}
	writeJSON(w, 200, map[string]any{"roles": out, "token_scopes": auth.TokenScopes})
}

// listTokens hides tokens whose owner ranks above the caller, such as a super admin's in their home tenant.
func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	list, err := s.Store.ListTokens(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	users, err := s.Store.ListUsers(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	rank := map[int64]int{}
	for _, u := range users {
		rank[u.ID] = auth.RoleRank(u.Role)
	}
	own := auth.RoleRank(p.User.Role)
	out := []store.APIToken{}
	for _, t := range list {
		if rank[t.UserID] <= own {
			out = append(out, t)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	if p.Token != nil {
		fail(w, http.StatusForbidden, "forbidden", "API tokens cannot create tokens")
		return
	}
	var req struct {
		Name      string   `json:"name"`
		Scopes    []string `json:"scopes"`
		ExpiresIn int      `json:"expires_in_days"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 80)
	if !ok || len(req.Scopes) == 0 || req.ExpiresIn < 0 || req.ExpiresIn > 365 {
		bad(w, "name, at least one scope and expires_in_days 0-365 are required")
		return
	}
	scopes := make([]string, 0, len(auth.TokenScopes))
	for _, sc := range req.Scopes {
		if !auth.ValidScope(sc) || !auth.RoleHas(p.User.Role, auth.Permission(sc)) {
			bad(w, "scope "+sc+" is not valid for your role")
			return
		}
		// Scopes are a set: a repeated one is stored once, so a long list can't bloat the token.
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	req.Scopes = scopes
	// A token acts as its owner in the owner's tenant; one made while a super admin is switched to another tenant
	// would be stored there and never authenticate.
	if p.TenantID != p.User.TenantID {
		bad(w, "switch back to your own tenant to create an API token")
		return
	}
	prefix := strings.ToLower(auth.RandomToken(6))[:8]
	raw := "nct_" + prefix + "_" + auth.RandomToken(32)
	t := &store.APIToken{TenantID: p.TenantID, UserID: p.User.ID, Name: name, Prefix: prefix, TokenHash: auth.HashToken(raw), Scopes: req.Scopes}
	if req.ExpiresIn > 0 {
		t.ExpiresAt = store.Now() + int64(req.ExpiresIn)*24*3600*1000
	}
	if err := s.Store.CreateToken(r.Context(), t); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "token.create", "token:"+t.Prefix, "ok")
	writeJSON(w, 201, map[string]any{"token": raw, "info": t, "note": "Copy this token now; it is not shown again."})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	p := getP(r)
	t, err := s.Store.TenantToken(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if owner, err := s.Store.TenantUser(r.Context(), t.TenantID, t.UserID); err == nil && auth.RoleRank(owner.Role) > auth.RoleRank(p.User.Role) {
		fail(w, http.StatusForbidden, "forbidden", "you cannot revoke a token of a user above your own role")
		return
	}
	if err := s.Store.RevokeToken(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "token.revoke", "token:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAudit(r.Context(), getP(r).TenantID, queryInt(r, "before", 0, 0, 1<<62), int(queryInt(r, "limit", 100, 1, 1000)), r.URL.Query().Get("action"))
	if err != nil {
		internal(w, s, err)
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit.csv"`)
		cw := newCSV(w)
		cw.row("timestamp_utc", "actor", "action", "target", "ip", "outcome")
		for _, e := range list {
			cw.row(time.UnixMilli(e.TS).UTC().Format(time.RFC3339), e.Actor, e.Action, e.Target, e.IP, e.Outcome)
		}
		cw.flush()
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListTenants(r.Context())
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, emptyIfNil(list))
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		// MSP creates a managed service provider; ParentID creates a customer of one. Both are optional.
		MSP      bool   `json:"msp"`
		ParentID *int64 `json:"parent_tenant_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required")
		return
	}
	if req.MSP && req.ParentID != nil {
		bad(w, "an MSP cannot have a parent tenant")
		return
	}
	var t *store.Tenant
	var err error
	switch {
	case req.ParentID != nil:
		t, err = s.Store.CreateChildTenant(r.Context(), *req.ParentID, name, slugify(name))
		if !s.childCreated(w, r, t, err) {
			return
		}
	case req.MSP:
		t, err = s.Store.CreateMSP(r.Context(), name, slugify(name))
	default:
		t, err = s.Store.CreateTenant(r.Context(), name, slugify(name))
	}
	if err != nil {
		storeErr(w, s, err)
		return
	}
	target := "tenant:" + idStr(t.ID)
	if t.MSP {
		target += " msp"
	}
	if t.ParentID != nil {
		target += " parent:" + idStr(*t.ParentID)
	}
	s.auditPlatform(r, "tenant.create", target, "ok")
	writeJSON(w, 201, t)
}

// setTenantTargets limits which addresses a tenant's monitors and MTR targets
// may reach, on top of the server-wide policy. Super admins only. An empty
// list removes the limit.
func (s *Server) setTenantTargets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		bad(w, "bad id")
		return
	}
	var req struct {
		Allow []string `json:"allow"`
	}
	if !decode(w, r, &req) {
		return
	}
	if s.Scopes == nil {
		fail(w, http.StatusNotImplemented, "not_supported", "target scopes are not enabled on this server")
		return
	}
	if _, err := s.Store.GetTenant(r.Context(), id); err != nil {
		storeErr(w, s, err)
		return
	}
	pfx, err := policy.ParseScope(req.Allow)
	if err != nil {
		bad(w, "allow: "+err.Error())
		return
	}
	allow := make([]string, 0, len(pfx))
	for _, p := range pfx {
		allow = append(allow, p.String())
	}
	if err := s.Store.SetTenantTargets(r.Context(), id, allow); err != nil {
		storeErr(w, s, err)
		return
	}
	if err := s.Scopes.Set(id, allow); err != nil {
		internal(w, s, err)
		return
	}
	s.Sched.RestartTenant(id)
	s.MTR.RestartTenant(id)
	// Syslog, traps and flows from devices outside the new scope stop now, not at the next periodic reload.
	s.reloadDeviceSources(r)
	if s.Flows != nil {
		s.Flows.Reload(r.Context())
	}
	s.auditPlatform(r, "tenant.targets", "tenant:"+idStr(id)+" allow="+strings.Join(allow, ","), "ok")
	t, err := s.Store.GetTenant(r.Context(), id)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, t)
}
