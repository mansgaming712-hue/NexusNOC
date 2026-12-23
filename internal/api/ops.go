package api

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/hub"
	"github.com/mansgaming712-hue/noctower/internal/pqtls"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/version"
)

func hubEvent(tenantID int64, typ string, data any) hub.Event {
	return hub.Event{TenantID: tenantID, Type: typ, Data: data}
}

// csvWriter neutralises spreadsheet formulas (CSV injection) in every cell.
type csvWriter struct{ w *csv.Writer }

func newCSV(w io.Writer) *csvWriter { return &csvWriter{w: csv.NewWriter(w)} }

func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (c *csvWriter) row(cells ...string) {
	for i := range cells {
		cells[i] = safeCell(cells[i])
	}
	_ = c.w.Write(cells)
}

func (c *csvWriter) flush() { c.w.Flush() }

// WriteFailingNotReady is how long sample writes may fail before /readyz
// reports the instance not ready.
var WriteFailingNotReady = 30 * time.Second

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.DB.PingContext(ctx); err != nil {
		fail(w, http.StatusServiceUnavailable, "not_ready", "database unavailable")
		return
	}
	// A ping only shows the file opens; failing writes mean samples pile up.
	if d := s.Sched.WriteFailingFor(); d > WriteFailingNotReady {
		fail(w, http.StatusServiceUnavailable, "not_ready", fmt.Sprintf("sample writes failing for %ds", int(d.Seconds())))
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ready"})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	ctx := r.Context()
	live := s.Sched.LiveFor(p.TenantID)
	counts := map[string]int{"up": 0, "down": 0, "degraded": 0, "pending": 0}
	for _, l := range live {
		counts[l.Status]++
	}
	mons, _ := s.Store.ListMonitors(ctx, p.TenantID)
	paused := 0
	for _, m := range mons {
		if !m.Enabled {
			paused++
		}
	}
	active, _ := s.Store.ListIncidents(ctx, p.TenantID, "active", 50)
	mtrs := s.MTR.StatusFor(p.TenantID)
	sort.Slice(mtrs, func(i, j int) bool { return mtrs[i].Name < mtrs[j].Name })
	maint, _ := s.Store.ListMaintenance(ctx, p.TenantID, store.Now())
	writeJSON(w, 200, map[string]any{
		"monitors": map[string]any{"total": len(mons), "paused": paused, "by_status": counts},
		"live":     emptyIfNil(live), "incidents": emptyIfNil(active), "mtr": emptyIfNil(mtrs),
		"maintenance": emptyIfNil(maint), "demo": s.Cfg.Demo, "generated_at": time.Now().UnixMilli(),
	})
}

// How often an open live-update stream re-checks its caller: own tenant, and a switched-into tenant.
const (
	LiveRecheck         = 60 * time.Second
	LiveRecheckSwitched = 5 * time.Second
)

// Live-update stream caps: instance-wide and per tenant.
const (
	MaxLiveStreams          = 2000
	MaxLiveStreamsPerTenant = 250
)

// events streams live updates for the caller's tenant (Server-Sent Events).
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "internal", "streaming unsupported")
		return
	}
	p := getP(r)
	select {
	case <-s.streamsDone:
		fail(w, http.StatusServiceUnavailable, "shutting_down", "the server is shutting down")
		return
	default:
	}
	// One tenant cannot take every live slot on the instance; the caps are checked and taken atomically.
	ch, cancel, ok := s.Hub.SubscribeLimited(p.TenantID, MaxLiveStreams, MaxLiveStreamsPerTenant)
	if !ok {
		fail(w, http.StatusServiceUnavailable, "busy", "too many live connections")
		return
	}
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	// The first frame names the tenant the stream serves. A browser's EventSource can't send the tenant header, so a
	// tab pinned to one tenant checks this and reloads when its session moved elsewhere (a switch in another tab).
	_, _ = fmt.Fprintf(w, "retry: 3000\n\nevent: tenant\ndata: %d\n\n", p.TenantID)
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	// Re-check the session periodically so a revoked session stops streaming. A stream in a tenant other than the
	// caller's own (a super admin's or MSP's switch) is re-checked more often: losing that tenant (the customer moved
	// to another MSP, two-factor turned off) must stop its live events quickly, not a minute later.
	every := LiveRecheck
	if p.switched() {
		every = LiveRecheckSwitched
		if s.liveRecheckSwitched > 0 {
			every = s.liveRecheckSwitched
		}
	}
	recheck := time.NewTicker(every)
	defer recheck.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.streamsDone:
			return
		case b := <-ch:
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
				return
			}
			fl.Flush()
		case <-ping.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		case <-recheck.C:
			if np, _ := s.authenticate(r); np == nil || np.TenantID != p.TenantID {
				return
			}
		}
	}
}

func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	m := &s.Sched.M
	probes := m.Probes.Load()
	var avgDelay float64
	if probes > 0 {
		avgDelay = float64(m.DelayTotalUS.Load()) / float64(probes) / 1000
	}
	out := map[string]any{
		"version": version.Version, "commit": version.Commit, "go": runtime.Version(), "uptime_s": int(time.Since(s.started).Seconds()),
		"demo":         s.Cfg.Demo,
		"capabilities": map[string]any{"raw_icmp": s.RawSocket, "mtr": s.RawSocket, "asn_lookup": s.Cfg.ASNLookup},
		"crypto":       cryptoSummary(s.Cfg.Transport.Mode, s.Cfg.PublicURL),
		"retention":    map[string]any{"raw_days": int(s.Cfg.RawRetention.Hours() / 24), "aggregate_days": int(s.Cfg.AggRetention.Hours() / 24)},
	}
	// Scheduler, notification, live-stream and storage counters cover every tenant, so only platform admins see them.
	if getP(r).can(auth.PermSettingsManage) {
		out["scheduler"] = map[string]any{"workers": s.Sched.Workers(), "running_loops": m.Running.Load(), "in_flight": m.InFlight.Load(),
			"probes_total": probes, "probe_failures_total": m.ProbeFails.Load(), "missed_ticks_total": m.Missed.Load(),
			"avg_schedule_delay_ms": avgDelay, "max_schedule_delay_ms": float64(m.DelayMaxUS.Load()) / 1000,
			"write_queue": s.Sched.QueueDepth(), "writes_ok_total": m.WritesOK.Load(), "writes_failed_total": m.WritesFailed.Load(), "writes_dropped_total": m.WriteDropped.Load(),
			"write_pending": m.WritePending.Load(), "write_failing_s": int(s.Sched.WriteFailingFor().Seconds())}
		out["notifications"] = map[string]any{"queue": s.Queue.Pending(), "sent_total": s.Queue.Sent.Load(), "failed_total": s.Queue.Failed.Load(), "dropped_total": s.Queue.Dropped.Load()}
		out["live"] = map[string]any{"subscribers": s.Hub.Subscribers(), "sent_total": s.Hub.Sent.Load(), "dropped_total": s.Hub.Dropped.Load()}
		if st, err := s.Store.StorageStats(r.Context()); err == nil {
			out["storage"] = st
		}
	}
	writeJSON(w, 200, out)
}

// Metrics contain instance-wide counters and use a dedicated scrape credential.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.Cfg.MetricsToken == "" {
		notFound(w)
		return
	}
	tok, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !bearer || !auth.EqualHash(auth.HashToken(tok), auth.HashToken(s.Cfg.MetricsToken)) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		fail(w, http.StatusUnauthorized, "unauthenticated", "metrics token required")
		return
	}
	m := &s.Sched.M
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	line := func(name, help, typ string, v any) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, typ, name, v)
	}
	if s.SNMP != nil {
		line("noctower_snmp_poll_cycles_total", "SNMP collection cycles with a persisted result.", "counter", s.SNMP.M.Polls.Load())
		line("noctower_snmp_poll_failures_total", "Persisted cycles reporting an unsuccessful SNMP poll.", "counter", s.SNMP.M.Failed.Load())
		line("noctower_snmp_in_flight", "Devices being polled by SNMP workers.", "gauge", s.SNMP.M.InFlight.Load())
		line("noctower_snmp_interface_samples_total", "Interface observations committed by SNMP workers.", "counter", s.SNMP.M.InterfaceSamples.Load())
		line("noctower_snmp_store_errors_total", "SNMP worker database errors.", "counter", s.SNMP.M.StoreErrors.Load())
	}
	if d := s.DevLog; d != nil {
		line("noctower_device_events_received_total", "Syslog and trap packets received.", "counter", d.M.Received.Load())
		line("noctower_device_events_stored_total", "Syslog messages and traps stored.", "counter", d.M.Stored.Load())
		line("noctower_device_events_unknown_source_total", "Packets dropped: source is not an enrolled, in-scope SNMP device.", "counter", d.M.Unknown.Load())
		line("noctower_device_events_tenant_conflicts_total", "Packets kept from an address enrolled in more than one tenant.", "counter", d.M.Conflicts.Load())
		line("noctower_device_events_bad_community_total", "Traps dropped for a community that does not match the device.", "counter", d.M.BadCommunity.Load())
		line("noctower_device_events_unsupported_total", "SNMPv3 traps and informs dropped.", "counter", d.M.Unsupported.Load())
		line("noctower_device_events_malformed_total", "Packets dropped as unreadable.", "counter", d.M.Malformed.Load())
		line("noctower_device_events_rate_limited_total", "Packets dropped by the per-source rate limit.", "counter", d.M.RateLimited.Load())
		line("noctower_device_events_queue_full_total", "Packets dropped because the write queue was full.", "counter", d.M.QueueFull.Load())
		line("noctower_device_events_store_errors_total", "Failed event batch writes.", "counter", d.M.StoreErrors.Load())
	}
	if f := s.Flows; f != nil {
		line("noctower_flow_packets_received_total", "NetFlow, IPFIX and sFlow packets received.", "counter", f.M.Received.Load())
		line("noctower_flow_unknown_source_total", "Flow packets dropped: source is not one tenant's enrolled, in-scope exporter.", "counter", f.M.Unknown.Load())
		line("noctower_flow_rate_limited_total", "Flow packets dropped by the per-exporter rate limit.", "counter", f.M.RateLimited.Load())
		line("noctower_flow_unsupported_total", "Flow packets in no supported format.", "counter", f.M.Unsupported.Load())
		line("noctower_flow_malformed_total", "Flow packets with an invalid structure.", "counter", f.M.Malformed.Load())
		line("noctower_flow_no_template_total", "NetFlow v9 and IPFIX data sets received before their template.", "counter", f.M.NoTemplate.Load())
		line("noctower_flow_templates_refused_total", "Templates, domains or samplers refused by a cap.", "counter", f.M.TemplatesRefused.Load())
		line("noctower_flow_records_total", "Flow records counted.", "counter", f.M.Records.Load())
		line("noctower_flow_records_invalid_total", "Flow records without addresses or counters.", "counter", f.M.Invalid.Load())
		line("noctower_flow_records_truncated_total", "Flow records past the per-packet cap.", "counter", f.M.Truncated.Load())
		line("noctower_flow_records_overflow_total", "Flow records dropped because too many minutes were open.", "counter", f.M.Overflow.Load())
		line("noctower_flow_rows_stored_total", "Per-minute flow rows stored.", "counter", f.M.Rows.Load())
		line("noctower_flow_store_errors_total", "Failed flow row writes.", "counter", f.M.StoreErrors.Load())
		line("noctower_flow_listeners", "Running flow listeners.", "gauge", f.Listening.Load())
	}
	line("noctower_probes_total", "Probe attempts completed.", "counter", m.Probes.Load())
	line("noctower_probe_failures_total", "Probe attempts that failed.", "counter", m.ProbeFails.Load())
	line("noctower_scheduler_missed_ticks_total", "Scheduled attempts skipped because the previous attempt or the worker pool was busy.", "counter", m.Missed.Load())
	line("noctower_scheduler_delay_seconds_sum", "Sum of delays between scheduled and actual start.", "counter", float64(m.DelayTotalUS.Load())/1e6)
	line("noctower_scheduler_delay_seconds_max", "Largest scheduling delay observed.", "gauge", float64(m.DelayMaxUS.Load())/1e6)
	line("noctower_scheduler_loops", "Running monitor loops.", "gauge", m.Running.Load())
	line("noctower_scheduler_in_flight", "Probe attempts in progress.", "gauge", m.InFlight.Load())
	line("noctower_scheduler_workers", "Worker pool size.", "gauge", s.Sched.Workers())
	line("noctower_write_queue_depth", "Samples waiting to be written.", "gauge", s.Sched.QueueDepth())
	line("noctower_writes_total", "Samples written.", "counter", m.WritesOK.Load())
	line("noctower_write_failures_total", "Sample write attempts that failed (each is retried with backoff).", "counter", m.WritesFailed.Load())
	line("noctower_write_dropped_total", "Samples discarded at capacity, on stale monitor ownership, or after failed shutdown writes.", "counter", m.WriteDropped.Load())
	line("noctower_write_pending", "Samples held for retry after a failed write.", "gauge", m.WritePending.Load())
	line("noctower_write_failing_seconds", "How long sample writes have been failing; 0 when healthy.", "gauge", s.Sched.WriteFailingFor().Seconds())
	line("noctower_notifications_sent_total", "Notifications delivered.", "counter", s.Queue.Sent.Load())
	line("noctower_notifications_failed_total", "Notifications that failed after retries.", "counter", s.Queue.Failed.Load())
	line("noctower_notifications_dropped_total", "Notifications dropped because the queue was full.", "counter", s.Queue.Dropped.Load())
	line("noctower_notification_queue_depth", "Notifications waiting.", "gauge", s.Queue.Pending())
	line("noctower_sse_subscribers", "Live event subscribers.", "gauge", s.Hub.Subscribers())
	line("noctower_sse_dropped_total", "Live events dropped for slow subscribers.", "counter", s.Hub.Dropped.Load())
	line("noctower_go_goroutines", "Goroutines.", "gauge", runtime.NumGoroutine())
	line("noctower_go_heap_bytes", "Heap in use.", "gauge", ms.HeapInuse)
	line("noctower_uptime_seconds", "Process uptime.", "gauge", int(time.Since(s.started).Seconds()))
}

// slaReport returns availability for every monitor in the tenant.
func (s *Server) slaReport(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	from, to := s.timeRange(r, 30*24*time.Hour)
	mons, err := s.Store.ListMonitors(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	rows := make([]SLA, 0, len(mons))
	for _, m := range mons {
		rows = append(rows, s.computeSLA(r.Context(), m, from, to))
	}
	if r.URL.Query().Get("format") == "pdf" {
		data, err := s.buildSLAPDF(r.Context(), p.TenantID, from, to)
		if err != nil {
			internal(w, s, err)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="sla-report.pdf"`)
		_, _ = w.Write(data)
		s.audit(r, "export.sla.pdf", "", "ok")
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="sla-report.csv"`)
		cw := newCSV(w)
		cw.row("monitor", "from_utc", "to_utc", "expected_checks", "measured_checks", "successful_checks", "availability_pct", "measured_uptime_pct", "coverage_pct", "source", "note")
		f := func(p *float64) string {
			if p == nil {
				return ""
			}
			return fmt.Sprintf("%.4f", *p)
		}
		for _, x := range rows {
			cw.row(x.Name, time.UnixMilli(x.From).UTC().Format(time.RFC3339), time.UnixMilli(x.To).UTC().Format(time.RFC3339),
				fmt.Sprint(x.Expected), fmt.Sprint(x.Measured), fmt.Sprint(x.Successful), f(x.AvailabilityPct), f(x.MeasuredUptime), f(x.CoveragePct), x.Source, x.Note)
		}
		cw.flush()
		s.audit(r, "export.sla", "", "ok")
		return
	}
	writeJSON(w, 200, map[string]any{"from": from, "to": to, "monitors": rows,
		"method": "availability = successful checks / expected checks; periods without measurements count as unavailable. measured_uptime ignores gaps; coverage shows how much of the period was measured."})
}

// ispReport assembles measured evidence for one monitor (and optionally one
// MTR target) over a period, to hand to an ISP. It states what was measured
// and what was not; it does not assign blame.
func (s *Server) ispReport(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	ctx := r.Context()
	id := queryInt(r, "monitor_id", 0, 0, 1<<62)
	m, err := s.Store.GetMonitor(ctx, p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	from, to := s.timeRange(r, 24*time.Hour)
	if r.URL.Query().Get("format") == "pdf" {
		mid := queryInt(r, "mtr_id", 0, 0, 1<<62)
		data, err := s.buildISPPDF(ctx, p.TenantID, m.ID, mid, from, to)
		if err != nil {
			internal(w, s, err)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="isp-evidence-report.pdf"`)
		_, _ = w.Write(data)
		s.audit(r, "report.isp.pdf", "monitor:"+idStr(m.ID), "ok")
		return
	}
	sla := s.computeSLA(ctx, *m, from, to)
	roll, err := s.Store.Rollups(ctx, p.TenantID, m.ID, from, to)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var worst []store.Rollup
	for _, x := range roll {
		if x.Sent > 0 && x.Recv < x.Sent {
			worst = append(worst, x)
		}
	}
	sort.Slice(worst, func(i, j int) bool {
		return float64(worst[i].Sent-worst[i].Recv)/float64(worst[i].Sent) > float64(worst[j].Sent-worst[j].Recv)/float64(worst[j].Sent)
	})
	if len(worst) > 20 {
		worst = worst[:20]
	}
	mine, err := s.Store.MonitorIncidentsBetween(ctx, p.TenantID, m.ID, from, to)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	out := map[string]any{
		"title":   "Network evidence report: " + m.Name,
		"monitor": m, "from": from, "to": to, "generated_at": time.Now().UnixMilli(), "demo": s.Cfg.Demo || m.Demo,
		"availability": sla, "worst_loss_buckets": emptyIfNil(worst), "incidents": emptyIfNil(mine),
		"limitations": []string{
			"Local measurements reflect this instance. Additional targets and the public prefix are operator selections. Coincident events do not establish causation.",
			"Timeline includes the 20 highest-loss buckets, up to 200 route changes, up to 32 recent interface samples, and up to 50 public updates from one collector in the final hour.",
			"Loss at an intermediate MTR hop that does not continue to later hops usually reflects ICMP rate limiting, not forwarding loss.",
			"Periods without measurements are reported as gaps, not as uptime.",
		},
	}
	timeline := monitorEvidence(*m, worst, mine, from, to)
	if mid := queryInt(r, "mtr_id", 0, 0, 1<<62); mid > 0 {
		t, err := s.Store.GetMTRTarget(ctx, p.TenantID, mid)
		if err != nil {
			storeErr(w, s, err)
			return
		}
		ch, err := s.Store.RouteChangesBetween(ctx, p.TenantID, t.ID, from, to, 200)
		if err != nil {
			storeErr(w, s, err)
			return
		}
		for _, c := range ch {
			timeline = append(timeline, evidenceEvent{c.TS, "MTR path", t.Name, fmt.Sprintf("Hop %d: %s → %s (%s)", c.TTL, c.Before, c.After, c.Reason)})
		}
		hist, err := s.Store.MTRHistory(ctx, p.TenantID, t.ID, from, to, 1)
		if err != nil {
			storeErr(w, s, err)
			return
		}
		out["mtr"] = map[string]any{"target": t, "route_changes": emptyIfNil(ch), "latest_snapshot": emptyIfNil(hist)}
		if st, ok := s.MTR.StatusOne(p.TenantID, t.ID); ok {
			out["mtr_live"] = st.Snapshot
		}
	}
	if !s.addEvidence(w, r, out, timeline, from, to) {
		return
	}
	s.audit(r, "report.isp", "monitor:"+idStr(m.ID), "ok")
	writeJSON(w, 200, out)
}

// cryptoSummary describes the key exchange and storage protection in use, for the System page.
func cryptoSummary(mode, publicURL string) map[string]any {
	inbound := "plain HTTP (loopback or a trusted network)"
	switch {
	case mode == "hybrid-required":
		inbound = "TLS 1.3, X25519MLKEM768 only (hybrid post-quantum)"
	case strings.HasPrefix(publicURL, "https://"):
		inbound = "HTTPS at the reverse proxy: check that it offers X25519MLKEM768"
	}
	names := make([]string, 0, 3)
	for _, id := range pqtls.Preferred {
		if pqtls.IsHybrid(id) {
			names = append(names, id.String())
		}
	}
	return map[string]any{
		"inbound_key_exchange":        inbound,
		"inbound_post_quantum":        mode == "hybrid-required",
		"outbound_key_exchange_first": strings.Join(names, ", ") + " (classical fallback for peers without them)",
		"stored_secrets":              "AES-256-GCM, key derived with HKDF-SHA256",
		"passwords":                   "Argon2id",
	}
}
