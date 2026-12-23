package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/forecast"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/pdf"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// CapacityEntry is one forecasted metric (interface, CPU, memory, or disk) on a device.
type CapacityEntry struct {
	DeviceID   int64           `json:"device_id"`
	DeviceName string          `json:"device_name"`
	Kind       string          `json:"metric_kind"` // interface, cpu, memory, disk
	Resource   string          `json:"resource"`
	Forecast   forecast.Result `json:"forecast"`
}

// CapacityRule alerts when a matching resource forecast crosses threshold_pct within horizon_days.
type CapacityRule struct {
	ID            int64   `json:"id"`
	TenantID      int64   `json:"tenant_id"`
	Name          string  `json:"name"`
	DeviceID      *int64  `json:"device_id,omitempty"`
	MetricKind    string  `json:"metric_kind"` // any, interface, cpu, memory, disk
	ThresholdPct  float64 `json:"threshold_pct"`
	HorizonDays   int     `json:"horizon_days"`
	AlertSeverity string  `json:"alert_severity"`
	CooldownS     int     `json:"cooldown_s"`
	ChannelIDs    []int64 `json:"channel_ids"`
	Enabled       bool    `json:"enabled"`
	CreatedAt     int64   `json:"created_at"`
}

func (s *Server) computeDeviceForecasts(ctx context.Context, tenantID, deviceID int64, deviceName string) ([]CapacityEntry, error) {
	since := time.Now().Add(-90 * 24 * time.Hour).UnixMilli()
	type seriesKey struct{ kind, resource string }
	series := map[seriesKey][]forecast.Point{}

	// CPU, memory, and disk health history.
	hRows, err := s.Store.DB.QueryContext(ctx,
		`SELECT metric_kind, resource, observed_ms, pct FROM snmp_health_samples
		 WHERE tenant_id=? AND device_id=? AND observed_ms>=? ORDER BY observed_ms`,
		tenantID, deviceID, since)
	if err != nil {
		return nil, err
	}
	for hRows.Next() {
		var kind, res string
		var ts int64
		var pct float64
		if err := hRows.Scan(&kind, &res, &ts, &pct); err == nil {
			k := seriesKey{kind, res}
			series[k] = append(series[k], forecast.Point{AtMS: ts, Pct: pct})
		}
	}
	_ = hRows.Close()

	// Interface utilization history (max of inbound and outbound % per hourly bucket).
	iRows, err := s.Store.DB.QueryContext(ctx,
		`SELECT if_index, observed_ms, sample FROM snmp_interface_samples
		 WHERE tenant_id=? AND device_id=? AND observed_ms>=? ORDER BY observed_ms`,
		tenantID, deviceID, since)
	if err != nil {
		return nil, err
	}
	type ifBucket struct {
		ifIndex int
		hourMS  int64
	}
	ifHourly := map[ifBucket]float64{}
	ifNames := map[int]string{}
	for iRows.Next() {
		var idx int
		var ts int64
		var raw string
		if err := iRows.Scan(&idx, &ts, &raw); err != nil {
			continue
		}
		var sample struct {
			Name    string   `json:"name"`
			InUtil  *float64 `json:"in_utilization_pct"`
			OutUtil *float64 `json:"out_utilization_pct"`
		}
		if json.Unmarshal([]byte(raw), &sample) != nil {
			continue
		}
		if sample.Name != "" {
			ifNames[idx] = sample.Name
		}
		var mx float64
		has := false
		if sample.InUtil != nil {
			mx = *sample.InUtil
			has = true
		}
		if sample.OutUtil != nil && (!has || *sample.OutUtil > mx) {
			mx = *sample.OutUtil
			has = true
		}
		if !has {
			continue
		}
		bk := ifBucket{idx, ts / 3_600_000 * 3_600_000}
		if cur, ok := ifHourly[bk]; !ok || mx > cur {
			ifHourly[bk] = mx
		}
	}
	_ = iRows.Close()
	for bk, pct := range ifHourly {
		name := ifNames[bk.ifIndex]
		if name == "" {
			name = fmt.Sprintf("ifIndex %d", bk.ifIndex)
		}
		k := seriesKey{"interface", name}
		series[k] = append(series[k], forecast.Point{AtMS: bk.hourMS, Pct: pct})
	}

	out := make([]CapacityEntry, 0, len(series))
	for k, pts := range series {
		out = append(out, CapacityEntry{
			DeviceID:   deviceID,
			DeviceName: deviceName,
			Kind:       k.kind,
			Resource:   k.resource,
			Forecast:   forecast.Compute(pts),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Resource < out[j].Resource
	})
	return out, nil
}

func (s *Server) deviceForecast(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	dev, err := s.SNMP.Device(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	entries, err := s.computeDeviceForecasts(r.Context(), p.TenantID, id, dev.Name)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, map[string]any{"device_id": id, "device_name": dev.Name, "items": entries})
}

func (s *Server) capacityReport(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	devs, err := s.SNMP.List(r.Context(), p.TenantID, 128, 0)
	if err != nil {
		internal(w, s, err)
		return
	}
	all := []CapacityEntry{}
	for _, d := range devs {
		entries, err := s.computeDeviceForecasts(r.Context(), p.TenantID, d.ID, d.Name)
		if err != nil {
			continue
		}
		all = append(all, entries...)
	}
	fmtOpt := func(v *int) string {
		if v == nil {
			return ""
		}
		return fmt.Sprintf("%d", *v)
	}
	fmtPct := func(v *float64) string {
		if v == nil {
			return ""
		}
		return fmt.Sprintf("%.2f%%", *v)
	}
	switch r.URL.Query().Get("format") {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="capacity-report.csv"`)
		cw := newCSV(w)
		cw.row("device", "metric_kind", "resource", "status", "last_pct", "slope_pct_per_day", "seasonality", "days_to_80", "days_to_100", "summary")
		for _, e := range all {
			cw.row(e.DeviceName, e.Kind, e.Resource, e.Forecast.Status, fmtPct(e.Forecast.LastPct), fmtPct(e.Forecast.SlopePerDay),
				e.Forecast.Seasonality, fmtOpt(e.Forecast.DaysTo80), fmtOpt(e.Forecast.DaysTo100), e.Forecast.Summary)
		}
		cw.flush()
		s.audit(r, "export.capacity.csv", "", "ok")
		return
	case "pdf":
		doc := pdf.New("Capacity Forecast Report", "Generated: "+time.Now().UTC().Format("2006-01-02 15:04 UTC")+" | Linear regression + weekly seasonality")
		doc.Paragraph("Forecasts are computed only from stored measured samples. Missing periods are never fabricated; resources without enough history report \"not enough data\".")
		rows := make([][]string, 0, len(all))
		for _, e := range all {
			rows = append(rows, []string{e.DeviceName, e.Kind, e.Resource, fmtPct(e.Forecast.LastPct), fmtOpt(e.Forecast.DaysTo80), fmtOpt(e.Forecast.DaysTo100), e.Forecast.Summary})
		}
		doc.Table([]string{"Device", "Type", "Resource", "Last", "80% (d)", "100% (d)", "Summary"}, rows, []float64{1.8, 0.9, 1.5, 0.9, 0.8, 0.8, 2.8})
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="capacity-report.pdf"`)
		_, _ = w.Write(doc.Bytes())
		s.audit(r, "export.capacity.pdf", "", "ok")
		return
	}
	writeJSON(w, 200, map[string]any{"generated_at": store.Now(), "items": all})
}

func scanCapacityRule(sc interface{ Scan(...any) error }) (CapacityRule, error) {
	var r CapacityRule
	var dev sql.NullInt64
	var ch string
	var en int
	err := sc.Scan(&r.ID, &r.TenantID, &r.Name, &dev, &r.MetricKind, &r.ThresholdPct, &r.HorizonDays, &r.AlertSeverity, &r.CooldownS, &ch, &en, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, store.ErrNotFound
	}
	if dev.Valid {
		r.DeviceID = &dev.Int64
	}
	r.Enabled = en == 1
	r.ChannelIDs = []int64{}
	if ch != "" {
		for _, part := range strings.Split(ch, ",") {
			var v int64
			if _, e := fmt.Sscanf(strings.TrimSpace(part), "%d", &v); e == nil && v > 0 {
				r.ChannelIDs = append(r.ChannelIDs, v)
			}
		}
	}
	return r, err
}

func joinCapIDs(ids []int64) string {
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", id)
	}
	return b.String()
}

func (s *Server) listCapacityRules(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.QueryContext(r.Context(),
		`SELECT id, tenant_id, name, device_id, metric_kind, threshold_pct, horizon_days, alert_severity, cooldown_s, channel_ids, enabled, created_at
		 FROM capacity_alert_rules WHERE tenant_id=? ORDER BY name`, getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	defer rows.Close()
	out := []CapacityRule{}
	for rows.Next() {
		cr, err := scanCapacityRule(rows)
		if err != nil {
			internal(w, s, err)
			return
		}
		out = append(out, cr)
	}
	writeJSON(w, 200, out)
}

type capRuleReq struct {
	Name          string  `json:"name"`
	DeviceID      *int64  `json:"device_id"`
	MetricKind    string  `json:"metric_kind"`
	ThresholdPct  float64 `json:"threshold_pct"`
	HorizonDays   int     `json:"horizon_days"`
	AlertSeverity string  `json:"alert_severity"`
	CooldownS     int     `json:"cooldown_s"`
	ChannelIDs    []int64 `json:"channel_ids"`
	Enabled       *bool   `json:"enabled"`
}

func (s *Server) validateCapRule(w http.ResponseWriter, r *http.Request, tenantID int64, req *capRuleReq) bool {
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required")
		return false
	}
	req.Name = name
	if req.MetricKind == "" {
		req.MetricKind = "any"
	}
	switch req.MetricKind {
	case "any", "interface", "cpu", "memory", "disk":
	default:
		bad(w, "metric_kind must be any, interface, cpu, memory or disk")
		return false
	}
	if req.ThresholdPct == 0 {
		req.ThresholdPct = 80
	}
	if req.ThresholdPct < 10 || req.ThresholdPct > 100 {
		bad(w, "threshold_pct must be 10-100")
		return false
	}
	if req.HorizonDays == 0 {
		req.HorizonDays = 30
	}
	if req.HorizonDays < 1 || req.HorizonDays > 365 {
		bad(w, "horizon_days must be 1-365")
		return false
	}
	if req.AlertSeverity == "" {
		req.AlertSeverity = "warning"
	}
	if req.AlertSeverity != "critical" && req.AlertSeverity != "warning" && req.AlertSeverity != "info" {
		bad(w, "alert_severity must be critical, warning or info")
		return false
	}
	if req.DeviceID != nil && *req.DeviceID > 0 {
		if _, err := s.SNMP.Device(r.Context(), tenantID, *req.DeviceID); err != nil {
			bad(w, "device not found")
			return false
		}
	} else {
		req.DeviceID = nil
	}
	for _, cid := range req.ChannelIDs {
		if _, err := s.Store.GetChannel(r.Context(), tenantID, cid); err != nil {
			bad(w, "channel not found")
			return false
		}
	}
	return true
}

func (s *Server) createCapacityRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req capRuleReq
	if !decode(w, r, &req) {
		return
	}
	if !s.validateCapRule(w, r, p.TenantID, &req) {
		return
	}
	en := 1
	if req.Enabled != nil && !*req.Enabled {
		en = 0
	}
	if req.CooldownS == 0 {
		req.CooldownS = 3600
	}
	now := store.Now()
	res, err := s.Store.DB.ExecContext(r.Context(),
		`INSERT INTO capacity_alert_rules(tenant_id, name, device_id, metric_kind, threshold_pct, horizon_days, alert_severity, cooldown_s, channel_ids, enabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.TenantID, req.Name, req.DeviceID, req.MetricKind, req.ThresholdPct, req.HorizonDays, req.AlertSeverity, req.CooldownS, joinCapIDs(req.ChannelIDs), en, now)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	id, _ := res.LastInsertId()
	cr, _ := scanCapacityRule(s.Store.DB.QueryRowContext(r.Context(),
		`SELECT id, tenant_id, name, device_id, metric_kind, threshold_pct, horizon_days, alert_severity, cooldown_s, channel_ids, enabled, created_at
		 FROM capacity_alert_rules WHERE id=? AND tenant_id=?`, id, p.TenantID))
	s.audit(r, "capacity_rule.create", "capacity_rule:"+idStr(id), "ok")
	writeJSON(w, 201, cr)
}

func (s *Server) updateCapacityRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := scanCapacityRule(s.Store.DB.QueryRowContext(r.Context(),
		`SELECT id, tenant_id, name, device_id, metric_kind, threshold_pct, horizon_days, alert_severity, cooldown_s, channel_ids, enabled, created_at
		 FROM capacity_alert_rules WHERE id=? AND tenant_id=?`, id, p.TenantID)); err != nil {
		storeErr(w, s, err)
		return
	}
	var req capRuleReq
	if !decode(w, r, &req) {
		return
	}
	if !s.validateCapRule(w, r, p.TenantID, &req) {
		return
	}
	en := 1
	if req.Enabled != nil && !*req.Enabled {
		en = 0
	}
	_, err := s.Store.DB.ExecContext(r.Context(),
		`UPDATE capacity_alert_rules SET name=?, device_id=?, metric_kind=?, threshold_pct=?, horizon_days=?, alert_severity=?, cooldown_s=?, channel_ids=?, enabled=? WHERE id=? AND tenant_id=?`,
		req.Name, req.DeviceID, req.MetricKind, req.ThresholdPct, req.HorizonDays, req.AlertSeverity, req.CooldownS, joinCapIDs(req.ChannelIDs), en, id, p.TenantID)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	cr, _ := scanCapacityRule(s.Store.DB.QueryRowContext(r.Context(),
		`SELECT id, tenant_id, name, device_id, metric_kind, threshold_pct, horizon_days, alert_severity, cooldown_s, channel_ids, enabled, created_at
		 FROM capacity_alert_rules WHERE id=? AND tenant_id=?`, id, p.TenantID))
	s.audit(r, "capacity_rule.update", "capacity_rule:"+idStr(id), "ok")
	writeJSON(w, 200, cr)
}

func (s *Server) deleteCapacityRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	res, err := s.Store.DB.ExecContext(r.Context(), `DELETE FROM capacity_alert_rules WHERE id=? AND tenant_id=?`, id, p.TenantID)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		notFound(w)
		return
	}
	s.audit(r, "capacity_rule.delete", "capacity_rule:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

// EvaluateCapacityAlerts checks enabled capacity forecast rules across all tenants
// and opens deduplicated incidents when a forecast crosses threshold_pct within horizon_days.
func (s *Server) EvaluateCapacityAlerts(ctx context.Context) {
	rows, err := s.Store.DB.QueryContext(ctx,
		`SELECT id, tenant_id, name, device_id, metric_kind, threshold_pct, horizon_days, alert_severity, cooldown_s, channel_ids, enabled, created_at
		 FROM capacity_alert_rules WHERE enabled=1`)
	if err != nil {
		return
	}
	var rules []CapacityRule
	for rows.Next() {
		if r, err := scanCapacityRule(rows); err == nil {
			rules = append(rules, r)
		}
	}
	_ = rows.Close()
	for _, r := range rules {
		devs, err := s.SNMP.List(ctx, r.TenantID, 128, 0)
		if err != nil {
			continue
		}
		for _, d := range devs {
			if r.DeviceID != nil && *r.DeviceID != d.ID {
				continue
			}
			entries, err := s.computeDeviceForecasts(ctx, r.TenantID, d.ID, d.Name)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if r.MetricKind != "any" && r.MetricKind != e.Kind {
					continue
				}
				days := e.Forecast.DaysToThreshold(r.ThresholdPct)
				if days == nil || *days > r.HorizonDays {
					continue
				}
				devID := d.ID
				fp := fmt.Sprintf("capacity:%d:%d:%s:%s", r.ID, d.ID, e.Kind, e.Resource)
				if r.CooldownS > 0 {
					var lastOpened int64
					_ = s.Store.DB.QueryRowContext(ctx,
						`SELECT COALESCE(MAX(opened_at), 0) FROM incidents WHERE tenant_id=? AND fingerprint=?`,
						r.TenantID, fp).Scan(&lastOpened)
					if lastOpened > 0 && store.Now()-lastOpened < int64(r.CooldownS)*1000 {
						continue
					}
				}
				title := fmt.Sprintf("%s %s (%s): reaches %.0f%% in about %d days", d.Name, e.Kind, e.Resource, r.ThresholdPct, *days)
				inc, isNew, err := s.Store.OpenIncident(ctx, &store.Incident{
					TenantID: r.TenantID, DeviceID: &devID, Fingerprint: fp, Title: title, Severity: r.AlertSeverity,
				})
				if err != nil || !isNew {
					continue
				}
				_ = s.Store.AddIncidentEvent(ctx, store.IncidentEvent{
					TenantID: r.TenantID, IncidentID: inc.ID, Kind: "opened", Actor: "system", Message: title,
				})
				if len(r.ChannelIDs) > 0 && s.Queue != nil {
					s.Queue.Dispatch(r.TenantID, r.ChannelIDs, &inc.ID, notify.Message{
						Event: "incident.opened", Incident: inc.ID, Title: title,
						Severity: r.AlertSeverity, Status: inc.Status, Body: title,
						At: time.Now().UTC(), Demo: s.Cfg.Demo,
					})
				}
			}
		}
	}
}

// RunCapacityAlerts periodically evaluates capacity forecast alert rules.
func (s *Server) RunCapacityAlerts(ctx context.Context) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.EvaluateCapacityAlerts(ctx)
		}
	}
}
