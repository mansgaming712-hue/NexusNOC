package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/pdf"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func reportScheduleAAD(tenantID, id int64) string {
	return fmt.Sprintf("report_schedule:%d:%d", tenantID, id)
}

func cadenceDuration(cadence string) time.Duration {
	switch cadence {
	case "daily":
		return 24 * time.Hour
	case "monthly":
		return 30 * 24 * time.Hour
	default:
		return 7 * 24 * time.Hour
	}
}

func cadenceRangeDays(cadence string) int {
	switch cadence {
	case "daily":
		return 1
	case "monthly":
		return 30
	default:
		return 7
	}
}

func fmtPctOpt(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.2f%%", *p)
}

func (s *Server) buildSLAPDF(ctx context.Context, tenantID, from, to int64) ([]byte, error) {
	mons, err := s.Store.ListMonitors(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ten, _ := s.Store.GetTenant(ctx, tenantID)
	tName := fmt.Sprintf("Tenant #%d", tenantID)
	if ten != nil {
		tName = ten.Name
	}
	sub := fmt.Sprintf("Tenant: %s | Range: %s to %s (UTC) | Generated: %s",
		tName,
		time.UnixMilli(from).UTC().Format("2006-01-02 15:04"),
		time.UnixMilli(to).UTC().Format("2006-01-02 15:04"),
		time.Now().UTC().Format("2006-01-02 15:04 UTC"),
	)
	doc := pdf.New("SLA Availability Report", sub)
	doc.Heading("Methodology")
	doc.Paragraph("Availability = successful checks / expected checks. Periods without measurements count as unavailable. Measured uptime ignores gaps; coverage shows how much of the period was measured.")
	doc.Heading("Monitors")
	rows := make([][]string, 0, len(mons))
	for _, m := range mons {
		sla := s.computeSLA(ctx, m, from, to)
		rows = append(rows, []string{
			sla.Name,
			fmtPctOpt(sla.AvailabilityPct),
			fmtPctOpt(sla.MeasuredUptime),
			fmtPctOpt(sla.CoveragePct),
			fmt.Sprintf("%d / %d / %d", sla.Successful, sla.Measured, sla.Expected),
		})
	}
	doc.Table([]string{"Monitor", "Availability", "Measured", "Coverage", "OK / Meas / Exp"}, rows, []float64{3.2, 1.3, 1.3, 1.2, 2.0})
	return doc.Bytes(), nil
}

func (s *Server) buildISPPDF(ctx context.Context, tenantID, monitorID, mtrID, from, to int64) ([]byte, error) {
	m, err := s.Store.GetMonitor(ctx, tenantID, monitorID)
	if err != nil {
		return nil, err
	}
	sla := s.computeSLA(ctx, *m, from, to)
	roll, err := s.Store.Rollups(ctx, tenantID, m.ID, from, to)
	if err != nil {
		return nil, err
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
	incs, err := s.Store.MonitorIncidentsBetween(ctx, tenantID, m.ID, from, to)
	if err != nil {
		return nil, err
	}
	sub := fmt.Sprintf("Monitor: %s (%s %s) | Range: %s to %s (UTC) | Generated: %s",
		m.Name, m.Kind, m.Target,
		time.UnixMilli(from).UTC().Format("2006-01-02 15:04"),
		time.UnixMilli(to).UTC().Format("2006-01-02 15:04"),
		time.Now().UTC().Format("2006-01-02 15:04 UTC"),
	)
	doc := pdf.New("ISP Evidence Report", sub)
	if s.Cfg.Demo || m.Demo {
		doc.Paragraph("NOTE: This report contains DEMO LAB measurements, not a production network.")
	}
	doc.Heading("Availability Summary")
	doc.KeyValue("Availability", fmtPctOpt(sla.AvailabilityPct))
	doc.KeyValue("Measured uptime", fmtPctOpt(sla.MeasuredUptime))
	doc.KeyValue("Coverage", fmtPctOpt(sla.CoveragePct))
	doc.KeyValue("Checks (ok / meas / exp)", fmt.Sprintf("%d / %d / %d", sla.Successful, sla.Measured, sla.Expected))

	doc.Heading("Worst Loss Buckets")
	wRows := make([][]string, 0, len(worst))
	for _, x := range worst {
		loss := 100.0 * float64(x.Sent-x.Recv) / float64(x.Sent)
		wRows = append(wRows, []string{
			time.UnixMilli(x.Bucket).UTC().Format("2006-01-02 15:04"),
			fmt.Sprintf("%.1f%%", loss),
			fmt.Sprintf("%d / %d", x.Recv, x.Sent),
		})
	}
	doc.Table([]string{"Bucket (UTC)", "Loss", "Recv / Sent"}, wRows, []float64{2.5, 1.2, 1.5})

	doc.Heading("Incidents")
	iRows := make([][]string, 0, len(incs))
	for _, inc := range incs {
		iRows = append(iRows, []string{
			time.UnixMilli(inc.OpenedAt).UTC().Format("2006-01-02 15:04"),
			inc.Severity,
			inc.Status,
			inc.Title,
		})
	}
	doc.Table([]string{"Opened (UTC)", "Severity", "Status", "Title"}, iRows, []float64{2.0, 1.0, 1.2, 3.8})

	if mtrID > 0 {
		if t, err := s.Store.GetMTRTarget(ctx, tenantID, mtrID); err == nil {
			if ch, err := s.Store.RouteChangesBetween(ctx, tenantID, t.ID, from, to, 100); err == nil {
				doc.Heading("MTR Route Changes: " + t.Name)
				rRows := make([][]string, 0, len(ch))
				for _, c := range ch {
					rRows = append(rRows, []string{
						time.UnixMilli(c.TS).UTC().Format("2006-01-02 15:04"),
						fmt.Sprintf("%d", c.TTL),
						fmt.Sprintf("%s -> %s", c.Before, c.After),
						c.Reason,
					})
				}
				doc.Table([]string{"Time (UTC)", "TTL", "Change", "Reason"}, rRows, []float64{1.8, 0.7, 3.2, 1.8})
			}
		}
	}

	doc.Heading("Limitations")
	doc.Paragraph("Local measurements reflect this NocTower instance. Coincident events do not establish causation. Loss at an intermediate MTR hop that does not continue to later hops usually reflects ICMP rate limiting, not forwarding loss. Periods without measurements are reported as gaps, not as uptime.")
	return doc.Bytes(), nil
}

type reportScheduleReq struct {
	Name        string         `json:"name"`
	Kind        string         `json:"kind"`
	Cadence     string         `json:"cadence"`
	MonitorID   *int64         `json:"monitor_id"`
	MTRID       *int64         `json:"mtr_id"`
	RangeDays   int            `json:"range_days"`
	ChannelID   *int64         `json:"channel_id"`
	EmailConfig *notify.Config `json:"email_config"` // write-only; sealed with AES-256-GCM
	Enabled     *bool          `json:"enabled"`
}

func (s *Server) validateReportScheduleReq(w http.ResponseWriter, r *http.Request, tenantID int64, req *reportScheduleReq, cur *store.ReportSchedule) bool {
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required (max 120 characters, no line breaks)")
		return false
	}
	cur.TenantID = tenantID
	cur.Name = name
	if req.Kind != "sla" && req.Kind != "isp" {
		bad(w, "kind must be sla or isp")
		return false
	}
	cur.Kind = req.Kind
	if req.Cadence != "daily" && req.Cadence != "weekly" && req.Cadence != "monthly" {
		bad(w, "cadence must be daily, weekly or monthly")
		return false
	}
	cur.Cadence = req.Cadence
	if req.RangeDays == 0 {
		cur.RangeDays = cadenceRangeDays(req.Cadence)
	} else if req.RangeDays < 1 || req.RangeDays > 90 {
		bad(w, "range_days must be 1-90")
		return false
	} else {
		cur.RangeDays = req.RangeDays
	}
	if cur.Kind == "isp" {
		if req.MonitorID == nil || *req.MonitorID <= 0 {
			bad(w, "monitor_id is required for isp reports")
			return false
		}
		if _, err := s.Store.GetMonitor(r.Context(), tenantID, *req.MonitorID); err != nil {
			bad(w, "monitor not found")
			return false
		}
		cur.MonitorID = req.MonitorID
	} else {
		cur.MonitorID = nil
	}
	if req.MTRID != nil && *req.MTRID > 0 {
		if _, err := s.Store.GetMTRTarget(r.Context(), tenantID, *req.MTRID); err != nil {
			bad(w, "mtr target not found")
			return false
		}
		cur.MTRID = req.MTRID
	} else {
		cur.MTRID = nil
	}
	if req.ChannelID != nil && *req.ChannelID > 0 {
		ch, err := s.Store.GetChannel(r.Context(), tenantID, *req.ChannelID)
		if err != nil {
			bad(w, "channel not found")
			return false
		}
		if ch.Kind != notify.KindEmail {
			bad(w, "channel must be an email channel")
			return false
		}
		cur.ChannelID = req.ChannelID
	} else {
		cur.ChannelID = nil
	}
	if req.EmailConfig != nil {
		if err := notify.Validate(notify.KindEmail, *req.EmailConfig); err != nil {
			bad(w, err.Error())
			return false
		}
	}
	if cur.ChannelID == nil && req.EmailConfig == nil && cur.EmailEnc == "" {
		bad(w, "specify either an email channel_id or email_config")
		return false
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	return true
}

func (s *Server) listReportSchedules(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListReportSchedules(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) getReportSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	rs, err := s.Store.GetReportSchedule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, rs)
}

func (s *Server) createReportSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req reportScheduleReq
	if !decode(w, r, &req) {
		return
	}
	rs := &store.ReportSchedule{Enabled: true}
	if !s.validateReportScheduleReq(w, r, p.TenantID, &req, rs) {
		return
	}
	rs.NextRunMS = time.Now().Add(cadenceDuration(rs.Cadence)).UnixMilli()
	if err := s.Store.CreateReportSchedule(r.Context(), rs); err != nil {
		storeErr(w, s, err)
		return
	}
	if req.EmailConfig != nil {
		b, _ := json.Marshal(req.EmailConfig) // #nosec G117 -- sealed immediately
		enc, err := s.Box.Seal(string(b), reportScheduleAAD(p.TenantID, rs.ID))
		if err != nil {
			_ = s.Store.DeleteReportSchedule(r.Context(), p.TenantID, rs.ID)
			internal(w, s, err)
			return
		}
		if err := s.Store.SetReportScheduleEmail(r.Context(), p.TenantID, rs.ID, enc); err != nil {
			internal(w, s, err)
			return
		}
		rs.HasEmail = true
	}
	s.audit(r, "report_schedule.create", "report_schedule:"+idStr(rs.ID), "ok")
	writeJSON(w, 201, rs)
}

func (s *Server) updateReportSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.Store.GetReportSchedule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req reportScheduleReq
	if !decode(w, r, &req) {
		return
	}
	if !s.validateReportScheduleReq(w, r, p.TenantID, &req, cur) {
		return
	}
	if cur.NextRunMS <= 0 {
		cur.NextRunMS = time.Now().Add(cadenceDuration(cur.Cadence)).UnixMilli()
	}
	if err := s.Store.UpdateReportSchedule(r.Context(), cur); err != nil {
		storeErr(w, s, err)
		return
	}
	if req.EmailConfig != nil {
		b, _ := json.Marshal(req.EmailConfig) // #nosec G117 -- sealed immediately
		enc, err := s.Box.Seal(string(b), reportScheduleAAD(p.TenantID, cur.ID))
		if err != nil {
			internal(w, s, err)
			return
		}
		if err := s.Store.SetReportScheduleEmail(r.Context(), p.TenantID, cur.ID, enc); err != nil {
			internal(w, s, err)
			return
		}
		cur.HasEmail = true
	}
	s.audit(r, "report_schedule.update", "report_schedule:"+idStr(id), "ok")
	writeJSON(w, 200, cur)
}

func (s *Server) deleteReportSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteReportSchedule(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "report_schedule.delete", "report_schedule:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) runReportSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	rs, err := s.Store.GetReportSchedule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if err := s.executeReportSchedule(r.Context(), *rs, store.Now()); err != nil {
		fail(w, http.StatusBadGateway, "delivery_failed", err.Error())
		return
	}
	s.audit(r, "report_schedule.run", "report_schedule:"+idStr(id), "ok")
	writeJSON(w, 200, map[string]string{"status": "sent"})
}

func (s *Server) executeReportSchedule(ctx context.Context, rs store.ReportSchedule, nowMS int64) error {
	to := nowMS
	from := to - int64(rs.RangeDays)*24*3600*1000
	var data []byte
	var filename, subject string
	var err error
	if rs.Kind == "isp" && rs.MonitorID != nil {
		var mtrID int64
		if rs.MTRID != nil {
			mtrID = *rs.MTRID
		}
		data, err = s.buildISPPDF(ctx, rs.TenantID, *rs.MonitorID, mtrID, from, to)
		filename = fmt.Sprintf("isp-report-%d.pdf", rs.ID)
		subject = fmt.Sprintf("[NocTower] %s (ISP evidence report)", rs.Name)
	} else {
		data, err = s.buildSLAPDF(ctx, rs.TenantID, from, to)
		filename = fmt.Sprintf("sla-report-%d.pdf", rs.ID)
		subject = fmt.Sprintf("[NocTower] %s (SLA report)", rs.Name)
	}
	nextMS := nowMS + cadenceDuration(rs.Cadence).Milliseconds()
	if err != nil {
		_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", err.Error())
		return err
	}
	var cfg notify.Config
	if rs.EmailEnc != "" {
		raw, err := s.Box.Open(rs.EmailEnc, reportScheduleAAD(rs.TenantID, rs.ID))
		if err != nil {
			_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", "cannot decrypt email settings")
			return err
		}
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", "invalid email settings")
			return err
		}
	} else if rs.ChannelID != nil {
		ch, err := s.Store.GetChannel(ctx, rs.TenantID, *rs.ChannelID)
		if err != nil || ch.Kind != notify.KindEmail {
			msg := "email channel missing"
			_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", msg)
			return fmt.Errorf("%s", msg)
		}
		raw, err := s.Box.Open(ch.ConfigEnc, alert.ChannelAAD(ch.ID))
		if err != nil {
			_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", "cannot decrypt email channel")
			return err
		}
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", "invalid email channel")
			return err
		}
	} else {
		msg := "no email destination configured"
		_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", msg)
		return fmt.Errorf("%s", msg)
	}
	sender := &notify.Sender{Policy: s.policy(rs.TenantID), Timeout: 15 * time.Second, SMTPInsecure: s.Cfg.SMTPInsecure}
	body := fmt.Sprintf("Attached is your scheduled %s PDF report (%s) covering the last %d day(s).\nGenerated by NocTower at %s.\n",
		strings.ToUpper(rs.Kind), rs.Name, rs.RangeDays, time.UnixMilli(nowMS).UTC().Format(time.RFC3339))
	if err := sender.SendMailWithAttachment(ctx, cfg, subject, body, filename, "application/pdf", data); err != nil {
		_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "failed", err.Error())
		return err
	}
	_ = s.Store.MarkReportRun(ctx, rs.ID, nowMS, nextMS, "sent", "")
	return nil
}

// ProcessDueReports runs all report schedules due at or before nowMS.
func (s *Server) ProcessDueReports(ctx context.Context, nowMS int64) {
	due, err := s.Store.DueReportSchedules(ctx, nowMS, 50)
	if err != nil {
		return
	}
	for _, rs := range due {
		if ctx.Err() != nil {
			return
		}
		if err := s.executeReportSchedule(ctx, rs, nowMS); err != nil && s.Log != nil {
			s.Log.Warn("scheduled report delivery failed", "schedule_id", rs.ID, "error", err)
		}
	}
}

// RunReportSchedules checks for due scheduled PDF reports every minute.
func (s *Server) RunReportSchedules(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.ProcessDueReports(ctx, store.Now())
		}
	}
}
