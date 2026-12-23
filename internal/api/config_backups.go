package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/cfgbackup"
	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

type cfgBackupTargetReq struct {
	DeviceID      int64                 `json:"device_id"`
	SSHPort       uint16                `json:"ssh_port"`
	Command       string                `json:"command"`
	IntervalHours int                   `json:"interval_hours"`
	AlertOnChange *bool                 `json:"alert_on_change"`
	ChannelIDs    []int64               `json:"channel_ids"`
	Enabled       *bool                 `json:"enabled"`
	Credential    *cfgbackup.Credential `json:"credential"` // write-only; sealed with AES-256-GCM
}

func (s *Server) listConfigBackups(w http.ResponseWriter, r *http.Request) {
	list, err := s.ConfigBackups.ListTargets(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) getConfigBackup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	t, err := s.ConfigBackups.GetTarget(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	snaps, err := s.ConfigBackups.ListSnapshots(r.Context(), p.TenantID, id)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, map[string]any{"target": t, "versions": snaps})
}

func (s *Server) createConfigBackup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req cfgBackupTargetReq
	if !decode(w, r, &req) {
		return
	}
	if req.DeviceID <= 0 {
		bad(w, "device_id is required")
		return
	}
	if _, err := s.SNMP.Device(r.Context(), p.TenantID, req.DeviceID); err != nil {
		bad(w, "device not found")
		return
	}
	if req.Credential == nil {
		bad(w, "credential is required")
		return
	}
	if len(req.ChannelIDs) > 20 {
		bad(w, "at most 20 channels")
		return
	}
	for _, cid := range req.ChannelIDs {
		if _, err := s.Store.GetChannel(r.Context(), p.TenantID, cid); err != nil {
			bad(w, "channel "+idStr(cid)+" not found")
			return
		}
	}
	if req.IntervalHours == 0 {
		req.IntervalHours = 24
	}
	t := &cfgbackup.Target{
		TenantID:      p.TenantID,
		DeviceID:      req.DeviceID,
		SSHPort:       req.SSHPort,
		Command:       strings.TrimSpace(req.Command),
		IntervalHours: req.IntervalHours,
		AlertOnChange: req.AlertOnChange == nil || *req.AlertOnChange,
		ChannelIDs:    req.ChannelIDs,
		Enabled:       req.Enabled == nil || *req.Enabled,
	}
	if err := s.ConfigBackups.CreateTarget(r.Context(), t, *req.Credential); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			fail(w, http.StatusConflict, "conflict", "config backup already exists for this device")
			return
		}
		bad(w, err.Error())
		return
	}
	s.audit(r, "cfgbackup.create", "cfgbackup:"+idStr(t.ID), "ok")
	writeJSON(w, 201, t)
}

func (s *Server) updateConfigBackup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.ConfigBackups.GetTarget(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req cfgBackupTargetReq
	if !decode(w, r, &req) {
		return
	}
	if req.SSHPort > 0 {
		cur.SSHPort = req.SSHPort
	}
	if req.Command != "" {
		cur.Command = strings.TrimSpace(req.Command)
	}
	if req.IntervalHours > 0 {
		cur.IntervalHours = req.IntervalHours
	}
	if req.AlertOnChange != nil {
		cur.AlertOnChange = *req.AlertOnChange
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.ChannelIDs != nil {
		if len(req.ChannelIDs) > 20 {
			bad(w, "at most 20 channels")
			return
		}
		for _, cid := range req.ChannelIDs {
			if _, err := s.Store.GetChannel(r.Context(), p.TenantID, cid); err != nil {
				bad(w, "channel "+idStr(cid)+" not found")
				return
			}
		}
		cur.ChannelIDs = req.ChannelIDs
	}
	if err := s.ConfigBackups.UpdateTarget(r.Context(), &cur, req.Credential); err != nil {
		bad(w, err.Error())
		return
	}
	s.audit(r, "cfgbackup.update", "cfgbackup:"+idStr(id), "ok")
	writeJSON(w, 200, cur)
}

func (s *Server) deleteConfigBackup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.ConfigBackups.DeleteTarget(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "cfgbackup.delete", "cfgbackup:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) pullConfigBackup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.ConfigBackups.GetTarget(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	if !s.snmpRate.allow("cfgbackup:" + idStr(p.TenantID)) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "rate_limited", "config backup pull limit reached; try again shortly")
		return
	}
	meta, err := s.ConfigBackups.PullNow(r.Context(), p.TenantID, id)
	if err != nil {
		fail(w, http.StatusBadGateway, "pull_failed", err.Error())
		return
	}
	s.audit(r, "cfgbackup.pull", "cfgbackup:"+idStr(id), "ok")
	writeJSON(w, 200, meta)
}

func (s *Server) getConfigBackupVersion(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	ver, err := strconv.ParseInt(r.PathValue("ver"), 10, 64)
	if err != nil || ver <= 0 {
		notFound(w)
		return
	}
	meta, content, err := s.ConfigBackups.GetSnapshotContent(r.Context(), p.TenantID, id, ver)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "cfgbackup.read", "cfgbackup:"+idStr(id)+":"+idStr(ver), "ok")
	writeJSON(w, 200, map[string]any{"meta": meta, "content": content})
}

func (s *Server) diffConfigBackup(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.ConfigBackups.GetTarget(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	fromID := queryInt(r, "from", 0, 0, 1<<62)
	toID := queryInt(r, "to", 0, 0, 1<<62)
	if fromID <= 0 || toID <= 0 {
		bad(w, "from and to snapshot IDs are required")
		return
	}
	diff, err := s.ConfigBackups.DiffSnapshots(r.Context(), p.TenantID, id, fromID, toID)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, diff)
}

func (s *Server) notifyConfigChange(t cfgbackup.Target, snap cfgbackup.SnapshotMeta, diff cfgbackup.DiffResult) {
	ctx := context.Background()
	devID := t.DeviceID
	title := fmt.Sprintf("%s: running configuration changed (+%d/-%d lines)", t.DeviceName, diff.AddedLines, diff.RemovedLines)
	inc, _, err := s.Store.OpenIncident(ctx, &store.Incident{
		TenantID:    t.TenantID,
		DeviceID:    &devID,
		Fingerprint: fmt.Sprintf("cfgchange:%d:%d", t.DeviceID, snap.ID),
		Title:       title,
		Severity:    "warning",
	})
	if err != nil {
		return
	}
	_ = s.Store.AddIncidentEvent(ctx, store.IncidentEvent{
		TenantID: t.TenantID, IncidentID: inc.ID, Kind: "opened", Actor: "system", Message: title,
	})
	if len(t.ChannelIDs) > 0 && s.Queue != nil {
		s.Queue.Dispatch(t.TenantID, t.ChannelIDs, &inc.ID, notify.Message{
			Event:    "incident.opened",
			Incident: inc.ID,
			Title:    title,
			Severity: "warning",
			Status:   inc.Status,
			Body:     title + "\nSHA-256: " + snap.SHA256,
			At:       time.UnixMilli(snap.CapturedMS).UTC(),
			Demo:     s.Cfg.Demo,
		})
	}
}
