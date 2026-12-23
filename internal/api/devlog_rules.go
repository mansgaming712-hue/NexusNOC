package api

import (
	"net/http"
	"strings"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

type devlogRuleReq struct {
	Name               string  `json:"name"`
	Kind               string  `json:"kind"`
	MaxSeverity        int     `json:"max_severity"`
	DeviceID           *int64  `json:"device_id"`
	HostPattern        string  `json:"host_pattern"`
	MessageRegex       string  `json:"message_regex"`
	AlertSeverity      string  `json:"alert_severity"`
	CooldownS          int     `json:"cooldown_s"`
	ChannelIDs         []int64 `json:"channel_ids"`
	EscalationPolicyID *int64  `json:"escalation_policy_id"`
	Enabled            *bool   `json:"enabled"`
}

func (s *Server) devlogRuleFromReq(w http.ResponseWriter, r *http.Request, tenantID int64, req devlogRuleReq, out *store.DevlogRule) bool {
	out.TenantID = tenantID
	out.Name = strings.TrimSpace(req.Name)
	out.Kind = req.Kind
	out.MaxSeverity = req.MaxSeverity
	out.DeviceID = req.DeviceID
	out.HostPattern = strings.TrimSpace(req.HostPattern)
	out.MessageRegex = req.MessageRegex
	out.AlertSeverity = req.AlertSeverity
	if out.AlertSeverity == "" {
		out.AlertSeverity = "warning"
	}
	out.CooldownS = req.CooldownS
	out.ChannelIDs = req.ChannelIDs
	out.EscalationPolicyID = req.EscalationPolicyID
	if req.Enabled != nil {
		out.Enabled = *req.Enabled
	}
	if err := alert.ValidDevlogRule(out); err != nil {
		bad(w, err.Error())
		return false
	}
	if out.DeviceID != nil && *out.DeviceID > 0 {
		if _, err := s.SNMP.Device(r.Context(), tenantID, *out.DeviceID); err != nil {
			bad(w, "device not found")
			return false
		}
	} else {
		out.DeviceID = nil
	}
	if len(out.ChannelIDs) > 20 {
		bad(w, "at most 20 channels per rule")
		return false
	}
	for _, cid := range out.ChannelIDs {
		if _, err := s.Store.GetChannel(r.Context(), tenantID, cid); err != nil {
			bad(w, "channel "+idStr(cid)+" not found")
			return false
		}
	}
	if out.EscalationPolicyID != nil && *out.EscalationPolicyID > 0 {
		if _, err := s.Store.GetEscalationPolicy(r.Context(), tenantID, *out.EscalationPolicyID); err != nil {
			bad(w, "escalation policy not found")
			return false
		}
	} else {
		out.EscalationPolicyID = nil
	}
	return true
}

func (s *Server) listDevlogRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListDevlogRules(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) getDevlogRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	dr, err := s.Store.GetDevlogRule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, dr)
}

func (s *Server) createDevlogRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req devlogRuleReq
	if !decode(w, r, &req) {
		return
	}
	dr := &store.DevlogRule{Enabled: true, MaxSeverity: 4, CooldownS: 300}
	if !s.devlogRuleFromReq(w, r, p.TenantID, req, dr) {
		return
	}
	if err := s.Store.CreateDevlogRule(r.Context(), dr); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "devlog_rule.create", "devlog_rule:"+idStr(dr.ID), "ok")
	writeJSON(w, 201, dr)
}

func (s *Server) updateDevlogRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.Store.GetDevlogRule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req devlogRuleReq
	if !decode(w, r, &req) {
		return
	}
	if !s.devlogRuleFromReq(w, r, p.TenantID, req, cur) {
		return
	}
	if err := s.Store.UpdateDevlogRule(r.Context(), cur); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "devlog_rule.update", "devlog_rule:"+idStr(id), "ok")
	writeJSON(w, 200, cur)
}

func (s *Server) deleteDevlogRule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteDevlogRule(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "devlog_rule.delete", "devlog_rule:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}
