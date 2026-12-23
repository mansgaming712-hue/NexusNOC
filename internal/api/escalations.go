package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/alert"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func escalationContactAAD(tenantID int64, kind string, id int64) string {
	return fmt.Sprintf("escalation:%d:%s:%d", tenantID, kind, id)
}

type onCallMemberReq struct {
	UserID    *int64 `json:"user_id"`
	ChannelID *int64 `json:"channel_id"`
	Label     string `json:"label"`
	Contact   string `json:"contact"` // write-only; sealed with AES-256-GCM
}

type onCallScheduleReq struct {
	Name          string            `json:"name"`
	Timezone      string            `json:"timezone"`
	RotationKind  string            `json:"rotation_kind"`
	RotationHours int               `json:"rotation_hours"`
	HandoffMS     int64             `json:"handoff_ms"`
	Members       []onCallMemberReq `json:"members"`
}

type onCallScheduleView struct {
	store.OnCallSchedule
	Current   *alert.OnCallActive    `json:"current_oncall"`
	Overrides []store.OnCallOverride `json:"overrides,omitempty"`
}

func (s *Server) validateOnCallScheduleReq(w http.ResponseWriter, r *http.Request, tenantID int64, req *onCallScheduleReq) ([]store.OnCallMember, bool) {
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required (max 120 characters, no line breaks)")
		return nil, false
	}
	req.Name = name
	if req.Timezone == "" {
		req.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(req.Timezone); err != nil {
		bad(w, "invalid timezone")
		return nil, false
	}
	if req.RotationKind == "" {
		req.RotationKind = "weekly"
	}
	switch req.RotationKind {
	case "daily":
		if req.RotationHours == 0 {
			req.RotationHours = 24
		}
	case "weekly":
		if req.RotationHours == 0 {
			req.RotationHours = 168
		}
	case "custom":
	default:
		bad(w, "rotation_kind must be daily, weekly or custom")
		return nil, false
	}
	if req.RotationHours < 1 || req.RotationHours > 8760 {
		bad(w, "rotation_hours must be 1-8760")
		return nil, false
	}
	if req.HandoffMS == 0 {
		req.HandoffMS = time.Now().UTC().Truncate(time.Hour).UnixMilli()
	}
	if len(req.Members) > 50 {
		bad(w, "at most 50 members per schedule")
		return nil, false
	}
	members := make([]store.OnCallMember, 0, len(req.Members))
	for i, m := range req.Members {
		lbl := strings.TrimSpace(m.Label)
		if len(lbl) > 120 || strings.ContainsAny(lbl, "\x00\r\n") {
			bad(w, "invalid member label")
			return nil, false
		}
		if m.UserID != nil && *m.UserID > 0 {
			u, err := s.Store.TenantUser(r.Context(), tenantID, *m.UserID)
			if err != nil {
				bad(w, fmt.Sprintf("member %d user not found", i+1))
				return nil, false
			}
			if lbl == "" {
				lbl = u.Name
			}
		} else {
			m.UserID = nil
		}
		if m.ChannelID != nil && *m.ChannelID > 0 {
			ch, err := s.Store.GetChannel(r.Context(), tenantID, *m.ChannelID)
			if err != nil {
				bad(w, fmt.Sprintf("member %d channel not found", i+1))
				return nil, false
			}
			if lbl == "" {
				lbl = ch.Name
			}
		} else {
			m.ChannelID = nil
		}
		if lbl == "" {
			lbl = fmt.Sprintf("Member %d", i+1)
		}
		var enc string
		if c := strings.TrimSpace(m.Contact); c != "" {
			if len(c) > 256 || strings.ContainsAny(c, "\x00\r\n") {
				bad(w, "invalid member contact")
				return nil, false
			}
			sealed, err := s.Box.Seal(c, escalationContactAAD(tenantID, "member", int64(i)))
			if err != nil {
				internal(w, s, err)
				return nil, false
			}
			enc = sealed
		}
		members = append(members, store.OnCallMember{
			UserID: m.UserID, ChannelID: m.ChannelID, Label: lbl, ContactEnc: enc, HasContact: enc != "",
		})
	}
	return members, true
}

func (s *Server) listOnCallSchedules(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	list, err := s.Store.ListOnCallSchedules(r.Context(), p.TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	now := store.Now()
	out := make([]onCallScheduleView, 0, len(list))
	for _, sc := range list {
		ovs, _ := s.Store.ListOnCallOverrides(r.Context(), p.TenantID, sc.ID)
		out = append(out, onCallScheduleView{
			OnCallSchedule: sc,
			Current:        alert.ResolveOnCall(sc, ovs, now),
		})
	}
	writeJSON(w, 200, out)
}

func (s *Server) getOnCallSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	sc, err := s.Store.GetOnCallSchedule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	ovs, err := s.Store.ListOnCallOverrides(r.Context(), p.TenantID, sc.ID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, onCallScheduleView{
		OnCallSchedule: *sc,
		Current:        alert.ResolveOnCall(*sc, ovs, store.Now()),
		Overrides:      ovs,
	})
}

func (s *Server) createOnCallSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req onCallScheduleReq
	if !decode(w, r, &req) {
		return
	}
	members, ok := s.validateOnCallScheduleReq(w, r, p.TenantID, &req)
	if !ok {
		return
	}
	sc := &store.OnCallSchedule{
		TenantID: p.TenantID, Name: req.Name, Timezone: req.Timezone,
		RotationKind: req.RotationKind, RotationHours: req.RotationHours,
		HandoffMS: req.HandoffMS, Members: members,
	}
	if err := s.Store.CreateOnCallSchedule(r.Context(), sc); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "oncall.schedule.create", "oncall:"+idStr(sc.ID), "ok")
	writeJSON(w, 201, onCallScheduleView{
		OnCallSchedule: *sc,
		Current:        alert.ResolveOnCall(*sc, nil, store.Now()),
	})
}

func (s *Server) updateOnCallSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.Store.GetOnCallSchedule(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req onCallScheduleReq
	if !decode(w, r, &req) {
		return
	}
	members, ok := s.validateOnCallScheduleReq(w, r, p.TenantID, &req)
	if !ok {
		return
	}
	cur.Name, cur.Timezone, cur.RotationKind, cur.RotationHours, cur.HandoffMS, cur.Members =
		req.Name, req.Timezone, req.RotationKind, req.RotationHours, req.HandoffMS, members
	if err := s.Store.UpdateOnCallSchedule(r.Context(), cur); err != nil {
		storeErr(w, s, err)
		return
	}
	ovs, _ := s.Store.ListOnCallOverrides(r.Context(), p.TenantID, cur.ID)
	s.audit(r, "oncall.schedule.update", "oncall:"+idStr(cur.ID), "ok")
	writeJSON(w, 200, onCallScheduleView{
		OnCallSchedule: *cur,
		Current:        alert.ResolveOnCall(*cur, ovs, store.Now()),
		Overrides:      ovs,
	})
}

func (s *Server) deleteOnCallSchedule(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteOnCallSchedule(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "oncall.schedule.delete", "oncall:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) createOnCallOverride(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	schedID, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if _, err := s.Store.GetOnCallSchedule(r.Context(), p.TenantID, schedID); err != nil {
		storeErr(w, s, err)
		return
	}
	var req struct {
		UserID    *int64 `json:"user_id"`
		ChannelID *int64 `json:"channel_id"`
		Label     string `json:"label"`
		Contact   string `json:"contact"`
		StartMS   int64  `json:"start_ms"`
		EndMS     int64  `json:"end_ms"`
		Note      string `json:"note"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.EndMS <= req.StartMS || req.StartMS <= 0 {
		bad(w, "override end_ms must be after start_ms")
		return
	}
	if len(req.Note) > 256 || strings.ContainsAny(req.Note, "\x00") {
		bad(w, "note too long")
		return
	}
	lbl := strings.TrimSpace(req.Label)
	if len(lbl) > 120 || strings.ContainsAny(lbl, "\x00\r\n") {
		bad(w, "invalid label")
		return
	}
	if req.UserID != nil && *req.UserID > 0 {
		u, err := s.Store.TenantUser(r.Context(), p.TenantID, *req.UserID)
		if err != nil {
			bad(w, "user not found")
			return
		}
		if lbl == "" {
			lbl = u.Name
		}
	} else {
		req.UserID = nil
	}
	if req.ChannelID != nil && *req.ChannelID > 0 {
		ch, err := s.Store.GetChannel(r.Context(), p.TenantID, *req.ChannelID)
		if err != nil {
			bad(w, "channel not found")
			return
		}
		if lbl == "" {
			lbl = ch.Name
		}
	} else {
		req.ChannelID = nil
	}
	if lbl == "" {
		lbl = "Override"
	}
	ov := &store.OnCallOverride{
		TenantID: p.TenantID, ScheduleID: schedID, UserID: req.UserID, ChannelID: req.ChannelID,
		Label: lbl, StartMS: req.StartMS, EndMS: req.EndMS, Note: strings.TrimSpace(req.Note),
	}
	if err := s.Store.CreateOnCallOverride(r.Context(), ov); err != nil {
		storeErr(w, s, err)
		return
	}
	if c := strings.TrimSpace(req.Contact); c != "" {
		if len(c) > 256 || strings.ContainsAny(c, "\x00\r\n") {
			_ = s.Store.DeleteOnCallOverride(r.Context(), p.TenantID, ov.ID)
			bad(w, "invalid contact")
			return
		}
		enc, err := s.Box.Seal(c, escalationContactAAD(p.TenantID, "override", ov.ID))
		if err != nil {
			_ = s.Store.DeleteOnCallOverride(r.Context(), p.TenantID, ov.ID)
			internal(w, s, err)
			return
		}
		if err := s.Store.SetOnCallOverrideContact(r.Context(), p.TenantID, ov.ID, enc); err != nil {
			internal(w, s, err)
			return
		}
		ov.HasContact = true
	}
	s.audit(r, "oncall.override.create", "oncall_override:"+idStr(ov.ID), "ok")
	writeJSON(w, 201, ov)
}

func (s *Server) deleteOnCallOverride(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteOnCallOverride(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "oncall.override.delete", "oncall_override:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}

type escalationStepReq struct {
	DelayMin   int    `json:"delay_min"`
	TargetKind string `json:"target_kind"` // channel, schedule, user
	TargetID   int64  `json:"target_id"`
	Contact    string `json:"contact"` // write-only; sealed with AES-256-GCM
}

type escalationPolicyReq struct {
	Name        string              `json:"name"`
	RepeatCount int                 `json:"repeat_count"`
	Enabled     *bool               `json:"enabled"`
	Steps       []escalationStepReq `json:"steps"`
}

func (s *Server) validateEscalationPolicyReq(w http.ResponseWriter, r *http.Request, tenantID int64, req *escalationPolicyReq) ([]store.EscalationStep, bool) {
	name, ok := cleanName(req.Name, 120)
	if !ok {
		bad(w, "name is required (max 120 characters, no line breaks)")
		return nil, false
	}
	req.Name = name
	if req.RepeatCount < 0 || req.RepeatCount > 5 {
		bad(w, "repeat_count must be 0-5")
		return nil, false
	}
	if len(req.Steps) == 0 || len(req.Steps) > 10 {
		bad(w, "escalation policy requires 1-10 steps")
		return nil, false
	}
	steps := make([]store.EscalationStep, 0, len(req.Steps))
	for i, st := range req.Steps {
		if st.DelayMin < 1 || st.DelayMin > 1440 {
			bad(w, fmt.Sprintf("step %d delay_min must be 1-1440", i+1))
			return nil, false
		}
		if st.TargetID <= 0 {
			bad(w, fmt.Sprintf("step %d target_id is required", i+1))
			return nil, false
		}
		switch st.TargetKind {
		case "channel":
			if _, err := s.Store.GetChannel(r.Context(), tenantID, st.TargetID); err != nil {
				bad(w, fmt.Sprintf("step %d channel not found", i+1))
				return nil, false
			}
		case "schedule":
			if _, err := s.Store.GetOnCallSchedule(r.Context(), tenantID, st.TargetID); err != nil {
				bad(w, fmt.Sprintf("step %d schedule not found", i+1))
				return nil, false
			}
		case "user":
			if _, err := s.Store.TenantUser(r.Context(), tenantID, st.TargetID); err != nil {
				bad(w, fmt.Sprintf("step %d user not found", i+1))
				return nil, false
			}
		default:
			bad(w, fmt.Sprintf("step %d target_kind must be channel, schedule or user", i+1))
			return nil, false
		}
		var enc string
		if c := strings.TrimSpace(st.Contact); c != "" {
			if len(c) > 256 || strings.ContainsAny(c, "\x00\r\n") {
				bad(w, fmt.Sprintf("step %d invalid contact", i+1))
				return nil, false
			}
			sealed, err := s.Box.Seal(c, escalationContactAAD(tenantID, "step", int64(i)))
			if err != nil {
				internal(w, s, err)
				return nil, false
			}
			enc = sealed
		}
		steps = append(steps, store.EscalationStep{
			StepOrder: i, DelayMin: st.DelayMin, TargetKind: st.TargetKind, TargetID: st.TargetID,
			ContactEnc: enc, HasContact: enc != "",
		})
	}
	return steps, true
}

func (s *Server) listEscalations(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListEscalationPolicies(r.Context(), getP(r).TenantID)
	if err != nil {
		internal(w, s, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) getEscalation(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	pol, err := s.Store.GetEscalationPolicy(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, pol)
}

func (s *Server) createEscalation(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	var req escalationPolicyReq
	if !decode(w, r, &req) {
		return
	}
	steps, ok := s.validateEscalationPolicyReq(w, r, p.TenantID, &req)
	if !ok {
		return
	}
	pol := &store.EscalationPolicy{
		TenantID: p.TenantID, Name: req.Name, RepeatCount: req.RepeatCount,
		Enabled: req.Enabled == nil || *req.Enabled, Steps: steps,
	}
	if err := s.Store.CreateEscalationPolicy(r.Context(), pol); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "escalation.create", "escalation:"+idStr(pol.ID), "ok")
	writeJSON(w, 201, pol)
}

func (s *Server) updateEscalation(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	cur, err := s.Store.GetEscalationPolicy(r.Context(), p.TenantID, id)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	var req escalationPolicyReq
	if !decode(w, r, &req) {
		return
	}
	steps, ok := s.validateEscalationPolicyReq(w, r, p.TenantID, &req)
	if !ok {
		return
	}
	cur.Name, cur.RepeatCount, cur.Steps = req.Name, req.RepeatCount, steps
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if err := s.Store.UpdateEscalationPolicy(r.Context(), cur); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "escalation.update", "escalation:"+idStr(cur.ID), "ok")
	writeJSON(w, 200, cur)
}

func (s *Server) deleteEscalation(w http.ResponseWriter, r *http.Request) {
	p := getP(r)
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.Store.DeleteEscalationPolicy(r.Context(), p.TenantID, id); err != nil {
		storeErr(w, s, err)
		return
	}
	s.audit(r, "escalation.delete", "escalation:"+idStr(id), "ok")
	w.WriteHeader(http.StatusNoContent)
}
