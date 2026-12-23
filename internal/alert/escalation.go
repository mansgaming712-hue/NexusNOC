package alert

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/notify"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// OnCallActive describes who is currently on call for a schedule.
type OnCallActive struct {
	Label      string `json:"label"`
	UserID     *int64 `json:"user_id,omitempty"`
	ChannelID  *int64 `json:"channel_id,omitempty"`
	Override   bool   `json:"override"`
	HasContact bool   `json:"has_contact,omitempty"`
	ContactEnc string `json:"-"`
}

// ResolveOnCall determines who is on call at atMS.
// Active overrides take precedence (latest created override wins when overlapping).
func ResolveOnCall(sched store.OnCallSchedule, overrides []store.OnCallOverride, atMS int64) *OnCallActive {
	var best *store.OnCallOverride
	for i := range overrides {
		ov := &overrides[i]
		if ov.StartMS <= atMS && atMS < ov.EndMS {
			if best == nil || ov.CreatedAt > best.CreatedAt || (ov.CreatedAt == best.CreatedAt && ov.ID > best.ID) {
				best = ov
			}
		}
	}
	if best != nil {
		label := best.Label
		if label == "" {
			label = "Override"
		}
		return &OnCallActive{
			Label:      label,
			UserID:     best.UserID,
			ChannelID:  best.ChannelID,
			Override:   true,
			HasContact: best.ContactEnc != "",
			ContactEnc: best.ContactEnc,
		}
	}
	n := len(sched.Members)
	if n == 0 {
		return nil
	}
	hours := sched.RotationHours
	if hours <= 0 {
		hours = 168
	}
	periodMS := int64(hours) * 3600 * 1000
	diff := float64(atMS - sched.HandoffMS)
	slot := int64(math.Floor(diff / float64(periodMS)))
	idx := int(((slot % int64(n)) + int64(n)) % int64(n))
	m := sched.Members[idx]
	label := m.Label
	if label == "" {
		label = fmt.Sprintf("Member %d", idx+1)
	}
	return &OnCallActive{
		Label:      label,
		UserID:     m.UserID,
		ChannelID:  m.ChannelID,
		Override:   false,
		HasContact: m.ContactEnc != "",
		ContactEnc: m.ContactEnc,
	}
}

// StartEscalationIfConfigured starts tracking escalation for a newly opened incident.
func (e *Engine) StartEscalationIfConfigured(ctx context.Context, tenantID int64, policyID *int64, inc *store.Incident) {
	if policyID == nil || *policyID <= 0 || inc == nil {
		return
	}
	pol, err := e.Store.GetEscalationPolicy(ctx, tenantID, *policyID)
	if err != nil || !pol.Enabled || len(pol.Steps) == 0 {
		return
	}
	nextAt := inc.OpenedAt + int64(pol.Steps[0].DelayMin)*60_000
	_ = e.Store.StartIncidentEscalation(ctx, store.IncidentEscalation{
		IncidentID:  inc.ID,
		TenantID:    tenantID,
		PolicyID:    pol.ID,
		CurrentStep: 0,
		RepeatNum:   0,
		NextAtMS:    nextAt,
	})
}

// RunEscalations polls due incident escalations until ctx is cancelled.
func (e *Engine) RunEscalations(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.ProcessDueEscalations(ctx, e.Now().UnixMilli())
		}
	}
}

// ProcessDueEscalations notifies and advances every escalation due at or before nowMS.
func (e *Engine) ProcessDueEscalations(ctx context.Context, nowMS int64) {
	due, err := e.Store.DueIncidentEscalations(ctx, nowMS, 100)
	if err != nil {
		return
	}
	for _, esc := range due {
		inc, err := e.Store.GetIncident(ctx, esc.TenantID, esc.IncidentID)
		if err != nil || inc.Status != store.IncidentOpen {
			_ = e.Store.StopIncidentEscalation(ctx, esc.IncidentID)
			continue
		}
		pol, err := e.Store.GetEscalationPolicy(ctx, esc.TenantID, esc.PolicyID)
		if err != nil || !pol.Enabled || esc.CurrentStep < 0 || esc.CurrentStep >= len(pol.Steps) {
			_ = e.Store.StopIncidentEscalation(ctx, esc.IncidentID)
			continue
		}
		step := pol.Steps[esc.CurrentStep]
		targetDesc := fmt.Sprintf("%s #%d", step.TargetKind, step.TargetID)
		var notifyChannels []int64

		switch step.TargetKind {
		case "channel":
			if ch, err := e.Store.GetChannel(ctx, esc.TenantID, step.TargetID); err == nil {
				targetDesc = "channel " + ch.Name
				notifyChannels = append(notifyChannels, ch.ID)
			}
		case "schedule":
			if sched, err := e.Store.GetOnCallSchedule(ctx, esc.TenantID, step.TargetID); err == nil {
				ovs, _ := e.Store.ListOnCallOverrides(ctx, esc.TenantID, sched.ID)
				if active := ResolveOnCall(*sched, ovs, nowMS); active != nil {
					kind := "on-call"
					if active.Override {
						kind = "on-call override"
					}
					targetDesc = fmt.Sprintf("%s (%s: %s)", sched.Name, kind, active.Label)
					if active.ChannelID != nil && *active.ChannelID > 0 {
						notifyChannels = append(notifyChannels, *active.ChannelID)
					}
				} else {
					targetDesc = sched.Name + " (no active member)"
				}
			}
		case "user":
			if u, err := e.Store.TenantUser(ctx, esc.TenantID, step.TargetID); err == nil {
				targetDesc = "user " + u.Name
			}
		}

		msg := fmt.Sprintf("Escalated (step %d, policy %s) to %s", esc.CurrentStep+1, pol.Name, targetDesc)
		_ = e.Store.AddIncidentEvent(ctx, store.IncidentEvent{
			TenantID: esc.TenantID, IncidentID: inc.ID, Kind: "escalated", Actor: "system", Message: msg,
		})
		if len(notifyChannels) > 0 && e.Notifier != nil {
			nmsg := notify.Message{
				Event:    "incident.escalated",
				Incident: inc.ID,
				Title:    fmt.Sprintf("[Escalation %d] %s", esc.CurrentStep+1, inc.Title),
				Body:     msg,
				Severity: inc.Severity,
				Status:   inc.Status,
				At:       time.UnixMilli(nowMS).UTC(),
				Demo:     e.Demo,
			}
			e.Notifier.Dispatch(esc.TenantID, notifyChannels, &inc.ID, nmsg)
		}
		e.publish(esc.TenantID, "incident.escalated", map[string]any{
			"incident_id": inc.ID, "policy_id": pol.ID, "step": esc.CurrentStep + 1, "target": targetDesc,
		})

		nextStep := esc.CurrentStep + 1
		nextRepeat := esc.RepeatNum
		stopped := false
		if nextStep >= len(pol.Steps) {
			if nextRepeat < pol.RepeatCount {
				nextStep = 0
				nextRepeat++
			} else {
				stopped = true
			}
		}
		nextAt := nowMS
		if !stopped {
			nextAt = nowMS + int64(pol.Steps[nextStep].DelayMin)*60_000
		}
		_ = e.Store.AdvanceIncidentEscalation(ctx, inc.ID, nextStep, nextRepeat, nextAt, stopped)
	}
}
