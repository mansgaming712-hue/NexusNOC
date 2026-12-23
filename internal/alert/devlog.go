package alert

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mansgaming712-hue/noctower/internal/devlog"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

// ValidDevlogRule checks a syslog/trap alert rule's fields.
func ValidDevlogRule(r *store.DevlogRule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || utf8.RuneCountInString(r.Name) > 120 || strings.ContainsAny(r.Name, "\x00\r\n") {
		return fmt.Errorf("name is required (max 120 characters, no line breaks)")
	}
	if r.Kind == "" {
		r.Kind = "any"
	}
	if r.Kind != "any" && r.Kind != "syslog" && r.Kind != "trap" {
		return fmt.Errorf("kind must be any, syslog or trap")
	}
	if r.MaxSeverity < 0 || r.MaxSeverity > 7 {
		return fmt.Errorf("max_severity must be 0-7")
	}
	if len(r.HostPattern) > 128 || strings.ContainsAny(r.HostPattern, "\x00\r\n") {
		return fmt.Errorf("host_pattern must be at most 128 bytes without line breaks")
	}
	if len(r.MessageRegex) > 256 || strings.ContainsAny(r.MessageRegex, "\x00\r\n") {
		return fmt.Errorf("message_regex must be at most 256 bytes without line breaks")
	}
	if r.MessageRegex != "" {
		if _, err := regexp.Compile(r.MessageRegex); err != nil {
			return fmt.Errorf("invalid message_regex: %w", err)
		}
	}
	if !contains(Severities, r.AlertSeverity) {
		return fmt.Errorf("alert_severity must be critical, warning or info")
	}
	if r.CooldownS < 0 || r.CooldownS > 86400 {
		return fmt.Errorf("cooldown_s must be 0-86400")
	}
	return nil
}

// ObserveDeviceEvent evaluates every enabled syslog/trap alert rule for tenantID.
// Matched events open/deduplicate incidents with DeviceID set so they feed the
// existing maintenance-window, correlation, notification, ticket, and escalation paths.
func (e *Engine) ObserveDeviceEvent(ctx context.Context, tenantID int64, ev devlog.Event) {
	rules, err := e.Store.EnabledDevlogRules(ctx, tenantID)
	if err != nil || len(rules) == 0 {
		return
	}
	var searchable strings.Builder
	searchable.WriteString(ev.Message)
	for _, vb := range ev.Detail {
		searchable.WriteByte(' ')
		searchable.WriteString(vb.OID)
		searchable.WriteByte('=')
		searchable.WriteString(vb.Value)
	}
	text := searchable.String()
	srcLower := strings.ToLower(ev.Source)
	nameLower := strings.ToLower(ev.DeviceName)

	for _, dr := range rules {
		if dr.Kind != "any" && dr.Kind != ev.Kind {
			continue
		}
		if ev.Severity >= 0 && ev.Severity > dr.MaxSeverity {
			continue
		}
		if dr.DeviceID != nil && *dr.DeviceID != ev.Device {
			continue
		}
		if pat := strings.ToLower(strings.TrimSpace(dr.HostPattern)); pat != "" {
			if !strings.Contains(srcLower, pat) && !strings.Contains(nameLower, pat) {
				continue
			}
		}
		if dr.MessageRegex != "" {
			re, err := regexp.Compile(dr.MessageRegex)
			if err != nil || !re.MatchString(text) {
				continue
			}
		}
		fp := fmt.Sprintf("devlog:%d:%d", dr.ID, ev.Device)
		devID := ev.Device
		label := ev.DeviceName
		if label == "" {
			label = ev.Source
		}
		if label == "" {
			label = fmt.Sprintf("device #%d", ev.Device)
		}
		desc := fmt.Sprintf("%s from %s (%s): %s", ev.Kind, label, ev.Source, ev.Message)
		if len(desc) > 400 {
			desc = desc[:400]
		}
		rule := store.Rule{
			ID:                 dr.ID,
			TenantID:           tenantID,
			Name:               dr.Name,
			Metric:             ev.Kind,
			Op:                 "<=",
			Threshold:          float64(dr.MaxSeverity),
			Severity:           dr.AlertSeverity,
			CooldownS:          dr.CooldownS,
			ChannelIDs:         dr.ChannelIDs,
			EscalationPolicyID: dr.EscalationPolicyID,
			Enabled:            dr.Enabled,
		}
		sub := subject{
			TenantID:    tenantID,
			Name:        label,
			Description: desc,
			DeviceID:    &devID,
		}
		e.mu.Lock()
		st := e.state[fp]
		if st == nil {
			st = &ruleState{}
			e.state[fp] = st
		}
		cool := dr.CooldownS > 0 && !st.lastNotified.IsZero() && e.Now().Sub(st.lastNotified) < time.Duration(dr.CooldownS)*time.Second
		e.mu.Unlock()
		if cool {
			continue
		}
		// Keep rule_id NULL on the incident because dr.ID lives in devlog_alert_rules, not alert_rules.
		if e.inMaintenance(ctx, sub) {
			e.publish(tenantID, "alert.suppressed", map[string]any{"devlog_rule_id": dr.ID, "snmp_device_id": ev.Device, "reason": "maintenance window"})
			continue
		}
		set, _ := e.CorrelationSettings(ctx, tenantID)
		v := float64(ev.Severity)
		title := fmt.Sprintf("%s: %s (%s)", label, dr.Name, ev.Kind)
		if set.Enabled && sub.key() != "" {
			e.fireCorrelated(ctx, rule, sub, v, fp, st, set, sub.key())
			// Clear foreign rule_id if created from devlog rule.
			if inc, err := e.Store.OpenIncidentByFingerprint(ctx, tenantID, fp); err == nil && inc.RuleID != nil {
				_, _ = e.Store.DB.ExecContext(ctx, `UPDATE incidents SET rule_id=NULL WHERE id=? AND tenant_id=?`, inc.ID, tenantID)
			}
			continue
		}
		inc, isNew, err := e.Store.OpenIncident(ctx, &store.Incident{
			TenantID:    tenantID,
			DeviceID:    &devID,
			Fingerprint: fp,
			Title:       title,
			Severity:    dr.AlertSeverity,
			LastValue:   &v,
		})
		if err != nil || !isNew {
			continue
		}
		e.opened(ctx, rule, sub, inc)
		e.notifyOpened(ctx, rule, sub, inc, st, nil)
	}
}
