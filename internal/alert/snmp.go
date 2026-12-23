package alert

import (
	"context"
	"fmt"
	"github.com/mansgaming712-hue/noctower/internal/snmp"
	"strings"
)

var snmpMetrics = []string{"snmp_poll_failed", "snmp_interface_down", "snmp_util_pct", "snmp_errors_per_second", "snmp_discards_per_second", "snmp_cpu_pct", "snmp_memory_pct", "snmp_temperature_c"}

type reading struct {
	value  float64
	source string
}

// Each rule evaluates one observation per device. For metrics with multiple
// contributors the reading is the largest value reported in this poll.
func snmpReadings(state string, s snmp.Snapshot) map[string]reading {
	values := map[string]reading{}
	switch state {
	case "poll_failed":
		values["snmp_poll_failed"] = reading{1, "SNMP poll"}
		return values
	case "available":
		values["snmp_poll_failed"] = reading{0, "SNMP poll"}
	default:
		return values
	}
	add := func(k, src string, v *float64) {
		if v != nil {
			old, ok := values[k]
			if !ok || *v > old.value {
				values[k] = reading{*v, src}
			}
		}
	}
	for _, r := range s.Interfaces {
		name := fmt.Sprintf("ifIndex %d %s", r.Index, r.Name)
		if r.Admin != nil && *r.Admin == 1 && r.Oper != nil {
			var down float64
			switch *r.Oper {
			case 1, 5:
				add("snmp_interface_down", name, &down)
			case 2, 7:
				down = 1
				add("snmp_interface_down", name, &down)
			}
		}
		add("snmp_util_pct", name+" inbound", r.InUtil)
		add("snmp_util_pct", name+" outbound", r.OutUtil)
		add("snmp_errors_per_second", name, r.ErrorsPerSecond)
		add("snmp_discards_per_second", name, r.DiscardsPerSecond)
	}
	if h := s.Health; h != nil {
		add("snmp_cpu_pct", "HOST-RESOURCES-MIB", h.CPU)
		for _, ram := range h.RAM {
			if ram.Total > 0 {
				pct := float64(ram.Used) / float64(ram.Total) * 100
				add("snmp_memory_pct", ram.Name, &pct)
			}
		}
		for _, sensor := range h.Sensors {
			if sensor.Status == 1 && sensor.Unit == "°C" {
				add("snmp_temperature_c", fmt.Sprintf("sensor %d %s", sensor.Index, sensor.Name), sensor.Value)
			}
		}
	}
	return values
}
func snmpPrefix(tenant, id int64) string { return fmt.Sprintf("snmp:%d:%d:", tenant, id) }
func (e *Engine) ForgetSNMP(t, id int64) {
	prefix := snmpPrefix(t, id)
	// The delete cleared the incidents' device id; nothing will observe the device again.
	e.retire(context.Background(), t, "device removed", nil, prefix+"%")
	e.mu.Lock()
	defer e.mu.Unlock()
	for fp := range e.state {
		if strings.HasPrefix(fp, prefix) {
			delete(e.state, fp)
		}
	}
}
func (e *Engine) ObserveSNMP(ctx context.Context, t int64, d snmp.Device, state string, s snmp.Snapshot) {
	values := snmpReadings(state, s)
	for _, r := range e.tenantRules(ctx, t) {
		if !r.Enabled || r.MonitorID != nil || !contains(snmpMetrics, r.Metric) {
			continue
		}
		fp := snmpPrefix(t, d.ID) + fmt.Sprint(r.ID)
		v, ok := values[r.Metric]
		if !ok {
			// A successful poll that no longer reports the metric (say the only
			// admin-up interface was shut) can never recover an open incident.
			e.mu.Lock()
			st := e.state[fp]
			if st == nil && state == "available" {
				st = &ruleState{}
				e.state[fp] = st
			}
			gone := false
			if st != nil {
				st.breach = 0
				st.clear = 0
				if state == "available" {
					st.missing++
					gone = st.missing == r.ForCount
				}
			}
			e.mu.Unlock()
			if gone {
				e.retire(ctx, t, "metric no longer reported", &r, fp)
			}
			continue
		}
		e.mu.Lock()
		if st := e.state[fp]; st != nil {
			st.missing = 0
		}
		e.mu.Unlock()
		src := subject{TenantID: t, DeviceID: &d.ID, Name: d.Name + " · " + v.source, Description: fmt.Sprintf("Local SNMP observation on %s (%s) · %s", d.Name, d.Address, v.source)}
		e.evaluate(ctx, r, src, v.value, fp)
	}
}
