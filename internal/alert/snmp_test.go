package alert

import (
	"context"
	"github.com/mansgaming712-hue/noctower/internal/snmp"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"testing"
	"time"
)

func TestSNMPIncidentLifecycle(t *testing.T) {
	st, e, notifications, m := setup(t)
	ctx := context.Background()
	// A real enrolled row is required for the FK and tenant check.
	res, err := st.DB.Exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed) VALUES(?,'fixture','192.0.2.1',161,60,1,0,'bulk','3','')`, m.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	d := snmp.Device{ID: id, Config: snmp.Config{Name: "fixture", Address: "192.0.2.1"}}
	rule := store.Rule{TenantID: m.TenantID, Name: "SNMP check", Metric: "snmp_poll_failed", Op: ">=", Threshold: 1, Window: 1, ForCount: 2, Severity: "warning", ChannelIDs: []int64{1}, Enabled: true}
	if err := ValidRule(&rule); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRule(ctx, &rule); err != nil {
		t.Fatal(err)
	}
	observe := func(state string) { e.ObserveSNMP(ctx, m.TenantID, d, state, snmp.Snapshot{}) }
	observe("poll_failed")
	observe("policy_denied")
	observe("poll_failed")
	if len(notifications.msgs) != 0 {
		t.Fatal("incomplete streak fired")
	}
	observe("poll_failed")
	observe("poll_failed")
	inc, err := st.ListIncidents(ctx, m.TenantID, "active", 10)
	if err != nil || len(inc) != 1 || inc[0].MonitorID != nil || inc[0].DeviceID == nil || *inc[0].DeviceID != id || len(notifications.msgs) != 1 {
		t.Fatal("SNMP evidence or deduplication failed")
	}
	observe("available")
	observe("available")
	if len(notifications.msgs) != 2 || notifications.msgs[1].Event != "incident.resolved" {
		t.Fatal("recovery failed")
	}
	now := time.Now().UnixMilli()
	if err := st.CreateMaintenance(ctx, &store.Maintenance{TenantID: m.TenantID, Name: "upgrade", StartsAt: now - 1000, EndsAt: now + 60000}); err != nil {
		t.Fatal(err)
	}
	observe("poll_failed")
	observe("poll_failed")
	if len(notifications.msgs) != 2 {
		t.Fatal("maintenance did not suppress")
	}
	e.ForgetSNMP(m.TenantID, id)
	if len(e.state) != 0 {
		t.Fatal("deleted device state retained")
	}
}
func TestSNMPMissingSignals(t *testing.T) {
	h := snmpReadings("available", snmp.Snapshot{})
	if len(h) != 1 || h["snmp_poll_failed"].value != 0 {
		t.Fatal("fabricated signals from an empty response")
	}
	cold := 0.0
	hot := 78.0
	memory := snmp.MemoryPool{Index: 1, Name: "RAM", Used: 4, Total: 8}
	snap := snmp.Snapshot{Health: &snmp.Health{CPU: &cold, RAM: []snmp.MemoryPool{memory}, Sensors: []snmp.Sensor{{Index: 4, Status: 1, Value: &hot, Unit: "°C"}, {Index: 5, Status: 3, Value: &hot, Unit: "°C"}}}}
	got := snmpReadings("available", snap)
	if got["snmp_cpu_pct"].value != 0 || got["snmp_memory_pct"].value != 50 || got["snmp_temperature_c"].value != 78 {
		t.Fatal(got)
	}
	if len(snmpReadings("policy_denied", snap)) != 0 {
		t.Fatal("out-of-scope device evaluated")
	}
}

func TestSNMPIncidentResolvesWhenMetricOrDeviceGoes(t *testing.T) {
	st, e, notifications, m := setup(t)
	ctx := context.Background()
	res, err := st.DB.Exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed) VALUES(?,'fixture','192.0.2.1',161,60,1,0,'bulk','3','')`, m.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	d := snmp.Device{ID: id, Config: snmp.Config{Name: "fixture", Address: "192.0.2.1"}}
	rule := store.Rule{TenantID: m.TenantID, Name: "uplink", Metric: "snmp_interface_down", Op: ">=", Threshold: 1, Window: 1, ForCount: 2, Severity: "warning", ChannelIDs: []int64{1}, Enabled: true}
	if err := st.CreateRule(ctx, &rule); err != nil {
		t.Fatal(err)
	}
	fp := snmpPrefix(m.TenantID, id) + itoa(rule.ID)
	iface := func(admin, oper uint32) snmp.Snapshot {
		return snmp.Snapshot{Interfaces: []snmp.Interface{{Index: 1, Name: "ge-0/0/0", Admin: &admin, Oper: &oper}}}
	}
	status := func() string {
		var s string
		_ = st.DB.QueryRow(`SELECT status FROM incidents WHERE fingerprint = ? ORDER BY id DESC LIMIT 1`, fp).Scan(&s)
		return s
	}
	e.ObserveSNMP(ctx, m.TenantID, d, "available", iface(1, 2))
	e.ObserveSNMP(ctx, m.TenantID, d, "available", iface(1, 2))
	if status() != store.IncidentOpen {
		t.Fatal("interface down did not fire")
	}
	// An unreachable device says nothing about the interface.
	e.ObserveSNMP(ctx, m.TenantID, d, "poll_failed", snmp.Snapshot{})
	e.ObserveSNMP(ctx, m.TenantID, d, "poll_failed", snmp.Snapshot{})
	if status() != store.IncidentOpen {
		t.Fatal("poll failure resolved an interface incident")
	}
	// The only admin-up interface is shut: the metric is gone for ForCount polls.
	e.ObserveSNMP(ctx, m.TenantID, d, "available", iface(2, 2))
	if status() != store.IncidentOpen {
		t.Fatal("resolved before for_count")
	}
	e.ObserveSNMP(ctx, m.TenantID, d, "available", iface(2, 2))
	if status() != store.IncidentResolved || notifications.msgs[len(notifications.msgs)-1].Event != "incident.resolved" {
		t.Fatal("incident kept open after its metric stopped being reported")
	}
	// Removing the device resolves an open incident whose device id the delete cleared.
	e.ObserveSNMP(ctx, m.TenantID, d, "available", iface(1, 2))
	e.ObserveSNMP(ctx, m.TenantID, d, "available", iface(1, 2))
	if status() != store.IncidentOpen {
		t.Fatal("did not fire again")
	}
	if _, err := st.DB.Exec(`DELETE FROM snmp_devices WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	e.ForgetSNMP(m.TenantID, id)
	if status() != store.IncidentResolved || len(e.state) != 0 {
		t.Fatal("removed device left its incident open")
	}
}
