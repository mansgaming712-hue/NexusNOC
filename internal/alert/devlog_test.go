package alert

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/devlog"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestObserveDeviceEventRules(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "devlog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ten, err := st.CreateTenant(ctx, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"core-r1", "branch-sw1", "edge-sw"} {
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO snmp_devices(id, tenant_id, name, address, port, interval_s, timeout_s, retries, walk_mode, version, sealed)
			VALUES (?, ?, ?, ?, 161, 60, 2, 1, 'bulk', '2c', 'v1:test')`, i+1, ten.ID, name, "10.0.0."+string(rune('1'+i))); err != nil {
			t.Fatal(err)
		}
	}
	ch := &store.Channel{TenantID: ten.ID, Name: "Ops", Kind: "webhook", Enabled: true}
	if err := st.CreateChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}
	dr := &store.DevlogRule{
		TenantID: ten.ID, Name: "BGP Down", Kind: "syslog", MaxSeverity: 4,
		HostPattern: "core", MessageRegex: `BGP.*down`, AlertSeverity: "critical",
		CooldownS: 300, ChannelIDs: []int64{ch.ID}, Enabled: true,
	}
	if err := st.CreateDevlogRule(ctx, dr); err != nil {
		t.Fatal(err)
	}
	spy := &spyDispatcher{}
	eng := New(st, spy, nil)
	eng.CorrelationWindow = 0

	// Non-matching severity (info = 6 > 4).
	eng.ObserveDeviceEvent(ctx, ten.ID, devlog.Event{
		Device: 1, DeviceName: "core-r1", Kind: "syslog", Severity: 6, Source: "10.0.0.1", Message: "BGP peer down",
	})
	if incs, _ := st.ListIncidents(ctx, ten.ID, "active", 10); len(incs) != 0 {
		t.Fatalf("expected no incident for severity 6, got %d", len(incs))
	}

	// Non-matching host.
	eng.ObserveDeviceEvent(ctx, ten.ID, devlog.Event{
		Device: 2, DeviceName: "branch-sw1", Kind: "syslog", Severity: 2, Source: "10.0.0.2", Message: "BGP peer down",
	})
	if incs, _ := st.ListIncidents(ctx, ten.ID, "active", 10); len(incs) != 0 {
		t.Fatalf("expected no incident for non-matching host, got %d", len(incs))
	}

	// Matching syslog opens incident and notifies once.
	eng.ObserveDeviceEvent(ctx, ten.ID, devlog.Event{
		Device: 1, DeviceName: "core-r1", Kind: "syslog", Severity: 3, Source: "10.0.0.1", Message: "BGP neighbor 192.0.2.1 down",
	})
	incs, err := st.ListIncidents(ctx, ten.ID, "active", 10)
	if err != nil || len(incs) != 1 {
		t.Fatalf("expected 1 active incident, got %d (%v)", len(incs), err)
	}
	if spy.count() != 1 {
		t.Fatalf("expected 1 notification, got %d", spy.count())
	}

	// Second matching event hits dedupe/cooldown.
	eng.ObserveDeviceEvent(ctx, ten.ID, devlog.Event{
		Device: 1, DeviceName: "core-r1", Kind: "syslog", Severity: 3, Source: "10.0.0.1", Message: "BGP neighbor 192.0.2.2 down",
	})
	if spy.count() != 1 {
		t.Fatalf("cooldown should prevent second notification, got %d", spy.count())
	}

	// Trap varbind regex match works too.
	trRule := &store.DevlogRule{
		TenantID: ten.ID, Name: "LinkDown Trap", Kind: "trap", MaxSeverity: 4,
		MessageRegex: `\.1\.3\.6\.1\.6\.3\.1\.1\.5\.3`, AlertSeverity: "warning", CooldownS: 60, Enabled: true,
	}
	if err := st.CreateDevlogRule(ctx, trRule); err != nil {
		t.Fatal(err)
	}
	eng.ObserveDeviceEvent(ctx, ten.ID, devlog.Event{
		Device: 3, DeviceName: "edge-sw", Kind: "trap", Severity: 3, Source: "10.0.0.3", Message: "trap",
		Detail: []devlog.Varbind{{OID: ".1.3.6.1.6.3.1.1.4.1.0", Type: "ObjectIdentifier", Value: ".1.3.6.1.6.3.1.1.5.3"}},
	})
	if incs, _ := st.ListIncidents(ctx, ten.ID, "active", 10); len(incs) != 2 {
		t.Fatalf("expected 2 active incidents after trap match, got %d", len(incs))
	}
}
