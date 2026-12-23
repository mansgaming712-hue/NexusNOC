package api

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mansgaming712-hue/noctower/internal/devlog"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestDeviceEvents(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	other := createTenantUser(t, admin, "Other tenant", "other@example.com", store.RoleTenantAdmin)
	if err := e.api.Scopes.Set(1, []string{"192.0.2.1/32"}); err != nil {
		t.Fatal(err)
	}
	code, b, _ := admin.do("POST", "/api/v1/snmp/devices", map[string]any{"name": "edge", "address": "192.0.2.1",
		"credential": map[string]string{"version": "2c", "community": "fixture-trap"}})
	must(t, code, 201, b)

	// The directory unseals the stored community for trap checks.
	src, err := e.api.SNMP.Sources(context.Background())
	if err != nil || len(src) != 1 || src[0].Community != "fixture-trap" || src[0].Address != "192.0.2.1" {
		t.Fatalf("sources = %+v, %v", src, err)
	}

	idle, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.api.DevLog.Run(ctx, idle, nil); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	e.api.DevLog.Reload(ctx)
	from := netip.MustParseAddr("192.0.2.1")
	if !e.api.DevLog.Handle(devlog.KindSyslog, from, []byte("<12>BGP neighbor down")) {
		t.Fatal("syslog refused")
	}
	trap, _ := (&gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "fixture-trap", PDUType: gosnmp.SNMPv2Trap,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.3"}}}).MarshalMsg()
	if !e.api.DevLog.Handle(devlog.KindTrap, from, trap) {
		t.Fatal("trap refused")
	}

	var list []any
	for range 200 {
		code, b, _ = admin.do("GET", "/api/v1/device-events", nil)
		must(t, code, 200, b)
		if list = b["events"].([]any); len(list) == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(list) != 2 {
		t.Fatalf("events: %v", list)
	}
	if l := b["listening"].(map[string]any); l["syslog"] != true || l["trap"] != false {
		t.Fatalf("listening = %v", l)
	}
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "fixture-trap") {
		t.Fatal("community leaked in device events")
	}
	code, b, _ = admin.do("GET", "/api/v1/device-events?kind=trap", nil)
	must(t, code, 200, b)
	if ev := b["events"].([]any); len(ev) != 1 || !strings.HasPrefix(ev[0].(map[string]any)["message"].(string), "linkDown") {
		t.Fatalf("trap filter: %v", ev)
	}
	code, b, _ = admin.do("GET", "/api/v1/device-events?kind=nope", nil)
	must(t, code, 400, b)
	code, b, _ = other.do("GET", "/api/v1/device-events", nil)
	must(t, code, 200, b)
	if len(b["events"].([]any)) != 0 {
		t.Fatal("another tenant sees the events")
	}
	// Narrowing the tenant's scope stops the device from being heard.
	if err := e.api.Scopes.Set(1, []string{"198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}
	e.api.DevLog.Reload(ctx)
	if e.api.DevLog.Handle(devlog.KindSyslog, from, []byte("<12>late")) {
		t.Fatal("out-of-scope device still heard")
	}
}

// Enrolling, re-keying or deleting a device takes effect for syslog and traps
// at once, not at the receiver's next periodic reload.
func TestDeviceEventsFollowEnrolment(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	if err := e.api.Scopes.Set(1, []string{"192.0.2.1/32"}); err != nil {
		t.Fatal(err)
	}
	idle, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.api.DevLog.Run(ctx, idle, nil); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	from := netip.MustParseAddr("192.0.2.1")
	trap := func(community string) []byte {
		b, _ := (&gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: community, PDUType: gosnmp.SNMPv2Trap,
			Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.3"}}}).MarshalMsg()
		return b
	}
	// Wait for Run's first reload so it cannot land after the enrolment.
	for range 200 {
		if e.api.DevLog.Syslog.Load() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	code, b, _ := admin.do("POST", "/api/v1/snmp/devices", map[string]any{"name": "edge", "address": "192.0.2.1",
		"credential": map[string]string{"version": "2c", "community": "first-community"}})
	must(t, code, 201, b)
	id := int64(b["id"].(float64))
	if !e.api.DevLog.Handle(devlog.KindSyslog, from, []byte("<12>right after enrolment")) {
		t.Fatal("syslog from a just-enrolled device refused")
	}

	code, b, _ = admin.do("PUT", "/api/v1/snmp/devices/"+idStr(id)+"/credential", map[string]any{"version": "2c", "community": "second-community"})
	must(t, code, 204, b)
	if e.api.DevLog.Handle(devlog.KindTrap, from, trap("first-community")) {
		t.Fatal("trap with the replaced community accepted")
	}
	if !e.api.DevLog.Handle(devlog.KindTrap, from, trap("second-community")) {
		t.Fatal("trap with the new community refused")
	}

	code, b, _ = admin.do("DELETE", "/api/v1/snmp/devices/"+idStr(id), nil)
	must(t, code, 204, b)
	if e.api.DevLog.Handle(devlog.KindSyslog, from, []byte("<12>after deletion")) {
		t.Fatal("syslog from a deleted device accepted")
	}
}

// Narrowing a tenant's target scope stops its out-of-scope devices and flow
// exporters from being heard at once, as it stops its monitors at once.
func TestScopeChangeStopsIntakeAtOnce(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	code, b, _ := admin.do("PUT", "/api/v1/tenants/1/targets", map[string]any{"allow": []string{"192.0.2.0/24"}})
	must(t, code, 200, b)
	code, b, _ = admin.do("POST", "/api/v1/snmp/devices", map[string]any{"name": "edge", "address": "192.0.2.1",
		"credential": map[string]string{"version": "2c", "community": "scope-test"}})
	must(t, code, 201, b)
	code, b, _ = admin.do("POST", "/api/v1/flows/exporters", map[string]any{"name": "r1", "address": "192.0.2.2"})
	must(t, code, 201, b)
	ctx := context.Background()
	e.api.DevLog.Reload(ctx)
	e.api.Flows.Reload(ctx)
	dev, exp := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if !e.api.DevLog.Handle(devlog.KindSyslog, dev, []byte("<12>in scope")) {
		t.Fatal("in-scope device refused")
	}
	if !e.api.Flows.Handle(exp, flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 1, 1, 1, 100)) {
		t.Fatal("in-scope exporter refused")
	}

	code, b, _ = admin.do("PUT", "/api/v1/tenants/1/targets", map[string]any{"allow": []string{"198.51.100.0/24"}})
	must(t, code, 200, b)
	if e.api.DevLog.Handle(devlog.KindSyslog, dev, []byte("<12>out of scope")) {
		t.Fatal("device outside the narrowed scope still heard")
	}
	if e.api.Flows.Handle(exp, flowV5(0, "10.0.0.1", "10.0.0.2", 1, 2, 1, 1, 1, 100)) {
		t.Fatal("exporter outside the narrowed scope still heard")
	}
}
