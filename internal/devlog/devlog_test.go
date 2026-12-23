package devlog

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mansgaming712-hue/noctower/internal/snmp"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestParseSyslog(t *testing.T) {
	cases := []struct {
		in       string
		sev, fac int
		msg      string
		ok       bool
	}{
		{"<34>Oct 11 22:14:15 mymachine su: 'su root' failed", 2, 4, "Oct 11 22:14:15 mymachine su: 'su root' failed", true},
		{"<165>1 2003-10-11T22:14:15.003Z host app - ID47 - hi", 5, 20, "1 2003-10-11T22:14:15.003Z host app - ID47 - hi", true},
		{"<191>x", 7, 23, "x", true},
		{"<192>x", 5, 1, "<192>x", true},
		{"<01>x", 5, 1, "<01>x", true},
		{"<abc>x", 5, 1, "<abc>x", true},
		{"no pri here", 5, 1, "no pri here", true},
		{"<0>", 0, 0, "", false},
		{"", 0, 0, "", false},
		{"<13>a\x00b\x1b[31mc\r\nd‮e", 5, 1, "ab[31mc de", true},
	}
	for _, c := range cases {
		sev, fac, msg, ok := ParseSyslog([]byte(c.in))
		if ok != c.ok || (ok && (sev != c.sev || fac != c.fac || msg != c.msg)) {
			t.Errorf("ParseSyslog(%q) = %d %d %q %v, want %d %d %q %v", c.in, sev, fac, msg, ok, c.sev, c.fac, c.msg, c.ok)
		}
	}
	_, _, msg, _ := ParseSyslog([]byte("<13>" + strings.Repeat("é", 5000)))
	if len(msg) > maxMessage || !strings.HasPrefix(msg, "é") || strings.ContainsRune(msg, '�') {
		t.Fatalf("long message not cut on a rune boundary: %d bytes", len(msg))
	}
	_, _, msg, _ = ParseSyslog([]byte("<13>ok \xff\xfe bad"))
	if msg != "ok �� bad" && msg != "ok � bad" {
		t.Fatalf("invalid UTF-8 kept: %q", msg)
	}
}

func v2trap(t *testing.T, community, oid string, extra ...gosnmp.SnmpPDU) []byte {
	t.Helper()
	vars := append([]gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(42)},
		{Name: snmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: oid},
	}, extra...)
	b, err := (&gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: community, PDUType: gosnmp.SNMPv2Trap, RequestID: 7, Variables: vars}).MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseTrap(t *testing.T) {
	b := v2trap(t, "pub", ".1.3.6.1.6.3.1.1.5.3",
		gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.2.2", Type: gosnmp.OctetString, Value: []byte("eth0\x1b[2J")},
		gosnmp.SnmpPDU{Name: ".1.3.6.1.4.1.9.1", Type: gosnmp.OctetString, Value: []byte{0, 1, 0xff}})
	tr, err := ParseTrap(b)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Community != "pub" || tr.Severity != 3 || tr.Message != "linkDown (.1.3.6.1.6.3.1.1.5.3)" {
		t.Fatalf("v2c trap = %+v", tr)
	}
	if len(tr.Varbinds) != 4 || tr.Varbinds[2].Value != "657468301b5b324a" || tr.Varbinds[3].Value != "0001ff" {
		t.Fatalf("varbinds = %+v", tr.Varbinds)
	}

	v1, err := (&gosnmp.SnmpPacket{Version: gosnmp.Version1, Community: "pub", PDUType: gosnmp.Trap,
		SnmpTrap: gosnmp.SnmpTrap{Enterprise: ".1.3.6.1.4.1.9", AgentAddress: "10.0.0.1", GenericTrap: 6, SpecificTrap: 17, Timestamp: 5}}).MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	if tr, err := ParseTrap(v1); err != nil || tr.Message != "trap .1.3.6.1.4.1.9.0.17" || tr.Severity != 5 {
		t.Fatalf("v1 trap = %+v, %v", tr, err)
	}
	v1cold, _ := (&gosnmp.SnmpPacket{Version: gosnmp.Version1, Community: "pub", PDUType: gosnmp.Trap,
		SnmpTrap: gosnmp.SnmpTrap{Enterprise: ".1.3.6.1.4.1.9", AgentAddress: "10.0.0.1", GenericTrap: 0}}).MarshalMsg()
	if tr, err := ParseTrap(v1cold); err != nil || !strings.HasPrefix(tr.Message, "coldStart") {
		t.Fatalf("v1 coldStart = %+v, %v", tr, err)
	}

	many := make([]gosnmp.SnmpPDU, 50)
	for i := range many {
		many[i] = gosnmp.SnmpPDU{Name: ".1.3.6.1.4.1.1.1", Type: gosnmp.OctetString, Value: []byte(strings.Repeat("a", 1000))}
	}
	if tr, err := ParseTrap(v2trap(t, "pub", ".1.3.6.1.4.1.1", many...)); err != nil || len(tr.Varbinds) != maxVarbinds || len(tr.Varbinds[5].Value) != maxValue {
		t.Fatalf("caps not applied: %d varbinds, %v", len(tr.Varbinds), err)
	}

	inform, _ := (&gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "pub", PDUType: gosnmp.InformRequest,
		Variables: []gosnmp.SnmpPDU{{Name: snmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.1"}}}).MarshalMsg()
	if _, err := ParseTrap(inform); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("inform: %v", err)
	}
	v3 := []byte{0x30, 0x10, 0x02, 0x01, 0x03, 0x30, 0x00}
	if _, err := ParseTrap(v3); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v3: %v", err)
	}
	get, _ := (&gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "pub", PDUType: gosnmp.GetRequest,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.Null}}}).MarshalMsg()
	if _, err := ParseTrap(get); err == nil {
		t.Fatal("a GetRequest was read as a trap")
	}
	for i := range b {
		if _, err := ParseTrap(b[:i]); err == nil {
			t.Fatalf("truncated trap (%d of %d bytes) accepted", i, len(b))
		}
	}
	for _, junk := range [][]byte{nil, {0x30}, {0x30, 0x84, 1, 2, 3, 4}, []byte("hello")} {
		if _, err := ParseTrap(junk); err == nil {
			t.Fatalf("junk %x accepted", junk)
		}
	}
}

func FuzzParseTrap(f *testing.F) {
	b, _ := (&gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "pub", PDUType: gosnmp.SNMPv2Trap,
		Variables: []gosnmp.SnmpPDU{{Name: snmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.1"}}}).MarshalMsg()
	f.Add(b)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, in []byte) {
		tr, err := ParseTrap(in)
		if err == nil && (len(tr.Varbinds) > maxVarbinds || len(tr.Message) > maxOID+40) {
			t.Fatalf("caps broken: %+v", tr)
		}
	})
}

func FuzzParseSyslog(f *testing.F) {
	f.Add([]byte("<34>Oct 11 22:14:15 host su: failed"))
	f.Fuzz(func(t *testing.T, in []byte) {
		sev, fac, msg, ok := ParseSyslog(in)
		if ok && (sev < 0 || sev > 7 || fac < 0 || fac > 23 || len(msg) > maxMessage || msg == "") {
			t.Fatalf("bad parse %d %d %q", sev, fac, msg)
		}
	})
}

type fixture struct {
	db      *sql.DB
	a, b    int64
	devA    int64
	devB    int64
	sources []snmp.Source
}

func setup(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{db: st.DB}
	tenant := func(slug string) int64 {
		var id int64
		if err := st.DB.QueryRow(`INSERT INTO tenants(name,slug,created_at) VALUES(?,?,1) RETURNING id`, slug, slug).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	dev := func(tn int64, name, addr string) int64 {
		var id int64
		if err := st.DB.QueryRow(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed)
			VALUES(?,?,?,161,60,5,1,'standard','2c','x') RETURNING id`, tn, name, addr).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	f.a, f.b = tenant("a"), tenant("b")
	f.devA, f.devB = dev(f.a, "core-a", "127.0.0.1"), dev(f.b, "core-b", "10.0.0.2")
	sharedA, sharedB := dev(f.a, "shared-a", "10.0.0.9"), dev(f.b, "shared-b", "10.0.0.9")
	f.sources = []snmp.Source{
		{Tenant: f.a, Device: f.devA, Address: "127.0.0.1", Version: "2c", Community: "pub-a"},
		{Tenant: f.b, Device: f.devB, Address: "10.0.0.2", Version: "2c", Community: "pub-b"},
		{Tenant: f.a, Device: sharedA, Address: "10.0.0.9", Version: "2c", Community: "pub-a"},
		{Tenant: f.b, Device: sharedB, Address: "10.0.0.9", Version: "2c", Community: "pub-b"},
	}
	return f
}

func (f *fixture) receiver() *Receiver {
	return &Receiver{DB: f.db, Sources: func(context.Context) ([]snmp.Source, error) { return f.sources, nil }}
}

func TestHandleAttribution(t *testing.T) {
	f := setup(t)
	r := f.receiver()
	r.setup()
	r.Reload(context.Background())
	ip := netip.MustParseAddr
	if r.Handle(KindSyslog, ip("10.0.0.3"), []byte("<13>hi")) || r.M.Unknown.Load() != 1 {
		t.Fatal("unknown source accepted")
	}
	// An address enrolled in two tenants: syslog goes to the oldest enrolment
	// and the community picks the device for a trap, so a later enrolment in
	// another tenant can't mute the first.
	if !r.Handle(KindSyslog, ip("10.0.0.9"), []byte("<13>hi")) || r.M.Conflicts.Load() != 1 {
		t.Fatal("syslog from an address enrolled in two tenants refused")
	}
	if ev := <-r.q; ev.tenant != f.a || ev.Device != f.sources[2].Device {
		t.Fatalf("shared syslog went to tenant %d device %d", ev.tenant, ev.Device)
	}
	for _, c := range []struct {
		community string
		src       snmp.Source
	}{{"pub-b", f.sources[3]}, {"pub-a", f.sources[2]}} {
		if !r.Handle(KindTrap, ip("10.0.0.9"), v2trap(t, c.community, ".1.3.6.1.6.3.1.1.5.1")) {
			t.Fatalf("trap with %s from a shared address refused", c.community)
		}
		if ev := <-r.q; ev.tenant != c.src.Tenant || ev.Device != c.src.Device {
			t.Fatalf("trap with %s went to tenant %d device %d", c.community, ev.tenant, ev.Device)
		}
	}
	if r.Handle(KindTrap, ip("10.0.0.9"), v2trap(t, "pub-x", ".1.3.6.1.6.3.1.1.5.1")) || r.M.BadCommunity.Load() != 1 {
		t.Fatal("trap with an unknown community accepted from a shared address")
	}
	// The oldest enrolment wins whatever order the directory lists them in.
	f.sources[2], f.sources[3] = f.sources[3], f.sources[2]
	r.Reload(context.Background())
	if !r.Handle(KindSyslog, ip("10.0.0.9"), []byte("<13>hi")) {
		t.Fatal("shared syslog refused")
	}
	if ev := <-r.q; ev.tenant != f.a {
		t.Fatalf("shared syslog went to tenant %d after reordering", ev.tenant)
	}
	f.sources[2], f.sources[3] = f.sources[3], f.sources[2]
	r.Reload(context.Background())
	if r.M.Unknown.Load() != 1 || r.M.Conflicts.Load() != 4 {
		t.Fatalf("unknown %d conflicts %d", r.M.Unknown.Load(), r.M.Conflicts.Load())
	}
	if r.Handle(KindTrap, ip("10.0.0.2"), v2trap(t, "pub-a", ".1.3.6.1.6.3.1.1.5.1")) || r.M.BadCommunity.Load() != 2 {
		t.Fatal("trap with another tenant's community accepted")
	}
	if !r.Handle(KindTrap, ip("10.0.0.2"), v2trap(t, "pub-b", ".1.3.6.1.6.3.1.1.5.1")) {
		t.Fatal("valid trap refused")
	}
	if r.Handle(KindSyslog, ip("10.0.0.2"), []byte("<13>")) || r.M.Malformed.Load() != 1 {
		t.Fatal("empty syslog accepted")
	}
	// v3 devices have no community, so no trap can match them.
	f.sources[1].Community = ""
	r.Reload(context.Background())
	if r.Handle(KindTrap, ip("10.0.0.2"), v2trap(t, "", ".1.3.6.1.6.3.1.1.5.1")) {
		t.Fatal("trap with an empty community matched a device without one")
	}
	// Dropping the device from the directory stops it at once.
	f.sources = f.sources[:1]
	r.Reload(context.Background())
	if r.Handle(KindSyslog, ip("10.0.0.2"), []byte("<13>hi")) {
		t.Fatal("removed device still accepted")
	}
}

// A Reload before the receiver's first use (as the API does when Run has not
// started yet) must survive the lazy initialization done by Handle and Run.
func TestReloadBeforeFirstUse(t *testing.T) {
	f := setup(t)
	r := f.receiver()
	r.Reload(context.Background())
	if !r.Handle(KindSyslog, netip.MustParseAddr("10.0.0.2"), []byte("<13>hi")) {
		t.Fatalf("enrolled source refused after Reload (unknown=%d)", r.M.Unknown.Load())
	}
}

func TestRateLimit(t *testing.T) {
	f := setup(t)
	now := time.Unix(1000, 0)
	r := f.receiver()
	r.Rate, r.Burst, r.Now = 1, 2, func() time.Time { return now }
	r.setup()
	r.Reload(context.Background())
	src := netip.MustParseAddr("127.0.0.1")
	for i := range 3 {
		if got := r.Handle(KindSyslog, src, []byte("<13>x")); got != (i < 2) {
			t.Fatalf("packet %d queued=%v", i, got)
		}
	}
	if r.M.RateLimited.Load() != 1 {
		t.Fatalf("rate limited %d", r.M.RateLimited.Load())
	}
	now = now.Add(time.Second)
	if !r.Handle(KindSyslog, src, []byte("<13>x")) {
		t.Fatal("bucket did not refill")
	}
	// An unknown source never gets a bucket.
	r.Handle(KindSyslog, netip.MustParseAddr("192.0.2.1"), []byte("<13>x"))
	if len(r.buckets) != 1 {
		t.Fatalf("%d buckets", len(r.buckets))
	}
}

func TestSpoofedFloodDoesNotMuteTraps(t *testing.T) {
	f := setup(t)
	now := time.Unix(1000, 0)
	r := f.receiver()
	r.Now = func() time.Time { return now }
	r.Reload(context.Background())
	src := netip.MustParseAddr("127.0.0.1")
	// A blind spoofer sends far more than the burst with wrong communities,
	// junk and syslog from the device's address, all in the same instant.
	for range 300 {
		r.Handle(KindTrap, src, v2trap(t, "guess", ".1.3.6.1.6.3.1.1.5.3"))
		r.Handle(KindTrap, src, []byte("junk"))
		r.Handle(KindSyslog, src, []byte("<13>spoofed"))
	}
	if r.M.BadCommunity.Load() != 300 || r.M.RateLimited.Load() != 100 {
		t.Fatalf("bad community %d, rate limited %d", r.M.BadCommunity.Load(), r.M.RateLimited.Load())
	}
	if !r.Handle(KindTrap, src, v2trap(t, "pub-a", ".1.3.6.1.6.3.1.1.5.3")) {
		t.Fatal("genuine trap muted by a spoofed flood")
	}
	// Traps that match still have a limit of their own.
	for range 300 {
		r.Handle(KindTrap, src, v2trap(t, "pub-a", ".1.3.6.1.6.3.1.1.5.3"))
	}
	if r.M.RateLimited.Load() != 201 {
		t.Fatalf("rate limited %d", r.M.RateLimited.Load())
	}
}

func TestReloadBeforeRun(t *testing.T) {
	f := setup(t)
	r := f.receiver()
	r.Reload(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx, nil, nil); close(done) }()
	defer func() { cancel(); <-done }()
	if !r.Handle(KindSyslog, netip.MustParseAddr("127.0.0.1"), []byte("<13>hi")) {
		t.Fatal("directory loaded before Run was lost")
	}
}

func TestPeekHeader(t *testing.T) {
	for _, c := range []string{"", "pub"} {
		if v, got, ok := peekHeader(v2trap(t, c, ".1.3.6.1.6.3.1.1.5.1")); !ok || v != int(gosnmp.Version2c) || string(got) != c {
			t.Fatalf("community %q read as %q %v", c, got, ok)
		}
	}
	// Long-form lengths, as other encoders write a 300-byte community.
	long := strings.Repeat("c", 300)
	b := append([]byte{0x30, 0x82, 0x01, 0x33, 0x02, 0x01, 0x01, 0x04, 0x82, 0x01, 0x2c}, long...)
	if v, got, ok := peekHeader(b); !ok || v != 1 || string(got) != long {
		t.Fatalf("long community read as %d bytes, %v", len(got), ok)
	}
	for i := range len(b) {
		if _, _, ok := peekHeader(b[:i]); ok {
			t.Fatalf("header read from %d bytes", i)
		}
	}
	if v, _, ok := peekHeader([]byte{0x30, 0x10, 0x02, 0x01, 0x03, 0x30, 0x00}); ok || v != 3 {
		t.Fatalf("v3 = %d %v", v, ok)
	}
}

func TestTrimIsFairPerDevice(t *testing.T) {
	f := setup(t)
	r := f.receiver()
	r.TenantCap = 10
	r.setup()
	add := func(dev int64, n int) {
		var evs []Event
		for range n {
			evs = append(evs, Event{tenant: f.a, Device: dev, Kind: KindSyslog, Message: "x", TS: r.Now().UnixMilli(), Detail: []Varbind{}})
		}
		if err := r.insert(context.Background(), evs); err != nil {
			t.Fatal(err)
		}
	}
	quiet, other := f.sources[2].Device, f.devA
	add(quiet, 3)
	add(other, 5)
	// A flood from one device after the others have logged.
	var loud int64
	if err := f.db.QueryRow(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed)
		VALUES(?,'loud','10.0.0.7',161,60,5,1,'standard','2c','x') RETURNING id`, f.a).Scan(&loud); err != nil {
		t.Fatal(err)
	}
	add(loud, 50)
	r.prune(context.Background())
	got := map[int64]int{}
	rows, err := f.db.Query(`SELECT device_id,COUNT(*) FROM device_events WHERE tenant_id=? GROUP BY device_id`, f.a)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var d int64
		var n int
		_ = rows.Scan(&d, &n)
		got[d] = n
	}
	_ = rows.Close()
	// 10 shared by 3 devices: the quiet one keeps its 3, the other two get 3 each.
	if got[quiet] != 3 || got[other] != 3 || got[loud] != 3 {
		t.Fatalf("kept %v", got)
	}
}

func TestRunStoresAndIsolates(t *testing.T) {
	f := setup(t)
	r := f.receiver()
	r.TenantCap = 3
	sl, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx, sl, tl); close(done) }()
	send := func(to net.Addr, b []byte) {
		c, err := net.Dial("udp", to.String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		send(sl.LocalAddr(), []byte("<11>interface down "+string(rune('a'+i))))
	}
	send(tl.LocalAddr(), v2trap(t, "pub-a", ".1.3.6.1.6.3.1.1.5.4"))
	deadline := time.Now().Add(5 * time.Second)
	for r.M.Stored.Load() < 6 {
		if time.Now().After(deadline) {
			t.Fatalf("stored %d of 6 (received %d)", r.M.Stored.Load(), r.M.Received.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !r.Syslog.Load() || !r.Trap.Load() {
		t.Fatal("listeners not reported as running")
	}
	cancel()
	<-done

	evs, err := List(context.Background(), f.db, f.a, Filter{MaxSeverity: -1})
	if err != nil || len(evs) != 6 {
		t.Fatalf("tenant a: %d events, %v", len(evs), err)
	}
	var trapEv, sysEv *Event
	for i := range evs {
		if evs[i].Kind == KindTrap {
			trapEv = &evs[i]
		} else if sysEv == nil {
			sysEv = &evs[i]
		}
	}
	if trapEv == nil || trapEv.DeviceName != "core-a" || !strings.HasPrefix(trapEv.Message, "linkUp") {
		t.Fatalf("trap = %+v", trapEv)
	}
	if sysEv == nil || sysEv.Severity != 3 || sysEv.Facility != 1 || sysEv.Source != "127.0.0.1" {
		t.Fatalf("syslog = %+v", sysEv)
	}
	if got, _ := List(context.Background(), f.db, f.a, Filter{Kind: KindTrap, MaxSeverity: -1}); len(got) != 1 {
		t.Fatalf("kind filter: %d", len(got))
	}
	if got, _ := List(context.Background(), f.db, f.a, Filter{MaxSeverity: 2}); len(got) != 0 {
		t.Fatalf("severity filter: %d", len(got))
	}
	if got, _ := List(context.Background(), f.db, f.a, Filter{MaxSeverity: -1, Before: evs[1].ID, Limit: 2}); len(got) != 2 || got[0].ID >= evs[1].ID {
		t.Fatalf("paging: %+v", got)
	}
	if got, _ := List(context.Background(), f.db, f.b, Filter{MaxSeverity: -1}); len(got) != 0 {
		t.Fatalf("tenant b sees %d of a's events", len(got))
	}

	r.prune(context.Background())
	var n int
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM device_events WHERE tenant_id=?`, f.a).Scan(&n)
	if n != 3 {
		t.Fatalf("cap kept %d rows", n)
	}
	r.Now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
	r.prune(context.Background())
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM device_events`).Scan(&n)
	if n != 0 {
		t.Fatalf("retention kept %d rows", n)
	}
	// Deleting a device removes its events.
	r.Now = time.Now
	if err := r.insert(context.Background(), []Event{{tenant: f.a, Device: f.devA, Kind: KindSyslog, Message: "x", Detail: []Varbind{}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`DELETE FROM snmp_devices WHERE id=?`, f.devA); err != nil {
		t.Fatal(err)
	}
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM device_events`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d events outlived their device", n)
	}
	// An event for a device that is gone is skipped, not an error.
	if err := r.insert(context.Background(), []Event{{tenant: f.a, Device: f.devA, Kind: KindSyslog, Message: "x", Detail: []Varbind{}}}); err != nil {
		t.Fatal(err)
	}
}
