package flow

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/store"
)

type fixture struct {
	db   *sql.DB
	a, b int64 // tenants
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a, err := st.CreateTenant(ctx, "A", "a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateTenant(ctx, "B", "b")
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{db: st.DB, a: a.ID, b: b.ID, now: time.UnixMilli(1765800000000 - 1765800000000%MinuteMS + 5000)}
}

func (f *fixture) exporter(t *testing.T, tenant int64, addr string, rate int64) int64 {
	t.Helper()
	id, err := Create(context.Background(), f.db, tenant, "edge "+addr, netip.MustParseAddr(addr), rate, f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *fixture) collector(allowed func(int64, netip.Addr) bool) *Collector {
	if allowed == nil {
		allowed = func(int64, netip.Addr) bool { return true }
	}
	c := &Collector{DB: f.db, Now: func() time.Time { return f.now }}
	c.Exporters = func(ctx context.Context) ([]Exporter, error) { return Enrolled(ctx, f.db, allowed) }
	return c
}

func rowCount(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCollectorAttributesAndIsolates(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	ea := f.exporter(t, f.a, "192.0.2.1", 0)
	eb := f.exporter(t, f.b, "192.0.2.2", 0)
	// The same address enrolled in both tenants can't be attributed.
	f.exporter(t, f.a, "192.0.2.9", 0)
	f.exporter(t, f.b, "192.0.2.9", 0)
	c := f.collector(nil)
	c.Reload(ctx)

	pkt := v5Packet(0x4000|10, v5rec{src: "10.0.0.1", dst: "10.0.0.2", in: 1, out: 2, packets: 3, bytes: 1000, sport: 4000, dport: 443, proto: 6})
	if !c.Handle(ip("192.0.2.1"), pkt) {
		t.Fatal("enrolled exporter refused")
	}
	if !c.Handle(ip("192.0.2.2"), v5Packet(0, v5rec{src: "10.9.0.1", dst: "10.9.0.2", packets: 1, bytes: 64, proto: 17})) {
		t.Fatal("tenant B exporter refused")
	}
	for _, from := range []string{"192.0.2.3", "192.0.2.9", "::ffff:192.0.2.4"} {
		if c.Handle(ip(from).Unmap(), pkt) {
			t.Fatalf("%s accepted", from)
		}
	}
	// Garbage from an unknown source is dropped before it is parsed.
	c.Handle(ip("198.51.100.1"), []byte("not a flow"))
	if c.M.Unknown.Load() != 4 || c.M.Malformed.Load() != 0 || c.M.Unsupported.Load() != 0 {
		t.Fatalf("unknown %d malformed %d unsupported %d", c.M.Unknown.Load(), c.M.Malformed.Load(), c.M.Unsupported.Load())
	}
	c.Flush(ctx, true)
	if c.M.Rows.Load() != 2 {
		t.Fatalf("rows %d", c.M.Rows.Load())
	}

	from, to := f.now.Add(-time.Hour).UnixMilli(), f.now.Add(time.Minute).UnixMilli()
	top, err := Top(ctx, f.db, f.a, TopQuery{By: BySource, From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	// Sampling 1 in 10 scales bytes and packets.
	if len(top.Items) != 1 || top.Items[0].Address != "10.0.0.1" || top.Items[0].Bytes != 10000 || top.Items[0].Packets != 30 || top.TotalBytes != 10000 {
		t.Fatalf("tenant A: %+v", top)
	}
	top, _ = Top(ctx, f.db, f.b, TopQuery{By: BySource, From: from, To: to})
	if len(top.Items) != 1 || top.Items[0].Address != "10.9.0.1" {
		t.Fatalf("tenant B: %+v", top)
	}
	// Exporter filter of another tenant's exporter finds nothing.
	top, _ = Top(ctx, f.db, f.a, TopQuery{By: BySource, From: from, To: to, Exporter: eb})
	if len(top.Items) != 0 || top.TotalBytes != 0 {
		t.Fatalf("cross-tenant exporter filter: %+v", top)
	}
	if l := c.Live(ea); l == nil || l.Packets != 1 || l.Records != 1 || l.Protocol != NetFlow5 {
		t.Fatalf("live %+v", l)
	}
	e, _ := Get(ctx, f.db, f.a, ea)
	if e.LastSeenMS != f.now.UnixMilli() {
		t.Fatalf("last seen %d", e.LastSeenMS)
	}
}

func TestCollectorSamplingOverrideAndScope(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.exporter(t, f.a, "192.0.2.1", 1000)
	inScope := true
	c := f.collector(func(int64, netip.Addr) bool { return inScope })
	c.Reload(ctx)
	// The packet says 1 in 10; the operator says 1 in 1000.
	c.Handle(ip("192.0.2.1"), v5Packet(10, v5rec{src: "10.0.0.1", dst: "10.0.0.2", packets: 1, bytes: 100}))
	c.Flush(ctx, true)
	var b int64
	if err := f.db.QueryRow(`SELECT bytes FROM flow_minutes WHERE tenant_id=? AND exporter_id=?`, f.a, id).Scan(&b); err != nil || b != 100000 {
		t.Fatalf("bytes %d %v", b, err)
	}
	// Leaving the tenant's scope stops the exporter from being heard.
	inScope = false
	c.Reload(ctx)
	if c.Handle(ip("192.0.2.1"), v5Packet(10, v5rec{src: "10.0.0.1", dst: "10.0.0.2", packets: 1, bytes: 100})) {
		t.Fatal("out-of-scope exporter heard")
	}
}

func TestCollectorDeletedExporterNotWritten(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.exporter(t, f.a, "192.0.2.1", 0)
	c := f.collector(nil)
	c.Reload(ctx)
	c.Handle(ip("192.0.2.1"), v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", packets: 1, bytes: 100}))
	if err := Delete(ctx, f.db, f.a, id); err != nil {
		t.Fatal(err)
	}
	// A new exporter in another tenant must not inherit the queued rows.
	f.exporter(t, f.b, "192.0.2.1", 0)
	c.Flush(ctx, true)
	if n := rowCount(t, f.db, `SELECT COUNT(*) FROM flow_minutes`); n != 0 {
		t.Fatalf("%d rows written for a deleted exporter", n)
	}
	c.Reload(ctx)
	if c.Live(id) != nil {
		t.Fatal("live state kept for a removed exporter")
	}
}

func TestCollectorRateLimitAndErrors(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.exporter(t, f.a, "192.0.2.1", 0)
	c := f.collector(nil)
	c.Rate, c.Burst = 1, 3
	c.Reload(ctx)
	ok := 0
	for range 5 {
		if c.Handle(ip("192.0.2.1"), v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", packets: 1, bytes: 1})) {
			ok++
		}
	}
	if ok != 3 || c.M.RateLimited.Load() != 2 {
		t.Fatalf("accepted %d limited %d", ok, c.M.RateLimited.Load())
	}
	f.now = f.now.Add(10 * time.Second)
	c.Handle(ip("192.0.2.1"), []byte{0, 5, 0, 1, 2})
	c.Handle(ip("192.0.2.1"), []byte{0, 7, 0, 0, 0})
	if c.M.Malformed.Load() != 1 || c.M.Unsupported.Load() != 1 {
		t.Fatalf("malformed %d unsupported %d", c.M.Malformed.Load(), c.M.Unsupported.Load())
	}
	if l := c.Live(id); l == nil || l.Dropped != 4 {
		t.Fatalf("live %+v", l)
	}
}

func TestCollectorRunOverUDP(t *testing.T) {
	f := newFixture(t)
	f.exporter(t, f.a, "127.0.0.1", 0)
	c := f.collector(nil)
	c.Now = time.Now
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx, []net.PacketConn{conn}); close(done) }()
	out, err := net.Dial("udp", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	pkt := sflow(sample(1, flowSampleBody(256, 1, 2, rawRecord(1, 1000, ethernet(0x0800, ipv4("10.0.0.1", "10.0.0.2", 6, 0, ports4(1234, 80)))))))
	deadline := time.Now().Add(5 * time.Second)
	for c.M.Records.Load() == 0 && time.Now().Before(deadline) {
		if _, err := out.Write(pkt); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c.Listening.Load() != 1 {
		t.Fatalf("listening %d", c.Listening.Load())
	}
	cancel()
	<-done
	if c.Listening.Load() != 0 {
		t.Fatal("listener still counted")
	}
	var bytes int64
	if err := f.db.QueryRow(`SELECT TOTAL(bytes) FROM flow_minutes WHERE tenant_id=?`, f.a).Scan(&bytes); err != nil {
		t.Fatal(err)
	}
	if bytes == 0 || bytes%256000 != 0 {
		t.Fatalf("stored bytes %d", bytes)
	}
}

func TestRetention(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.exporter(t, f.a, "192.0.2.1", 0)
	for _, ts := range []int64{f.now.Add(-8 * 24 * time.Hour).UnixMilli(), f.now.Add(-time.Hour).UnixMilli()} {
		if _, err := f.db.Exec(`INSERT INTO flow_minutes(tenant_id,exporter_id,ts_ms,bytes,packets,flows) VALUES(?,?,?,1,1,1)`, f.a, id, ts); err != nil {
			t.Fatal(err)
		}
	}
	c := f.collector(nil)
	c.Prune(ctx)
	if n := rowCount(t, f.db, `SELECT COUNT(*) FROM flow_minutes`); n != 1 {
		t.Fatalf("%d rows after retention", n)
	}
}

func TestExporterStore(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	id := f.exporter(t, f.a, "192.0.2.1", 0)
	if _, err := Create(ctx, f.db, f.a, "dup", ip("192.0.2.1"), 0, 1); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	// Another tenant may enrol the same address (it is then dropped as ambiguous).
	if _, err := Create(ctx, f.db, f.b, "dup", ip("192.0.2.1"), 0, 1); err != nil {
		t.Fatal(err)
	}
	if err := Update(ctx, f.db, f.b, id, "stolen", 5); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant update: %v", err)
	}
	if err := Delete(ctx, f.db, f.b, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant delete: %v", err)
	}
	if _, err := Get(ctx, f.db, f.b, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant get: %v", err)
	}
	if err := Update(ctx, f.db, f.a, id, "core", 64); err != nil {
		t.Fatal(err)
	}
	e, _ := Get(ctx, f.db, f.a, id)
	if e.Name != "core" || e.SamplingRate != 64 || e.Address != "192.0.2.1" {
		t.Fatalf("%+v", e)
	}
	for i := range MaxExportersPerTenant - 1 {
		if _, err := Create(ctx, f.db, f.a, "x", ip(fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)), 0, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Create(ctx, f.db, f.a, "x", ip("10.9.9.9"), 0, 1); !errors.Is(err, ErrCapacity) {
		t.Fatalf("cap: %v", err)
	}
	// Removing a tenant's exporter removes its buckets; the other tenant keeps theirs.
	if _, err := f.db.Exec(`INSERT INTO flow_minutes(tenant_id,exporter_id,ts_ms,bytes,packets,flows) VALUES(?,?,0,1,1,1)`, f.a, id); err != nil {
		t.Fatal(err)
	}
	// A bucket can't name another tenant's exporter.
	if _, err := f.db.Exec(`INSERT INTO flow_minutes(tenant_id,exporter_id,ts_ms,bytes,packets,flows) VALUES(?,?,0,1,1,1)`, f.b, id); err == nil {
		t.Fatal("foreign key allowed a cross-tenant bucket")
	}
	if err := Delete(ctx, f.db, f.a, id); err != nil {
		t.Fatal(err)
	}
	if n := rowCount(t, f.db, `SELECT COUNT(*) FROM flow_minutes WHERE exporter_id=?`, id); n != 0 {
		t.Fatal("buckets survived their exporter")
	}
}

func TestValidation(t *testing.T) {
	for _, s := range []string{"", "10.0.0", "fe80::1%eth0", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "example.com", "10.0.0.0/8"} {
		if _, err := ParseAddress(s); err == nil {
			t.Errorf("address %q accepted", s)
		}
	}
	if a, err := ParseAddress(" ::ffff:192.0.2.1 "); err != nil || a != ip("192.0.2.1") {
		t.Errorf("mapped address: %v %v", a, err)
	}
	for _, s := range []string{"", "   ", strings.Repeat("x", MaxName+1), "bad\x00name", "rtl‮name"} {
		if _, err := ValidName(s); err == nil {
			t.Errorf("name %q accepted", s)
		}
	}
	if n, err := ValidName("  Core router 1 "); err != nil || n != "Core router 1" {
		t.Errorf("name: %q %v", n, err)
	}
	if ValidRate(-1) == nil || ValidRate(MaxRate+1) == nil || ValidRate(0) != nil || ValidRate(4096) != nil {
		t.Error("rate validation")
	}
}

func TestQueries(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	e1 := f.exporter(t, f.a, "192.0.2.1", 0)
	e2 := f.exporter(t, f.a, "192.0.2.2", 0)
	base := f.now.UnixMilli() - f.now.UnixMilli()%MinuteMS
	ins := func(exp int64, ts int64, other int, src, dst string, proto, sport, dport, in, out int, bytes int64) {
		t.Helper()
		if _, err := f.db.Exec(`INSERT INTO flow_minutes(tenant_id,exporter_id,ts_ms,other,src,dst,proto,src_port,dst_port,in_if,out_if,bytes,packets,flows) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,1)`,
			f.a, exp, ts, other, src, dst, proto, sport, dport, in, out, bytes); err != nil {
			t.Fatal(err)
		}
	}
	ins(e1, base, 0, "10.0.0.1", "10.0.0.2", 6, 50000, 443, 1, 2, 6000)
	ins(e1, base, 0, "10.0.0.2", "10.0.0.1", 6, 443, 50000, 2, 1, 4000)
	ins(e1, base, 0, "10.0.0.3", "10.0.0.2", 17, 5353, 53, 1, 2, 500)
	ins(e1, base, 1, "", "", 0, 0, 0, 1, 2, 300)
	ins(e2, base+2*MinuteMS, 0, "10.0.0.1", "10.0.0.9", 1, 0, 0, 7, 8, 1200)
	from, to := base-time.Hour.Milliseconds(), base+time.Hour.Milliseconds()

	top, err := Top(ctx, f.db, f.a, TopQuery{By: BySource, From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	if top.TotalBytes != 12000 || top.OtherBytes != 300 || len(top.Items) != 3 || top.Items[0].Address != "10.0.0.1" || top.Items[0].Bytes != 7200 {
		t.Fatalf("src: %+v", top)
	}
	top, _ = Top(ctx, f.db, f.a, TopQuery{By: ByConversation, From: from, To: to, Exporter: e1})
	// Both directions of 10.0.0.1 <-> 10.0.0.2 are one conversation.
	if len(top.Items) != 2 || top.Items[0].A != "10.0.0.1" || top.Items[0].B != "10.0.0.2" || top.Items[0].Bytes != 10000 || top.TotalBytes != 10800 {
		t.Fatalf("conversation: %+v", top)
	}
	top, _ = Top(ctx, f.db, f.a, TopQuery{By: ByApplication, From: from, To: to})
	if len(top.Items) != 3 || *top.Items[0].Protocol != 6 || *top.Items[0].Port != 443 || top.Items[0].Bytes != 10000 {
		t.Fatalf("application: %+v", top.Items)
	}
	if *top.Items[1].Protocol != 1 || *top.Items[1].Port != 0 {
		t.Fatalf("ICMP has no port: %+v", top.Items[1])
	}
	top, _ = Top(ctx, f.db, f.a, TopQuery{By: ByDestination, From: from, To: to, Limit: 1})
	if len(top.Items) != 1 || top.Items[0].Address != "10.0.0.2" {
		t.Fatalf("dst: %+v", top.Items)
	}
	if _, err := Top(ctx, f.db, f.a, TopQuery{By: "src); DROP TABLE flow_minutes; --", From: from, To: to}); err == nil {
		t.Fatal("unknown grouping accepted")
	}
	top, _ = Top(ctx, f.db, f.b, TopQuery{By: BySource, From: from, To: to})
	if len(top.Items) != 0 || top.TotalBytes != 0 {
		t.Fatalf("tenant B sees A: %+v", top)
	}

	bw, err := Bandwidth(ctx, f.db, f.a, BandwidthQuery{From: from, To: to, IfIndex: -1})
	if err != nil {
		t.Fatal(err)
	}
	if bw.StepMS != MinuteMS || len(bw.Points) != 2 {
		t.Fatalf("bandwidth: %+v", bw)
	}
	if p := bw.Points[0]; p.TS != base || p.Bytes != 10800 || p.Minutes != 1 || p.BPS != 10800*8/60.0 {
		t.Fatalf("point %+v", p)
	}
	bw, _ = Bandwidth(ctx, f.db, f.a, BandwidthQuery{From: from, To: to, Exporter: e1, IfIndex: 2, Direction: "out"})
	if len(bw.Points) != 1 || bw.Points[0].Bytes != 6800 {
		t.Fatalf("interface out: %+v", bw.Points)
	}
	// A wide bucket averages over the minutes that had flows only.
	bw, _ = Bandwidth(ctx, f.db, f.a, BandwidthQuery{From: base, To: base + 30*24*time.Hour.Milliseconds(), IfIndex: -1})
	if bw.StepMS != 60*MinuteMS || len(bw.Points) != 1 || bw.Points[0].Minutes != 2 || bw.Points[0].BPS != 12000*8/120.0 {
		t.Fatalf("hourly: %+v", bw)
	}

	// Interface names come from an SNMP device at the same address.
	if _, err := f.db.Exec(`INSERT INTO snmp_devices(tenant_id,name,address,port,interval_s,timeout_s,retries,walk_mode,version,sealed,snapshot)
		VALUES(?,?,?,161,60,2,0,'bulk','2c','x',?)`, f.a, "edge", "192.0.2.1", `{"interfaces":[{"index":1,"name":"ge-0/0/1"},{"index":2,"description":"uplink"}]}`); err != nil {
		t.Fatal(err)
	}
	ex, _ := Get(ctx, f.db, f.a, e1)
	ifs, err := Interfaces(ctx, f.db, f.a, ex, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if len(ifs) != 2 || ifs[0].Name == "" || ifs[1].Name == "" {
		t.Fatalf("interfaces: %+v", ifs)
	}
	for _, i := range ifs {
		if i.Index == 1 && (i.Name != "ge-0/0/1" || i.InBytes != 6800 || i.OutBytes != 4000) {
			t.Fatalf("if 1: %+v", i)
		}
	}
	// Tenant B's view of A's exporter id finds nothing.
	ifs, _ = Interfaces(ctx, f.db, f.b, ex, from, to)
	if len(ifs) != 0 {
		t.Fatalf("tenant B interfaces: %+v", ifs)
	}
}

func TestStep(t *testing.T) {
	for _, c := range []struct{ span, want int64 }{
		{3600_000, MinuteMS},
		{12 * 3600_000, MinuteMS},
		{24 * 3600_000, 5 * MinuteMS},
		{7 * 24 * 3600_000, 15 * MinuteMS},
		{30 * 24 * 3600_000, 60 * MinuteMS},
		{31 * 24 * 3600_000, 180 * MinuteMS},
		{3650 * 24 * 3600_000, 1440 * MinuteMS},
	} {
		if got := Step(0, c.span); got != c.want {
			t.Errorf("Step(%d) = %d, want %d", c.span, got, c.want)
		}
	}
}

// Run leaves no goroutine behind once its context ends, whatever number of
// listeners it was given, and stores what it held.
func TestCollectorShutdownLeavesNoGoroutines(t *testing.T) {
	f := newFixture(t)
	f.exporter(t, f.a, "127.0.0.1", 0)
	c := f.collector(nil)
	c.Now = time.Now
	before := runtime.NumGoroutine()
	var conns []net.PacketConn
	for range 3 {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx, append(conns, nil)); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for c.Listening.Load() != 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	c.Handle(ip("127.0.0.1"), v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", packets: 1, bytes: 42}))
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if c.Listening.Load() != 0 {
		t.Fatalf("listening %d after shutdown", c.Listening.Load())
	}
	if n := rowCount(t, f.db, `SELECT COUNT(*) FROM flow_minutes WHERE tenant_id=?`, f.a); n != 1 {
		t.Fatalf("%d rows stored at shutdown, want 1", n)
	}
	for _, conn := range conns {
		if _, err := conn.WriteTo([]byte{0}, conn.LocalAddr()); err == nil {
			t.Fatal("listener still open after shutdown")
		}
	}
	deadline = time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines after shutdown, %d before:\n%s", n, before, buf[:runtime.Stack(buf, true)])
	}
}
