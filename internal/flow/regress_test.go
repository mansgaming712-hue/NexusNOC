package flow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Exporters enrolled at the same time must neither fail with a locked
// database nor slip past the per-tenant cap.
func TestCreateConcurrent(t *testing.T) {
	f := newFixture(t)
	const n = MaxExportersPerTenant + 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = Create(context.Background(), f.db, f.a, "c", netip.MustParseAddr(fmt.Sprintf("10.1.%d.%d", i/200, i%200+1)), 0, 1)
		}()
	}
	wg.Wait()
	ok, capped := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrCapacity):
			capped++
		default:
			t.Fatalf("concurrent create: %v", err)
		}
	}
	if ok != MaxExportersPerTenant || capped != n-MaxExportersPerTenant {
		t.Fatalf("created %d, refused %d", ok, capped)
	}
	if got := rowCount(t, f.db, `SELECT COUNT(*) FROM flow_exporters WHERE tenant_id=?`, f.a); got != MaxExportersPerTenant {
		t.Fatalf("%d exporters stored", got)
	}
}

// Two reloads at once (an API change and the periodic refresh) must not
// let the one that read the directory first overwrite the newer one.
func TestReloadConcurrentKeepsNewest(t *testing.T) {
	old := []Exporter{{ID: 1, Tenant: 1, Address: "192.0.2.1"}}
	cur := []Exporter{{ID: 2, Tenant: 1, Address: "192.0.2.2"}}
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	c := &Collector{Exporters: func(context.Context) ([]Exporter, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			close(entered)
			<-release
			return old, nil
		}
		return cur, nil
	}}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); c.Reload(context.Background()) }()
	<-entered
	go func() { defer wg.Done(); c.Reload(context.Background()) }()
	time.Sleep(50 * time.Millisecond) // let the second reload finish first if it can
	close(release)
	wg.Wait()
	if _, ok := c.lookup(netip.MustParseAddr("192.0.2.2")); !ok {
		t.Fatal("a stale reload overwrote the newer exporter directory")
	}
	if _, ok := c.lookup(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("a removed exporter is still accepted")
	}
}

// An exporter that redefines a template id with a template the collector
// refuses no longer uses the old layout; decoding its new records with the
// old template would count garbage as traffic.
func TestRefusedRedefinitionForgetsOldTemplate(t *testing.T) {
	d := &Decoder{Limits: Limits{Fields: 10}}
	var st Stats
	rec := v4Data("10.0.0.1", "10.0.0.2", 6, 1, 2, 3, 4, 100, 1)
	out, err := d.DecodeV9(1, v9(1, set(0, v9Template(256, v4Fields...), true), set(256, rec, true)), nil, &st)
	if err != nil || len(out) != 1 {
		t.Fatalf("v9 baseline: %v %v", out, err)
	}
	// Two leading fields push the template past the 10-field cap.
	wide := append([]uint16{210, 4, 210, 4}, v4Fields...)
	newRec := append([]byte{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}, rec...)
	st = Stats{}
	out, err = d.DecodeV9(1, v9(1, set(0, v9Template(256, wide...), true), set(256, newRec, true)), nil, &st)
	if err != nil || len(out) != 0 || st.TemplatesRefused != 1 || st.NoTemplate != 1 {
		t.Fatalf("v9 refused redefinition still decoded with the old layout: %+v %+v %v", out, st, err)
	}

	// IPFIX: a redefinition with a zero-length field is refused.
	fields := []ipfixField{{8, 4, 0}, {12, 4, 0}, {1, 4, 0}, {2, 4, 0}}
	data := (&pb{}).addr("10.0.0.1").addr("10.0.0.2").u32(100).u32(1).b
	st = Stats{}
	out, err = d.DecodeIPFIX(1, ipfix(1, set(2, ipfixTemplate(300, 0, fields...), false), set(300, data, false)), nil, &st)
	if err != nil || len(out) != 1 {
		t.Fatalf("ipfix baseline: %v %v", out, err)
	}
	zero := append([]ipfixField{{210, 0, 0}}, fields[1:]...)
	st = Stats{}
	out, err = d.DecodeIPFIX(1, ipfix(1, set(2, ipfixTemplate(300, 0, zero...), false), set(300, data, false)), nil, &st)
	if err != nil || len(out) != 0 || st.TemplatesRefused != 1 || st.NoTemplate != 1 {
		t.Fatalf("ipfix refused redefinition still decoded with the old layout: %+v %+v %v", out, st, err)
	}
}

// A template may carry both IPv4 and IPv6 address fields (nProbe and others do,
// filling the family a record doesn't use with zeros). An IPv6 flow sent with
// such a template is counted under its IPv6 addresses, not as 0.0.0.0.
func TestDecodeMixedFamilyTemplate(t *testing.T) {
	d := &Decoder{}
	tmpl := v9Template(310, 8, 4, 12, 4, 27, 16, 28, 16, 4, 1, 1, 4, 2, 4)
	w := &pb{}
	w.addr("0.0.0.0").addr("0.0.0.0").addr("2001:db8::1").addr("2001:db8::2").u8(6).u32(1000).u32(10)
	w.addr("192.0.2.1").addr("192.0.2.2").addr("::").addr("::").u8(17).u32(500).u32(5)
	var st Stats
	recs, err := d.DecodeV9(1, v9(1, set(0, tmpl, true), set(310, w.b, true)), nil, &st)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	if recs[0].Src != ip("2001:db8::1") || recs[0].Dst != ip("2001:db8::2") {
		t.Errorf("IPv6 record counted as %v -> %v", recs[0].Src, recs[0].Dst)
	}
	if recs[1].Src != ip("192.0.2.1") || recs[1].Dst != ip("192.0.2.2") {
		t.Errorf("IPv4 record counted as %v -> %v", recs[1].Src, recs[1].Dst)
	}
}

// A bandwidth series has at most MaxPoints points also when the range does not
// start on a step boundary: buckets are aligned to the step, so 720 minutes
// and a millisecond, or 3,600 minutes starting a minute into a five-minute
// step, touch 721 buckets.
func TestStepBoundsUnalignedRanges(t *testing.T) {
	for _, from := range []int64{0, 1, 30_000, MinuteMS - 1, 7*MinuteMS + 5} {
		for _, span := range []int64{MinuteMS, 720 * MinuteMS, 720*MinuteMS + 1, 3600 * MinuteMS, 31 * 24 * 60 * MinuteMS} {
			to := from + span
			step := Step(from, to)
			// Rows are stored at the start of each minute in [from, to).
			first := (from + MinuteMS - 1) / MinuteMS * MinuteMS
			last := (to - 1) / MinuteMS * MinuteMS
			if n := last/step - first/step + 1; n > MaxPoints {
				t.Errorf("from %d span %d: step %d gives %d points", from, span, step, n)
			}
		}
	}
}
