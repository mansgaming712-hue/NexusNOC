package flow

import (
	"errors"
	"testing"
)

// Each fuzzer checks that a decoder never panics, never returns more than
// the cap, returns only countable records, and keeps its template state
// inside its limits however the input is formed.

func checkRecords(t *testing.T, recs []Record) {
	t.Helper()
	if len(recs) > MaxRecords {
		t.Fatalf("%d records", len(recs))
	}
	for _, r := range recs {
		if !r.valid() {
			t.Fatalf("invalid record returned: %+v", r)
		}
		if r.Rate > MaxRate {
			t.Fatalf("rate %d", r.Rate)
		}
	}
}

func FuzzDecodeV5(f *testing.F) {
	f.Add(v5Packet(0x4000|100, v5rec{src: "10.1.1.10", dst: "198.51.100.7", in: 3, out: 7, packets: 12, bytes: 9000, sport: 51000, dport: 443, proto: 6}))
	f.Add(v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2"}))
	f.Add([]byte{0, 5, 0, 30})
	f.Fuzz(func(t *testing.T, b []byte) {
		var st Stats
		recs, _ := DecodeV5(b, nil, &st)
		if len(recs) > v5Max {
			t.Fatalf("%d records", len(recs))
		}
		checkRecords(t, recs)
	})
}

func templateSeeds(f *testing.F) {
	data := set(256, v4Data("10.0.0.5", "203.0.113.9", 6, 40000, 22, 2, 9, 1500, 3), true)
	f.Add(v9(42, set(0, v9Template(256, v4Fields...), true), data))
	opt := (&pb{}).u16(400).u16(4).u16(8).u16(1).u16(4).u16(48).u16(1).u16(50).u16(4).b
	f.Add(v9(5, set(1, opt, true), set(400, (&pb{}).u32(0).u8(7).u32(1000).b, true)))
	tmpl := ipfixTemplate(256, 0, ipfixField{8, 4, 0}, ipfixField{12, 4, 0}, ipfixField{1, 8, 0}, ipfixField{2, 8, 0},
		ipfixField{12235, varLen, 6871})
	rec := (&pb{}).addr("192.0.2.10").addr("198.51.100.20").u64(1).u64(1).u8(3).raw('a', 'b', 'c').b
	f.Add(ipfix(1, set(2, tmpl, false), set(256, rec, false)))
	f.Add(ipfix(1, set(3, ipfixTemplate(300, 1, ipfixField{302, 4, 0}, ipfixField{305, 4, 0}, ipfixField{306, 4, 0}), false),
		set(300, (&pb{}).u32(3).u32(1).u32(99).b, false)))
	f.Add(ipfix(1, set(2, (&pb{}).u16(2).u16(0).b, false)))
}

func fuzzTemplates(t *testing.T, b []byte, decode func(*Decoder, []byte, *Stats) ([]Record, error)) {
	d := &Decoder{Limits: Limits{TemplatesPerDomain: 8, DomainsPerExporter: 2, Templates: 12}}
	var st Stats
	// The first pass may install templates the second pass uses.
	for range 2 {
		recs, _ := decode(d, b, &st)
		checkRecords(t, recs)
	}
	if d.Total() > 12 || d.perExp[1] > 2 || len(d.domains) > 2 {
		t.Fatalf("template caps exceeded: %d", d.Total())
	}
	d.Sweep()
	d.Forget(func(int64) bool { return false })
	if d.Total() != 0 {
		t.Fatalf("forget left %d templates", d.Total())
	}
}

func FuzzDecodeV9(f *testing.F) {
	templateSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzTemplates(t, b, func(d *Decoder, b []byte, st *Stats) ([]Record, error) { return d.DecodeV9(1, b, nil, st) })
	})
}

func FuzzDecodeIPFIX(f *testing.F) {
	templateSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzTemplates(t, b, func(d *Decoder, b []byte, st *Stats) ([]Record, error) { return d.DecodeIPFIX(1, b, nil, st) })
	})
}

func FuzzDecodeSFlow(f *testing.F) {
	tcp := ipv4("10.2.0.5", "93.184.216.34", 6, 0, ports4(50000, 443))
	udp6 := ipv6("2001:db8::5", "2001:db8::53", 0, append((&pb{}).u8(17).u8(0).raw(make([]byte, 6)...).b, ports4(40000, 53)...))
	f.Add(sflow(sample(1, flowSampleBody(512, 3, 5, rawRecord(1, 1518, ethernet(0x0800, tcp))))))
	f.Add(sflow(sample(3, expandedSampleBody(1024, 7, 8, rawRecord(1, 90, ethernet(0x86dd, udp6, 100))))))
	f.Add(sflow(sample(1, flowSampleBody(10, 1, 2, sample(3, (&pb{}).u32(1500).u32(17).addr("10.9.9.9").addr("10.8.8.8").u32(1).u32(2).u32(0).u32(0).b)))))
	f.Add(sflow(sample(2, make([]byte, 16))))
	f.Fuzz(func(t *testing.T, b []byte) {
		var st Stats
		recs, _ := DecodeSFlow(b, nil, &st)
		checkRecords(t, recs)
		if len(recs) > maxSamples {
			t.Fatalf("%d records from one datagram", len(recs))
		}
	})
}

func FuzzParseEthernet(f *testing.F) {
	f.Add(ethernet(0x0800, ipv4("10.0.0.1", "10.0.0.2", 6, 0, ports4(1, 2)), 10, 20))
	f.Add(ethernet(0x86dd, ipv6("2001:db8::1", "2001:db8::2", 44, append((&pb{}).u8(6).u8(0).u16(0).u32(1).b, ports4(80, 8080)...))))
	f.Add(ethernet(0x86dd, ipv6("2001:db8::1", "2001:db8::2", 0, []byte{43, 0, 0, 0, 0, 0, 0, 0, 60, 1})))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, ok := ParseEthernet(b)
		if ok && (!p.src.IsValid() || !p.dst.IsValid()) {
			t.Fatalf("ok without addresses: %+v", p)
		}
	})
}

// FuzzDecode feeds one decoder a stream of arbitrary packets in any format,
// as a hostile enrolled exporter could.
func FuzzDecode(f *testing.F) {
	f.Add(v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", bytes: 1, packets: 1}))
	f.Add(sflow(sample(2, make([]byte, 16))))
	templateSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		d := &Decoder{Limits: Limits{TemplatesPerDomain: 4, DomainsPerExporter: 2, Templates: 6}}
		var st Stats
		for exp := range int64(3) {
			recs, _, err := d.Decode(exp, b, nil, &st)
			// The panic guard must never be what keeps a decoder alive.
			if errors.Is(err, ErrPanic) {
				t.Fatal(err)
			}
			checkRecords(t, recs)
		}
		if d.Total() > 6 {
			t.Fatalf("template cap exceeded: %d", d.Total())
		}
	})
}
