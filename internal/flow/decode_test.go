package flow

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDetect(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		want Protocol
	}{
		{v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", bytes: 1, packets: 1}), NetFlow5},
		{v9(1), NetFlow9},
		{ipfix(1), IPFIX},
		{sflow(), SFlow5},
		{[]byte{0, 0, 0, 4}, ""},
		{[]byte{0, 7}, ""},
		{nil, ""},
	} {
		if got := Detect(c.b); got != c.want {
			t.Errorf("Detect(% x) = %q, want %q", c.b[:min(len(c.b), 4)], got, c.want)
		}
	}
}

func TestDecodeV5(t *testing.T) {
	// Mode bits 01 (random) with interval 100.
	pkt := v5Packet(0x4000|100,
		v5rec{src: "10.1.1.10", dst: "198.51.100.7", in: 3, out: 7, packets: 12, bytes: 9000, sport: 51000, dport: 443, proto: 6},
		v5rec{src: "10.1.1.11", dst: "198.51.100.8", in: 3, out: 7, packets: 1, bytes: 76, sport: 5353, dport: 53, proto: 17},
		v5rec{src: "10.1.1.12", dst: "198.51.100.9"}, // no counters
	)
	var st Stats
	recs, err := DecodeV5(pkt, nil, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || st.Invalid != 1 {
		t.Fatalf("records %d invalid %d", len(recs), st.Invalid)
	}
	want := Record{Src: ip("10.1.1.10"), Dst: ip("198.51.100.7"), Proto: 6, SrcPort: 51000, DstPort: 443, In: 3, Out: 7, Bytes: 9000, Packets: 12, Rate: 100}
	if recs[0] != want {
		t.Fatalf("got %+v\nwant %+v", recs[0], want)
	}
	if recs[1].Proto != 17 || recs[1].DstPort != 53 {
		t.Fatalf("second record %+v", recs[1])
	}

	if _, err := DecodeV5(pkt[:len(pkt)-1], nil, &st); !errors.Is(err, ErrTruncated) {
		t.Errorf("short packet: %v", err)
	}
	if _, err := DecodeV5(pkt[:10], nil, &st); !errors.Is(err, ErrTruncated) {
		t.Errorf("short header: %v", err)
	}
	for _, n := range []uint16{0, 31} {
		bad := append([]byte(nil), pkt...)
		bad[2], bad[3] = byte(n>>8), byte(n)
		if _, err := DecodeV5(bad, nil, &st); !errors.Is(err, ErrMalformed) {
			t.Errorf("count %d: %v", n, err)
		}
	}
	// No sampling field means unsampled.
	recs, _ = DecodeV5(v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", bytes: 1, packets: 1}), nil, &st)
	if recs[0].Rate != 0 {
		t.Errorf("rate %d", recs[0].Rate)
	}
}

func TestDecodeV9TemplateThenData(t *testing.T) {
	d := &Decoder{}
	var st Stats
	data := set(256, append(v4Data("10.0.0.5", "203.0.113.9", 6, 40000, 22, 2, 9, 1500, 3), v4Data("10.0.0.6", "203.0.113.9", 17, 5000, 53, 2, 9, 80, 1)...), true)

	// Data before its template is counted, not decoded.
	recs, err := d.DecodeV9(1, v9(42, data), nil, &st)
	if err != nil || len(recs) != 0 || st.NoTemplate != 1 {
		t.Fatalf("before template: %v %v %+v", recs, err, st)
	}
	// Template and data in one packet.
	pkt := v9(42, set(0, v9Template(256, v4Fields...), true), data)
	st = Stats{}
	recs, err = d.DecodeV9(1, pkt, nil, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("records: %+v %+v", recs, st)
	}
	want := Record{Src: ip("10.0.0.5"), Dst: ip("203.0.113.9"), Proto: 6, SrcPort: 40000, DstPort: 22, In: 2, Out: 9, Bytes: 1500, Packets: 3}
	if recs[0] != want {
		t.Fatalf("got %+v\nwant %+v", recs[0], want)
	}
	// The cache is keyed by exporter and source id.
	st = Stats{}
	if recs, _ := d.DecodeV9(1, v9(43, data), nil, &st); len(recs) != 0 || st.NoTemplate != 1 {
		t.Fatalf("other source id used the template: %v", recs)
	}
	st = Stats{}
	if recs, _ := d.DecodeV9(2, v9(42, data), nil, &st); len(recs) != 0 || st.NoTemplate != 1 {
		t.Fatalf("other exporter used the template: %v", recs)
	}
	if recs, _ := d.DecodeV9(1, v9(42, data), nil, &st); len(recs) != 2 {
		t.Fatal("template not kept")
	}
	if d.Templates(1) != 1 || d.Templates(2) != 0 {
		t.Fatalf("templates %d %d", d.Templates(1), d.Templates(2))
	}
}

func TestDecodeV9IPv6AndReducedSize(t *testing.T) {
	d := &Decoder{}
	tmpl := v9Template(300,
		27, 16, // IPV6_SRC_ADDR
		28, 16, // IPV6_DST_ADDR
		4, 1,
		7, 2,
		11, 2,
		10, 4, // INPUT_SNMP as 4 bytes
		14, 4,
		23, 8, // OUT_BYTES as 8 bytes (no IN_BYTES)
		24, 8,
	)
	w := &pb{}
	w.addr("2001:db8::1").addr("2001:db8:1::53").u8(17).u16(33000).u16(53).u32(70000).u32(70001).u64(1 << 40).u64(9)
	var st Stats
	recs, err := d.DecodeV9(1, v9(1, set(0, tmpl, true), set(300, w.b, true)), nil, &st)
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	r := recs[0]
	if r.Src != ip("2001:db8::1") || r.Dst != ip("2001:db8:1::53") || r.In != 70000 || r.Out != 70001 || r.Bytes != 1<<40 || r.Packets != 9 || r.DstPort != 53 {
		t.Fatalf("%+v", r)
	}
}

func TestDecodeV9Sampling(t *testing.T) {
	d := &Decoder{}
	var st Stats
	// Options template: scope system (1, 4 bytes); FLOW_SAMPLER_ID (48, 1),
	// FLOW_SAMPLER_RANDOM_INTERVAL (50, 4).
	opt := (&pb{}).u16(400).u16(4).u16(8).u16(1).u16(4).u16(48).u16(1).u16(50).u16(4).b
	optData := (&pb{}).u32(0).u8(7).u32(1000).b
	// Second options template without a sampler: SAMPLING_INTERVAL (34, 4).
	opt2 := (&pb{}).u16(401).u16(4).u16(4).u16(1).u16(4).u16(34).u16(4).b
	opt2Data := (&pb{}).u32(0).u32(64).b
	tmpl := v9Template(256, append(append([]uint16{}, v4Fields...), 48, 1)...)
	rec := func(sampler uint8) []byte {
		return append(v4Data("10.0.0.1", "10.0.0.2", 6, 1, 2, 1, 2, 100, 1), sampler)
	}
	pkt := v9(5,
		set(1, append(opt, opt2...), true),
		set(0, tmpl, true),
		set(400, optData, true),
		set(401, opt2Data, true),
		set(256, append(rec(7), rec(9)...), true),
	)
	recs, err := d.DecodeV9(1, pkt, nil, &st)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	if recs[0].Rate != 1000 {
		t.Errorf("sampler 7 rate %d, want 1000", recs[0].Rate)
	}
	if recs[1].Rate != 64 {
		t.Errorf("unknown sampler falls back to the domain rate: %d, want 64", recs[1].Rate)
	}
}

func TestDecodeV9Malformed(t *testing.T) {
	d := &Decoder{}
	var st Stats
	tmpl := set(0, v9Template(256, v4Fields...), true)
	for name, pkt := range map[string][]byte{
		"short header":       v9(1)[:19],
		"flowset too long":   append(v9(1), 0, 0, 0, 200),
		"flowset length 3":   append(v9(1), 0, 0, 0, 3),
		"template id < 256":  v9(1, set(0, v9Template(12, 8, 4), true)),
		"zero-length field":  v9(1, set(0, v9Template(256, 8, 0), true)),
		"template overruns":  v9(1, set(0, (&pb{}).u16(256).u16(50).u16(8).u16(4).b, true)),
		"options odd length": v9(1, set(1, (&pb{}).u16(400).u16(3).u16(4).u16(1).u16(4).u16(34).u16(4).b, true)),
	} {
		if _, err := d.DecodeV9(1, pkt, nil, &st); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A data record cut short is padding, not a record.
	full := v4Data("10.0.0.1", "10.0.0.2", 6, 1, 2, 1, 2, 100, 1)
	recs, err := d.DecodeV9(1, v9(1, tmpl, set(256, append(full, full[:10]...), true)), nil, &st)
	if err != nil || len(recs) != 1 {
		t.Fatalf("trailing partial record: %v %v", recs, err)
	}
	// Too many fields is refused, not stored.
	many := []uint16{}
	for range 129 {
		many = append(many, 8, 4)
	}
	st = Stats{}
	if _, err := d.DecodeV9(9, v9(1, set(0, v9Template(256, many...), true)), nil, &st); err != nil || st.TemplatesRefused != 1 || d.Templates(9) != 0 {
		t.Fatalf("oversized template: %v %+v", err, st)
	}
}

func TestTemplateCaps(t *testing.T) {
	d := &Decoder{Limits: Limits{TemplatesPerDomain: 4, DomainsPerExporter: 2, Templates: 7}}
	var st Stats
	var body []byte
	for i := range 10 {
		body = append(body, v9Template(uint16(256+i), 8, 4, 12, 4, 1, 4)...)
	}
	d.DecodeV9(1, v9(1, set(0, body, true)), nil, &st)
	if d.Templates(1) != 4 || st.TemplatesRefused != 6 {
		t.Fatalf("per-domain cap: %d held, %d refused", d.Templates(1), st.TemplatesRefused)
	}
	// Refreshing a held template is not a new one.
	st = Stats{}
	d.DecodeV9(1, v9(1, set(0, v9Template(256, 8, 4, 12, 4, 2, 4), true)), nil, &st)
	if d.Templates(1) != 4 || st.TemplatesRefused != 0 {
		t.Fatalf("refresh counted as new: %d %+v", d.Templates(1), st)
	}
	d.DecodeV9(1, v9(2, set(0, body, true)), nil, &st)
	if d.Total() != 7 {
		t.Fatalf("server cap: %d", d.Total())
	}
	st = Stats{}
	d.DecodeV9(1, v9(3, set(0, body[:20], true)), nil, &st)
	if st.TemplatesRefused != 1 {
		t.Fatalf("domain cap: %+v", st)
	}
	d.Forget(func(id int64) bool { return id != 1 })
	if d.Total() != 0 || d.Templates(1) != 0 {
		t.Fatalf("forget left %d", d.Total())
	}
}

func TestTemplateExpiry(t *testing.T) {
	now := time.Unix(1765800000, 0)
	d := &Decoder{Limits: Limits{TTL: time.Minute}, Now: func() time.Time { return now }}
	var st Stats
	d.DecodeV9(1, v9(1, set(0, v9Template(256, v4Fields...), true)), nil, &st)
	now = now.Add(30 * time.Second)
	d.Sweep()
	if d.Templates(1) != 1 {
		t.Fatal("expired early")
	}
	now = now.Add(2 * time.Minute)
	d.Sweep()
	if d.Templates(1) != 0 || d.Total() != 0 {
		t.Fatal("not expired")
	}
	st = Stats{}
	d.DecodeV9(1, v9(1, set(256, v4Data("10.0.0.1", "10.0.0.2", 6, 1, 2, 1, 2, 100, 1), true)), nil, &st)
	if st.NoTemplate != 1 {
		t.Fatal("expired template still used")
	}
}

func TestDecodeIPFIX(t *testing.T) {
	d := &Decoder{}
	tmpl := ipfixTemplate(256, 0,
		ipfixField{8, 4, 0},
		ipfixField{12, 4, 0},
		ipfixField{4, 1, 0},
		ipfixField{7, 2, 0},
		ipfixField{11, 2, 0},
		ipfixField{10, 4, 0},
		ipfixField{14, 4, 0},
		ipfixField{1, 8, 0},
		ipfixField{2, 8, 0},
		ipfixField{12235, varLen, 6871}, // enterprise, variable length
		ipfixField{1, 4, 29305},         // enterprise field with an IANA-looking id
	)
	rec := func(name string, long bool) []byte {
		w := &pb{}
		w.addr("192.0.2.10").addr("198.51.100.20").u8(6).u16(443).u16(51515).u32(4).u32(5).u64(123456).u64(100)
		if long {
			w.u8(255).u16(uint16(len(name)))
		} else {
			w.u8(uint8(len(name)))
		}
		w.raw([]byte(name)...).u32(0xffffffff)
		return w.b
	}
	pkt := ipfix(77, set(2, tmpl, false), set(256, append(rec("x", false), rec(string(make([]byte, 300)), true)...), false))
	// Bytes past the message length are not read.
	pkt = append(pkt, 0xde, 0xad)
	var st Stats
	recs, err := d.DecodeIPFIX(1, pkt, nil, &st)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	want := Record{Src: ip("192.0.2.10"), Dst: ip("198.51.100.20"), Proto: 6, SrcPort: 443, DstPort: 51515, In: 4, Out: 5, Bytes: 123456, Packets: 100}
	if recs[0] != want || recs[1] != want {
		t.Fatalf("got %+v", recs)
	}
	// Withdraw the template, then data is no longer decoded.
	withdraw := (&pb{}).u16(256).u16(0).b
	st = Stats{}
	d.DecodeIPFIX(1, ipfix(77, set(2, withdraw, false)), nil, &st)
	recs, _ = d.DecodeIPFIX(1, ipfix(77, set(256, rec("x", false), false)), nil, &st)
	if len(recs) != 0 || st.NoTemplate != 1 {
		t.Fatalf("withdrawn template used: %v", recs)
	}
	// Withdraw all.
	d.DecodeIPFIX(1, ipfix(77, set(2, tmpl, false), set(2, ipfixTemplate(257, 0, ipfixField{8, 4, 0}, ipfixField{1, 4, 0}), false)), nil, &st)
	if d.Templates(1) != 2 {
		t.Fatal("templates not added")
	}
	d.DecodeIPFIX(1, ipfix(77, set(2, (&pb{}).u16(2).u16(0).b, false)), nil, &st)
	if d.Templates(1) != 0 {
		t.Fatal("withdraw-all left templates")
	}
}

func TestDecodeIPFIXSamplingAndPost(t *testing.T) {
	d := &Decoder{}
	// Options template scoped by selectorId with interval and space.
	opt := ipfixTemplate(300, 1, ipfixField{302, 4, 0}, ipfixField{305, 4, 0}, ipfixField{306, 4, 0})
	optData := (&pb{}).u32(3).u32(1).u32(99).b
	tmpl := ipfixTemplate(256, 0, ipfixField{27, 16, 0}, ipfixField{28, 16, 0}, ipfixField{4, 1, 0}, ipfixField{23, 4, 0}, ipfixField{24, 4, 0}, ipfixField{302, 4, 0})
	data := (&pb{}).addr("2001:db8::a").addr("2001:db8::b").u8(58).u32(640).u32(10).u32(3).b
	var st Stats
	recs, err := d.DecodeIPFIX(1, ipfix(1, set(3, opt, false), set(2, tmpl, false), set(300, optData, false), set(256, data, false)), nil, &st)
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	if r := recs[0]; r.Rate != 100 || r.Bytes != 640 || r.Packets != 10 || r.Proto != 58 {
		t.Fatalf("%+v", r)
	}
}

func TestDecodeIPFIXMalformed(t *testing.T) {
	d := &Decoder{}
	var st Stats
	good := ipfix(1, set(2, ipfixTemplate(256, 0, ipfixField{8, 4, 0}), false))
	long := append([]byte(nil), good...)
	long[2], long[3] = 0x10, 0
	short := append([]byte(nil), good...)
	short[2], short[3] = 0, 10
	for name, pkt := range map[string][]byte{
		"header":                 good[:15],
		"length beyond packet":   long,
		"length below header":    short,
		"set overruns":           ipfix(1, (&pb{}).u16(2).u16(100).b),
		"template id < 256":      ipfix(1, set(2, ipfixTemplate(100, 0, ipfixField{8, 4, 0}), false)),
		"field list cut":         ipfix(1, set(2, (&pb{}).u16(256).u16(3).u16(8).u16(4).b, false)),
		"enterprise cut":         ipfix(1, set(2, (&pb{}).u16(256).u16(1).u16(0x8001).u16(4).u16(0).b, false)),
		"options scope zero":     ipfix(1, set(3, (&pb{}).u16(256).u16(1).u16(0).u16(8).u16(4).b, false)),
		"options scope too many": ipfix(1, set(3, (&pb{}).u16(256).u16(1).u16(2).u16(8).u16(4).b, false)),
	} {
		if _, err := d.DecodeIPFIX(1, pkt, nil, &st); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Variable length running past the set.
	d.DecodeIPFIX(1, ipfix(1, set(2, ipfixTemplate(256, 0, ipfixField{8, 4, 0}, ipfixField{12, 4, 0}, ipfixField{1, varLen, 0}), false)), nil, &st)
	bad := (&pb{}).addr("10.0.0.1").addr("10.0.0.2").u8(200).u8(1).b
	if recs, err := d.DecodeIPFIX(1, ipfix(1, set(256, bad, false)), nil, &st); err == nil || len(recs) != 0 {
		t.Errorf("var length overrun: %v %v", recs, err)
	}
	// Zero-length fields are refused.
	st = Stats{}
	d.DecodeIPFIX(2, ipfix(1, set(2, ipfixTemplate(256, 0, ipfixField{8, 4, 0}, ipfixField{9, 0, 0}), false)), nil, &st)
	if st.TemplatesRefused != 1 || d.Templates(2) != 0 {
		t.Fatalf("zero-length template: %+v", st)
	}
}

func TestDecodeSFlow(t *testing.T) {
	tcp := ipv4("10.2.0.5", "93.184.216.34", 6, 0, ports4(50000, 443))
	udp6 := ipv6("2001:db8::5", "2001:db8::53", 0, append((&pb{}).u8(17).u8(0).raw(make([]byte, 6)...).b, ports4(40000, 53)...))
	sampled := sample(3, (&pb{}).u32(1500).u32(17).addr("10.9.9.9").addr("10.8.8.8").u32(123).u32(123).u32(0).u32(0).b)
	counters := sample(2, make([]byte, 16))
	pkt := sflow(
		sample(1, flowSampleBody(512, 3, 5, rawRecord(1, 1518, ethernet(0x0800, tcp)))),
		sample(3, expandedSampleBody(1024, 7, 8, sample(1001, []byte{1, 2, 3, 4}), rawRecord(1, 90, ethernet(0x86dd, udp6, 100)))),
		sample(1, flowSampleBody(10, 0x3fffffff, 0x40000002, sampled)),
		counters,
		sample(4096|1, []byte{1, 2, 3}), // enterprise sample
	)
	var st Stats
	recs, err := DecodeSFlow(pkt, nil, &st)
	if err != nil || len(recs) != 3 || st.Counters != 1 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	want := []Record{
		{Src: ip("10.2.0.5"), Dst: ip("93.184.216.34"), Proto: 6, SrcPort: 50000, DstPort: 443, In: 3, Out: 5, Bytes: 1518, Packets: 1, Rate: 512},
		{Src: ip("2001:db8::5"), Dst: ip("2001:db8::53"), Proto: 17, SrcPort: 40000, DstPort: 53, In: 7, Out: 8, Bytes: 90, Packets: 1, Rate: 1024},
		{Src: ip("10.9.9.9"), Dst: ip("10.8.8.8"), Proto: 17, SrcPort: 123, DstPort: 123, Bytes: 1500, Packets: 1, Rate: 10},
	}
	for i := range want {
		if recs[i] != want[i] {
			t.Errorf("record %d\n got %+v\nwant %+v", i, recs[i], want[i])
		}
	}
	// Truncated sample and too many samples.
	if _, err := DecodeSFlow(pkt[:len(pkt)-2], nil, &st); err == nil {
		t.Error("truncated datagram accepted")
	}
	many := sflow()
	many[len(many)-4], many[len(many)-3] = 0xff, 0xff
	if _, err := DecodeSFlow(many, nil, &st); !errors.Is(err, ErrMalformed) {
		t.Errorf("sample count: %v", err)
	}
	bad := sflow()
	bad[7] = 3 // agent address type
	if _, err := DecodeSFlow(bad, nil, &st); !errors.Is(err, ErrMalformed) {
		t.Errorf("address type: %v", err)
	}
	// A sample whose packet is not IP is counted as invalid.
	st = Stats{}
	recs, _ = DecodeSFlow(sflow(sample(1, flowSampleBody(1, 1, 2, rawRecord(1, 60, ethernet(0x0806, make([]byte, 28)))))), nil, &st)
	if len(recs) != 0 || st.Invalid != 1 {
		t.Fatalf("ARP: %v %+v", recs, st)
	}
}

func TestParseEthernet(t *testing.T) {
	frag := ipv4("10.0.0.1", "10.0.0.2", 17, 0x0010, ports4(1, 2)) // offset 16
	p, ok := ParseEthernet(ethernet(0x0800, frag))
	if !ok || p.sport != 0 || p.dport != 0 || p.proto != 17 {
		t.Fatalf("non-first fragment: %+v", p)
	}
	q, ok := ParseEthernet(ethernet(0x0800, ipv4("10.0.0.1", "10.0.0.2", 6, 0, ports4(1, 2)), 10, 20))
	if !ok || q.sport != 1 || q.dport != 2 {
		t.Fatalf("QinQ: %+v", q)
	}
	// IPv6 fragment header, first fragment, then TCP.
	frag6 := append((&pb{}).u8(6).u8(0).u16(0).u32(1).b, ports4(80, 8080)...)
	r, ok := ParseEthernet(ethernet(0x86dd, ipv6("2001:db8::1", "2001:db8::2", 44, frag6)))
	if !ok || r.proto != 6 || r.sport != 80 || r.dport != 8080 {
		t.Fatalf("v6 fragment: %+v", r)
	}
	// Truncated transport header keeps addresses.
	s, ok := ParseEthernet(ethernet(0x0800, ipv4("10.0.0.1", "10.0.0.2", 6, 0, []byte{1})))
	if !ok || s.src != ip("10.0.0.1") || s.sport != 0 {
		t.Fatalf("truncated L4: %+v", s)
	}
	for name, h := range map[string][]byte{
		"short":          make([]byte, 13),
		"vlan cut":       ethernet(0x8100, nil)[:15],
		"ipv4 short":     ethernet(0x0800, make([]byte, 10)),
		"ipv4 bad ihl":   ethernet(0x0800, append([]byte{0x41}, make([]byte, 19)...)),
		"wrong version":  ethernet(0x0800, append([]byte{0x65}, make([]byte, 19)...)),
		"ipv6 short":     ethernet(0x86dd, make([]byte, 30)),
		"other protocol": ethernet(0x0806, make([]byte, 28)),
	} {
		if _, ok := ParseEthernet(h); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestScale(t *testing.T) {
	if Scale(1500, 0) != 1500 || Scale(1500, 1) != 1500 || Scale(1500, 512) != 768000 {
		t.Fatal("scale")
	}
	if Scale(1<<62, 1<<10) != ^uint64(0) {
		t.Fatal("overflow must saturate")
	}
	if addSat(^uint64(0), 1) != ^uint64(0) {
		t.Fatal("add must saturate")
	}
}

func TestDecoderDispatch(t *testing.T) {
	d := &Decoder{}
	var st Stats
	if _, p, err := d.Decode(1, []byte("hello world"), nil, &st); p != "" || !errors.Is(err, ErrVersion) {
		t.Fatalf("garbage: %q %v", p, err)
	}
	recs, p, err := d.Decode(1, v5Packet(0, v5rec{src: "10.0.0.1", dst: "10.0.0.2", bytes: 1, packets: 1}), nil, &st)
	if p != NetFlow5 || err != nil || len(recs) != 1 {
		t.Fatalf("v5: %q %v", p, err)
	}
}

// A data record that carries its own packet interval and space is scaled by
// them, ahead of any sampler or domain rate from options data.
func TestDecodeIPFIXRecordIntervalAndSpace(t *testing.T) {
	d := &Decoder{}
	tmpl := ipfixTemplate(256, 0, ipfixField{8, 4, 0}, ipfixField{12, 4, 0}, ipfixField{1, 4, 0}, ipfixField{2, 4, 0},
		ipfixField{305, 4, 0}, ipfixField{306, 4, 0})
	data := (&pb{}).addr("192.0.2.1").addr("192.0.2.2").u32(1500).u32(1).u32(1).u32(49).b
	// interval 0 is no rate at all, never a division by zero.
	zero := (&pb{}).addr("192.0.2.1").addr("192.0.2.2").u32(1500).u32(1).u32(0).u32(49).b
	var st Stats
	recs, err := d.DecodeIPFIX(1, ipfix(1, set(2, tmpl, false), set(256, append(data, zero...), false)), nil, &st)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %+v %+v", err, recs, st)
	}
	if recs[0].Rate != 50 || recs[1].Rate != 0 {
		t.Fatalf("rates %d %d, want 50 0", recs[0].Rate, recs[1].Rate)
	}
}

// Records that are read but not kept (no addresses, or options data) count
// toward the per-packet cap too, so a packet of tiny invalid records costs no
// more than one of valid ones.
func TestDecodeRecordCapCountsInvalid(t *testing.T) {
	d := &Decoder{}
	var st Stats
	tmpl := ipfixTemplate(257, 0, ipfixField{4, 1, 0}) // protocol only: never a valid record
	if _, err := d.DecodeIPFIX(1, ipfix(1, set(2, tmpl, false)), nil, &st); err != nil {
		t.Fatal(err)
	}
	// Two data sets of 30,000 one-byte records each.
	pkt := ipfix(1, set(257, make([]byte, 30000), false), set(257, make([]byte, 30000), false))
	st = Stats{}
	recs, err := d.DecodeIPFIX(1, pkt, nil, &st)
	if err != nil || len(recs) != 0 {
		t.Fatalf("%v %d", err, len(recs))
	}
	if st.Invalid != MaxRecords || st.Truncated != 2 {
		t.Fatalf("invalid %d truncated %d, want %d and 2", st.Invalid, st.Truncated, MaxRecords)
	}
	v9d := &Decoder{}
	st = Stats{}
	v9pkt := v9(1, set(0, v9Template(300, 4, 1), true), set(300, make([]byte, 60000), false))
	if _, err := v9d.DecodeV9(1, v9pkt, nil, &st); err != nil || st.Invalid != MaxRecords || st.Truncated != 1 {
		t.Fatalf("v9: %v invalid %d truncated %d", err, st.Invalid, st.Truncated)
	}
}
