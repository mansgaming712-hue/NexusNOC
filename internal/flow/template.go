package flow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Limits caps the template state an exporter can make the collector hold.
type Limits struct {
	DomainsPerExporter int           // observation domains (v9 source ids) per exporter; default 16
	TemplatesPerDomain int           // default 256
	Templates          int           // server-wide; default 16384
	Fields             int           // fields per template; default 128
	Samplers           int           // sampler table entries per domain; default 64
	TTL                time.Duration // a template not refreshed for this long is dropped; default 1h
}

func (l *Limits) defaults() {
	if l.DomainsPerExporter <= 0 {
		l.DomainsPerExporter = 16
	}
	if l.TemplatesPerDomain <= 0 {
		l.TemplatesPerDomain = 256
	}
	if l.Templates <= 0 {
		l.Templates = 16384
	}
	if l.Fields <= 0 {
		l.Fields = 128
	}
	if l.Samplers <= 0 {
		l.Samplers = 64
	}
	if l.TTL <= 0 {
		l.TTL = time.Hour
	}
}

// varLen marks an IPFIX variable-length field.
const varLen = 0xffff

type field struct {
	id     uint16
	length uint16
	ent    uint32 // IPFIX enterprise number; 0 for IANA elements
	// scope marks a NetFlow v9 options scope field, whose type numbers are
	// not information elements and are never interpreted.
	scope bool
}

type template struct {
	fields  []field
	options bool
	minLen  int
	seen    time.Time
}

type domainKey struct {
	exporter int64
	version  uint16
	domain   uint32
}

type domain struct {
	templates map[uint16]*template
	samplers  map[uint64]uint32
	rate      uint32 // from an options record without a sampler id
	seen      time.Time
}

// Decoder decodes all four formats and keeps the NetFlow v9 and IPFIX
// template caches, keyed by exporter, version and observation domain (the v9
// source id). It is safe for concurrent use.
type Decoder struct {
	Limits Limits
	Now    func() time.Time

	init    sync.Once
	mu      sync.Mutex
	domains map[domainKey]*domain
	perExp  map[int64]int
	count   int
}

func (d *Decoder) setup() {
	d.init.Do(func() {
		d.Limits.defaults()
		if d.Now == nil {
			d.Now = time.Now
		}
		d.domains = map[domainKey]*domain{}
		d.perExp = map[int64]int{}
	})
}

// ErrPanic marks a packet whose decoding panicked. The decoders are fuzzed
// and should never panic; the guard keeps a missed case from stopping the
// listener.
var ErrPanic = errors.New("flow: decoder panic")

// Decode appends the records of one packet from exporter to out. A decoder
// panic is recovered and reported as ErrPanic, with none of the packet's
// records kept.
func (d *Decoder) Decode(exporter int64, b []byte, out []Record, st *Stats) (recs []Record, p Protocol, err error) {
	keep := len(out)
	defer func() {
		if v := recover(); v != nil {
			recs, err = out[:keep], fmt.Errorf("%w: %v", ErrPanic, v)
		}
	}()
	p = Detect(b)
	switch p {
	case NetFlow5:
		out, err = DecodeV5(b, out, st)
	case NetFlow9:
		out, err = d.DecodeV9(exporter, b, out, st)
	case IPFIX:
		out, err = d.DecodeIPFIX(exporter, b, out, st)
	case SFlow5:
		out, err = DecodeSFlow(b, out, st)
	default:
		err = ErrVersion
	}
	return out, p, err
}

// Templates counts the templates held for an exporter.
func (d *Decoder) Templates(exporter int64) int {
	d.setup()
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for k, dom := range d.domains {
		if k.exporter == exporter {
			n += len(dom.templates)
		}
	}
	return n
}

// Total counts every template held.
func (d *Decoder) Total() int {
	d.setup()
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.count
}

// Forget drops all template state of exporters for which keep is false.
func (d *Decoder) Forget(keep func(exporter int64) bool) {
	d.setup()
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, dom := range d.domains {
		if !keep(k.exporter) {
			d.dropDomain(k, dom)
		}
	}
}

// Sweep drops templates that were not refreshed within the TTL and domains
// left with none.
func (d *Decoder) Sweep() {
	d.setup()
	d.mu.Lock()
	defer d.mu.Unlock()
	cut := d.Now().Add(-d.Limits.TTL)
	for k, dom := range d.domains {
		for id, t := range dom.templates {
			if t.seen.Before(cut) {
				delete(dom.templates, id)
				d.count--
			}
		}
		if len(dom.templates) == 0 && dom.seen.Before(cut) {
			d.dropDomain(k, dom)
		}
	}
}

func (d *Decoder) dropDomain(k domainKey, dom *domain) {
	d.count -= len(dom.templates)
	delete(d.domains, k)
	if d.perExp[k.exporter]--; d.perExp[k.exporter] <= 0 {
		delete(d.perExp, k.exporter)
	}
}

// domainFor returns the domain, creating it when create is set and the
// exporter is under its cap.
func (d *Decoder) domainFor(k domainKey, create bool, now time.Time, st *Stats) *domain {
	dom := d.domains[k]
	if dom == nil && create {
		if d.perExp[k.exporter] >= d.Limits.DomainsPerExporter {
			st.TemplatesRefused++
			return nil
		}
		dom = &domain{templates: map[uint16]*template{}, samplers: map[uint64]uint32{}}
		d.domains[k] = dom
		d.perExp[k.exporter]++
	}
	if dom != nil {
		dom.seen = now
	}
	return dom
}

func (d *Decoder) addTemplate(dom *domain, id uint16, t *template, st *Stats) {
	if _, ok := dom.templates[id]; ok {
		dom.templates[id] = t
		return
	}
	if len(dom.templates) >= d.Limits.TemplatesPerDomain || d.count >= d.Limits.Templates {
		st.TemplatesRefused++
		return
	}
	dom.templates[id] = t
	d.count++
}

func (d *Decoder) withdraw(dom *domain, id uint16) {
	if _, ok := dom.templates[id]; ok {
		delete(dom.templates, id)
		d.count--
	}
}

// refuse counts a refused template and forgets any template already held
// under its id: the exporter has stopped using that layout, and decoding its
// new records with the old one would count garbage as traffic.
func (d *Decoder) refuse(k domainKey, id uint16, now time.Time, st *Stats) {
	st.TemplatesRefused++
	if dom := d.domainFor(k, false, now, st); dom != nil {
		d.withdraw(dom, id)
	}
}

func (d *Decoder) withdrawAll(dom *domain, options bool) {
	for id, t := range dom.templates {
		if t.options == options {
			delete(dom.templates, id)
			d.count--
		}
	}
}

// DecodeV9 appends the records of a NetFlow v9 packet (RFC 3954) to out.
func (d *Decoder) DecodeV9(exporter int64, b []byte, out []Record, st *Stats) ([]Record, error) {
	d.setup()
	if len(b) < 20 {
		return out, ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 9 {
		return out, ErrVersion
	}
	k := domainKey{exporter, 9, binary.BigEndian.Uint32(b[16:])}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.Now()
	seen := 0 // records read from this packet, counted or not
	for off := 20; len(b)-off >= 4; {
		id := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		if l < 4 || l > len(b)-off {
			return out, ErrMalformed
		}
		body := b[off+4 : off+l]
		off += l
		var err error
		switch {
		case id == 0:
			err = d.v9Templates(k, body, now, st)
		case id == 1:
			err = d.v9Options(k, body, now, st)
		case id >= 256:
			out, err = d.data(k, id, body, out, st, false, now, &seen)
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func (d *Decoder) v9Templates(k domainKey, body []byte, now time.Time, st *Stats) error {
	r := reader{b: body}
	for r.left() >= 4 {
		id, n := r.u16(), int(r.u16())
		if id == 0 && n == 0 {
			break // padding
		}
		if id < 256 || n == 0 {
			return ErrMalformed
		}
		raw := r.take(n * 4)
		if r.bad {
			return ErrMalformed
		}
		if n > d.Limits.Fields {
			d.refuse(k, id, now, st)
			continue
		}
		t := &template{fields: make([]field, n), seen: now}
		for i := range n {
			f := field{id: binary.BigEndian.Uint16(raw[i*4:]), length: binary.BigEndian.Uint16(raw[i*4+2:])}
			if f.length == 0 {
				return ErrMalformed
			}
			t.fields[i] = f
			t.minLen += int(f.length)
		}
		if dom := d.domainFor(k, true, now, st); dom != nil {
			d.addTemplate(dom, id, t, st)
		}
	}
	return nil
}

func (d *Decoder) v9Options(k domainKey, body []byte, now time.Time, st *Stats) error {
	r := reader{b: body}
	for r.left() >= 6 {
		id, sl, ol := r.u16(), int(r.u16()), int(r.u16())
		if id < 256 {
			break // padding
		}
		if sl%4 != 0 || ol%4 != 0 || ol == 0 {
			return ErrMalformed
		}
		raw := r.take(sl + ol)
		if r.bad {
			return ErrMalformed
		}
		n := (sl + ol) / 4
		if n > d.Limits.Fields {
			d.refuse(k, id, now, st)
			continue
		}
		t := &template{fields: make([]field, n), options: true, seen: now}
		for i := range n {
			f := field{id: binary.BigEndian.Uint16(raw[i*4:]), length: binary.BigEndian.Uint16(raw[i*4+2:]), scope: i < sl/4}
			if f.length == 0 {
				return ErrMalformed
			}
			t.fields[i] = f
			t.minLen += int(f.length)
		}
		if dom := d.domainFor(k, true, now, st); dom != nil {
			d.addTemplate(dom, id, t, st)
		}
	}
	return nil
}

// DecodeIPFIX appends the records of an IPFIX message (RFC 7011) to out.
// Enterprise-specific fields are skipped by their declared length.
func (d *Decoder) DecodeIPFIX(exporter int64, b []byte, out []Record, st *Stats) ([]Record, error) {
	d.setup()
	if len(b) < 16 {
		return out, ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 10 {
		return out, ErrVersion
	}
	l := int(binary.BigEndian.Uint16(b[2:]))
	if l < 16 {
		return out, ErrMalformed
	}
	if l > len(b) {
		return out, ErrTruncated
	}
	b = b[:l]
	k := domainKey{exporter, 10, binary.BigEndian.Uint32(b[12:])}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.Now()
	seen := 0 // records read from this message, counted or not
	for off := 16; len(b)-off >= 4; {
		id := binary.BigEndian.Uint16(b[off:])
		sl := int(binary.BigEndian.Uint16(b[off+2:]))
		if sl < 4 || sl > len(b)-off {
			return out, ErrMalformed
		}
		body := b[off+4 : off+sl]
		off += sl
		var err error
		switch {
		case id == 2 || id == 3:
			err = d.ipfixTemplates(k, body, id == 3, now, st)
		case id >= 256:
			out, err = d.data(k, id, body, out, st, true, now, &seen)
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func (d *Decoder) ipfixTemplates(k domainKey, body []byte, options bool, now time.Time, st *Stats) error {
	setID := uint16(2)
	if options {
		setID = 3
	}
	r := reader{b: body}
	for r.left() >= 4 {
		id, n := r.u16(), int(r.u16())
		if n == 0 {
			// A withdrawal of one template, or of all of this kind.
			switch {
			case id == setID:
				if dom := d.domainFor(k, false, now, st); dom != nil {
					d.withdrawAll(dom, options)
				}
				continue
			case id >= 256:
				if dom := d.domainFor(k, false, now, st); dom != nil {
					d.withdraw(dom, id)
				}
				continue
			default:
				return nil // padding
			}
		}
		if id < 256 {
			return ErrMalformed
		}
		scope := 0
		if options {
			scope = int(r.u16())
			if scope == 0 || scope > n {
				return ErrMalformed
			}
		}
		keep := n <= d.Limits.Fields
		var t *template
		if keep {
			t = &template{fields: make([]field, 0, n), options: options, seen: now}
		}
		zero := false
		for range n {
			f := field{id: r.u16(), length: r.u16()}
			if f.id&0x8000 != 0 {
				f.id &= 0x7fff
				f.ent = r.u32()
			}
			if r.bad {
				return ErrMalformed
			}
			if f.length == 0 {
				zero = true
			}
			if keep {
				t.fields = append(t.fields, f)
				if f.length == varLen {
					t.minLen++
				} else {
					t.minLen += int(f.length)
				}
			}
		}
		// A zero-length field carries nothing and would let a tiny record
		// cost a full pass over the template, so such templates are refused.
		if !keep || zero {
			d.refuse(k, id, now, st)
			continue
		}
		if dom := d.domainFor(k, true, now, st); dom != nil {
			d.addTemplate(dom, id, t, st)
		}
	}
	return nil
}

// data decodes the records of one data set or flowset. seen counts the
// records already read from the packet, kept or not: invalid and options
// records cost as much to read as good ones, so all of them count toward
// MaxRecords.
func (d *Decoder) data(k domainKey, id uint16, body []byte, out []Record, st *Stats, ipfix bool, now time.Time, seen *int) ([]Record, error) {
	dom := d.domainFor(k, false, now, st)
	if dom == nil {
		st.NoTemplate++
		return out, nil
	}
	t := dom.templates[id]
	if t == nil {
		st.NoTemplate++
		return out, nil
	}
	r := reader{b: body}
	for r.left() >= t.minLen {
		if len(out) >= MaxRecords || *seen >= MaxRecords {
			st.Truncated++
			return out, nil
		}
		*seen++
		var f fields
		for _, fd := range t.fields {
			n := int(fd.length)
			if ipfix && fd.length == varLen {
				n = int(r.u8())
				if n == 255 {
					n = int(r.u16())
				}
			}
			v := r.take(n)
			if r.bad {
				return out, ErrMalformed
			}
			if fd.ent == 0 && !fd.scope {
				f.set(fd.id, v)
			}
		}
		if t.options {
			d.options(dom, &f, st)
			continue
		}
		rec := f.record()
		if rec.Rate == 0 && f.hasSampler {
			rec.Rate = dom.samplers[f.sampler]
		}
		if rec.Rate == 0 {
			rec.Rate = dom.rate
		}
		if !rec.valid() {
			st.Invalid++
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// options keeps the sampling rate an options record announces, for the
// sampler it names or for the whole domain.
func (d *Decoder) options(dom *domain, f *fields, st *Stats) {
	r := f.sampleRate()
	if r == 0 {
		return
	}
	if !f.hasSampler {
		dom.rate = r
		return
	}
	if _, ok := dom.samplers[f.sampler]; !ok && len(dom.samplers) >= d.Limits.Samplers {
		st.TemplatesRefused++
		return
	}
	dom.samplers[f.sampler] = r
}

// sampleRate is the rate a record states itself: a sampling interval, or a
// packet interval and space (interval packets selected, then space skipped).
func (f *fields) sampleRate() uint32 {
	if f.rate != 0 {
		return f.rate
	}
	if f.interval > 0 && f.hasSpace {
		return rate(addSat(f.interval, f.space) / f.interval)
	}
	return 0
}

// fields collects the information elements of one record that matter here.
// NetFlow v9 field types and IPFIX element ids agree for all of them.
type fields struct {
	src4, dst4, src6, dst6 []byte
	proto                  uint8
	sport, dport           uint16
	in, out                uint32
	bytes, packets         uint64
	postBytes, postPackets uint64
	haveBytes, havePackets bool
	rate                   uint32
	sampler                uint64
	hasSampler             bool
	interval, space        uint64
	hasSpace               bool
}

func (f *fields) set(id uint16, v []byte) {
	switch id {
	case 8:
		f.src4 = v
	case 12:
		f.dst4 = v
	case 27:
		f.src6 = v
	case 28:
		f.dst6 = v
	}
	u, ok := uintN(v)
	if !ok {
		return
	}
	switch id {
	case 1: // octetDeltaCount, IN_BYTES
		f.bytes, f.haveBytes = u, true
	case 2: // packetDeltaCount, IN_PKTS
		f.packets, f.havePackets = u, true
	case 23: // postOctetDeltaCount, OUT_BYTES
		f.postBytes = u
	case 24: // postPacketDeltaCount, OUT_PKTS
		f.postPackets = u
	case 4:
		if u <= 255 {
			f.proto = uint8(u)
		}
	case 7:
		if u <= 0xffff {
			f.sport = uint16(u)
		}
	case 11:
		if u <= 0xffff {
			f.dport = uint16(u)
		}
	case 10:
		if u <= 0xffffffff {
			f.in = uint32(u)
		}
	case 14:
		if u <= 0xffffffff {
			f.out = uint32(u)
		}
	case 34, 50: // samplingInterval, samplerRandomInterval
		f.rate = rate(u)
	case 48, 302: // samplerId / FLOW_SAMPLER_ID, selectorId
		f.sampler, f.hasSampler = u, true
	case 305: // samplingPacketInterval
		f.interval = u
	case 306: // samplingPacketSpace
		f.space, f.hasSpace = u, true
	}
}

func (f *fields) record() Record {
	r := Record{Proto: f.proto, SrcPort: f.sport, DstPort: f.dport, In: f.in, Out: f.out, Rate: f.sampleRate(),
		Bytes: f.bytes, Packets: f.packets}
	// A template may carry both families, with the one a record doesn't use
	// left as zeros: take IPv6 when the IPv4 fields are absent or all zero.
	v6 := f.src6 != nil || f.dst6 != nil
	if (f.src4 != nil || f.dst4 != nil) && !(v6 && zero(f.src4) && zero(f.dst4)) {
		r.Src, r.Dst = addr4(f.src4), addr4(f.dst4)
	} else {
		r.Src, r.Dst = addr16(f.src6), addr16(f.dst6)
	}
	// Egress-only exporters report post-* counters instead.
	if !f.haveBytes {
		r.Bytes = f.postBytes
	}
	if !f.havePackets {
		r.Packets = f.postPackets
	}
	return r
}

// zero reports whether b is absent or holds only zero bytes.
func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
