package flow

import (
	"encoding/binary"
	"net/netip"
)

// sFlow v5 limits (https://sflow.org/sflow_version_5.txt).
const (
	maxSamples       = 512 // samples read from one datagram
	maxSampleRecords = 64  // flow records read from one sample
)

// DecodeSFlow appends one record for every flow sample in an sFlow v5
// datagram. A sample's packet is taken from its raw packet header record
// (Ethernet, IPv4 or IPv6) or from a sampled IPv4/IPv6 record; its bytes are
// the frame length and its packets 1, both to be scaled by the sample's
// sampling rate. Counter samples are counted and skipped.
func DecodeSFlow(b []byte, out []Record, st *Stats) ([]Record, error) {
	r := reader{b: b}
	if r.u32() != 5 {
		if r.bad {
			return out, ErrTruncated
		}
		return out, ErrVersion
	}
	switch r.u32() {
	case 1:
		r.take(4)
	case 2:
		r.take(16)
	default:
		if r.bad {
			return out, ErrTruncated
		}
		return out, ErrMalformed
	}
	r.take(12) // sub-agent id, sequence number, uptime
	n := r.u32()
	if r.bad {
		return out, ErrTruncated
	}
	if n > maxSamples {
		return out, ErrMalformed
	}
	for range n {
		format, l := r.u32(), r.u32()
		body := r.take(int(min(l, 1<<20)))
		if r.bad || l > 1<<20 {
			return out, ErrTruncated
		}
		if format>>12 != 0 {
			continue // enterprise-specific sample
		}
		switch format & 0xfff {
		case 1, 3:
			rec, ok, err := flowSample(body, format&0xfff == 3)
			if err != nil {
				return out, err
			}
			if !ok {
				st.Invalid++
				continue
			}
			if len(out) >= MaxRecords {
				st.Truncated++
				return out, nil
			}
			out = append(out, rec)
		case 2, 4:
			st.Counters++
		}
	}
	return out, nil
}

// ifIndex reads sFlow's compact interface encoding: the top two bits are a
// format, 0 meaning an ifIndex, and 0x3fffffff means unknown.
func ifIndex(v uint32) uint32 {
	if v>>30 != 0 || v&0x3fffffff == 0x3fffffff {
		return 0
	}
	return v
}

func flowSample(b []byte, expanded bool) (Record, bool, error) {
	r := reader{b: b}
	var rec Record
	var in, out uint32
	if expanded {
		r.take(12) // sequence, source id type and index
		rec.Rate = rate(uint64(r.u32()))
		r.take(8) // sample pool, drops
		inFmt, inVal, outFmt, outVal := r.u32(), r.u32(), r.u32(), r.u32()
		if inFmt == 0 {
			in = inVal
		}
		if outFmt == 0 {
			out = outVal
		}
	} else {
		r.take(8) // sequence, source id
		rec.Rate = rate(uint64(r.u32()))
		r.take(8)
		in, out = ifIndex(r.u32()), ifIndex(r.u32())
	}
	rec.In, rec.Out = in, out
	if in == 0x3fffffff {
		rec.In = 0
	}
	if out == 0x3fffffff {
		rec.Out = 0
	}
	n := r.u32()
	if r.bad {
		return rec, false, ErrTruncated
	}
	if n > maxSampleRecords {
		return rec, false, ErrMalformed
	}
	found := false
	for range n {
		format, l := r.u32(), r.u32()
		body := r.take(int(min(l, 1<<16)))
		if r.bad || l > 1<<16 {
			return rec, false, ErrTruncated
		}
		if found || format>>12 != 0 {
			continue
		}
		var p packet
		var ok bool
		switch format & 0xfff {
		case 1: // raw packet header
			p, ok = rawHeader(body)
		case 3: // sampled IPv4
			p, ok = sampledIP(body, 4)
		case 4: // sampled IPv6
			p, ok = sampledIP(body, 16)
		}
		if ok {
			rec.Src, rec.Dst, rec.Proto, rec.SrcPort, rec.DstPort = p.src, p.dst, p.proto, p.sport, p.dport
			rec.Bytes, rec.Packets = uint64(p.length), 1
			found = true
		}
	}
	return rec, found && rec.valid(), nil
}

// packet is what was read from one sampled packet.
type packet struct {
	src, dst     netip.Addr
	proto        uint8
	sport, dport uint16
	length       uint32
}

func rawHeader(b []byte) (packet, bool) {
	r := reader{b: b}
	proto, frame := r.u32(), r.u32()
	r.take(4) // bytes stripped
	hl := r.u32()
	if r.bad {
		return packet{}, false
	}
	h := b[r.off:]
	if uint64(hl) < uint64(len(h)) {
		h = h[:hl]
	}
	var p packet
	var ok bool
	switch proto {
	case 1: // Ethernet
		p, ok = ParseEthernet(h)
	case 11:
		p, ok = parseIPv4(h)
	case 12:
		p, ok = parseIPv6(h)
	}
	p.length = frame
	return p, ok
}

func sampledIP(b []byte, alen int) (packet, bool) {
	r := reader{b: b}
	var p packet
	p.length = r.u32()
	proto := r.u32()
	src, dst := r.take(alen), r.take(alen)
	sport, dport := r.u32(), r.u32()
	if r.bad || proto > 255 {
		return packet{}, false
	}
	if alen == 4 {
		p.src, p.dst = addr4(src), addr4(dst)
	} else {
		p.src, p.dst = addr16(src), addr16(dst)
	}
	p.proto = uint8(proto)
	if sport <= 0xffff && dport <= 0xffff {
		p.sport, p.dport = uint16(sport), uint16(dport)
	}
	return p, true
}

// ParseEthernet reads addresses, protocol and ports from the start of an
// Ethernet frame, through up to two VLAN tags. It reports false when the
// frame carries no IPv4 or IPv6 packet.
func ParseEthernet(h []byte) (packet, bool) {
	if len(h) < 14 {
		return packet{}, false
	}
	et := binary.BigEndian.Uint16(h[12:])
	off := 14
	for tags := 0; tags < 2 && (et == 0x8100 || et == 0x88a8 || et == 0x9100); tags++ {
		if len(h) < off+4 {
			return packet{}, false
		}
		et = binary.BigEndian.Uint16(h[off+2:])
		off += 4
	}
	switch et {
	case 0x0800:
		return parseIPv4(h[off:])
	case 0x86dd:
		return parseIPv6(h[off:])
	}
	return packet{}, false
}

func hasPorts(proto uint8) bool { return proto == 6 || proto == 17 || proto == 132 }

func ports(h []byte, p *packet) {
	if hasPorts(p.proto) && len(h) >= 4 {
		p.sport, p.dport = binary.BigEndian.Uint16(h), binary.BigEndian.Uint16(h[2:])
	}
}

func parseIPv4(h []byte) (packet, bool) {
	if len(h) < 20 || h[0]>>4 != 4 {
		return packet{}, false
	}
	ihl := int(h[0]&0x0f) * 4
	if ihl < 20 {
		return packet{}, false
	}
	p := packet{src: addr4(h[12:16]), dst: addr4(h[16:20]), proto: h[9]}
	// Only the first fragment carries the transport header.
	if binary.BigEndian.Uint16(h[6:])&0x1fff == 0 && len(h) > ihl {
		ports(h[ihl:], &p)
	}
	return p, true
}

func parseIPv6(h []byte) (packet, bool) {
	if len(h) < 40 || h[0]>>4 != 6 {
		return packet{}, false
	}
	p := packet{src: addr16(h[8:24]), dst: addr16(h[24:40])}
	nh, off := h[6], 40
headers:
	for range 8 {
		switch nh {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(h) < off+2 {
				p.proto = nh
				return p, true
			}
			nh, off = h[off], off+(int(h[off+1])+1)*8
			continue
		case 51: // authentication header
			if len(h) < off+2 {
				p.proto = nh
				return p, true
			}
			nh, off = h[off], off+(int(h[off+1])+2)*4
			continue
		case 44: // fragment
			if len(h) < off+8 {
				p.proto = nh
				return p, true
			}
			first := binary.BigEndian.Uint16(h[off+2:])>>3 == 0
			nh, off = h[off], off+8
			if !first {
				p.proto = nh
				return p, true
			}
			continue
		}
		break headers
	}
	p.proto = nh
	if off < len(h) {
		ports(h[off:], &p)
	}
	return p, true
}
