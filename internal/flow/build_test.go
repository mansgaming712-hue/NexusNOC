package flow

import (
	"encoding/binary"
	"net/netip"
)

// Builders for captured-style packets. Each follows the byte layout of its
// specification so the tests exercise the same paths as real exporters.

type pb struct{ b []byte }

func (w *pb) u8(v uint8) *pb   { w.b = append(w.b, v); return w }
func (w *pb) u16(v uint16) *pb { w.b = binary.BigEndian.AppendUint16(w.b, v); return w }
func (w *pb) u32(v uint32) *pb { w.b = binary.BigEndian.AppendUint32(w.b, v); return w }
func (w *pb) u64(v uint64) *pb { w.b = binary.BigEndian.AppendUint64(w.b, v); return w }
func (w *pb) raw(v ...byte) *pb {
	w.b = append(w.b, v...)
	return w
}
func (w *pb) addr(a string) *pb { return w.raw(netip.MustParseAddr(a).AsSlice()...) }

type v5rec struct {
	src, dst       string
	in, out        uint16
	packets, bytes uint32
	sport, dport   uint16
	proto          uint8
}

func v5Packet(sampling uint16, recs ...v5rec) []byte {
	w := &pb{}
	w.u16(5).u16(uint16(len(recs))).u32(123456).u32(1765800000).u32(0).u32(42).u8(0).u8(0).u16(sampling)
	for _, r := range recs {
		w.addr(r.src).addr(r.dst).addr("0.0.0.0").u16(r.in).u16(r.out).u32(r.packets).u32(r.bytes).u32(1000).u32(2000).
			u16(r.sport).u16(r.dport).u8(0).u8(0x18).u8(r.proto).u8(0).u16(0).u16(0).u8(24).u8(24).u16(0)
	}
	return w.b
}

// v9 builds a NetFlow v9 packet from flowsets.
func v9(source uint32, sets ...[]byte) []byte {
	w := &pb{}
	w.u16(9).u16(uint16(len(sets))).u32(5000).u32(1765800000).u32(7).u32(source)
	for _, s := range sets {
		w.raw(s...)
	}
	return w.b
}

// set wraps a body as a flowset or IPFIX set, padded to four bytes when pad
// is set.
func set(id uint16, body []byte, pad bool) []byte {
	for pad && (len(body)+4)%4 != 0 {
		body = append(body, 0)
	}
	w := &pb{}
	w.u16(id).u16(uint16(len(body) + 4)).raw(body...)
	return w.b
}

// v9Template builds a template record: id, then (type, length) pairs.
func v9Template(id uint16, fields ...uint16) []byte {
	w := &pb{}
	w.u16(id).u16(uint16(len(fields) / 2))
	for _, f := range fields {
		w.u16(f)
	}
	return w.b
}

// Standard IPv4 template used by several tests.
var v4Fields = []uint16{
	8, 4, // IPV4_SRC_ADDR
	12, 4, // IPV4_DST_ADDR
	4, 1, // PROTOCOL
	7, 2, // L4_SRC_PORT
	11, 2, // L4_DST_PORT
	10, 2, // INPUT_SNMP
	14, 2, // OUTPUT_SNMP
	1, 4, // IN_BYTES
	2, 4, // IN_PKTS
}

func v4Data(src, dst string, proto uint8, sport, dport, in, out uint16, bytes, pkts uint32) []byte {
	w := &pb{}
	w.addr(src).addr(dst).u8(proto).u16(sport).u16(dport).u16(in).u16(out).u32(bytes).u32(pkts)
	return w.b
}

func ipfix(domain uint32, sets ...[]byte) []byte {
	w := &pb{}
	n := 16
	for _, s := range sets {
		n += len(s)
	}
	w.u16(10).u16(uint16(n)).u32(1765800000).u32(1).u32(domain)
	for _, s := range sets {
		w.raw(s...)
	}
	return w.b
}

// ipfixField is one field specifier; ent > 0 sets the enterprise bit.
type ipfixField struct {
	id, length uint16
	ent        uint32
}

func ipfixTemplate(id uint16, scope int, fields ...ipfixField) []byte {
	w := &pb{}
	w.u16(id).u16(uint16(len(fields)))
	if scope > 0 {
		w.u16(uint16(scope))
	}
	for _, f := range fields {
		if f.ent != 0 {
			w.u16(f.id | 0x8000).u16(f.length).u32(f.ent)
		} else {
			w.u16(f.id).u16(f.length)
		}
	}
	return w.b
}

// sFlow v5 datagram with an IPv4 agent address.
func sflow(samples ...[]byte) []byte {
	w := &pb{}
	w.u32(5).u32(1).addr("192.0.2.1").u32(0).u32(99).u32(123456).u32(uint32(len(samples)))
	for _, s := range samples {
		w.raw(s...)
	}
	return w.b
}

func sample(format uint32, body []byte) []byte {
	w := &pb{}
	w.u32(format).u32(uint32(len(body))).raw(body...)
	return w.b
}

func flowSampleBody(rate, in, out uint32, records ...[]byte) []byte {
	w := &pb{}
	w.u32(1).u32(3).u32(rate).u32(rate * 10).u32(0).u32(in).u32(out).u32(uint32(len(records)))
	for _, r := range records {
		w.raw(r...)
	}
	return w.b
}

func expandedSampleBody(rate, in, out uint32, records ...[]byte) []byte {
	w := &pb{}
	w.u32(1).u32(0).u32(3).u32(rate).u32(rate * 10).u32(0).u32(0).u32(in).u32(0).u32(out).u32(uint32(len(records)))
	for _, r := range records {
		w.raw(r...)
	}
	return w.b
}

func rawRecord(proto, frame uint32, header []byte) []byte {
	h := append([]byte(nil), header...)
	for len(h)%4 != 0 {
		h = append(h, 0)
	}
	body := (&pb{}).u32(proto).u32(frame).u32(4).u32(uint32(len(header))).raw(h...).b
	return sample(1, body)
}

func ethernet(ethertype uint16, payload []byte, vlans ...uint16) []byte {
	w := &pb{}
	w.raw(0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x66, 0x77, 0x88, 0x99, 0xaa)
	for _, v := range vlans {
		w.u16(0x8100).u16(v)
	}
	w.u16(ethertype).raw(payload...)
	return w.b
}

func ipv4(src, dst string, proto uint8, frag uint16, l4 []byte) []byte {
	w := &pb{}
	w.u8(0x45).u8(0).u16(uint16(20 + len(l4))).u16(1).u16(frag).u8(64).u8(proto).u16(0).addr(src).addr(dst).raw(l4...)
	return w.b
}

func ipv6(src, dst string, next uint8, rest []byte) []byte {
	w := &pb{}
	w.u32(0x60000000).u16(uint16(len(rest))).u8(next).u8(64).addr(src).addr(dst).raw(rest...)
	return w.b
}

func ports4(sport, dport uint16) []byte {
	return (&pb{}).u16(sport).u16(dport).u32(0).u32(0).b
}
