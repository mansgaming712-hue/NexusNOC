// Package flow collects NetFlow v5, NetFlow v9, IPFIX and sFlow v5 over UDP
// from enrolled exporters, aggregates the flows into per-minute buckets per
// tenant and answers top-talker and bandwidth questions about them.
//
// Every packet comes from the network unauthenticated, so the decoders treat
// every byte as hostile: each read is bounds-checked, template caches are
// capped per exporter and per server, records per packet are capped, and no
// input can make a decoder loop without consuming bytes. Packets are decoded
// only after their source address matched exactly one tenant's enrolled
// exporter.
package flow

import (
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"net/netip"
)

// Protocol names the wire format of a packet.
type Protocol string

const (
	NetFlow5 Protocol = "netflow5"
	NetFlow9 Protocol = "netflow9"
	IPFIX    Protocol = "ipfix"
	SFlow5   Protocol = "sflow5"
)

// Limits on what one packet can produce.
const (
	// MaxRecords is the most flow records taken from one packet, and the
	// most records of any kind (invalid and options records included) read
	// from one NetFlow v9 or IPFIX packet.
	MaxRecords = 4096
	// MaxRate is the largest sampling rate believed; larger values are
	// treated as not reported.
	MaxRate = 1 << 24
)

var (
	// ErrTruncated marks a packet shorter than its own headers say.
	ErrTruncated = errors.New("flow: truncated packet")
	// ErrMalformed marks a packet whose structure is invalid.
	ErrMalformed = errors.New("flow: malformed packet")
	// ErrVersion marks a packet in no supported format.
	ErrVersion = errors.New("flow: unsupported version")
)

// Record is one flow as the exporter reported it, before sampling is applied.
type Record struct {
	Src, Dst         netip.Addr
	Proto            uint8
	SrcPort, DstPort uint16
	In, Out          uint32 // SNMP ifIndex; 0 when not reported
	Bytes, Packets   uint64
	// Rate is the sampling rate in effect: one packet in Rate was counted.
	// 0 means the exporter did not say, which is read as 1.
	Rate uint32
}

// valid reports whether a record is worth counting.
func (r *Record) valid() bool {
	return r.Src.IsValid() && r.Dst.IsValid() && (r.Bytes > 0 || r.Packets > 0)
}

// Stats counts what a decoder did with one packet beyond the records it
// returned.
type Stats struct {
	NoTemplate       int // data sets for a template not (yet) known
	Invalid          int // records without addresses or counters
	TemplatesRefused int // templates or observation domains refused by a cap
	Truncated        int // records beyond MaxRecords
	Counters         int // sFlow counter samples, which are not stored
}

// Detect returns the protocol of a packet from its first bytes, or "".
func Detect(b []byte) Protocol {
	if len(b) < 4 {
		return ""
	}
	switch binary.BigEndian.Uint16(b) {
	case 5:
		return NetFlow5
	case 9:
		return NetFlow9
	case 10:
		return IPFIX
	case 0:
		// sFlow starts with a 32-bit version, 5.
		if binary.BigEndian.Uint32(b) == 5 {
			return SFlow5
		}
	}
	return ""
}

// Scale multiplies a sampled counter by its sampling rate, saturating at the
// largest uint64 instead of wrapping.
func Scale(v uint64, rate uint32) uint64 {
	if rate <= 1 {
		return v
	}
	hi, lo := bits.Mul64(v, uint64(rate))
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

// addSat adds without wrapping.
func addSat(a, b uint64) uint64 {
	s, c := bits.Add64(a, b, 0)
	if c != 0 {
		return math.MaxUint64
	}
	return s
}

// reader reads big-endian values. A read past the end sets bad and returns
// zero values from then on, so a decoder checks once after a group of reads.
type reader struct {
	b   []byte
	off int
	bad bool
}

func (r *reader) left() int { return len(r.b) - r.off }

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b)-r.off {
		r.bad = true
		return nil
	}
	s := r.b[r.off : r.off+n : r.off+n]
	r.off += n
	return s
}

func (r *reader) u8() uint8 {
	if s := r.take(1); s != nil {
		return s[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if s := r.take(2); s != nil {
		return binary.BigEndian.Uint16(s)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if s := r.take(4); s != nil {
		return binary.BigEndian.Uint32(s)
	}
	return 0
}

// uintN reads an unsigned integer of 1 to 8 bytes, as NetFlow v9 and IPFIX
// allow reduced-size encoding.
func uintN(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v, true
}

func addr4(b []byte) netip.Addr {
	if len(b) != 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(b))
}

func addr16(b []byte) netip.Addr {
	if len(b) != 16 {
		return netip.Addr{}
	}
	return netip.AddrFrom16([16]byte(b)).Unmap()
}

// rate turns a reported sampling interval into a usable rate, or 0.
func rate(v uint64) uint32 {
	if v == 0 || v > MaxRate {
		return 0
	}
	return uint32(v)
}
