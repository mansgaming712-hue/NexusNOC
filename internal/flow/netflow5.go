package flow

import "encoding/binary"

const (
	v5Header = 24
	v5Record = 48
	v5Max    = 30 // records per packet allowed by the format
)

// DecodeV5 appends the records of a NetFlow v5 packet to out.
func DecodeV5(b []byte, out []Record, st *Stats) ([]Record, error) {
	if len(b) < v5Header {
		return out, ErrTruncated
	}
	if binary.BigEndian.Uint16(b) != 5 {
		return out, ErrVersion
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n == 0 || n > v5Max {
		return out, ErrMalformed
	}
	if len(b) < v5Header+n*v5Record {
		return out, ErrTruncated
	}
	// The top two bits are the sampling mode, the rest the interval.
	r := rate(uint64(binary.BigEndian.Uint16(b[22:]) & 0x3fff))
	for i := range n {
		p := b[v5Header+i*v5Record : v5Header+(i+1)*v5Record]
		rec := Record{
			Src:     addr4(p[0:4]),
			Dst:     addr4(p[4:8]),
			In:      uint32(binary.BigEndian.Uint16(p[12:])),
			Out:     uint32(binary.BigEndian.Uint16(p[14:])),
			Packets: uint64(binary.BigEndian.Uint32(p[16:])),
			Bytes:   uint64(binary.BigEndian.Uint32(p[20:])),
			SrcPort: binary.BigEndian.Uint16(p[32:]),
			DstPort: binary.BigEndian.Uint16(p[34:]),
			Proto:   p[38],
			Rate:    r,
		}
		if !rec.valid() {
			st.Invalid++
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}
