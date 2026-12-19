package snmp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	g "github.com/gosnmp/gosnmp"
)

const (
	mib           = ".1.3.6.1.2.1"
	sys           = mib + ".1."
	ifEntry       = mib + ".2.2.1."
	ifX           = mib + ".31.1.1.1."
	MaxInterfaces = 256
)

var (
	ErrDenied = errors.New("destination or credential authorization changed")
	ErrPoll   = errors.New("no usable SNMP response")
	ErrLimit  = errors.New("interface inventory exceeds the collection limit")
)

// guardedConn rechecks the enrollment and current scope on every datagram,
// including v3 discovery, retransmissions and subsequent table requests.
type guardedConn struct {
	net.Conn
	allowed func() bool
}

func (c guardedConn) Write(p []byte) (int, error) {
	if !c.allowed() {
		return 0, ErrDenied
	}
	return c.Conn.Write(p)
}

func get(client *g.GoSNMP, oids []string) (map[string]g.SnmpPDU, error) {
	resp, err := client.Get(oids)
	if err != nil || resp == nil || resp.PDUType != g.GetResponse || resp.Error != g.NoError || len(resp.Variables) != len(oids) {
		return nil, ErrPoll
	}
	out := make(map[string]g.SnmpPDU, len(oids))
	for i, p := range resp.Variables {
		if p.Name != oids[i] {
			return nil, ErrPoll
		}
		out[p.Name] = p
	}
	return out, nil
}

func str(p g.SnmpPDU) string {
	if p.Type != g.OctetString {
		return ""
	}
	b, ok := p.Value.([]byte)
	if !ok {
		return ""
	}
	if len(b) > 512 {
		b = b[:512]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(string(b), "�"))
}

func num(p g.SnmpPDU, typ g.Asn1BER) *uint32 {
	if p.Type != typ {
		return nil
	}
	var v uint32
	switch x := p.Value.(type) {
	case uint:
		v = uint32(x)
		if uint(v) != x {
			return nil
		}
	case uint32:
		v = x
	case int:
		if x < 0 || uint64(x) > 4294967295 {
			return nil
		}
		v = uint32(x)
	default:
		return nil
	}
	return &v
}
func octets(high, low g.SnmpPDU) *Counter {
	if high.Type == g.Counter64 {
		if v, ok := high.Value.(uint64); ok {
			return &Counter{v, 64}
		}
	}
	if v := num(low, g.Counter32); v != nil {
		return &Counter{uint64(*v), 32}
	}
	return nil
}

func Poll(ctx context.Context, c Config, cred Credential, allowed func() bool) (Snapshot, error) {
	var snap Snapshot
	// Not Validate: a stored device's name may predate the name rules, and the name plays no part in polling.
	if err := c.validatePolling(); err != nil {
		return snap, err
	}
	if err := cred.Validate(); err != nil {
		return snap, err
	}
	if allowed == nil || !allowed() {
		return snap, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	client := &g.GoSNMP{Target: c.Address, Port: c.Port, Transport: "udp", Timeout: time.Duration(c.Timeout) * time.Second, Retries: c.Retries, MaxRepetitions: 12, MaxOids: 32, Context: ctx}
	if cred.Version == "2c" {
		client.Version = g.Version2c
		client.Community = cred.Community
	} else {
		client.Version = g.Version3
		client.SecurityModel = g.UserSecurityModel
		client.MsgFlags = g.AuthPriv
		client.SecurityParameters = &g.UsmSecurityParameters{UserName: cred.User, AuthenticationProtocol: g.SHA256, AuthenticationPassphrase: cred.Auth, PrivacyProtocol: g.AES, PrivacyPassphrase: cred.Privacy}
	}
	if err := client.Connect(); err != nil {
		return snap, ErrPoll
	}
	conn := client.Conn
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	client.Conn = guardedConn{conn, allowed}
	values, err := get(client, []string{sys + "1.0", sys + "2.0", sys + "3.0", sys + "5.0"})
	if err != nil {
		return Snapshot{}, err
	}
	snap.Description = str(values[sys+"1.0"])
	snap.Name = str(values[sys+"5.0"])
	snap.Uptime = num(values[sys+"3.0"], g.TimeTicks)
	if p := values[sys+"2.0"]; p.Type == g.ObjectIdentifier {
		snap.ObjectID, _ = p.Value.(string)
		snap.Enterprise = agentEnterprise(snap.ObjectID)
	}
	if snap.Uptime == nil && snap.Name == "" && snap.Description == "" && snap.ObjectID == "" {
		return Snapshot{}, ErrPoll
	}
	snap.Interfaces = []Interface{}
	indices, err := interfaceIndices(client, c.WalkMode)
	if err != nil {
		return Snapshot{}, err
	}
	for _, index := range indices {
		row, err := readInterface(client, index)
		if err != nil {
			return Snapshot{}, err
		}
		snap.Interfaces = append(snap.Interfaces, row)
	}
	snap.Health = readHealth(client, c.WalkMode)
	snap.Neighbors = readNeighbors(client, c.WalkMode)
	snap.CDP = readCDP(client, c.WalkMode)
	readAddresses(client, c.WalkMode, snap.Interfaces)
	return snap, nil
}

type cell struct {
	index int
	pdu   g.SnmpPDU
}

// walkColumn accepts only a fixed MIB column with one positive integer index.
func walkColumn(client *g.GoSNMP, mode, root string, limit int) ([]cell, error) {
	cursor := root
	rows := []cell{}
	for {
		var pkt *g.SnmpPacket
		var err error
		if mode == "next" {
			pkt, err = client.GetNext([]string{cursor})
		} else {
			pkt, err = client.GetBulk([]string{cursor}, 0, client.MaxRepetitions)
		}
		if err != nil || pkt == nil || pkt.PDUType != g.GetResponse || pkt.Error != g.NoError || len(pkt.Variables) == 0 || len(pkt.Variables) > int(client.MaxRepetitions) {
			return nil, ErrPoll
		}
		for _, p := range pkt.Variables {
			suffix, inside := strings.CutPrefix(p.Name, root+".")
			if p.Type == g.EndOfMibView || p.Type == g.NoSuchObject || p.Type == g.NoSuchInstance || !inside {
				return rows, nil
			}
			idx, err := strconv.ParseInt(suffix, 10, 32)
			if err != nil || idx <= 0 || (len(rows) > 0 && int(idx) <= rows[len(rows)-1].index) {
				return nil, ErrPoll
			}
			if len(rows) >= limit {
				return nil, ErrLimit
			}
			rows = append(rows, cell{int(idx), p})
			cursor = p.Name
		}
	}
}
func interfaceIndices(client *g.GoSNMP, mode string) ([]int, error) {
	rows, err := walkColumn(client, mode, ifEntry+"1", MaxInterfaces)
	if err != nil {
		return nil, err
	}
	indices := make([]int, 0, len(rows))
	for _, row := range rows {
		val := num(row.pdu, g.Integer)
		if val == nil || int(*val) != row.index {
			return nil, ErrPoll
		}
		indices = append(indices, row.index)
	}
	return indices, nil
}

func readInterface(client *g.GoSNMP, idx int) (Interface, error) {
	suffix := "." + strconv.Itoa(idx)
	oid := func(base string, k int) string { return base + strconv.Itoa(k) + suffix }
	base := func(k int) string { return oid(ifEntry, k) }
	x := func(k int) string { return oid(ifX, k) }
	oids := []string{sys + "3.0", base(1), base(2), base(5), base(7), base(8), base(10), base(13), base(14), base(16), base(19), base(20), x(1), x(6), x(10), x(15), x(19)}
	p, err := get(client, oids)
	if err != nil {
		return Interface{}, err
	}
	index := num(p[base(1)], g.Integer)
	if index == nil || int(*index) != idx {
		return Interface{}, ErrPoll
	}
	r := Interface{Index: idx, At: time.Now().UnixMilli(), Name: str(p[x(1)]), Description: str(p[base(2)]), Uptime: num(p[sys+"3.0"], g.TimeTicks), Discontinuity: num(p[x(19)], g.TimeTicks), Admin: num(p[base(7)], g.Integer), Oper: num(p[base(8)], g.Integer), In: octets(p[x(6)], p[base(10)]), Out: octets(p[x(10)], p[base(16)]), InErrors: num(p[base(14)], g.Counter32), OutErrors: num(p[base(20)], g.Counter32), InDiscards: num(p[base(13)], g.Counter32), OutDiscards: num(p[base(19)], g.Counter32)}
	if v := num(p[base(5)], g.Gauge32); v != nil && *v > 0 && *v < 4294967295 {
		speed := uint64(*v)
		r.Speed = &speed
	} else if v := num(p[x(15)], g.Gauge32); v != nil && *v > 0 {
		speed := uint64(*v) * 1000000
		r.Speed = &speed
	}
	return r, nil
}
