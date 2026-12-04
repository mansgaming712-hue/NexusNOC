package snmp

import (
	"encoding/hex"
	"strconv"
	"strings"

	g "github.com/gosnmp/gosnmp"
)

const remoteEntry = ".1.0.8802.1.1.2.1.4.1.1."

type Neighbor struct {
	LocalPort   uint32 `json:"local_port"`
	ChassisType uint32 `json:"chassis_type"`
	ChassisID   string `json:"chassis_id_hex"`
	PortType    uint32 `json:"port_type"`
	PortID      string `json:"port_id_hex"`
	Name        string `json:"system_name,omitempty"`
}

func remotePort(index string) (uint32, bool) {
	parts := strings.Split(index, ".")
	if len(parts) != 3 {
		return 0, false
	}
	var port uint32
	for i, s := range parts {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != s || (i > 0 && (n == 0 || n > 2147483647)) {
			return 0, false
		}
		if i == 1 {
			port = uint32(n)
		}
	}
	return port, true
}

func identifier(p g.SnmpPDU) string {
	b, ok := p.Value.([]byte)
	if !ok || p.Type != g.OctetString || len(b) == 0 || len(b) > 255 {
		return ""
	}
	return hex.EncodeToString(b)
}

func neighborKeys(client *g.GoSNMP, mode, root string, validIndex func(string) bool) []string {
	walk := client.BulkWalk
	if mode == "next" {
		walk = client.Walk
	}
	// Collect keys first. Reusing the SNMP session for a GET in the middle of a walk
	// could obscure its cursor. A later GET also confirms the row still exists.
	var keys []string
	err := walk(root, func(p g.SnmpPDU) error {
		idx, ok := strings.CutPrefix(p.Name, root+".")
		if !ok || !validIndex(idx) || identifier(p) == "" {
			return ErrPoll
		}
		if len(keys) >= 64 {
			return ErrLimit
		}
		keys = append(keys, idx)
		return nil
	})
	if err != nil {
		return nil
	}
	return keys
}

func readNeighbors(client *g.GoSNMP, mode string) []Neighbor {
	const root = remoteEntry + "5"
	var out []Neighbor
	keys := neighborKeys(client, mode, root, func(idx string) bool { _, ok := remotePort(idx); return ok })
	for _, idx := range keys {
		oid := func(col string) string { return remoteEntry + col + "." + idx }
		cols := []string{oid("4"), oid("5"), oid("6"), oid("7"), oid("9")}
		values, err := get(client, cols)
		if err != nil {
			return nil
		}
		chassis := num(values[cols[0]], g.Integer)
		port := num(values[cols[2]], g.Integer)
		cid, pid := identifier(values[cols[1]]), identifier(values[cols[3]])
		if chassis == nil || *chassis < 1 || *chassis > 7 || port == nil || *port < 1 || *port > 7 || cid == "" || pid == "" {
			continue
		}
		local, _ := remotePort(idx)
		out = append(out, Neighbor{local, *chassis, cid, *port, pid, str(values[cols[4]])})
	}
	return out
}
