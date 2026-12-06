package snmp

import (
	"math"
	"net/netip"
	"strconv"
	"strings"

	g "github.com/gosnmp/gosnmp"
)

const cdpEntry = ".1.3.6.1.4.1.9.9.23.1.2.1.1."

type CDPNeighbor struct {
	IfIndex  int    `json:"if_index"`
	Name     string `json:"device_id"`
	Port     string `json:"remote_port"`
	Platform string `json:"platform,omitempty"`
}

func readCDP(client *g.GoSNMP, mode string) []CDPNeighbor {
	keys := neighborKeys(client, mode, cdpEntry+"6", func(idx string) bool { _, ok := remotePort("0." + idx); return ok })
	var out []CDPNeighbor
	for _, idx := range keys {
		cols := []string{cdpEntry + "6." + idx, cdpEntry + "7." + idx, cdpEntry + "8." + idx}
		cells, err := get(client, cols)
		if err != nil {
			return nil
		}
		name, port := str(cells[cols[0]]), str(cells[cols[1]])
		if name == "" || port == "" {
			continue
		}
		local, _ := remotePort("0." + idx)
		if local == 0 || local > math.MaxInt32 {
			continue
		}
		out = append(out, CDPNeighbor{int(local), name, port, str(cells[cols[2]])})
	}
	return out
}

// IP-MIB ipAddressIfIndex is indexed by address type, length and address bytes.
func indexedIP(idx string) (netip.Addr, bool) {
	parts := strings.Split(idx, ".")
	if !((len(parts) == 6 && parts[0] == "1" && parts[1] == "4") || (len(parts) == 18 && parts[0] == "2" && parts[1] == "16")) {
		return netip.Addr{}, false
	}
	b := make([]byte, len(parts)-2)
	for i, part := range parts[2:] {
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFromSlice(b)
}
func readAddresses(client *g.GoSNMP, mode string, interfaces []Interface) {
	const root = mib + ".4.34.1.3"
	walk := client.BulkWalk
	if mode == "next" {
		walk = client.Walk
	}
	found := map[int][]string{}
	seen := 0
	err := walk(root, func(p g.SnmpPDU) error {
		seen++
		if seen > 512 {
			return ErrLimit
		}
		idx, ok := strings.CutPrefix(p.Name, root+".")
		if !ok {
			return ErrPoll
		}
		a, ok := indexedIP(idx)
		if !ok {
			return nil
		}
		n := num(p, g.Integer)
		if n != nil && *n > 0 && *n <= 2147483647 {
			found[int(*n)] = append(found[int(*n)], a.String())
		}
		return nil
	})
	if err != nil {
		return
	}
	for i := range interfaces {
		interfaces[i].Addresses = found[interfaces[i].Index]
	}
}
