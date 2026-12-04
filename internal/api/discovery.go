package api

import (
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/snmp"
)

type discoverySource struct {
	Kind  string `json:"kind"`
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Index int    `json:"if_index,omitempty"`
	At    int64  `json:"observed_ms"`
}
type discoveredIP struct {
	IP      string            `json:"address"`
	Sources []discoverySource `json:"sources"`
}

// Discovery reconciles retained observations. A read never initiates a probe.
func (s *Server) discover(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CIDR   string `json:"cidr"`
		Offset int    `json:"offset"`
	}
	if !decode(w, r, &in) {
		return
	}
	prefix, err := netip.ParsePrefix(in.CIDR)
	if err != nil || prefix.Addr().Is4In6() || in.Offset < 0 || in.Offset > 2048 {
		bad(w, "enter an IPv4 or IPv6 CIDR and valid page offset")
		return
	}
	prefix = prefix.Masked()
	t := getP(r).TenantID
	if !s.discoveryRate.allow(idStr(t)) {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "rate_limited", "inventory reconciliation budget reached")
		return
	}
	pol := s.policy(t)
	addresses := map[netip.Addr][]discoverySource{}
	truncated := false
	add := func(raw string, source discoverySource) {
		a, err := netip.ParseAddr(raw)
		if err != nil || a.Zone() != "" {
			return
		}
		a = a.Unmap()
		if !prefix.Contains(a) || pol.CheckManaged(net.IP(a.AsSlice())) != nil {
			return
		}
		prior, exists := addresses[a]
		if (!exists && len(addresses) >= 2048) || len(prior) >= 16 {
			truncated = true
			return
		}
		for _, prev := range prior {
			if prev.Kind == source.Kind && prev.ID == source.ID && prev.Index == source.Index {
				return
			}
		}
		addresses[a] = append(prior, source)
	}
	ctx := r.Context()
	// One indexed latest-row lookup per ICMP target. A failed latest observation
	// does not provide evidence of a responding destination.
	rows, err := s.Store.DB.QueryContext(ctx, `SELECT m.id,m.name,m.target,s.ts FROM monitors m
 JOIN samples s ON s.rowid=(SELECT x.rowid FROM samples x WHERE x.monitor_id=m.id ORDER BY x.ts DESC,x.rowid DESC LIMIT 1)
 WHERE m.tenant_id=? AND m.kind='icmp' AND s.ok=1 ORDER BY m.id`, t)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	for rows.Next() {
		source := discoverySource{Kind: "icmp"}
		var ip string
		if err = rows.Scan(&source.ID, &source.Name, &ip, &source.At); err != nil {
			break
		}
		add(ip, source)
	}
	readErr := rows.Err()
	rows.Close()
	if err != nil {
		storeErr(w, s, err)
		return
	}
	if readErr != nil {
		storeErr(w, s, readErr)
		return
	}
	rows, err = s.Store.DB.QueryContext(ctx, `SELECT id,name,address,measured_ms,json_extract(snapshot,'$.interfaces') FROM snmp_devices WHERE tenant_id=? AND measured_ms>0 ORDER BY id`, t)
	if err != nil {
		storeErr(w, s, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		source := discoverySource{Kind: "snmp"}
		var ip string
		var raw sql.NullString
		if err := rows.Scan(&source.ID, &source.Name, &ip, &source.At, &raw); err != nil {
			storeErr(w, s, err)
			return
		}
		if pol.CheckManaged(net.ParseIP(ip)) != nil {
			continue
		}
		add(ip, source)
		if raw.Valid {
			var ports []snmp.Interface
			if err := json.Unmarshal([]byte(raw.String), &ports); err != nil {
				storeErr(w, s, err)
				return
			}
			for _, p := range ports {
				for _, addr := range p.Addresses {
					add(addr, discoverySource{"ip_mib", source.ID, source.Name, p.Index, p.At})
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		storeErr(w, s, err)
		return
	}
	keys := make([]netip.Addr, 0, len(addresses))
	for a := range addresses {
		keys = append(keys, a)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
	items := []discoveredIP{}
	for _, a := range keys[min(in.Offset, len(keys)):min(in.Offset+50, len(keys))] {
		items = append(items, discoveredIP{a.String(), addresses[a]})
	}
	s.audit(r, "inventory.discover", prefix.String(), "success")
	writeJSON(w, 200, map[string]any{"cidr": prefix.String(), "at_ms": time.Now().UnixMilli(), "total": len(keys), "truncated": truncated, "items": items})
}
