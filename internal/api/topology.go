package api

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/mansgaming712-hue/noctower/internal/snmp"
)

type inventoryItem struct {
	Kind   string `json:"kind"`
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Target string `json:"target"`
}

func (s *Server) inventory(w http.ResponseWriter, r *http.Request) {
	t := getP(r).TenantID
	rows, err := s.Store.DB.QueryContext(r.Context(), `
 SELECT 'monitor' AS kind,id,name,target FROM monitors WHERE tenant_id=?
 UNION ALL SELECT 'mtr',id,name,target FROM mtr_targets WHERE tenant_id=?
 UNION ALL SELECT 'snmp',id,name,address FROM snmp_devices WHERE tenant_id=?
 ORDER BY kind,id LIMIT ? OFFSET ?`, t, t, t, queryInt(r, "limit", 50, 1, 128), queryInt(r, "offset", 0, 0, 1<<30))
	if err != nil {
		storeErr(w, s, err)
		return
	}
	defer rows.Close()
	items := []inventoryItem{}
	for rows.Next() {
		var item inventoryItem
		if err := rows.Scan(&item.Kind, &item.ID, &item.Name, &item.Target); err != nil {
			storeErr(w, s, err)
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, items)
}

type mappedLLDP struct {
	snmp.Neighbor
	Interface string   `json:"interface,omitempty"`
	Oper      *uint32  `json:"oper_status,omitempty"`
	In        *float64 `json:"in_pct"`
	Out       *float64 `json:"out_pct"`
	IfIndex   *int     `json:"if_index,omitempty"`
}
type mappedCDP struct {
	snmp.CDPNeighbor
	Interface string   `json:"interface,omitempty"`
	Oper      *uint32  `json:"oper_status,omitempty"`
	In        *float64 `json:"in_pct"`
	Out       *float64 `json:"out_pct"`
}
type observedDevice struct {
	CDP       []mappedCDP  `json:"cdp_neighbors"`
	Incidents int          `json:"active_incidents"`
	ID        int64        `json:"id"`
	SiteID    *int64       `json:"site_id,omitempty"`
	SiteName  string       `json:"site_name,omitempty"`
	Name      string       `json:"name"`
	Address   string       `json:"address"`
	State     string       `json:"poll_state"`
	Observed  int64        `json:"observed_ms"`
	Neighbors []mappedLLDP `json:"neighbors"`
}

func (s *Server) topology(w http.ResponseWriter, r *http.Request) {
	search := r.URL.Query().Get("q")
	if len(search) > 128 {
		bad(w, "device filter exceeds 128 bytes")
		return
	}
	rows, err := s.Store.DB.QueryContext(r.Context(), `SELECT d.id,d.site_id,COALESCE(s.name,''),d.name,d.address,d.state,d.measured_ms,d.snapshot,
 (SELECT count(*) FROM incidents i WHERE i.tenant_id=d.tenant_id AND i.snmp_device_id=d.id AND i.status!='resolved')
 FROM snmp_devices d
 LEFT JOIN sites s ON s.id=d.site_id AND s.tenant_id=d.tenant_id
 WHERE d.tenant_id=? AND (instr(lower(d.name),lower(?))>0 OR instr(d.address,?)>0) ORDER BY d.id LIMIT ? OFFSET ?`, getP(r).TenantID, search, search, queryInt(r, "limit", 20, 1, 32), queryInt(r, "offset", 0, 0, 2048))
	if err != nil {
		storeErr(w, s, err)
		return
	}
	defer rows.Close()
	devices := []observedDevice{}
	for rows.Next() {
		var d observedDevice
		var siteID sql.NullInt64
		var raw sql.NullString
		if err := rows.Scan(&d.ID, &siteID, &d.SiteName, &d.Name, &d.Address, &d.State, &d.Observed, &raw, &d.Incidents); err != nil {
			storeErr(w, s, err)
			return
		}
		if siteID.Valid {
			v := siteID.Int64
			d.SiteID = &v
		}
		if raw.Valid {
			var snap snmp.Snapshot
			if err := json.Unmarshal([]byte(raw.String), &snap); err != nil {
				storeErr(w, s, err)
				return
			}
			ports := make(map[int]snmp.Interface, len(snap.Interfaces))
			for _, p := range snap.Interfaces {
				ports[p.Index] = p
			}
			for _, n := range snap.Neighbors {
				ml := mappedLLDP{Neighbor: n}
				if port, ok := ports[int(n.LocalPort)]; ok {
					idx := port.Index
					ml.Interface = port.Name
					ml.Oper = port.Oper
					ml.In = port.InUtil
					ml.Out = port.OutUtil
					ml.IfIndex = &idx
				}
				d.Neighbors = append(d.Neighbors, ml)
			}
			for _, n := range snap.CDP {
				port := ports[n.IfIndex]
				d.CDP = append(d.CDP, mappedCDP{n, port.Name, port.Oper, port.InUtil, port.OutUtil})
			}
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		storeErr(w, s, err)
		return
	}
	writeJSON(w, 200, devices)
}
