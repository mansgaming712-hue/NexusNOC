package api

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/mansgaming712-hue/nexusnoc/internal/snmp"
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

type observedDevice struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Address   string          `json:"address"`
	State     string          `json:"poll_state"`
	Observed  int64           `json:"observed_ms"`
	Neighbors []snmp.Neighbor `json:"neighbors"`
}

func (s *Server) topology(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.QueryContext(r.Context(), `SELECT id,name,address,state,measured_ms,json_extract(snapshot,'$.lldp_neighbors') FROM snmp_devices WHERE tenant_id=? ORDER BY id LIMIT ? OFFSET ?`, getP(r).TenantID, queryInt(r, "limit", 20, 1, 32), queryInt(r, "offset", 0, 0, 2048))
	if err != nil {
		storeErr(w, s, err)
		return
	}
	defer rows.Close()
	devices := []observedDevice{}
	for rows.Next() {
		var d observedDevice
		var raw sql.NullString
		if err := rows.Scan(&d.ID, &d.Name, &d.Address, &d.State, &d.Observed, &raw); err != nil {
			storeErr(w, s, err)
			return
		}
		if raw.Valid {
			if err := json.Unmarshal([]byte(raw.String), &d.Neighbors); err != nil {
				storeErr(w, s, err)
				return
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
