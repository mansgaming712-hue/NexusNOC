package snmp

import (
	"context"
	"time"
)

// A rate contributes to the hour in which its second counter was observed.
// Counts keep a missing direction distinct from a measured zero.
const addHourly = `INSERT INTO snmp_hourly(tenant_id,device_id,if_index,bucket_ms,name,description,samples,in_count,out_count,in_sum,out_sum,in_peak,out_peak)
VALUES(?,?,?,?,?,?,1,?7 IS NOT NULL,?8 IS NOT NULL,coalesce(?7,0),coalesce(?8,0),?7,?8)
ON CONFLICT(tenant_id,device_id,if_index,bucket_ms,name,description) DO UPDATE SET
samples=samples+1,in_count=in_count+excluded.in_count,out_count=out_count+excluded.out_count,
in_sum=in_sum+excluded.in_sum,out_sum=out_sum+excluded.out_sum,
in_peak=coalesce(max(in_peak,excluded.in_peak),in_peak,excluded.in_peak),
out_peak=coalesce(max(out_peak,excluded.out_peak),out_peak,excluded.out_peak)`

type Hour struct {
	Bucket      int64    `json:"bucket_ms"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Samples     int      `json:"samples"`
	InCount     int      `json:"in_count"`
	OutCount    int      `json:"out_count"`
	InAvg       *float64 `json:"in_mean_bps"`
	OutAvg      *float64 `json:"out_mean_bps"`
	InPeak      *float64 `json:"in_peak_bps"`
	OutPeak     *float64 `json:"out_peak_bps"`
}

func (s *Service) Hours(ctx context.Context, t, id, index, end int64) ([]Hour, error) {
	var exists int
	if err := s.DB.QueryRowContext(ctx, "SELECT 1 FROM snmp_devices WHERE tenant_id=? AND id=?", t, id).Scan(&exists); err != nil {
		return nil, missing(err)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT bucket_ms,name,description,samples,in_count,out_count,in_sum/nullif(in_count,0),out_sum/nullif(out_count,0),in_peak,out_peak
 FROM snmp_hourly WHERE tenant_id=? AND device_id=? AND if_index=? AND bucket_ms>=? AND bucket_ms<? ORDER BY bucket_ms DESC,name,description LIMIT 501`, t, id, index, end-24*time.Hour.Milliseconds(), end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Hour{}
	for rows.Next() {
		var h Hour
		if err := rows.Scan(&h.Bucket, &h.Name, &h.Description, &h.Samples, &h.InCount, &h.OutCount, &h.InAvg, &h.OutAvg, &h.InPeak, &h.OutPeak); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	// A single ifIndex changing identity this often is unreliable for aggregation.
	if len(out) > 500 {
		return nil, ErrLimit
	}
	return out, rows.Err()
}
