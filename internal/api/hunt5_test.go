package api

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A monitor older than the raw retention period gets its SLA from 5-minute rollups. Rollups lag the clock by up
// to a few minutes (only complete buckets are built, once a minute), so the checks of those last minutes are
// stored raw but not rolled up yet. They must still count: a monitor that never failed must not read below
// 99.99% on the default 30-day SLA report.
func TestSLAFromRollupsCountsChecksNotRolledUpYet(t *testing.T) {
	e := newEnv(t)
	c := e.setup()
	code, mon, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "old uplink", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 10, "enabled": false})
	must(t, code, 201, mon)
	id := int64(mon["id"].(float64))
	ctx := context.Background()
	now := time.Now().UnixMilli()
	start := now - 10*24*3600_000
	if _, err := e.st.DB.Exec("UPDATE monitors SET created_at=? WHERE id=?", start, id); err != nil {
		t.Fatal(err)
	}
	var rows []store.SampleRow
	for ts := start; ts < now; ts += 10_000 {
		rtt := int64(1000)
		rows = append(rows, store.SampleRow{TenantID: 1, MonitorID: id, TS: ts, OK: true, RTTus: &rtt})
	}
	if _, err := e.st.InsertSamples(ctx, rows); err != nil {
		t.Fatal(err)
	}
	// The last rollup run was a minute ago; retention has removed raw samples older than seven days.
	if _, err := e.st.BuildRollups(ctx, start, now-60_000); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Retention(ctx, now-7*24*3600_000, 0); err != nil {
		t.Fatal(err)
	}
	_, b, _ := c.do("GET", "/api/v1/monitors/"+strconv.FormatInt(id, 10)+"/sla?from="+strconv.FormatInt(start, 10)+"&to="+strconv.FormatInt(now, 10), nil)
	if a, _ := b["availability_pct"].(float64); a < 99.99 {
		t.Fatalf("a monitor that never failed reads %v%% available: %v", a, b)
	}
}
