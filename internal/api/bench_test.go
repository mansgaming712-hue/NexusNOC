package api

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// benchEnv makes a tenant with n monitors and 24 h of one-minute samples each.
func benchEnv(b *testing.B, n int) (*client, []int64) {
	e := newEnv(b)
	// Measure handler cost, not the per-IP API rate limit (1200/min), which
	// a benchmark from one address would hit on purpose.
	e.api.apiRate = newLimiter(1<<30, time.Millisecond)
	c := e.setup()
	var tenantID int64
	ids := make([]int64, 0, n)
	for i := 0; i < n; i++ {
		code, m, _ := c.do("POST", "/api/v1/monitors", map[string]any{"name": "bench " + strconv.Itoa(i), "kind": "tcp", "target": "192.0.2." + strconv.Itoa(1+i%250), "port": 443, "interval_s": 60, "timeout_ms": 1000})
		must(b, code, 201, m)
		tenantID = int64(m["tenant_id"].(float64))
		ids = append(ids, int64(m["id"].(float64)))
	}
	now := time.Now().UnixMilli()
	for _, id := range ids {
		rows := make([]store.SampleRow, 0, 1440)
		for k := 0; k < 1440; k++ {
			rtt := int64(1000 + k%500)
			rows = append(rows, store.SampleRow{TenantID: tenantID, MonitorID: id, TS: now - int64(k)*60000, OK: k%97 != 0, RTTus: &rtt})
		}
		if _, err := e.st.InsertSamples(context.Background(), rows); err != nil {
			b.Fatal(err)
		}
	}
	return c, ids
}

func BenchmarkOverview50Monitors(b *testing.B) {
	c, _ := benchEnv(b, 50)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code, _, _ := c.do("GET", "/api/v1/overview", nil); code != 200 {
			b.Fatal(code)
		}
	}
}

func BenchmarkSamples24h(b *testing.B) {
	c, ids := benchEnv(b, 1)
	from := strconv.FormatInt(time.Now().Add(-24*time.Hour).UnixMilli(), 10)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code, _, _ := c.do("GET", "/api/v1/monitors/"+strconv.FormatInt(ids[0], 10)+"/samples?from="+from, nil); code != 200 {
			b.Fatal(code)
		}
	}
}

func BenchmarkSLA30d(b *testing.B) {
	c, ids := benchEnv(b, 1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if code, _, _ := c.do("GET", "/api/v1/monitors/"+strconv.FormatInt(ids[0], 10)+"/sla", nil); code != 200 {
			b.Fatal(code)
		}
	}
}
