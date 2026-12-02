package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkInsertSamples measures batched sample writes, the scheduler's hot path.
func BenchmarkInsertSamples(b *testing.B) {
	for _, n := range []int{1, 100, 1000} {
		b.Run("batch"+itoa(n), func(b *testing.B) {
			ctx := context.Background()
			st, err := Open(ctx, filepath.Join(b.TempDir(), "b.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer st.Close()
			tn, err := st.CreateTenant(ctx, "bench", "bench")
			if err != nil {
				b.Fatal(err)
			}
			var mids []int64
			for k := 0; k < 50; k++ {
				m := &Monitor{TenantID: tn.ID, Name: "m" + itoa(k), Kind: "tcp", Target: "192.0.2.1", Port: 443, IntervalS: 60, TimeoutMS: 1000, Enabled: true}
				if err := st.CreateMonitor(ctx, m); err != nil {
					b.Fatal(err)
				}
				mids = append(mids, m.ID)
			}
			rows := make([]SampleRow, n)
			ts := time.Now().UnixMilli()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for k := range rows {
					rtt := int64(1500 + k)
					ts++
					rows[k] = SampleRow{TenantID: tn.ID, MonitorID: mids[k%50], TS: ts, OK: true, RTTus: &rtt}
				}
				if _, err := st.InsertSamples(ctx, rows); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(n*b.N)/b.Elapsed().Seconds(), "samples/s")
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}
