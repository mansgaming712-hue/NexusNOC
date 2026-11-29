package stats

import (
	"testing"
	"time"
)

func BenchmarkSummarize600(b *testing.B) {
	s := make([]Sample, 600)
	for i := range s {
		s[i] = Sample{At: time.Unix(int64(i), 0), RTT: time.Duration(1000+i%300) * time.Microsecond, Lost: i%50 == 0}
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Summarize(s)
	}
}
