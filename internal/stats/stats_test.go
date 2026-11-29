package stats

import (
	"math"
	"testing"
	"time"
)

func rtt(ms float64) Sample { return Sample{RTT: time.Duration(ms * float64(time.Millisecond))} }

func TestSummarizeEmpty(t *testing.T) {
	s := Summarize(nil)
	if s.Sent != 0 || s.AvgMs != nil || s.LossPct != 0 {
		t.Fatalf("empty summary should have no values: %+v", s)
	}
}

func TestSummarizeAllLost(t *testing.T) {
	s := Summarize([]Sample{{Lost: true}, {Lost: true}})
	if s.LossPct != 100 || s.AvgMs != nil || s.MinMs != nil || s.JitterMs != nil {
		t.Fatalf("all lost must report 100%% loss and nil latency: %+v", s)
	}
}

func TestSummarizeValues(t *testing.T) {
	s := Summarize([]Sample{rtt(10), rtt(20), {Lost: true}, rtt(30), rtt(40)})
	if s.Sent != 5 || s.Received != 4 || s.LossPct != 20 {
		t.Fatalf("counts wrong: %+v", s)
	}
	check := func(name string, got *float64, want float64) {
		t.Helper()
		if got == nil || math.Abs(*got-want) > 0.001 {
			t.Fatalf("%s = %v, want %v", name, got, want)
		}
	}
	check("min", s.MinMs, 10)
	check("max", s.MaxMs, 40)
	check("avg", s.AvgMs, 25)
	check("stddev", s.StdDevMs, math.Sqrt(125))
	check("jitter", s.JitterMs, 10)
	check("p50", s.P50Ms, 20)
	check("p95", s.P95Ms, 40)
	check("last", s.LastMs, 40)
}

func TestPercentileNearestRank(t *testing.T) {
	v := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	cases := map[float64]float64{0: 1, 10: 1, 50: 5, 90: 9, 95: 10, 100: 10}
	for p, want := range cases {
		if got := Percentile(v, p); got != want {
			t.Errorf("p%v = %v, want %v", p, got, want)
		}
	}
	if !math.IsNaN(Percentile(nil, 50)) {
		t.Fatal("empty percentile should be NaN")
	}
}

func TestRing(t *testing.T) {
	r := NewRing(3)
	for i := 1; i <= 5; i++ {
		r.Add(rtt(float64(i)))
	}
	got := r.Samples()
	if r.Len() != 3 || len(got) != 3 || ms(got[0].RTT) != 3 || ms(got[2].RTT) != 5 {
		t.Fatalf("ring order wrong: %+v", got)
	}
	r2 := NewRing(4)
	r2.Add(rtt(1))
	if r2.Len() != 1 || len(r2.Samples()) != 1 {
		t.Fatal("partial ring wrong")
	}
}
