// Package stats computes latency statistics from raw probe samples.
//
// Every number here is derived from measured samples only. A sample that was
// lost has no RTT; it counts toward loss and is excluded from latency math.
package stats

import (
	"math"
	"sort"
	"time"
)

// Sample is one probe attempt.
type Sample struct {
	At   time.Time     `json:"at"`
	RTT  time.Duration `json:"rtt_ns"`
	Lost bool          `json:"lost"`
}

// Summary describes a window of samples. Latency fields are in milliseconds and
// are nil when there were no successful samples (never zero-filled).
type Summary struct {
	Sent     int      `json:"sent"`
	Received int      `json:"received"`
	LossPct  float64  `json:"loss_pct"`
	MinMs    *float64 `json:"min_ms"`
	AvgMs    *float64 `json:"avg_ms"`
	MaxMs    *float64 `json:"max_ms"`
	StdDevMs *float64 `json:"stddev_ms"`
	JitterMs *float64 `json:"jitter_ms"`
	P50Ms    *float64 `json:"p50_ms"`
	P95Ms    *float64 `json:"p95_ms"`
	P99Ms    *float64 `json:"p99_ms"`
	LastMs   *float64 `json:"last_ms"`
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func ptr(f float64) *float64 {
	r := math.Round(f*1000) / 1000
	return &r
}

// Summarize computes loss, min/avg/max, population standard deviation, jitter
// and nearest-rank percentiles. Samples must be in send order for jitter.
//
// Jitter is the mean absolute difference between consecutive successful RTTs
// (the same idea as the RFC 3550 interarrival jitter, without its smoothing).
func Summarize(samples []Sample) Summary {
	s := Summary{Sent: len(samples)}
	if len(samples) == 0 {
		return s
	}
	rtts := make([]float64, 0, len(samples))
	var last *float64
	for _, x := range samples {
		if x.Lost {
			continue
		}
		v := ms(x.RTT)
		rtts = append(rtts, v)
		last = ptr(v)
	}
	s.Received = len(rtts)
	s.LossPct = math.Round(float64(s.Sent-s.Received)/float64(s.Sent)*100*100) / 100
	if len(rtts) == 0 {
		return s
	}
	s.LastMs = last

	var sum float64
	mn, mx := rtts[0], rtts[0]
	for _, v := range rtts {
		sum += v
		mn = math.Min(mn, v)
		mx = math.Max(mx, v)
	}
	avg := sum / float64(len(rtts))
	var sq float64
	for _, v := range rtts {
		sq += (v - avg) * (v - avg)
	}
	s.MinMs, s.AvgMs, s.MaxMs = ptr(mn), ptr(avg), ptr(mx)
	s.StdDevMs = ptr(math.Sqrt(sq / float64(len(rtts))))

	if len(rtts) >= 2 {
		var j float64
		for i := 1; i < len(rtts); i++ {
			j += math.Abs(rtts[i] - rtts[i-1])
		}
		s.JitterMs = ptr(j / float64(len(rtts)-1))
	}

	sorted := append([]float64(nil), rtts...)
	sort.Float64s(sorted)
	s.P50Ms = ptr(Percentile(sorted, 50))
	s.P95Ms = ptr(Percentile(sorted, 95))
	s.P99Ms = ptr(Percentile(sorted, 99))
	return s
}

// Percentile returns the nearest-rank percentile of an ascending slice.
func Percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

// Ring is a fixed-size buffer of the most recent samples. Not safe for
// concurrent use; callers hold their own lock.
type Ring struct {
	buf  []Sample
	next int
	full bool
}

// NewRing makes a ring holding up to n samples (n >= 1).
func NewRing(n int) *Ring {
	if n < 1 {
		n = 1
	}
	return &Ring{buf: make([]Sample, n)}
}

// Add appends a sample, overwriting the oldest when full.
func (r *Ring) Add(s Sample) {
	r.buf[r.next] = s
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
}

// Len is the number of stored samples.
func (r *Ring) Len() int {
	if r.full {
		return len(r.buf)
	}
	return r.next
}

// Samples returns stored samples oldest first.
func (r *Ring) Samples() []Sample {
	if !r.full {
		return append([]Sample(nil), r.buf[:r.next]...)
	}
	out := make([]Sample, 0, len(r.buf))
	out = append(out, r.buf[r.next:]...)
	return append(out, r.buf[:r.next]...)
}
