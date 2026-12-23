// Package forecast estimates when measured utilization metrics (interface
// bandwidth, CPU, memory, disk) will reach capacity thresholds using plain
// statistical linear regression with optional weekly seasonality.
//
// No AI/ML models are used, and missing periods are never fabricated or filled
// with zeros. When history is too short, sparse, or has too few samples,
// Compute honestly returns StatusInsufficient ("not enough data").
package forecast

import (
	"fmt"
	"math"
	"sort"
	"time"
)

const (
	// MinSamples is the minimum number of measured points required to fit a trend.
	MinSamples = 12
	// MinSpanHours is the minimum elapsed time between first and last sample.
	MinSpanHours = 24.0
	// MinCoverage is the minimum fraction of hourly buckets populated over the span.
	MinCoverage = 0.15
	// MaxHorizonDays caps reported crossing predictions at 10 years.
	MaxHorizonDays = 3650

	StatusOK           = "ok"
	StatusInsufficient = "insufficient_data"
)

// Point is one real measured utilization percentage at AtMS.
type Point struct {
	AtMS int64   `json:"at_ms"`
	Pct  float64 `json:"pct"`
}

// Result is the statistical capacity forecast for one resource series.
type Result struct {
	Status       string   `json:"status"` // ok, insufficient_data
	Samples      int      `json:"samples"`
	SpanHours    float64  `json:"span_hours"`
	CoveragePct  float64  `json:"coverage_pct"`
	LastPct      *float64 `json:"last_pct"`
	SlopePerDay  *float64 `json:"slope_per_day"`
	Intercept    float64  `json:"-"`
	LastT        float64  `json:"-"`
	SeasonalPeak float64  `json:"seasonal_peak_pct"`
	SeasonalAmp  float64  `json:"seasonal_amp_pct"`
	Seasonality  string   `json:"seasonality"` // "weekly" or "none"
	R2           *float64 `json:"r2"`
	DaysTo80     *int     `json:"days_to_80"`
	DaysTo100    *int     `json:"days_to_100"`
	Summary      string   `json:"summary"`
}

// DaysToThreshold estimates how many whole days until the projected peak trend
// reaches thresholdPct. Returns nil for insufficient data, flat/decreasing
// trends, or horizons beyond MaxHorizonDays. Returns 0 if already at/above thresholdPct.
func (r Result) DaysToThreshold(thresholdPct float64) *int {
	if r.Status != StatusOK || r.LastPct == nil || r.SlopePerDay == nil {
		return nil
	}
	cur := r.Intercept + (*r.SlopePerDay)*r.LastT + r.SeasonalPeak
	if *r.LastPct >= thresholdPct || cur >= thresholdPct {
		z := 0
		return &z
	}
	if *r.SlopePerDay <= 0.001 {
		return nil
	}
	d := int(math.Ceil((thresholdPct - cur) / (*r.SlopePerDay)))
	if d < 0 {
		d = 0
	}
	if d > MaxHorizonDays {
		return nil
	}
	return &d
}

// Compute fits a linear trend with optional weekly seasonality over real measured points.
func Compute(points []Point) Result {
	if len(points) == 0 {
		return Result{Status: StatusInsufficient, Seasonality: "none", Summary: "not enough data"}
	}
	pts := make([]Point, 0, len(points))
	for _, p := range points {
		if !math.IsNaN(p.Pct) && !math.IsInf(p.Pct, 0) {
			pts = append(pts, p)
		}
	}
	if len(pts) == 0 {
		return Result{Status: StatusInsufficient, Seasonality: "none", Summary: "not enough data"}
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].AtMS < pts[j].AtMS })

	t0 := pts[0].AtMS
	tLast := pts[len(pts)-1].AtMS
	spanHours := float64(tLast-t0) / 3_600_000.0
	lastPct := pts[len(pts)-1].Pct

	// Measure hourly bucket coverage across the observed span (never fill gaps).
	buckets := make(map[int64]struct{}, len(pts))
	for _, p := range pts {
		buckets[p.AtMS/3_600_000] = struct{}{}
	}
	expectedBuckets := math.Max(1, math.Floor(spanHours)+1)
	coverage := math.Min(1.0, float64(len(buckets))/expectedBuckets)

	res := Result{
		Samples:     len(pts),
		SpanHours:   round2(spanHours),
		CoveragePct: round2(coverage * 100),
		LastPct:     &lastPct,
		Seasonality: "none",
	}
	if len(pts) < MinSamples || spanHours < MinSpanHours || coverage < MinCoverage {
		res.Status = StatusInsufficient
		res.Summary = "not enough data"
		return res
	}

	ts := make([]float64, len(pts))
	ys := make([]float64, len(pts))
	dows := make([]int, len(pts))
	dowSeen := [7]bool{}
	for i, p := range pts {
		ts[i] = float64(p.AtMS-t0) / 86_400_000.0
		ys[i] = p.Pct
		d := int(time.UnixMilli(p.AtMS).UTC().Weekday())
		dows[i] = d
		dowSeen[d] = true
	}

	a, b := ols(ts, ys)
	seasonal := [7]float64{}
	distinctDOW := 0
	for _, ok := range dowSeen {
		if ok {
			distinctDOW++
		}
	}
	if spanHours >= 7*24 && distinctDOW >= 4 {
		// Iteratively estimate additive trend + weekday seasonality (backfitting)
		// so weekday offsets near window boundaries do not bias the linear slope.
		adj := make([]float64, len(pts))
		var sMin, sMax float64
		hasSeason := false
		for iter := 0; iter < 20; iter++ {
			var sum [7]float64
			var cnt [7]int
			for i := range pts {
				sum[dows[i]] += ys[i] - (a + b*ts[i])
				cnt[dows[i]]++
			}
			var meanRes float64
			var used int
			for d := 0; d < 7; d++ {
				if cnt[d] > 0 {
					meanRes += sum[d] / float64(cnt[d])
					used++
				}
			}
			if used == 0 {
				break
			}
			hasSeason = true
			meanRes /= float64(used)
			var next [7]float64
			maxDelta := 0.0
			for d := 0; d < 7; d++ {
				if cnt[d] > 0 {
					next[d] = sum[d]/float64(cnt[d]) - meanRes
					if diff := math.Abs(next[d] - seasonal[d]); diff > maxDelta {
						maxDelta = diff
					}
					seasonal[d] = next[d]
				}
			}
			for i := range pts {
				adj[i] = ys[i] - seasonal[dows[i]]
			}
			a, b = ols(ts, adj)
			if maxDelta < 1e-6 {
				break
			}
		}
		if hasSeason {
			first := true
			for d := 0; d < 7; d++ {
				if !dowSeen[d] {
					continue
				}
				if first || seasonal[d] < sMin {
					sMin = seasonal[d]
				}
				if first || seasonal[d] > sMax {
					sMax = seasonal[d]
				}
				first = false
			}
			res.SeasonalPeak = round2(sMax)
			res.SeasonalAmp = round2(sMax - sMin)
			res.Seasonality = "weekly"
		}
	}

	// Goodness of fit (R^2) against the fitted model (including weekday offset when active).
	var yMean, ssTot, ssRes float64
	for _, y := range ys {
		yMean += y
	}
	yMean /= float64(len(ys))
	for i := range pts {
		pred := a + b*ts[i]
		if res.Seasonality == "weekly" {
			pred += seasonal[dows[i]]
		}
		ssTot += (ys[i] - yMean) * (ys[i] - yMean)
		ssRes += (ys[i] - pred) * (ys[i] - pred)
	}
	r2 := 1.0
	if ssTot > 1e-9 {
		r2 = math.Max(0, math.Min(1, 1.0-ssRes/ssTot))
	}

	slope := b
	res.Status = StatusOK
	res.Intercept = a
	res.LastT = ts[len(ts)-1]
	res.SlopePerDay = &slope
	res.R2 = &r2
	res.DaysTo80 = res.DaysToThreshold(80.0)
	res.DaysTo100 = res.DaysToThreshold(100.0)
	res.Summary = formatSummary(res)
	return res
}

func formatSummary(r Result) string {
	if r.Status != StatusOK {
		return "not enough data"
	}
	if r.DaysTo100 != nil && *r.DaysTo100 == 0 {
		return "at or above 100%"
	}
	if r.DaysTo80 != nil && *r.DaysTo80 == 0 {
		if r.DaysTo100 != nil {
			return fmt.Sprintf("already >= 80%%; reaches 100%% in about %d days", *r.DaysTo100)
		}
		return "already >= 80%; stable or decreasing trend"
	}
	switch {
	case r.DaysTo80 != nil && r.DaysTo100 != nil:
		return fmt.Sprintf("reaches 80%% in about %d days, 100%% in about %d days", *r.DaysTo80, *r.DaysTo100)
	case r.DaysTo80 != nil:
		return fmt.Sprintf("reaches 80%% in about %d days", *r.DaysTo80)
	case r.DaysTo100 != nil:
		return fmt.Sprintf("reaches 100%% in about %d days", *r.DaysTo100)
	default:
		return "stable or decreasing trend"
	}
}

func ols(xs, ys []float64) (intercept, slope float64) {
	n := float64(len(xs))
	if n == 0 {
		return 0, 0
	}
	var sx, sy float64
	for i := range xs {
		sx += xs[i]
		sy += ys[i]
	}
	mx, my := sx/n, sy/n
	var num, den float64
	for i := range xs {
		dx := xs[i] - mx
		num += dx * (ys[i] - my)
		den += dx * dx
	}
	if den <= 1e-12 {
		return my, 0
	}
	slope = num / den
	intercept = my - slope*mx
	return intercept, slope
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
