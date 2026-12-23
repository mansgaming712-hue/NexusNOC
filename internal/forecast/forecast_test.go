package forecast

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestLinearRampForecast(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var pts []Point
	// 5 days, hourly samples, starting at 50%, rising +2%/day -> ends at ~60%.
	for h := 0; h <= 5*24; h++ {
		days := float64(h) / 24.0
		pts = append(pts, Point{AtMS: base.Add(time.Duration(h) * time.Hour).UnixMilli(), Pct: 50 + 2*days})
	}
	r := Compute(pts)
	if r.Status != StatusOK || r.DaysTo80 == nil || r.DaysTo100 == nil {
		t.Fatalf("unexpected result: %+v", r)
	}
	if math.Abs(*r.SlopePerDay-2.0) > 0.01 {
		t.Fatalf("slope = %v, want 2.0", *r.SlopePerDay)
	}
	if *r.DaysTo80 != 10 {
		t.Fatalf("DaysTo80 = %d, want 10", *r.DaysTo80)
	}
	if *r.DaysTo100 != 20 {
		t.Fatalf("DaysTo100 = %d, want 20", *r.DaysTo100)
	}
	if !strings.Contains(r.Summary, "10 days") || !strings.Contains(r.Summary, "20 days") {
		t.Fatalf("unexpected summary: %q", r.Summary)
	}
}

func TestWeeklySeasonalityForecast(t *testing.T) {
	base := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC) // Monday
	var pts []Point
	// 14 days, hourly samples, +1%/day linear + (+4% weekdays, -10% weekends).
	for h := 0; h < 14*24; h++ {
		ts := base.Add(time.Duration(h) * time.Hour)
		days := float64(h) / 24.0
		offset := 4.0
		if ts.Weekday() == time.Saturday || ts.Weekday() == time.Sunday {
			offset = -10.0
		}
		pts = append(pts, Point{AtMS: ts.UnixMilli(), Pct: 40 + 1.0*days + offset})
	}
	r := Compute(pts)
	if r.Status != StatusOK || r.Seasonality != "weekly" {
		t.Fatalf("expected weekly seasonality, got %+v", r)
	}
	if math.Abs(*r.SlopePerDay-1.0) > 0.05 {
		t.Fatalf("slope = %v, want ~1.0", *r.SlopePerDay)
	}
	if r.SeasonalAmp < 10.0 {
		t.Fatalf("expected strong seasonal amplitude, got %.2f", r.SeasonalAmp)
	}
	if r.DaysTo80 == nil || r.DaysTo100 == nil {
		t.Fatalf("expected valid crossing days, got %+v", r)
	}
}

func TestInsufficientDataAndGaps(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	// Too few points.
	r := Compute([]Point{{AtMS: base.UnixMilli(), Pct: 40}, {AtMS: base.Add(48 * time.Hour).UnixMilli(), Pct: 50}})
	if r.Status != StatusInsufficient || r.Summary != "not enough data" {
		t.Fatalf("too few points: %+v", r)
	}

	// Too short span (< 24h).
	var short []Point
	for i := 0; i < 20; i++ {
		short = append(short, Point{AtMS: base.Add(time.Duration(i) * time.Minute).UnixMilli(), Pct: 40 + float64(i)})
	}
	if r := Compute(short); r.Status != StatusInsufficient {
		t.Fatalf("short span should be insufficient: %+v", r)
	}

	// Sparse (> 85% missing hourly buckets).
	var sparse []Point
	for d := 0; d < 20; d++ {
		sparse = append(sparse, Point{AtMS: base.Add(time.Duration(d*24) * time.Hour).UnixMilli(), Pct: 40 + float64(d)})
	}
	if r := Compute(sparse); r.Status != StatusInsufficient || r.Summary != "not enough data" {
		t.Fatalf("sparse series should be insufficient: %+v", r)
	}
}

func TestFlatAndAlreadyOverThreshold(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var flat, high []Point
	for h := 0; h <= 48; h++ {
		flat = append(flat, Point{AtMS: base.Add(time.Duration(h) * time.Hour).UnixMilli(), Pct: 30})
		high = append(high, Point{AtMS: base.Add(time.Duration(h) * time.Hour).UnixMilli(), Pct: 85 + float64(h)*0.1})
	}
	rf := Compute(flat)
	if rf.Status != StatusOK || rf.DaysTo80 != nil || rf.DaysTo100 != nil {
		t.Fatalf("flat series should have nil crossings: %+v", rf)
	}
	rh := Compute(high)
	if rh.Status != StatusOK || rh.DaysTo80 == nil || *rh.DaysTo80 != 0 || rh.DaysTo100 == nil {
		t.Fatalf("high series should have DaysTo80=0: %+v", rh)
	}
}
