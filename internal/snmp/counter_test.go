package snmp

import (
	"math"
	"testing"
)

func ptr[T any](v T) *T { return &v }
func TestCounterContinuity(t *testing.T) {
	baseline := func(at int64, ticks uint32, n uint64) Interface {
		return Interface{Index: 2, Name: "eth0", Description: "uplink", Speed: ptr(uint64(100000000)), Discontinuity: ptr(uint32(0)), At: at, Uptime: ptr(ticks), In: &Counter{n, 64}, Out: &Counter{n, 64}}
	}
	tests := []struct {
		name   string
		change func(*Interface, *Interface)
		want   float64
	}{
		{"steady", func(a, b *Interface) {}, 800},
		{"zero measured", func(a, b *Interface) { b.In.Value = a.In.Value }, 0},
		{"actual delayed interval", func(a, b *Interface) { b.At += 10000; *b.Uptime += 1000 }, 400},
		{"counter32 wrap", func(a, b *Interface) { a.In = &Counter{math.MaxUint32 - 499, 32}; b.In = &Counter{500, 32} }, 800},
		{"counter64 wrap", func(a, b *Interface) { a.In.Value = math.MaxUint64 - 499; b.In.Value = 500 }, 800},
		{"ambiguous additional wrap", func(a, b *Interface) { *a.Speed = 10000000000; *b.Speed = *a.Speed; a.In.Width = 32; b.In.Width = 32 }, -1},
		{"reboot", func(a, b *Interface) { *b.Uptime = 5 }, -1},
		{"reboot between delayed polls", func(a, b *Interface) { b.At += 3600000 }, -1},
		{"discontinuity", func(a, b *Interface) { *b.Discontinuity = 120 }, -1},
		{"missing marker", func(a, b *Interface) { a.Discontinuity = nil }, -1},
		{"missing value", func(a, b *Interface) { a.In = nil }, -1},
		{"index changed", func(a, b *Interface) { b.Index++ }, -1},
		{"new name at same index", func(a, b *Interface) { b.Name = "lan1" }, -1},
		{"speed changed", func(a, b *Interface) { *b.Speed = 1000000000 }, -1},
		{"counter width changed", func(a, b *Interface) { a.In.Width = 32 }, -1},
		{"unknown speed", func(a, b *Interface) { b.Speed = nil }, -1},
		{"impossible reset", func(a, b *Interface) { b.In.Value = 5 }, -1},
		{"timestamp reversed", func(a, b *Interface) { b.At = 0 }, -1},
		{"precision above 2^53", func(a, b *Interface) { a.In.Value = 1 << 61; b.In.Value = a.In.Value + 1000 }, 800},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := baseline(1000, 10000, 901), baseline(11000, 11000, 1901)
			tt.change(&a, &b)
			Rates(a, &b)
			if tt.want < 0 {
				if b.InBps != nil || b.InUtil != nil {
					t.Fatal("expected missing rate")
				}
				return
			}
			if b.InBps == nil || *b.InBps != tt.want || b.InUtil == nil {
				t.Fatalf("unexpected rate %v", b.InBps)
			}
		})
	}
}
