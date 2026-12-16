package flow

import (
	"fmt"
	"testing"
)

func sumRows(rows []Row) (bytes, packets, flows int64) {
	for _, r := range rows {
		bytes += r.Bytes
		packets += r.Packets
		flows += r.Flows
	}
	return
}

func TestAggregateSamplingScale(t *testing.T) {
	a := &Aggregator{}
	r := Record{Src: ip("10.0.0.1"), Dst: ip("10.0.0.2"), Proto: 6, SrcPort: 1000, DstPort: 443, In: 1, Out: 2, Bytes: 1500, Packets: 2}
	a.Add(1, 7, 120_500, r, 100)
	a.Add(1, 7, 179_999, r, 0) // same minute, unsampled
	a.Add(1, 7, 180_000, r, 1) // next minute
	rows := a.Flush(180_000)
	if len(rows) != 1 {
		t.Fatalf("closed minutes: %+v", rows)
	}
	got := rows[0]
	if got.TS != 120_000 || got.Bytes != 1500*100+1500 || got.Packets != 2*100+2 || got.Flows != 2 || got.Other {
		t.Fatalf("%+v", got)
	}
	if got.Src != "10.0.0.1" || got.Dst != "10.0.0.2" || got.SrcPort != 1000 || got.DstPort != 443 || got.In != 1 || got.Out != 2 || got.Exporter != 7 || got.Tenant != 1 {
		t.Fatalf("key %+v", got)
	}
	if rows := a.Flush(1 << 62); len(rows) != 1 || rows[0].TS != 180_000 {
		t.Fatalf("second minute: %+v", rows)
	}
	if a.Pending() != 0 {
		t.Fatal("keys left after flush")
	}
}

func TestAggregateTopNKeepsTotals(t *testing.T) {
	a := &Aggregator{TopN: 2}
	var want int64
	for i := range 10 {
		r := Record{Src: ip(fmt.Sprintf("10.0.0.%d", i+1)), Dst: ip("192.0.2.1"), Proto: 17, Bytes: uint64(100 * (i + 1)), Packets: 1, In: uint32(i % 2)}
		a.Add(3, 9, 0, r, 1)
		want += int64(100 * (i + 1))
	}
	rows := a.Flush(MinuteMS)
	var top, other []Row
	for _, r := range rows {
		if r.Other {
			other = append(other, r)
		} else {
			top = append(top, r)
		}
	}
	if len(top) != 2 || top[0].Src != "10.0.0.10" || top[1].Src != "10.0.0.9" {
		t.Fatalf("top: %+v", top)
	}
	// The rest is kept per interface pair, without addresses.
	if len(other) != 2 {
		t.Fatalf("other: %+v", other)
	}
	for _, r := range other {
		if r.Src != "" || r.Dst != "" {
			t.Fatalf("other row has addresses: %+v", r)
		}
	}
	if b, _, f := sumRows(rows); b != want || f != 10 {
		t.Fatalf("totals %d/%d flows %d", b, want, f)
	}
}

func TestAggregateKeyCapsAndTenants(t *testing.T) {
	a := &Aggregator{MaxKeys: 3, MaxOther: 2}
	var want int64
	for i := range 20 {
		r := Record{Src: ip(fmt.Sprintf("10.0.1.%d", i+1)), Dst: ip("192.0.2.1"), Bytes: 10, Packets: 1, In: uint32(i), Out: 1}
		a.Add(1, 1, 0, r, 1)
		want += 10
	}
	// Another tenant with the same key is a separate window.
	a.Add(2, 2, 0, Record{Src: ip("10.0.1.1"), Dst: ip("192.0.2.1"), Bytes: 5, Packets: 1, In: 0, Out: 1}, 1)
	if keys, _ := a.Overflow(); keys != 17 {
		t.Fatalf("overflow %d", keys)
	}
	rows := a.Flush(MinuteMS)
	var t1 []Row
	others := 0
	for _, r := range rows {
		if r.Tenant == 1 {
			t1 = append(t1, r)
			if r.Other {
				others++
			}
		} else if r.Bytes != 5 || r.Exporter != 2 {
			t.Fatalf("tenant 2 row %+v", r)
		}
	}
	if b, _, _ := sumRows(t1); b != want {
		t.Fatalf("tenant 1 bytes %d, want %d", b, want)
	}
	// Two interface pairs plus the folded row of exporter 1.
	if others != 3 {
		t.Fatalf("other rows %d", others)
	}
}

func TestAggregateWindowCap(t *testing.T) {
	a := &Aggregator{MaxWindows: 2}
	r := Record{Src: ip("10.0.0.1"), Dst: ip("10.0.0.2"), Bytes: 1, Packets: 1}
	if !a.Add(1, 1, 0, r, 1) || !a.Add(2, 1, 0, r, 1) || a.Add(3, 1, 0, r, 1) {
		t.Fatal("window cap")
	}
	if _, w := a.Overflow(); w != 1 {
		t.Fatalf("dropped windows %d", w)
	}
}

func TestClamp(t *testing.T) {
	if clamp(^uint64(0)) != 1<<53 || clamp(5) != 5 {
		t.Fatal("clamp")
	}
}
