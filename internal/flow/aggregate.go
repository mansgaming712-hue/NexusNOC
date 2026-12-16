package flow

import (
	"net/netip"
	"slices"
	"sync"
)

// MinuteMS is the width of one aggregation bucket.
const MinuteMS = 60_000

// Key is what a flow bucket is grouped by.
type Key struct {
	Exporter         int64
	Src, Dst         netip.Addr
	Proto            uint8
	SrcPort, DstPort uint16
	In, Out          uint32
}

type ifKey struct {
	exporter int64
	in, out  uint32
}

// Counter is what a bucket adds up, after sampling is applied.
type Counter struct {
	Bytes, Packets, Flows uint64
}

func (c *Counter) add(o Counter) {
	c.Bytes = addSat(c.Bytes, o.Bytes)
	c.Packets = addSat(c.Packets, o.Packets)
	c.Flows = addSat(c.Flows, o.Flows)
}

// Row is one stored per-minute bucket. Other rows hold what was left after
// the top N keys of the minute, per exporter and interface pair, so that
// bandwidth totals stay exact while the number of rows stays bounded.
type Row struct {
	Tenant, Exporter int64
	TS               int64 // start of the minute, Unix ms
	Other            bool
	Src, Dst         string
	Proto            int
	SrcPort, DstPort int
	In, Out          int64
	Bytes, Packets   int64
	Flows            int64
}

type winKey struct {
	tenant int64
	minute int64
}

type window struct {
	keys  map[Key]*Counter
	other map[ifKey]*Counter
}

// Aggregator sums records into per-tenant, per-minute windows with a bounded
// number of distinct keys. It is safe for concurrent use.
type Aggregator struct {
	TopN        int // keys kept per tenant and minute; default 200
	MaxKeys     int // distinct keys held per tenant and minute; default 20000
	MaxKeysAll  int // distinct keys held across all windows; default 200000
	MaxOther    int // other rows per tenant and minute; default 256
	MaxWindows  int // open windows; default 4096
	init        sync.Once
	mu          sync.Mutex
	win         map[winKey]*window
	keys        int
	overflow    uint64
	droppedWins uint64
}

func (a *Aggregator) setup() {
	a.init.Do(func() {
		if a.TopN <= 0 {
			a.TopN = 200
		}
		if a.MaxKeys <= 0 {
			a.MaxKeys = 20000
		}
		if a.MaxKeysAll <= 0 {
			a.MaxKeysAll = 200000
		}
		if a.MaxOther <= 0 {
			a.MaxOther = 256
		}
		if a.MaxWindows <= 0 {
			a.MaxWindows = 4096
		}
		a.win = map[winKey]*window{}
	})
}

// Add counts one record for tenant and exporter in the minute holding tsMS,
// scaled by rate (0 or 1 for unsampled). It reports false when the record
// could not be held at all (too many open windows).
func (a *Aggregator) Add(tenant, exporter, tsMS int64, r Record, rate uint32) bool {
	a.setup()
	c := Counter{Bytes: Scale(r.Bytes, rate), Packets: Scale(r.Packets, rate), Flows: 1}
	k := Key{Exporter: exporter, Src: r.Src, Dst: r.Dst, Proto: r.Proto, SrcPort: r.SrcPort, DstPort: r.DstPort, In: r.In, Out: r.Out}
	wk := winKey{tenant, tsMS - tsMS%MinuteMS}
	a.mu.Lock()
	defer a.mu.Unlock()
	w := a.win[wk]
	if w == nil {
		if len(a.win) >= a.MaxWindows {
			a.droppedWins++
			return false
		}
		w = &window{keys: map[Key]*Counter{}, other: map[ifKey]*Counter{}}
		a.win[wk] = w
	}
	if cur := w.keys[k]; cur != nil {
		cur.add(c)
		return true
	}
	if len(w.keys) >= a.MaxKeys || a.keys >= a.MaxKeysAll {
		a.overflow++
		a.addOther(w, ifKey{exporter, r.In, r.Out}, c)
		return true
	}
	cc := c
	w.keys[k] = &cc
	a.keys++
	return true
}

func (a *Aggregator) addOther(w *window, k ifKey, c Counter) {
	if cur := w.other[k]; cur != nil {
		cur.add(c)
		return
	}
	if len(w.other) >= a.MaxOther {
		// Past the cap, interfaces of an exporter share one row.
		k.in, k.out = 0, 0
		if cur := w.other[k]; cur != nil {
			cur.add(c)
			return
		}
	}
	cc := c
	w.other[k] = &cc
}

// Overflow counts records that went straight to an other row because a key
// cap was reached, and records dropped for want of a window.
func (a *Aggregator) Overflow() (keys, windows uint64) {
	a.setup()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.overflow, a.droppedWins
}

// Pending counts keys held in open windows.
func (a *Aggregator) Pending() int {
	a.setup()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keys
}

// Flush removes every window that starts before beforeMS and returns its
// rows: the TopN keys by bytes, then other rows for the rest.
func (a *Aggregator) Flush(beforeMS int64) []Row {
	a.setup()
	a.mu.Lock()
	var done []winKey
	var wins []*window
	for k, w := range a.win {
		if k.minute < beforeMS {
			done = append(done, k)
			wins = append(wins, w)
			delete(a.win, k)
			a.keys -= len(w.keys)
		}
	}
	a.mu.Unlock()
	var rows []Row
	for i, k := range done {
		rows = append(rows, a.rows(k, wins[i])...)
	}
	return rows
}

func (a *Aggregator) rows(k winKey, w *window) []Row {
	type kv struct {
		k Key
		c *Counter
	}
	list := make([]kv, 0, len(w.keys))
	for key, c := range w.keys {
		list = append(list, kv{key, c})
	}
	// Largest first; ties broken by packets then key so the result is stable.
	slices.SortFunc(list, func(x, y kv) int {
		switch {
		case x.c.Bytes != y.c.Bytes:
			if x.c.Bytes > y.c.Bytes {
				return -1
			}
			return 1
		case x.c.Packets != y.c.Packets:
			if x.c.Packets > y.c.Packets {
				return -1
			}
			return 1
		}
		return compareKey(x.k, y.k)
	})
	out := make([]Row, 0, min(len(list), a.TopN)+len(w.other))
	for i, e := range list {
		if i >= a.TopN {
			a.addOther(w, ifKey{e.k.Exporter, e.k.In, e.k.Out}, *e.c)
			continue
		}
		out = append(out, Row{Tenant: k.tenant, Exporter: e.k.Exporter, TS: k.minute, Src: e.k.Src.String(), Dst: e.k.Dst.String(),
			Proto: int(e.k.Proto), SrcPort: int(e.k.SrcPort), DstPort: int(e.k.DstPort), In: int64(e.k.In), Out: int64(e.k.Out),
			Bytes: clamp(e.c.Bytes), Packets: clamp(e.c.Packets), Flows: clamp(e.c.Flows)})
	}
	for ik, c := range w.other {
		out = append(out, Row{Tenant: k.tenant, Exporter: ik.exporter, TS: k.minute, Other: true, In: int64(ik.in), Out: int64(ik.out),
			Bytes: clamp(c.Bytes), Packets: clamp(c.Packets), Flows: clamp(c.Flows)})
	}
	return out
}

func compareKey(x, y Key) int {
	if c := x.Src.Compare(y.Src); c != 0 {
		return c
	}
	if c := x.Dst.Compare(y.Dst); c != 0 {
		return c
	}
	for _, d := range [...]int64{x.Exporter - y.Exporter, int64(x.Proto) - int64(y.Proto), int64(x.SrcPort) - int64(y.SrcPort),
		int64(x.DstPort) - int64(y.DstPort), int64(x.In) - int64(y.In), int64(x.Out) - int64(y.Out)} {
		if d != 0 {
			if d < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}

// clamp stores a counter in SQLite's signed 64-bit integer. Values are
// capped at 2^53 so sums over many rows stay exact in a float64 total.
func clamp(v uint64) int64 {
	const max = 1 << 53
	return int64(min(v, max))
}
