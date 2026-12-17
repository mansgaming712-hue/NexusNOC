package flow

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const maxPacket = 65535

// Metrics counts what the collector did with each packet.
type Metrics struct {
	Received         atomic.Int64
	Unknown          atomic.Int64 // source not one tenant's enrolled, in-scope exporter
	RateLimited      atomic.Int64
	Unsupported      atomic.Int64 // not NetFlow v5/v9, IPFIX or sFlow v5
	Malformed        atomic.Int64
	NoTemplate       atomic.Int64 // data sets that arrived before their template
	TemplatesRefused atomic.Int64
	Records          atomic.Int64 // flow records counted
	Invalid          atomic.Int64 // records without addresses or counters
	Truncated        atomic.Int64 // records past the per-packet cap
	Overflow         atomic.Int64 // records past the open-window cap
	Rows             atomic.Int64 // bucket rows stored
	StoreErrors      atomic.Int64
	ListenerErrors   atomic.Int64
}

// Live is what the collector saw from one exporter since it started.
type Live struct {
	Protocol  Protocol `json:"protocol"`
	Packets   int64    `json:"packets"`
	Records   int64    `json:"records"`
	Dropped   int64    `json:"dropped"`
	LastMS    int64    `json:"last_packet_ms"`
	Templates int      `json:"templates"`
}

// Collector receives flow packets, attributes each to an enrolled exporter
// by its source address, and stores per-minute buckets.
type Collector struct {
	DB *sql.DB
	// Exporters lists the exporters that may send to this server.
	Exporters func(context.Context) ([]Exporter, error)
	Retention time.Duration // default 7 days
	TopN      int           // keys stored per tenant and minute; default 200
	Refresh   time.Duration // how often Exporters is reread; default 30s
	Rate      float64       // packets per second per exporter; default 5000
	Burst     float64       // default 10000
	Log       *slog.Logger
	Now       func() time.Time
	M         Metrics
	// Listening counts the running listeners.
	Listening atomic.Int32

	init    sync.Once
	dec     Decoder
	agg     Aggregator
	rmu     sync.Mutex // one Reload at a time, so an older read never replaces a newer one
	mu      sync.RWMutex
	dir     map[netip.Addr][]Exporter
	bmu     sync.Mutex
	buckets map[netip.Addr]*bucket
	lmu     sync.Mutex
	live    map[int64]*Live
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (c *Collector) setup() {
	c.init.Do(func() {
		if c.Retention <= 0 {
			c.Retention = 7 * 24 * time.Hour
		}
		if c.Refresh <= 0 {
			c.Refresh = 30 * time.Second
		}
		if c.Rate <= 0 {
			c.Rate = 5000
		}
		if c.Burst <= 0 {
			c.Burst = 10000
		}
		if c.Log == nil {
			c.Log = slog.New(slog.DiscardHandler)
		}
		if c.Now == nil {
			c.Now = time.Now
		}
		c.dec.Now = c.Now
		c.agg.TopN = c.TopN
		c.dir = map[netip.Addr][]Exporter{}
		c.buckets = map[netip.Addr]*bucket{}
		c.live = map[int64]*Live{}
	})
}

// Run reads the listeners until ctx ends, then closes them and stores what
// was aggregated. With no listeners it only applies retention.
func (c *Collector) Run(ctx context.Context, conns []net.PacketConn) {
	c.setup()
	c.Reload(ctx)
	var readers sync.WaitGroup
	for _, conn := range conns {
		if conn == nil {
			continue
		}
		c.Listening.Add(1)
		readers.Add(1)
		go func() {
			defer readers.Done()
			defer c.Listening.Add(-1)
			c.read(ctx, conn)
		}()
	}
	go func() {
		<-ctx.Done()
		for _, conn := range conns {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	flush := time.NewTicker(5 * time.Second)
	defer flush.Stop()
	reload := time.NewTicker(c.Refresh)
	defer reload.Stop()
	prune := time.NewTicker(10 * time.Minute)
	defer prune.Stop()
	c.prune(ctx)
	for {
		select {
		case <-ctx.Done():
			readers.Wait()
			// A shutdown still stores the minute in progress, but never
			// waits on a stuck database for longer than the server's own
			// shutdown grace.
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			c.Flush(fctx, true)
			cancel()
			return
		case <-flush.C:
			c.Flush(ctx, false)
		case <-reload.C:
			c.Reload(ctx)
		case <-prune.C:
			c.prune(ctx)
		}
	}
}

func (c *Collector) read(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			c.M.ListenerErrors.Add(1)
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		c.Handle(addr.Unmap(), buf[:n])
	}
}

// Reload rebuilds the exporter directory and drops state of exporters that
// left it. On error the previous directory is kept.
func (c *Collector) Reload(ctx context.Context) {
	c.setup()
	if c.Exporters == nil {
		return
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	list, err := c.Exporters(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.Log.Warn("flows: reading enrolled exporters", "error", err)
		}
		return
	}
	dir := map[netip.Addr][]Exporter{}
	ids := map[int64]bool{}
	for _, e := range list {
		a, err := netip.ParseAddr(e.Address)
		if err != nil {
			continue
		}
		dir[a.Unmap()] = append(dir[a.Unmap()], e)
		ids[e.ID] = true
	}
	c.mu.Lock()
	c.dir = dir
	c.mu.Unlock()
	c.bmu.Lock()
	for a := range c.buckets {
		if _, ok := dir[a]; !ok {
			delete(c.buckets, a)
		}
	}
	c.bmu.Unlock()
	c.lmu.Lock()
	for id := range c.live {
		if !ids[id] {
			delete(c.live, id)
		}
	}
	c.lmu.Unlock()
	c.dec.Forget(func(id int64) bool { return ids[id] })
	c.dec.Sweep()
}

// lookup returns the one exporter enrolled at addr, or false when the
// address is unknown or enrolled by more than one tenant, since the sender
// then cannot be told apart.
func (c *Collector) lookup(addr netip.Addr) (Exporter, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	list := c.dir[addr]
	if len(list) != 1 {
		return Exporter{}, false
	}
	return list[0], true
}

func (c *Collector) allow(addr netip.Addr) bool {
	now := c.Now()
	c.bmu.Lock()
	defer c.bmu.Unlock()
	b := c.buckets[addr]
	if b == nil {
		b = &bucket{tokens: c.Burst, last: now}
		c.buckets[addr] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(c.Burst, b.tokens+el*c.Rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Handle checks, decodes and counts one packet from addr. It reports whether
// the packet was decoded without error.
func (c *Collector) Handle(addr netip.Addr, pkt []byte) bool {
	c.setup()
	c.M.Received.Add(1)
	e, ok := c.lookup(addr)
	if !ok {
		c.M.Unknown.Add(1)
		return false
	}
	if !c.allow(addr) {
		c.M.RateLimited.Add(1)
		c.note(e.ID, "", 0, 1)
		return false
	}
	var st Stats
	recs, proto, err := c.dec.Decode(e.ID, pkt, make([]Record, 0, 32), &st)
	switch {
	case errors.Is(err, ErrVersion):
		c.M.Unsupported.Add(1)
	case errors.Is(err, ErrPanic):
		c.M.Malformed.Add(1)
		c.Log.Warn("flows: decoder panic recovered", "exporter", e.ID, "protocol", proto, "error", err)
	case err != nil:
		c.M.Malformed.Add(1)
	}
	c.M.NoTemplate.Add(int64(st.NoTemplate))
	c.M.TemplatesRefused.Add(int64(st.TemplatesRefused))
	c.M.Invalid.Add(int64(st.Invalid))
	c.M.Truncated.Add(int64(st.Truncated))
	now := c.Now().UnixMilli()
	n := 0
	for _, r := range recs {
		rate := r.Rate
		// An operator-set rate replaces whatever the exporter reports.
		if e.SamplingRate > 0 {
			rate = uint32(e.SamplingRate)
		}
		if c.agg.Add(e.Tenant, e.ID, now, r, rate) {
			n++
		} else {
			c.M.Overflow.Add(1)
		}
	}
	c.M.Records.Add(int64(n))
	dropped := int64(0)
	if err != nil {
		dropped = 1
	}
	c.note(e.ID, proto, int64(n), dropped)
	return err == nil
}

func (c *Collector) note(id int64, p Protocol, records, dropped int64) {
	c.lmu.Lock()
	defer c.lmu.Unlock()
	l := c.live[id]
	if l == nil {
		l = &Live{}
		c.live[id] = l
	}
	l.Packets++
	l.Records += records
	l.Dropped += dropped
	if p != "" {
		l.Protocol = p
	}
	l.LastMS = c.Now().UnixMilli()
}

// Live returns what the collector saw from an exporter, or nil.
func (c *Collector) Live(id int64) *Live {
	c.setup()
	c.lmu.Lock()
	l := c.live[id]
	var out *Live
	if l != nil {
		cp := *l
		out = &cp
	}
	c.lmu.Unlock()
	if out != nil {
		out.Templates = c.dec.Templates(id)
	}
	return out
}

// Flush stores every closed minute, or every minute when all is set.
func (c *Collector) Flush(ctx context.Context, all bool) {
	c.setup()
	before := c.Now().UnixMilli()
	before -= before % MinuteMS
	if all {
		before = 1<<63 - 1
	}
	rows := c.agg.Flush(before)
	if len(rows) == 0 {
		return
	}
	if err := c.insert(ctx, rows); err != nil {
		c.M.StoreErrors.Add(1)
		c.Log.Warn("flows: storing buckets", "error", err, "dropped", len(rows))
	}
}

func (c *Collector) insert(ctx context.Context, rows []Row) error {
	tx, err := c.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// The exporter may have been removed since the directory was read, so a
	// row is written only while its exporter still exists in its tenant.
	st, err := tx.PrepareContext(ctx, `INSERT INTO flow_minutes(tenant_id,exporter_id,ts_ms,other,src,dst,proto,src_port,dst_port,in_if,out_if,bytes,packets,flows)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM flow_exporters WHERE tenant_id=? AND id=?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	type owner struct{ tenant, id int64 }
	seen := map[owner]bool{}
	n := int64(0)
	for _, r := range rows {
		other := 0
		if r.Other {
			other = 1
		}
		res, err := st.ExecContext(ctx, r.Tenant, r.Exporter, r.TS, other, r.Src, r.Dst, r.Proto, r.SrcPort, r.DstPort, r.In, r.Out,
			r.Bytes, r.Packets, r.Flows, r.Tenant, r.Exporter)
		if err != nil {
			return err
		}
		k, _ := res.RowsAffected()
		n += k
		seen[owner{r.Tenant, r.Exporter}] = true
	}
	for o := range seen {
		last := int64(0)
		c.lmu.Lock()
		if l := c.live[o.id]; l != nil {
			last = l.LastMS
		}
		c.lmu.Unlock()
		if _, err := tx.ExecContext(ctx, `UPDATE flow_exporters SET last_seen_ms=max(last_seen_ms,?) WHERE tenant_id=? AND id=?`, last, o.tenant, o.id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	c.M.Rows.Add(n)
	return nil
}

func (c *Collector) prune(ctx context.Context) {
	if c.DB == nil {
		return
	}
	cut := c.Now().Add(-c.Retention).UnixMilli()
	// Deleting in chunks keeps each write transaction short.
	for range 1000 {
		res, err := c.DB.ExecContext(ctx, `DELETE FROM flow_minutes WHERE id IN (SELECT id FROM flow_minutes WHERE ts_ms<? LIMIT 5000)`, cut)
		if err != nil {
			if ctx.Err() == nil {
				c.Log.Warn("flows: retention", "error", err)
			}
			return
		}
		if n, _ := res.RowsAffected(); n < 5000 {
			return
		}
	}
}

// Prune applies retention now.
func (c *Collector) Prune(ctx context.Context) {
	c.setup()
	c.prune(ctx)
}
