// Package devlog receives syslog messages and SNMP traps over UDP from
// enrolled SNMP devices and keeps them per tenant.
//
// UDP has no handshake, so the only thing tying a packet to a tenant is its
// source address. A packet is kept only when that address belongs to exactly
// one tenant's enrolled SNMP device that is still inside the tenant's managed
// scope. Traps must also carry the device's stored v2c community. Everything
// else is counted and dropped.
package devlog

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/mansgaming712-hue/nexusnoc/internal/snmp"
)

const (
	KindSyslog = "syslog"
	KindTrap   = "trap"

	maxMessage  = 2048
	maxVarbinds = 32
	maxValue    = 256
	maxOID      = 128
	maxPacket   = 65535
)

// Varbind is one variable carried by a trap.
type Varbind struct {
	OID   string `json:"oid"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Event is one stored syslog message or trap.
type Event struct {
	ID         int64     `json:"id"`
	Device     int64     `json:"device_id"`
	DeviceName string    `json:"device_name"`
	TS         int64     `json:"ts_ms"`
	Kind       string    `json:"kind"`
	Severity   int       `json:"severity"`
	Facility   int       `json:"facility"`
	Source     string    `json:"source"`
	Message    string    `json:"message"`
	Detail     []Varbind `json:"detail"`
	tenant     int64
}

// Metrics counts what the receiver did with each packet.
type Metrics struct {
	Received      atomic.Int64
	Stored        atomic.Int64
	Unknown       atomic.Int64 // source not enrolled, out of scope, or enrolled in more than one tenant
	BadCommunity  atomic.Int64
	Unsupported   atomic.Int64 // SNMPv3 traps and informs
	Malformed     atomic.Int64
	RateLimited   atomic.Int64
	QueueFull     atomic.Int64
	StoreErrors   atomic.Int64
	ListenerError atomic.Int64
}

// Receiver listens for syslog and traps and stores them.
type Receiver struct {
	DB *sql.DB
	// Sources lists the enrolled devices that may send to this server.
	Sources   func(context.Context) ([]snmp.Source, error)
	Retention time.Duration
	TenantCap int           // newest events kept per tenant; default 100000
	Refresh   time.Duration // how often Sources is reread; default 30s
	Rate      float64       // packets per second per source; default 100
	Burst     float64       // default 200
	Log       *slog.Logger
	Now       func() time.Time
	M         Metrics

	// Syslog and Trap say whether each listener is running.
	Syslog, Trap atomic.Bool

	init    sync.Once
	mu      sync.RWMutex
	dir     map[netip.Addr][]snmp.Source
	bmu     sync.Mutex
	buckets map[netip.Addr]*bucket
	q       chan Event
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (r *Receiver) setup() {
	r.init.Do(func() {
		if r.TenantCap <= 0 {
			r.TenantCap = 100000
		}
		if r.Refresh <= 0 {
			r.Refresh = 30 * time.Second
		}
		if r.Rate <= 0 {
			r.Rate = 100
		}
		if r.Burst <= 0 {
			r.Burst = 200
		}
		if r.Retention <= 0 {
			r.Retention = 7 * 24 * time.Hour
		}
		if r.Log == nil {
			r.Log = slog.New(slog.DiscardHandler)
		}
		if r.Now == nil {
			r.Now = time.Now
		}
		r.dir = map[netip.Addr][]snmp.Source{}
		r.buckets = map[netip.Addr]*bucket{}
		r.q = make(chan Event, 4096)
	})
}

// Run reads both listeners (either may be nil) until ctx ends, then closes
// them and flushes what is queued.
func (r *Receiver) Run(ctx context.Context, syslog, trap net.PacketConn) {
	r.setup()
	if syslog == nil && trap == nil {
		<-ctx.Done()
		return
	}
	r.Reload(ctx)
	var readers sync.WaitGroup
	for _, l := range []struct {
		conn net.PacketConn
		kind string
		on   *atomic.Bool
	}{{syslog, KindSyslog, &r.Syslog}, {trap, KindTrap, &r.Trap}} {
		if l.conn == nil {
			continue
		}
		l.on.Store(true)
		readers.Add(1)
		go func() {
			defer readers.Done()
			defer l.on.Store(false)
			r.read(ctx, l.conn, l.kind)
		}()
	}
	go func() {
		<-ctx.Done()
		if syslog != nil {
			_ = syslog.Close()
		}
		if trap != nil {
			_ = trap.Close()
		}
	}()
	written := make(chan struct{})
	go func() { r.write(ctx); close(written) }()
	t := time.NewTicker(r.Refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			readers.Wait()
			<-written
			return
		case <-t.C:
			r.Reload(ctx)
		}
	}
}

func (r *Receiver) read(ctx context.Context, conn net.PacketConn, kind string) {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.M.ListenerError.Add(1)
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
		r.Handle(kind, addr.Unmap(), buf[:n])
	}
}

// Reload rebuilds the source directory. On error the previous one is kept.
func (r *Receiver) Reload(ctx context.Context) {
	// setup first: a Reload that ran before Run's setup would otherwise have
	// its directory replaced by setup's empty one.
	r.setup()
	if r.Sources == nil {
		return
	}
	list, err := r.Sources(ctx)
	if err != nil {
		if ctx.Err() == nil {
			r.Log.Warn("syslog/trap: reading enrolled devices", "error", err)
		}
		return
	}
	dir := map[netip.Addr][]snmp.Source{}
	for _, s := range list {
		a, err := netip.ParseAddr(s.Address)
		if err != nil {
			continue
		}
		dir[a.Unmap()] = append(dir[a.Unmap()], s)
	}
	r.mu.Lock()
	r.dir = dir
	r.mu.Unlock()
	r.bmu.Lock()
	for a := range r.buckets {
		if _, ok := dir[a]; !ok {
			delete(r.buckets, a)
		}
	}
	r.bmu.Unlock()
}

// lookup returns the devices enrolled at addr, all in one tenant, or nil
// when the address is unknown or claimed by more than one tenant.
func (r *Receiver) lookup(addr netip.Addr) []snmp.Source {
	r.mu.RLock()
	list := r.dir[addr]
	r.mu.RUnlock()
	if len(list) == 0 {
		return nil
	}
	for _, s := range list[1:] {
		if s.Tenant != list[0].Tenant {
			return nil
		}
	}
	return list
}

func (r *Receiver) allow(addr netip.Addr) bool {
	now := r.Now()
	r.bmu.Lock()
	defer r.bmu.Unlock()
	b := r.buckets[addr]
	if b == nil {
		b = &bucket{tokens: r.Burst, last: now}
		r.buckets[addr] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(r.Burst, b.tokens+el*r.Rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Handle checks and queues one packet from addr. It reports whether the
// packet was queued.
func (r *Receiver) Handle(kind string, addr netip.Addr, pkt []byte) bool {
	r.setup()
	r.M.Received.Add(1)
	devs := r.lookup(addr)
	if len(devs) == 0 {
		r.M.Unknown.Add(1)
		return false
	}
	if !r.allow(addr) {
		r.M.RateLimited.Add(1)
		return false
	}
	ev := Event{Kind: kind, Source: addr.String(), TS: r.Now().UnixMilli(), Detail: []Varbind{}}
	switch kind {
	case KindSyslog:
		sev, fac, msg, ok := ParseSyslog(pkt)
		if !ok {
			r.M.Malformed.Add(1)
			return false
		}
		ev.Severity, ev.Facility, ev.Message = sev, fac, msg
		ev.tenant, ev.Device = devs[0].Tenant, devs[0].Device
	case KindTrap:
		t, err := ParseTrap(pkt)
		switch {
		case errors.Is(err, ErrUnsupported):
			r.M.Unsupported.Add(1)
			return false
		case err != nil:
			r.M.Malformed.Add(1)
			return false
		}
		var dev *snmp.Source
		for i := range devs {
			c := devs[i].Community
			if c != "" && subtle.ConstantTimeCompare([]byte(c), []byte(t.Community)) == 1 {
				dev = &devs[i]
				break
			}
		}
		if dev == nil {
			r.M.BadCommunity.Add(1)
			return false
		}
		ev.Severity, ev.Facility, ev.Message, ev.Detail = t.Severity, -1, t.Message, t.Varbinds
		ev.tenant, ev.Device = dev.Tenant, dev.Device
	default:
		return false
	}
	select {
	case r.q <- ev:
		return true
	default:
		r.M.QueueFull.Add(1)
		return false
	}
}

// write stores queued events in batches and prunes old ones.
func (r *Receiver) write(ctx context.Context) {
	flush := time.NewTicker(500 * time.Millisecond)
	defer flush.Stop()
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	var batch []Event
	store := func() {
		if len(batch) == 0 {
			return
		}
		// A shutdown still writes what was received.
		if err := r.insert(context.WithoutCancel(ctx), batch); err != nil {
			r.M.StoreErrors.Add(1)
			r.Log.Warn("syslog/trap: storing events", "error", err, "dropped", len(batch))
		}
		batch = batch[:0]
	}
	r.prune(ctx)
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case ev := <-r.q:
					batch = append(batch, ev)
				default:
					store()
					return
				}
			}
		case ev := <-r.q:
			batch = append(batch, ev)
			if len(batch) >= 256 {
				store()
			}
		case <-flush.C:
			store()
		case <-prune.C:
			r.prune(ctx)
		}
	}
}

func (r *Receiver) insert(ctx context.Context, batch []Event) error {
	tx, err := r.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// The device may have been removed since the directory was read, so a
	// row is written only while its device still exists.
	st, err := tx.PrepareContext(ctx, `INSERT INTO device_events(tenant_id,device_id,ts_ms,kind,severity,facility,source,message,detail)
		SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM snmp_devices WHERE tenant_id=? AND id=?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	n := int64(0)
	for _, ev := range batch {
		d, err := json.Marshal(ev.Detail)
		if err != nil {
			return err
		}
		res, err := st.ExecContext(ctx, ev.tenant, ev.Device, ev.TS, ev.Kind, ev.Severity, ev.Facility, ev.Source, ev.Message, string(d), ev.tenant, ev.Device)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		n += c
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.M.Stored.Add(n)
	return nil
}

func (r *Receiver) prune(ctx context.Context) {
	cut := r.Now().Add(-r.Retention).UnixMilli()
	if _, err := r.DB.ExecContext(ctx, `DELETE FROM device_events WHERE ts_ms<?`, cut); err != nil && ctx.Err() == nil {
		r.Log.Warn("syslog/trap: retention", "error", err)
	}
	rows, err := r.DB.QueryContext(ctx, `SELECT tenant_id FROM device_events GROUP BY tenant_id HAVING COUNT(*)>?`, r.TenantCap)
	if err != nil {
		return
	}
	var over []int64
	for rows.Next() {
		var t int64
		if rows.Scan(&t) == nil {
			over = append(over, t)
		}
	}
	_ = rows.Close()
	for _, t := range over {
		_, _ = r.DB.ExecContext(ctx, `DELETE FROM device_events WHERE tenant_id=? AND id<=(
			SELECT id FROM device_events WHERE tenant_id=? ORDER BY id DESC LIMIT 1 OFFSET ?)`, t, t, r.TenantCap)
	}
}

// Filter narrows List.
type Filter struct {
	Kind        string
	Device      int64
	MaxSeverity int64 // 0..7, or -1 for any
	Before      int64
	Limit       int64
}

// List returns a tenant's newest events first.
func List(ctx context.Context, db *sql.DB, tenant int64, f Filter) ([]Event, error) {
	q := `SELECT e.id,e.device_id,d.name,e.ts_ms,e.kind,e.severity,e.facility,e.source,e.message,e.detail
		FROM device_events e JOIN snmp_devices d ON d.tenant_id=e.tenant_id AND d.id=e.device_id WHERE e.tenant_id=?`
	args := []any{tenant}
	if f.Kind != "" {
		q += ` AND e.kind=?`
		args = append(args, f.Kind)
	}
	if f.Device > 0 {
		q += ` AND e.device_id=?`
		args = append(args, f.Device)
	}
	if f.MaxSeverity >= 0 {
		q += ` AND e.severity<=?`
		args = append(args, f.MaxSeverity)
	}
	if f.Before > 0 {
		q += ` AND e.id<?`
		args = append(args, f.Before)
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q += ` ORDER BY e.id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var ev Event
		var detail string
		if err := rows.Scan(&ev.ID, &ev.Device, &ev.DeviceName, &ev.TS, &ev.Kind, &ev.Severity, &ev.Facility, &ev.Source, &ev.Message, &detail); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(detail), &ev.Detail) != nil || ev.Detail == nil {
			ev.Detail = []Varbind{}
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ParseSyslog reads an RFC 3164 or RFC 5424 message. A missing or invalid
// PRI is read as user.notice, as RFC 3164 tells relays to do.
func ParseSyslog(b []byte) (severity, facility int, msg string, ok bool) {
	pri, rest := 13, b
	if len(b) > 2 && b[0] == '<' {
		if end := indexByte(b[:min(len(b), 5)], '>'); end > 1 {
			digits := b[1:end]
			v, valid := 0, !(len(digits) > 1 && digits[0] == '0')
			for _, c := range digits {
				if c < '0' || c > '9' {
					valid = false
					break
				}
				v = v*10 + int(c-'0')
			}
			if valid && v <= 191 {
				pri, rest = v, b[end+1:]
			}
		}
	}
	msg = Clean(string(rest), maxMessage)
	if msg == "" {
		return 0, 0, "", false
	}
	return pri % 8, pri / 8, msg, true
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// Clean makes text from the network safe to store and show: valid UTF-8,
// no control or invisible formatting characters (which can reorder or hide
// text on screen), whitespace collapsed, and at most max bytes.
func Clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		}
		if space {
			if b.Len()+1+utf8.RuneLen(r) > max {
				break
			}
			b.WriteByte(' ')
			space = false
		}
		if b.Len()+utf8.RuneLen(r) > max {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ErrUnsupported marks traps this receiver does not accept: SNMPv3 and
// informs (which expect a reply).
var ErrUnsupported = errors.New("unsupported trap")

// Trap is a decoded v1 or v2c trap.
type Trap struct {
	Community string
	Severity  int
	Message   string
	Varbinds  []Varbind
}

var standardTraps = map[string]struct {
	name string
	sev  int
}{
	".1.3.6.1.6.3.1.1.5.1": {"coldStart", 5},
	".1.3.6.1.6.3.1.1.5.2": {"warmStart", 5},
	".1.3.6.1.6.3.1.1.5.3": {"linkDown", 3},
	".1.3.6.1.6.3.1.1.5.4": {"linkUp", 5},
	".1.3.6.1.6.3.1.1.5.5": {"authenticationFailure", 4},
	".1.3.6.1.6.3.1.1.5.6": {"egpNeighborLoss", 4},
}

const snmpTrapOID = ".1.3.6.1.6.3.1.1.4.1.0"

// peekVersion reads the SNMP version from the message header without
// decoding the rest, so v3 packets never reach the decoder.
func peekVersion(b []byte) int {
	if len(b) < 2 || b[0] != 0x30 {
		return -1
	}
	i := 2
	if b[1]&0x80 != 0 {
		n := int(b[1] & 0x7f)
		if n == 0 || n > 3 {
			return -1
		}
		i += n
	}
	if len(b) < i+3 || b[i] != 0x02 || b[i+1] != 1 {
		return -1
	}
	return int(b[i+2])
}

// ParseTrap decodes a v1 or v2c trap. The caller checks the community.
func ParseTrap(b []byte) (t Trap, err error) {
	switch peekVersion(b) {
	case int(gosnmp.Version1), int(gosnmp.Version2c):
	case int(gosnmp.Version3):
		return t, ErrUnsupported
	default:
		return t, errors.New("not an SNMP message")
	}
	defer func() {
		if p := recover(); p != nil {
			t, err = Trap{}, fmt.Errorf("decoding trap: %v", p)
		}
	}()
	cp := append([]byte(nil), b...)
	pkt, err := (&gosnmp.GoSNMP{}).UnmarshalTrap(cp, false)
	if err != nil {
		return t, err
	}
	if pkt.IsInform || pkt.PDUType == gosnmp.InformRequest {
		return Trap{}, ErrUnsupported
	}
	var oid string
	switch {
	case pkt.Version == gosnmp.Version1 && pkt.PDUType == gosnmp.Trap:
		if pkt.GenericTrap >= 0 && pkt.GenericTrap <= 5 {
			oid = fmt.Sprintf(".1.3.6.1.6.3.1.1.5.%d", pkt.GenericTrap+1)
		} else {
			oid = fmt.Sprintf("%s.0.%d", pkt.Enterprise, pkt.SpecificTrap)
		}
	case pkt.Version == gosnmp.Version2c && pkt.PDUType == gosnmp.SNMPv2Trap:
		for _, v := range pkt.Variables {
			if v.Name == snmpTrapOID {
				if s, ok := v.Value.(string); ok {
					oid = s
				}
			}
		}
		if oid == "" {
			return Trap{}, errors.New("trap has no snmpTrapOID")
		}
	default:
		return Trap{}, errors.New("not a trap")
	}
	t.Community, t.Severity = pkt.Community, 5
	oid = Clean(oid, maxOID)
	t.Message = "trap " + oid
	if st, ok := standardTraps[oid]; ok {
		t.Message, t.Severity = st.name+" ("+oid+")", st.sev
	}
	t.Varbinds = []Varbind{}
	for _, v := range pkt.Variables {
		if len(t.Varbinds) == maxVarbinds {
			break
		}
		t.Varbinds = append(t.Varbinds, Varbind{OID: Clean(v.Name, maxOID), Type: v.Type.String(), Value: value(v)})
	}
	return t, nil
}

func value(v gosnmp.SnmpPDU) string {
	var s string
	switch x := v.Value.(type) {
	case []byte:
		if utf8.Valid(x) && printable(x) {
			s = string(x)
		} else {
			s = fmt.Sprintf("%x", x)
		}
	case string:
		s = x
	case nil:
		s = ""
	default:
		s = fmt.Sprint(x)
	}
	return Clean(s, maxValue)
}

func printable(b []byte) bool {
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
