// Package devlog receives syslog messages and SNMP traps over UDP from
// enrolled SNMP devices and keeps them per tenant.
//
// UDP has no handshake, so the only thing tying a packet to a tenant is its
// source address. A packet is kept only when that address belongs to an
// enrolled SNMP device that is still inside its tenant's managed scope. Traps
// must also carry the device's stored v2c community, which picks the device
// when the address is enrolled more than once. Syslog has no secret, so from an
// address enrolled in more than one tenant it goes to the oldest enrolment and
// is counted as a conflict. Everything else is counted and dropped.
package devlog

import (
	"cmp"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/mansgaming712-hue/noctower/internal/snmp"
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
	Unknown       atomic.Int64 // source not enrolled or out of scope
	Conflicts     atomic.Int64 // kept packets from an address enrolled in more than one tenant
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
	Sources func(context.Context) ([]snmp.Source, error)
	// OnEvent is called after an event is persisted so alert rules can evaluate it.
	OnEvent   func(ctx context.Context, tenantID int64, ev Event)
	Retention time.Duration
	TenantCap int           // newest events kept per tenant; default 100000
	Refresh   time.Duration // how often Sources is reread; default 30s
	Rate      float64       // packets per second per source and kind; default 100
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
	buckets map[bucketKey]*bucket
	q       chan Event
}

// bucketKey keeps syslog and traps from one address apart, so a syslog flood
// (which anyone can spoof) can't use up a device's trap allowance.
type bucketKey struct {
	kind string
	addr netip.Addr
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
		r.buckets = map[bucketKey]*bucket{}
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
	// Initialise first: otherwise a Reload that runs before Run's setup has its
	// directory replaced by setup's empty one.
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
	// Oldest enrolment first: it wins syslog from a shared address and is
	// tried first for traps.
	for _, l := range dir {
		slices.SortFunc(l, func(x, y snmp.Source) int { return cmp.Compare(x.Device, y.Device) })
	}
	r.mu.Lock()
	r.dir = dir
	r.mu.Unlock()
	r.bmu.Lock()
	for k := range r.buckets {
		if _, ok := dir[k.addr]; !ok {
			delete(r.buckets, k)
		}
	}
	r.bmu.Unlock()
}

// lookup returns the devices enrolled at addr, oldest first, and whether
// they belong to more than one tenant.
func (r *Receiver) lookup(addr netip.Addr) (list []snmp.Source, shared bool) {
	r.mu.RLock()
	list = r.dir[addr]
	r.mu.RUnlock()
	for _, s := range list {
		if s.Tenant != list[0].Tenant {
			return list, true
		}
	}
	return list, false
}

func (r *Receiver) allow(kind string, addr netip.Addr) bool {
	now := r.Now()
	r.bmu.Lock()
	defer r.bmu.Unlock()
	k := bucketKey{kind, addr}
	b := r.buckets[k]
	if b == nil {
		b = &bucket{tokens: r.Burst, last: now}
		r.buckets[k] = b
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
//
// A trap is charged to its source's rate limit only once its community
// matches, and the community is read from the message header before the trap
// is decoded. So traps with a wrong community, which anyone can spoof, cost
// little and can't use up the allowance of the device's genuine traps.
func (r *Receiver) Handle(kind string, addr netip.Addr, pkt []byte) bool {
	r.setup()
	r.M.Received.Add(1)
	devs, shared := r.lookup(addr)
	if len(devs) == 0 {
		r.M.Unknown.Add(1)
		return false
	}
	ev := Event{Kind: kind, Source: addr.String(), TS: r.Now().UnixMilli(), Detail: []Varbind{}}
	switch kind {
	case KindSyslog:
		if !r.allow(kind, addr) {
			r.M.RateLimited.Add(1)
			return false
		}
		sev, fac, msg, ok := ParseSyslog(pkt)
		if !ok {
			r.M.Malformed.Add(1)
			return false
		}
		ev.Severity, ev.Facility, ev.Message = sev, fac, msg
		ev.tenant, ev.Device, ev.DeviceName = devs[0].Tenant, devs[0].Device, devs[0].Name
	case KindTrap:
		v, community, ok := peekHeader(pkt)
		switch {
		case v == int(gosnmp.Version3):
			var dev *snmp.Source
			var parsed Trap
			var matched bool
			for i := range devs {
				if devs[i].V3 == nil {
					continue
				}
				t, err := ParseTrapV3(pkt, *devs[i].V3)
				if err == nil {
					dev, parsed, matched = &devs[i], t, true
					break
				}
				if errors.Is(err, ErrUnsupported) {
					r.M.Unsupported.Add(1)
					return false
				}
			}
			if !matched {
				r.M.BadCommunity.Add(1)
				return false
			}
			if !r.allow(kind, addr) {
				r.M.RateLimited.Add(1)
				return false
			}
			ev.Severity, ev.Facility, ev.Message, ev.Detail = parsed.Severity, -1, parsed.Message, parsed.Varbinds
			ev.tenant, ev.Device, ev.DeviceName = dev.Tenant, dev.Device, dev.Name
		case !ok || (v != int(gosnmp.Version1) && v != int(gosnmp.Version2c)):
			r.M.Malformed.Add(1)
			return false
		default:
			var dev *snmp.Source
			for i := range devs {
				if match(devs[i].Community, community) {
					dev = &devs[i]
					break
				}
			}
			if dev == nil {
				r.M.BadCommunity.Add(1)
				return false
			}
			if !r.allow(kind, addr) {
				r.M.RateLimited.Add(1)
				return false
			}
			t, err := ParseTrap(pkt)
			switch {
			case errors.Is(err, ErrUnsupported):
				r.M.Unsupported.Add(1)
				return false
			case err != nil:
				r.M.Malformed.Add(1)
				return false
			case !match(dev.Community, []byte(t.Community)):
				r.M.BadCommunity.Add(1)
				return false
			}
			ev.Severity, ev.Facility, ev.Message, ev.Detail = t.Severity, -1, t.Message, t.Varbinds
			ev.tenant, ev.Device, ev.DeviceName = dev.Tenant, dev.Device, dev.Name
		}
	default:
		return false
	}
	if shared {
		r.M.Conflicts.Add(1)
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
	var stored []Event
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
		if c > 0 && r.OnEvent != nil {
			stored = append(stored, ev)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.M.Stored.Add(n)
	for _, ev := range stored {
		r.OnEvent(ctx, ev.tenant, ev)
	}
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
		r.trim(ctx, t)
	}
}

// trim brings a tenant back under TenantCap. Each device keeps an equal share
// of the cap, and what a quiet device leaves unused goes to the others, so one
// noisy (or spoofed) source wears out its own history, not its neighbours'.
func (r *Receiver) trim(ctx context.Context, tenant int64) {
	rows, err := r.DB.QueryContext(ctx, `SELECT device_id,COUNT(*) FROM device_events WHERE tenant_id=? GROUP BY device_id`, tenant)
	if err != nil {
		return
	}
	type count struct{ dev, n int64 }
	var devs []count
	for rows.Next() {
		var c count
		if rows.Scan(&c.dev, &c.n) == nil {
			devs = append(devs, c)
		}
	}
	_ = rows.Close()
	slices.SortFunc(devs, func(x, y count) int { return cmp.Compare(x.n, y.n) })
	left := int64(r.TenantCap)
	for i, c := range devs {
		share := left / int64(len(devs)-i)
		if c.n <= share {
			left -= c.n
			continue
		}
		// Every device from here on has more than share; keep share each.
		for _, d := range devs[i:] {
			_, _ = r.DB.ExecContext(ctx, `DELETE FROM device_events WHERE tenant_id=? AND device_id=? AND id<=(
				SELECT id FROM device_events WHERE tenant_id=? AND device_id=? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
				tenant, d.dev, tenant, d.dev, share)
		}
		return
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
	v, _, _ := peekHeader(b)
	return v
}

// peekHeader reads the version and, for v1 and v2c, the community from the
// start of an SNMP message without decoding the rest. ok is false when the
// community can't be read; v is -1 when the version can't be read either.
func peekHeader(b []byte) (v int, community []byte, ok bool) {
	if len(b) < 2 || b[0] != 0x30 {
		return -1, nil, false
	}
	i := 2
	if b[1]&0x80 != 0 {
		n := int(b[1] & 0x7f)
		if n == 0 || n > 3 {
			return -1, nil, false
		}
		i += n
	}
	if len(b) < i+3 || b[i] != 0x02 || b[i+1] != 1 {
		return -1, nil, false
	}
	v, i = int(b[i+2]), i+3
	if len(b) < i+2 || b[i] != 0x04 {
		return v, nil, false
	}
	n, i := int(b[i+1]), i+2
	if n&0x80 != 0 {
		w := n & 0x7f
		if w == 0 || w > 2 || len(b) < i+w {
			return v, nil, false
		}
		n = 0
		for _, c := range b[i : i+w] {
			n = n<<8 | int(c)
		}
		i += w
	}
	if len(b) < i+n {
		return v, nil, false
	}
	return v, b[i : i+n], true
}

// match reports whether a trap's community is the device's stored one. A
// device without a v2c community matches nothing.
func match(stored string, got []byte) bool {
	return stored != "" && subtle.ConstantTimeCompare([]byte(stored), got) == 1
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
	return buildTrap(pkt)
}

// ParseTrapV3 authenticates, decrypts, and decodes an SNMPv3 authPriv trap
// using the device's stored USM credential (SHA-256 + AES, matching polling).
// Packets without both authentication and privacy flags are refused.
func ParseTrapV3(b []byte, cred snmp.Credential) (t Trap, err error) {
	if peekVersion(b) != int(gosnmp.Version3) {
		return t, errors.New("not an SNMPv3 message")
	}
	if cred.Version != "3" || cred.User == "" || len(cred.Auth) < 8 || len(cred.Privacy) < 8 {
		return t, errors.New("invalid SNMPv3 credential")
	}
	defer func() {
		if p := recover(); p != nil {
			t, err = Trap{}, fmt.Errorf("decoding v3 trap: %v", p)
		}
	}()
	cp := append([]byte(nil), b...)
	g := &gosnmp.GoSNMP{
		Version:       gosnmp.Version3,
		SecurityModel: gosnmp.UserSecurityModel,
		MsgFlags:      gosnmp.AuthPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{
			UserName:                 cred.User,
			AuthenticationProtocol:   gosnmp.SHA256,
			AuthenticationPassphrase: cred.Auth,
			PrivacyProtocol:          gosnmp.AES,
			PrivacyPassphrase:        cred.Privacy,
		},
	}
	pkt, err := g.UnmarshalTrap(cp, false)
	if err != nil {
		return t, err
	}
	if pkt.MsgFlags&(gosnmp.AuthNoPriv|gosnmp.AuthPriv) != gosnmp.AuthPriv {
		return t, errors.New("SNMPv3 trap must use authPriv")
	}
	usm, ok := pkt.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok || subtle.ConstantTimeCompare([]byte(usm.UserName), []byte(cred.User)) != 1 {
		return t, errors.New("SNMPv3 user mismatch")
	}
	return buildTrap(pkt)
}

func buildTrap(pkt *gosnmp.SnmpPacket) (t Trap, err error) {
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
	case (pkt.Version == gosnmp.Version2c || pkt.Version == gosnmp.Version3) && pkt.PDUType == gosnmp.SNMPv2Trap:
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
