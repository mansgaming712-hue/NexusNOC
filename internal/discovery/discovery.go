// Package discovery runs opt-in active sweeps of an authorized address range.
//
// A sweep only touches addresses the destination policy positively
// authorizes (NOCTOWER_ALLOW_CIDRS or the tenant's target scope). Each address
// gets one ICMP echo and a TCP handshake on a few ports, paced by a fixed
// rate, and nothing is sent beyond the handshake.
package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/probe"
)

// Limits.
const (
	MaxHostBits   = 10 // at most 1,024 addresses per scan
	MaxPorts      = 8
	KeepPerTenant = 20
	DefaultRate   = 20 // addresses per second per scan
	DefaultActive = 2  // scans running at once on this server
	// WaitHold is how long a tenant refused for want of a slot keeps a claim
	// on the next free one, so slots rotate between tenants instead of going
	// back to whoever just finished.
	WaitHold = 10 * time.Minute
)

// DefaultPorts are tried when a scan names none.
var DefaultPorts = []int{22, 80, 443}

var (
	ErrTooLarge     = errors.New("range too large: at most 1,024 addresses per scan")
	ErrNotAllowed   = errors.New("no address in this range is authorized for active scanning; add it to NOCTOWER_ALLOW_CIDRS or the tenant's target scope")
	ErrBusy         = errors.New("a scan is already running for this tenant")
	ErrServerBusy   = errors.New("the server is already running its maximum number of scans")
	ErrWaitTurn     = errors.New("other tenants are waiting for a scan slot; try again in a few minutes")
	ErrBadPorts     = errors.New("ports must be 1 to 65535, at most 8")
	ErrNotFound     = errors.New("scan not found")
	ErrNotRunning   = errors.New("scan is not running")
	ErrShuttingDown = errors.New("server is shutting down")
)

// Hit is what one address answered.
type Hit struct {
	Address string `json:"address"`
	RTTus   *int64 `json:"icmp_rtt_us"`
	Open    []int  `json:"open_ports"`
	Refused bool   `json:"refused"` // a port actively refused: the host is up
}

func (h Hit) alive() bool { return h.RTTus != nil || len(h.Open) > 0 || h.Refused }

// ProbeFunc probes one address. It must honour ctx and pol.
type ProbeFunc func(ctx context.Context, addr netip.Addr, ports []int, pol *policy.Policy, timeout time.Duration) Hit

// Scan is one sweep's record.
type Scan struct {
	ID         int64  `json:"id"`
	CIDR       string `json:"cidr"`
	Ports      []int  `json:"ports"`
	Status     string `json:"status"` // running, done, cancelled, interrupted, failed
	Total      int    `json:"total"`
	Probed     int    `json:"probed"`
	Skipped    int    `json:"skipped"`
	Found      int    `json:"found"`
	StartedMS  int64  `json:"started_ms"`
	FinishedMS int64  `json:"finished_ms"`
}

// Runner starts, tracks and stops scans.
type Runner struct {
	DB        *sql.DB
	Probe     ProbeFunc // nil = Default
	Rate      int       // addresses per second per scan
	Workers   int
	MaxActive int
	Timeout   time.Duration
	Log       *slog.Logger
	// PolicyFor, when set, gives a tenant's current destination policy. A running scan checks every address
	// against it, so narrowing the tenant's target scope takes effect mid-scan.
	PolicyFor func(tenantID int64) *policy.Policy

	mu       sync.Mutex
	base     context.Context
	active   map[int64]context.CancelFunc // scan id
	byTenant map[int64]int64              // tenant -> running scan id
	waiting  map[int64]time.Time          // tenant -> when it was last refused a slot
	wg       sync.WaitGroup
}

// Run marks scans that a previous process left running as interrupted and
// keeps the runner open until ctx ends, then stops every scan and waits.
func (r *Runner) Run(ctx context.Context) {
	r.mu.Lock()
	if len(r.active) == 0 {
		_, _ = r.DB.ExecContext(ctx, `UPDATE discovery_scans SET status='interrupted', finished_ms=? WHERE status='running'`, time.Now().UnixMilli())
	}
	r.base = ctx
	r.mu.Unlock()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-ticker.C:
			r.ProcessDueSchedules(ctx, time.Now().UnixMilli())
		}
	}
	r.mu.Lock()
	for _, c := range r.active {
		c()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

// Addresses lists the addresses of prefix a scan would visit: every address,
// minus the IPv4 network and broadcast addresses of a /30 or larger.
func Addresses(prefix netip.Prefix) ([]netip.Addr, error) {
	prefix = prefix.Masked()
	host := prefix.Addr().BitLen() - prefix.Bits()
	if host > MaxHostBits {
		return nil, ErrTooLarge
	}
	n := 1 << host
	out := make([]netip.Addr, 0, n)
	a := prefix.Addr()
	for i := 0; i < n; i++ {
		edge := a.Is4() && host >= 2 && (i == 0 || i == n-1)
		if !edge {
			out = append(out, a)
		}
		a = a.Next()
	}
	return out, nil
}

// CleanPorts validates ports, removes duplicates and applies the default.
func CleanPorts(ports []int) ([]int, error) {
	if len(ports) == 0 {
		return append([]int(nil), DefaultPorts...), nil
	}
	if len(ports) > MaxPorts {
		return nil, ErrBadPorts
	}
	seen := map[int]bool{}
	out := []int{}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, ErrBadPorts
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// Start validates and begins a scan in the background.
func (r *Runner) Start(ctx context.Context, tenantID, userID int64, prefix netip.Prefix, ports []int, pol *policy.Policy) (Scan, error) {
	if pol == nil {
		return Scan{}, ErrNotAllowed
	}
	prefix = prefix.Masked()
	all, err := Addresses(prefix)
	if err != nil {
		return Scan{}, err
	}
	if ports, err = CleanPorts(ports); err != nil {
		return Scan{}, err
	}
	targets := make([]netip.Addr, 0, len(all))
	for _, a := range all {
		if pol.CheckManaged(net.IP(a.AsSlice())) == nil {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return Scan{}, ErrNotAllowed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.base == nil {
		r.base = context.Background() // Run not started (tests, tools)
	}
	if r.base.Err() != nil {
		return Scan{}, ErrShuttingDown
	}
	if r.active == nil {
		r.active, r.byTenant, r.waiting = map[int64]context.CancelFunc{}, map[int64]int64{}, map[int64]time.Time{}
	}
	if _, busy := r.byTenant[tenantID]; busy {
		return Scan{}, ErrBusy
	}
	maxActive := r.MaxActive
	if maxActive <= 0 {
		maxActive = DefaultActive
	}
	if len(r.active) >= maxActive {
		r.waiting[tenantID] = time.Now()
		return Scan{}, ErrServerBusy
	}
	// Free slots go first to tenants that were refused one recently.
	if _, waited := r.waiting[tenantID]; !waited && r.othersWaitingLocked(tenantID) >= maxActive-len(r.active) {
		r.waiting[tenantID] = time.Now()
		return Scan{}, ErrWaitTurn
	}
	pj, _ := json.Marshal(ports)
	now := time.Now().UnixMilli()
	var by any
	if userID > 0 {
		by = userID
	}
	sc := Scan{CIDR: prefix.String(), Ports: ports, Status: "running", Total: len(all), Skipped: len(all) - len(targets), StartedMS: now}
	if err := r.DB.QueryRowContext(ctx, `INSERT INTO discovery_scans(tenant_id,cidr,ports,status,total,skipped,created_by,started_ms) VALUES(?,?,?,?,?,?,?,?) RETURNING id`,
		tenantID, sc.CIDR, string(pj), sc.Status, sc.Total, sc.Skipped, by, now).Scan(&sc.ID); err != nil {
		return Scan{}, err
	}
	// Keep the newest scans per tenant; older ones and their hits go.
	_, _ = r.DB.ExecContext(ctx, `DELETE FROM discovery_scans WHERE tenant_id=? AND status<>'running' AND id NOT IN (SELECT id FROM discovery_scans WHERE tenant_id=? ORDER BY id DESC LIMIT ?)`, tenantID, tenantID, KeepPerTenant)
	delete(r.waiting, tenantID)
	sctx, cancel := context.WithCancel(r.base)
	r.active[sc.ID] = cancel
	r.byTenant[tenantID] = sc.ID
	r.wg.Add(1)
	go r.run(sctx, tenantID, sc, targets, pol)
	return sc, nil
}

// othersWaitingLocked counts tenants other than tenantID still holding a claim
// on a free slot, and forgets expired claims.
func (r *Runner) othersWaitingLocked(tenantID int64) int {
	n := 0
	for t, at := range r.waiting {
		switch {
		case time.Since(at) > WaitHold:
			delete(r.waiting, t)
		case t != tenantID:
			n++
		}
	}
	return n
}

// Cancel stops a running scan of tenantID.
func (r *Runner) Cancel(tenantID, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byTenant[tenantID] != id || r.active[id] == nil {
		return ErrNotRunning
	}
	r.active[id]()
	return nil
}

func (r *Runner) run(ctx context.Context, tenantID int64, sc Scan, targets []netip.Addr, pol *policy.Policy) {
	defer r.wg.Done()
	release := func() { // with r.mu held; idempotent
		if c := r.active[sc.ID]; c != nil {
			c()
		}
		delete(r.active, sc.ID)
		if r.byTenant[tenantID] == sc.ID {
			delete(r.byTenant, tenantID)
		}
	}
	defer func() {
		r.mu.Lock()
		release()
		r.mu.Unlock()
	}()
	probeFn, rate, workers, timeout := r.Probe, r.Rate, r.Workers, r.Timeout
	if probeFn == nil {
		probeFn = Default
	}
	if rate <= 0 {
		rate = DefaultRate
	}
	if workers <= 0 {
		workers = 16
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	work := make(chan netip.Addr)
	hits := make(chan Hit, workers)
	var wwg sync.WaitGroup
	for range workers {
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			for a := range work {
				cur := pol
				if r.PolicyFor != nil {
					cur = r.PolicyFor(tenantID)
				}
				hits <- probeFn(ctx, a, sc.Ports, cur, timeout)
			}
		}()
	}
	go func() {
		defer close(work)
		tick := time.NewTicker(time.Second / time.Duration(rate))
		defer tick.Stop()
		for _, a := range targets {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			select {
			case <-ctx.Done():
				return
			case work <- a:
			}
		}
	}()
	go func() { wwg.Wait(); close(hits) }()
	db := context.WithoutCancel(ctx)
	probed, found := 0, 0
	var failed error
	for h := range hits {
		probed++
		if h.alive() && failed == nil {
			pj, _ := json.Marshal(h.Open)
			var rtt any
			if h.RTTus != nil {
				rtt = *h.RTTus
			}
			if _, err := r.DB.ExecContext(db, `INSERT OR IGNORE INTO discovery_hits(scan_id,address,icmp_rtt_us,open_ports,refused) VALUES(?,?,?,?,?)`,
				sc.ID, h.Address, rtt, string(pj), h.Refused); err != nil {
				failed = err
			} else {
				found++
			}
		}
		if probed%32 == 0 {
			_, _ = r.DB.ExecContext(db, `UPDATE discovery_scans SET probed=?,found=? WHERE id=? AND tenant_id=?`, probed, found, sc.ID, tenantID)
		}
	}
	status := "done"
	switch {
	case failed != nil:
		status = "failed"
		if r.Log != nil {
			r.Log.Error("discovery scan", "scan", sc.ID, "error", failed)
		}
	case ctx.Err() != nil && probed < len(targets):
		status = "cancelled"
		if r.base.Err() != nil {
			status = "interrupted"
		}
	}
	// The final status and the tenant's free slot change together: once a reader sees the scan finished, the
	// tenant can start the next one (no spurious "already running").
	r.mu.Lock()
	_, _ = r.DB.ExecContext(db, `UPDATE discovery_scans SET probed=?,found=?,status=?,finished_ms=? WHERE id=? AND tenant_id=?`, probed, found, status, time.Now().UnixMilli(), sc.ID, tenantID)
	release()
	r.mu.Unlock()
}

const scanCols = `id,cidr,ports,status,total,probed,skipped,found,started_ms,finished_ms`

func scanRow(row interface{ Scan(...any) error }) (Scan, error) {
	var s Scan
	var ports string
	if err := row.Scan(&s.ID, &s.CIDR, &ports, &s.Status, &s.Total, &s.Probed, &s.Skipped, &s.Found, &s.StartedMS, &s.FinishedMS); err != nil {
		return s, err
	}
	_ = json.Unmarshal([]byte(ports), &s.Ports)
	if s.Ports == nil {
		s.Ports = []int{}
	}
	return s, nil
}

// List returns a tenant's recent scans, newest first.
func (r *Runner) List(ctx context.Context, tenantID int64) ([]Scan, error) {
	rows, err := r.DB.QueryContext(ctx, `SELECT `+scanCols+` FROM discovery_scans WHERE tenant_id=? ORDER BY id DESC LIMIT ?`, tenantID, KeepPerTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		s, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Get returns one scan of tenantID and its hits in address order.
func (r *Runner) Get(ctx context.Context, tenantID, id int64) (Scan, []Hit, error) {
	s, err := scanRow(r.DB.QueryRowContext(ctx, `SELECT `+scanCols+` FROM discovery_scans WHERE tenant_id=? AND id=?`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil, ErrNotFound
	}
	if err != nil {
		return s, nil, err
	}
	rows, err := r.DB.QueryContext(ctx, `SELECT h.address,h.icmp_rtt_us,h.open_ports,h.refused FROM discovery_hits h
		JOIN discovery_scans s ON s.id=h.scan_id WHERE s.tenant_id=? AND h.scan_id=?`, tenantID, id)
	if err != nil {
		return s, nil, err
	}
	defer rows.Close()
	hits := []Hit{}
	for rows.Next() {
		var h Hit
		var rtt sql.NullInt64
		var ports string
		if err := rows.Scan(&h.Address, &rtt, &ports, &h.Refused); err != nil {
			return s, nil, err
		}
		if rtt.Valid {
			h.RTTus = &rtt.Int64
		}
		_ = json.Unmarshal([]byte(ports), &h.Open)
		if h.Open == nil {
			h.Open = []int{}
		}
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return s, nil, err
	}
	sortHits(hits)
	return s, hits, nil
}

func sortHits(h []Hit) {
	key := func(s string) netip.Addr { a, _ := netip.ParseAddr(s); return a }
	for i := 1; i < len(h); i++ {
		for j := i; j > 0 && key(h[j].Address).Less(key(h[j-1].Address)); j-- {
			h[j], h[j-1] = h[j-1], h[j]
		}
	}
}

// Default sends one ICMP echo and one TCP handshake per port. Every packet
// passes pol at connect time.
func Default(ctx context.Context, addr netip.Addr, ports []int, pol *policy.Policy, timeout time.Duration) Hit {
	h := Hit{Address: addr.String(), Open: []int{}}
	if pol.CheckManaged(net.IP(addr.AsSlice())) != nil {
		return h
	}
	icmp := &probe.ICMP{Host: addr.String(), Timeout: timeout, IPv6: addr.Is6(), Policy: pol}
	if res := icmp.Probe(ctx); res.OK {
		us := res.RTT.Microseconds()
		h.RTTus = &us
	}
	d := &net.Dialer{Timeout: timeout, Control: pol.Control}
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(p)))
		if err == nil {
			_ = c.Close()
			h.Open = append(h.Open, p)
		} else if errors.Is(err, syscall.ECONNREFUSED) {
			h.Refused = true
		}
	}
	return h
}
