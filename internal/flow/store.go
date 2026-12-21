package flow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Enrolment caps.
const (
	MaxExportersPerTenant = 64
	MaxExporters          = 1024
	MaxName               = 128
)

var (
	// ErrCapacity is returned when an exporter cap is reached.
	ErrCapacity = errors.New("flow exporter limit reached")
	// ErrDuplicate is returned when the tenant already enrolled the address.
	ErrDuplicate = errors.New("this address is already enrolled as a flow exporter")
	// ErrInvalid wraps validation failures; its text is safe to show.
	ErrInvalid = errors.New("invalid flow exporter")
)

// Exporter is an enrolled flow exporter.
type Exporter struct {
	ID           int64  `json:"id"`
	Tenant       int64  `json:"-"`
	Name         string `json:"name"`
	Address      string `json:"address"`
	SamplingRate int64  `json:"sampling_rate"`
	CreatedMS    int64  `json:"created_ms"`
	LastSeenMS   int64  `json:"last_seen_ms"`
}

// ParseAddress accepts a single numeric unicast IPv4 or IPv6 address.
func ParseAddress(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w: address must be a numeric IPv4 or IPv6 address", ErrInvalid)
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, fmt.Errorf("%w: address must be a unicast address", ErrInvalid)
	}
	return a, nil
}

// ValidName checks an exporter name.
func ValidName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > MaxName || !utf8.ValidString(s) {
		return "", fmt.Errorf("%w: name must be 1 to %d characters", ErrInvalid, MaxName)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", fmt.Errorf("%w: name must not contain control or formatting characters", ErrInvalid)
		}
	}
	return s, nil
}

// ValidRate checks a sampling rate override; 0 means use what the exporter
// reports.
func ValidRate(r int64) error {
	if r < 0 || r > MaxRate {
		return fmt.Errorf("%w: sampling_rate must be 0 (as reported) to %d", ErrInvalid, MaxRate)
	}
	return nil
}

const exporterCols = `id,tenant_id,name,address,sampling_rate,created_ms,last_seen_ms`

func scanExporter(s interface{ Scan(...any) error }) (Exporter, error) {
	var e Exporter
	err := s.Scan(&e.ID, &e.Tenant, &e.Name, &e.Address, &e.SamplingRate, &e.CreatedMS, &e.LastSeenMS)
	return e, err
}

func queryExporters(ctx context.Context, db *sql.DB, q string, args ...any) ([]Exporter, error) {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exporter{}
	for rows.Next() {
		e, err := scanExporter(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// List returns a tenant's exporters.
func List(ctx context.Context, db *sql.DB, tenant int64) ([]Exporter, error) {
	return queryExporters(ctx, db, `SELECT `+exporterCols+` FROM flow_exporters WHERE tenant_id=? ORDER BY name, id`, tenant)
}

// Get returns one of a tenant's exporters, or store.ErrNotFound.
func Get(ctx context.Context, db *sql.DB, tenant, id int64) (Exporter, error) {
	e, err := scanExporter(db.QueryRowContext(ctx, `SELECT `+exporterCols+` FROM flow_exporters WHERE tenant_id=? AND id=?`, tenant, id))
	if errors.Is(err, sql.ErrNoRows) {
		return e, store.ErrNotFound
	}
	return e, err
}

// Create enrolls an exporter. The caller has checked name, address, rate
// and that the address is inside the tenant's managed scope.
func Create(ctx context.Context, db *sql.DB, tenant int64, name string, addr netip.Addr, rate int64, nowMS int64) (int64, error) {
	// One statement checks the caps and inserts, so concurrent enrolments
	// take SQLite's write lock up front (waiting on busy_timeout) instead of
	// failing to upgrade a read transaction, and can't pass the caps together.
	var id int64
	err := db.QueryRowContext(ctx, `INSERT INTO flow_exporters(tenant_id,name,address,sampling_rate,created_ms)
		SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM flow_exporters WHERE tenant_id=?)<? AND (SELECT COUNT(*) FROM flow_exporters)<? RETURNING id`,
		tenant, name, addr.String(), rate, nowMS, tenant, MaxExportersPerTenant, MaxExporters).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, ErrCapacity
	case err != nil && strings.Contains(err.Error(), "UNIQUE constraint"):
		return 0, ErrDuplicate
	case err != nil:
		return 0, err
	}
	return id, nil
}

// Update renames an exporter and sets its sampling rate override.
func Update(ctx context.Context, db *sql.DB, tenant, id int64, name string, rate int64) error {
	res, err := db.ExecContext(ctx, `UPDATE flow_exporters SET name=?, sampling_rate=? WHERE tenant_id=? AND id=?`, name, rate, tenant, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// Delete removes an exporter and its flow history.
func Delete(ctx context.Context, db *sql.DB, tenant, id int64) error {
	res, err := db.ExecContext(ctx, `DELETE FROM flow_exporters WHERE tenant_id=? AND id=?`, tenant, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// Enrolled lists every exporter whose address is still inside its tenant's
// managed scope, for the collector's source directory.
func Enrolled(ctx context.Context, db *sql.DB, allowed func(tenant int64, a netip.Addr) bool) ([]Exporter, error) {
	list, err := queryExporters(ctx, db, `SELECT `+exporterCols+` FROM flow_exporters ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out := list[:0]
	for _, e := range list {
		a, err := netip.ParseAddr(e.Address)
		if err != nil || allowed == nil || !allowed(e.Tenant, a.Unmap()) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// Top-talker groupings.
const (
	BySource       = "src"
	ByDestination  = "dst"
	ByConversation = "conversation"
	ByApplication  = "application"
)

// ValidBy reports whether by names a grouping.
func ValidBy(by string) bool {
	return by == BySource || by == ByDestination || by == ByConversation || by == ByApplication
}

// TopQuery selects a top-talker report.
type TopQuery struct {
	By       string
	From, To int64 // Unix ms, [From, To)
	Exporter int64 // 0 for all
	Limit    int
}

// TopItem is one line of a top-talker report. Which key fields are set
// depends on the grouping.
type TopItem struct {
	Address  string  `json:"address,omitempty"`
	A        string  `json:"a,omitempty"`
	B        string  `json:"b,omitempty"`
	Protocol *int    `json:"protocol,omitempty"`
	Port     *int    `json:"port,omitempty"`
	Bytes    float64 `json:"bytes"`
	Packets  float64 `json:"packets"`
	Flows    float64 `json:"flows"`
}

// TopResult is a top-talker report. Total counts everything collected in
// the range; Other is the part that fell outside the stored top N of its
// minute and so is in no item.
type TopResult struct {
	By           string    `json:"by"`
	FromMS       int64     `json:"from_ms"`
	ToMS         int64     `json:"to_ms"`
	TotalBytes   float64   `json:"total_bytes"`
	TotalPackets float64   `json:"total_packets"`
	OtherBytes   float64   `json:"other_bytes"`
	OtherPackets float64   `json:"other_packets"`
	Items        []TopItem `json:"items"`
}

func rangeWhere(tenant, from, to, exporter int64) (string, []any) {
	w := ` WHERE tenant_id=? AND ts_ms>=? AND ts_ms<?`
	args := []any{tenant, from, to}
	if exporter > 0 {
		w += ` AND exporter_id=?`
		args = append(args, exporter)
	}
	return w, args
}

// Top returns a tenant's top talkers. Sums use SQLite's floating TOTAL so a
// hostile exporter's huge counters cannot overflow a query.
func Top(ctx context.Context, db *sql.DB, tenant int64, q TopQuery) (TopResult, error) {
	res := TopResult{By: q.By, FromMS: q.From, ToMS: q.To, Items: []TopItem{}}
	w, args := rangeWhere(tenant, q.From, q.To, q.Exporter)
	if err := db.QueryRowContext(ctx, `SELECT TOTAL(bytes), TOTAL(packets), TOTAL(CASE WHEN other=1 THEN bytes END), TOTAL(CASE WHEN other=1 THEN packets END) FROM flow_minutes`+w, args...).
		Scan(&res.TotalBytes, &res.TotalPackets, &res.OtherBytes, &res.OtherPackets); err != nil {
		return res, err
	}
	var key string
	switch q.By {
	case BySource:
		key = `src`
	case ByDestination:
		key = `dst`
	case ByConversation:
		key = `min(src,dst), max(src,dst)`
	case ByApplication:
		key = `proto, CASE WHEN proto IN (6,17,132) THEN min(src_port,dst_port) ELSE 0 END`
	default:
		return res, fmt.Errorf("%w: unknown grouping", ErrInvalid)
	}
	n := 1
	if q.By == ByApplication || q.By == ByConversation {
		n = 2
	}
	order := `ORDER BY TOTAL(bytes) DESC`
	for i := 1; i <= n; i++ {
		order += fmt.Sprintf(`, %d`, i)
	}
	if q.Limit <= 0 || q.Limit > 100 {
		q.Limit = 20
	}
	rows, err := db.QueryContext(ctx, `SELECT `+key+`, TOTAL(bytes), TOTAL(packets), TOTAL(flows) FROM flow_minutes`+w+` AND other=0 GROUP BY `+groupCols(n)+` `+order+` LIMIT ?`,
		append(args, q.Limit)...)
	if err != nil {
		return res, err
	}
	defer rows.Close()
	for rows.Next() {
		var it TopItem
		switch q.By {
		case BySource, ByDestination:
			err = rows.Scan(&it.Address, &it.Bytes, &it.Packets, &it.Flows)
		case ByConversation:
			err = rows.Scan(&it.A, &it.B, &it.Bytes, &it.Packets, &it.Flows)
		case ByApplication:
			var p, port int
			err = rows.Scan(&p, &port, &it.Bytes, &it.Packets, &it.Flows)
			it.Protocol, it.Port = &p, &port
		}
		if err != nil {
			return res, err
		}
		res.Items = append(res.Items, it)
	}
	return res, rows.Err()
}

func groupCols(n int) string {
	s := make([]string, n)
	for i := range s {
		s[i] = fmt.Sprint(i + 1)
	}
	return strings.Join(s, ",")
}

// Bandwidth steps, chosen so a range has at most MaxPoints points.
var steps = []int64{1, 5, 15, 30, 60, 180, 360, 720, 1440}

// MaxPoints is the most points a bandwidth series returns.
const MaxPoints = 720

// Step returns the bucket width in ms for a range [from, to). Buckets are
// aligned to the step and rows to the minute, so the count is taken from the
// first and last minute in the range, not from its length alone.
func Step(from, to int64) int64 {
	first := (from + MinuteMS - 1) / MinuteMS * MinuteMS
	last := (to - 1) / MinuteMS * MinuteMS
	for _, m := range steps {
		if step := m * MinuteMS; last/step-first/step+1 <= MaxPoints {
			return step
		}
	}
	return steps[len(steps)-1] * MinuteMS
}

// BandwidthQuery selects a bandwidth series.
type BandwidthQuery struct {
	From, To  int64 // Unix ms, [From, To)
	Exporter  int64 // 0 for all
	IfIndex   int64 // -1 for all interfaces
	Direction string
}

// Point is one bucket of a bandwidth series. Minutes counts the minutes in
// the bucket with any flow; the rate is averaged over those minutes only, so
// a period without flow records is a gap, never a zero.
type Point struct {
	TS      int64   `json:"ts_ms"`
	Bytes   float64 `json:"bytes"`
	Packets float64 `json:"packets"`
	Minutes int     `json:"minutes"`
	BPS     float64 `json:"bps"`
	PPS     float64 `json:"pps"`
}

// BandwidthResult is a bandwidth series.
type BandwidthResult struct {
	FromMS    int64   `json:"from_ms"`
	ToMS      int64   `json:"to_ms"`
	StepMS    int64   `json:"step_ms"`
	Exporter  int64   `json:"exporter_id"`
	IfIndex   int64   `json:"if_index"`
	Direction string  `json:"direction"`
	Points    []Point `json:"points"`
}

// Bandwidth returns traffic over time, for all of a tenant's exporters or
// one, optionally through one interface in one direction.
func Bandwidth(ctx context.Context, db *sql.DB, tenant int64, q BandwidthQuery) (BandwidthResult, error) {
	step := Step(q.From, q.To)
	res := BandwidthResult{FromMS: q.From, ToMS: q.To, StepMS: step, Exporter: q.Exporter, IfIndex: q.IfIndex, Direction: q.Direction, Points: []Point{}}
	w, args := rangeWhere(tenant, q.From, q.To, q.Exporter)
	if q.IfIndex >= 0 {
		if q.Direction == "out" {
			w += ` AND out_if=?`
		} else {
			w += ` AND in_if=?`
		}
		args = append(args, q.IfIndex)
	}
	rows, err := db.QueryContext(ctx, `SELECT (ts_ms/?)*? AS b, TOTAL(bytes), TOTAL(packets), COUNT(DISTINCT ts_ms) FROM flow_minutes`+w+` GROUP BY b ORDER BY b`,
		append([]any{step, step}, args...)...)
	if err != nil {
		return res, err
	}
	defer rows.Close()
	for rows.Next() {
		var p Point
		if err := rows.Scan(&p.TS, &p.Bytes, &p.Packets, &p.Minutes); err != nil {
			return res, err
		}
		if p.Minutes > 0 {
			secs := float64(p.Minutes) * 60
			p.BPS, p.PPS = p.Bytes*8/secs, p.Packets/secs
		}
		res.Points = append(res.Points, p)
	}
	return res, rows.Err()
}

// Interface is an interface of an exporter seen in flow records.
type Interface struct {
	Index    int64   `json:"index"`
	Name     string  `json:"name,omitempty"`
	InBytes  float64 `json:"in_bytes"`
	OutBytes float64 `json:"out_bytes"`
}

// MaxInterfaces is the most interfaces Interfaces returns.
const MaxInterfaces = 512

// Interfaces lists the interfaces an exporter reported in a range, busiest
// first, named from an SNMP device of the same tenant at the same address
// when there is one.
func Interfaces(ctx context.Context, db *sql.DB, tenant int64, e Exporter, from, to int64) ([]Interface, error) {
	rows, err := db.QueryContext(ctx, `SELECT in_if, out_if, TOTAL(bytes) FROM flow_minutes WHERE tenant_id=? AND exporter_id=? AND ts_ms>=? AND ts_ms<? GROUP BY in_if, out_if`,
		tenant, e.ID, from, to)
	if err != nil {
		return nil, err
	}
	m := map[int64]*Interface{}
	get := func(i int64) *Interface {
		if m[i] == nil {
			m[i] = &Interface{Index: i}
		}
		return m[i]
	}
	for rows.Next() {
		var in, out int64
		var b float64
		if err := rows.Scan(&in, &out, &b); err != nil {
			rows.Close()
			return nil, err
		}
		if in > 0 {
			get(in).InBytes += b
		}
		if out > 0 {
			get(out).OutBytes += b
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(m))
	for _, i := range m {
		out = append(out, *i)
	}
	slices.SortFunc(out, func(a, b Interface) int {
		if ta, tb := a.InBytes+a.OutBytes, b.InBytes+b.OutBytes; ta != tb {
			if ta > tb {
				return -1
			}
			return 1
		}
		return int(a.Index - b.Index)
	})
	if len(out) > MaxInterfaces {
		out = out[:MaxInterfaces]
	}
	names := snmpNames(ctx, db, tenant, e.Address)
	for i := range out {
		out[i].Name = names[out[i].Index]
	}
	return out, nil
}

// snmpNames reads interface names from the last inventory of the tenant's
// SNMP device at addr, if any.
func snmpNames(ctx context.Context, db *sql.DB, tenant int64, addr string) map[int64]string {
	var raw sql.NullString
	err := db.QueryRowContext(ctx, `SELECT snapshot FROM snmp_devices WHERE tenant_id=? AND address=? AND snapshot IS NOT NULL ORDER BY id LIMIT 1`, tenant, addr).Scan(&raw)
	if err != nil || !raw.Valid {
		return nil
	}
	var snap struct {
		Interfaces []struct {
			Index       int64  `json:"index"`
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"interfaces"`
	}
	if json.Unmarshal([]byte(raw.String), &snap) != nil {
		return nil
	}
	out := map[int64]string{}
	for _, i := range snap.Interfaces {
		n := i.Name
		if n == "" {
			n = i.Description
		}
		if n != "" {
			out[i.Index] = n
		}
	}
	return out
}
