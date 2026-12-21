package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
)

type Site struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	Name      string `json:"name"`
	Location  string `json:"location"`
	CreatedAt int64  `json:"created_at"`
}

func (s *Store) CreateSite(ctx context.Context, x *Site) error {
	x.CreatedAt = Now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO sites(tenant_id, name, location, created_at) VALUES (?, ?, ?, ?)`, x.TenantID, x.Name, x.Location, x.CreatedAt)
	if err != nil {
		return err
	}
	x.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ListSites(ctx context.Context, tenantID int64) ([]Site, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, tenant_id, name, location, created_at FROM sites WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var x Site
		if err := rows.Scan(&x.ID, &x.TenantID, &x.Name, &x.Location, &x.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSite(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM sites WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) SiteInTenant(ctx context.Context, tenantID, id int64) bool {
	var n int
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sites WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(&n)
	return n == 1
}

type Monitor struct {
	ID        int64             `json:"id"`
	TenantID  int64             `json:"tenant_id"`
	SiteID    *int64            `json:"site_id"`
	AgentID   *int64            `json:"agent_id"` // nil: the server runs the check
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	Target    string            `json:"target"`
	Port      int               `json:"port"`
	IntervalS int               `json:"interval_s"`
	TimeoutMS int               `json:"timeout_ms"`
	Options   map[string]string `json:"options"`
	Tags      string            `json:"tags"`
	Enabled   bool              `json:"enabled"`
	Demo      bool              `json:"demo"`
	CreatedAt int64             `json:"created_at"`
}

const monitorCols = `id, tenant_id, site_id, name, kind, target, port, interval_s, timeout_ms, options, tags, enabled, demo, created_at, agent_id`

func scanMonitor(sc interface{ Scan(...any) error }) (*Monitor, error) {
	var m Monitor
	var site, agent sql.NullInt64
	var opts string
	var en, demo int
	err := sc.Scan(&m.ID, &m.TenantID, &site, &m.Name, &m.Kind, &m.Target, &m.Port, &m.IntervalS, &m.TimeoutMS, &opts, &m.Tags, &en, &demo, &m.CreatedAt, &agent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if site.Valid {
		m.SiteID = &site.Int64
	}
	if agent.Valid {
		m.AgentID = &agent.Int64
	}
	m.Enabled, m.Demo = en == 1, demo == 1
	m.Options = map[string]string{}
	_ = json.Unmarshal([]byte(opts), &m.Options)
	return &m, nil
}

func (s *Store) CreateMonitor(ctx context.Context, m *Monitor) error {
	m.CreatedAt = Now()
	opts, _ := json.Marshal(m.Options)
	res, err := s.DB.ExecContext(ctx, `INSERT INTO monitors(id, tenant_id, site_id, name, kind, target, port, interval_s, timeout_ms, options, tags, enabled, demo, created_at, agent_id) VALUES ((SELECT last_id+1 FROM object_sequences WHERE kind='monitors'), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.TenantID, m.SiteID, m.Name, m.Kind, m.Target, m.Port, m.IntervalS, m.TimeoutMS, string(opts), m.Tags, b2i(m.Enabled), b2i(m.Demo), m.CreatedAt, m.AgentID)
	if err != nil {
		return err
	}
	m.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateMonitor(ctx context.Context, m *Monitor) error {
	opts, _ := json.Marshal(m.Options)
	return affected(s.DB.ExecContext(ctx, `UPDATE monitors SET site_id = ?, name = ?, kind = ?, target = ?, port = ?, interval_s = ?, timeout_ms = ?, options = ?, tags = ?, enabled = ?, agent_id = ? WHERE id = ? AND tenant_id = ?`,
		m.SiteID, m.Name, m.Kind, m.Target, m.Port, m.IntervalS, m.TimeoutMS, string(opts), m.Tags, b2i(m.Enabled), m.AgentID, m.ID, m.TenantID))
}

func (s *Store) GetMonitor(ctx context.Context, tenantID, id int64) (*Monitor, error) {
	return scanMonitor(s.DB.QueryRowContext(ctx, `SELECT `+monitorCols+` FROM monitors WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) DeleteMonitor(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM monitors WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListMonitors(ctx context.Context, tenantID int64) ([]Monitor, error) {
	return s.queryMonitors(ctx, `SELECT `+monitorCols+` FROM monitors WHERE tenant_id = ? ORDER BY name`, tenantID)
}

// AllEnabledMonitors is for the scheduler only (it runs every tenant's checks).
func (s *Store) AllEnabledMonitors(ctx context.Context) ([]Monitor, error) {
	return s.queryMonitors(ctx, `SELECT `+monitorCols+` FROM monitors WHERE enabled = 1`)
}

func (s *Store) queryMonitors(ctx context.Context, q string, args ...any) ([]Monitor, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Monitor
	for rows.Next() {
		m, err := scanMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (s *Store) CountMonitors(ctx context.Context, tenantID int64) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitors WHERE tenant_id = ?`, tenantID).Scan(&n)
	return n, err
}

// SampleRow is one stored measurement. RTTus is nil for failed attempts.
type SampleRow struct {
	TenantID  int64  `json:"-"` // ownership captured when the probe was scheduled
	MonitorID int64  `json:"monitor_id"`
	TS        int64  `json:"ts"`
	OK        bool   `json:"ok"`
	RTTus     *int64 `json:"rtt_us"`
	Error     string `json:"error,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// InsertSamples writes a batch in one transaction.
func (s *Store) InsertSamples(ctx context.Context, rows []SampleRow) (int64, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	st, err := tx.PrepareContext(ctx, `INSERT INTO samples(monitor_id, ts, ok, rtt_us, error, detail)
		SELECT id, ?, ?, ?, ?, ? FROM monitors WHERE id=? AND tenant_id=?`)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	var written int64
	for _, r := range rows {
		res, err := st.ExecContext(ctx, r.TS, b2i(r.OK), r.RTTus, r.Error, r.Detail, r.MonitorID, r.TenantID)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		written += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return written, nil
}

// Samples returns samples of a tenant's monitor in [from, to), oldest first.
func (s *Store) Samples(ctx context.Context, tenantID, monitorID, from, to int64, limit int) ([]SampleRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT s.monitor_id, s.ts, s.ok, s.rtt_us, s.error, s.detail FROM samples s JOIN monitors m ON m.id = s.monitor_id
		WHERE m.tenant_id = ? AND s.monitor_id = ? AND s.ts >= ? AND s.ts < ? ORDER BY s.ts DESC LIMIT ?`, tenantID, monitorID, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SampleRow
	for rows.Next() {
		var r SampleRow
		var ok int
		var rtt sql.NullInt64
		if err := rows.Scan(&r.MonitorID, &r.TS, &ok, &rtt, &r.Error, &r.Detail); err != nil {
			return nil, err
		}
		r.OK = ok == 1
		if rtt.Valid {
			v := rtt.Int64
			r.RTTus = &v
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

type Rollup struct {
	MonitorID int64  `json:"monitor_id"`
	Bucket    int64  `json:"bucket"`
	Sent      int    `json:"sent"`
	Recv      int    `json:"recv"`
	MinUS     *int64 `json:"min_us"`
	MaxUS     *int64 `json:"max_us"`
	AvgUS     *int64 `json:"avg_us"`
	P95US     *int64 `json:"p95_us"`
}

// RollupBucketMS is the aggregate width.
const RollupBucketMS = 5 * 60 * 1000

// BuildRollups aggregates complete 5-minute buckets in [from, to) from raw
// samples. Re-running is idempotent (upsert).
func (s *Store) BuildRollups(ctx context.Context, from, to int64) (int, error) {
	return s.buildRollups(ctx, 0, from, to)
}

// BuildMonitorRollups is BuildRollups for one monitor, used to cover samples
// that were stored after the regular rollup window had passed them.
func (s *Store) BuildMonitorRollups(ctx context.Context, monitorID, from, to int64) (int, error) {
	return s.buildRollups(ctx, monitorID, from, to)
}

func (s *Store) buildRollups(ctx context.Context, monitorID, from, to int64) (int, error) {
	from -= from % RollupBucketMS
	to -= to % RollupBucketMS
	var rows *sql.Rows
	var err error
	if monitorID > 0 {
		rows, err = s.DB.QueryContext(ctx, `SELECT monitor_id, ts, ok, rtt_us FROM samples WHERE monitor_id = ? AND ts >= ? AND ts < ? ORDER BY ts`, monitorID, from, to)
	} else {
		rows, err = s.DB.QueryContext(ctx, `SELECT monitor_id, ts, ok, rtt_us FROM samples WHERE ts >= ? AND ts < ? ORDER BY monitor_id, ts`, from, to)
	}
	if err != nil {
		return 0, err
	}
	type key struct{ m, b int64 }
	agg := map[key][]int64{}
	sent := map[key]int{}
	for rows.Next() {
		var m, ts int64
		var ok int
		var rtt sql.NullInt64
		if err := rows.Scan(&m, &ts, &ok, &rtt); err != nil {
			_ = rows.Close()
			return 0, err
		}
		k := key{m, ts - ts%RollupBucketMS}
		sent[k]++
		if ok == 1 && rtt.Valid {
			agg[k] = append(agg[k], rtt.Int64)
		} else if _, exists := agg[k]; !exists {
			agg[k] = nil
		}
	}
	_ = rows.Close()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	n := 0
	for k, v := range agg {
		r := Rollup{MonitorID: k.m, Bucket: k.b, Sent: sent[k], Recv: len(v)}
		if len(v) > 0 {
			sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
			var sum int64
			for _, x := range v {
				sum += x
			}
			mn, mx, avg := v[0], v[len(v)-1], sum/int64(len(v))
			idx := (95*len(v) + 99) / 100
			if idx < 1 {
				idx = 1
			}
			p95 := v[idx-1]
			r.MinUS, r.MaxUS, r.AvgUS, r.P95US = &mn, &mx, &avg, &p95
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rollups(monitor_id, bucket, sent, recv, min_us, max_us, avg_us, p95_us) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(monitor_id, bucket) DO UPDATE SET sent = excluded.sent, recv = excluded.recv, min_us = excluded.min_us, max_us = excluded.max_us, avg_us = excluded.avg_us, p95_us = excluded.p95_us`,
			r.MonitorID, r.Bucket, r.Sent, r.Recv, r.MinUS, r.MaxUS, r.AvgUS, r.P95US); err != nil {
			return 0, err
		}
		n++
	}
	return n, tx.Commit()
}

func (s *Store) Rollups(ctx context.Context, tenantID, monitorID, from, to int64) ([]Rollup, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT r.monitor_id, r.bucket, r.sent, r.recv, r.min_us, r.max_us, r.avg_us, r.p95_us FROM rollups r JOIN monitors m ON m.id = r.monitor_id
		WHERE m.tenant_id = ? AND r.monitor_id = ? AND r.bucket >= ? AND r.bucket < ? ORDER BY r.bucket`, tenantID, monitorID, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rollup
	for rows.Next() {
		var r Rollup
		var mn, mx, avg, p95 sql.NullInt64
		if err := rows.Scan(&r.MonitorID, &r.Bucket, &r.Sent, &r.Recv, &mn, &mx, &avg, &p95); err != nil {
			return nil, err
		}
		pick := func(n sql.NullInt64) *int64 {
			if !n.Valid {
				return nil
			}
			v := n.Int64
			return &v
		}
		r.MinUS, r.MaxUS, r.AvgUS, r.P95US = pick(mn), pick(mx), pick(avg), pick(p95)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Retention deletes raw samples older than rawBefore and rollups/snapshots
// older than aggBefore. Returns rows removed.
func (s *Store) Retention(ctx context.Context, rawBefore, aggBefore int64) (int64, error) {
	var total int64
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{`DELETE FROM samples WHERE ts < ?`, rawBefore},
		{`DELETE FROM rollups WHERE bucket < ?`, aggBefore},
		{`DELETE FROM mtr_snapshots WHERE ts < ?`, rawBefore},
		{`DELETE FROM route_changes WHERE ts < ?`, aggBefore},
		{`DELETE FROM deliveries WHERE ts < ?`, aggBefore},
	} {
		res, err := s.DB.ExecContext(ctx, q.sql, q.arg)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// StorageStats reports row counts and database size for the health page.
func (s *Store) StorageStats(ctx context.Context) (map[string]int64, error) {
	out := map[string]int64{}
	for _, t := range []string{"samples", "rollups", "mtr_snapshots", "route_changes", "incidents", "audit_log", "deliveries"} {
		var n int64
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t).Scan(&n); err != nil { // #nosec G202 -- fixed table names
			return nil, err
		}
		out[t] = n
	}
	var pages, size int64
	_ = s.DB.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages)
	_ = s.DB.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&size)
	out["db_bytes"] = pages * size
	return out, nil
}

type MTRTarget struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	Name      string `json:"name"`
	Target    string `json:"target"`
	IPv6      bool   `json:"ipv6"`
	IntervalS int    `json:"interval_s"`
	MaxHops   int    `json:"max_hops"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
}

const mtrCols = `id, tenant_id, name, target, ipv6, interval_s, max_hops, enabled, created_at`

func scanMTR(sc interface{ Scan(...any) error }) (*MTRTarget, error) {
	var t MTRTarget
	var v6, en int
	err := sc.Scan(&t.ID, &t.TenantID, &t.Name, &t.Target, &v6, &t.IntervalS, &t.MaxHops, &en, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	t.IPv6, t.Enabled = v6 == 1, en == 1
	return &t, err
}

// MTR holds one raw socket per active target. Storage admission is atomic across API clients.
const MaxMTRPerTenant = 64
const MaxMTRTargets = 256

var ErrMTRCapacity = errors.New("MTR target limit reached")

func (s *Store) CreateMTRTarget(ctx context.Context, t *MTRTarget) error {
	t.CreatedAt = Now()
	err := s.DB.QueryRowContext(ctx, `INSERT INTO mtr_targets(id,tenant_id,name,target,ipv6,interval_s,max_hops,enabled,created_at)
		SELECT last_id+1,?,?,?,?,?,?,?,? FROM object_sequences WHERE kind='mtr_targets'
		AND (SELECT count(*) FROM mtr_targets WHERE tenant_id=?) < ?
		AND (SELECT count(*) FROM mtr_targets) < ? RETURNING id`,
		t.TenantID, t.Name, t.Target, b2i(t.IPv6), t.IntervalS, t.MaxHops, b2i(t.Enabled), t.CreatedAt, t.TenantID, MaxMTRPerTenant, MaxMTRTargets).Scan(&t.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMTRCapacity
	}
	return err
}

func (s *Store) GetMTRTarget(ctx context.Context, tenantID, id int64) (*MTRTarget, error) {
	return scanMTR(s.DB.QueryRowContext(ctx, `SELECT `+mtrCols+` FROM mtr_targets WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) ListMTRTargets(ctx context.Context, tenantID int64) ([]MTRTarget, error) {
	return s.queryMTR(ctx, `SELECT `+mtrCols+` FROM mtr_targets WHERE tenant_id = ? ORDER BY name`, tenantID)
}

func (s *Store) AllEnabledMTRTargets(ctx context.Context) ([]MTRTarget, error) {
	return s.queryMTR(ctx, `SELECT `+mtrCols+` FROM
		(SELECT *, row_number() OVER (PARTITION BY tenant_id ORDER BY id) AS rank FROM mtr_targets WHERE enabled=1)
		WHERE rank<=? ORDER BY rank,id LIMIT ?`, MaxMTRPerTenant, MaxMTRTargets)
}

func (s *Store) queryMTR(ctx context.Context, q string, args ...any) ([]MTRTarget, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MTRTarget
	for rows.Next() {
		t, err := scanMTR(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteMTRTarget(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `DELETE FROM mtr_targets WHERE id = ? AND tenant_id = ?`, id, tenantID))
}

func (s *Store) SaveMTRSnapshot(ctx context.Context, tenantID, targetID, ts int64, data []byte) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO mtr_snapshots(target_id, ts, data) SELECT id, ?, ? FROM mtr_targets WHERE id=? AND tenant_id=?`, ts, string(data), targetID, tenantID)
	return err
}

type MTRSnapshotRow struct {
	TS   int64           `json:"ts"`
	Data json.RawMessage `json:"data"`
}

func (s *Store) MTRHistory(ctx context.Context, tenantID, targetID, from, to int64, limit int) ([]MTRSnapshotRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT x.ts, x.data FROM mtr_snapshots x JOIN mtr_targets t ON t.id = x.target_id
		WHERE t.tenant_id = ? AND x.target_id = ? AND x.ts >= ? AND x.ts < ? ORDER BY x.ts DESC LIMIT ?`, tenantID, targetID, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MTRSnapshotRow
	for rows.Next() {
		var r MTRSnapshotRow
		var d string
		if err := rows.Scan(&r.TS, &d); err != nil {
			return nil, err
		}
		r.Data = json.RawMessage(d)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SaveRouteChange(ctx context.Context, tenantID, targetID, ts int64, ttl int, before, after, reason string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO route_changes(target_id, ts, ttl, before, after, reason) SELECT id, ?, ?, ?, ?, ? FROM mtr_targets WHERE id=? AND tenant_id=?`, ts, ttl, before, after, reason, targetID, tenantID)
	return err
}

type RouteChangeRow struct {
	TargetID int64  `json:"target_id"`
	TS       int64  `json:"ts"`
	TTL      int    `json:"ttl"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Reason   string `json:"reason"`
}

func (s *Store) RouteChanges(ctx context.Context, tenantID, targetID int64, limit int) ([]RouteChangeRow, error) {
	return s.RouteChangesBetween(ctx, tenantID, targetID, 0, 1<<63-1, limit)
}

func (s *Store) RouteChangesBetween(ctx context.Context, tenantID, targetID, from, to int64, limit int) ([]RouteChangeRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT c.target_id, c.ts, c.ttl, c.before, c.after, c.reason FROM route_changes c JOIN mtr_targets t ON t.id = c.target_id
		WHERE t.tenant_id = ? AND c.target_id = ? AND c.ts>=? AND c.ts<? ORDER BY c.ts DESC,c.id DESC LIMIT ?`, tenantID, targetID, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RouteChangeRow
	for rows.Next() {
		var r RouteChangeRow
		if err := rows.Scan(&r.TargetID, &r.TS, &r.TTL, &r.Before, &r.After, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Counts is the number of attempts and successes in a time range.
type Counts struct {
	Sent   int64  `json:"sent"`
	OK     int64  `json:"ok"`
	Source string `json:"source"` // "raw" or "rollup"
}

// CountSamples counts raw attempts for a monitor in [from, to).
func (s *Store) CountSamples(ctx context.Context, tenantID, monitorID, from, to int64) (Counts, error) {
	c := Counts{Source: "raw"}
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(s.ok), 0) FROM samples s JOIN monitors m ON m.id = s.monitor_id
		WHERE m.tenant_id = ? AND s.monitor_id = ? AND s.ts >= ? AND s.ts < ?`, tenantID, monitorID, from, to).Scan(&c.Sent, &c.OK)
	return c, err
}

// CountRollups sums 5-minute aggregates for a monitor in [from, to).
func (s *Store) CountRollups(ctx context.Context, tenantID, monitorID, from, to int64) (Counts, error) {
	c := Counts{Source: "rollup"}
	err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(r.sent), 0), COALESCE(SUM(r.recv), 0) FROM rollups r JOIN monitors m ON m.id = r.monitor_id
		WHERE m.tenant_id = ? AND r.monitor_id = ? AND r.bucket >= ? AND r.bucket < ?`, tenantID, monitorID, from, to).Scan(&c.Sent, &c.OK)
	return c, err
}

// OldestSample returns the timestamp of the oldest raw sample (0 if none).
func (s *Store) OldestSample(ctx context.Context) int64 {
	var ts sql.NullInt64
	_ = s.DB.QueryRowContext(ctx, `SELECT MIN(ts) FROM samples`).Scan(&ts)
	return ts.Int64
}
