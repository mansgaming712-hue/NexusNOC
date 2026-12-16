package routing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type Watch struct {
	ID        int64           `json:"id"`
	Prefix    string          `json:"prefix"`
	Kind      string          `json:"kind"`
	Collector int             `json:"collector"`
	ASN       uint32          `json:"expected_asn"`
	Status    string          `json:"status"`
	Attempted int64           `json:"attempted_ms"`
	Observed  int64           `json:"observed_ms"`
	Evidence  json.RawMessage `json:"evidence"`
}

func (w Watch) query() (Query, error) {
	q := Query{Kind: w.Kind, Resource: w.Prefix, Collector: w.Collector}
	if w.Kind != "prefix" && w.Kind != "events" && w.Kind != "rpki" {
		return q, ErrInvalid
	}
	if w.Kind == "events" && w.ASN != 0 {
		return q, ErrInvalid
	}
	if w.ASN != 0 {
		if _, err := Canonical(Query{Kind: "asn", Resource: strconv.FormatUint(uint64(w.ASN), 10)}, time.Now()); err != nil {
			return q, err
		}
	}
	if w.Kind == "rpki" {
		if w.Collector != 0 || w.ASN == 0 {
			return q, ErrInvalid
		}
		q.Resource = strconv.FormatUint(uint64(w.ASN), 10)
		q.Prefix = w.Prefix
	}
	return Canonical(q, time.Now())
}

type Signals struct {
	Source  string             `json:"source"`
	Scope   string             `json:"scope"`
	At      int64              `json:"at_ms"`
	Values  map[string]float64 `json:"values"`
	Origins []uint32           `json:"origins,omitempty"`
	Example string             `json:"example,omitempty"`
}

func signals(w Watch, r Result) Signals {
	s := Signals{Source: r.Provider, Scope: r.Collector, Values: map[string]float64{}}
	if r.Status != "available" {
		return s
	}
	if w.Kind == "rpki" {
		if r.Validation == nil || (r.Validation.State != "invalid" && r.Validation.State != "valid") {
			return s
		}
		s.At = r.Produced.UnixMilli()
		s.Scope = fmt.Sprintf("AS%d", w.ASN)
		s.Example = r.Validation.Reason
		s.Values["bgp_rpki_invalid"] = 0
		if r.Validation.State == "invalid" {
			s.Values["bgp_rpki_invalid"] = 1
		}
		return s
	}
	if r.End == nil {
		return s
	}
	s.At = r.End.UnixMilli()
	if w.Kind == "prefix" {
		for _, v := range r.Visibility {
			if v.Prefix != w.Prefix {
				continue
			}
			s.Values["bgp_visible_peers"] = float64(v.Peers)
			if len(v.Origins) > 0 {
				s.Origins = v.Origins
				s.Values["bgp_origin_count"] = float64(len(v.Origins))
				if w.ASN != 0 {
					s.Values["bgp_unexpected_origin"] = 0
					for _, a := range v.Origins {
						if a != w.ASN {
							s.Values["bgp_unexpected_origin"] = 1
						}
					}
				}
			}
		}
		return s
	}
	if r.Start == nil || !r.End.After(*r.Start) {
		return s
	}
	s.Values["bgp_withdrawals"] = 0
	s.Values["bgp_path_changes"] = 0
	s.Values["bgp_more_specifics"] = 0
	base, err := netip.ParsePrefix(w.Prefix)
	if err != nil {
		return s
	}
	more := map[string]bool{}
	for _, x := range r.Routes {
		p, err := netip.ParsePrefix(x.Prefix)
		if err != nil || !base.Contains(p.Addr()) || p.Bits() < base.Bits() {
			continue
		}
		if x.Type == "withdrawal" {
			s.Values["bgp_withdrawals"]++
		} else if p.Bits() > base.Bits() {
			more[x.Prefix] = true
		}
		s.Example = fmt.Sprintf("%s %s · %s · %s", x.Type, x.Prefix, x.Peer, x.At.UTC().Format(time.RFC3339))
	}
	for _, c := range r.Changes {
		p, err := netip.ParsePrefix(c.Prefix)
		if err == nil && p.Bits() >= base.Bits() && base.Contains(p.Addr()) {
			s.Values["bgp_path_changes"]++
		}
	}
	s.Values["bgp_more_specifics"] = float64(len(more))
	return s
}

var ErrWatchLimit = errors.New("watch already exists or watch capacity reached")

type Watches struct {
	mu      sync.Mutex
	Forget  func(int64, int64)
	DB      *sql.DB
	Routing *Service
	Observe func(context.Context, int64, Watch, Signals)
}

func (a *Watches) Add(ctx context.Context, t int64, w Watch) (int64, error) {
	q, err := w.query()
	if err != nil {
		return 0, err
	}
	prefix := q.Resource
	if q.Kind == "rpki" {
		prefix = q.Prefix
	}
	var id int64
	err = a.DB.QueryRowContext(ctx, `INSERT INTO routing_watches(tenant_id,prefix,kind,collector,expected_asn)
 SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM routing_watches WHERE tenant_id=?)<8 AND (SELECT COUNT(*) FROM routing_watches)<32
 ON CONFLICT DO NOTHING RETURNING id`, t, prefix, q.Kind, q.Collector, w.ASN, t).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrWatchLimit
	}
	return id, err
}
func (a *Watches) List(ctx context.Context, t int64) ([]Watch, error) {
	rows, err := a.DB.QueryContext(ctx, `SELECT id,prefix,kind,collector,expected_asn,status,attempted_ms,observed_ms,evidence FROM routing_watches WHERE tenant_id=? ORDER BY id`, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Watch{}
	for rows.Next() {
		var w Watch
		var raw string
		if err := rows.Scan(&w.ID, &w.Prefix, &w.Kind, &w.Collector, &w.ASN, &w.Status, &w.Attempted, &w.Observed, &raw); err != nil {
			return nil, err
		}
		w.Evidence = json.RawMessage(raw)
		out = append(out, w)
	}
	return out, rows.Err()
}
func (a *Watches) Remove(ctx context.Context, t, id int64) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	res, err := a.DB.ExecContext(ctx, "DELETE FROM routing_watches WHERE tenant_id=? AND id=?", t, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if n > 0 && a.Forget != nil {
		a.Forget(t, id)
	}
	return n > 0, err
}

func (a *Watches) Tick(ctx context.Context, now time.Time) error {
	var w Watch
	var t int64
	lease := now.Add(time.Minute).UnixMilli()
	err := a.DB.QueryRowContext(ctx, `UPDATE routing_watches SET due_ms=?,attempted_ms=? WHERE id=(SELECT id FROM routing_watches WHERE due_ms<=? ORDER BY due_ms,id LIMIT 1) RETURNING id,tenant_id,prefix,kind,collector,expected_asn,observed_ms`, lease, now.UnixMilli(), now.UnixMilli()).Scan(&w.ID, &t, &w.Prefix, &w.Kind, &w.Collector, &w.ASN, &w.Observed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	q, err := w.query()
	if err != nil {
		return err
	}
	result, lookupErr := a.Routing.Lookup(ctx, q)
	state := result.Status
	due := now.Add(time.Hour)
	if lookupErr != nil || result.cacheFallback {
		due = now.Add(15 * time.Minute)
	}
	if lookupErr != nil {
		state = "unavailable"
		if errors.Is(lookupErr, ErrLimited) {
			state = "rate_limited"
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := signals(w, result)
	if s.At <= w.Observed || len(s.Values) == 0 {
		if state == "available" && len(s.Values) == 0 {
			state = "no_evidence"
		}
		res, err := a.DB.ExecContext(ctx, "UPDATE routing_watches SET status=?,due_ms=? WHERE id=? AND tenant_id=? AND due_ms=?", state, due.UnixMilli(), w.ID, t, lease)
		if err == nil && len(s.Values) == 0 && a.Observe != nil {
			if n, _ := res.RowsAffected(); n == 1 {
				a.Observe(ctx, t, w, s)
			}
		}
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	res, err := a.DB.ExecContext(ctx, "UPDATE routing_watches SET status=?,due_ms=?,observed_ms=?,evidence=? WHERE id=? AND tenant_id=? AND due_ms=?", state, due.UnixMilli(), s.At, string(raw), w.ID, t, lease)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 1 && a.Observe != nil {
		a.Observe(ctx, t, w, s)
	}
	return err
}
func (a *Watches) Run(ctx context.Context, onError func(error)) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := a.Tick(ctx, now); err != nil && ctx.Err() == nil {
				onError(err)
			}
		}
	}
}
