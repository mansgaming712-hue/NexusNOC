package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Publication is returned only by the tenant's administration endpoint.
type Publication struct {
	Key   string `json:"key,omitempty"`
	Label string `json:"label,omitempty"`
}

func (s *Store) Publication(ctx context.Context, tenantID, id int64) (Publication, error) {
	var p Publication
	err := s.DB.QueryRowContext(ctx, `SELECT coalesce(public_key,''), public_label FROM monitors WHERE tenant_id=? AND id=?`, tenantID, id).Scan(&p.Key, &p.Label)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *Store) Publish(ctx context.Context, tenantID, id int64, key, label string) (Publication, error) {
	var p Publication
	err := s.DB.QueryRowContext(ctx, `UPDATE monitors SET public_key=coalesce(public_key,?), public_label=? WHERE tenant_id=? AND id=? RETURNING public_key, public_label`, key, label, tenantID, id).Scan(&p.Key, &p.Label)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func (s *Store) Unpublish(ctx context.Context, tenantID, id int64) error {
	return affected(s.DB.ExecContext(ctx, `UPDATE monitors SET public_key=NULL, public_label='' WHERE tenant_id=? AND id=?`, tenantID, id))
}

// PublicStatus is the entire anonymous response. Keep its fields independent of Monitor.
type PublicStatus struct {
	Label      string `json:"label"`
	Status     string `json:"status"`
	ObservedAt *int64 `json:"observed_at"`
	Source     string `json:"source"`
	Demo       bool   `json:"demo"`
}

func (s *Store) PublicStatus(ctx context.Context, key string, now time.Time) (PublicStatus, error) {
	p := PublicStatus{Status: "unavailable", Source: "local_probe"}
	var enabled bool
	var interval, timeout int64
	var ok sql.NullBool
	err := s.DB.QueryRowContext(ctx, `SELECT m.public_label, m.enabled, m.demo, m.interval_s, m.timeout_ms, s.ts, s.ok
		FROM monitors m LEFT JOIN samples s ON s.rowid=(SELECT rowid FROM samples WHERE monitor_id=m.id ORDER BY ts DESC, rowid DESC LIMIT 1)
		WHERE m.public_key=?`, key).Scan(&p.Label, &enabled, &p.Demo, &interval, &timeout, &p.ObservedAt, &ok)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	switch {
	case !enabled:
		p.Status = "paused"
	case p.ObservedAt == nil || !ok.Valid:
	case *p.ObservedAt > now.UnixMilli() || now.UnixMilli()-*p.ObservedAt > 2*interval*1000+timeout:
	case ok.Bool:
		p.Status = "up"
	default:
		p.Status = "down"
	}
	return p, nil
}
