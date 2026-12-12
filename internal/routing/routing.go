// Package routing reads passive public routing observations from a fixed data provider.
package routing

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalid     = errors.New("invalid public routing resource or time")
	ErrUnavailable = errors.New("routing provider unavailable")
	ErrLimited     = errors.New("routing provider request budget reached")
	ErrResponse    = errors.New("routing provider returned an unusable response")
)

type Query struct {
	Kind, Resource, Prefix string
	Collector              int
	At                     string
}

func publicPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return netip.Prefix{}, ErrInvalid
	}
	p = p.Masked()
	a := p.Addr()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return netip.Prefix{}, ErrInvalid
	}
	for _, reserved := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "100::/64"} {
		if netip.MustParsePrefix(reserved).Contains(a) {
			return netip.Prefix{}, ErrInvalid
		}
	}
	return p, nil
}
func Canonical(q Query, now time.Time) (Query, error) {
	if q.Collector < 0 || q.Collector > 99 {
		return q, ErrInvalid
	}
	switch q.Kind {
	case "asn", "rpki":
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(q.Resource)), "AS"), 10, 32)
		if err != nil || n == 0 || n == 23456 || (n >= 64496 && n <= 65551) || n >= 4200000000 {
			return q, ErrInvalid
		}
		q.Resource = strconv.FormatUint(n, 10)
		if q.Kind == "rpki" {
			p, err := publicPrefix(q.Prefix)
			if err != nil {
				return q, err
			}
			q.Prefix = p.String()
		} else if q.Prefix != "" {
			return q, ErrInvalid
		}
		q.Collector = 0
	case "prefix", "events":
		p, err := publicPrefix(q.Resource)
		if err != nil || q.Prefix != "" {
			return q, ErrInvalid
		}
		q.Resource = p.String()
	default:
		return q, ErrInvalid
	}
	if q.At != "" {
		if q.Kind == "rpki" {
			return q, ErrInvalid
		}
		t, err := time.Parse(time.RFC3339, q.At)
		if err != nil || t.After(now) || t.Year() < 2000 {
			return q, ErrInvalid
		}
		q.At = t.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	return q, nil
}

type Route struct {
	Collector string    `json:"collector"`
	Peer      string    `json:"peer"`
	Prefix    string    `json:"prefix"`
	Path      []uint32  `json:"path,omitempty"`
	Origin    *uint32   `json:"origin,omitempty"`
	At        time.Time `json:"at"`
	Type      string    `json:"type"`
}
type PrefixPeriod struct {
	Prefix string    `json:"prefix"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
}
type Validation struct {
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Validator string `json:"validator,omitempty"`
}
type Result struct {
	// cacheFallback distinguishes a failed refresh from a successful but old observation.
	cacheFallback bool

	Changes    []Change       `json:"changes,omitempty"`
	Visibility []Visibility   `json:"visibility,omitempty"`
	Provider   string         `json:"provider"`
	Kind       string         `json:"kind"`
	Resource   string         `json:"resource"`
	Prefix     string         `json:"prefix,omitempty"`
	Status     string         `json:"status"`
	Reason     string         `json:"reason,omitempty"`
	Collected  time.Time      `json:"retrieved_at"`
	Produced   time.Time      `json:"provider_response_at"`
	Start      *time.Time     `json:"observation_start,omitempty"`
	End        *time.Time     `json:"observation_end,omitempty"`
	Collector  string         `json:"collector,omitempty"`
	Routes     []Route        `json:"routes,omitempty"`
	Prefixes   []PrefixPeriod `json:"prefixes,omitempty"`
	Validation *Validation    `json:"validation,omitempty"`
}
type Provider interface {
	Lookup(context.Context, Query) (Result, error)
}
type cached struct {
	size int
	data Result
	at   time.Time
}
type Service struct {
	bytes    int
	Provider Provider
	Now      func() time.Time
	mu       sync.Mutex
	cache    map[Query]cached
	next     time.Time
	day      string
	calls    int
	active   int
}

func New(p Provider) *Service { return &Service{Provider: p, Now: time.Now, cache: map[Query]cached{}} }
func (s *Service) Lookup(ctx context.Context, q Query) (Result, error) {
	now := s.Now().UTC()
	q, err := Canonical(q, now)
	if err != nil {
		return Result{}, err
	}
	s.mu.Lock()
	old, found := s.cache[q]
	ttl := 5 * time.Minute
	if q.At != "" {
		ttl = 24 * time.Hour
	}
	if found && now.Sub(old.at) < ttl {
		s.mu.Unlock()
		return old.data, nil
	}
	day := now.Format("2006-01-02")
	if day != s.day {
		s.day = day
		s.calls = 0
	}
	if now.Before(s.next) || s.active >= 2 || s.calls >= 900 {
		s.mu.Unlock()
		return fallback(old, found, ErrLimited)
	}
	s.next = now.Add(time.Second)
	s.calls++
	s.active++
	s.mu.Unlock()
	data, err := s.Provider.Lookup(ctx, q)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if err != nil {
		return fallback(old, found, err)
	}
	packed, err := json.Marshal(data)
	if err != nil {
		return Result{}, ErrResponse
	}
	const maxCache = 16 << 20
	if len(packed) > maxCache {
		return data, nil
	}
	if previous, ok := s.cache[q]; ok {
		s.bytes -= previous.size
		delete(s.cache, q)
	}
	for len(s.cache) >= 128 || s.bytes+len(packed) > maxCache {
		var first Query
		var earliest time.Time
		for k, v := range s.cache {
			if earliest.IsZero() || v.at.Before(earliest) {
				first, earliest = k, v.at
			}
		}
		s.bytes -= s.cache[first].size
		delete(s.cache, first)
	}
	s.cache[q] = cached{size: len(packed), data: data, at: now}
	s.bytes += len(packed)
	return data, nil
}
func fallback(old cached, found bool, err error) (Result, error) {
	if !found {
		return Result{}, err
	}
	data := old.data
	data.cacheFallback = true
	data.Status = "stale"
	data.Reason = err.Error()
	// The previous observed verdict stays visible only as historical evidence.
	return data, nil
}
