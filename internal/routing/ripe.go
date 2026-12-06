package routing

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/pqtls"
)

const providerName = "RIPEstat / RIPE RIS"
const maxBytes = 4 << 20

type RIPE struct {
	client *http.Client
	now    func() time.Time
}

func NewRIPE() *RIPE {
	// The request host and transport are fixed. Resolve once, reject private answers
	// and dial that IP. TLS still authenticates stat.ripe.net.
	d := net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{TLSClientConfig: pqtls.Client(tls.VersionTLS12), MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 45 * time.Second, TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 7 * time.Second, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil || host != "stat.ripe.net" || port != "443" {
			return nil, ErrUnavailable
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, ErrUnavailable
		}
		for _, a := range ips {
			a = a.Unmap()
			if _, err := publicPrefix(netip.PrefixFrom(a, a.BitLen()).String()); err != nil {
				return nil, ErrUnavailable
			}
		}
		for _, a := range ips {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
		}
		return nil, ErrUnavailable
	}}
	return &RIPE{client: &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, now: time.Now}
}
func (r *RIPE) Lookup(ctx context.Context, q Query) (Result, error) {
	now := r.now().UTC()
	q, err := Canonical(q, now)
	if err != nil {
		return Result{}, err
	}
	args := url.Values{"resource": {q.Resource}}
	endpoint := map[string]string{"prefix": "bgp-state", "asn": "announced-prefixes", "rpki": "rpki-validation", "events": "bgp-updates"}[q.Kind]
	at := now
	if q.At != "" {
		at, _ = time.Parse(time.RFC3339, q.At)
	}
	if q.Kind == "rpki" {
		args.Set("prefix", q.Prefix)
	}
	if q.Kind == "prefix" || q.Kind == "events" {
		args.Set("rrcs", strconv.Itoa(q.Collector))
	}
	if q.Kind == "prefix" && q.At != "" {
		args.Set("timestamp", at.Format(time.RFC3339))
	}
	if q.Kind == "events" || q.Kind == "asn" {
		window := time.Hour
		if q.Kind == "asn" {
			window = 24 * time.Hour
		}
		args.Set("starttime", at.Add(-window).Format(time.RFC3339))
		args.Set("endtime", at.Format(time.RFC3339))
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://stat.ripe.net/data/"+endpoint+"/data.json?"+args.Encode(), nil)
	if err != nil {
		return Result{}, ErrInvalid
	}
	req.Header.Set("User-Agent", "NexusNOC/0.3 passive routing (github.com/mansgaming712-hue/NexusNOC)")
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		return Result{}, ErrLimited
	}
	if resp.StatusCode != 200 {
		return Result{}, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || len(raw) > maxBytes {
		return Result{}, ErrResponse
	}
	return decode(q, endpoint, raw, r.now().UTC())
}

type entry struct {
	Source string   `json:"source_id"`
	Prefix string   `json:"target_prefix"`
	Path   []uint32 `json:"path"`
}
type wire struct {
	Resource  json.RawMessage `json:"resource"`
	Timestamp string          `json:"timestamp"`
	From      string          `json:"query_starttime"`
	To        string          `json:"query_endtime"`
	State     *[]entry        `json:"bgp_state"`
	Updates   *[]struct {
		At    string `json:"timestamp"`
		Type  string `json:"type"`
		Attrs entry  `json:"attrs"`
	} `json:"updates"`
	Prefixes *[]struct {
		Prefix  string `json:"prefix"`
		Periods []struct {
			Start string `json:"starttime"`
			End   string `json:"endtime"`
		} `json:"timelines"`
	} `json:"prefixes"`
	Prefix    string `json:"prefix"`
	Status    string `json:"status"`
	Validator string `json:"validator"`
}

func timestamp(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, ErrResponse
}
func route(q Query, e entry, at time.Time, kind string) (Route, error) {
	col, peer, ok := strings.Cut(e.Source, "-")
	n, err := strconv.Atoi(col)
	ip, iperr := netip.ParseAddr(peer)
	p, perr := netip.ParsePrefix(e.Prefix)
	want, _ := netip.ParsePrefix(q.Resource)
	if !ok || err != nil || n != q.Collector || iperr != nil || perr != nil || !want.Contains(p.Addr()) || p.Bits() < want.Bits() || p != p.Masked() || len(e.Path) > 256 {
		return Route{}, ErrResponse
	}
	out := Route{Collector: fmt.Sprintf("RRC%02d", n), Peer: ip.String(), Prefix: p.String(), At: at, Type: kind}
	if kind != "withdrawal" {
		if len(e.Path) == 0 {
			return Route{}, ErrResponse
		}
		for _, asn := range e.Path {
			if asn == 0 {
				return Route{}, ErrResponse
			}
		}
		out.Path = e.Path
		origin := e.Path[len(e.Path)-1]
		out.Origin = &origin
	}
	return out, nil
}
func decode(q Query, endpoint string, raw []byte, now time.Time) (Result, error) {
	var env struct {
		Status string `json:"status"`
		Code   int    `json:"status_code"`
		Call   string `json:"data_call_name"`
		Time   string `json:"time"`
		Data   wire   `json:"data"`
	}
	if json.Unmarshal(raw, &env) != nil || env.Status != "ok" || env.Code != 200 || env.Call != endpoint {
		return Result{}, ErrResponse
	}
	produced, err := timestamp(env.Time)
	if err != nil || produced.After(now.Add(5*time.Minute)) {
		return Result{}, ErrResponse
	}
	w := env.Data
	var resource string
	if err := json.Unmarshal(w.Resource, &resource); err != nil {
		var n uint32
		if json.Unmarshal(w.Resource, &n) != nil {
			return Result{}, ErrResponse
		}
		resource = strconv.FormatUint(uint64(n), 10)
	}
	if strings.TrimPrefix(resource, "AS") != q.Resource {
		return Result{}, ErrResponse
	}
	out := Result{Provider: providerName, Kind: q.Kind, Resource: q.Resource, Prefix: q.Prefix, Status: "available", Collected: now, Produced: produced}
	if q.Kind == "rpki" {
		out.Provider = "RIPEstat RPKI validation"
		if w.Prefix != q.Prefix {
			return Result{}, ErrResponse
		}
		states := map[string]string{"valid": "valid", "invalid_asn": "invalid", "invalid_length": "invalid", "unknown": "not_found"}
		s, ok := states[w.Status]
		if !ok {
			return Result{}, ErrResponse
		}
		out.Validation = &Validation{s, w.Status, w.Validator}
	} else if q.Kind == "prefix" {
		t, err := timestamp(w.Timestamp)
		if err != nil || t.After(now.Add(5*time.Minute)) || w.State == nil || len(*w.State) > 8192 {
			return Result{}, ErrResponse
		}
		out.Start, out.End = &t, &t
		out.Collector = fmt.Sprintf("RRC%02d", q.Collector)
		for _, raw := range *w.State {
			r, err := route(q, raw, t, "rib")
			if err != nil {
				return Result{}, err
			}
			out.Routes = append(out.Routes, r)
		}
	} else {
		from, e1 := timestamp(w.From)
		to, e2 := timestamp(w.To)
		if e1 != nil || e2 != nil || to.Before(from) || to.After(now.Add(5*time.Minute)) {
			return Result{}, ErrResponse
		}
		out.Start, out.End = &from, &to
		if q.Kind == "asn" {
			if w.Prefixes == nil {
				return Result{}, ErrResponse
			}
			for _, p := range *w.Prefixes {
				prefix, err := netip.ParsePrefix(p.Prefix)
				if err != nil || prefix != prefix.Masked() {
					return Result{}, ErrResponse
				}
				for _, period := range p.Periods {
					start, er1 := timestamp(period.Start)
					end, er2 := timestamp(period.End)
					if er1 != nil || er2 != nil || end.Before(start) || len(out.Prefixes) >= 8192 {
						return Result{}, ErrResponse
					}
					out.Prefixes = append(out.Prefixes, PrefixPeriod{prefix.String(), start, end})
				}
			}
		} else {
			out.Collector = fmt.Sprintf("RRC%02d", q.Collector)
			if w.Updates == nil || len(*w.Updates) > 8192 {
				return Result{}, ErrResponse
			}
			for _, ev := range *w.Updates {
				typ := map[string]string{"A": "announcement", "W": "withdrawal"}[ev.Type]
				at, err := timestamp(ev.At)
				if err != nil || typ == "" || at.Before(from) || at.After(to) {
					return Result{}, ErrResponse
				}
				r, err := route(q, ev.Attrs, at, typ)
				if err != nil {
					return Result{}, err
				}
				out.Routes = append(out.Routes, r)
			}
		}
	}
	if q.At == "" && (now.Sub(produced) > time.Hour || (out.End != nil && now.Sub(*out.End) > 12*time.Hour)) {
		out.Status = "stale"
		out.Reason = "provider timestamps exceed the freshness window"
	}
	summarize(&out)
	return out, nil
}
