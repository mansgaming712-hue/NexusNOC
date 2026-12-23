package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/routing"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

type evidenceEvent struct {
	At          int64  `json:"at_ms"`
	Source      string `json:"source"`
	Subject     string `json:"subject"`
	Observation string `json:"observation"`
}

func monitorEvidence(m store.Monitor, loss []store.Rollup, incidents []store.Incident, from, to int64) []evidenceEvent {
	events := []evidenceEvent{}
	for _, b := range loss {
		note := fmt.Sprintf("%d of %d checks failed in five minutes", b.Sent-b.Recv, b.Sent)
		if b.P95US != nil {
			note += fmt.Sprintf("; successful check p95 %.2f ms", float64(*b.P95US)/1000)
		}
		events = append(events, evidenceEvent{b.Bucket, "Monitor rollup", m.Name, note})
	}
	for _, i := range incidents {
		if i.OpenedAt >= from && i.OpenedAt < to {
			events = append(events, evidenceEvent{i.OpenedAt, "Incident log", m.Name, "Opened: " + i.Title})
		}
		if i.ResolvedAt > 0 && i.ResolvedAt >= from && i.ResolvedAt < to {
			events = append(events, evidenceEvent{i.ResolvedAt, "Incident log", m.Name, "Resolved: " + i.Title})
		}
	}
	return events
}

func optionalID(r *http.Request, key string) (int64, error) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return 0, nil
	}
	id, err := strconv.ParseInt(raw, 10, 63)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("invalid %s", key)
	}
	return id, nil
}

func (s *Server) addEvidence(w http.ResponseWriter, r *http.Request, out map[string]any, events []evidenceEvent, from, to int64) bool {
	t := getP(r).TenantID
	device, e1 := optionalID(r, "device_id")
	index, e2 := optionalID(r, "if_index")
	if e1 != nil || e2 != nil || (device == 0) != (index == 0) || index > 2147483647 {
		bad(w, "choose a device and a positive interface index together")
		return false
	}
	if device != 0 {
		d, err := s.SNMP.Device(r.Context(), t, device)
		if err != nil {
			storeErr(w, s, err)
			return false
		}
		rows, err := s.SNMP.History(r.Context(), t, device, index, 32, to)
		if err != nil {
			storeErr(w, s, err)
			return false
		}
		for _, v := range rows {
			if v.At < from || (v.InUtil == nil && v.OutUtil == nil) {
				continue
			}
			in, egress := "unavailable", "unavailable"
			if v.InUtil != nil {
				in = fmt.Sprintf("%.2f%%", *v.InUtil)
			}
			if v.OutUtil != nil {
				egress = fmt.Sprintf("%.2f%%", *v.OutUtil)
			}
			events = append(events, evidenceEvent{v.At, "SNMP interface counters", fmt.Sprintf("%s · ifIndex %d %s", d.Name, index, v.Name), "Ingress " + in + ", egress " + egress})
		}
	}
	if prefix := r.URL.Query().Get("routing_prefix"); prefix != "" {
		now := time.Now().UTC()
		end := time.UnixMilli(to).UTC()
		if end.After(now) {
			end = now
		}
		q, err := routing.Canonical(routing.Query{Kind: "events", Resource: prefix, At: end.Format(time.RFC3339)}, now)
		if err != nil {
			bad(w, "enter a public routing prefix and supported report time")
			return false
		}
		status := "rate_limited"
		if s.routingRate.allow(idStr(t)) {
			result, err := s.Routing.Lookup(r.Context(), q)
			switch {
			case errors.Is(err, routing.ErrLimited):
				status = "rate_limited"
			case err != nil:
				status = "unavailable"
			default:
				status = result.Status
				// The provider sorts by observation time. Select the latest applicable observations.
				count := 0
				for i := len(result.Routes) - 1; i >= 0 && count < 50; i-- {
					route := result.Routes[i]
					at := route.At.UnixMilli()
					if at < from || at >= to || route.At.Before(end.Add(-time.Hour)) || route.At.After(end) {
						continue
					}
					note := route.Type + " · peer " + route.Peer
					if len(route.Path) > 0 {
						note += fmt.Sprintf(" · AS path %v", route.Path)
					}
					events = append(events, evidenceEvent{at, result.Provider + " / " + route.Collector, route.Prefix, note})
					count++
				}
			}
		}
		out["routing_evidence"] = map[string]any{"prefix": q.Resource, "collector": "RRC00", "status": status, "from_ms": end.Add(-time.Hour).UnixMilli(), "to_ms": end.UnixMilli()}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].At < events[j].At })
	out["timeline"] = events
	return true
}
