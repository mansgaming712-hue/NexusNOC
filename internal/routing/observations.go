package routing

import (
	"slices"
	"sort"
	"time"
)

type Change struct {
	Prefix      string    `json:"prefix"`
	Collector   string    `json:"collector"`
	Peer        string    `json:"peer"`
	Earlier     time.Time `json:"earlier"`
	Later       time.Time `json:"later"`
	EarlierPath []uint32  `json:"earlier_path"`
	LaterPath   []uint32  `json:"later_path"`
	Kind        string    `json:"kind"`
}
type Visibility struct {
	Prefix  string   `json:"prefix"`
	Peers   int      `json:"peers"`
	Origins []uint32 `json:"origins"`
}

func summarize(r *Result) {
	if r.Kind == "prefix" {
		type view struct {
			peers   map[string]bool
			origins map[uint32]bool
		}
		byPrefix := map[string]*view{}
		for _, row := range r.Routes {
			v := byPrefix[row.Prefix]
			if v == nil {
				v = &view{map[string]bool{}, map[uint32]bool{}}
				byPrefix[row.Prefix] = v
			}
			v.peers[row.Collector+"/"+row.Peer] = true
			if row.Origin != nil {
				v.origins[*row.Origin] = true
			}
		}
		for prefix, v := range byPrefix {
			summary := Visibility{Prefix: prefix, Peers: len(v.peers)}
			for origin := range v.origins {
				summary.Origins = append(summary.Origins, origin)
			}
			slices.Sort(summary.Origins)
			r.Visibility = append(r.Visibility, summary)
		}
		sort.Slice(r.Visibility, func(i, j int) bool { return r.Visibility[i].Prefix < r.Visibility[j].Prefix })
	} else if r.Kind == "events" {
		sort.SliceStable(r.Routes, func(i, j int) bool { return r.Routes[i].At.Before(r.Routes[j].At) })
		type key struct{ prefix, collector, peer string }
		last := map[key]Route{}
		for _, row := range r.Routes {
			k := key{row.Prefix, row.Collector, row.Peer}
			prev, ok := last[k]
			if row.Type == "withdrawal" {
				delete(last, k)
				continue
			}
			last[k] = row
			if !ok || !row.At.After(prev.At) || slices.Equal(prev.Path, row.Path) {
				continue
			}
			kind := "path_change"
			if *prev.Origin != *row.Origin {
				kind = "origin_change"
			}
			r.Changes = append(r.Changes, Change{row.Prefix, row.Collector, row.Peer, prev.At, row.At, prev.Path, row.Path, kind})
		}
	}
}
