package mtr

import (
	"math"
	"sort"
	"sync"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/stats"
)

// Window is how many recent rounds feed the per-hop statistics.
const Window = 100

// Hop is the accumulated view of one TTL.
type Hop struct {
	TTL      int            `json:"ttl"`
	Addrs    map[string]int `json:"addrs"`         // responder -> replies in window (more than one = ECMP or instability)
	Primary  string         `json:"primary"`       // most frequent responder
	Hostname string         `json:"hostname"`      // reverse DNS of Primary (empty if none)
	ASN      string         `json:"asn,omitempty"` // e.g. "AS13335"
	ASOwner  string         `json:"as_owner,omitempty"`
	Summary  stats.Summary  `json:"summary"`
	Note     string         `json:"note,omitempty"` // interpretation, e.g. rate limiting
	samples  *stats.Ring
	seen     *addrRing
}

// RouteChange records a change in the responding path.
type RouteChange struct {
	At     time.Time `json:"at"`
	TTL    int       `json:"ttl"`
	Before string    `json:"before"`
	After  string    `json:"after"`
	Reason string    `json:"reason"`
}

// Snapshot is a consistent copy of a session's state for the API.
type Snapshot struct {
	Target       string        `json:"target"`
	Address      string        `json:"address"`
	Rounds       int           `json:"rounds"`
	DestTTL      int           `json:"dest_ttl"` // 0 = destination not reached yet
	Hops         []Hop         `json:"hops"`
	Changes      []RouteChange `json:"changes"`
	EndToEndLoss *float64      `json:"end_to_end_loss_pct"` // loss at the destination hop only
	Confidence   string        `json:"confidence"`
	Limitations  []string      `json:"limitations"`
	Updated      time.Time     `json:"updated"`
}

// Session accumulates rounds for one destination. Safe for concurrent use.
type Session struct {
	mu      sync.Mutex
	target  string
	address string
	rounds  int
	destTTL int
	hops    map[int]*Hop
	changes []RouteChange
	updated time.Time
	enrich  map[string]Enrichment
}

// Enrichment is reverse DNS and ASN data for one responder.
type Enrichment struct {
	Hostname string `json:"hostname"`
	ASN      string `json:"asn"`
	Owner    string `json:"owner"`
}

// NewSession creates an empty session.
func NewSession(target, address string) *Session {
	return &Session{target: target, address: address, hops: map[int]*Hop{}, enrich: map[string]Enrichment{}}
}

type addrRing struct {
	buf  []string
	next int
	full bool
}

func (r *addrRing) add(s string) {
	r.buf[r.next] = s
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
}

func (r *addrRing) counts() map[string]int {
	n := r.next
	if r.full {
		n = len(r.buf)
	}
	m := map[string]int{}
	for _, a := range r.buf[:n] {
		if a != "" {
			m[a]++
		}
	}
	return m
}

// Record adds one round. Replies past the first TTL that reached the
// destination are ignored for that round.
func (s *Session) Record(at time.Time, replies []Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rounds++
	s.updated = at
	reachedAt := 0
	for _, r := range replies {
		if r.Reached {
			reachedAt = r.TTL
			break
		}
	}
	if reachedAt > 0 && s.destTTL != 0 && reachedAt != s.destTTL {
		s.changes = appendChange(s.changes, RouteChange{At: at, TTL: reachedAt, Before: itoa(s.destTTL) + " hops", After: itoa(reachedAt) + " hops", Reason: "path length changed"})
	}
	if reachedAt > 0 {
		s.destTTL = reachedAt
		for ttl := range s.hops { // drop hops beyond the destination
			if ttl > reachedAt {
				delete(s.hops, ttl)
			}
		}
	}
	for _, r := range replies {
		if reachedAt > 0 && r.TTL > reachedAt {
			break
		}
		h := s.hops[r.TTL]
		if h == nil {
			h = &Hop{TTL: r.TTL, samples: stats.NewRing(Window), seen: &addrRing{buf: make([]string, Window)}}
			s.hops[r.TTL] = h
		}
		h.samples.Add(stats.Sample{At: at, RTT: r.RTT, Lost: r.Lost})
		addr := ""
		if !r.Lost && r.From != nil {
			addr = r.From.String()
			before := h.seen.counts()
			if len(before) > 0 && before[addr] == 0 && s.rounds > 3 {
				s.changes = appendChange(s.changes, RouteChange{At: at, TTL: r.TTL, Before: h.Primary, After: addr, Reason: "new responder at this hop"})
			}
		}
		h.seen.add(addr)
	}
}

func appendChange(list []RouteChange, c RouteChange) []RouteChange {
	list = append(list, c)
	if len(list) > 200 {
		list = list[len(list)-200:]
	}
	return list
}

func itoa(i int) string {
	return strconvItoa(i)
}

// SetEnrichment stores reverse DNS / ASN data for a responder address.
func (s *Session) SetEnrichment(addr string, e Enrichment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrich[addr] = e
}

// Unenriched lists responder addresses with no enrichment yet.
func (s *Session) Unenriched() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	for _, h := range s.hops {
		for a := range h.seen.counts() {
			if _, ok := s.enrich[a]; !ok && !seen[a] {
				out = append(out, a)
				seen[a] = true
			}
		}
	}
	sort.Strings(out)
	return out
}

// Snapshot computes statistics and interpretation from the current window.
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{Target: s.target, Address: s.address, Rounds: s.rounds, DestTTL: s.destTTL, Updated: s.updated,
		Changes: append([]RouteChange(nil), s.changes...)}
	ttls := make([]int, 0, len(s.hops))
	for t := range s.hops {
		ttls = append(ttls, t)
	}
	sort.Ints(ttls)
	for _, t := range ttls {
		h := s.hops[t]
		h.Addrs = h.seen.counts()
		h.Primary = ""
		best := 0
		for a, n := range h.Addrs {
			if n > best || (n == best && a < h.Primary) {
				h.Primary, best = a, n
			}
		}
		h.Summary = stats.Summarize(h.samples.Samples())
		h.Note = ""
		e := s.enrich[h.Primary]
		h.Hostname, h.ASN, h.ASOwner = e.Hostname, e.ASN, e.Owner
		snap.Hops = append(snap.Hops, *h)
	}
	annotate(snap.Hops, s.destTTL)
	snap.Limitations = []string{
		"Loss or latency at an intermediate hop often reflects that router rate-limiting or deprioritising ICMP replies to itself, not loss of forwarded traffic.",
		"Only the destination hop shows end-to-end loss. Hops answering with more than one address indicate ECMP load balancing or route instability.",
		"The return path may differ from the forward path (asymmetric routing); per-hop latency includes the return path.",
	}
	if s.destTTL > 0 {
		for _, h := range snap.Hops {
			if h.TTL == s.destTTL {
				v := h.Summary.LossPct
				snap.EndToEndLoss = &v
			}
		}
	}
	switch {
	case s.rounds < 10:
		snap.Confidence = "low: fewer than 10 rounds collected"
	case s.destTTL == 0:
		snap.Confidence = "low: destination has not answered"
	case s.rounds < 50:
		snap.Confidence = "medium: " + itoa(s.rounds) + " rounds"
	default:
		snap.Confidence = "high: " + itoa(min(s.rounds, Window)) + " rounds in window"
	}
	return snap
}

// annotate explains per-hop loss. A hop's loss is only meaningful if it
// persists at every later hop, including the destination.
func annotate(hops []Hop, destTTL int) {
	for i := range hops {
		h := &hops[i]
		if len(h.Addrs) > 1 {
			h.Note = "multiple responders (ECMP or route change)"
		}
		if h.Summary.Received == 0 {
			if h.Summary.Sent > 0 {
				if laterResponds(hops[i+1:]) {
					h.Note = "no reply: router does not answer probes but forwards traffic"
				} else {
					h.Note = "no reply"
				}
			}
			continue
		}
		if h.Summary.LossPct == 0 || h.TTL == destTTL {
			continue
		}
		minLater := math.Inf(1)
		for _, l := range hops[i+1:] {
			if l.Summary.Received > 0 {
				minLater = math.Min(minLater, l.Summary.LossPct)
			}
		}
		switch {
		case math.IsInf(minLater, 1):
			// nothing later answers: cannot tell
		case minLater+1 < h.Summary.LossPct:
			h.Note = "loss not carried to later hops: likely ICMP rate limiting, not forwarding loss"
		default:
			h.Note = "loss continues to later hops: possible forwarding loss starting here"
		}
	}
}

func laterResponds(hops []Hop) bool {
	for _, h := range hops {
		if h.Summary.Received > 0 {
			return true
		}
	}
	return false
}
