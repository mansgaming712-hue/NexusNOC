// Package hub fans live events out to Server-Sent Events subscribers. Each
// event belongs to exactly one tenant and is only delivered to subscribers of
// that tenant. Slow subscribers lose events rather than blocking producers.
package hub

import (
	"encoding/json"
	"sync"
	"sync/atomic"
)

// Event is one live update.
type Event struct {
	TenantID int64  `json:"-"`
	Type     string `json:"type"`
	Data     any    `json:"data"`
}

// Hub is a tenant-partitioned broadcaster.
type Hub struct {
	mu      sync.RWMutex
	subs    map[int64]map[chan []byte]struct{}
	Dropped atomic.Int64
	Sent    atomic.Int64
}

// New creates a hub.
func New() *Hub { return &Hub{subs: map[int64]map[chan []byte]struct{}{}} }

// Subscribe returns a channel of encoded events for one tenant and a cancel func.
func (h *Hub) Subscribe(tenantID int64) (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	h.mu.Lock()
	if h.subs[tenantID] == nil {
		h.subs[tenantID] = map[chan []byte]struct{}{}
	}
	h.subs[tenantID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		if _, ok := h.subs[tenantID][ch]; ok {
			delete(h.subs[tenantID], ch)
			close(ch)
		}
		h.mu.Unlock()
	}
}

// Publish sends e to the tenant's subscribers without blocking.
func (h *Hub) Publish(e Event) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch := range h.subs[e.TenantID] {
		select {
		case ch <- b:
			h.Sent.Add(1)
		default:
			h.Dropped.Add(1)
		}
	}
}

// Subscribers counts open subscriptions.
func (h *Hub) Subscribers() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	n := 0
	for _, m := range h.subs {
		n += len(m)
	}
	return n
}
