package monitor

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/alert"
	"github.com/mansgaming712-hue/nexusnoc/internal/hub"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Monitors pointing at hung services must not starve healthy ones: each loop
// skips its own late ticks, and the worker pool is shared fairly.
func TestHungMonitorsDoNotStarveOthers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, tid := newStore(t)

	hung, _ := net.Listen("tcp", "127.0.0.1:0") // accepts, never answers HTTP
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := hung.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	fast, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := fast.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer func() {
		hung.Close()
		fast.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	}()

	pol, _ := policy.New(policy.Config{AllowLoopback: true})
	hungURL := "http://127.0.0.1:" + strconv.Itoa(hung.Addr().(*net.TCPAddr).Port) + "/"
	var fastIDs []int64
	for i := range 10 {
		m := store.Monitor{TenantID: tid, Name: "hung " + strconv.Itoa(i), Kind: "http", Target: hungURL, IntervalS: 2, TimeoutMS: 2000, Enabled: true, Options: map[string]string{}}
		if err := Validate(&m, pol); err != nil {
			t.Fatal(err)
		}
		_ = st.CreateMonitor(ctx, &m)
	}
	for i := range 20 {
		m := store.Monitor{TenantID: tid, Name: "fast " + strconv.Itoa(i), Kind: "tcp", Target: "127.0.0.1", Port: fast.Addr().(*net.TCPAddr).Port, IntervalS: 1, TimeoutMS: 500, Enabled: true, Options: map[string]string{}}
		_ = st.CreateMonitor(ctx, &m)
		fastIDs = append(fastIDs, m.ID)
	}
	h := hub.New()
	// 16 workers for 30 monitors: the 10 hung ones can hold at most 10.
	s := New(st, pol, alert.New(st, nil, h), h, nil, 16)
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	time.Sleep(5500 * time.Millisecond)
	for _, id := range fastIDs {
		l, _, ok := s.LiveOne(tid, id)
		if !ok || l.Summary.Sent < 4 || l.Status != "up" {
			t.Errorf("fast monitor %d starved: sent=%d status=%s", id, l.Summary.Sent, l.Status)
		}
	}
	if s.M.ProbeFails.Load() < 10 {
		t.Errorf("hung monitors did not time out: %d failures", s.M.ProbeFails.Load())
	}
	cancel()
	<-done
}
