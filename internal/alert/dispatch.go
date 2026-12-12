package alert

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/notify"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/secret"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// ChannelAAD is the associated data a channel's sealed config is bound to.
func ChannelAAD(id int64) string { return "channel:" + strconv.FormatInt(id, 10) }

// QueueSize bounds pending notifications. When full, new ones are recorded as dropped.
const QueueSize = 1000

type job struct {
	tenantID, channelID int64
	incidentID          *int64
	msg                 notify.Message
	requestCtx          context.Context
	result              chan store.Delivery
}

// Queue is the asynchronous notification dispatcher.
type Queue struct {
	Store    *store.Store
	Box      *secret.Box
	Sender   *notify.Sender
	Attempts int
	// PolicyFor picks the tenant's destination policy (nil = Sender.Policy),
	// so a tenant's target scope bounds its notifications too.
	PolicyFor func(tenantID int64) *policy.Policy

	ctx     context.Context
	tests   chan struct{}
	jobs    chan job
	wg      sync.WaitGroup
	Dropped atomic.Int64
	Sent    atomic.Int64
	Failed  atomic.Int64
}

// NewQueue starts workers that run until ctx is cancelled.
func NewQueue(ctx context.Context, st *store.Store, box *secret.Box, s *notify.Sender, workers int) *Queue {
	q := &Queue{ctx: ctx, tests: make(chan struct{}, max(1, workers/2)), Store: st, Box: box, Sender: s, Attempts: 3, jobs: make(chan job, QueueSize)}
	for i := 0; i < workers; i++ {
		q.wg.Add(1)
		go q.worker(ctx)
	}
	return q
}

// Pending is the queue depth.
func (q *Queue) Pending() int { return len(q.jobs) }

// Dispatch enqueues one job per channel without blocking.
func (q *Queue) Dispatch(tenantID int64, channelIDs []int64, incidentID *int64, m notify.Message) {
	for _, c := range channelIDs {
		select {
		case q.jobs <- job{tenantID: tenantID, channelID: c, incidentID: incidentID, msg: m}:
		default:
			q.Dropped.Add(1)
			_ = q.Store.AddDelivery(context.Background(), store.Delivery{TenantID: tenantID, ChannelID: c, IncidentID: incidentID, Event: m.Event, Status: "dropped", Error: "notification queue full"})
		}
	}
}

// Wait blocks until workers exit (after ctx cancellation).
func (q *Queue) Wait() { q.wg.Wait() }

func (q *Queue) worker(ctx context.Context) {
	defer q.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-q.jobs:
			if j.result == nil {
				q.deliver(ctx, j)
				continue
			}
			reqCtx, cancel := context.WithCancel(j.requestCtx)
			stop := context.AfterFunc(ctx, cancel)
			if reqCtx.Err() == nil {
				j.result <- q.deliver(reqCtx, j)
			}
			stop()
			cancel()
			<-q.tests
		}
	}
}

// ErrTestBusy is returned before a test starts when its worker budget is in use.
var ErrTestBusy = errors.New("notification test capacity reached")

// DeliverTest uses the notification worker pool and waits for its recorded result.
func (q *Queue) DeliverTest(ctx context.Context, tenantID, channelID int64, m notify.Message) (store.Delivery, error) {
	select {
	case q.tests <- struct{}{}:
	default:
		return store.Delivery{}, ErrTestBusy
	}
	result := make(chan store.Delivery, 1)
	j := job{tenantID: tenantID, channelID: channelID, msg: m, requestCtx: ctx, result: result}
	select {
	case q.jobs <- j:
	default:
		<-q.tests
		return store.Delivery{}, ErrTestBusy
	}
	select {
	case d := <-result:
		return d, nil
	case <-ctx.Done():
		return store.Delivery{}, ctx.Err()
	case <-q.ctx.Done():
		return store.Delivery{}, q.ctx.Err()
	}
}

func (q *Queue) deliver(ctx context.Context, j job) store.Delivery {
	d := store.Delivery{TenantID: j.tenantID, ChannelID: j.channelID, IncidentID: j.incidentID, Event: j.msg.Event, TS: time.Now().UnixMilli()}
	ch, err := q.Store.GetChannel(ctx, j.tenantID, j.channelID) // tenant-scoped: a rule cannot reach another tenant's channel
	if err != nil {
		d.Status, d.Error = "failed", "channel not found"
	} else if !ch.Enabled {
		d.Status, d.Error = "skipped", "channel disabled"
	} else if cfg, err := q.config(ch); err != nil {
		d.Status, d.Error = "failed", err.Error()
	} else {
		n, err := q.sender(j.tenantID).Retry(ctx, ch.Kind, cfg, j.msg, q.Attempts)
		d.Attempts = n
		if err != nil {
			d.Status, d.Error = "failed", sanitize(describe(err), cfg)
		} else {
			d.Status = "sent"
		}
	}
	if d.Status == "sent" {
		q.Sent.Add(1)
	} else if d.Status == "failed" {
		q.Failed.Add(1)
	}
	_ = q.Store.AddDelivery(context.Background(), d)
	return d
}

// sender returns the Sender bound to the tenant's notification policy.
func (q *Queue) sender(tenantID int64) *notify.Sender {
	if q.PolicyFor == nil {
		return q.Sender
	}
	s := *q.Sender
	s.Policy = q.PolicyFor(tenantID).ForNotify()
	return &s
}

// describe turns a delivery error into text a tenant may see. Network
// failures are reported by kind only: the exact dial error (refused, reset,
// unreachable) would let a tenant map ports on hosts it cannot otherwise probe.
func describe(err error) string {
	var dns *net.DNSError
	var op *net.OpError
	var ne net.Error
	switch {
	case errors.Is(err, policy.ErrDenied):
		return "destination not allowed by policy"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &dns):
		return "could not resolve host"
	case errors.As(err, &op):
		return "could not connect"
	}
	return err.Error()
}

func (q *Queue) config(ch *store.Channel) (notify.Config, error) {
	var c notify.Config
	raw, err := q.Box.Open(ch.ConfigEnc, ChannelAAD(ch.ID))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal([]byte(raw), &c)
	return c, err
}

// sanitize removes secrets from error text before it is stored or shown.
func sanitize(s string, c notify.Config) string {
	for _, secretVal := range []string{c.URL, c.Secret, c.BotToken, c.Password} {
		if len(secretVal) >= 4 {
			s = strings.ReplaceAll(s, secretVal, "[redacted]")
		}
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
