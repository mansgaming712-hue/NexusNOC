package alert

import (
	"context"
	"fmt"
	"github.com/mansgaming712-hue/nexusnoc/internal/routing"
	"strings"
	"time"
)

var routingMetrics = []string{"bgp_visible_peers", "bgp_origin_count", "bgp_unexpected_origin", "bgp_rpki_invalid", "bgp_withdrawals", "bgp_path_changes", "bgp_more_specifics"}

func watchPrefix(tenant, id int64) string { return fmt.Sprintf("bgp:%d:%d:", tenant, id) }
func (e *Engine) ForgetWatch(t, id int64) {
	prefix := watchPrefix(t, id)
	// Routing incidents carry no watch id; nothing will observe the watch again.
	e.retire(context.Background(), t, "routing watch removed", nil, prefix+"%")
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.state {
		if strings.HasPrefix(k, prefix) {
			delete(e.state, k)
		}
	}
}
func (e *Engine) ObserveRouting(ctx context.Context, t int64, w routing.Watch, s routing.Signals) {
	for _, r := range e.tenantRules(ctx, t) {
		if !r.Enabled || r.MonitorID != nil || !contains(routingMetrics, r.Metric) {
			continue
		}
		fp := watchPrefix(t, w.ID) + fmt.Sprint(r.ID)
		v, ok := s.Values[r.Metric]
		if !ok {
			e.mu.Lock()
			if st := e.state[fp]; st != nil {
				st.breach = 0
				st.clear = 0
			}
			e.mu.Unlock()
			continue
		}
		detail := fmt.Sprintf("%s · %s · %s UTC · origins %v · %s. Public observation from the selected source.", s.Source, s.Scope, time.UnixMilli(s.At).UTC().Format("2006-01-02 15:04:05"), s.Origins, s.Example)
		src := subject{TenantID: t, Name: w.Prefix + " · " + s.Scope, Description: detail}
		e.evaluate(ctx, r, src, v, fp)
	}
}
