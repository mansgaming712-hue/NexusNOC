package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/store"
	"github.com/mansgaming712-hue/noctower/internal/ticket"
)

// isoMark is written into every name, title and message of tenant A's objects,
// so a response that leaks any of them is easy to spot.
const isoMark = "acme-private-7q"

// isoMarkAddr is the source address of tenant A's flow records, which carry no names.
const isoMarkAddr = "203.0.113.177"

// isolationSkip is the allowlist of routes that hold no tenant-scoped data. Every
// other route of table() is attacked by TestCrossTenantRouteMatrix, so a new
// route is covered as soon as it is added, or fails the test until it is
// classified here (with a reason) or given a fixture below.
var isolationSkip = map[string]string{
	"GET /healthz":                  "public liveness probe without tenant data",
	"GET /readyz":                   "public readiness probe without tenant data",
	"GET /metrics":                  "metrics-token scrape of process-wide counters, no tenant objects",
	"GET /api/v1/ha/status":         "HA peer token only, unreachable with a user session or API token",
	"GET /api/v1/ha/snapshot":       "HA peer token only (whole-database replication by design)",
	"GET /api/v1/status/{key}":      "public page addressed by an unguessable key; the routes that mint keys are covered",
	"GET /api/v1/openapi.json":      "public API schema",
	"GET /api/v1/setup":             "first-run state without tenant data",
	"POST /api/v1/setup":            "first run only, refused once an owner exists",
	"POST /api/v1/auth/login":       "public sign-in",
	"POST /api/v1/agent/enroll":     "agent enrolment code bound to one tenant (agents_test.go)",
	"GET /api/v1/agent/assignments": "agent credential bound to one tenant (agents_test.go)",
	"POST /api/v1/agent/results":    "agent credential bound to one tenant (agents_test.go)",
	"GET /api/v1/routing/{kind}":    "lookup against public BGP and RPKI collectors, no tenant data",
	// Single sign-on: public sign-in endpoints. They act in the tenant that the
	// IdP response or the directory sign-in names and can only reach that
	// tenant's own accounts; cross-tenant attempts are covered in sso_test.go.
	"POST /api/v1/sso/discover":                   "public sign-in start; answers only how to sign in (TestSSODiscover, TestSSOPublicEndpointsInput)",
	"POST /api/v1/sso/ldap/login":                 "public directory sign-in into the named tenant's own accounts (TestLDAPSignIn, TestSSOJITRespectsOtherTenantsDomains)",
	"GET /api/v1/sso/continue.js":                 "static script of the SAML re-post page, no tenant data",
	"GET /api/v1/sso/saml/{tenant}/metadata":      "public service-provider metadata the IdP needs, addressed by tenant by design",
	"GET /api/v1/sso/saml/{tenant}/login":         "public SAML redirect to the tenant's own IdP (TestSAMLSignInEndToEnd)",
	"POST /api/v1/sso/saml/{tenant}/acs":          "public SAML response; audience, destination and request ID bind it to one tenant (TestSAMLSignInRefusals, TestSAMLTenantAdminConfigCeiling)",
	"POST /api/v1/sso/saml/{tenant}/acs/complete": "same-origin re-post of the SAML response (TestSAMLCompleteNeedsSameOrigin)",
}

// isoKind maps the path segment before {id} to the fixture it addresses.
var isoKind = map[string]string{
	"scans": "scan", "watches": "watch", "devices": "device", "monitors": "monitor", "mtr": "mtr",
	"incidents": "incident", "rules": "rule", "channels": "channel", "maintenance": "maintenance",
	"sites": "site", "users": "user", "tokens": "token", "tenants": "tenant", "agents": "agent",
	"exporters": "exporter", "ticket-integrations": "ticketint",
	"schedules": "schedule", "overrides": "override", "escalations": "escalation",
	"devlog-rules": "devlogrule", "report-schedules": "reportsched", "config-backups": "cfgbackup",
	"scan-schedules": "scansched", "capacity-rules": "caprule",
}

type isoIDs map[string]int64

func (ids isoIDs) s(kind string) string { return strconv.FormatInt(ids[kind], 10) }

// isoBodies are the request bodies for write routes that address an object by id.
// Each is valid for the object's own tenant (the positive control proves that),
// so a refusal for another tenant comes from isolation, not from validation.
var isoBodies = map[string]func(isoIDs) any{
	"PUT /api/v1/snmp/devices/{id}/credential": func(isoIDs) any { return map[string]string{"version": "2c", "community": "rotated-in-test"} },
	"PUT /api/v1/snmp/devices/{id}/site":       func(ids isoIDs) any { return map[string]any{"site_id": ids["site"]} },
	"PUT /api/v1/monitors/{id}/publication":    func(isoIDs) any { return map[string]string{"label": "relabelled"} },
	"PUT /api/v1/monitors/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "renamed", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000, "site_id": ids["site"]}
	},
	"POST /api/v1/incidents/{id}/ack":     func(isoIDs) any { return map[string]any{} },
	"POST /api/v1/incidents/{id}/assign":  func(ids isoIDs) any { return map[string]any{"user_id": ids["user"]} },
	"POST /api/v1/incidents/{id}/note":    func(isoIDs) any { return map[string]string{"message": "note"} },
	"POST /api/v1/incidents/{id}/resolve": func(isoIDs) any { return map[string]any{} },
	"PUT /api/v1/rules/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "edited", "monitor_id": ids["monitor"], "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical", "channel_ids": []int64{ids["channel"]}}
	},
	"PUT /api/v1/channels/{id}": func(isoIDs) any {
		return map[string]any{"name": "edited", "config": map[string]string{"url": "https://hooks.example.com/edited"}}
	},
	"POST /api/v1/channels/{id}/test":    func(isoIDs) any { return map[string]any{} },
	"PUT /api/v1/users/{id}":             func(isoIDs) any { return map[string]string{"role": store.RoleViewer} },
	"PUT /api/v1/tenants/{id}/targets":   func(isoIDs) any { return map[string]any{"allow": []string{"192.0.2.0/24"}} },
	"PUT /api/v1/tenants/{id}/hierarchy": func(ids isoIDs) any { return map[string]any{"msp": false, "parent_tenant_id": ids["parent"]} },
	"PUT /api/v1/flows/exporters/{id}":   func(isoIDs) any { return map[string]any{"name": "renamed", "sampling_rate": 100} },
	"PUT /api/v1/ticket-integrations/{id}": func(isoIDs) any {
		return map[string]any{"name": "renamed", "kind": "jira", "enabled": true, "settings": isoTicketSettings()}
	},
	"POST /api/v1/ticket-integrations/{id}/test": func(isoIDs) any { return map[string]any{} },
	"POST /api/v1/incidents/{id}/tickets":        func(ids isoIDs) any { return map[string]any{"integration_id": ids["ticketint"]} },
	"PUT /api/v1/oncall/schedules/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "edited-sched", "timezone": "UTC", "rotation_kind": "weekly", "rotation_hours": 168,
			"members": []map[string]any{{"label": "Primary", "channel_id": ids["channel"]}}}
	},
	"POST /api/v1/oncall/schedules/{id}/overrides": func(ids isoIDs) any {
		now := time.Now().UnixMilli()
		return map[string]any{"label": "Swap", "channel_id": ids["channel"], "start_ms": now, "end_ms": now + 3_600_000}
	},
	"PUT /api/v1/escalations/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "edited-esc", "repeat_count": 0, "enabled": true,
			"steps": []map[string]any{{"delay_min": 5, "target_kind": "channel", "target_id": ids["channel"]}}}
	},
	"PUT /api/v1/devlog-rules/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "edited-dlr", "kind": "syslog", "max_severity": 3, "alert_severity": "critical", "device_id": ids["device"], "channel_ids": []int64{ids["channel"]}}
	},
	"PUT /api/v1/report-schedules/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "edited-rs", "kind": "sla", "cadence": "weekly", "email_config": map[string]any{
			"smtp_host": "smtp.example.com", "smtp_port": 587, "from": "noc@example.com", "to": "ops@example.com",
		}}
	},
	"POST /api/v1/report-schedules/{id}/run": func(isoIDs) any { return map[string]any{} },
	"PUT /api/v1/config-backups/{id}": func(ids isoIDs) any {
		return map[string]any{"command": "show running-config", "interval_hours": 12, "channel_ids": []int64{ids["channel"]}}
	},
	"POST /api/v1/config-backups/{id}/pull": func(isoIDs) any { return map[string]any{} },
	"PUT /api/v1/inventory/scan-schedules/{id}": func(isoIDs) any {
		return map[string]any{"cidr": "192.0.2.0/30", "interval_hours": 12, "enabled": true}
	},
	"PUT /api/v1/capacity-rules/{id}": func(ids isoIDs) any {
		return map[string]any{"name": "edited-caprule", "device_id": ids["device"], "metric_kind": "cpu", "threshold_pct": 85, "horizon_days": 30, "alert_severity": "warning", "channel_ids": []int64{ids["channel"]}, "enabled": true}
	},
}

// isoCreate classifies every write route that has no {id} in its path. probes are
// bodies that name tenant A's objects; each must be refused. why explains a route
// whose body cannot name another tenant's object at all.
var isoCreate = map[string]struct {
	why    string
	probes []func(isoIDs) any
}{
	"POST /api/v1/inventory/discovery":      {why: "passive discovery of the caller's own tenant; the body names a CIDR, not an object"},
	"POST /api/v1/inventory/scans":          {why: "starts a scan in the caller's tenant scope; the body names a CIDR, not an object"},
	"POST /api/v1/inventory/scan-schedules": {why: "schedules a scan in the caller's tenant scope; the body names a CIDR, not an object"},
	"POST /api/v1/routing/watches":          {why: "the body names a public prefix, not an object"},
	"POST /api/v1/snmp/devices": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-dev", "address": "192.0.2.99", "site_id": ids["site"], "credential": map[string]string{"version": "2c", "community": "ro"}}
		},
	}},
	"POST /api/v1/auth/mfa":            {why: "verifies the caller's own second factor"},
	"POST /api/v1/auth/logout":         {why: "ends the caller's own session"},
	"POST /api/v1/auth/password":       {why: "changes the caller's own password"},
	"POST /api/v1/auth/mfa/setup":      {why: "the caller's own second factor"},
	"POST /api/v1/auth/mfa/enable":     {why: "the caller's own second factor"},
	"POST /api/v1/auth/mfa/disable":    {why: "the caller's own second factor"},
	"DELETE /api/v1/auth/sessions":     {why: "revokes the caller's own other sessions"},
	"POST /api/v1/sites":               {why: "creates in the caller's tenant; the body names no object"},
	"POST /api/v1/mtr":                 {why: "creates in the caller's tenant; the body names no object"},
	"POST /api/v1/channels":            {why: "creates in the caller's tenant; the body names no object"},
	"POST /api/v1/tokens":              {why: "mints a token for the caller in the caller's tenant"},
	"POST /api/v1/msp/customers":       {why: "creates a customer under the caller's own MSP tenant only"},
	"POST /api/v1/flows/exporters":     {why: "enrolls an address inside the caller's own target scope; the body names no object"},
	"POST /api/v1/ticket-integrations": {why: "creates in the caller's tenant; the body names no object"},
	"PUT /api/v1/sso": {probes: []func(isoIDs) any{
		// The configuration always belongs to the caller's tenant; a tenant field is not part of the API.
		func(ids isoIDs) any {
			return map[string]any{"tenant_id": ids["tenant"], "saml": map[string]any{}, "ldap": map[string]any{"enabled": true}}
		},
	}},
	"DELETE /api/v1/sso":         {why: "removes the caller's own tenant's configuration"},
	"POST /api/v1/sso/ldap/test": {why: "tests the caller's own tenant's directory settings"},
	"PUT /api/v1/correlation/settings": {probes: []func(isoIDs) any{
		func(ids isoIDs) any { return map[string]any{"anchor_device_ids": []int64{ids["device"]}} },
	}},
	"POST /api/v1/monitors": {probes: []func(isoIDs) any{
		func(ids isoIDs) any { return isoMonitorBody(map[string]any{"site_id": ids["site"]}) },
		func(ids isoIDs) any { return isoMonitorBody(map[string]any{"agent_id": ids["agent"]}) },
		func(ids isoIDs) any { return isoMonitorBody(map[string]any{"tenant_id": ids["tenant"]}) },
	}},
	"POST /api/v1/monitors/test": {probes: []func(isoIDs) any{
		func(ids isoIDs) any { return isoMonitorBody(map[string]any{"site_id": ids["site"]}) },
	}},
	"POST /api/v1/rules": {probes: []func(isoIDs) any{
		func(ids isoIDs) any { return isoRuleBody(map[string]any{"monitor_id": ids["monitor"]}) },
		func(ids isoIDs) any { return isoRuleBody(map[string]any{"channel_ids": []int64{ids["channel"]}}) },
		func(ids isoIDs) any { return isoRuleBody(map[string]any{"escalation_policy_id": ids["escalation"]}) },
	}},
	"POST /api/v1/oncall/schedules": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-sched", "timezone": "UTC", "members": []map[string]any{{"label": "x", "user_id": ids["user"]}}}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-sched", "timezone": "UTC", "members": []map[string]any{{"label": "x", "channel_id": ids["channel"]}}}
		},
	}},
	"POST /api/v1/escalations": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-esc", "steps": []map[string]any{{"delay_min": 5, "target_kind": "channel", "target_id": ids["channel"]}}}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-esc", "steps": []map[string]any{{"delay_min": 5, "target_kind": "schedule", "target_id": ids["schedule"]}}}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-esc", "steps": []map[string]any{{"delay_min": 5, "target_kind": "user", "target_id": ids["user"]}}}
		},
	}},
	"POST /api/v1/devlog-rules": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-dlr", "kind": "syslog", "max_severity": 3, "alert_severity": "warning", "device_id": ids["device"]}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-dlr", "kind": "trap", "max_severity": 4, "alert_severity": "warning", "channel_ids": []int64{ids["channel"]}}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-dlr", "kind": "any", "max_severity": 4, "alert_severity": "warning", "escalation_policy_id": ids["escalation"]}
		},
	}},
	"POST /api/v1/report-schedules": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-rs", "kind": "isp", "cadence": "weekly", "monitor_id": ids["monitor"],
				"email_config": map[string]any{"smtp_host": "smtp.example.com", "smtp_port": 587, "from": "noc@example.com", "to": "ops@example.com"}}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-rs", "kind": "sla", "cadence": "weekly", "channel_id": ids["channel"]}
		},
	}},
	"POST /api/v1/config-backups": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"device_id": ids["device"], "credential": map[string]any{"username": "ro", "password": "secret-password"}}
		},
		func(ids isoIDs) any {
			return map[string]any{"device_id": 999999, "channel_ids": []int64{ids["channel"]}, "credential": map[string]any{"username": "ro", "password": "secret-password"}}
		},
	}},
	"POST /api/v1/capacity-rules": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-cap", "device_id": ids["device"], "metric_kind": "cpu", "threshold_pct": 80, "horizon_days": 30}
		},
		func(ids isoIDs) any {
			return map[string]any{"name": "planted-cap2", "metric_kind": "any", "threshold_pct": 80, "horizon_days": 30, "channel_ids": []int64{ids["channel"]}}
		},
	}},
	"POST /api/v1/maintenance": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			start := time.Now().Add(time.Hour).UnixMilli()
			return map[string]any{"name": "window", "starts_at": start, "ends_at": start + 3_600_000, "monitor_ids": []int64{ids["monitor"]}}
		},
	}},
	"POST /api/v1/users": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"email": "planted@example.com", "name": "Planted", "role": store.RoleViewer, "password": testPassword, "tenant_id": ids["tenant"]}
		},
	}},
	"POST /api/v1/tenants": {probes: []func(isoIDs) any{
		func(ids isoIDs) any {
			return map[string]any{"name": "Planted child", "parent_tenant_id": ids["parent"]}
		},
	}},
	"POST /api/v1/auth/tenant": {probes: []func(isoIDs) any{
		func(ids isoIDs) any { return map[string]any{"tenant_id": ids["tenant"]} },
	}},
	"POST /api/v1/agents": {probes: []func(isoIDs) any{
		func(ids isoIDs) any { return map[string]any{"name": "planted", "site_id": ids["site"]} },
	}},
}

// isoQueries are list routes whose query string can name an object by id.
var isoQueries = map[string][]func(isoIDs) string{
	"GET /api/v1/reports/sla": {func(ids isoIDs) string { return "monitor_id=" + ids.s("monitor") }},
	"GET /api/v1/reports/isp": {
		func(ids isoIDs) string { return "monitor_id=" + ids.s("monitor") },
		func(ids isoIDs) string { return "mtr_id=" + ids.s("mtr") },
		func(ids isoIDs) string { return "device_id=" + ids.s("device") + "&if_index=1" },
	},
	"GET /api/v1/device-events": {func(ids isoIDs) string { return "device_id=" + ids.s("device") }},
	"GET /api/v1/topology":      {func(isoIDs) string { return "q=" + isoMark }},
	"GET /api/v1/flows/top": {
		func(ids isoIDs) string { return "exporter_id=" + ids.s("exporter") },
		func(ids isoIDs) string { return "by=conversation&exporter_id=" + ids.s("exporter") },
	},
	"GET /api/v1/flows/bandwidth":   {func(ids isoIDs) string { return "exporter_id=" + ids.s("exporter") + "&if_index=1" }},
	"GET /api/v1/ticket-deliveries": {func(ids isoIDs) string { return "integration_id=" + ids.s("ticketint") }},
}

// isoControlWant lists id routes whose success answer, for the owning tenant, is
// not a 2xx, with the codes that count as success there.
var isoControlWant = map[string][]int{
	// The seeded scan row is not owned by a live sweep in this process, so the
	// owner's cancel finds it (no 404) and reports that it is not running.
	"DELETE /api/v1/inventory/scans/{id}": {200, 204, 409},
	// The test channel points at a documentation host; delivery may fail, but the
	// channel was found and tried.
	"POST /api/v1/channels/{id}/test": {200, 204, 400, 422, 502},
	// The test call reaches a documentation host that does not answer; the
	// integration was found and tried (the outcome is in the answer).
	"POST /api/v1/ticket-integrations/{id}/test": {200, 429},
	// The resolve route runs earlier in table order; the owner's request then finds
	// the incident and refuses it as resolved (409), which is not a 404.
	"POST /api/v1/incidents/{id}/tickets": {200, 202, 409},
	// SMTP host is a documentation domain, so delivery fails cleanly (502) after ownership passes.
	"POST /api/v1/report-schedules/{id}/run": {200, 502},
	"POST /api/v1/config-backups/{id}/pull":  {200, 502},
	"GET /api/v1/config-backups/{id}/diff":   {200, 400},
}

// isoListsWithMarker are list routes on which the owning tenant must see its
// fixtures, which proves the marker check on every other principal means something.
var isoListsWithMarker = []string{
	"/api/v1/monitors", "/api/v1/sites", "/api/v1/incidents", "/api/v1/channels", "/api/v1/rules",
	"/api/v1/maintenance", "/api/v1/users", "/api/v1/tokens", "/api/v1/agents", "/api/v1/mtr",
	"/api/v1/snmp/devices", "/api/v1/device-events", "/api/v1/auth/me",
	"/api/v1/sso", "/api/v1/flows/exporters", "/api/v1/flows/top", "/api/v1/correlation/graph",
	"/api/v1/ticket-integrations", "/api/v1/ticket-deliveries",
	"/api/v1/oncall/schedules", "/api/v1/escalations", "/api/v1/devlog-rules", "/api/v1/report-schedules", "/api/v1/config-backups", "/api/v1/capacity-rules",
}

func isoTicketSettings() map[string]any {
	return map[string]any{"base_url": "https://tickets.example.com", "auth": "cloud", "username": "noc@example.com", "project_key": "OPS", "min_severity": "critical"}
}

func isoMonitorBody(extra map[string]any) map[string]any {
	b := map[string]any{"name": "planted", "kind": "tcp", "target": "192.0.2.10", "port": 443, "interval_s": 60, "timeout_ms": 1000}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func isoRuleBody(extra map[string]any) map[string]any {
	b := map[string]any{"name": "planted", "metric": "down", "op": ">=", "threshold": 1, "window": 1, "for_count": 1, "severity": "critical"}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// isoPrincipal is one caller that must not reach tenant A.
type isoPrincipal struct {
	name  string
	c     *client
	hdr   []string
	role  string
	token bool
	// denied: the header names a tenant the caller may not enter, so every guarded route answers 404 before it runs.
	denied bool
}

// holds reports whether the caller passes the route's permission and session
// checks, in which case another tenant's id must answer 404, never 403.
func (p isoPrincipal) holds(rt route) bool {
	if p.token && rt.Auth == "session" {
		return false
	}
	if rt.Perm == "" {
		return true
	}
	if !auth.RoleHas(p.role, rt.Perm) {
		return false
	}
	if p.token {
		for _, s := range auth.TokenScopes {
			if s == rt.Perm {
				return true
			}
		}
		return false
	}
	return true
}

type isoWorld struct {
	e          *env
	owner      *client
	a          int64   // tenant A: a customer of MSP two
	msp2       int64   // A's MSP
	aAdmin     *client // tenant A's own administrator
	control    isoPrincipal
	attackers  []isoPrincipal
	set1, set2 isoIDs
	seq        int
}

// seed creates one of every kind of tenant-A object and returns their ids.
func (w *isoWorld) seed(t *testing.T) isoIDs {
	t.Helper()
	w.seq++
	tag := isoMark + " " + strconv.Itoa(w.seq)
	ids := isoIDs{"tenant": w.a, "parent": w.msp2}
	create := func(kind, path string, body any) {
		t.Helper()
		code, b, _ := w.aAdmin.do("POST", path, body)
		if code != 201 && code != 200 {
			t.Fatalf("seed %s: %d %v", kind, code, b)
		}
		for _, wrap := range []string{"info", "agent"} { // tokens and agents answer with the record wrapped
			if inner, ok := b[wrap].(map[string]any); ok {
				b = inner
			}
		}
		v, ok := b["id"].(float64)
		if !ok {
			t.Fatalf("seed %s: no id in %v", kind, b)
		}
		ids[kind] = int64(v)
	}
	create("site", "/api/v1/sites", map[string]string{"name": tag + " site"})
	create("monitor", "/api/v1/monitors", isoMonitorBody(map[string]any{"name": tag + " monitor", "site_id": ids["site"]}))
	code, b, _ := w.aAdmin.do("PUT", "/api/v1/monitors/"+ids.s("monitor")+"/publication", map[string]string{"label": tag + " status"})
	must(t, code, 200, b)
	create("channel", "/api/v1/channels", map[string]any{"name": tag + " hook", "kind": "webhook", "config": map[string]string{"url": "https://hooks.example.com/a", "secret": "a-channel-secret"}})
	create("rule", "/api/v1/rules", isoRuleBody(map[string]any{"name": tag + " rule", "monitor_id": ids["monitor"], "channel_ids": []int64{ids["channel"]}}))
	start := time.Now().Add(time.Hour).UnixMilli()
	create("maintenance", "/api/v1/maintenance", map[string]any{"name": tag + " window", "starts_at": start, "ends_at": start + 3_600_000, "monitor_ids": []int64{ids["monitor"]}})
	create("user", "/api/v1/users", map[string]string{"email": fmt.Sprintf("a-user-%d@example.com", w.seq), "name": tag + " user", "role": store.RoleOperator, "password": testPassword})
	create("token", "/api/v1/tokens", map[string]any{"name": tag + " token", "scopes": []string{string(auth.PermRead)}})
	create("agent", "/api/v1/agents", map[string]any{"name": tag + " agent", "site_id": ids["site"]})
	create("mtr", "/api/v1/mtr", map[string]any{"name": tag + " path", "target": fmt.Sprintf("192.0.2.%d", 20+w.seq)})
	create("device", "/api/v1/snmp/devices", map[string]any{"name": tag + " device", "address": fmt.Sprintf("192.0.2.%d", 40+w.seq), "credential": map[string]string{"version": "2c", "community": "a-community"}})
	create("exporter", "/api/v1/flows/exporters", map[string]any{"name": tag + " exporter", "address": fmt.Sprintf("192.0.2.%d", 60+w.seq)})
	create("ticketint", "/api/v1/ticket-integrations", map[string]any{"name": tag + " jira", "kind": "jira", "settings": isoTicketSettings(),
		"credentials": map[string]any{"token": "a-ticket-token"}})
	create("schedule", "/api/v1/oncall/schedules", map[string]any{"name": tag + " schedule", "timezone": "UTC", "rotation_kind": "weekly", "rotation_hours": 168,
		"members": []map[string]any{{"label": tag + " primary", "channel_id": ids["channel"], "contact": "oncall@example.com"}}})
	ovStart := time.Now().Add(time.Hour).UnixMilli()
	create("override", "/api/v1/oncall/schedules/"+ids.s("schedule")+"/overrides", map[string]any{"label": tag + " override", "channel_id": ids["channel"], "start_ms": ovStart, "end_ms": ovStart + 3_600_000})
	create("escalation", "/api/v1/escalations", map[string]any{"name": tag + " escalation", "repeat_count": 0, "enabled": true,
		"steps": []map[string]any{{"delay_min": 5, "target_kind": "schedule", "target_id": ids["schedule"]}}})
	create("devlogrule", "/api/v1/devlog-rules", map[string]any{"name": tag + " devlogrule", "kind": "any", "max_severity": 4,
		"alert_severity": "warning", "device_id": ids["device"], "channel_ids": []int64{ids["channel"]}, "escalation_policy_id": ids["escalation"]})
	create("reportsched", "/api/v1/report-schedules", map[string]any{"name": tag + " reportsched", "kind": "sla", "cadence": "weekly",
		"email_config": map[string]any{"smtp_host": "smtp.example.com", "smtp_port": 587, "from": "noc@example.com", "to": "ops@example.com"}})
	create("cfgbackup", "/api/v1/config-backups", map[string]any{"device_id": ids["device"], "ssh_port": 22, "command": "show running-config",
		"credential": map[string]any{"username": "backup-ro", "password": "a-ssh-password"}})
	create("caprule", "/api/v1/capacity-rules", map[string]any{"name": tag + " caprule", "device_id": ids["device"], "metric_kind": "cpu", "threshold_pct": 80, "horizon_days": 30, "alert_severity": "warning", "channel_ids": []int64{ids["channel"]}})
	// The tenant's single sign-on configuration (one per tenant; the last seed wins).
	code, b, _ = w.aAdmin.do("PUT", "/api/v1/sso", map[string]any{
		"saml": map[string]any{},
		"ldap": map[string]any{"enabled": true, "url": "ldaps://dc.example.com", "bind_dn": "cn=svc,dc=" + strings.ReplaceAll(tag, " ", "-"),
			"bind_password": "a-bind-secret", "base_dn": "dc=" + strings.ReplaceAll(tag, " ", "-"), "user_filter": "(uid={username})"},
		"group_roles": []map[string]string{{"group": tag + " admins", "role": store.RoleOperator}}, "default_role": store.RoleViewer, "jit": true,
	})
	must(t, code, 200, b)

	db, now := w.e.st.DB, time.Now().UnixMilli()
	insert := func(kind, q string, args ...any) {
		t.Helper()
		res, err := db.Exec(q, args...)
		if err != nil {
			t.Fatalf("seed %s: %v", kind, err)
		}
		if kind != "" {
			ids[kind], _ = res.LastInsertId()
		}
	}
	insert("incident", "INSERT INTO incidents(tenant_id,monitor_id,fingerprint,title,severity,status,opened_at) VALUES(?,?,?,?,'critical','open',?)",
		w.a, ids["monitor"], "iso-"+tag, tag+" incident", now)
	insert("scan", "INSERT INTO discovery_scans(tenant_id,cidr,status,started_ms) VALUES(?,'192.0.2.0/29','running',?)", w.a, now)
	insert("scansched", "INSERT INTO discovery_schedules(tenant_id,cidr,ports,interval_hours,enabled,next_run_ms,created_at) VALUES(?,?,'[443]',24,1,?,?)", w.a, fmt.Sprintf("192.0.2.%d/32", 100+w.seq), now+86400_000, now)
	insert("", "INSERT INTO discovery_hits(scan_id,address,open_ports) VALUES(?,?,'[443]')", ids["scan"], fmt.Sprintf("192.0.2.%d", w.seq))
	insert("watch", "INSERT INTO routing_watches(tenant_id,prefix,kind,collector,expected_asn) VALUES(?,?,'prefix',0,?)", w.a, fmt.Sprintf("198.51.%d.0/24", w.seq), 64500+w.seq)
	insert("", "INSERT INTO device_events(tenant_id,device_id,ts_ms,kind,severity,source,message) VALUES(?,?,?,'syslog',3,'192.0.2.40',?)",
		w.a, ids["device"], now, tag+" syslog line")
	insert("", "INSERT INTO snmp_interface_samples(tenant_id,device_id,if_index,observed_ms,sample) VALUES(?,?,1,?,?)",
		w.a, ids["device"], now, fmt.Sprintf(`{"index":1,"observed_ms":%d,"in_utilization_pct":1}`, now))
	minute := now - now%60_000 - 60_000
	insert("", "INSERT INTO flow_minutes(tenant_id,exporter_id,ts_ms,src,dst,proto,src_port,dst_port,in_if,out_if,bytes,packets,flows) VALUES(?,?,?,?,'192.0.2.5',6,443,51000,1,2,90000,60,1)",
		w.a, ids["exporter"], minute, isoMarkAddr)
	insert("cfgver", "INSERT INTO device_config_snapshots(tenant_id,target_id,device_id,sha256,size_bytes,config_enc,changed,captured_ms) VALUES(?,?,?,'abc',10,'',0,?)",
		w.a, ids["cfgbackup"], ids["device"], now)
	if enc, err := w.e.api.Box.Seal(tag+" cfg", fmt.Sprintf("cfgbackup_snap:%d:%d:%d", w.a, ids["cfgbackup"], ids["cfgver"])); err == nil {
		_, _ = db.Exec("UPDATE device_config_snapshots SET config_enc=? WHERE id=?", enc, ids["cfgver"])
	}
	insert("", "INSERT INTO ticket_deliveries(tenant_id,integration_id,incident_id,ts,action,status,attempts,external_key,error) VALUES(?,?,?,?,'create','failed',1,'',?)",
		w.a, ids["ticketint"], ids["incident"], now, tag+" delivery error")
	return ids
}

func newIsoWorld(t *testing.T) *isoWorld {
	e := newEnv(t)
	// The matrix sends a few thousand requests from one address.
	e.api.apiRate = newLimiter(1<<20, time.Minute)
	e.api.snmpRate = newLimiter(1<<20, time.Minute)
	// Ticket integrations run as in production, so their routes answer.
	ctx, cancel := context.WithCancel(context.Background())
	tw := &ticket.Worker{Store: e.st, Box: e.api.Box, Policy: e.api.Policy, PolicyFor: e.api.PolicyFor, CorrelationKey: ticket.InstallationKey("iso"),
		Log: e.api.Log, Backoff: time.Millisecond, Timeout: time.Second}
	tw.Start(ctx, 1)
	t.Cleanup(func() { cancel(); tw.Wait() })
	e.api.Tickets = tw
	e.api.Alerts.Hook = tw
	w := &isoWorld{e: e, owner: e.setup()}
	w.msp2 = atoi(newTenant(t, w.owner, map[string]any{"name": "Provider Two", "msp": true}))
	aID := newTenant(t, w.owner, map[string]any{"name": isoMark + " tenant", "parent_tenant_id": w.msp2})
	w.a = atoi(aID)
	if err := e.api.Scopes.Set(w.a, []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	w.aAdmin = newUser(t, w.owner, aID, "a-admin@example.com", store.RoleTenantAdmin)

	// The positive control: tenant A's own MSP, switched into A.
	m2 := newUser(t, w.owner, strconv.FormatInt(w.msp2, 10), "m2@example.com", store.RoleMSPAdmin)
	enableMFA(t, m2)
	w.control = isoPrincipal{name: "MSP two in its customer A", c: m2, hdr: []string{TenantHeader, aID}, role: store.RoleMSPAdmin}

	// Callers that must never reach A.
	bID := newTenant(t, w.owner, map[string]any{"name": "Tenant B"})
	bAdmin := newUser(t, w.owner, bID, "b-admin@example.com", store.RoleTenantAdmin)
	code, b, _ := bAdmin.do("POST", "/api/v1/tokens", map[string]any{"name": "b all scopes", "scopes": auth.TokenScopes})
	must(t, code, 201, b)
	bToken := e.client()
	bToken.auth = b["token"].(string)
	msp1 := newTenant(t, w.owner, map[string]any{"name": "Provider One", "msp": true})
	c1 := newTenant(t, w.owner, map[string]any{"name": "Customer One", "parent_tenant_id": atoi(msp1)})
	m1 := newUser(t, w.owner, msp1, "m1@example.com", store.RoleMSPAdmin)
	enableMFA(t, m1)
	sib := newTenant(t, w.owner, map[string]any{"name": "Sibling of A", "parent_tenant_id": w.msp2})
	sibAdmin := newUser(t, w.owner, sib, "sib-admin@example.com", store.RoleTenantAdmin)
	m2NoMFA := newUser(t, w.owner, strconv.FormatInt(w.msp2, 10), "m2-nomfa@example.com", store.RoleMSPAdmin)
	w.attackers = []isoPrincipal{
		{name: "tenant B admin (session)", c: bAdmin, role: store.RoleTenantAdmin},
		{name: "tenant B API token (every scope)", c: bToken, role: store.RoleTenantAdmin, token: true},
		{name: "sibling customer's admin", c: sibAdmin, role: store.RoleTenantAdmin},
		{name: "other MSP's admin, switched into its own customer", c: m1, hdr: []string{TenantHeader, c1}, role: store.RoleMSPAdmin},
		{name: "other MSP's admin at home", c: m1, role: store.RoleMSPAdmin},
		{name: "other MSP's admin naming A in the header", c: m1, hdr: []string{TenantHeader, aID}, role: store.RoleMSPAdmin, denied: true},
		{name: "other MSP's admin naming A's MSP in the header", c: m1, hdr: []string{TenantHeader, strconv.FormatInt(w.msp2, 10)}, role: store.RoleMSPAdmin, denied: true},
		{name: "A's own MSP admin without two-factor, naming A", c: m2NoMFA, hdr: []string{TenantHeader, aID}, role: store.RoleMSPAdmin, denied: true},
		{name: "tenant B admin naming A in the header (ignored)", c: bAdmin, hdr: []string{TenantHeader, aID}, role: store.RoleTenantAdmin},
		{name: "sibling customer's admin naming A in the header (ignored)", c: sibAdmin, hdr: []string{TenantHeader, aID}, role: store.RoleTenantAdmin},
		{name: "tenant B API token naming A in the header (ignored)", c: bToken, hdr: []string{TenantHeader, aID}, role: store.RoleTenantAdmin, token: true},
	}

	w.set1 = w.seed(t)
	w.set2 = w.seed(t)
	return w
}

func isoPath(t *testing.T, rt route, ids isoIDs) string {
	t.Helper()
	segs := strings.Split(rt.Path, "/")
	out := make([]string, len(segs))
	for i, s := range segs {
		switch s {
		case "{id}":
			kind, ok := isoKind[segs[i-1]]
			if !ok {
				t.Fatalf("%s %s: no tenant-A fixture for {id} after %q; add one to isoKind and seed", rt.Method, rt.Path, segs[i-1])
			}
			out[i] = ids.s(kind)
		case "{index}":
			out[i] = "1"
		case "{ver}":
			out[i] = ids.s("cfgver")
		default:
			if strings.HasPrefix(s, "{") {
				t.Fatalf("%s %s: unknown path parameter %s; teach isoPath about it", rt.Method, rt.Path, s)
			}
			out[i] = s
		}
	}
	return strings.Join(out, "/")
}

func isoBody(t *testing.T, rt route, key string, ids isoIDs) any {
	t.Helper()
	if rt.Method == "GET" || rt.Method == "DELETE" {
		return nil
	}
	f, ok := isoBodies[key]
	if !ok || f == nil {
		t.Fatalf("%s: write route without a request body in isoBodies", key)
	}
	return f(ids)
}

func leaks(b map[string]any) bool {
	s := strings.ToLower(jsonString(b))
	return strings.Contains(s, isoMark) || strings.Contains(s, isoMarkAddr)
}

// tenantDigest hashes every row that belongs to the tenant, in every table that
// carries tenant_id, plus the tenant row itself.
func tenantDigest(t *testing.T, db *sql.DB, tenant int64) string {
	t.Helper()
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	h := sha256.New()
	dump := func(q string, args ...any) {
		r, err := db.Query(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer r.Close()
		cols, _ := r.Columns()
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for r.Next() {
			_ = r.Scan(ptrs...)
			fmt.Fprintf(h, "%q %v\n", q, vals)
		}
	}
	dump("SELECT * FROM tenants WHERE id=?", tenant)
	for _, tbl := range tables {
		cols, err := db.Query("SELECT name FROM pragma_table_info(?)", tbl)
		if err != nil {
			t.Fatal(err)
		}
		has := false
		for cols.Next() {
			var c string
			_ = cols.Scan(&c)
			has = has || c == "tenant_id"
		}
		cols.Close()
		if has {
			dump(`SELECT * FROM "`+tbl+`" WHERE tenant_id=? ORDER BY 1`, tenant)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// readStream opens the event stream as the caller, runs trigger once the stream
// is open, and returns what arrived within a short window.
func readStream(t *testing.T, p isoPrincipal, trigger func()) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", p.c.e.srv.URL+"/api/v1/events", nil)
	if p.c.auth != "" {
		req.Header.Set("Authorization", "Bearer "+p.c.auth)
	}
	for i := 0; i+1 < len(p.hdr); i += 2 {
		req.Header.Set(p.hdr[i], p.hdr[i+1])
	}
	resp, err := p.c.hc.Do(req)
	if err != nil {
		t.Fatalf("%s: event stream: %v", p.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		trigger()
	}
	got, _ := io.ReadAll(resp.Body) // ends when the window closes
	return resp.StatusCode, string(got)
}

func TestCrossTenantRouteMatrix(t *testing.T) {
	w := newIsoWorld(t)
	table := w.e.api.table()
	seen := map[string]bool{}
	for _, rt := range table {
		seen[rt.Method+" "+rt.Path] = true
	}
	for k := range isolationSkip {
		if !seen[k] {
			t.Errorf("isolationSkip names %q, which is not a route", k)
		}
	}
	for k := range isoCreate {
		if !seen[k] {
			t.Errorf("isoCreate names %q, which is not a route", k)
		}
	}
	for k, f := range isoBodies {
		if f != nil && !seen[k] {
			t.Errorf("isoBodies names %q, which is not a route", k)
		}
	}

	incidentForStream := w.seed(t)["incident"]
	noteA := func() {
		c, b, _ := w.aAdmin.do("POST", "/api/v1/incidents/"+strconv.FormatInt(incidentForStream, 10)+"/note", map[string]string{"message": "streamed"})
		must(t, c, 200, b)
	}
	before := tenantDigest(t, w.e.st.DB, w.a)
	byID, lists, creates := 0, 0, 0
	for _, rt := range table {
		key := rt.Method + " " + rt.Path
		if _, skip := isolationSkip[key]; skip {
			continue
		}
		switch {
		case strings.Contains(rt.Path, "{"):
			byID++
			path := isoPath(t, rt, w.set1)
			body := isoBody(t, rt, key, w.set1)
			for _, p := range w.attackers {
				code, b, _ := p.c.do(rt.Method, path, body, p.hdr...)
				want := 404
				if !p.denied && !p.holds(rt) {
					want = 403
				}
				if code != want || leaks(b) {
					t.Errorf("%s: %s %s answered %d (want %d) %v", p.name, rt.Method, path, code, want, b)
				}
			}
		case rt.Method == "GET" && rt.Path == "/api/v1/events":
			lists++ // a stream; checked below, since tenant A has to act while it is open
		case rt.Method == "GET":
			lists++
			queries := []string{""}
			for _, q := range isoQueries[key] {
				queries = append(queries, "?"+q(w.set1))
			}
			for _, q := range queries {
				for _, p := range w.attackers {
					code, b, _ := p.c.do("GET", rt.Path+q, nil, p.hdr...)
					if code >= 500 || leaks(b) || (p.denied && code != 404) {
						t.Errorf("%s: GET %s%s answered %d with tenant A's data: %v", p.name, rt.Path, q, code, b)
					}
				}
			}
		default:
			creates++
			spec, ok := isoCreate[key]
			if !ok {
				t.Errorf("%s has no {id} and is not classified in isoCreate; add probes that name tenant A's objects, or a reason", key)
				continue
			}
			if spec.why == "" && len(spec.probes) == 0 {
				t.Errorf("%s: isoCreate entry needs probes or a reason", key)
			}
			// A caller refused its tenant header runs nothing at all, not even a write that names no object.
			for _, p := range w.attackers {
				if !p.denied {
					continue
				}
				if code, b, _ := p.c.do(rt.Method, rt.Path, map[string]any{}, p.hdr...); code != 404 || leaks(b) {
					t.Errorf("%s: %s %s answered %d (want 404) %v", p.name, rt.Method, rt.Path, code, b)
				}
			}
			for _, probe := range spec.probes {
				body := probe(w.set1)
				for _, p := range w.attackers {
					code, b, _ := p.c.do(rt.Method, rt.Path, body, p.hdr...)
					if code < 400 || code >= 500 || leaks(b) || (p.denied && code != 404) {
						t.Errorf("%s: %s %s with %v answered %d %v", p.name, rt.Method, rt.Path, body, code, b)
					}
				}
			}
		}
	}
	if byID < 30 || lists < 20 || creates < 15 {
		t.Fatalf("the matrix covered too little: %d id routes, %d lists, %d writes", byID, lists, creates)
	}
	if after := tenantDigest(t, w.e.st.DB, w.a); after != before {
		t.Fatal("tenant A's rows changed while other tenants attacked them")
	}
	var planted int
	_ = w.e.st.DB.QueryRow("SELECT count(*) FROM tenants WHERE name='Planted child'").Scan(&planted)
	if planted != 0 {
		t.Fatal("a tenant was planted under tenant A's MSP")
	}
	for _, p := range w.attackers {
		code, got := readStream(t, p, noteA)
		if (code != 200 && code != 403 && !(p.denied && code == 404)) || (p.denied && code != 404) || strings.Contains(strings.ToLower(got), isoMark) {
			t.Errorf("%s: event stream answered %d or carried tenant A's event: %q", p.name, code, got)
		}
	}

	// Positive control: tenant A's own MSP reaches every one of the same routes
	// with the same bodies (on the second fixture set), so the refusals above are
	// isolation, not a malformed request.
	for _, p := range []isoPrincipal{w.control} {
		code, got := readStream(t, p, noteA)
		if code != 200 || !strings.Contains(strings.ToLower(got), isoMark) {
			t.Errorf("control: event stream %d without tenant A's event: %q", code, got)
		}
		for _, l := range isoListsWithMarker {
			if code, b, _ := p.c.do("GET", l, nil, p.hdr...); code != 200 || !leaks(b) {
				t.Errorf("control: GET %s answered %d without tenant A's fixtures: %v", l, code, b)
			}
		}
	}
	// Deletes go last, dependents first (the table lists parents first), so that
	// every route still finds its object.
	var ordered, deletes []route
	for _, rt := range table {
		if rt.Method == "DELETE" {
			deletes = append([]route{rt}, deletes...)
		} else {
			ordered = append(ordered, rt)
		}
	}
	delRank := func(p string) int {
		if strings.HasPrefix(p, "/api/v1/config-backups") {
			return 100
		}
		return strings.Count(p, "/")
	}
	sort.SliceStable(deletes, func(i, j int) bool { // sub-resources before their parent
		return delRank(deletes[i].Path) > delRank(deletes[j].Path)
	})
	ordered = append(ordered, deletes...)
	for _, rt := range ordered {
		key := rt.Method + " " + rt.Path
		if _, skip := isolationSkip[key]; skip || !strings.Contains(rt.Path, "{") {
			continue
		}
		p := w.control
		if strings.HasPrefix(rt.Path, "/api/v1/tenants/") {
			p = isoPrincipal{name: "platform owner", c: w.owner, role: store.RoleSuperAdmin}
		}
		path := isoPath(t, rt, w.set2)
		code, b, _ := p.c.do(rt.Method, path, isoBody(t, rt, key, w.set2), p.hdr...)
		ok := code >= 200 && code < 300
		if want, special := isoControlWant[key]; special {
			ok = false
			for _, c := range want {
				ok = ok || c == code
			}
		}
		if !ok {
			t.Errorf("control %s: %s %s answered %d %v", p.name, rt.Method, path, code, b)
		}
	}
}

// TestIsolationMatrixKnowsEveryIDKind fails fast, without building the world,
// when a route gains an {id} of a kind the matrix cannot seed.
func TestIsolationMatrixKnowsEveryIDKind(t *testing.T) {
	var missing []string
	for _, rt := range (&Server{}).table() {
		if _, skip := isolationSkip[rt.Method+" "+rt.Path]; skip {
			continue
		}
		segs := strings.Split(rt.Path, "/")
		for i, s := range segs {
			if s == "{id}" {
				if _, ok := isoKind[segs[i-1]]; !ok {
					missing = append(missing, rt.Method+" "+rt.Path)
				}
			}
		}
		if rt.Method != "GET" && rt.Method != "DELETE" && strings.Contains(rt.Path, "{") && isoBodies[rt.Method+" "+rt.Path] == nil {
			missing = append(missing, rt.Method+" "+rt.Path+" (no body)")
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("routes the isolation matrix cannot exercise: %v", missing)
	}
}
