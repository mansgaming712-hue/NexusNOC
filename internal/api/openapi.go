package api

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/mansgaming712-hue/nexusnoc/internal/version"
)

var paramRe = regexp.MustCompile(`\{(\w+)\}`)

// openapi describes the API from the same route table that serves it, so the
// document cannot list an endpoint that does not exist or miss one that does.
func (s *Server) openapi(w http.ResponseWriter, r *http.Request) {
	paths := map[string]map[string]any{}
	for _, rt := range s.table() {
		if !strings.HasPrefix(rt.Path, "/api/") && rt.Path != "/healthz" && rt.Path != "/readyz" && rt.Path != "/metrics" {
			continue
		}
		if paths[rt.Path] == nil {
			paths[rt.Path] = map[string]any{}
		}
		op := map[string]any{
			"operationId": strings.ToLower(rt.Method) + strings.ReplaceAll(strings.ReplaceAll(rt.Path, "/", "_"), "{id}", "id"),
			"responses": map[string]any{
				"200": map[string]any{"description": "OK"},
				"400": map[string]any{"description": "Invalid request", "content": errContent},
				"401": map[string]any{"description": "Not authenticated", "content": errContent},
				"403": map[string]any{"description": "Forbidden or CSRF failure", "content": errContent},
				"404": map[string]any{"description": "Not found (also returned for another tenant's objects)", "content": errContent},
				"429": map[string]any{"description": "Rate limited", "content": errContent},
			},
		}
		if rt.Auth == "public" {
			op["security"] = []any{}
		} else if rt.Auth == "session" {
			op["security"] = []any{map[string]any{"session": []any{}}}
		} else if rt.Auth == "agent" {
			op["security"] = []any{map[string]any{"agentBearer": []any{}}}
		} else if rt.Auth == "ha" {
			op["security"] = []any{map[string]any{"haBearer": []any{}}}
		} else if rt.Auth == "metrics" {
			op["security"] = []any{map[string]any{"metricsBearer": []any{}}}
		} else if rt.Perm != "" {
			op["x-required-permission"] = string(rt.Perm)
		}
		if rt.PendingMFA {
			op["x-allowed-before-mfa"] = true
		}
		var params []any
		for _, m := range paramRe.FindAllStringSubmatch(rt.Path, -1) {
			schema := map[string]any{"type": "integer", "minimum": 1}
			if m[1] == "kind" {
				schema = map[string]any{"type": "string", "enum": []string{"prefix", "asn", "events", "rpki"}}
			}
			if m[1] == "key" {
				schema = map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{32}$"}
			}
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": schema})
		}
		if params != nil {
			op["parameters"] = params
		}
		if rt.Method == "POST" || rt.Method == "PUT" {
			op["requestBody"] = map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}}
		}
		paths[rt.Path][strings.ToLower(rt.Method)] = op
	}
	writeJSON(w, 200, map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{"title": "NexusNOC API", "version": version.Version, "license": map[string]any{"name": "Apache-2.0", "identifier": "Apache-2.0"},
			"description": "Session cookie auth needs the X-CSRF-Token header on writes. API tokens use Authorization: Bearer nxn_…; a token's effective rights are its scopes intersected with its owner's role."},
		"servers": []any{map[string]any{"url": "/"}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"metricsBearer": map[string]any{"type": "http", "scheme": "bearer", "description": "Dedicated Prometheus scrape credential"},
				"haBearer":      map[string]any{"type": "http", "scheme": "bearer", "description": "Shared high-availability token (NEXUSNOC_HA_TOKEN) between the primary and the standby"},
				"agentBearer":   map[string]any{"type": "http", "scheme": "bearer", "description": "Probe agent credential (nna_…) obtained by enrolment"},
				"session":       map[string]any{"type": "apiKey", "in": "cookie", "name": CookieName},
				"token":         map[string]any{"type": "http", "scheme": "bearer"},
			},
			"schemas": map[string]any{"Error": map[string]any{"type": "object", "properties": map[string]any{"error": map[string]any{"type": "string"}, "code": map[string]any{"type": "string"}}}},
		},
		"security": []any{map[string]any{"session": []any{}}, map[string]any{"token": []any{}}},
		"paths":    paths,
	})
}

var errContent = map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Error"}}}
