# API

Everything the UI does goes through the same REST API under `/api/v1`. The OpenAPI 3.1 document at
`/api/v1/openapi.json` is generated from the server's route table, so it can't list an endpoint that doesn't exist
(`TestOpenAPICoversRoutes`). The **Admin → API** page in the UI lists every route with the permission it needs.

## Authentication

**API tokens** (for scripts): create one under **Admin → API tokens**, choose scopes and an optional expiry. The token
(`nxn_…`) is shown once; only its hash is stored.

```bash
curl -H "Authorization: Bearer $NEXUSNOC_TOKEN" https://noc.example.com/api/v1/monitors
```

A token's rights are its scopes **intersected** with its owner's role, so a token can never do more than the user who
made it. Scopes: `read`, `monitors:write`, `incidents:write`, `alerts:write`.

**Session cookies** (for the browser): `POST /api/v1/auth/login`, then `POST /api/v1/auth/mfa` if two-factor is on.
Every write with a cookie also needs the `X-CSRF-Token` header from `/api/v1/auth/me` and a same-origin `Origin`.

**Agent credentials** (`nna_…`) are only accepted on `/api/v1/agent/assignments` and `/api/v1/agent/results`, and
only there. They come from enrolling a probe agent. [Probe agents](agent-deployment.md)

Browser sessions are required for session management and publication controls. During an MFA challenge, `/auth/me` returns only the pending state, CSRF token and demo indicator.

## Permissions by role

| Permission | super_admin | msp_admin | msp_operator | tenant_admin | operator | auditor | viewer |
|---|---|---|---|---|---|---|---|
| `read` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `monitors:write` | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| `incidents:write` | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| `alerts:write` | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| `status:publish` | ✓ | ✓ | | ✓ | | | |
| `users:manage` | ✓ | ✓ | | ✓ | | | |
| `tokens:manage` | ✓ | ✓ | | ✓ | | | |
| `audit:read` | ✓ | ✓ | | ✓ | | ✓ | |
| `tenants:manage` | ✓ | | | | | | |
| `settings:manage` | ✓ | | | | | | |
| `snmp:manage` | ✓ | ✓ | | ✓ | | | |
| `sso:manage` | ✓ | ✓ | | ✓ | | | |
| `msp:read` | ✓ | ✓ | ✓ | | | | |
| `msp:manage` | ✓ | ✓ | | | | | |

`msp_admin` and `msp_operator` exist only in an MSP tenant and act in its customer tenants after switching; the `msp:*`
permissions need a browser session. [Multi-tenant for MSPs](msp.md)

## Conventions

- JSON in and out. Unknown fields and bodies over 1 MiB are refused.
- Errors: `{"error": "human message", "code": "machine_code"}` with 400, 401, 403, 404 or 429.
- An object in another tenant answers 404.
- Times are Unix milliseconds. Durations in field names carry their unit (`interval_s`, `timeout_ms`).
- Latency values are `null` when nothing was measured.
- Rate limit: 1,200 requests per minute per client address; login: 10 attempts per 5 minutes per address. Five wrong
  passwords lock the account for 15 minutes.

## Endpoints

| Area | Endpoints |
|---|---|
| Health | `GET /healthz`, `GET /readyz` (503 when the database is unreachable or sample writes have failed for over 30 s), `GET /metrics` (Prometheus) |
| Setup and auth | `GET/POST /api/v1/setup`, `POST /auth/login`, `/auth/mfa`, `/auth/logout`, `GET /auth/me`, `POST /auth/password`, `/auth/mfa/setup`, `/auth/mfa/enable`, `/auth/mfa/disable`, `GET/DELETE /auth/sessions` |
| Single sign-on | `GET/PUT/DELETE /sso`, `POST /sso/ldap/test` (session, `sso:manage`); public `POST /sso/discover`, `POST /sso/ldap/login`, `GET /sso/saml/{tenant}/metadata`, `GET /sso/saml/{tenant}/login`, `POST /sso/saml/{tenant}/acs`, `POST /sso/saml/{tenant}/acs/complete`, `GET /sso/continue.js`. See [sso.md](sso.md) |
| Live | `GET /api/v1/overview`, `GET /api/v1/events` (Server-Sent Events, starting with an `event: tenant` frame that names the tenant streamed; 503 `busy` when the server or tenant already has its maximum of open streams), `GET /api/v1/system` |
| Sites | `GET/POST /sites`, `DELETE /sites/{id}` |
| Monitors | `GET/POST /monitors`, `POST /monitors/test`, `GET/PUT/DELETE /monitors/{id}`, `GET /monitors/{id}/samples`, `/rollups`, `/sla` |
| Public status | `GET/PUT/DELETE /monitors/{id}/publication` with an administrator session. `PUT` takes `{"label":"Customer portal"}`. `GET /status/{key}` is anonymous. |
| MTR | `GET/POST /mtr`, `GET/DELETE /mtr/{id}`, `GET /mtr/{id}/history`, `/changes` |
| Incidents | `GET /incidents`, `GET /incidents/{id}`, `GET /incidents/{id}/correlation`, `POST /incidents/{id}/ack`, `/assign`, `/note`, `/resolve` |
| Alerting | `GET/POST /rules`, `PUT/DELETE /rules/{id}`, `GET/POST /channels`, `PUT/DELETE /channels/{id}`, `POST /channels/{id}/test`, `GET /deliveries`, `GET/POST /maintenance`, `DELETE /maintenance/{id}`, `GET/PUT /correlation/settings`, `GET /correlation/graph` ([alert correlation](correlation.md)) |
| Ticket integrations | `GET /ticket-integrations`, `GET /ticket-integrations/{id}`; with a browser session and `alerts:write`: `POST /ticket-integrations`, `PUT/DELETE /ticket-integrations/{id}`, `POST /ticket-integrations/{id}/test`; `GET /ticket-deliveries`; `GET /incidents/{id}/tickets`, `POST /incidents/{id}/tickets` (`incidents:write`). See [tickets.md](tickets.md#api) |
| Admin | `GET/POST /users`, `PUT /users/{id}`, `GET /roles`, `GET/POST /tokens`, `DELETE /tokens/{id}`, `GET /audit`, `GET/POST /tenants`, `PUT /tenants/{id}/targets` (super admin: limit a tenant to CIDRs), `PUT /tenants/{id}/hierarchy` (super admin: MSP and customer tenants) |
| MSP | `GET /auth/tenants`, `POST /auth/tenant` (switch tenant), `GET/POST /msp/customers`, `GET /msp/overview` ([Multi-tenant for MSPs](msp.md)) |
| Discovery | `POST /inventory/discovery` (passive reconciliation), `GET/POST /inventory/scans`, `GET/DELETE /inventory/scans/{id}` (active scan of an authorized range; browser session) |
| Device events | `GET /api/v1/device-events` with `kind` (`syslog` or `trap`), `device_id`, `max_severity` (0 to 7), `before_id` and `limit` (up to 500); newest first, plus which listeners are on |
| Flows | `GET /flows/exporters`, `GET /flows/exporters/{id}/interfaces`, `GET /flows/top` with `by` (`src`, `dst`, `conversation`, `application`), `exporter_id` and `limit` (up to 100), `GET /flows/bandwidth` with `exporter_id`, `if_index` and `direction` (`in`, `out`); all take `from_ms` and `to_ms` (at most 31 days). `POST /flows/exporters`, `PUT/DELETE /flows/exporters/{id}` need `snmp:manage` and a browser session |
| High availability | `GET /api/v1/ha/status`, `GET /api/v1/ha/snapshot` with the shared HA token; exist only when `NEXUSNOC_HA_ROLE` is set |
| Probe agents | `GET /agents`, `POST /agents` and `DELETE /agents/{id}` with an administrator session; agent side `POST /agent/enroll`, `GET /agent/assignments`, `POST /agent/results`. Monitors take `agent_id` to run from an agent. |
| Reports | `GET /reports/sla` (`format=csv` for CSV), `GET /reports/isp` |

Paths after the first column are relative to `/api/v1`.

## Examples

Create an HTTP check:

```bash
curl -X POST -H "Authorization: Bearer $NEXUSNOC_TOKEN" -H 'Content-Type: application/json' \
  https://noc.example.com/api/v1/monitors -d '{
    "name": "Website", "kind": "http", "target": "https://www.example.com/",
    "interval_s": 30, "timeout_ms": 5000, "enabled": true,
    "options": {"expect_status": "200-299", "keyword": "Example"}
  }'
```

With no configured scrape token `/metrics` returns 404. With a configured token, missing or incorrect bearer credentials return 401. Use a separate Prometheus secret and the following scrape configuration.

```yaml
scrape_configs:
  - job_name: nexusnoc
    authorization: { credentials_file: /etc/prometheus/nexusnoc_token }
    static_configs: [{ targets: ["noc.example.com:443"] }]
    scheme: https
```

## Webhook payloads

Webhook channels `POST` JSON with these headers:

- `X-NexusNOC-Event`: `incident.opened`, `incident.resolved` or `test`
- `X-NexusNOC-Timestamp`: Unix seconds
- `X-NexusNOC-Signature`: `sha256=` followed by the hex HMAC-SHA256 of `timestamp + "." + body`, keyed with the channel secret (only when a secret is set)

Check the signature with a constant-time comparison and refuse old timestamps to stop replays.
