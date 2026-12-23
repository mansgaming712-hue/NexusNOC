# Configuration

NocTower is configured only with environment variables. Invalid values stop the server at start with a message that
names the variable. Everything else (monitors, rules, channels, users) is set in the UI or through the API.

> **Legacy `NEXUSNOC_*` variables:** Every `NEXUSNOC_*` variable from before the rename to NocTower still works as a
> fallback when its `NOCTOWER_*` replacement is unset or empty, and logs a deprecation warning. When both are set,
> `NOCTOWER_*` wins. Existing `nexusnoc.db` databases and `nexusnoc-agent` state directories are also reused in place
> without data loss.

Variables marked **secret** also accept `<NAME>_FILE` pointing at a file that holds the value, for Docker or Kubernetes
secrets. Don't put secrets in the Compose file; use an untracked `.env` file or a secrets manager.

| Variable | Default | Meaning |
|---|---|---|
| `NOCTOWER_ADDR` | `:8080` | Listen address. The Compose file publishes it on `127.0.0.1` only |
| `NOCTOWER_DATA_DIR` | `./data` (`/data` in the image) | Database and generated secret key. Created with mode 0700 |
| `NOCTOWER_PUBLIC_URL` | empty | The URL users open, e.g. `https://noc.example.com` (a path prefix is allowed; no query, fragment or user info). Used for the Origin check on writes and for cookie `Secure`. Required for SAML single sign-on |
| `NOCTOWER_COOKIE_SECURE` | `true` if the public URL is `https` | Force the `Secure` cookie flag on or off |
| `NOCTOWER_TRUSTED_PROXIES` | empty | Comma-separated addresses or CIDRs of reverse proxies whose `X-Forwarded-For` is trusted |
| `NOCTOWER_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON on stdout |
| `NOCTOWER_SECRET_KEY` | generated | **secret.** At least 32 characters. Encrypts stored notification credentials, MFA seeds and single sign-on secrets (LDAP service password, SAML signing key). If unset, a random key is written to `DATA_DIR/secret.key` (mode 0600) and reused |
| `NOCTOWER_METRICS_TOKEN` | empty | **secret.** Enables `/metrics` with `Authorization: Bearer <token>`. With an empty token the endpoint returns 404 |
| `NOCTOWER_TLS_CERT_FILE`, `NOCTOWER_TLS_KEY_FILE` | empty | Certificate chain and key for native HTTPS. Setting them turns on hybrid post-quantum HTTPS (TLS 1.3, X25519MLKEM768 only) with no other change. See [post-quantum-tls.md](post-quantum-tls.md) |
| `NOCTOWER_TLS_MODE` | `http`, or `hybrid-required` when a certificate is set | `hybrid-required` or `http`. `http` with a certificate is refused |
| `NOCTOWER_TLS_CA_FILE` | empty | CA bundle the local health checks trust for a private CA |
| `NOCTOWER_ALLOW_CIDRS` | empty | If set, probes may only go to these ranges (plus nothing on the hard-deny list) |
| `NOCTOWER_DENY_CIDRS` | empty | Extra ranges probes may never reach |
| `NOCTOWER_ALLOW_LOOPBACK` | `false` | Allow probing `127.0.0.0/8` and `::1` |
| `NOCTOWER_ALLOW_LINK_LOCAL` | `false` | Allow `169.254.0.0/16` and `fe80::/10`. Cloud metadata addresses stay refused |
| `NOCTOWER_ASN_LOOKUP` | `true` | Look up the owner of **public** MTR hop addresses through Team Cymru's DNS service. This sends those public addresses to a third party; set `false` to keep them local |
| `NOCTOWER_SMTP_ALLOW_PLAINTEXT` | `false` | Allow email channels to send without TLS. Leave off except for a local relay |
| `NOCTOWER_LDAP_ALLOW_PLAINTEXT` | `false` | Allow tenants to use plain `ldap://` without StartTLS for directory sign-in (each tenant must also opt in). Passwords then cross the network in clear text. See [sso.md](sso.md) |
| `NOCTOWER_WORKERS` | `128` | Probe worker pool size (1 to 4096) |
| `NOCTOWER_SNMP_WORKERS` | `2` | SNMP polling workers (1 to 32). See [snmp.md](snmp.md) |
| `NOCTOWER_RETENTION_RAW_DAYS` | `7` | Days of raw samples (1 to 365) |
| `NOCTOWER_RETENTION_AGG_DAYS` | `90` | Days of one-minute rollups (1 to 3650) |
| `NOCTOWER_CORRELATION_WINDOW_S` | `120` | Default [alert correlation](correlation.md) window in seconds for tenants that have not saved their own: 10 to 3600, or `0` to turn correlation off by default |
| `NOCTOWER_DEMO` | `false` | Start the labelled demo: a local lab on loopback and a seeded demo tenant |
| `NOCTOWER_DEMO_PASSWORD` | random | Demo login password; printed once in the log when not set |
| `NOCTOWER_NEW_PASSWORD` | – | Only read by `noctower reset-password` |

## Destination policy

Probes and notification webhooks go through the same policy.

- **Always refused:** `0.0.0.0/8`, cloud metadata (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
  `fd00:ec2::254`), multicast, `240.0.0.0/4`, broadcast, `::/128`, `ff00::/8`.
- **Refused unless allowed:** loopback and link-local (the two `ALLOW_` switches above).
- **Allowed by default:** everything else, including private RFC 1918 and ULA ranges, because monitoring your own
  network is the main use. Set `NOCTOWER_ALLOW_CIDRS` to restrict probes to the ranges you own.

The check happens on every resolved address and again when the socket connects, so DNS rebinding and redirects to a
forbidden address are refused. An IPv6 address that carries an IPv4 one (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`,
IPv4-compatible `::a.b.c.d`) must pass the rules for that IPv4 address too, so `64:ff9b::a9fe:a9fe` can't reach the
metadata service through a NAT64 gateway.

### Limiting a tenant's targets

On a server shared by several tenants, a super admin can confine a tenant to its own ranges. The tenant's monitors and
MTR targets must then fall inside both the server-wide policy and the tenant's list; a scope can narrow the policy but
never widen it. Tenant admins can't change their own scope. Running checks restart with the new scope, and a check
whose target is now outside it fails with a policy error instead of probing. An empty list removes the limit.

API tokens can't carry `tenants:manage`, so this needs a super admin's session: sign in, take the CSRF token from the
reply, and send it with the change. If two-factor sign-in is on, `POST /api/v1/auth/mfa` with the code comes between
the two steps.

```bash
B=https://noc.example.com
CSRF=$(curl -s -c cookies.txt -H "Origin: $B" -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"your-password"}' $B/api/v1/auth/login \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf"])')
curl -X PUT -b cookies.txt -H "Origin: $B" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  $B/api/v1/tenants/2/targets -d '{"allow": ["10.20.0.0/16", "198.51.100.0/24"]}'
rm cookies.txt
```

The change is recorded in the audit log as `tenant.targets`. Notification webhooks follow the server-wide policy only.

## Example `.env`

```
NOCTOWER_PUBLIC_URL=https://noc.example.com
NOCTOWER_TRUSTED_PROXIES=172.18.0.1
NOCTOWER_METRICS_TOKEN_FILE=/run/secrets/metrics_token
NOCTOWER_ALLOW_CIDRS=10.0.0.0/8,192.168.0.0/16,203.0.113.0/24
NOCTOWER_ASN_LOOKUP=false
```

With Docker Compose, copy [`.env.example`](../.env.example) to `.env` next to `docker-compose.yml`; Compose passes it to
the `noctower` service (the demo service ignores it). Keep `.env` out of version control. The repository's `.gitignore`
and `.dockerignore` already exclude it.

## Probe agent

`noctower agent` reads these, plus the destination-policy variables above for its own policy.
[Probe agents](agent-deployment.md)

| Variable | Default | Meaning |
|---|---|---|
| `NOCTOWER_AGENT_SERVER` | (required) | Server URL. `https://` required; `http://` only for a loopback address |
| `NOCTOWER_AGENT_TOKEN` | | One-time enrolment token, needed only until the agent has a credential |
| `NOCTOWER_AGENT_STATE` | `./noctower-agent` | Directory for the credential and result buffer (created with mode 0700) |

## Syslog and SNMP traps

| Variable | Default | Meaning |
|---|---|---|
| `NOCTOWER_SYSLOG_ADDR` | off | UDP address for syslog, for example `:5514` |
| `NOCTOWER_TRAP_ADDR` | off | UDP address for SNMP traps, for example `:9162` |

Both are off until set, and they must differ. Ports below 1024 need extra privileges, so the examples use unprivileged
ports; forward 514 and 162 to them on the host or firewall if your devices can't change port. See
[SNMP](snmp.md#syslog-and-traps) for what is accepted.

## NetFlow, IPFIX and sFlow

| Variable | Default | Meaning |
|---|---|---|
| `NOCTOWER_FLOW_LISTEN` | off | Comma-separated UDP addresses for the flow collector, for example `:2055` or `:2055,:4739,:6343` (at most 8). Each port accepts NetFlow v5, NetFlow v9, IPFIX and sFlow v5 |
| `NOCTOWER_FLOW_TOP_N` | `200` | Keys (exporter, addresses, protocol, ports, interfaces) kept per tenant and minute, by bytes (10 to 5000). The rest is kept as totals per exporter and interface pair |

The collector is off until `NOCTOWER_FLOW_LISTEN` is set. Its addresses must differ from each other and from
`NOCTOWER_SYSLOG_ADDR` and `NOCTOWER_TRAP_ADDR`. Only packets from enrolled exporters are decoded. Flow buckets follow
`NOCTOWER_RETENTION_RAW_DAYS`. See [NetFlow, IPFIX and sFlow](flows.md).
## Ticket integrations

Jira and ServiceNow integrations are set up per tenant in the UI. These variables are optional: they hold server-wide
credentials that a super admin can let an integration use, so the secret never enters the database. See
[tickets.md](tickets.md#server-credentials).

| Variable | Default | Meaning |
|---|---|---|
| `NOCTOWER_TICKETS_ALLOW_HTTP` | `false` | Allow `http://` base URLs for ticket systems. Credentials then cross the network in clear text; only for a lab or a trusted network |
| `NOCTOWER_JIRA_URL` | empty | Jira base URL that the server credentials may be sent to, e.g. `https://acme.atlassian.net` |
| `NOCTOWER_JIRA_USER` | empty | Account email for Jira Cloud; needs `NOCTOWER_JIRA_TOKEN` |
| `NOCTOWER_JIRA_TOKEN` | empty | **secret.** Jira Cloud API token or Server/Data Center personal access token |
| `NOCTOWER_SERVICENOW_URL` | empty | ServiceNow base URL that the server credentials may be sent to |
| `NOCTOWER_SERVICENOW_USER` | empty | ServiceNow user for basic auth; needs `NOCTOWER_SERVICENOW_PASSWORD` (or a token) |
| `NOCTOWER_SERVICENOW_PASSWORD` | empty | **secret.** ServiceNow password for basic auth; needs `NOCTOWER_SERVICENOW_USER` |
| `NOCTOWER_SERVICENOW_TOKEN` | empty | **secret.** ServiceNow OAuth access token |

URLs must be `https` (unless `NOCTOWER_TICKETS_ALLOW_HTTP=true`) with no user info, query or fragment, and a token or
password needs its URL. Outbound requests follow the destination policy above, so a ticket system on a private address
is reachable by default and cloud metadata addresses never are.

## High availability

See [high-availability.md](high-availability.md) for `NOCTOWER_HA_ROLE`, `NOCTOWER_HA_PEER`, `NOCTOWER_HA_TOKEN`,
`NOCTOWER_HA_SYNC_S`, `NOCTOWER_HA_CHECK_S` and `NOCTOWER_HA_FAILOVER_CHECKS`.
