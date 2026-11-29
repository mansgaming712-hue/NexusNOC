# Architecture (summary)

The full description is in [docs/architecture.md](docs/architecture.md), decisions in [DECISIONS.md](DECISIONS.md).

- **One process:** HTTP server and REST API, scheduler with a bounded worker pool, probes (ICMP, TCP, HTTP, TLS, DNS,
  NTP), MTR sessions, alert engine, notification queue, live event hub.
- **Storage:** embedded SQLite in WAL mode with a batched write queue, one-minute rollups, retention 7 days raw and 90
  days aggregated by default.
- **UI:** React + TypeScript, built by Vite, embedded in the binary, served with a strict Content-Security-Policy.
- **Safety boundary:** every probe and webhook destination passes `internal/policy`, again at connect time.
- **Tenancy:** every tenant-owned query is scoped by the authenticated principal; live events are tenant-partitioned.
- **Deployment:** non-root, read-only container with only `NET_RAW`; Compose binds to `127.0.0.1`.

```
browser / scripts ──HTTPS (reverse proxy)──▶ HTTP server ─┬─ auth, RBAC, CSRF, rate limits
                                                          ├─ REST API + OpenAPI + SSE + /metrics
                                                          └─ embedded UI
scheduler ──▶ worker pool ──▶ probes ──policy──▶ network
MTR sessions ─────────────────────────policy──▶ network
probe results ──▶ write queue ──▶ SQLite ──▶ rollups, retention
             └─▶ alert engine ──▶ incidents ──▶ notification queue ──policy──▶ webhooks, chat, SMTP
everything ──▶ event hub ──▶ SSE subscribers (per tenant)
```
