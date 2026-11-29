# X / Twitter launch thread (draft, not posted)

1/ NexusNOC 0.1 is out: open-source, self-hosted network observability. Checks, continuous MTR, incidents and SLA/ISP
reports in one Go binary. `docker compose up -d --build` and you're running.
[link to the repository]

2/ The rule we built it around: never show a number that wasn't measured. Lost replies count as loss, not as 0 ms.
Periods with no data are gaps. SLA reports show coverage next to availability, so a stopped probe can't look like 100 %.

3/ Continuous MTR traces the path every few seconds, tells hop rate-limiting apart from real forwarding loss, spots
ECMP, and records route changes. Handy when you need to show your ISP where the packets go missing.

4/ Alerting: loss, latency, p95, jitter, cert expiry and an anomaly score, with hysteresis, maintenance windows and
dependencies. Notifications to webhooks (HMAC-signed), Slack, Discord, Teams, Telegram, email.

5/ Built carefully: Argon2id, TOTP, scoped tokens, tenant isolation tests, strict CSP, SSRF-safe probe policy,
non-root read-only container. gosec, npm audit and a history-wide secret scan are clean.

6/ Measured on 4 cores: 1,000 checks every 10 s, 0 missed ticks, 89 MB RAM.

7/ Not there yet: SNMP, flows, BGP, distributed agents, HA, SSO. They're on the roadmap and listed plainly in the docs.
Apache-2.0. Feedback and contributions welcome.
#opensource #selfhosted #networking #golang #devops
