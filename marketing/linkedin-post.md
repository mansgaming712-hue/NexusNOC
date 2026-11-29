# LinkedIn post (draft, not posted)

I've released NexusNOC 0.1, an open-source, self-hosted network observability tool.

It came out of a simple frustration: monitoring dashboards that show a confident 100 % when the probe simply stopped
reporting. NexusNOC only shows what it measured. Lost replies are loss, missing periods are gaps, and every SLA report
shows coverage next to availability.

What it does today:
• ICMP, TCP, HTTP(S), TLS, DNS and NTP checks, from 1-second to 24-hour intervals
• Continuous MTR with per-hop loss, ECMP detection and route-change history
• Incidents and alerts with hysteresis, maintenance windows and dependencies
• SLA and ISP evidence reports
• Multi-tenant RBAC, TOTP, scoped API tokens, audit log, OpenAPI, Prometheus metrics

It runs as one hardened container. On 4 cores it kept 1,000 checks every 10 seconds on schedule with 89 MB of memory.

It's early: SNMP, flow analytics, distributed agents and high availability are still on the roadmap. If you run
networks, I'd value your feedback on what matters most next.

Apache-2.0: [link to the repository]

#NetworkMonitoring #NetworkEngineering #NOC #OpenSource #SelfHosted #Golang #DevOps #SRE
