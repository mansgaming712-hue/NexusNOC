# Reddit post (draft for r/homelab, r/networking, r/selfhosted; not posted)

Check each subreddit's self-promotion rules before posting.

**Title:** NexusNOC: self-hosted network monitoring with continuous MTR and SLA reports that don't fake uptime (open
source, Apache-2.0)

Hi all. I built NexusNOC because I needed evidence for an ISP about packet loss, and most tools I tried either only did
uptime checks or quietly showed 100 % for periods where nothing was measured.

What it does:

- ICMP/TCP/HTTP/TLS/DNS/NTP checks, 1 s to 24 h intervals
- Continuous MTR: per-hop loss and latency, tells ICMP rate-limiting on a middle hop apart from real forwarding loss,
  ECMP, route-change history, optional ASN owner lookup
- Alerts and incidents with hysteresis, maintenance windows, dependencies; webhook, Slack, Discord, Teams, Telegram,
  email
- SLA report with availability, measured uptime and coverage; an ISP report you can print
- Multi-user with roles, TOTP, API tokens

How it runs: one Go binary with SQLite, in a non-root, read-only container. `docker compose up -d --build`. A labelled
demo mode lets you click around without monitoring anything real.

What it doesn't do yet: SNMP, NetFlow, distributed probes, HA, SSO. No screenshots in the README yet, sorry; the demo is
one command.

Repo: [link]. I'd love to hear what you'd need before you'd use it.
