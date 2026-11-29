# Show HN (draft, not posted)

**Title:** Show HN: NexusNOC – self-hosted network monitoring that shows gaps instead of guessing

**Text:**

NexusNOC is an open-source (Apache-2.0) network observability tool: ICMP/TCP/HTTP/TLS/DNS/NTP checks, continuous MTR,
incidents, alerting and SLA/ISP reports. It's a single Go binary with an embedded SQLite database and a React UI.

The design rule is that nothing is shown that wasn't measured. Latency statistics use received replies only, missing
periods stay empty, and the SLA report puts coverage (measured / expected) next to availability (successful /
expected), so a dead probe can't produce a nice uptime number.

Some details that might interest HN:

- MTR distinguishes ICMP rate-limiting at an intermediate hop from loss that carries through to the destination, and
  records ECMP and route changes.
- Every probe resolves first, checks each address against a destination policy (metadata endpoints are hard-denied),
  and the check is repeated at socket connect time to stop DNS rebinding.
- The container runs as non-root on a read-only filesystem with only CAP_NET_RAW, granted as a file capability on the
  binary.
- On 4 cores, 1,000 checks every 10 s ran with zero missed ticks and 89 MB RSS.

It's early. No SNMP, flows, distributed agents or HA yet, and the UI has no browser end-to-end tests. I'd like feedback
on the MTR loss attribution and on what you'd need next.
