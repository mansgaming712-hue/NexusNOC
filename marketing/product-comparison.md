# NexusNOC compared

A rough guide from the maintainers' knowledge of each project's public documentation. It wasn't re-checked against
their latest releases for this document, and none of the other products was run side by side. Projects change; check
their docs before relying on this, and send a correction if something is wrong. "No" for NexusNOC means "not in 0.1". The 0.2.0-dev column describes the development line, which is not released yet.

| | NexusNOC 0.1 | NexusNOC 0.2.0-dev | Uptime Kuma | SmokePing | LibreNMS | Zabbix |
|---|---|---|---|---|---|---|
| Licence | Apache-2.0 | Apache-2.0 | MIT | GPL-2.0 | GPL-3.0 | AGPL-3.0 (7.0+) |
| Language / storage | Go, SQLite | Go, SQLite | Node.js, SQLite or MariaDB | Perl, RRD | PHP, MySQL/MariaDB | C/PHP, SQL database |
| ICMP / TCP / HTTP checks | Yes | Yes | Yes | Yes (probes) | Yes | Yes |
| Continuous MTR with route-change history | Yes | Yes | No | No | No | No (traceroute scripts) |
| SNMP / interfaces | No | Read-only v2c and v3 authPriv, single enrolled devices | No | No | Yes, its specialty | Yes |
| Public BGP / RPKI evidence | No | RIPEstat lookups and hourly watches | No | No | BGP peer state via SNMP | BGP peer state via SNMP templates |
| Distributed probes | No | No | No | Yes | Distributed pollers | Proxies |

## Where NexusNOC fits

Use it when you need trustworthy reachability, latency and path evidence with incidents and reports, self-hosted with
one command. Use LibreNMS or Zabbix when you need SNMP-based infrastructure monitoring; SmokePing when long-term latency
graphs from many vantage points are the goal; Uptime Kuma when you want simple uptime checks and status pages. They can
run side by side.
