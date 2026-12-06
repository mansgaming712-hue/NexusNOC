# Network Intelligence release candidate

This candidate adds operator-authorized SNMP monitoring, passive public routing observations, scheduled routing watches, tenant inventory, LLDP/CDP neighbor maps and cross-source ISP reports. It also adds a strict hybrid TLS listener for the dashboard and API. The published v0.1.0 alpha remains the production release reference until maintainers review and publish a successor.

## Enable hybrid HTTPS

Set the public HTTPS URL, provide its certificate chain and private key, and select `NEXUSNOC_TLS_MODE=hybrid-required`. The TLS 1.3 listener requires X25519MLKEM768, including for health checks. It rejects classical-only clients. Production needs a certificate valid for the deployed hostname and a compatible browser, API client and metrics scraper. [Deployment and verification](post-quantum-tls.md)

## Upgrade and rollback

Stop the old binary and retain a complete cold backup of its data directory and its matching secret key. Start the candidate against a copy first. Schema 9 adds routing watches. Verify authentication, decrypted notification configuration, tenant data and readiness before switching traffic. Roll back by restoring the original version's cold backup together with its key. [Recovery drill](disaster-recovery.md)

## Review scope

- Standard MIBs, read-only SNMPv2c and SNMPv3 authPriv, encrypted credential rotation, per-poll access checks, counter continuity and alert handling. Physical sensor and proprietary MIB behavior require model-specific evidence. [SNMP](snmp.md)
- Tenant inventory and reconciled ICMP/SNMP address observations. IP-MIB addresses and LLDP/CDP links retain their original sources. Discovery covers measured addresses within the current managed scope. An unmonitored host that has never replied or appeared in an agent table has no record. [Topology](topology.md)
- One fixed RIPEstat provider, selected RIS collectors and route-origin validation. Watches run hourly and can produce alerts on fresh, available data. Public collector coverage and archive freshness limit conclusions. [Routing](routing-providers.md)
- A printable timeline of operator-selected sources. Scope and observation times accompany the evidence. [ISP reports](isp-evidence.md)

Before public release, review the migrations and security changes, verify the operator's production TLS endpoint, and record hardware interoperability for any vendor model claimed in release materials. See the implementation matrix and the measured workload results in the source repository.
