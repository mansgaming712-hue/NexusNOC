# Roadmap

This is a plan, not a promise. Order can change with feedback from people running NexusNOC. What isn't built yet, and
what is only partly built, is listed in [docs/limitations.md](docs/limitations.md).

0.3.0 adds probe agents, opt-in active discovery, an active/passive high-availability pair and syslog/SNMP trap intake. 0.2.0 included read-only SNMP, passive routing lookups with scheduled routing watches and RPKI validation, read-only LLDP/CDP neighbor collection, scoped address discovery from retained observations, joint ISP evidence and strict hybrid HTTPS. Hardware interoperability and some release gates remain open; see the [verification record](docs/phase-a-verification.md) and [limitations](docs/limitations.md).

## How the order was chosen

Three questions, in this order:

1. **Does it make what's already there trustworthy?** An alpha that reports wrong numbers or can't be tested in a
   browser loses people faster than a missing feature.
2. **How many of the people NexusNOC is for need it?** Small ISPs, MSPs, campus and branch-office network teams, and
   homelab operators all need checks from more than one place and device health over SNMP. Fewer need flows or BGP.
3. **What does it depend on?** Topology needs discovery, discovery needs SNMP, multi-site needs agents, HA needs a
   storage layer other than SQLite.

## Already in 0.1.0

These were on the list and exist today, with tests: alerting and incidents (rules, hysteresis, maintenance,
dependencies, webhooks, chat and email), RBAC with five roles and scoped API tokens, multi-tenancy with per-tenant
target scopes, and a Prometheus `/metrics` endpoint. Multi-site is partial: sites group monitors, but every check runs
from the one server.

## Development checkpoints

| Phase | Deliverable | Gate |
| --- | --- | --- |
| A · 0.2 | Browser tests and real UI captures, responsive tables, opt-in public status, authenticated Prometheus, Grafana, Kubernetes and Helm | Rebuild the embedded UI, run the race and browser suites, restore encrypted data from v0.1, and exercise deployment. [Current evidence](docs/phase-a-verification.md) |
| B · SNMP | Read-only v2c/v3 polling, encrypted tenant credentials, interfaces and device health | Validate authorized local agents, v3 authPriv, rollover, reboot, discontinuity, speed and index changes, timeouts and malformed responses before integration |
| C · Routing | Passive provider adapters, ASN and prefix history, source-qualified events and RPKI | Validate dated fixtures, provider freshness, rate limits and outages. [Provider evaluation](docs/routing-providers.md) |
| D · Inventory | Opt-in authorized discovery, neighbor evidence and interactive topology | Verify scope enforcement and provenance for each displayed link |
| E · Incidents | Correlated timelines and ISP reports joining measured and externally observed events | Demonstrate attributable evidence for every entry and distinguish coincident events from causation |
| F · Quality | Browser, accessibility and security regressions, mixed-workload measurements, deployment and project documentation | Publish reproducible methods, tested environments and limits |
| G · Release candidate | Reviewed changes, verified deployment and upgrade paths, release notes and artifacts | Publish a prerelease only after review and passing quality gates |

Probe agents, active discovery, an active/passive high-availability pair and syslog/trap intake arrived in 0.3. SSO (SAML, LDAP/AD), MSP tenancy, flow analytics, alert correlation and Jira/ServiceNow tickets are on main and not yet released. Streaming telemetry, OIDC and SCIM remain longer-term work. [Probe agents](docs/agent-deployment.md) · [High availability](docs/high-availability.md)

## Not planned

Anything that changes or disrupts the networks NexusNOC watches: traffic injection beyond the measurement probes
themselves, device configuration pushes without an explicit, audited runbook, or scanning ranges the operator doesn't
own.
