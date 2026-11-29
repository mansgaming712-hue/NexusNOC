# Roadmap

This is a plan, not a promise. Order can change with feedback. Each item links back to the product plan in
[docs/DIRECTIVE.md](docs/DIRECTIVE.md); its status lives in [IMPLEMENTATION_MATRIX.md](IMPLEMENTATION_MATRIX.md).

## Next (0.2)

- Browser end-to-end tests (Playwright) for login, monitors, incidents and reports.
- Recorded demos: hero GIF and screenshots from the labelled demo, plus short MP4s.
- Kubernetes manifests and a Helm chart, tested on kind.
- Public status pages (read-only, opt-in per monitor).

## Later (0.3 to 0.5)

- SNMP v2c/v3 polling: interfaces, errors, CPU and memory on routers and switches (read-only).
- Remote probe agents: outbound-only connection to the server, signed enrolment, results queued while offline.
- Network discovery and asset inventory on ranges the operator owns, with topology from LLDP/CDP.
- Flow analytics: NetFlow v5/v9, IPFIX, sFlow collection with top talkers.
- SSO with OpenID Connect, then SAML.

## Exploring

- BGP route monitoring through public route collectors or a local BMP feed.
- Streaming telemetry (gNMI).
- PostgreSQL storage and active/passive high availability.
- Automation runbooks triggered by incidents, with approval steps.

## Not planned

Anything that changes or disrupts the networks NexusNOC watches: traffic injection beyond the measurement probes
themselves, device configuration pushes without an explicit, audited runbook, or scanning ranges the operator doesn't own.
