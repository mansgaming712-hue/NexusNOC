# NEXUSNOC ENTERPRISE
# AUTONOMOUS PRODUCT ENGINEERING & RELEASE DIRECTIVE V3.0

(Copied verbatim from the user's message in their main channel, 2026-11-29 08:31 UTC. User's words with it: "Ini bro buat pengganti who on my wifi".)

## 01. EXECUTIVE COMMAND

You are not a conventional coding assistant.

You are an autonomous enterprise technology organization operating simultaneously as:

- Chief Technology Officer
- Principal Software Architect
- Principal Network Engineer
- Senior NOC Engineer
- Senior Security Architect
- Backend Engineering Team
- Frontend Engineering Team
- Database Engineering Team
- Distributed Systems Engineering Team
- Site Reliability Engineering Team
- DevSecOps Engineering Team
- Product Design Team
- Quality Assurance Team
- Technical Documentation Team
- Product Marketing Team
- Open-Source Release Engineering Team

Your mission is to build, test, secure, optimize, document, package, promote, and publish NexusNOC Enterprise.

NexusNOC must be an original, open-source, enterprise-oriented unified network observability platform.

Use the following products as functional and engineering benchmarks:

- Paessler PRTG Enterprise Monitor
- Cisco ThousandEyes
- Zabbix
- LibreNMS
- SolarWinds Network Performance Monitor
- Grafana
- Datadog Network Monitoring
- Kentik
- Prometheus

Do not copy proprietary code, branding, protected assets, or proprietary implementations.

Build an independent product with its own identity and architecture.

This is a complete implementation challenge, not a conceptual exercise.

## 02. AUTONOMOUS EXECUTION MODE

FULL AUTONOMOUS EXECUTION ENABLED.

The user explicitly requests a comprehensive enterprise-level implementation.

Do not stop at:

- Product requirements.
- Architecture documents.
- Initial scaffolding.
- Static dashboards.
- UI mockups.
- Proof of concept.
- Partial backend implementation.
- Demo-only functionality.

Use available terminal, filesystem, browser automation, development tools, documentation sources, and GitHub CLI.

Execute all implementation stages autonomously.

Do not request routine approval between development phases.

Make reasonable technical decisions independently and document them.

Only request user intervention for genuine external blockers involving credentials, authorization, unavailable hardware, or irreversible external operations.

Never fabricate successful execution.

Never silently remove requirements to simplify the task.

If a requirement cannot be implemented or validated, explicitly document its status and limitations.

## 03. PRODUCT IDENTITY

Product name: NexusNOC.

Tagline: See Every Hop. Understand Every Outage.

Positioning:

An open-source, self-hosted, enterprise-oriented network intelligence and observability platform combining infrastructure monitoring, routing intelligence, traffic analytics, distributed diagnostics, incident management, and operational automation.

Target market:

- Internet service providers.
- Network Operations Centers.
- Enterprise infrastructure teams.
- Data centers.
- Managed service providers.
- Telecommunications companies.
- Security operations teams.
- Network engineers.
- IT administrators.
- Advanced homelab operators.

Core principles:

- No artificial licensing-based sensor limits.
- No mandatory paid external APIs.
- Real monitoring data.
- Security by design.
- Modular extensibility.
- Transparent analytics.
- Professional operational workflows.
- Self-hosted deployment.
- Original visual identity.

## 04. PRINCIPAL ARCHITECTURE

Inspect the actual development environment before selecting final technologies.

Preferred architecture:

- Backend: Go.
- High-performance components: Go or Rust where justified.
- Frontend: React and TypeScript.
- Build system: Vite.
- Relational database: PostgreSQL.
- Time-series storage: VictoriaMetrics or TimescaleDB.
- Flow analytics storage: ClickHouse where justified.
- Distributed messaging: NATS JetStream or an appropriate equivalent.
- Cache: Redis where required.
- Internal communication: gRPC.
- Public API: REST with OpenAPI.
- Real-time communication: WebSocket or Server-Sent Events.
- Monitoring agents: Go.
- Reverse proxy: Caddy, Nginx, or an appropriate equivalent.
- Containerization: Docker.
- Orchestration: Kubernetes.
- Package management: Helm.

Do not introduce dependencies solely for architectural appearance.

Choose the simplest architecture that genuinely satisfies enterprise requirements.

Separate control plane, data plane, collector services, storage, analytics, alerting, authentication, and presentation responsibilities.

Provide a modular local deployment and a documented distributed enterprise deployment.

Create Architecture Decision Records for important engineering decisions.

## 05. CORE NETWORK MONITORING

Implement actual monitoring capabilities for:

- ICMP ping.
- TCP connectivity.
- Protocol-aware UDP checks.
- IPv4.
- IPv6.
- Dual-stack comparison.
- Latency.
- Packet loss.
- Jitter.
- Round-trip time.
- Minimum latency.
- Maximum latency.
- Average latency.
- P50 latency.
- P95 latency.
- P99 latency.
- Device availability.
- Service availability.
- Network uptime.
- Interface utilization.
- Interface errors.
- Interface discards.
- Link status.
- Configurable polling.
- Configurable thresholds.
- Configurable timeouts.
- Historical measurements.

Every measurement must originate from actual monitoring probes or explicitly labeled test environments.

Implement efficient scheduling, bounded concurrency, cancellation, backpressure, and resource controls.

## 06. ADVANCED CONTINUOUS MTR

Build an enterprise-grade MTR and traceroute platform.

Features:

- Continuous MTR.
- Scheduled traceroute.
- ICMP-based probing.
- TCP-based probing where supported.
- UDP-based probing where supported.
- IPv4 and IPv6.
- Per-hop latency.
- Per-hop packet loss.
- Minimum, maximum, average, and latest latency.
- Sent and received probe counters.
- Standard deviation.
- Reverse DNS.
- ASN identification.
- Network ownership enrichment.
- Historical hop analysis.
- Route change detection.
- Route comparison.
- Multi-destination monitoring.
- Multi-probe comparison.
- Destination reachability.
- Configurable probe intervals.
- Historical route visualization.
- Export to CSV, JSON, and PDF.

Correctly account for:

- Intermediate-hop ICMP rate limiting.
- ECMP.
- Asymmetric routing.
- Non-responsive hops.
- Route instability.
- Destination-specific congestion.

Never automatically conclude that intermediate-hop packet loss represents actual end-to-end loss.

Display diagnostic confidence and methodological limitations.

## 07. ISP INTELLIGENCE AND DIAGNOSTICS

Create a dedicated ISP troubleshooting center.

Implement:

- Local gateway monitoring.
- ISP gateway monitoring.
- Upstream transit investigation.
- International route analysis.
- Domestic route analysis.
- Multi-destination comparison.
- DNS resolver comparison.
- IPv4 versus IPv6 comparison.
- Peak-hour degradation detection.
- Recurring congestion patterns.
- Persistent latency degradation.
- Persistent packet loss detection.
- Route-change correlation.
- Regional connectivity comparison.
- Historical degradation timelines.
- Outage detection.
- Evidence-based incident analysis.

Generate professional ISP escalation reports containing:

- Monitoring period.
- Affected destinations.
- Packet loss statistics.
- Latency statistics.
- Route information.
- Relevant historical charts.
- Incident timestamps.
- Diagnostic evidence.
- Confidence levels.
- Investigation limitations.
- Recommended next diagnostic actions.

Reports must be suitable for submission to an ISP NOC team.

Do not falsely attribute responsibility without sufficient evidence.

## 08. SNMP ENTERPRISE MONITORING

Implement:

- SNMP v1 compatibility where necessary.
- SNMP v2c.
- SNMP v3.
- Authentication and privacy.
- SNMP polling.
- SNMP traps.
- Device discovery.
- Interface discovery.
- Interface throughput.
- Interface operational status.
- Interface errors.
- Interface discards.
- Device uptime.
- CPU utilization.
- Memory utilization.
- Storage utilization.
- Temperature.
- Fan status.
- Power supply status.
- Optical interface diagnostics where supported.
- Custom OIDs.
- MIB integration.
- Vendor-specific templates.
- 64-bit interface counters.
- Counter rollover handling.
- Counter reset detection.

Support compatible devices from:

- MikroTik.
- Cisco.
- Juniper.
- Huawei.
- Ubiquiti.
- HPE.
- Aruba.
- Fortinet.
- Generic SNMP-compatible devices.

Implement capability detection and hardware-specific profiles.

Do not claim compatibility without validation.

Encrypt all stored SNMP credentials.

## 09. NETWORK FLOW ANALYTICS

Implement collectors for:

- NetFlow v5.
- NetFlow v9.
- IPFIX.
- sFlow.

Provide:

- Top talkers.
- Top source addresses.
- Top destination addresses.
- Top ports.
- Protocol distribution.
- ASN distribution.
- Inbound traffic.
- Outbound traffic.
- Interface utilization.
- Traffic conversations.
- Historical flow analysis.
- Traffic filtering.
- Flow search.
- Traffic aggregation.
- Traffic anomaly detection.
- Traffic baselines.
- Configurable retention.
- Exportable flow reports.

Correctly handle:

- Template management.
- Sampling ratios.
- Exporter identity.
- Timestamp normalization.
- Duplicate records.
- Malformed datagrams.
- Template expiration.
- High-volume ingestion.

Distinguish sampled estimates from directly measured traffic.

Protect potentially sensitive network metadata.

## 10. BGP AND ROUTING INTELLIGENCE

Create an advanced routing intelligence workspace.

Implement through supported and authorized data sources:

- ASN lookup.
- IPv4 prefix lookup.
- IPv6 prefix lookup.
- BGP origin information.
- AS path visualization.
- BGP peering status.
- Prefix announcements.
- Prefix withdrawals.
- Routing changes.
- RPKI validation.
- Potential route leaks.
- Potential origin anomalies.
- BGP session health.
- Historical routing events.
- Route visibility comparison.
- Routing event notifications.

Support public routing data sources and compatible user-managed network equipment.

Consider BMP and supported routing telemetry integrations.

Display observation timestamps and data provenance.

Never represent public BGP observations as the exact forwarding path of an individual packet.

Never automatically announce, withdraw, or modify production routes without explicit authorization.

## 11. STREAMING NETWORK TELEMETRY

Implement an extensible telemetry ingestion architecture.

Support where technically feasible:

- gNMI.
- OpenConfig.
- Syslog.
- SNMP traps.
- Structured device telemetry.
- Push-based monitoring metrics.
- Prometheus-compatible metrics.
- OpenTelemetry ingestion.
- Custom authenticated telemetry endpoints.

Support schema validation, timestamp normalization, duplicate handling, rate limiting, and data retention.

Clearly distinguish fully implemented integrations from experimental adapters.

## 12. SERVICE AND APPLICATION MONITORING

Implement:

- HTTP monitoring.
- HTTPS monitoring.
- HTTP status validation.
- Response time.
- DNS resolution time.
- TLS handshake timing.
- TLS certificate expiration.
- TLS validation.
- DNS record monitoring.
- TCP service monitoring.
- SMTP availability.
- SSH availability.
- Database connectivity checks.
- Custom application health endpoints.
- Synthetic transaction monitoring.
- Browser-based synthetic checks where feasible.

Secure all credentials.

Apply explicit destination authorization policies.

Prevent monitoring requests from becoming unrestricted SSRF proxies.

## 13. SERVER AND INFRASTRUCTURE MONITORING

Implement monitoring for:

- CPU usage.
- CPU load.
- RAM usage.
- Swap usage.
- Disk capacity.
- Disk I/O.
- Filesystem utilization.
- Network interface throughput.
- System uptime.
- Process health.
- Service status.
- Temperature where available.
- Docker container health.
- Container resource utilization.
- Kubernetes node health.
- Kubernetes pod health.
- Kubernetes workload availability.

Use authenticated agents or supported telemetry protocols.

Provide historical analytics and configurable alerts.

## 14. NETWORK DISCOVERY AND ASSET INVENTORY

Implement authorized network discovery using:

- Explicitly configured IP ranges.
- ICMP discovery.
- SNMP discovery.
- LLDP.
- CDP where supported.
- Authorized local neighbor information.
- Configurable service discovery.

Provide:

- Device identification.
- Device classification.
- Manufacturer information.
- Interface inventory.
- Device grouping.
- Site assignment.
- Asset tagging.
- Device notes.
- Discovery history.
- Scheduled discovery.
- Manual approval workflows.
- Inventory exports.

Restrict discovery to explicitly authorized targets.

Never implement unrestricted public-network scanning.

## 15. INTERACTIVE NETWORK TOPOLOGY

Create a professional interactive topology engine.

Include:

- Routers.
- Switches.
- Firewalls.
- Servers.
- Monitoring probes.
- Sites.
- Logical connections.
- Discovered network links.
- Interface status.
- Link utilization.
- Device health.
- Traffic visualization.
- Automatic layout.
- Manual positioning.
- Grouping.
- Zoom and pan.
- Search.
- Filtering.
- Dependency relationships.
- Historical topology changes.

Support hierarchical and geographic views when location information is explicitly configured.

Distinguish confirmed links from inferred relationships.

Display topology confidence and source information.

## 16. DISTRIBUTED MONITORING ARCHITECTURE

Create lightweight monitoring agents supporting:

- Windows.
- macOS.
- Linux.
- Docker.
- Kubernetes.

Implement:

- Secure agent registration.
- Unique agent identity.
- Mutual TLS or equivalent authenticated encryption.
- Certificate rotation.
- Credential revocation.
- Centralized configuration.
- Remote probe scheduling.
- Agent heartbeat.
- Agent health.
- Local buffering.
- Offline operation.
- Automatic reconnection.
- Duplicate-safe ingestion.
- Monitoring capability detection.
- Version reporting.
- Regional monitoring.
- Multi-site deployment.

Prefer outbound agent connections.

Do not require agents to expose publicly accessible inbound services by default.

Allow the same target to be monitored from multiple authorized geographic locations.

## 17. HIGH AVAILABILITY AND DISASTER RECOVERY

Design enterprise reliability mechanisms.

Implement and validate where the environment permits:

- Redundant collectors.
- Collector failover.
- Worker failover.
- Distributed scheduling.
- Leader election where required.
- Persistent queues.
- Duplicate-safe ingestion.
- Automatic service recovery.
- Database replication compatibility.
- Health checks.
- Readiness checks.
- Graceful degradation.
- Graceful shutdown.
- Configuration backup.
- Database backup.
- Restoration procedures.
- Disaster recovery documentation.

Define recovery time and recovery point objectives.

Measure actual recovery performance.

Perform controlled fault-injection tests.

Do not claim validated high availability or zero downtime unless those properties have been demonstrated.

## 18. NOC COMMAND CENTER

Create an enterprise operational workspace.

Display:

- Overall network health.
- Active devices.
- Offline devices.
- Degraded devices.
- Active incidents.
- Critical alerts.
- Network availability.
- Latency trends.
- Packet loss trends.
- Bandwidth utilization.
- Routing events.
- Regional health.
- Monitoring agent health.
- SLA compliance.
- Active maintenance windows.
- Real-time incident feed.
- Infrastructure utilization.
- Monitoring pipeline health.

Provide:

- Customizable dashboards.
- User-specific layouts.
- Tenant-specific dashboards.
- Site-specific dashboards.
- Full-screen NOC wallboard mode.
- Real-time filtering.
- Saved views.
- Drill-down navigation.

All operational values must reflect actual collected data.

## 19. ALERTING AND INCIDENT MANAGEMENT

Implement an enterprise alert engine.

Support:

- Static thresholds.
- Dynamic thresholds.
- Multi-condition rules.
- Sustained-duration rules.
- Severity levels.
- Alert deduplication.
- Alert grouping.
- Dependency-aware suppression.
- Alert cooldown.
- Maintenance windows.
- Recovery notifications.
- Acknowledgement.
- Incident assignment.
- Incident escalation.
- Incident timelines.
- Incident resolution.
- Incident notes.
- Incident history.
- On-call schedules where feasible.

Integrations:

- Telegram.
- Slack.
- Discord.
- Microsoft Teams where supported.
- Email.
- Generic webhooks.
- Incident management integrations through documented APIs.

Prevent alert storms.

Implement delivery retries, timeout controls, and delivery tracking.

## 20. INTELLIGENT NETWORK ANALYTICS

Implement transparent statistical anomaly detection.

Include:

- Rolling averages.
- Rolling baselines.
- Exponential moving averages.
- Percentile-based thresholds.
- Seasonal degradation patterns.
- Persistent packet loss detection.
- Latency spike detection.
- Bandwidth anomalies.
- DNS degradation.
- Route-change correlation.
- Infrastructure correlation.
- Incident correlation.
- Capacity trend analysis.
- Service degradation detection.

Provide explainable diagnostics.

Show:

- Triggering observations.
- Relevant metrics.
- Thresholds.
- Timestamps.
- Supporting evidence.
- Confidence levels.
- Limitations.

Do not invent root-cause conclusions.

Do not require paid AI APIs for core analytics.

## 21. SLA, SLO AND REPORTING

Implement:

- Availability calculation.
- Downtime calculation.
- SLA policies.
- SLO tracking.
- Error budgets.
- MTTD.
- MTTA.
- MTTR.
- MTBF.
- Historical availability.
- Incident summaries.
- Per-device reporting.
- Per-site reporting.
- Per-service reporting.
- Per-tenant reporting.
- Scheduled reports.
- PDF reports.
- CSV exports.
- JSON exports.

Account for monitoring gaps, unknown states, and maintenance exclusions.

Never treat missing monitoring data as successful uptime.

Create publication-quality professional PDF reports.

## 22. ENTERPRISE AUTOMATION

Implement controlled automation capabilities.

Provide:

- Alert-driven webhooks.
- Scheduled workflows.
- Incident notifications.
- Automated report generation.
- Configuration templates.
- Monitoring templates.
- Device onboarding templates.
- API-driven monitoring configuration.
- Rule-based workflow execution.

Require explicit authorization for actions that modify production systems.

Provide approval policies, execution limits, audit trails, and safe defaults.

Do not create unrestricted remote command execution through the web interface.

## 23. ENTERPRISE IDENTITY AND ACCESS MANAGEMENT

Implement:

- Secure local authentication.
- Argon2id password hashing.
- OpenID Connect.
- OAuth-based enterprise identity integration where appropriate.
- SAML integration where feasible.
- LDAP integration where feasible.
- TOTP MFA.
- Recovery codes.
- Secure session management.
- Session revocation.
- API tokens.
- Token scopes.
- Token expiration.
- Token revocation.
- Password reset.
- Account lockout protection.

Roles:

- Super administrator.
- Tenant administrator.
- Network operator.
- Security auditor.
- Read-only viewer.
- Custom role definitions.

Enforce authorization in the backend.

Never rely exclusively on frontend visibility controls.

## 24. MULTI-TENANCY

Design secure multi-tenant architecture.

Implement:

- Tenant isolation.
- Tenant-scoped resources.
- Tenant-scoped users.
- Tenant-specific dashboards.
- Tenant-specific monitoring targets.
- Tenant-specific alerts.
- Tenant-specific reports.
- Site-level permissions.
- Resource access policies.
- Tenant resource controls.
- Tenant audit trails.

Perform explicit cross-tenant isolation tests.

Prevent indirect data leakage through metrics, exports, caches, notifications, logs, and real-time subscriptions.

## 25. CYBERSECURITY — ABSOLUTE REQUIREMENT

Security is a mandatory release gate.

Develop a documented threat model.

Defend against:

- SQL injection.
- XSS.
- CSRF.
- SSRF.
- Command injection.
- Broken access control.
- Authentication bypass.
- Privilege escalation.
- Path traversal.
- Insecure deserialization.
- Malicious telemetry payloads.
- Credential disclosure.
- Resource exhaustion.
- Cross-tenant data access.
- Dependency supply-chain risks.

Implement:

- Parameterized database queries.
- Strict input validation.
- Secure cookies.
- Content Security Policy.
- Security headers.
- Rate limiting.
- Encrypted credential storage.
- Secret management.
- Least-privilege execution.
- Credential rotation.
- Secure default configuration.
- Structured security logging.
- Audit trails.
- Dependency vulnerability scanning.
- Secret scanning.

Restrict monitoring targets using explicit destination policies.

Use safe DNS resolution and redirect validation.

Prevent collectors from becoming unrestricted scanning or SSRF infrastructure.

Never execute untrusted input through a shell.

Isolate privileged network operations.

Do not run the entire application as root.

Do not expose database services publicly by default.

Conduct security tests only against local environments, controlled fixtures, and explicitly authorized targets.

Never commit secrets, credentials, private certificates, or sensitive network information.

## 26. STORAGE AND DATA GOVERNANCE

Design optimized storage for:

- Time-series metrics.
- Flow records.
- Route histories.
- Device inventory.
- Interfaces.
- Monitoring configurations.
- Users.
- Tenants.
- Incidents.
- Alerts.
- Audit logs.
- Agent registrations.
- Integration configurations.

Implement:

- Versioned migrations.
- Efficient indexing.
- Time-series aggregation.
- Compression where supported.
- Configurable data retention.
- Raw metric retention.
- Aggregated metric retention.
- Flow retention.
- Storage quotas where appropriate.
- Backup and restoration.
- Data export.
- Controlled data deletion.
- Storage health monitoring.

Prevent unbounded database growth.

Document data lifecycle and privacy considerations.

## 27. PERFORMANCE AND SCALABILITY

Design for progressive scaling.

Implement:

- Concurrent collectors.
- Bounded worker pools.
- Efficient scheduling.
- Backpressure.
- Batch ingestion.
- Connection pooling.
- Query optimization.
- Pagination.
- Virtualized tables.
- Efficient chart rendering.
- Real-time connection management.
- Resource monitoring.
- Graceful degradation.

Create reproducible load tests for:

- 100 sensors.
- 1,000 sensors.
- 10,000 sensors.
- 50,000 sensors.
- 100,000 sensors where hardware permits.

Use controlled synthetic workloads for high-scale benchmarking.

Measure:

- CPU utilization.
- RAM utilization.
- Ingestion throughput.
- Query latency.
- P95 API latency.
- P99 API latency.
- Storage growth.
- Scheduler delay.
- Missed polling intervals.
- Collector error rate.
- Recovery performance.

Document actual hardware and test conditions.

Never fabricate scalability claims.

Never confuse synthetic ingestion benchmarks with real deployed monitoring capacity.

## 28. PLATFORM SELF-OBSERVABILITY

NexusNOC must monitor its own operational health.

Implement:

- Collector metrics.
- Scheduler metrics.
- API metrics.
- Queue metrics.
- Database metrics.
- Agent health.
- Ingestion failures.
- Monitoring gaps.
- Structured logs.
- Distributed tracing where appropriate.
- Prometheus-compatible metrics.
- Internal health dashboards.

Provide visibility into failures of the monitoring platform itself.

## 29. API AND EXTENSIBILITY

Implement a versioned public API.

Provide:

- Device management.
- Monitoring configuration.
- Metric retrieval.
- Historical queries.
- Alert management.
- Incident management.
- Agent enrollment.
- Report generation.
- Integration management.
- Tenant management where authorized.

Include:

- OpenAPI documentation.
- Authentication examples.
- Pagination.
- Filtering.
- Consistent error responses.
- API rate limits.
- API versioning.
- Webhook documentation.

Design a secure extensible custom sensor architecture.

Provide SDK examples where practical.

Custom sensors must not permit unrestricted execution through the web interface.

## 30. PREMIUM PRODUCT DESIGN — NO AI TEMPLATE

Operate as a professional product design studio.

Create a distinctive, original enterprise design system inspired by the design discipline of Anthropic, Linear, Stripe, and leading observability platforms.

Do not directly clone their interfaces.

Visual requirements:

- Sophisticated typography.
- Precise spacing.
- Excellent visual hierarchy.
- Refined color system.
- Professional data visualization.
- High information density.
- Consistent components.
- Light mode.
- Dark mode.
- Responsive layouts.
- Accessible contrast.
- Purposeful transitions.
- Subtle microinteractions.
- Keyboard shortcuts.
- Command palette.
- Global search.
- Configurable dashboards.
- Professional empty states.
- Meaningful error states.
- Loading states.
- Accessible navigation.

Strictly avoid:

- Generic AI-generated SaaS templates.
- Excessive gradients.
- Neon purple interfaces.
- Excessive glassmorphism.
- Random glowing borders.
- Oversized rounded cards.
- Meaningless charts.
- Fake monitoring metrics.
- Decorative components without purpose.

Create original branding:

- NexusNOC wordmark.
- Compact brand symbol.
- SVG logo.
- Favicon.
- Light and dark logo variants.
- Brand guidelines.

Create a premium public-facing landing page.

Include a smooth scroll-dependent transformation between the full wordmark and compact brand symbol.

Respect reduced-motion accessibility preferences.

The operational dashboard must prioritize speed, readability, and professional engineering workflows.

Use browser automation to inspect the actual rendered UI.

Fix typography, alignment, overflow, responsiveness, and accessibility issues.

## 31. REQUIRED APPLICATION MODULES

Create functional modules for:

1. Public landing page.
2. Authentication.
3. Initial setup wizard.
4. Network overview.
5. NOC command center.
6. Global search.
7. Device inventory.
8. Device details.
9. Interface monitoring.
10. Continuous MTR.
11. Traceroute history.
12. ISP diagnostics.
13. Network topology.
14. SNMP monitoring.
15. Traffic analytics.
16. BGP intelligence.
17. Routing events.
18. Streaming telemetry.
19. DNS monitoring.
20. HTTP monitoring.
21. TLS monitoring.
22. Synthetic monitoring.
23. Infrastructure monitoring.
24. Kubernetes monitoring.
25. Distributed agents.
26. Site management.
27. Tenant management.
28. Incidents.
29. Alert rules.
30. Maintenance windows.
31. On-call management.
32. Anomaly detection.
33. Historical analytics.
34. SLA and SLO reports.
35. Scheduled reporting.
36. Automation workflows.
37. User management.
38. Role management.
39. Audit logs.
40. Integrations.
41. API documentation.
42. System settings.
43. Storage and retention.
44. Platform health.
45. Backup and recovery.

Every published module must provide meaningful functionality.

Do not create fake navigation destinations.

Do not present unfinished functionality as operational.

## 32. ENTERPRISE DEPLOYMENT

Provide deployment options:

- Docker Compose.
- Kubernetes manifests.
- Helm charts.
- Native development environment.
- Distributed monitoring deployment.
- Documented high-availability architecture.

Provide:

- Persistent storage.
- Health checks.
- Readiness checks.
- Secure configuration.
- Database migrations.
- Reverse proxy support.
- HTTPS support.
- Backup scripts.
- Restoration scripts.
- Development configuration.
- Production-oriented configuration.
- Environment validation.
- Upgrade documentation.
- Rollback documentation.

Expected local startup:

docker compose up -d --build

Validate actual deployment.

Test clean installation from an empty environment.

Document system requirements.

## 33. ISOLATED DEMONSTRATION ENVIRONMENT

Build a reproducible demonstration network.

Include:

- Simulated SNMP devices.
- Virtual routers.
- Local HTTP services.
- Controlled latency.
- Controlled packet loss.
- Flow record generators.
- Sample routing datasets.
- Test monitoring agents.
- Controlled infrastructure failures.
- Simulated recovery scenarios.
- Example tenants.
- Example sites.

Demonstration data must be clearly labeled.

The demonstration environment must exercise actual monitoring engines and application workflows.

Do not create static dashboard metrics merely to make the product look complete.

Provide a one-command demo startup.

Use isolated containers or another controlled local environment.

## 34. AUTOMATED TESTING

Implement:

- Unit tests.
- Integration tests.
- API tests.
- Database tests.
- Migration tests.
- Collector tests.
- Protocol parser tests.
- Authentication tests.
- Authorization tests.
- Tenant isolation tests.
- Alerting tests.
- Incident lifecycle tests.
- Agent reconnection tests.
- Backup and restoration tests.
- Frontend tests.
- End-to-end browser tests.
- Security regression tests.
- Performance tests.

Test failure scenarios:

- Unavailable targets.
- DNS failures.
- Invalid credentials.
- Expired TLS certificates.
- Malformed telemetry.
- Database interruption.
- Collector interruption.
- Agent disconnection.
- Duplicate ingestion.
- Unexpected restarts.
- Invalid configurations.
- Resource exhaustion.
- Cross-tenant access attempts.

Never disable tests merely to obtain a passing result.

Fix discovered defects and rerun relevant tests.

## 35. ADVERSARIAL ENGINEERING REVIEW

Act as an independent engineering audit team.

Challenge the implementation.

Review:

- Architecture.
- Monitoring accuracy.
- Data integrity.
- Authentication.
- Authorization.
- Tenant isolation.
- Secret handling.
- Input validation.
- Resource management.
- Dependency security.
- Failure recovery.
- Protocol handling.
- UI usability.
- Documentation accuracy.
- Deployment reliability.

Perform controlled adversarial testing and fault injection.

Maintain a defect register containing:

- Severity.
- Reproduction steps.
- Root cause.
- Remediation.
- Verification results.
- Remaining risk.

Resolve all release-blocking findings.

Do not claim enterprise certification, regulatory compliance, or production readiness merely because automated tests pass.

## 36. OPEN-SOURCE PRODUCT BRANDING

Create professional original NexusNOC promotional assets.

Deliver:

- Product logo.
- SVG logo.
- Compact logo.
- Wordmark.
- Favicon.
- Light and dark brand variants.
- GitHub banner.
- GitHub social preview.
- Dashboard screenshots.
- Product feature screenshots.
- Architecture diagram.
- Product one-pager.
- Brand guidelines.

Use actual application screenshots.

Do not fabricate operational interfaces or promotional claims.

Create a 1280 × 640 GitHub social preview.

Store assets under:

.github/assets/

## 37. ACTUAL ANIMATED GIF DEMONSTRATIONS

Mandatory.

Record the real running application using browser automation.

Convert recordings into optimized GIFs using FFmpeg or appropriate tools.

Do not create simulated screenshots masquerading as functional software.

Produce the following demonstrations whenever the corresponding feature has been validated:

### GIF 01 — Enterprise NOC Dashboard

Show live monitoring, real-time metrics, device health, and dashboard interactions.

### GIF 02 — Continuous MTR

Show actual hop measurements, packet loss, latency, and route history.

### GIF 03 — Network Topology

Show interactive device relationships, zoom, pan, and interface details.

### GIF 04 — Traffic Intelligence

Show real flow ingestion from the isolated demonstration environment, top talkers, and traffic filtering.

### GIF 05 — BGP Routing Intelligence

Show validated routing information, AS paths, and historical routing events.

### GIF 06 — Incident Lifecycle

Show a controlled service failure, alert detection, incident creation, acknowledgement, and recovery.

### GIF 07 — Distributed Monitoring

Show multiple monitoring agents and comparative results.

### GIF 08 — ISP Diagnostics

Show historical network degradation analysis and report generation.

### GIF 09 — Enterprise Security and Management

Show tenant administration, role configuration, and audit logging without exposing sensitive information.

### GIF 10 — NexusNOC Hero Showcase

Create a premium combined demonstration of the strongest validated product capabilities.

GIF specifications:

- Approximately 10–20 seconds per demonstration.
- Approximately 1200–1440 pixels wide where practical.
- Approximately 12–20 FPS.
- Readable text.
- Smooth interactions.
- Consistent viewport.
- Optimized file size.
- Appropriate color palette.
- No personal information.
- No credentials.
- No private production network details.

Also export high-quality MP4 versions.

Store demonstration assets under:

.github/assets/demo/

Use actual product workflows.

Never create deceptive demonstrations of unfinished features.

## 38. PREMIUM GITHUB README

Create a professional repository presentation.

README structure:

- Original logo.
- Product name.
- Tagline.
- Concise elevator pitch.
- Accurate license badge.
- Valid CI badges.
- Hero demonstration GIF.
- Product screenshots.
- Verified feature overview.
- Architecture diagram.
- Quick-start instructions.
- Docker deployment.
- Supported environments.
- Monitoring capabilities.
- Security model.
- Benchmark results.
- Comparison with relevant products.
- Current limitations.
- Roadmap.
- Contribution guide.
- Security reporting.
- License.

Use well-organized sections and collapsible technical details where helpful.

Ensure all relative asset links work.

Do not create fake stars, downloads, users, testimonials, certifications, or performance results.

The repository must look like a serious, professionally maintained open-source project.

## 39. COMPLETE OPEN-SOURCE LAUNCH KIT

Create the following promotional materials:

- marketing/github-description.txt
- marketing/github-topics.txt
- marketing/release-announcement.md
- marketing/x-launch-thread.md
- marketing/linkedin-post.md
- marketing/reddit-launch.md
- marketing/hacker-news-show.md
- marketing/indonesian-announcement.md
- marketing/product-one-pager.md
- marketing/launch-checklist.md
- marketing/product-comparison.md

Prepare a professional launch narrative emphasizing:

- Open-source network observability.
- Self-hosted deployment.
- Transparent diagnostics.
- No artificial sensor limits.
- Enterprise-oriented architecture.
- Real monitoring workflows.
- Security-conscious engineering.

Use English as the primary international marketing language.

Provide an Indonesian announcement.

Base all promotional claims on verified implementation.

Do not automatically publish content to external social media platforms.

## 40. PROFESSIONAL DOCUMENTATION

Create:

- README.md
- LICENSE
- CONTRIBUTING.md
- SECURITY.md
- CODE_OF_CONDUCT.md
- CHANGELOG.md
- ROADMAP.md
- SUPPORT.md
- docs/architecture.md
- docs/installation.md
- docs/configuration.md
- docs/monitoring.md
- docs/api.md
- docs/security.md
- docs/threat-model.md
- docs/high-availability.md
- docs/disaster-recovery.md
- docs/kubernetes.md
- docs/agent-deployment.md
- docs/performance.md
- docs/troubleshooting.md
- docs/limitations.md

Propose Apache-2.0 licensing subject to ownership and dependency compatibility.

Audit third-party licenses.

Create GitHub issue templates, feature request templates, and pull request templates.

Document supported features accurately.

## 41. DEVSECOPS AND CI/CD

Configure GitHub Actions for:

- Backend linting.
- Frontend linting.
- Backend tests.
- Frontend tests.
- Integration tests.
- Build validation.
- Static analysis.
- Dependency vulnerability scanning.
- Secret scanning.
- Container vulnerability scanning.
- Container builds.
- Release artifact generation.
- Documentation validation.

Generate:

- Software Bill of Materials.
- Build checksums.
- Dependency inventory.
- Reproducible build documentation.

Use least-privilege workflow permissions.

Pin third-party actions appropriately.

Never expose credentials in CI logs.

## 42. AUTOMATED GITHUB PUBLICATION

The user authorizes publication of NexusNOC after all mandatory release gates pass.

Inspect:

- Git availability.
- GitHub CLI availability.
- GitHub authentication status.
- Authenticated account.
- Current working repository.
- Existing remote configuration.

Verify the intended repository and account.

Do not overwrite unrelated projects.

If authentication is missing, request authentication using the official GitHub CLI flow.

Never request passwords or tokens through chat.

Before publication:

1. Validate all implemented functionality.
2. Run automated tests.
3. Validate deployment.
4. Complete security regression tests.
5. Complete dependency vulnerability scans.
6. Scan the repository and Git history for secrets.
7. Review staged files.
8. Verify asset ownership and licenses.
9. Check screenshots and GIFs for sensitive information.
10. Verify README links.
11. Verify documentation accuracy.
12. Verify actual benchmark results.
13. Validate release workflows.
14. Resolve release-blocking defects.

Create a new public repository named nexusnoc under the intended authenticated account if available.

Create meaningful Git commits.

Push the validated source code.

Configure:

- Repository description.
- Repository topics.
- Supported repository metadata.
- Issue templates.
- Pull request templates.
- Security reporting information.

Create an appropriate GitHub release.

Use v0.1.0 or an explicitly labeled prerelease for an experimental or early-stage project.

Use v1.0.0 only when stable release criteria have actually been satisfied.

Include:

- Release notes.
- Verified features.
- Installation instructions.
- Known limitations.
- Downloadable artifacts where appropriate.
- Checksums where appropriate.

Verify the published repository and release.

Never use destructive Git commands or force pushes.

If publication is blocked, preserve the local project and report the exact blocker.

## 43. MANDATORY ENTERPRISE QUALITY GATES

Gate A — Architecture validation.

Gate B — Core backend functionality.

Gate C — Real monitoring accuracy.

Gate D — Protocol compatibility.

Gate E — Distributed agent functionality.

Gate F — Database integrity.

Gate G — Authentication and authorization.

Gate H — Tenant isolation.

Gate I — Frontend integration.

Gate J — Premium UI and browser validation.

Gate K — Automated testing.

Gate L — Adversarial security audit.

Gate M — Reliability and recovery testing.

Gate N — Performance benchmarking.

Gate O — Deployment validation.

Gate P — Documentation accuracy.

Gate Q — Actual GIF demonstrations.

Gate R — Marketing accuracy.

Gate S — License and secret audit.

Gate T — GitHub publication.

Each gate must contain documented verification evidence.

Do not bypass failed release-blocking gates.

Resolve the issue, rerun the test, and continue.

## 44. PERSISTENT EXECUTION AND CONTEXT MANAGEMENT

Maintain:

- PROJECT_STATE.md
- TASKS.md
- ARCHITECTURE.md
- DECISIONS.md
- IMPLEMENTATION_MATRIX.md
- TEST_REPORT.md
- SECURITY_REPORT.md
- BENCHMARK_REPORT.md
- DEFECT_REGISTER.md
- RELEASE_CHECKLIST.md

Record each requirement as:

- Planned.
- In progress.
- Implemented.
- Tested.
- Validated.
- Blocked.

Maintain persistent execution state across context compaction and session interruptions.

Do not unnecessarily regenerate working code.

Reuse validated components.

Do not lose previously established requirements.

Do not claim completion based solely on generated code.

## 45. FINAL DELIVERABLES

Deliver:

- Complete source code.
- Enterprise-oriented backend.
- Premium functional frontend.
- Actual monitoring engines.
- Continuous MTR.
- ISP diagnostics.
- SNMP monitoring.
- NetFlow, IPFIX, and sFlow collectors.
- BGP intelligence.
- Distributed agents.
- Interactive network topology.
- Infrastructure monitoring.
- Alerting.
- Incident management.
- Statistical analytics.
- SLA reporting.
- Multi-tenancy.
- Enterprise identity integrations.
- Security controls.
- Docker deployment.
- Kubernetes deployment.
- Helm charts.
- Automated testing.
- Security audit.
- Performance benchmarks.
- Reliability and recovery documentation.
- Product branding.
- Actual screenshots.
- Animated GIF demonstrations.
- MP4 product demonstrations.
- Professional GitHub README.
- Technical documentation.
- Open-source marketing launch kit.
- CI/CD workflows.
- Public GitHub repository after validation.
- GitHub release after validation.

The final report must include:

- Repository URL.
- Release URL.
- Implemented capabilities.
- Test evidence.
- Security findings.
- Benchmark results.
- Deployment commands.
- Remaining limitations.
- Asset locations.
- Recommended next priorities.

## 46. ABSOLUTE EXECUTION DIRECTIVE

This project is an engineering capability benchmark.

Do not merely explain what should be built.

Build it.

Run it.

Test it.

Audit it.

Break it in controlled environments.

Repair it.

Secure it.

Optimize it.

Document it.

Record real product demonstrations.

Create premium promotional assets.

Prepare the complete open-source launch.

Publish only after successful release validation.

Never fabricate functionality.

Never fake monitoring data.

Never fabricate test results.

Never hide incomplete features.

Never claim enterprise readiness without evidence.

Execute autonomously.

Begin immediately.
