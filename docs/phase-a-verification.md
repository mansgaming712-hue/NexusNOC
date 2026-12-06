# Phase A verification

Released as **0.2.0** (alpha) on 2026-12-06. This record started at development version 0.2.0-dev, based on published v0.1.0 and main commit `122dd76`. The hosted checks for the release are on [pull request #18](https://github.com/mansgaming712-hue/NexusNOC/pull/18). The active application still covers core probes, MTR, alerting, tenant administration and reports.

## Verified checkpoint on 2026-12-03

The branch `checkpoint/v0.2-core` pins commit `e67c2c1a5c770f5729f245fc2c11a970040e6528`. Linux Go and web jobs, secrets scanning, native macOS and Windows jobs, Docker Compose and both Kubernetes profiles passed. The kind tests installed the standard and restricted images, checked the reported raw socket capability in each, authenticated the scrape and retained data across a pod replacement. Both CodeQL language jobs succeeded. Enforcing tenant egress using a production CNI and a screen-reader audit remain outside these runs. [CI](https://github.com/mansgaming712-hue/NexusNOC/actions/runs/47065660086) · [CodeQL](https://github.com/mansgaming712-hue/NexusNOC/actions/runs/47065660133)

The follow-up local race run passed 105 top-level Go test functions. The unprivileged raw ICMP test skipped. All six Chromium navigation tests passed and both cold restore drills succeeded. Windows CI verified private ACLs and protection of an existing key. The core checkpoint allows Phase B development. PR review and publication remain separate release steps.

## Local evidence on 2026-12-02

| Check | Observed result |
| --- | --- |
| Baseline checkout | 91 Go test functions passed on macOS, one raw-ICMP test skipped, and the Linux-only capability helper failed to build. Eight frontend tests and the production web build passed. |
| Corrective build | Go 1.27.4 on macOS arm64. The Linux capability helper is Linux-only. Linux amd64 and Windows amd64 binaries also cross-compiled on this host. `go vet ./...` succeeded. The final race run passed 103 Go test functions and skipped `TestICMPTracerLoopback` because raw sockets were unavailable. |
| Browser and accessibility | Eight Vitest tests passed. Six Playwright tests passed across 1440×960 and 390×844 Chromium viewports. The separate desktop wallboard recording passed. Its duplicate mobile capture was intentionally skipped. Keyboard navigation, page width, monitored detail navigation and public-link revocation were exercised. Light and dark colour-token contrast checks passed. Screen-reader and physical-device coverage remain open. |
| Storage and recovery | A fresh cold restore and a restore from the v0.1 binary both reached schema 5. Login, site data, key identity and encrypted channel summary survived. SQLite integrity and foreign-key checks passed. |
| Tenant and account boundaries | Local regressions cover delayed writes after monitor deletion, incident fingerprint isolation, scoped MTR cancellation, MTR quotas, concurrent MFA reservations, credential rotation, interactive check budgets and status key log masking. |
| Grafana and Prometheus | Grafana OSS 13.2.3 imported the shipped dashboard. Prometheus 3.16.0 scraped NexusNOC with a dedicated bearer token on loopback. All eight panel expressions returned data through Grafana. |
| Kubernetes packaging | Helm 4.3.2 passed strict lint and reproduced the committed default manifest byte-for-byte. Runtime testing requires a cluster and persistent-volume provisioner. The workflow installs the chart, verifies authentication and checks data after a pod restart. NetworkPolicy enforcement requires a supporting CNI. |
| Dependencies | Go vulnerability analysis reported no vulnerable calls. npm audit reported zero advisories across the locked production and development dependencies. These observations apply at the time of the run. |
| Core load | Three minutes with 160 extra loopback TCP monitors and the demo lab. The final poll observed 14,977 probes, ten failed probe measurements, zero missed ticks, zero dropped writes and zero failed writes. SQLite held 14,981 samples after draining the writer. [Full measurements](../BENCHMARK_REPORT.md) |

## Reproduce the checks

```sh
(cd web && npm ci && npm run build && npm test)
go build -o bin/nexusnoc ./cmd/nexusnoc
go vet ./...
go test -race -count=1 ./...
(cd web && npx playwright install chromium && npm run test:e2e)
python3 tools/contrast/check.py web/src/styles.css
python3 scripts/restore-test.py bin/nexusnoc
# Pass a v0.1 binary as the second argument to exercise the upgrade.
helm lint --strict deploy/helm/nexusnoc
helm template nexusnoc deploy/helm/nexusnoc | diff - deploy/kubernetes/nexusnoc.yaml
bash scripts/soak-test.sh 160 2 3
```

To repeat the dashboard import, run `python3 scripts/grafana-smoke.py --binary bin/nexusnoc --prometheus /path/to/prometheus --grafana-home /path/to/grafana`. The optional `--screenshot /path/to/output.png` waits for measured samples and all eight visible series. The test uses disposable stores and loopback services.

## Quality gates and next milestone

The local tests above do not establish container runtime behaviour, cluster packet filtering, raw-socket availability, production scale, or SNMP/BGP correctness. The previous Linux 30-minute soak belongs to v0.1. Hosted CI, both CodeQL languages and deployment checks must be evaluated on the proposed Git revision. Review and a verified Phase A checkpoint precede advanced module integration.

Read-only SNMP, vendor/MIB verification, counter rollover cases, passive BGP/RPKI, authorized discovery, topology, cross-source incident correlation and the expanded mixed workload are pending. No screenshots, recordings or measurement claims are made for those modules. [Roadmap](../ROADMAP.md) · [Routing provider evaluation](routing-providers.md)
