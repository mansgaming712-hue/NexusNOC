# Project state

Updated 2026-11-29. Read this first when picking the work back up.

## Network intelligence development

The core checkpoint, SNMP subsystem and on-demand routing explorer are proposed in [PR 10](https://github.com/mansgaming712-hue/NexusNOC/pull/10), [PR 11](https://github.com/mansgaming712-hue/NexusNOC/pull/11) and [PR 12](https://github.com/mansgaming712-hue/NexusNOC/pull/12). The routing checkout includes both earlier phases. Verify the commit and check status for each PR before merging. The development database schema is version 8.

Local verification of the routing tree included 120 passing top-level Go tests with the race detector, eight frontend unit tests, desktop and mobile Chromium, and a cold restore of schema 8. One raw ICMP loopback test skipped on macOS. The RIPE fixtures and configuration guides describe the observation windows and optional live tests. Vendor hardware, passive neighbor topology, scheduled route watches with alerting, cross-source ISP evidence and mixed-workload release gates remain open.

## Historical 0.1.0 status

NexusNOC 0.1.0 is built, audited and pushed to the public repository with the owner's approval; CI and CodeQL pass there.
The production-readiness audit (AUDIT_REPORT.md) fixed two high and four medium defects and added load, soak,
shutdown, upgrade and clean-install evidence. A local release candidate is built and verified. RELEASE_READINESS.md
recommends GO for an alpha (pre-release) and waits for the owner's approval; the owner creates the release in the
GitHub UI. Gates: see RELEASE_CHECKLIST.md (J blocked without a browser, E not implemented).

## Constraints that still apply

- The owner approved pushing to `mansgaming712-hue/NexusNOC`. The release waits for their approval of
  RELEASE_READINESS.md. No force pushes, no tags or releases from here, no repository settings changes.
- Never commit `.env` files, keys, certificates, tokens, databases or private network data. Run
  `scripts/secret-scan.sh` before any push.
- Don't post anything to social media; `marketing/` holds drafts only.
- No fake data outside labelled demo mode; no mock-ups presented as the product.

## Environment notes (build sandbox only)

- Go 1.26.11 via `GOTOOLCHAIN`; Node.js 22.
- Outbound HTTPS goes through a proxy: Docker builds needed a local-only Dockerfile copy that adds the proxy CA; the
  shipped Dockerfile is clean. `vuln.go.dev` and the Alpine CDN are blocked.
- No browser available, and installing one wasn't permitted, so no E2E tests or UI screenshots. The README GIF is drawn from real demo API data by `tools/demo-render`.

## Next steps

1. Owner reviews RELEASE_READINESS.md, then creates release v0.1.0 on the GitHub Releases page as a pre-release (tag
   pushes from the build environment are refused); the release workflow attaches the files. Check that it ran.
2. Owner sets repository topics and the social preview image; decides on Dependabot PR #2.
3. With a browser available: Playwright E2E for login, monitors, incidents, reports; record UI screenshots.
4. Then the 0.2 roadmap (ROADMAP.md).

## Files

State: PROJECT_STATE.md, TASKS.md, ARCHITECTURE.md, DECISIONS.md, IMPLEMENTATION_MATRIX.md, TEST_REPORT.md,
SECURITY_REPORT.md, BENCHMARK_REPORT.md, DEFECT_REGISTER.md, RELEASE_CHECKLIST.md, AUDIT_REPORT.md,
RELEASE_READINESS.md. The product plan is
docs/DIRECTIVE.md.
