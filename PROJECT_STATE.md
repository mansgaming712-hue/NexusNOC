# Project state

Updated 2026-11-29. Read this first when picking the work back up.

## Where things stand

NexusNOC 0.1.0 is built and verified, and pushed to the public GitHub repository with the owner's approval (2026-11-29); CI and CodeQL pass there. The core (checks, MTR, alerting, incidents,
reports, multi-tenant auth, API, UI, container) is implemented and tested. Gates A–T: 14 pass (some with stated limits),
3 partial (D, M, Q), 2 blocked (E not implemented; J needs a browser), and T is in progress (pushed; tag and release next). See
RELEASE_CHECKLIST.md.

## Constraints that still apply

- The owner approved pushing and releasing v0.1.0 to `mansgaming712-hue/NexusNOC`. No force pushes.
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

1. Owner creates release v0.1.0 on the GitHub Releases page (tag pushes from the build environment are refused); the release workflow attaches the files. Check that it ran.
2. With a browser available: Playwright E2E for login, monitors, incidents, reports; record UI screenshots.
3. First CI run found Go 1.26.0 standard library advisories; fixed by requiring Go 1.26.11. CI and CodeQL now pass.
4. Then the 0.2 roadmap.

## Files

State: PROJECT_STATE.md, TASKS.md, ARCHITECTURE.md, DECISIONS.md, IMPLEMENTATION_MATRIX.md, TEST_REPORT.md,
SECURITY_REPORT.md, BENCHMARK_REPORT.md, DEFECT_REGISTER.md, RELEASE_CHECKLIST.md. The product plan is
docs/DIRECTIVE.md.
