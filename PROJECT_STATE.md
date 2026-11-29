# Project state

Updated 2026-11-29. Read this first when picking the work back up.

## Where things stand

NexusNOC 0.1.0 is built and verified locally, and is **not published**. The core (checks, MTR, alerting, incidents,
reports, multi-tenant auth, API, UI, container) is implemented and tested. Gates A–T: 13 pass (some with stated limits),
2 partial (D, M), 3 blocked (E not implemented; J and Q need a browser), and T waits for the owner's approval. See
RELEASE_CHECKLIST.md.

## Constraints that still apply

- Don't create the GitHub repository, push, tag or release without the owner's explicit yes. No force pushes.
- Never commit `.env` files, keys, certificates, tokens, databases or private network data. Run
  `scripts/secret-scan.sh` before any push.
- Don't post anything to social media; `marketing/` holds drafts only.
- No fake data outside labelled demo mode; no mock-ups presented as the product.

## Environment notes (build sandbox only)

- Go 1.26 via `GOTOOLCHAIN`; Node.js 22.
- Outbound HTTPS goes through a proxy: Docker builds needed a local-only Dockerfile copy that adds the proxy CA; the
  shipped Dockerfile is clean. `vuln.go.dev` and the Alpine CDN are blocked.
- No browser available, and installing one wasn't permitted, so no E2E tests, screenshots or GIFs.

## Next steps

1. Owner decides on publication.
2. With a browser available: Playwright E2E for login, monitors, incidents, reports; record screenshots and GIFs.
3. Watch the first CI run (govulncheck, CodeQL) and fix anything it finds.
4. Then the 0.2 roadmap.

## Files

State: PROJECT_STATE.md, TASKS.md, ARCHITECTURE.md, DECISIONS.md, IMPLEMENTATION_MATRIX.md, TEST_REPORT.md,
SECURITY_REPORT.md, BENCHMARK_REPORT.md, DEFECT_REGISTER.md, RELEASE_CHECKLIST.md. The product plan is
docs/DIRECTIVE.md.
