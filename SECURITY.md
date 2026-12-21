# Security policy

## Supported versions

NexusNOC is at 0.2 (alpha). Only the latest release gets security fixes.

## Reporting a vulnerability

Please don't open a public issue. Use **GitHub private vulnerability reporting** on this repository (Security tab,
"Report a vulnerability"). Include the version, how to reproduce, and what an attacker gains.

We aim to acknowledge a report within 7 days and to agree a disclosure date with you. NexusNOC is maintained by
volunteers, so there is no bounty and no guaranteed response time.

## Scope

In scope: the `nexusnoc` binary, its HTTP API and web UI, the container image and Compose file in this repository.

Out of scope: deployments that disable the shipped protections (for example binding to a public address without TLS,
or allowing cloud metadata ranges through a custom fork), denial of service by an authenticated administrator, and
issues in third-party services that NexusNOC sends notifications to.

## Security checklist for changes

When a pull request touches any of these, the reviewer checks the matching item:

- [ ] New probe or notification destination: resolved addresses go through `internal/policy`, redirects re-checked.
- [ ] New endpoint: listed in the route table with a permission, covered by `TestOpenAPICoversRoutes`, tenant-scoped
      queries, and a test that another tenant gets 404.
- [ ] New stored credential: sealed with `internal/secret`, never returned by the API, never logged.
- [ ] New user-visible text from the network: rendered as text, never as HTML.
- [ ] New dependency: licence checked, `govulncheck` or `npm audit` clean.
- [ ] CSV output: cells starting with `= + - @` are escaped (see `TestCSVFormulaSafety`).

The full security model is in [docs/security.md](docs/security.md) and [docs/threat-model.md](docs/threat-model.md).
