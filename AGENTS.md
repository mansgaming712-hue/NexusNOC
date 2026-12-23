# AGENTS.md — NocTower (formerly NexusNOC)

Put this file in the repo root. Every AI agent (Antigravity, Codex, Claude Code) reads it before any work. These rules always apply, in every session.

## Project
- Go backend + React frontend + embedded SQLite. License Apache-2.0. Public repo.
- Owner: mansgaming712-hue. Commits use the GitHub noreply email only, never a personal email.

## Hard rules
1. No Google, Microsoft, OIDC or any cloud sign-in. Accounts and credentials stay local and encrypted on each install.
2. Every secret at rest is sealed with AES-256-GCM using the existing secret-sealing code. Passwords use Argon2id. Device config backups and backup/restore archives are AES-256-GCM encrypted. Do not encrypt the whole SQLite database.
3. Post-quantum TLS stays hybrid X25519MLKEM768 from the Go standard library. Never write homemade crypto. Never weaken or remove the PQ setting.
4. Every outbound connection (webhooks, email, config backup, reports) goes through the existing destination policy (SSRF protection).
5. RBAC and tenant isolation on every new endpoint: a resource from another tenant returns 404, not 403.
6. Old `NEXUSNOC_*` env vars keep working beside `NOCTOWER_*`. Never break existing installs or data.
7. Never recreate a repo with the old name NexusNOC (it would break the GitHub redirect).

## Before you say "done"
- `make check` passes (build, lint, tests).
- New code has tests, including failure and permission cases.
- `govulncheck ./...`, `npm audit --omit=dev` and gitleaks show nothing new.
- CI on GitHub is green.
- No feature is added twice. Read the README feature list before adding anything.

## Working style
- One area at a time. No swarm of parallel agents.
- Small commits with clear messages.
- Do not tag or release unless the task says so.
- If blocked, write down why in docs/DECISIONS.md and stop; do not guess.
