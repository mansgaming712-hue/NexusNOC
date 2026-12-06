# Contributing to NexusNOC

## Browser and recovery checks

Build the UI with `cd web && npm ci && npm run build && npm test`. From the repository root run `go build -o bin/nexusnoc ./cmd/nexusnoc`, then `cd web && npx playwright install chromium && npm run test:e2e`. To use a locally installed Chromium, set `NEXUSNOC_E2E_CHROMIUM` to its executable. Set `NEXUSNOC_CAPTURE=1` for the desktop wallboard recording. `tools/demo-render/tour.sh` records the README feature tour (needs Net-SNMP, ffmpeg and access to stat.ripe.net). The browser suite starts its own loopback demo and temporary SQLite data. Keep customer data out of recordings.

Run `python3 scripts/restore-test.py bin/nexusnoc` on a clean build. Pass an older NexusNOC binary as the second positional argument to test restoration through an upgrade.

Thanks for helping. This page says how to set up, what we check, and the few rules that keep NexusNOC honest.

## Ground rules

1. **No fake numbers.** A value that wasn't measured is shown as missing, never estimated or zero-filled. Demo data
   lives only in `internal/demo` and is labelled as a demo everywhere it appears.
2. **Look, don't touch.** NexusNOC observes networks. Don't add anything that attacks, floods, scans arbitrary ranges or
   changes the configuration of a device it monitors.
3. **Destination policy first.** Every new probe resolves its target, checks each address with `internal/policy`, and
   connects to that exact address. Add a test that a denied address is refused.
4. **No secrets in the repo.** Never commit `.env` files, keys, certificates, tokens, databases or real network data
   (public IPs, MAC addresses, customer hostnames). `scripts/secret-scan.sh` runs in CI and checks all history.
5. **Claims stay true.** Docs and the README say what has been tested and what hasn't.

## Set up

You need Go 1.26.11 or later and Node.js 22.

```bash
make build        # web UI + bin/nexusnoc
make demo         # labelled demo with a local lab on :8080
make check        # gofmt, go vet, go test -race, frontend typecheck and tests
sudo python3 scripts/feature-smoke.py bin/nexusnoc /tmp/nexusnoc-smoke   # every feature against a running server
```

For UI work, run the Go server with `make demo` and the Vite dev server with `cd web && npm run dev`; Vite proxies
`/api` to `:8080`.

## What CI runs

- `gofmt`, `go vet`, `go test -race ./...`, `govulncheck`
- `npm ci`, `npm run typecheck`, `npm test`, `npm run build`, `npm audit --omit=dev`, and a WCAG contrast check of the
  colour tokens (`python3 tools/contrast/check.py`)
- `scripts/secret-scan.sh`
- A container build and a Compose smoke test that waits for the demo to report healthy
- CodeQL for Go and TypeScript

Please run `make check` and `scripts/secret-scan.sh` before you open a pull request. Looking for something to do?
See [docs/good-first-issues.md](docs/good-first-issues.md).

## Code style

- Go: standard `gofmt`, small packages under `internal/`, errors wrapped with context. Parsers take bytes or strings so
  they can be tested without the network.
- Every network call has a timeout. No `exec` with a shell.
- TypeScript: strict mode, no new runtime dependencies without discussion. The UI must work with the shipped
  Content-Security-Policy (no inline scripts or styles from strings, no CDNs).
- Tests don't touch the internet. Use loopback servers or fakes, as the existing tests do.

## Pull requests

- One topic per pull request, with a short description of what a user would see before and after.
- Add or update tests and docs in the same pull request.
- A security-relevant change updates `docs/security.md` or `docs/threat-model.md`.
- New dependencies need a reason, a compatible licence (Apache-2.0, MIT, BSD, ISC) and an entry in
  `THIRD_PARTY_LICENSES.md`.

By contributing you agree that your contribution is licensed under the Apache License 2.0.
