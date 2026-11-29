## What changes

Before:

After:

## How

<!-- A short paragraph on the approach. -->

## Checklist

- [ ] `make check` passes (gofmt, vet, race tests, frontend typecheck and tests)
- [ ] `scripts/secret-scan.sh` is clean, and nothing private (keys, `.env`, real IPs or hostnames) is committed
- [ ] Tests added or updated; no test reaches the internet
- [ ] Docs updated, and claims match what was tested
- [ ] New probe or webhook destinations go through `internal/policy`
- [ ] Security-relevant change: `docs/security.md` or `docs/threat-model.md` updated
- [ ] No unmeasured values are shown as measured
