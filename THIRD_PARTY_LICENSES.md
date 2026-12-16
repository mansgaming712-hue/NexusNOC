# Third-party licences

NexusNOC is licensed under Apache-2.0. This is the audit of everything shipped with it, done on 2026-11-29 from
`go list -deps ./cmd/nexusnoc` and `web/package-lock.json` (the same sources `make sbom` uses). Every licence below is
compatible with distributing NexusNOC under Apache-2.0. Each component's own licence text ships in its source
distribution; the release archives include NexusNOC's LICENSE and the SBOM lists every component with its version.

## Compiled into the binary (Go)

| Module | Version | Licence |
|---|---|---|
| github.com/Azure/go-ntlmssp | v0.1.1 | MIT |
| github.com/beevik/etree | v1.8.1 | BSD-2-Clause |
| github.com/crewjam/saml | v0.6.3 | BSD-2-Clause |
| github.com/dustin/go-humanize | v1.1.0 | MIT |
| github.com/go-asn1-ber/asn1-ber | v1.5.8 | MIT |
| github.com/go-ldap/ldap/v3 | v3.4.15 | MIT |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/jonboulle/clockwork | v0.5.0 | Apache-2.0 |
| github.com/miekg/dns | v1.1.73 | BSD-3-Clause |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748 | BSD-3-Clause |
| github.com/russellhaering/goxmldsig | v1.6.1 | Apache-2.0 |
| golang.org/x/crypto | v0.59.0 | BSD-3-Clause |
| golang.org/x/net | v0.63.0 | BSD-3-Clause |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause |
| modernc.org/libc | v1.80.1 | BSD-3-Clause |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause |
| modernc.org/memory | v1.12.1 | BSD-3-Clause |
| modernc.org/sqlite | v1.63.0 | BSD-3-Clause |
| Go standard library and runtime | 1.26 | BSD-3-Clause |

## Bundled into the web UI (npm, runtime)

| Package | Version | Licence |
|---|---|---|
| react | 19.1.10 | MIT |
| react-dom | 19.1.10 | MIT |
| scheduler | 0.26.0 | MIT |

## Build and test only (not shipped)

The build and test tree includes Vite, TypeScript, Vitest and Playwright. `@playwright/test`, `playwright` and `playwright-core` are pinned to 1.65.2 under Apache-2.0. Package versions and licence identifiers are recorded in `web/package-lock.json`. Browser and integration test tools are development dependencies.

## Container base image

The final image is built on Alpine Linux 3.22 (pinned by digest). Alpine's packages carry their own licences, mostly
MIT, BSD and GPL-2.0 for BusyBox; NexusNOC doesn't modify them.

## Brand assets

The logo, symbol and banners in `.github/assets/brand/` are original work for this project, under Apache-2.0. Their SVG
text uses the Inter font stack; Inter is under the SIL Open Font License 1.1 and was used only to render the PNG
versions. No font file is shipped.

The read-only SNMP collector uses [GoSNMP v1.47.0](https://github.com/gosnmp/gosnmp/blob/v1.47.0/LICENSE) under BSD-3-Clause.
