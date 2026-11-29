#!/bin/sh
# Print a CycloneDX SBOM for the Go binary and the bundled web UI.
set -eu
cd "$(dirname "$0")/.."
exec go run ./tools/sbom "${1:-0.1.0-dev}"
