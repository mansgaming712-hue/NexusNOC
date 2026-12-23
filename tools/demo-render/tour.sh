#!/bin/bash
# Record the README feature tour in a real Chromium window and convert it to a GIF and MP4.
# The tour uses the labelled demo, a throwaway local Net-SNMP agent, NetFlow v5 sent from loopback and
# a public RIPE routing watch (set NOCTOWER_TEST_RIPE= to leave the routing scene out).
# Usage: tools/demo-render/tour.sh [OUT_DIR]. Needs bin/noctower (make build), npm deps in web/,
# Net-SNMP (snmpd, snmpget), ffmpeg and network access to stat.ripe.net.
# Set NOCTOWER_E2E_CHROMIUM to use a Chromium other than the one Playwright downloaded.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mkdir -p "${1:-$ROOT/.github/assets/demo}" && cd "${1:-$ROOT/.github/assets/demo}" && pwd)
SNMPD=${NOCTOWER_TEST_SNMPD:-$(command -v snmpd || echo /usr/sbin/snmpd)}
cd "$ROOT/web"
rm -rf test-results/tour-*
NOCTOWER_TOUR=1 NOCTOWER_TEST_SNMPD="$SNMPD" NOCTOWER_TEST_RIPE=${NOCTOWER_TEST_RIPE-1} \
  NOCTOWER_E2E_FLOW_LISTEN=${NOCTOWER_E2E_FLOW_LISTEN:-127.0.0.1:20555} \
  npx playwright test e2e/tour.spec.ts --project desktop --trace off --reporter line
FRAMES=$(dirname "$(find test-results -path '*tour*' -name fps.txt | head -1)")
test -d "$FRAMES"
FPS=$(cat "$FRAMES/fps.txt")
# 960 px wide keeps the README GIF small; the MP4 keeps the full 1280x800 frames.
ffmpeg -loglevel error -y -framerate "$FPS" -i "$FRAMES/frame-%05d.png" \
  -vf "scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4" "$OUT/tour.gif"
ffmpeg -loglevel error -y -framerate "$FPS" -i "$FRAMES/frame-%05d.png" \
  -c:v libx264 -pix_fmt yuv420p -crf 24 -r 24 -movflags +faststart -an "$OUT/tour.mp4"
cp "$FRAMES/frame-00000.png" "$OUT/tour-preview.png"
ls -l "$OUT/tour.gif" "$OUT/tour.mp4"
