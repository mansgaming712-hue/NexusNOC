#!/bin/bash
# Record the demo for the README: start the labelled demo with a throwaway data dir,
# wait for the cache node's planned outage, poll the API every 2 s, then draw the
# GIF, MP4 and preview PNG with render.py.
# Usage: tools/demo-render/capture.sh [OUT_DIR]. Needs bin/nexusnoc (make build),
# curl, python3 with Pillow, and optionally ffmpeg.
set -euo pipefail
OUT=${1:-docs/img}
BIN=${BIN:-./bin/nexusnoc}
D=$(mktemp -d)
trap 'kill "$PID" 2>/dev/null || true; rm -rf "$D"' EXIT
NEXUSNOC_DATA_DIR=$D NEXUSNOC_DEMO=true NEXUSNOC_DEMO_PASSWORD='demo-pass-1234567' NEXUSNOC_ADDR=127.0.0.1:18080 \
  "$BIN" serve > "$D/log.txt" 2>&1 &
PID=$!
B=http://127.0.0.1:18080
until curl -sf --noproxy "*" $B/healthz >/dev/null; do sleep 0.3; done
curl -s --noproxy "*" -c "$D/cj" -H "Origin: $B" -H 'Content-Type: application/json' \
  -d '{"email":"demo@nexusnoc.local","password":"demo-pass-1234567"}' $B/api/v1/auth/login >/dev/null
# The demo's cache node is up for 4 minutes, then down for 90 seconds.
echo "waiting for the planned outage (about 4 minutes)"
sleep 225
for _ in $(seq 1 85); do
  o=$(curl -s --noproxy "*" -b "$D/cj" $B/api/v1/overview)
  m=$(curl -s --noproxy "*" -b "$D/cj" $B/api/v1/mtr/1)
  printf '{"overview":%s,"mtr":%s}\n' "$o" "$m" >> "$D/snaps.jsonl"
  sleep 2
done
python3 "$(dirname "$0")/render.py" "$D/snaps.jsonl" "$OUT"
