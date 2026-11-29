#!/bin/bash
# Graceful shutdown check: run the labelled demo with a throwaway data dir,
# let it probe for a while, send SIGTERM, and report how long the process took
# to exit, its exit code, what it logged about lost samples, and whether the
# SQLite database passes PRAGMA integrity_check afterwards.
# Usage: scripts/shutdown-test.sh [SECONDS_RUNNING]. Needs bin/nexusnoc, curl, python3.
set -uo pipefail
W=${1:-30}
BIN=${BIN:-./bin/nexusnoc}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
NEXUSNOC_DATA_DIR=$D NEXUSNOC_DEMO=true NEXUSNOC_DEMO_PASSWORD='demo-pass-1234567' NEXUSNOC_ADDR=127.0.0.1:18080 \
  "$BIN" serve > "$D/log.txt" 2>&1 &
PID=$!
until curl -sf --noproxy "*" http://127.0.0.1:18080/healthz >/dev/null; do sleep 0.3; done
sleep "$W"
start=$(date +%s.%N)
kill -TERM "$PID"
wait "$PID"; code=$?
end=$(date +%s.%N)
python3 - "$D" "$start" "$end" "$code" <<'PY'
import sqlite3, sys, glob
d, start, end, code = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
db = glob.glob(d + "/*.db")[0]
c = sqlite3.connect(db)
print("exit_code", code)
print("shutdown_seconds", round(end - start, 2))
print("integrity_check", c.execute("PRAGMA integrity_check").fetchone()[0])
print("samples_stored", c.execute("SELECT COUNT(*) FROM samples").fetchone()[0])
log = open(d + "/log.txt").read()
print("lost_samples_logged", "samples lost at shutdown" in log)
PY
