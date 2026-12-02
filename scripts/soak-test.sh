#!/bin/bash
# Soak: N TCP checks at interval I against the demo lab for M minutes. Every
# minute, print RSS, CPU time, goroutines, heap and scheduler counters, so leaks
# show up as a trend. Ends with SIGTERM and a database integrity check.
# Usage: scripts/soak-test.sh [MONITORS] [INTERVAL_S] [MINUTES]. Needs bin/nexusnoc, curl, python3.
set -uo pipefail
N=${1:-500}; I=${2:-10}; M=${3:-30}
BIN=${BIN:-./bin/nexusnoc}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
metrics_token=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
NEXUSNOC_METRICS_TOKEN="$metrics_token" NEXUSNOC_DATA_DIR=$D NEXUSNOC_DEMO=true NEXUSNOC_DEMO_PASSWORD='demo-pass-1234567' NEXUSNOC_ADDR=127.0.0.1:18080 \
  "$BIN" serve > "$D/log.txt" 2>&1 &
PID=$!
B=http://127.0.0.1:18080; O="Origin: $B"
until curl -sf --noproxy "*" $B/healthz >/dev/null; do sleep 0.3; done
CSRF=$(curl -s --noproxy "*" -c "$D/cj" -H "$O" -H 'Content-Type: application/json' \
  -d '{"email":"demo@nexusnoc.local","password":"demo-pass-1234567"}' $B/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["csrf"])')
for i in $(seq 1 "$N"); do
  curl -s --noproxy "*" -o /dev/null -b "$D/cj" -H "$O" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    -d "{\"name\":\"soak $i\",\"kind\":\"tcp\",\"target\":\"127.0.0.1\",\"port\":18082,\"interval_s\":$I,\"timeout_ms\":2000}" $B/api/v1/monitors
  [ $((i % 1100)) = 0 ] && sleep 61
done
TCK=$(getconf CLK_TCK)
echo "minute rss_mb cpu_s goroutines heap_mb probes failures missed dropped write_failures overview_p50_ms overview_max_ms"
for m in $(seq 1 "$M"); do
  sleep 60
  read -r ut st < <(awk '{print $14, $15}' /proc/$PID/stat)
  rss=$(awk '/VmRSS/{print $2}' /proc/$PID/status)
  # API latency: 20 GET /api/v1/overview requests (1,000+ monitors live).
  lat=$(for _ in $(seq 1 20); do curl -s --noproxy "*" -o /dev/null -w '%{time_total}\n' -b "$D/cj" $B/api/v1/overview; done | sort -n | awk '{a[NR]=$1} END {printf "%.1f %.1f", a[int((NR+1)/2)]*1000, a[NR]*1000}')
  curl -fsS --noproxy "*" -H "Authorization: Bearer $metrics_token" $B/metrics | python3 -c '
import sys
v = {}
for l in sys.stdin:
    if l and not l.startswith("#"):
        k, _, x = l.strip().partition(" ")
        v[k] = x
m, rss, cpu = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
print(m, round(rss/1024, 1), round(cpu, 1), v["nexusnoc_go_goroutines"], round(float(v["nexusnoc_go_heap_bytes"])/2**20, 1),
      v["nexusnoc_probes_total"], v["nexusnoc_probe_failures_total"], v["nexusnoc_scheduler_missed_ticks_total"], v["nexusnoc_write_dropped_total"],
      v["nexusnoc_write_failures_total"], sys.argv[4])
' "$m" "$rss" "$(echo "($ut + $st) / $TCK" | bc -l)" "$lat"
done
kill -TERM "$PID"; wait "$PID"; echo "exit_code $?"
python3 -c 'import sqlite3,glob,sys; c=sqlite3.connect(glob.glob(sys.argv[1]+"/*.db")[0]); print("integrity_check", c.execute("PRAGMA integrity_check").fetchone()[0]); print("samples", c.execute("SELECT COUNT(*) FROM samples").fetchone()[0])' "$D"
du -sh "$D" | cut -f1
