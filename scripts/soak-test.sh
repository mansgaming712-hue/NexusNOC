#!/bin/bash
# Soak: N TCP checks at interval I against the demo lab for M minutes. Every
# minute, print RSS, CPU time, goroutines, heap and scheduler counters, so leaks
# show up as a trend. Ends with SIGTERM and a database integrity check.
# Usage: scripts/soak-test.sh [MONITORS] [INTERVAL_S] [MINUTES]. Needs bin/nexusnoc, curl, python3.
set -euo pipefail
N=${1:-500}; I=${2:-10}; M=${3:-30}
BIN=${BIN:-./bin/nexusnoc}
D=$(mktemp -d)
PID=""
cleanup() {
  if [[ -n "$PID" ]]; then kill -TERM "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$D"
}
trap cleanup EXIT
for value in "$N" "$I" "$M"; do
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || { echo "positive integer expected" >&2; exit 2; }
done
timeout_ms=$((I < 2 ? I * 1000 : 2000))
demo_password=$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')
metrics_token=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
NEXUSNOC_METRICS_TOKEN="$metrics_token" NEXUSNOC_DATA_DIR=$D NEXUSNOC_DEMO=true NEXUSNOC_ASN_LOOKUP=false NEXUSNOC_PUBLIC_URL=http://127.0.0.1:18080 NEXUSNOC_DEMO_PASSWORD="$demo_password" NEXUSNOC_ADDR=127.0.0.1:18080 \
  "$BIN" serve > "$D/log.txt" 2>&1 &
PID=$!
B=http://127.0.0.1:18080; O="Origin: $B"
ready=0
for _ in {1..100}; do
  kill -0 "$PID" 2>/dev/null || { echo "local server exited" >&2; exit 1; }
  if curl -fsS --noproxy "*" -H "Authorization: Bearer $metrics_token" "$B/metrics" >/dev/null 2>&1; then ready=1; break; fi
  sleep .3
done
[[ $ready == 1 ]] || { echo "local server missed readiness deadline" >&2; exit 1; }
CSRF=$(printf '{"email":"demo@nexusnoc.local","password":"%s"}' "$demo_password" |
  curl -fsS --noproxy "*" -c "$D/cj" -H "$O" -H 'Content-Type: application/json' \
    --data-binary @- "$B/api/v1/auth/login" | python3 -c 'import json,sys;print(json.load(sys.stdin)["csrf"])')
for i in $(seq 1 "$N"); do
  curl -fsS --noproxy "*" -o /dev/null -b "$D/cj" -H "$O" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    -d "{\"name\":\"soak $i\",\"kind\":\"tcp\",\"target\":\"127.0.0.1\",\"port\":18082,\"interval_s\":$I,\"timeout_ms\":$timeout_ms}" $B/api/v1/monitors
  [ $((i % 1100)) = 0 ] && sleep 61
done
echo "minute rss_mb cpu_s goroutines heap_mb probes failures missed dropped write_failures overview_p50_ms overview_max_ms"
for m in $(seq 1 "$M"); do
  sleep 60
  read -r rss cpu_time < <(ps -o rss= -o time= -p "$PID")
  # API latency: 20 GET /api/v1/overview requests (1,000+ monitors live).
  lat=$(for _ in $(seq 1 20); do curl -fsS --noproxy "*" -o /dev/null -w '%{time_total}\n' -b "$D/cj" $B/api/v1/overview; done | sort -n | awk '{a[NR]=$1} END {printf "%.1f %.1f", a[int((NR+1)/2)]*1000, a[NR]*1000}')
  curl -fsS --noproxy "*" -H "Authorization: Bearer $metrics_token" $B/metrics | python3 -c '
import sys
v = {}
for l in sys.stdin:
    if l and not l.startswith("#"):
        k, _, x = l.strip().partition(" ")
        v[k] = x
m, rss, cpu = sys.argv[1], int(sys.argv[2]), sys.argv[3]
parts = cpu.split("-")
days = int(parts[0]) if len(parts) == 2 else 0
cpu = days * 86400 + sum(float(value) * 60**index for index, value in enumerate(reversed(parts[-1].split(":"))))
print(m, round(rss/1024, 1), round(cpu, 1), v["nexusnoc_go_goroutines"], round(float(v["nexusnoc_go_heap_bytes"])/2**20, 1),
      v["nexusnoc_probes_total"], v["nexusnoc_probe_failures_total"], v["nexusnoc_scheduler_missed_ticks_total"], v["nexusnoc_write_dropped_total"],
      v["nexusnoc_write_failures_total"], sys.argv[4])
' "$m" "$rss" "$cpu_time" "$lat"
done
kill -TERM "$PID"; wait "$PID"; PID=""; echo "exit_code 0"
python3 -c 'import sqlite3,glob,sys; c=sqlite3.connect(glob.glob(sys.argv[1]+"/*.db")[0]); status=c.execute("PRAGMA integrity_check").fetchone()[0]; assert status=="ok",status; print("integrity_check",status); print("samples", c.execute("SELECT COUNT(*) FROM samples").fetchone()[0])' "$D"
du -sh "$D" | cut -f1
