#!/bin/bash
# Load: N TCP monitors at interval I against the demo lab; report scheduler stats.
# Usage: scripts/load-test.sh [MONITORS] [INTERVAL_S] [SECONDS]. Needs bin/nexusnoc (make build), curl, python3.
# Runs the labelled demo on 127.0.0.1:18080 with a throwaway data dir; the checks hit its local lab only.
N=${1:-500}; I=${2:-10}; W=${3:-60}
D=$(mktemp -d)
NEXUSNOC_DATA_DIR=$D NEXUSNOC_DEMO=true NEXUSNOC_DEMO_PASSWORD='demo-pass-1234567' NEXUSNOC_ADDR=127.0.0.1:18080 timeout $((W+120)) ${BIN:-./bin/nexusnoc} serve > $D/log.txt 2>&1 &
B=http://127.0.0.1:18080; O="Origin: $B"
until curl -sf --noproxy "*" $B/healthz >/dev/null; do sleep 0.3; done
CSRF=$(curl -s --noproxy "*" -c $D/cj -H "$O" -H 'Content-Type: application/json' -d '{"email":"demo@nexusnoc.local","password":"demo-pass-1234567"}' $B/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["csrf"])')
ok=0
for i in $(seq 1 $N); do
  c=$(curl -s --noproxy "*" -o /dev/null -w '%{http_code}' -b $D/cj -H "$O" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' -d "{\"name\":\"load $i\",\"kind\":\"tcp\",\"target\":\"127.0.0.1\",\"port\":18082,\"interval_s\":$I,\"timeout_ms\":2000}" $B/api/v1/monitors)
  [ "$c" = 201 ] && ok=$((ok+1)) || { [ $i -le 2 ] && echo "create failed: $c"; }
  [ $((i % 1100)) = 0 ] && sleep 61
done
echo "created $ok monitors"
PID=$(pgrep -x nexusnoc | head -1)
sleep $W
curl -s --noproxy "*" -b $D/cj $B/api/v1/system | python3 -c 'import json,sys;d=json.load(sys.stdin)["scheduler"];print({k:d[k] for k in ["running_loops","probes_total","probe_failures_total","missed_ticks_total","avg_schedule_delay_ms","max_schedule_delay_ms","write_queue","writes_dropped_total"]})'
ps -o rss=,pcpu=,etime= -p $PID | awk '{printf "rss_mb=%.1f cpu_pct_avg=%s elapsed=%s\n",$1/1024,$2,$3}'
du -sh $D | cut -f1
kill "$PID" 2>/dev/null; rm -rf "$D"
