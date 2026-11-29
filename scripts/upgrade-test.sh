#!/bin/bash
# Upgrade check: build NexusNOC at an older git ref, set up an instance with a
# user, a site and a monitor, stop it, start the current bin/nexusnoc on the
# same data directory, and check that migrations ran and nothing was lost.
# Usage: scripts/upgrade-test.sh [OLD_REF]. Needs git, Go, curl, python3, and
# bin/nexusnoc built from the current tree (make build).
set -euo pipefail
OLD=${1:-f27ca75}
NEW=${BIN:-./bin/nexusnoc}
W=$(mktemp -d); D=$(mktemp -d)
cleanup() { kill "${PID:-}" 2>/dev/null || true; git worktree remove --force "$W/src" >/dev/null 2>&1 || true; rm -rf "$W" "$D"; }
trap cleanup EXIT
git worktree add -q --detach "$W/src" "$OLD"
cp -r web/dist "$W/src/web/"            # the UI is embedded; reuse the current build
(cd "$W/src" && CGO_ENABLED=0 go build -o "$W/old" ./cmd/nexusnoc)
B=http://127.0.0.1:18090; O="Origin: $B"; PW='upgrade-test-pass-123456'
start() { NEXUSNOC_DATA_DIR=$D NEXUSNOC_ADDR=127.0.0.1:18090 "$1" serve >> "$D/log.txt" 2>&1 & PID=$!
  until curl -sf --noproxy "*" $B/healthz >/dev/null; do sleep 0.3; done; }
login() { curl -s --noproxy "*" -c "$D/cj" -H "$O" -H 'Content-Type: application/json' \
  -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $B/api/v1/auth/login | python3 -c 'import json,sys;print(json.load(sys.stdin)["csrf"])'; }
start "$W/old"
curl -sf --noproxy "*" -H "$O" -H 'Content-Type: application/json' \
  -d "{\"organization\":\"Upgrade\",\"name\":\"Admin\",\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $B/api/v1/setup >/dev/null
CSRF=$(login)
post() { curl -sf --noproxy "*" -b "$D/cj" -H "$O" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' -d "$2" "$B/api/v1/$1" >/dev/null; }
post sites '{"name":"HQ"}'
post monitors '{"name":"Gateway","kind":"tcp","target":"192.0.2.1","port":443,"interval_s":60,"timeout_ms":1000}'
echo "old ($OLD): $("$W/old" version 2>/dev/null | head -1)"
kill -TERM "$PID"; wait "$PID" || true
start "$NEW"
echo "new: $("$NEW" version 2>/dev/null | head -1)"
CSRF=$(login)
curl -s --noproxy "*" -b "$D/cj" $B/api/v1/monitors | python3 -c 'import json,sys;print("monitors after upgrade:", [m["name"] for m in (lambda d: d.get("items", d) if isinstance(d, dict) else d)(json.load(sys.stdin))])'
curl -s --noproxy "*" -b "$D/cj" $B/api/v1/sites | python3 -c 'import json,sys;d=json.load(sys.stdin);d=d.get("items",d) if isinstance(d,dict) else d;print("sites after upgrade:", [s["name"] for s in d])'
curl -s --noproxy "*" -b "$D/cj" $B/api/v1/tenants | python3 -c 'import json,sys;print("tenants after upgrade:", [(t["name"], t.get("target_allow")) for t in json.load(sys.stdin)])'
curl -s --noproxy "*" -o /dev/null -w 'readyz %{http_code}\n' $B/readyz
kill -TERM "$PID"; wait "$PID" || true
python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print("migrations:", [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")]); print("integrity_check", c.execute("PRAGMA integrity_check").fetchone()[0])' "$D/nexusnoc.db"
