#!/bin/sh
# Backup/restore drill for NexusNOC: create data, back up, restore into a new volume, verify.
set -eu
IMG=${IMG:-nexusnoc:local}
U=http://127.0.0.1:18090
J=$(mktemp)
C="curl -s --noproxy * -b $J -c $J"
PW='dr-drill-passphrase-2026'
run() { docker run -d --name "$1" -v "$2":/data -p 127.0.0.1:18090:8080 --read-only --tmpfs /tmp \
  --cap-drop ALL --cap-add NET_RAW -e NEXUSNOC_PUBLIC_URL=$U $IMG serve >/dev/null; }
wait_up() { for i in $(seq 1 40); do $C $U/readyz >/dev/null 2>&1 && return 0; sleep 0.5; done; echo "not ready"; exit 1; }
docker rm -f nxdr >/dev/null 2>&1 || true
docker volume rm nxdr-a nxdr-b >/dev/null 2>&1 || true
docker volume create nxdr-a >/dev/null; docker volume create nxdr-b >/dev/null
run nxdr nxdr-a; wait_up
CSRF=$($C -H "Origin: $U" -H 'Content-Type: application/json' -X POST $U/api/v1/setup \
  -d "{\"organization\":\"DR Org\",\"name\":\"DR Admin\",\"email\":\"dr@example.com\",\"password\":\"$PW\"}" | sed -n 's/.*"csrf":"\([^"]*\)".*/\1/p')
echo "setup ok, csrf length ${#CSRF}"
$C -H "Origin: $U" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' -X POST $U/api/v1/sites -d '{"name":"DR test site"}' | head -c 200; echo
docker exec nxdr sha256sum /data/secret.key | cut -d' ' -f1 > /tmp/nxdr-key-a
docker stop nxdr >/dev/null && docker rm nxdr >/dev/null
# Backup (service stopped), then restore into a fresh volume.
B=$(mktemp -d)
docker run --rm --entrypoint tar -v nxdr-a:/data:ro -v "$B":/backup -u 0 $IMG czf /backup/nexusnoc.tar.gz -C /data .
ls -l "$B"
docker run --rm --entrypoint sh -v nxdr-b:/data -v "$B":/backup:ro -u 0 $IMG -c \
  'tar xzf /backup/nexusnoc.tar.gz -C /data && chown -R 10001:10001 /data && chmod 700 /data'
rm -f $J; J=$(mktemp); C="curl -s --noproxy * -b $J -c $J"
run nxdr nxdr-b; wait_up
echo "setup after restore: $($C $U/api/v1/setup)"
echo "login: $($C -H "Origin: $U" -H 'Content-Type: application/json' -X POST $U/api/v1/auth/login -d "{\"email\":\"dr@example.com\",\"password\":\"$PW\"}" | head -c 120)"
echo "sites: $($C $U/api/v1/sites | head -c 300)"
docker exec nxdr sha256sum /data/secret.key | cut -d' ' -f1 > /tmp/nxdr-key-b
cmp /tmp/nxdr-key-a /tmp/nxdr-key-b && echo "secret key restored intact"
docker rm -f nxdr >/dev/null; docker volume rm nxdr-a nxdr-b >/dev/null; rm -rf "$B" "$J" /tmp/nxdr-key-a /tmp/nxdr-key-b
