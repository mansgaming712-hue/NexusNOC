#!/usr/bin/env bash
# Run on a disposable kind cluster named nexusnoc-ci containing nexusnoc:local.
set -euo pipefail
context=kind-nexusnoc-ci
profile=${1:-standard}
case "$profile" in
  standard) raw=true; tag=local ;;
  restricted) raw=false; tag=restricted ;;
  *) echo "expected standard or restricted" >&2; exit 2 ;;
esac
k=(kubectl --context "$context")
ns="noc-test-${RANDOM}-${RANDOM}"
secrets_dir=$(mktemp -d)
pf=""
cleanup() {
  if [[ -n "$pf" ]]; then kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true; fi
  "${k[@]}" delete namespace "$ns" --ignore-not-found --wait=false >/dev/null
  rm -rf "$secrets_dir"
}
"${k[@]}" create namespace "$ns"
trap cleanup EXIT
if [[ $profile == restricted ]]; then
  "${k[@]}" label namespace "$ns" pod-security.kubernetes.io/enforce=restricted
fi
openssl rand -hex 32 > "$secrets_dir/secret-key"
openssl rand -hex 32 > "$secrets_dir/metrics-token"
"${k[@]}" -n "$ns" create secret generic nexusnoc-secrets --from-file="$secrets_dir/secret-key" --from-file="$secrets_dir/metrics-token"
helm install nexusnoc deploy/helm/nexusnoc --kube-context "$context" -n "$ns" --set "rawICMP=$raw" --set "image.tag=$tag" --wait --timeout 3m
k+=(--namespace "$ns")
forward() {
  "${k[@]}" port-forward svc/nexusnoc 18755:8080 >"$secrets_dir/port-forward.log" 2>&1 &
  pf=$!
  for _ in {1..40}; do
    if curl -fsS http://127.0.0.1:18755/readyz >/dev/null 2>&1; then return; fi
    sleep .25
  done
  return 1
}
forward
base=http://127.0.0.1:18755
[[ $(curl -s -o /dev/null -w '%{http_code}' "$base/metrics") == 401 ]]
curl -fsS -H "Authorization: Bearer $(cat "$secrets_dir/metrics-token")" "$base/metrics" > "$secrets_dir/metrics"
grep -q '^nexusnoc_probes_total ' "$secrets_dir/metrics"
python3 -c 'import json,secrets; print(json.dumps(dict(organization="kind",name="Test",email="kind@example.test",password=secrets.token_urlsafe(24))))' |
  curl -fsS -c "$secrets_dir/cookies" -H "Origin: $base" -H 'Content-Type: application/json' --data-binary @- "$base/api/v1/setup" > /dev/null
curl -fsS -b "$secrets_dir/cookies" "$base/api/v1/system" |
  python3 -c 'import json,sys; c=json.load(sys.stdin)["capabilities"]; expected=sys.argv[1]=="true"; assert c["raw_icmp"]==expected and c["mtr"]==expected, c' "$raw"
kill "$pf"; wait "$pf" || true; pf=""
"${k[@]}" rollout restart deployment/nexusnoc
"${k[@]}" rollout status deployment/nexusnoc --timeout=150s
forward
curl -fsS "$base/api/v1/setup" | python3 -c 'import json,sys; assert json.load(sys.stdin)["needed"] is False'

# Exercise certificate projection and verifying probes in the restricted deployment.
if [[ $profile == restricted ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=noc.example.test \
    -addext subjectAltName=DNS:noc.example.test \
    -out "$secrets_dir/tls.crt" -keyout "$secrets_dir/tls.key" 2>/dev/null
  "${k[@]}" create secret generic nexusnoc-tls --from-file="$secrets_dir/tls.crt" \
    --from-file="$secrets_dir/tls.key" --from-file="ca.crt=$secrets_dir/tls.crt"
  helm upgrade nexusnoc deploy/helm/nexusnoc --kube-context "$context" -n "$ns" --reuse-values \
    --set hybridTLS.existingSecret=nexusnoc-tls --set hybridTLS.privateCA=true \
    --set-string publicURL=https://noc.example.test --wait --timeout 3m
  "${k[@]}" exec deployment/nexusnoc -- nexusnoc readinesscheck
  "${k[@]}" exec deployment/nexusnoc -- nexusnoc healthcheck
fi
