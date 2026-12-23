#!/bin/sh
# Scan the working tree and every commit in history for files and strings that
# must never be committed: env files, keys, certificates, databases, and common
# token formats. Exits non-zero on any finding. Needs only git and grep.
set -eu
cd "$(git rev-parse --show-toplevel)"
status=0

# 1. Forbidden file names, in any commit.
bad_names='(^|/)(\.env(\..*)?|secret\.key|id_rsa|id_ed25519|.*\.(pem|key|crt|p12|pfx|db|db-wal|db-shm|sqlite))$'
allowed_names='(^|/)\.env\.example$'
names=$(git log --all --pretty=format: --name-only | sort -u | grep -E "$bad_names" | grep -Ev "$allowed_names" || true)
if [ -n "$names" ]; then
  echo "Forbidden files found in history:"; echo "$names"; status=1
fi

# 2. Secret-looking strings in any commit's content.
patterns='-----BEGIN ([A-Z]+ )?PRIVATE KEY-----
AKIA[0-9A-Z]{16}
gh[pousr]_[A-Za-z0-9]{36,}
github_pat_[A-Za-z0-9_]{40,}
xox[baprs]-[A-Za-z0-9-]{10,}
sk-[A-Za-z0-9]{32,}
sk-ant-[A-Za-z0-9_-]{20,}
AIza[0-9A-Za-z_-]{35}
hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+
discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+
[0-9]{8,10}:AA[0-9A-Za-z_-]{33}
nxn_[A-Za-z0-9]{20,}
nct_[A-Za-z0-9_-]{20,}'
tmp=$(mktemp)
printf '%s\n' "$patterns" > "$tmp"
for rev in $(git rev-list --all); do
  hits=$(git grep -I -n -E -f "$tmp" "$rev" -- . ':!scripts/secret-scan.sh' ':!**/*_test.go' 2>/dev/null || true)
  if [ -n "$hits" ]; then
    echo "Secret-looking content in $rev:"; echo "$hits" | cut -c1-200; status=1
  fi
done
# Also the working tree, including files not yet committed.
hits=$(git grep -I -n -E --untracked -f "$tmp" -- . ':!scripts/secret-scan.sh' ':!**/*_test.go' ':!web/node_modules' 2>/dev/null || true)
if [ -n "$hits" ]; then
  echo "Secret-looking content in the working tree:"; echo "$hits" | cut -c1-200; status=1
fi
rm -f "$tmp"

if [ "$status" -eq 0 ]; then
  echo "secret scan: clean ($(git rev-list --all | wc -l | tr -d ' ') commits checked)"
fi
exit "$status"
