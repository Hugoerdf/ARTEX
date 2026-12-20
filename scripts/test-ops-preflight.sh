#!/usr/bin/env bash
# Tests for scripts/ops-preflight.sh with a fake install tree. No Docker needed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/keys" "$TMP/data" "$TMP/backups"; chmod 700 "$TMP/keys"
cat > "$TMP/.env" <<'EOF'
POSTGRES_PASSWORD=test-password-not-real
ARTEX_RUNNER_TOKEN=test-token-not-real
ARTEX_BACKUP_HMAC_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
ARTEX_BIND_ADDR=127.0.0.1
ARTEX_SANDBOX=required
EOF
chmod 600 "$TMP/.env"
run(){ (cd "$TMP" && env -u ARTEX_BACKUP_HMAC_KEY -u ARTEX_BACKUP_HMAC_KEY_FILE bash "$ROOT/scripts/ops-preflight.sh" --skip-docker --env-file "$TMP/.env" --backup-dir "$TMP/backups" --min-free-gb 0 "$@"); }
# Script cds to repo root; keys/data checks are relative there, env/backup absolute.
out=$(run --staging); echo "$out" | grep -q "preflight passed"
echo "$out" | grep -q "test-password" && { echo "secret leaked"; exit 1; } || true
# Placeholder secret fails closed.
sed -i 's/test-password-not-real/change-me/' "$TMP/.env"
run >/dev/null 2>&1 && { echo "placeholder accepted"; exit 1; } || true
sed -i 's/change-me/test-password-not-real/' "$TMP/.env"
# Missing/invalid backup HMAC key fails closed (backups cannot be signed).
sed -i 's/^ARTEX_BACKUP_HMAC_KEY=.*/ARTEX_BACKUP_HMAC_KEY=too-short/' "$TMP/.env"
run >"$TMP/hmac.log" 2>&1 && { echo "invalid backup HMAC key accepted"; exit 1; } || true
grep -q 'backup manifest HMAC key' "$TMP/hmac.log" || { echo "HMAC failure not identified"; exit 1; }
grep -q 'too-short' "$TMP/hmac.log" && { echo "HMAC key value leaked"; exit 1; } || true
sed -i 's/^ARTEX_BACKUP_HMAC_KEY=.*/ARTEX_BACKUP_HMAC_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff/' "$TMP/.env"
# Staging refuses public bind; non-staging only reports it.
sed -i 's/127.0.0.1/0.0.0.0/' "$TMP/.env"
run --staging >/dev/null 2>&1 && { echo "public staging bind accepted"; exit 1; } || true
run >/dev/null
# Loose env permissions fail.
chmod 644 "$TMP/.env"
run >/dev/null 2>&1 && { echo "loose env perms accepted"; exit 1; } || true
echo "ops-preflight tests passed"
