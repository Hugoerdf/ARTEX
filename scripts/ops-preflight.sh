#!/usr/bin/env bash
# ARTEX operations preflight: fail-closed checks before install/update/staging.
# Never prints secret values. Usage:
#   scripts/ops-preflight.sh [--staging] [--skip-docker] [--env-file PATH]
#     [--backup-dir PATH] [--health-url URL] [--min-free-gb N]
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

STAGING=0 SKIP_DOCKER=0 ENV_FILE=.env BACKUP_DIR=backups HEALTH_URL="" MIN_FREE_GB=5
while [ $# -gt 0 ]; do
  case "$1" in
    --staging) STAGING=1; shift ;;
    --skip-docker) SKIP_DOCKER=1; shift ;;
    --env-file) ENV_FILE="$2"; shift 2 ;;
    --backup-dir) BACKUP_DIR="$2"; shift 2 ;;
    --health-url) HEALTH_URL="$2"; shift 2 ;;
    --min-free-gb) MIN_FREE_GB="$2"; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0" | sed 's/^# \?//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

fail=0
ok(){ printf '[ok] %s\n' "$*"; }
bad(){ printf '[FAIL] %s\n' "$*" >&2; fail=1; }
warn(){ printf '[warn] %s\n' "$*"; }

env_val(){ # last KEY=value, quotes stripped, value never echoed by callers
  [ -f "$ENV_FILE" ] || return 0
  awk -F= -v k="$1" '$1==k{v=substr($0,length(k)+2)} END{gsub(/^"|"$/,"",v); print v}' "$ENV_FILE"
}
perm(){ stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null || echo ""; }

if [ -f "$ENV_FILE" ]; then
  ok "env file present"
  p=$(perm "$ENV_FILE")
  case "$p" in 600|400) ok "env file permissions $p" ;; *) bad "env file permissions $p, want 600" ;; esac
  for k in POSTGRES_PASSWORD ARTEX_RUNNER_TOKEN; do
    v=$(env_val "$k")
    if [ -n "$v" ] && [ "$v" != "change-me" ]; then ok "$k is set"; else bad "$k is empty or placeholder"; fi
  done
  bind=$(env_val ARTEX_BIND_ADDR); bind=${bind:-127.0.0.1}
  if [ "$STAGING" = 1 ] && [ "$bind" != "127.0.0.1" ] && [ "$bind" != "::1" ]; then
    bad "staging must bind loopback, ARTEX_BIND_ADDR=$bind"
  else ok "bind address $bind"; fi
  sandbox=$(env_val ARTEX_SANDBOX); sandbox=${sandbox:-required}
  [ "$sandbox" = required ] && ok "sandbox required" || bad "ARTEX_SANDBOX=$sandbox, want required"
else
  bad "env file $ENV_FILE missing (cp .env.example .env and fill secrets)"
fi

# Backups are HMAC-signed and encrypted at rest; restore fails closed
# without either dedicated key (and the two must differ), so a
# missing/invalid key is an operations failure, not a warning. Losing the
# encryption key makes every backup under it irrecoverable. The helper
# never prints key values.
if command -v python3 >/dev/null && python3 scripts/backup-manifest-hmac.py check-keys --env-file "$ENV_FILE" >/dev/null 2>&1; then
  ok "backup manifest HMAC and encryption keys configured"
else
  bad "backup HMAC/encryption key missing, invalid or identical (set ARTEX_BACKUP_HMAC_KEY and ARTEX_BACKUP_ENCRYPTION_KEY, or their _FILE variants, to two different 32-byte keys; store both separately from backup sets)"
fi

for d in keys data; do
  if [ -d "$d" ]; then
    p=$(perm "$d")
    case "$p" in 700|750) ok "$d/ permissions $p" ;; *) warn "$d/ permissions $p (700 recommended)" ;; esac
  else warn "$d/ does not exist yet (created on first start)"; fi
done

free_kb=$(df -Pk . | awk 'NR==2{print $4}')
need_kb=$((MIN_FREE_GB * 1024 * 1024))
if [ "${free_kb:-0}" -ge "$need_kb" ]; then ok "disk free >= ${MIN_FREE_GB}GiB"; else bad "disk free below ${MIN_FREE_GB}GiB"; fi

if [ "$SKIP_DOCKER" = 0 ]; then
  command -v docker >/dev/null && ok "docker CLI present" || bad "docker CLI missing"
  if command -v docker >/dev/null; then
    docker compose version >/dev/null 2>&1 && ok "compose v2 present" || bad "compose v2 missing"
    docker buildx version >/dev/null 2>&1 && ok "buildx present" || bad "buildx missing"
    docker info >/dev/null 2>&1 && ok "docker engine reachable" || bad "docker engine unreachable"
  fi
else warn "docker checks skipped"; fi

# Latest backup manifest, if any, must verify before an update/staging run.
latest=$(ls -t "$BACKUP_DIR"/artex-manifest-*.txt 2>/dev/null | head -1 || true)
if [ -n "$latest" ]; then
  if scripts/restore.sh --manifest "$latest" --verify-only >/dev/null 2>&1; then
    ok "latest backup manifest verifies"
  else bad "latest backup manifest does NOT verify: $latest"; fi
else warn "no backup manifest in $BACKUP_DIR (take scripts/backup.sh --with-data before updating)"; fi

if [ -n "$HEALTH_URL" ]; then
  if command -v curl >/dev/null && curl -fsS --max-time 5 "$HEALTH_URL" >/dev/null; then
    ok "health endpoint answers"
  else bad "health endpoint does not answer: $HEALTH_URL"; fi
fi

[ "$fail" = 0 ] && { echo "preflight passed"; exit 0; }
echo "preflight FAILED" >&2; exit 1
