#!/usr/bin/env bash
# Backup the ARTEX database and keys/ (and optionally the data directory)
# with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--keep N] [--output-dir DIR]
#
#   --with-data    also archive the bind-mounted data/ directory (worker
#                  artifacts, evidence, skills state) as a tar.gz
#   --keep N       number of db dumps to keep (default 14; keys and data
#                  archives rotate to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#
# keys/ (secret.key, jwt.key) is always archived alongside the dump: stored
# secrets are encrypted with keys/secret.key, so a dump without it cannot
# restore them. If the dump holds encrypted secrets (enc:v1:) but neither
# keys/secret.key nor ARTEX_SECRET_KEY is available, the backup fails rather
# than report success on an unrestorable set. With ARTEX_SECRET_KEY set, back
# that value up separately; it is never written into the archive.
# Artifacts are mode 0600 (umask 077): they contain the secret key and a full
# database dump. Treat the output directory as secret material.
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore the set with scripts/restore.sh (server
# stopped, empty target database); it validates the archives, restores keys/
# and data/, then pipes the dump to psql. Manual equivalent:
#   gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
#     sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
#   tar -xzf backups/artex-keys-<ts>.tar.gz   # recreates ./keys
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,28p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Backups hold the secret key and a full dump: nothing group/world-readable,
# including a newly created output directory.
umask 077

# Compose reads .env for credentials; source it for the dump command too.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
PGUSER_NAME="${POSTGRES_USER:-artex}"
PGDATABASE_NAME="${POSTGRES_DB:-artex}"

mkdir -p "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
KEYS_OUT="$OUTPUT_DIR/artex-keys-$TS.tar.gz"
DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz"
for out in "$DB_OUT" "$KEYS_OUT" "$DATA_OUT"; do
  if [ -e "$out" ]; then
    echo "refusing to overwrite $out" >&2
    exit 1
  fi
done

# Fail before dumping if keys/ exists but cannot be read (container-written,
# mode 0600): a dump taken first would look like a finished backup.
if [ -e keys/secret.key ] && [ ! -r keys/secret.key ]; then
  echo "keys/secret.key exists but is not readable; run as root or fix its permissions" >&2
  exit 1
fi

COMPOSE_CMD=()
detect_compose() {
  local ver
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
    return 0
  elif command -v docker-compose >/dev/null 2>&1; then
    ver="$(docker-compose --version 2>/dev/null || true)"
    if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
      COMPOSE_CMD=(docker-compose)
      return 0
    fi
  fi
  return 1
}
detect_compose || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

if ! "${COMPOSE_CMD[@]}" exec -T postgres pg_dump -U "$PGUSER_NAME" "$PGDATABASE_NAME" | gzip > "$DB_OUT"; then
  rm -f "$DB_OUT"
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
gzip -t "$DB_OUT"
chmod 600 "$DB_OUT"
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"

# Encrypted secrets in the dump are unrestorable without the secret key.
# ARTEX_SECRET_KEY deployments keep the key outside keys/; warn instead.
# Subshell without pipefail: grep -q exits on first match and gzip would
# otherwise fail the pipeline with SIGPIPE on a large dump.
if (set +o pipefail; gzip -dc "$DB_OUT" | grep -q 'enc:v1:'); then
  if [ ! -f keys/secret.key ] && [ -z "${ARTEX_SECRET_KEY:-}" ]; then
    echo "backup incomplete: the dump contains encrypted secrets (enc:v1:) but neither keys/secret.key nor ARTEX_SECRET_KEY is available; $DB_OUT alone cannot restore them" >&2
    echo "with docker-compose.desktop.yml, keys live in a named volume: docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/keys ./keys, then re-run" >&2
    exit 1
  fi
fi
if [ -n "${ARTEX_SECRET_KEY:-}" ] && [ ! -f keys/secret.key ]; then
  echo "warning: ARTEX_SECRET_KEY is set and keys/secret.key is absent; back the ARTEX_SECRET_KEY value up separately or encrypted secrets cannot be restored" >&2
fi

if [ -d keys ]; then
  if ! tar -czf "$KEYS_OUT" keys 2>"$OUTPUT_DIR/.tar.err"; then
    rm -f "$KEYS_OUT"
    echo "keys archive failed (run as root so container-written files are readable):" >&2
    head -5 "$OUTPUT_DIR/.tar.err" >&2
    rm -f "$OUTPUT_DIR/.tar.err"
    exit 1
  fi
  rm -f "$OUTPUT_DIR/.tar.err"
  chmod 600 "$KEYS_OUT"
  echo "wrote $KEYS_OUT ($(du -h "$KEYS_OUT" | cut -f1))"
else
  echo "warning: no keys/ directory; nothing to archive (fresh install, ARTEX_SECRET_KEY deployment, or desktop named volume)" >&2
fi

if [ "$WITH_DATA" -eq 1 ]; then
  # data/ contains files written by the container (root); unreadable ones make
  # tar exit 2. Fail loudly rather than ship a partial archive.
  # Note: with docker-compose.desktop.yml, data lives in a named Docker volume
  # rather than host ./data; back it up via:
  #   docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data
  # or archive the Compose project's data volume (check names with
  # `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes`):
  #   docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .
  if ! tar -czf "$DATA_OUT" data 2>"$OUTPUT_DIR/.tar.err"; then
    rm -f "$DATA_OUT"
    echo "data archive failed (run as root so container-written files are readable):" >&2
    head -5 "$OUTPUT_DIR/.tar.err" >&2
    rm -f "$OUTPUT_DIR/.tar.err"
    exit 1
  fi
  rm -f "$OUTPUT_DIR/.tar.err"
  chmod 600 "$DATA_OUT"
  echo "wrote $DATA_OUT ($(du -h "$DATA_OUT" | cut -f1))"
fi

prune() {
  # || true: a glob with no matches (e.g. no keys archive) is not an error.
  { ls -1t "$OUTPUT_DIR"/$1 2>/dev/null || true; } | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
prune 'artex-db-*.sql.gz'
prune 'artex-keys-*.tar.gz'
[ "$WITH_DATA" -eq 1 ] && prune 'artex-data-*.tar.gz'
echo "backup complete ($KEEP newest kept)"
