#!/usr/bin/env bash
# Backup the ARTEX database and keys/ (and optionally the data directory)
# with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--quiesce] [--keep N] [--output-dir DIR]
#                     [--hmac-key-file FILE] [--encryption-key-file FILE]
#
#   --with-data    also archive the bind-mounted data/ directory (worker
#                  artifacts, evidence, skills state) as a tar.gz
#   --quiesce      stop the artex service for the dump + archives and start
#                  it again afterwards, so the database and the filesystem
#                  are captured at one point in time (no restored row can
#                  reference a file written after the data archive). Without
#                  it, pg_dump is still transactionally consistent, but data/
#                  may drift from the dump.
#   --keep N       number of db dumps to keep (default 14; keys, data and
#                  manifest files rotate to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#   --hmac-key-file
#                  file holding the dedicated backup-manifest HMAC key
#                  (mode 0600). Overrides ARTEX_BACKUP_HMAC_KEY[_FILE].
#   --encryption-key-file
#                  file holding the dedicated backup encryption key
#                  (mode 0600). Overrides ARTEX_BACKUP_ENCRYPTION_KEY[_FILE].
#
# Every artifact is encrypted at rest (AES-256-CTR + HMAC-SHA256
# encrypt-then-MAC, `.enc` suffix) under a dedicated encryption key from
# ARTEX_BACKUP_ENCRYPTION_KEY, ARTEX_BACKUP_ENCRYPTION_KEY_FILE, or the
# same assignments in .env, so a stolen backup set carries neither keys/
# nor the dump in clear. Every run also writes artex-manifest-<ts>.txt:
# format version, creation time, quiesced or not, the schema migration
# version when readable, and a SHA-256 + size per encrypted artifact. The
# manifest (format 3) is signed with HMAC-SHA256 under a second dedicated
# key from ARTEX_BACKUP_HMAC_KEY, ARTEX_BACKUP_HMAC_KEY_FILE, or the same
# assignments in .env (both keys 32 bytes, hex or base64; generate each
# with `openssl rand -hex 32`; they must differ). Store both keys
# separately from the backup set and retain copies for disaster recovery:
# without the HMAC key restore.sh refuses the set, and without the
# encryption key the set cannot be decrypted at all -- losing it makes
# every backup under it irrecoverable. The archived keys/secret.key is
# deliberately neither key. scripts/restore.sh verifies the signature,
# decrypts and verifies the set against its manifest before touching
# anything. Signing/encryption need python3, openssl and
# scripts/backup-manifest-hmac.py.
#
# keys/ (secret.key, jwt.key) is always archived alongside the dump: stored
# secrets are encrypted with keys/secret.key, so a dump without it cannot
# restore them. If the dump holds encrypted secrets (enc:v1:) but neither
# keys/secret.key nor ARTEX_SECRET_KEY is available, the backup fails rather
# than report success on an unrestorable set. With ARTEX_SECRET_KEY set, back
# that value up separately; it is never written into the archive.
# Artifacts are mode 0600 (umask 077) and encrypted; still treat the output
# directory as secret material.
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore with scripts/restore.sh, which verifies the
# manifest signature first. Manual restore bypasses that verification and is
# an emergency path only: restore into an empty database, and restore keys/
# before starting ARTEX against the restored dump:
#   python3 scripts/backup-manifest-hmac.py decrypt \
#       --in backups/artex-db-<ts>.sql.gz.enc --out - | gunzip -c | \
#     docker compose exec -T postgres \
#       sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
#   python3 scripts/backup-manifest-hmac.py decrypt \
#       --in backups/artex-keys-<ts>.tar.gz.enc --out - | tar -xzf -  # ./keys
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,66p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
QUIESCE=0
HMAC_KEY_FILE=""
ENC_KEY_FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --hmac-key-file) HMAC_KEY_FILE="${2:?}"; shift 2 ;;
    --encryption-key-file) ENC_KEY_FILE="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    --quiesce) QUIESCE=1; shift ;;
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

# Fail before dumping/quiescing if the manifest cannot be signed or the
# artifacts cannot be encrypted. An unsigned manifest would let whoever
# replaces an artifact recompute its hashes; a plaintext artifact would
# hand keys/ and the dump to whoever obtains the set.
HMAC_HELPER="scripts/backup-manifest-hmac.py"
[ -f "$HMAC_HELPER" ] || { echo "backup manifest/encryption helper missing: $HMAC_HELPER (backup.sh needs the full scripts/ directory)" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required to sign and encrypt the backup" >&2; exit 1; }
HMAC_ARGS=(--env-file .env)
[ -n "$HMAC_KEY_FILE" ] && HMAC_ARGS+=(--key-file "$HMAC_KEY_FILE")
ENC_ARGS=(--env-file .env)
[ -n "$ENC_KEY_FILE" ] && ENC_ARGS+=(--enc-key-file "$ENC_KEY_FILE")
python3 "$HMAC_HELPER" check-keys "${HMAC_ARGS[@]}" "${ENC_ARGS[@]:2}" || exit 1

mkdir -p "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz.enc"
KEYS_OUT="$OUTPUT_DIR/artex-keys-$TS.tar.gz.enc"
DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz.enc"
MANIFEST_OUT="$OUTPUT_DIR/artex-manifest-$TS.txt"
MANIFEST_TMP="$OUTPUT_DIR/.artex-manifest-$TS.txt.tmp"
for out in "$DB_OUT" "$KEYS_OUT" "$DATA_OUT" "$MANIFEST_OUT" "$MANIFEST_TMP"; do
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

# Quiescence: stop the app (not postgres) so no row or file changes between
# the dump and the data archive. The trap restarts it on every exit path,
# including failures, but only if the stop actually happened.
QUIESCED=0
if [ "$QUIESCE" -eq 1 ]; then
  if "${COMPOSE_CMD[@]}" stop artex >/dev/null; then
    QUIESCED=1
    trap '"${COMPOSE_CMD[@]}" start artex >/dev/null 2>&1 || echo "warning: failed to restart artex after backup; start it manually" >&2' EXIT
    echo "quiesced: artex stopped for a consistent capture"
  else
    echo "quiesce requested but stopping artex failed; refusing a capture that claims consistency it does not have" >&2
    exit 1
  fi
fi

# Schema migration version for the manifest, best effort: an unreadable or
# absent schema_migrations records "unknown", never a guessed number.
MIGRATION_VERSION=$("${COMPOSE_CMD[@]}" exec -T postgres psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -tAc \
  'SELECT COALESCE(max(version)::text, $$unknown$$) FROM schema_migrations' 2>/dev/null | tr -d '[:space:]' || true)
case "$MIGRATION_VERSION" in (*[!0-9]*|'') MIGRATION_VERSION=unknown ;; esac

if ! "${COMPOSE_CMD[@]}" exec -T postgres pg_dump -U "$PGUSER_NAME" "$PGDATABASE_NAME" | gzip | python3 "$HMAC_HELPER" encrypt --in - --out "$DB_OUT" "${ENC_ARGS[@]}"; then
  rm -f "$DB_OUT"
  echo "pg_dump/encryption failed (is the stack running?)" >&2
  exit 1
fi
# Prove the encrypted artifact decrypts to intact gzip before going on.
python3 "$HMAC_HELPER" decrypt --in "$DB_OUT" --out - "${ENC_ARGS[@]}" | gzip -t
chmod 600 "$DB_OUT"
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"

# Encrypted secrets in the dump are unrestorable without the secret key.
# ARTEX_SECRET_KEY deployments keep the key outside keys/; warn instead.
# Process substitution, not a pipe: grep -q exits on first match and
# gzip would otherwise fail a pipefail pipeline with SIGPIPE on a large
# dump; grep's exit code alone decides here.
if grep -q 'enc:v1:' < <(python3 "$HMAC_HELPER" decrypt --in "$DB_OUT" --out - "${ENC_ARGS[@]}" | gzip -dc); then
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
  if ! tar -czf - keys 2>"$OUTPUT_DIR/.tar.err" | python3 "$HMAC_HELPER" encrypt --in - --out "$KEYS_OUT" "${ENC_ARGS[@]}"; then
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
  if ! tar -czf - data 2>"$OUTPUT_DIR/.tar.err" | python3 "$HMAC_HELPER" encrypt --in - --out "$DATA_OUT" "${ENC_ARGS[@]}"; then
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

# Manifest last, over the finished artifacts: restore.sh trusts nothing that
# is not listed here with a matching SHA-256, and the HMAC signature over
# every preceding manifest byte stops an artifact+manifest replacement from
# recomputing hashes. Basenames only, so a backup set can move directories.
# No secret values, only hashes, sizes and the signature. The unsigned draft
# stays a hidden temp file until signing succeeds, so a failed backup never
# leaves a manifest that looks complete.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1;
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
{
  echo "format=3"
  echo "encryption_alg=aes-256-ctr+hmac-sha256-etm"
  echo "created_at=$TS"
  echo "quiesced=$QUIESCED"
  echo "with_data=$WITH_DATA"
  echo "migration_version=$MIGRATION_VERSION"
  echo "hmac_alg=hmac-sha256"
  for f in "$DB_OUT" "$KEYS_OUT" "$DATA_OUT"; do
    [ -f "$f" ] || continue
    echo "artifact=$(basename "$f") sha256=$(sha256_of "$f") size=$(wc -c < "$f" | tr -d ' ')"
  done
} > "$MANIFEST_TMP"
chmod 600 "$MANIFEST_TMP"
if ! python3 "$HMAC_HELPER" sign --manifest "$MANIFEST_TMP" "${HMAC_ARGS[@]}"; then
  rm -f "$MANIFEST_TMP"
  echo "backup incomplete: manifest HMAC signing failed; refusing to publish an unsigned manifest" >&2
  exit 1
fi
chmod 600 "$MANIFEST_TMP"
mv "$MANIFEST_TMP" "$MANIFEST_OUT"
echo "wrote $MANIFEST_OUT (HMAC-SHA256 signed)"

prune() {
  # || true: a glob with no matches (e.g. no keys archive) is not an error.
  { ls -1t "$OUTPUT_DIR"/$1 2>/dev/null || true; } | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
prune 'artex-db-*.sql.gz.enc'
prune 'artex-keys-*.tar.gz.enc'
prune 'artex-manifest-*.txt'
[ "$WITH_DATA" -eq 1 ] && prune 'artex-data-*.tar.gz.enc'
# Legacy plaintext artifacts rotate on the same count, so old clear sets
# do not linger forever next to encrypted ones.
prune 'artex-db-*.sql.gz'
prune 'artex-keys-*.tar.gz'
[ "$WITH_DATA" -eq 1 ] && prune 'artex-data-*.tar.gz'
echo "backup complete ($KEEP newest kept)"
