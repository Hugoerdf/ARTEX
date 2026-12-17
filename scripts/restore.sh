#!/usr/bin/env bash
# Restore an ARTEX backup set written by scripts/backup.sh, verifying the
# manifest before touching anything.
#
# Usage:
#   scripts/restore.sh --manifest backups/artex-manifest-<ts>.txt [options]
#
#   --manifest FILE   manifest of the backup set (required); artifacts are
#                     looked up next to it by basename
#   --target-dir DIR  install root to restore keys/ and data/ into
#                     (default: repo root)
#   --verify-only     verify the set (checksums, integrity, completeness,
#                     permissions) and change nothing
#   --restore-db      also load the dump into the postgres compose service.
#                     Refused when the target database already has tables,
#                     unless --force-db is given. The load runs with
#                     ON_ERROR_STOP inside a single transaction, so a failed
#                     load leaves the previous database untouched. Header
#                     lines only newer pg_dump emits (SET transaction_timeout,
#                     \restrict/\unrestrict) are filtered from the load
#                     stream so older servers accept the dump; the artifact
#                     itself is never modified.
#   --force           replace an existing keys/ or data/ in the target. The
#                     replaced tree is moved aside to <name>.pre-restore-<ts>,
#                     never deleted.
#   --force-db        allow --restore-db into a non-empty database
#
# Fail-closed rules, all checked before any change: every artifact listed in
# the manifest must exist with a matching SHA-256 and size; artifacts must
# not be group/world-readable; the dump must be intact gzip carrying a
# pg_dump header; archives must list cleanly and contain only keys/ or data/
# paths (no absolute paths, no ..); a dump holding encrypted secrets
# (enc:v1:) requires the keys artifact or ARTEX_SECRET_KEY. A set that fails
# any check restores nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

usage() { sed -n '2,34p' "$0" | sed -E 's/^# ?//'; }
fail() { echo "restore refused: $*" >&2; exit 1; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1;
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
# pg_dump newer than the server emits header lines an older server/psql
# rejects under ON_ERROR_STOP: SET transaction_timeout (PG17+; PG16 answers
# "unrecognized configuration parameter") and the \restrict/\unrestrict
# psql meta-commands. Drop exactly those, and only those, from the restore
# stream -- never from the artifact, so manifest checksums stay valid.
# SET/\restrict are dropped only in the header (before the first real
# instruction) and \unrestrict only as a whole line outside COPY data, so
# identical-looking data rows survive. Everything else, including unknown
# SET parameters and real errors, reaches psql untouched and still fails.
filter_dump_stream() {
  awk '
    BEGIN { header = 1; copy = 0 }
    copy {
      print
      if ($0 == "\\.") copy = 0
      next
    }
    header && /^SET[[:space:]]+transaction_timeout[[:space:]]*=/ { next }
    header && /^\\restrict([[:space:]]|$)/ { next }
    header && $0 !~ /^[[:space:]]*$/ && $0 !~ /^--/ &&
      $0 !~ /^SET[[:space:]]/ &&
      $0 !~ /^SELECT[[:space:]]+pg_catalog\.set_config\(/ { header = 0 }
    !header && /^\\unrestrict([[:space:]]|$)/ { next }
    /^COPY[[:space:]].*[[:space:]]FROM[[:space:]]+stdin;/ { copy = 1 }
    { print }
  '
}

MANIFEST="" TARGET_DIR="$ROOT" VERIFY_ONLY=0 RESTORE_DB=0 FORCE=0 FORCE_DB=0
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST="${2:?}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:?}"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --restore-db) RESTORE_DB=1; shift ;;
    --force) FORCE=1; shift ;;
    --force-db) FORCE_DB=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[ -n "$MANIFEST" ] || { echo "--manifest is required" >&2; usage >&2; exit 2; }
[ -f "$MANIFEST" ] || fail "manifest not found: $MANIFEST"
case "$MANIFEST" in /*) ;; *) MANIFEST="$ROOT/$MANIFEST" ;; esac
SET_DIR=$(dirname "$MANIFEST")
case "$TARGET_DIR" in /*) ;; *) TARGET_DIR="$ROOT/$TARGET_DIR" ;; esac

# --- Parse and verify the manifest -------------------------------------------
FORMAT="" CREATED="" QUIESCED="" WITH_DATA="" MIGRATION=""
DB_FILE="" KEYS_FILE="" DATA_FILE=""
while IFS= read -r line; do
  case "$line" in
    format=*) FORMAT="${line#format=}" ;;
    created_at=*) CREATED="${line#created_at=}" ;;
    quiesced=*) QUIESCED="${line#quiesced=}" ;;
    with_data=*) WITH_DATA="${line#with_data=}" ;;
    migration_version=*) MIGRATION="${line#migration_version=}" ;;
    artifact=*)
      rest="${line#artifact=}"
      name="${rest%% *}"
      want_sha=$(printf '%s' "$rest" | sed -n 's/.*sha256=\([0-9a-f]*\).*/\1/p')
      want_size=$(printf '%s' "$rest" | sed -n 's/.*size=\([0-9]*\).*/\1/p')
      case "$name" in */*|..*|'') fail "unsafe artifact name in manifest: $name" ;; esac
      [ -n "$want_sha" ] && [ -n "$want_size" ] || fail "manifest line lacks sha256/size: $line"
      path="$SET_DIR/$name"
      [ -f "$path" ] || fail "artifact listed in manifest is missing: $name"
      m=$(mode "$path")
      if [ $((10#$m % 100)) -ne 0 ]; then
        fail "$name is group/world-accessible (mode $m); backup artifacts hold the secret key and must be 0600"
      fi
      got_size=$(wc -c < "$path" | tr -d ' ')
      [ "$got_size" = "$want_size" ] || fail "$name size $got_size, manifest says $want_size (truncated or replaced?)"
      got_sha=$(sha256_of "$path")
      [ "$got_sha" = "$want_sha" ] || fail "$name SHA-256 mismatch (tampered or corrupted backup)"
      case "$name" in
        artex-db-*.sql.gz) DB_FILE="$path" ;;
        artex-keys-*.tar.gz) KEYS_FILE="$path" ;;
        artex-data-*.tar.gz) DATA_FILE="$path" ;;
        *) fail "unknown artifact in manifest: $name" ;;
      esac
      ;;
    ''|'#'*) ;;
    *) fail "unrecognized manifest line: $line" ;;
  esac
done < "$MANIFEST"

[ "$FORMAT" = 1 ] || fail "unsupported manifest format: ${FORMAT:-missing}"
[ -n "$DB_FILE" ] || fail "manifest lists no database dump"
if [ "$WITH_DATA" = 1 ] && [ -z "$DATA_FILE" ]; then
  fail "manifest says data was backed up but lists no data artifact; refusing an incomplete restore"
fi

# --- Artifact integrity -------------------------------------------------------
gzip -t "$DB_FILE" 2>/dev/null || fail "database dump is not intact gzip: $(basename "$DB_FILE")"
# A real pg_dump plain-format file carries this header; garbage SQL or a
# truncated dump does not get loaded into a database.
if ! (set +o pipefail; gzip -dc "$DB_FILE" | head -c 65536 | grep -q 'PostgreSQL database dump'); then
  fail "database dump lacks the pg_dump header (corrupt or not a pg_dump file)"
fi
check_archive() { # $1=file $2=expected top dir
  local listing
  listing=$(tar -tzf "$1" 2>/dev/null) || fail "archive does not list cleanly: $(basename "$1")"
  [ -n "$listing" ] || fail "archive is empty: $(basename "$1")"
  if printf '%s\n' "$listing" | grep -qv "^$2\(/\|$\)"; then
    fail "archive $(basename "$1") contains paths outside $2/"
  fi
  if printf '%s\n' "$listing" | grep -qE '(^|/)\.\.(/|$)'; then
    fail "archive $(basename "$1") contains .. paths"
  fi
}
[ -n "$KEYS_FILE" ] && check_archive "$KEYS_FILE" keys
[ -n "$DATA_FILE" ] && check_archive "$DATA_FILE" data

# Encrypted secrets need their key material available before anything moves.
if (set +o pipefail; gzip -dc "$DB_FILE" | grep -q 'enc:v1:'); then
  if [ -z "$KEYS_FILE" ] && [ -z "${ARTEX_SECRET_KEY:-}" ]; then
    fail "dump holds encrypted secrets (enc:v1:) but the set has no keys artifact and ARTEX_SECRET_KEY is unset; restoring would strand them"
  fi
fi

echo "backup set verified: created=$CREATED quiesced=${QUIESCED:-?} migration_version=${MIGRATION:-unknown}"
echo "  db:   $(basename "$DB_FILE")"
[ -n "$KEYS_FILE" ] && echo "  keys: $(basename "$KEYS_FILE")"
[ -n "$DATA_FILE" ] && echo "  data: $(basename "$DATA_FILE")"
if [ "$VERIFY_ONLY" -eq 1 ]; then
  echo "verify-only: nothing changed"
  exit 0
fi

# --- Restore files: stage, then swap; never delete a valid install ----------
mkdir -p "$TARGET_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
STAGE=$(mktemp -d "$TARGET_DIR/.restore-stage-XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
chmod 700 "$STAGE"
[ -n "$KEYS_FILE" ] && tar -xzf "$KEYS_FILE" -C "$STAGE"
[ -n "$DATA_FILE" ] && tar -xzf "$DATA_FILE" -C "$STAGE"
# Key material lands private regardless of the modes recorded in the tar.
[ -d "$STAGE/keys" ] && chmod 700 "$STAGE/keys"
for f in "$STAGE/keys/secret.key" "$STAGE/keys/jwt.key"; do
  [ -f "$f" ] && chmod 600 "$f"
done

swap_in() { # $1=name (keys|data)
  [ -d "$STAGE/$1" ] || return 0
  if [ -e "$TARGET_DIR/$1" ]; then
    if [ "$FORCE" -ne 1 ]; then
      fail "$TARGET_DIR/$1 already exists; refusing to replace a live install without --force (nothing was changed for $1)"
    fi
    mv "$TARGET_DIR/$1" "$TARGET_DIR/$1.pre-restore-$TS"
    echo "previous $1 moved to $1.pre-restore-$TS"
  fi
  mv "$STAGE/$1" "$TARGET_DIR/$1"
  echo "restored $TARGET_DIR/$1"
}
# Refuse up front if either tree would need --force, so a half-restore
# (keys swapped, data refused) cannot happen.
for name in keys data; do
  if [ -d "$STAGE/$name" ] && [ -e "$TARGET_DIR/$name" ] && [ "$FORCE" -ne 1 ]; then
    fail "$TARGET_DIR/$name already exists; refusing to replace a live install without --force (nothing was changed)"
  fi
done
swap_in keys
swap_in data

# --- Restore the database -----------------------------------------------------
if [ "$RESTORE_DB" -eq 1 ]; then
  if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
  fi
  PGUSER_NAME="${POSTGRES_USER:-artex}"
  PGDATABASE_NAME="${POSTGRES_DB:-artex}"
  COMPOSE_CMD=()
  if docker compose version >/dev/null 2>&1; then COMPOSE_CMD=(docker compose);
  elif command -v docker-compose >/dev/null 2>&1; then COMPOSE_CMD=(docker-compose);
  else fail "Compose v2 not found; files are restored, load the dump manually"; fi

  tables=$("${COMPOSE_CMD[@]}" exec -T postgres psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -tAc \
    "SELECT count(*) FROM pg_tables WHERE schemaname='public'" 2>/dev/null | tr -d '[:space:]' || true)
  case "$tables" in (*[!0-9]*|'') fail "cannot inspect target database (is postgres running?); files are restored, database untouched" ;; esac
  if [ "$tables" -gt 0 ] && [ "$FORCE_DB" -ne 1 ]; then
    fail "target database already has $tables public tables; refusing to load over it without --force-db (database untouched)"
  fi
  # Single transaction + ON_ERROR_STOP: a corrupt dump aborts and rolls back
  # instead of leaving a half-loaded database.
  if ! gzip -dc "$DB_FILE" | filter_dump_stream | "${COMPOSE_CMD[@]}" exec -T postgres \
      psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -v ON_ERROR_STOP=1 --single-transaction -q; then
    fail "database load failed and was rolled back; check the dump and target database"
  fi
  echo "database restored into $PGDATABASE_NAME"
else
  echo "database not loaded (pass --restore-db to load it); dump verified at $DB_FILE"
fi
echo "restore complete"
