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
#   --verify-only     verify the set (manifest HMAC, checksums, integrity,
#                     completeness, permissions, archive member types/links)
#                     and change nothing
#   --hmac-key-file FILE
#                     file holding the dedicated backup-manifest HMAC key
#                     (mode 0600). Overrides ARTEX_BACKUP_HMAC_KEY[_FILE].
#   --allow-unsigned-legacy-manifest
#                     accept a pre-HMAC format=1 manifest. Explicit migration
#                     escape hatch only: unsigned hashes detect corruption,
#                     not tampering. Format=2 always requires a valid HMAC.
#   --restore-db      also load the dump into the postgres compose service.
#                     The target database must be empty (no user objects in
#                     any schema); there is deliberately no --force-db:
#                     restore into a new empty database and keep the
#                     previous one. All database preflight checks (Compose,
#                     Postgres reachable, permissions, emptiness) run before
#                     any file is modified. The load runs with ON_ERROR_STOP
#                     inside a single transaction; if it fails, the file
#                     trees are rolled back to their pre-restore state, so
#                     files and database never end up silently mismatched.
#                     Header lines only newer pg_dump emits (SET
#                     transaction_timeout, \restrict/\unrestrict) are
#                     filtered from the load stream so older servers accept
#                     the dump; the artifact itself is never modified.
#   --force           replace an existing keys/ or data/ in the target. The
#                     replaced tree is moved aside to <name>.pre-restore-<ts>,
#                     never deleted.
#
# Fail-closed rules, all checked before any change: the format=2 manifest
# must carry a valid HMAC-SHA256 under the dedicated backup key from
# ARTEX_BACKUP_HMAC_KEY, ARTEX_BACKUP_HMAC_KEY_FILE, or the same assignments
# in .env (stored separately from the backup set; never the archived
# keys/secret.key), verified before any manifest line is trusted. Every
# artifact listed in the manifest must exist with a matching SHA-256 and
# size; artifacts must not be group/world-readable; the dump must be intact
# gzip carrying a pg_dump header; archives must list cleanly, contain only
# keys/ or data/ paths (no absolute paths, no ..), and pass member-type
# validation: keys/ holds regular files and directories only (no symlinks,
# hard links or
# special files), data/ links must provably resolve inside data/. Extraction
# never preserves archive owners or privileged permissions. A dump holding
# encrypted secrets (enc:v1:) requires the keys artifact or
# ARTEX_SECRET_KEY (environment or .env). A set that fails any check
# restores nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

usage() { sed -n '2,55p' "$0" | sed -E 's/^# ?//'; }
fail() { echo "restore refused: $*" >&2; exit 1; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1;
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
# The dump-stream filter (newer-pg_dump header lines an older server
# rejects) lives in scripts/filter-dump-stream.awk, the single shell-side
# implementation; the Go round-trip test mirrors it and a conformance
# test proves the two agree. It is required for --restore-db and checked
# in preflight, before anything is modified.
FILTER_AWK="$ROOT/scripts/filter-dump-stream.awk"
filter_dump_stream() {
  awk -f "$FILTER_AWK"
}
# Normalize a relative path (resolve . and .. lexically). Prints the
# normalized path, or nothing if it escapes above its starting point.
normalize_rel() {
  local IFS=/ part
  local -a stack=()
  for part in $1; do
    case "$part" in
      ''|.) ;;
      ..) if [ "${#stack[@]}" -eq 0 ]; then return 1; fi
          unset 'stack[${#stack[@]}-1]' ;;
      *) stack+=("$part") ;;
    esac
  done
  local IFS=/
  printf '%s' "${stack[*]}"
}

MANIFEST="" TARGET_DIR="$ROOT" VERIFY_ONLY=0 RESTORE_DB=0 FORCE=0
HMAC_KEY_FILE="" ALLOW_UNSIGNED_LEGACY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST="${2:?}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:?}"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --hmac-key-file) HMAC_KEY_FILE="${2:?}"; shift 2 ;;
    --allow-unsigned-legacy-manifest) ALLOW_UNSIGNED_LEGACY=1; shift ;;
    --restore-db) RESTORE_DB=1; shift ;;
    --force) FORCE=1; shift ;;
    --force-db) fail "--force-db was removed: it never truly replaced a database. Restore into a new empty database (previous database preserved) and point ARTEX at it" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[ -n "$MANIFEST" ] || { echo "--manifest is required" >&2; usage >&2; exit 2; }
[ -f "$MANIFEST" ] || fail "manifest not found: $MANIFEST"
case "$MANIFEST" in /*) ;; *) MANIFEST="$ROOT/$MANIFEST" ;; esac
SET_DIR=$(dirname "$MANIFEST")
case "$TARGET_DIR" in /*) ;; *) TARGET_DIR="$ROOT/$TARGET_DIR" ;; esac

# --- Verify the manifest signature before trusting any of its lines --------
HMAC_HELPER="$ROOT/scripts/backup-manifest-hmac.py"
[ -f "$HMAC_HELPER" ] || fail "backup manifest HMAC helper missing: $HMAC_HELPER (restore.sh needs the full scripts/ directory); nothing was changed"
command -v python3 >/dev/null 2>&1 || fail "python3 is required to verify the backup manifest HMAC; nothing was changed"
HMAC_ARGS=(--env-file "$ROOT/.env")
[ -n "$HMAC_KEY_FILE" ] && HMAC_ARGS+=(--key-file "$HMAC_KEY_FILE")
[ "$ALLOW_UNSIGNED_LEGACY" -eq 1 ] && HMAC_ARGS+=(--allow-unsigned-legacy)
if ! python3 "$HMAC_HELPER" verify --manifest "$MANIFEST" "${HMAC_ARGS[@]}"; then
  fail "manifest HMAC verification failed; nothing was changed"
fi

# --- Parse and verify the manifest -------------------------------------------
FORMAT="" CREATED="" QUIESCED="" WITH_DATA="" MIGRATION=""
HMAC_ALG="" HMAC_SHA256=""
DB_FILE="" KEYS_FILE="" DATA_FILE=""
while IFS= read -r line; do
  case "$line" in
    format=*)
      [ -z "$FORMAT" ] || fail "duplicate format line in manifest"
      FORMAT="${line#format=}" ;;
    created_at=*)
      [ -z "$CREATED" ] || fail "duplicate created_at line in manifest"
      CREATED="${line#created_at=}" ;;
    quiesced=*)
      [ -z "$QUIESCED" ] || fail "duplicate quiesced line in manifest"
      QUIESCED="${line#quiesced=}" ;;
    with_data=*)
      [ -z "$WITH_DATA" ] || fail "duplicate with_data line in manifest"
      WITH_DATA="${line#with_data=}" ;;
    migration_version=*)
      [ -z "$MIGRATION" ] || fail "duplicate migration_version line in manifest"
      MIGRATION="${line#migration_version=}" ;;
    hmac_alg=*)
      [ -z "$HMAC_ALG" ] || fail "duplicate hmac_alg line in manifest"
      HMAC_ALG="${line#hmac_alg=}" ;;
    hmac_sha256=*)
      [ -z "$HMAC_SHA256" ] || fail "duplicate hmac_sha256 line in manifest"
      HMAC_SHA256="${line#hmac_sha256=}" ;;
    artifact=*)
      rest="${line#artifact=}"
      name="${rest%% *}"
      want_sha=$(printf '%s' "$rest" | sed -n 's/.*sha256=\([0-9a-f]*\).*/\1/p')
      want_size=$(printf '%s' "$rest" | sed -n 's/.*size=\([0-9]*\).*/\1/p')
      case "$name" in */*|..*|'') fail "unsafe artifact name in manifest: $name" ;; esac
      [ "${#want_sha}" -eq 64 ] && [ -n "$want_size" ] || fail "manifest line lacks a full sha256/size: $line"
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
        artex-db-*.sql.gz)
          [ -z "$DB_FILE" ] || fail "duplicate database artifact in manifest"
          DB_FILE="$path" ;;
        artex-keys-*.tar.gz)
          [ -z "$KEYS_FILE" ] || fail "duplicate keys artifact in manifest"
          KEYS_FILE="$path" ;;
        artex-data-*.tar.gz)
          [ -z "$DATA_FILE" ] || fail "duplicate data artifact in manifest"
          DATA_FILE="$path" ;;
        *) fail "unknown artifact in manifest: $name" ;;
      esac
      ;;
    ''|'#'*) ;;
    *) fail "unrecognized manifest line: $line" ;;
  esac
done < "$MANIFEST"

if [ "$FORMAT" = 2 ]; then
  [ "$HMAC_ALG" = "hmac-sha256" ] && [ "${#HMAC_SHA256}" -eq 64 ] \
    || fail "format=2 manifest lacks a complete HMAC signature"
elif [ "$FORMAT" = 1 ] && [ "$ALLOW_UNSIGNED_LEGACY" -eq 1 ] \
    && [ -z "$HMAC_ALG" ] && [ -z "$HMAC_SHA256" ]; then
  : # Explicitly allowed unsigned legacy manifest; helper already warned.
else
  fail "unsupported or unsigned manifest format: ${FORMAT:-missing}"
fi
[ -n "$DB_FILE" ] || fail "manifest lists no database dump"
if [ "$WITH_DATA" = 1 ] && [ -z "$DATA_FILE" ]; then
  fail "manifest says data was backed up but lists no data artifact; refusing an incomplete restore"
fi

# --- Artifact integrity -------------------------------------------------------
gzip -t "$DB_FILE" 2>/dev/null || fail "database dump is not intact gzip: $(basename "$DB_FILE")"
# A real pg_dump plain-format file carries this header; garbage SQL or a
# truncated dump does not get loaded into a database.
if ! grep -q 'PostgreSQL database dump' < <(gzip -dc "$DB_FILE" | head -c 65536); then
  fail "database dump lacks the pg_dump header (corrupt or not a pg_dump file)"
fi
# Validate archive members by name AND type/link target before extraction.
# tar -tv lines: "<mode> <owner> <size> <date> <time> <name>[ -> target |
# link to target]"; the first mode character is the member type.
check_archive() { # $1=file $2=expected top dir
  local verbose line type rest name target resolved dir
  verbose=$(tar -tvzf "$1" 2>/dev/null) || fail "archive does not list cleanly: $(basename "$1")"
  [ -n "$verbose" ] || fail "archive is empty: $(basename "$1")"
  while IFS= read -r line; do
    type="${line:0:1}"
    rest=$(printf '%s' "$line" | awk '{ $1=$2=$3=$4=$5=""; sub(/^ +/,""); print }')
    name="$rest" target=""
    case "$rest" in
      *' -> '*) name="${rest%% -> *}"; target="${rest#* -> }" ;;
      *' link to '*) name="${rest%% link to *}"; target="${rest#* link to }" ;;
    esac
    case "$name" in
      "$2"|"$2"/*) ;;
      *) fail "archive $(basename "$1") contains paths outside $2/: $name" ;;
    esac
    case "/$name/" in
      */../*) fail "archive $(basename "$1") contains .. paths: $name" ;;
    esac
    case "$type" in
      -|d) ;;
      l|h)
        if [ "$2" = keys ]; then
          fail "archive $(basename "$1") contains a link in keys/ ($name); key material must be regular files only"
        fi
        case "$target" in
          ''|/*) fail "archive $(basename "$1") contains a link with absolute/empty target: $name -> $target" ;;
        esac
        if [ "$type" = h ]; then
          # Hard-link targets are archive-root-relative member names.
          resolved=$(normalize_rel "$target") || resolved=""
        else
          dir=$(dirname "$name")
          resolved=$(normalize_rel "$dir/$target") || resolved=""
        fi
        case "$resolved" in
          "$2"|"$2"/*) ;;
          *) fail "archive $(basename "$1") contains a link escaping $2/: $name -> $target" ;;
        esac
        ;;
      *) fail "archive $(basename "$1") contains a special file (type '$type'): $name" ;;
    esac
  done <<EOF
$verbose
EOF
}
[ -n "$KEYS_FILE" ] && check_archive "$KEYS_FILE" keys
[ -n "$DATA_FILE" ] && check_archive "$DATA_FILE" data

# Encrypted secrets need their key material available before anything moves.
# ARTEX_SECRET_KEY may live only in .env; check for a non-empty assignment
# without printing or sourcing its contents here.
secret_key_available() {
  [ -n "${ARTEX_SECRET_KEY:-}" ] && return 0
  [ -f "$ROOT/.env" ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?ARTEX_SECRET_KEY=[^[:space:]#]' "$ROOT/.env"
}
if grep -q 'enc:v1:' < <(gzip -dc "$DB_FILE"); then
  if [ -z "$KEYS_FILE" ] && ! secret_key_available; then
    fail "dump holds encrypted secrets (enc:v1:) but the set has no keys artifact and ARTEX_SECRET_KEY is unset (environment and .env checked); restoring would strand them"
  fi
fi

if [ "$FORMAT" = 2 ]; then HMAC_STATE="hmac-sha256 verified"; else HMAC_STATE="unsigned legacy manifest explicitly allowed"; fi
echo "backup set verified: created=$CREATED quiesced=${QUIESCED:-?} migration_version=${MIGRATION:-unknown} $HMAC_STATE"
echo "  db:   $(basename "$DB_FILE")"
[ -n "$KEYS_FILE" ] && echo "  keys: $(basename "$KEYS_FILE")"
[ -n "$DATA_FILE" ] && echo "  data: $(basename "$DATA_FILE")"
if [ "$VERIFY_ONLY" -eq 1 ]; then
  echo "verify-only: nothing changed"
  exit 0
fi

# --- Database preflight: everything checkable, before any modification ------
COMPOSE_CMD=() PGUSER_NAME="" PGDATABASE_NAME=""
if [ "$RESTORE_DB" -eq 1 ]; then
  [ -f "$FILTER_AWK" ] || fail "dump filter missing: $FILTER_AWK (restore.sh needs the full scripts/ directory); nothing was changed"
  if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
  fi
  PGUSER_NAME="${POSTGRES_USER:-artex}"
  PGDATABASE_NAME="${POSTGRES_DB:-artex}"
  if docker compose version >/dev/null 2>&1; then COMPOSE_CMD=(docker compose);
  elif command -v docker-compose >/dev/null 2>&1; then COMPOSE_CMD=(docker-compose);
  else fail "Compose v2 not found; nothing was changed"; fi
  # Emptiness = no user objects in ANY schema (tables, views, sequences,
  # functions, ...), not just tables in public. A database holding objects
  # elsewhere is not empty and must not receive a dump over them.
  objects=$("${COMPOSE_CMD[@]}" exec -T postgres psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -tAc \
    "SELECT /*artex-restore-emptiness*/ (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND c.relkind IN ('r','p','v','m','S','f')) + (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema'))" \
    2>/dev/null | tr -d '[:space:]' || true)
  case "$objects" in (*[!0-9]*|'') fail "cannot inspect target database (is postgres running, credentials/permissions ok?); nothing was changed" ;; esac
  if [ "$objects" -gt 0 ]; then
    fail "target database $PGDATABASE_NAME already holds $objects user objects; refusing to load over it. Restore into a new empty database and keep this one (nothing was changed)"
  fi
fi
# Target must be writable before staging/swapping anything.
if [ -e "$TARGET_DIR" ]; then
  [ -d "$TARGET_DIR" ] && [ -w "$TARGET_DIR" ] || fail "target dir is not a writable directory: $TARGET_DIR (nothing was changed)"
else
  parent=$(dirname "$TARGET_DIR")
  [ -d "$parent" ] && [ -w "$parent" ] || fail "target dir parent is not writable: $parent (nothing was changed)"
fi

# --- Restore files: stage, validate, then swap; never delete a valid install -
mkdir -p "$TARGET_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
STAGE=$(mktemp -d "$TARGET_DIR/.restore-stage-XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
chmod 700 "$STAGE"
# Never preserve archive owners or privileged permissions; controlled
# permissions are applied below.
[ -n "$KEYS_FILE" ] && tar --no-same-owner --no-same-permissions -xzf "$KEYS_FILE" -C "$STAGE"
[ -n "$DATA_FILE" ] && tar --no-same-owner --no-same-permissions -xzf "$DATA_FILE" -C "$STAGE"
if [ -d "$STAGE/keys" ]; then
  # Per-directory chmod (not batched): an archive directory restored
  # without owner execute (e.g. mode 0600) must be fixed before find
  # tries to descend into it, or traversal fails for a non-root owner.
  find "$STAGE/keys" -type d -exec chmod 700 {} \;
  find "$STAGE/keys" -type f -exec chmod 600 {} +
fi
if [ -d "$STAGE/data" ]; then
  # Controlled permissions: guarantee owner access (archive modes like
  # 0600 on directories would otherwise restore an unusable tree whose
  # links cannot even be read, and which cleanup cannot remove), without
  # widening group/world access beyond the umask-masked extraction.
  find "$STAGE/data" -type d -exec chmod u+rwx {} \;
  find "$STAGE/data" -type f -exec chmod u+rw {} +
  # Strip setuid/setgid bits anywhere in restored data.
  find "$STAGE/data" -perm /6000 -exec chmod a-s {} + 2>/dev/null || true
fi
# Refuse up front if either tree would need --force, so a half-restore
# (keys swapped, data refused) cannot happen.
for name in keys data; do
  if [ -d "$STAGE/$name" ] && [ -e "$TARGET_DIR/$name" ] && [ "$FORCE" -ne 1 ]; then
    fail "$TARGET_DIR/$name already exists; refusing to replace a live install without --force (nothing was changed)"
  fi
done

SWAPPED=()
declare -A ASIDE=()
rollback_files() {
  local name rc=0
  for name in "${SWAPPED[@]}"; do
    if [ -e "$TARGET_DIR/$name" ]; then
      mv "$TARGET_DIR/$name" "$TARGET_DIR/$name.failed-restore-$TS" || rc=1
    fi
    if [ -n "${ASIDE[$name]:-}" ] && [ -e "${ASIDE[$name]}" ]; then
      mv "${ASIDE[$name]}" "$TARGET_DIR/$name" || rc=1
    fi
  done
  return $rc
}
swap_in() { # $1=name (keys|data)
  [ -d "$STAGE/$1" ] || return 0
  ASIDE[$1]=""
  if [ -e "$TARGET_DIR/$1" ]; then
    mv "$TARGET_DIR/$1" "$TARGET_DIR/$1.pre-restore-$TS" || return 1
    ASIDE[$1]="$TARGET_DIR/$1.pre-restore-$TS"
    echo "previous $1 moved to $1.pre-restore-$TS"
  fi
  SWAPPED+=("$1")
  mv "$STAGE/$1" "$TARGET_DIR/$1" || return 1
  echo "restored $TARGET_DIR/$1"
}
if ! swap_in keys || ! swap_in data; then
  if rollback_files; then
    fail "file restore failed mid-swap; previous trees rolled back, database untouched"
  else
    fail "file restore failed mid-swap AND rollback was incomplete; inspect $TARGET_DIR (*.pre-restore-$TS / *.failed-restore-$TS) before starting ARTEX. Database untouched"
  fi
fi

# --- Restore the database -----------------------------------------------------
# Order contract: files swap first, database loads second, in one
# transaction. If the load fails it rolls back AND the file trees roll back
# to the pre-restore state (new trees kept aside as *.failed-restore-<ts>),
# so the install is never left with new files over the old database or
# vice versa. If the database load succeeds, no further step can fail the
# restore: file replacement already happened.
if [ "$RESTORE_DB" -eq 1 ]; then
  if ! gzip -dc "$DB_FILE" | filter_dump_stream | "${COMPOSE_CMD[@]}" exec -T postgres \
      psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -v ON_ERROR_STOP=1 --single-transaction -q; then
    if rollback_files; then
      fail "database load failed and was rolled back; file trees rolled back to the pre-restore state (new trees kept as *.failed-restore-$TS). Install unchanged"
    else
      fail "database load failed and was rolled back, but file rollback was incomplete; inspect $TARGET_DIR (*.pre-restore-$TS / *.failed-restore-$TS) before starting ARTEX"
    fi
  fi
  echo "database restored into $PGDATABASE_NAME"
else
  echo "database not loaded (pass --restore-db to load it); dump verified at $DB_FILE"
fi
echo "restore complete"
