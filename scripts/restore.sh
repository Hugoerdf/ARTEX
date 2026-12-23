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
#   --encryption-key-file FILE
#                     file holding the dedicated backup encryption key
#                     (mode 0600). Overrides ARTEX_BACKUP_ENCRYPTION_KEY[_FILE].
#   --allow-unsigned-legacy-manifest
#                     accept a pre-HMAC format=1 manifest. Explicit migration
#                     escape hatch only: unsigned hashes detect corruption,
#                     not tampering. Signed formats always require a valid HMAC.
#   --allow-plaintext-legacy-backup
#                     accept a pre-encryption plaintext set (format=1 or
#                     format=2). Explicit migration escape hatch only:
#                     current format=3 sets are encrypted at rest and a
#                     plaintext set is otherwise refused as a downgrade.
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
#   --recover-only    only recover an interrupted restore in the target
#                     (see journal below) and exit; no manifest needed.
#
# Interrupted-restore journal: before swapping any tree, restore writes
# <target>/.restore-journal-<ts> (fsynced) recording the pre-restore state.
# If the process dies abruptly (SIGKILL, crash, power loss) mid-swap or
# mid database load, the next restore into the same target recovers first:
# file trees roll back to the pre-restore state (new trees preserved as
# *.failed-restore-<ts>), unless the database load provably committed
# (target was empty at preflight and is non-empty now), in which case the
# new trees stay. A committed restore removes its journal. Recovery never
# guesses: if it cannot prove which side committed, it refuses and leaves
# the journal in place.
#
# Fail-closed rules, all checked before any change: the signed manifest
# (format=3 current, format=2 legacy plaintext) must carry a valid
# HMAC-SHA256 under the dedicated backup key from ARTEX_BACKUP_HMAC_KEY,
# ARTEX_BACKUP_HMAC_KEY_FILE, or the same assignments in .env (stored
# separately from the backup set; never the archived keys/secret.key),
# verified before any manifest line is trusted. Format=3 artifacts are
# encrypted at rest and are decrypted (authentication tag verified first)
# under the separate dedicated encryption key from
# ARTEX_BACKUP_ENCRYPTION_KEY[_FILE] or .env into a private temp dir;
# a wrong/missing encryption key or tampered ciphertext restores nothing.
# Plaintext legacy sets need --allow-plaintext-legacy-backup. Every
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

usage() { sed -n '2,82p' "$0" | sed -E 's/^# ?//'; }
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

# --- Interrupted-restore journal and recovery --------------------------------
# See the header. The journal is written (and fsynced) before any tree is
# swapped; recovery is idempotent and driven only by the journal plus the
# filesystem state, so a kill at any point converges to exactly one side:
# the pre-restore install, or the fully restored one.
JOURNAL_FILE="" TS="" STAGE=""
declare -A HAD_OLD=() NEW_TREE=()
COMPOSE_CMD=() PGUSER_NAME="" PGDATABASE_NAME="" DB_OBJECTS=""
fsync_path() {
  python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd); os.close(fd)' "$1" 2>/dev/null || true
}
# Test-only fault injection: inert unless ARTEX_RESTORE_TEST_KILL_AT names
# this exact point, in which case the process kills itself with SIGKILL,
# simulating abrupt death (no traps run). Used by
# scripts/test-restore-fault-injection.sh; never set in production.
test_kill_point() {
  if [ "${ARTEX_RESTORE_TEST_KILL_AT:-}" = "$1" ]; then
    echo "test kill point reached: $1" >&2
    kill -9 $$
  fi
}
journal_write() { # $1=phase (prepared|db-pending|committed)
  local tmp="$JOURNAL_FILE.tmp-$$"
  {
    echo "format=1"
    echo "ts=$TS"
    echo "phase=$1"
    echo "stage=$(basename "$STAGE")"
    echo "restore_db=$RESTORE_DB"
    echo "had_old_keys=${HAD_OLD[keys]:-0}"
    echo "had_old_data=${HAD_OLD[data]:-0}"
    echo "new_keys=${NEW_TREE[keys]:-0}"
    echo "new_data=${NEW_TREE[data]:-0}"
  } > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$JOURNAL_FILE"
  fsync_path "$JOURNAL_FILE"
  fsync_path "$TARGET_DIR"
}
# Count user objects in the target database (any schema). Sets DB_OBJECTS,
# COMPOSE_CMD, PGUSER_NAME, PGDATABASE_NAME; returns non-zero if the
# database cannot be inspected. Emptiness was proven at preflight, so
# during recovery non-empty proves the interrupted load committed.
db_objects_probe() {
  if [ -f "$ROOT/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$ROOT/.env"
    set +a
  fi
  PGUSER_NAME="${POSTGRES_USER:-artex}"
  PGDATABASE_NAME="${POSTGRES_DB:-artex}"
  if docker compose version >/dev/null 2>&1; then COMPOSE_CMD=(docker compose);
  elif command -v docker-compose >/dev/null 2>&1; then COMPOSE_CMD=(docker-compose);
  else return 1; fi
  DB_OBJECTS=$("${COMPOSE_CMD[@]}" exec -T postgres psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -tAc \
    "SELECT /*artex-restore-emptiness*/ (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND c.relkind IN ('r','p','v','m','S','f')) + (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema'))" \
    2>/dev/null | tr -d '[:space:]' || true)
  case "$DB_OBJECTS" in (*[!0-9]*|'') return 1 ;; esac
}
recover_journal() { # $1=journal file
  local journal="$1" k v ts="" phase="" stage="" restore_db="" name aside failed current
  local -A had_old=() new_tree=()
  while IFS='=' read -r k v; do
    case "$k" in
      format) [ "$v" = 1 ] || fail "unknown restore journal format in $journal; inspect $TARGET_DIR manually, journal left in place" ;;
      ts) ts="$v" ;;
      phase) phase="$v" ;;
      stage) stage="$v" ;;
      restore_db) restore_db="$v" ;;
      had_old_keys) had_old[keys]="$v" ;;
      had_old_data) had_old[data]="$v" ;;
      new_keys) new_tree[keys]="$v" ;;
      new_data) new_tree[data]="$v" ;;
      *) fail "unrecognized restore journal line '$k' in $journal; inspect $TARGET_DIR manually, journal left in place" ;;
    esac
  done < "$journal"
  case "$ts" in (*[!0-9TZ]*|'') fail "restore journal $journal has no valid ts; inspect manually, journal left in place" ;; esac
  case "$phase" in prepared|db-pending|committed) ;; *) fail "restore journal $journal has unknown phase '$phase'; inspect manually, journal left in place" ;; esac
  case "$stage" in .restore-stage-*) ;; *) fail "restore journal $journal has unsafe stage '$stage'; inspect manually, journal left in place" ;; esac
  case "$restore_db" in 0|1) ;; *) fail "restore journal $journal has invalid restore_db; inspect manually, journal left in place" ;; esac
  for name in keys data; do
    case "${had_old[$name]:-}" in 0|1) ;; *) fail "restore journal $journal lacks had_old_$name; inspect manually, journal left in place" ;; esac
    case "${new_tree[$name]:-}" in 0|1) ;; *) fail "restore journal $journal lacks new_$name; inspect manually, journal left in place" ;; esac
  done
  if [ "$phase" = committed ]; then
    rm -rf "${TARGET_DIR:?}/${stage:?}"
    rm -f "$journal"
    fsync_path "$TARGET_DIR"
    echo "recovered interrupted restore $ts: it had committed; new install kept"
    return 0
  fi
  if [ "$phase" = db-pending ] && [ "$restore_db" -eq 1 ]; then
    if ! db_objects_probe; then
      fail "interrupted restore $ts may have committed its database load, but the database cannot be inspected; refusing to guess. Journal left in place at $journal"
    fi
    if [ "$DB_OBJECTS" -gt 0 ]; then
      rm -rf "${TARGET_DIR:?}/${stage:?}"
      rm -f "$journal"
      fsync_path "$TARGET_DIR"
      echo "recovered interrupted restore $ts: database load had committed; new install kept"
      return 0
    fi
    echo "interrupted restore $ts: database load did not commit; rolling file trees back"
  fi
  for name in keys data; do
    [ "${new_tree[$name]}" -eq 1 ] || continue
    current="$TARGET_DIR/$name"
    aside="$TARGET_DIR/$name.pre-restore-$ts"
    failed="$TARGET_DIR/$name.failed-restore-$ts"
    [ -e "$failed" ] && failed="$failed-$$"
    if [ "${had_old[$name]}" -eq 1 ]; then
      if [ -e "$aside" ] || [ -L "$aside" ]; then
        if [ -e "$current" ] || [ -L "$current" ]; then
          mv "$current" "$failed" || fail "recovery of interrupted restore $ts could not move $current aside; journal left in place"
        fi
        mv "$aside" "$current" || fail "recovery of interrupted restore $ts could not restore $aside; journal left in place"
      elif [ ! -e "$current" ] && [ ! -L "$current" ]; then
        fail "recovery of interrupted restore $ts: both $current and $aside are missing; inspect manually, journal left in place"
      fi
      # Aside absent and current present: the swap never started (or
      # recovery already ran); current is the pre-restore tree.
    else
      if [ -e "$current" ] || [ -L "$current" ]; then
        mv "$current" "$failed" || fail "recovery of interrupted restore $ts could not move $current aside; journal left in place"
      fi
    fi
  done
  rm -rf "${TARGET_DIR:?}/${stage:?}"
  rm -f "$journal"
  fsync_path "$TARGET_DIR"
  echo "recovered interrupted restore $ts: pre-restore install restored, interrupted trees preserved as *.failed-restore-$ts"
}
recover_interrupted() {
  local journal
  [ -d "$TARGET_DIR" ] || return 0
  for journal in "$TARGET_DIR"/.restore-journal-*; do
    [ -e "$journal" ] || continue
    case "$journal" in *.tmp-*) continue ;; esac
    if [ ! -f "$journal" ] || [ -L "$journal" ]; then
      fail "restore journal $journal is not a regular file; inspect $TARGET_DIR manually"
    fi
    recover_journal "$journal"
  done
}

MANIFEST="" TARGET_DIR="$ROOT" VERIFY_ONLY=0 RESTORE_DB=0 FORCE=0 RECOVER_ONLY=0
HMAC_KEY_FILE="" ENC_KEY_FILE="" ALLOW_UNSIGNED_LEGACY=0 ALLOW_PLAINTEXT_LEGACY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST="${2:?}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:?}"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --hmac-key-file) HMAC_KEY_FILE="${2:?}"; shift 2 ;;
    --encryption-key-file) ENC_KEY_FILE="${2:?}"; shift 2 ;;
    --allow-unsigned-legacy-manifest) ALLOW_UNSIGNED_LEGACY=1; shift ;;
    --allow-plaintext-legacy-backup) ALLOW_PLAINTEXT_LEGACY=1; shift ;;
    --restore-db) RESTORE_DB=1; shift ;;
    --force) FORCE=1; shift ;;
    --recover-only) RECOVER_ONLY=1; shift ;;
    --force-db) fail "--force-db was removed: it never truly replaced a database. Restore into a new empty database (previous database preserved) and point ARTEX at it" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
case "$TARGET_DIR" in /*) ;; *) TARGET_DIR="$ROOT/$TARGET_DIR" ;; esac
# Recovery first: an interrupted restore into this target converges to a
# consistent install before anything else reads or changes it. Verify-only
# changes nothing, so it never recovers.
if [ "$RECOVER_ONLY" -eq 1 ]; then
  recover_interrupted
  echo "recovery check complete for $TARGET_DIR"
  exit 0
fi
[ "$VERIFY_ONLY" -eq 1 ] || recover_interrupted
[ -n "$MANIFEST" ] || { echo "--manifest is required" >&2; usage >&2; exit 2; }
[ -f "$MANIFEST" ] || fail "manifest not found: $MANIFEST"
case "$MANIFEST" in /*) ;; *) MANIFEST="$ROOT/$MANIFEST" ;; esac
SET_DIR=$(dirname "$MANIFEST")

# --- Verify the manifest signature before trusting any of its lines --------
HMAC_HELPER="$ROOT/scripts/backup-manifest-hmac.py"
[ -f "$HMAC_HELPER" ] || fail "backup manifest/encryption helper missing: $HMAC_HELPER (restore.sh needs the full scripts/ directory); nothing was changed"
command -v python3 >/dev/null 2>&1 || fail "python3 is required to verify/decrypt the backup set; nothing was changed"
HMAC_ARGS=(--env-file "$ROOT/.env")
[ -n "$HMAC_KEY_FILE" ] && HMAC_ARGS+=(--key-file "$HMAC_KEY_FILE")
[ "$ALLOW_UNSIGNED_LEGACY" -eq 1 ] && HMAC_ARGS+=(--allow-unsigned-legacy)
if ! python3 "$HMAC_HELPER" verify --manifest "$MANIFEST" "${HMAC_ARGS[@]}"; then
  fail "manifest HMAC verification failed; nothing was changed"
fi

# --- Parse and verify the manifest -------------------------------------------
FORMAT="" CREATED="" QUIESCED="" WITH_DATA="" MIGRATION=""
HMAC_ALG="" HMAC_SHA256="" ENCRYPTION_ALG=""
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
    encryption_alg=*)
      [ -z "$ENCRYPTION_ALG" ] || fail "duplicate encryption_alg line in manifest"
      ENCRYPTION_ALG="${line#encryption_alg=}" ;;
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
        artex-db-*.sql.gz|artex-db-*.sql.gz.enc)
          [ -z "$DB_FILE" ] || fail "duplicate database artifact in manifest"
          DB_FILE="$path" ;;
        artex-keys-*.tar.gz|artex-keys-*.tar.gz.enc)
          [ -z "$KEYS_FILE" ] || fail "duplicate keys artifact in manifest"
          KEYS_FILE="$path" ;;
        artex-data-*.tar.gz|artex-data-*.tar.gz.enc)
          [ -z "$DATA_FILE" ] || fail "duplicate data artifact in manifest"
          DATA_FILE="$path" ;;
        *) fail "unknown artifact in manifest: $name" ;;
      esac
      ;;
    ''|'#'*) ;;
    *) fail "unrecognized manifest line: $line" ;;
  esac
done < "$MANIFEST"

if [ "$FORMAT" = 3 ]; then
  [ "$HMAC_ALG" = "hmac-sha256" ] && [ "${#HMAC_SHA256}" -eq 64 ] \
    || fail "format=3 manifest lacks a complete HMAC signature"
  [ "$ENCRYPTION_ALG" = "aes-256-ctr+hmac-sha256-etm" ] \
    || fail "format=3 manifest lacks the expected encryption_alg"
  for f in "$DB_FILE" "$KEYS_FILE" "$DATA_FILE"; do
    [ -z "$f" ] && continue
    case "$f" in *.enc) ;; *) fail "format=3 manifest lists a plaintext artifact: $(basename "$f"); refusing a downgrade" ;; esac
  done
elif [ "$FORMAT" = 2 ]; then
  [ "$HMAC_ALG" = "hmac-sha256" ] && [ "${#HMAC_SHA256}" -eq 64 ] \
    || fail "format=2 manifest lacks a complete HMAC signature"
  [ -z "$ENCRYPTION_ALG" ] || fail "format=2 manifest must not declare encryption_alg"
  [ "$ALLOW_PLAINTEXT_LEGACY" -eq 1 ] \
    || fail "plaintext legacy backup set (format=2) refused: current sets are encrypted at rest; pass --allow-plaintext-legacy-backup only to migrate an old set"
  for f in "$DB_FILE" "$KEYS_FILE" "$DATA_FILE"; do
    [ -z "$f" ] && continue
    case "$f" in *.enc) fail "format=2 manifest lists an encrypted artifact: $(basename "$f")" ;; esac
  done
elif [ "$FORMAT" = 1 ] && [ "$ALLOW_UNSIGNED_LEGACY" -eq 1 ] \
    && [ -z "$HMAC_ALG" ] && [ -z "$HMAC_SHA256" ] && [ -z "$ENCRYPTION_ALG" ]; then
  [ "$ALLOW_PLAINTEXT_LEGACY" -eq 1 ] \
    || fail "plaintext legacy backup set (format=1) refused: pass --allow-plaintext-legacy-backup only to migrate an old set"
else
  fail "unsupported or unsigned manifest format: ${FORMAT:-missing}"
fi

# Format=3: decrypt into a private temp dir after the ciphertext hashes
# above matched. The helper verifies each authentication tag before
# producing plaintext; a wrong/missing encryption key or tampered
# ciphertext fails here, before anything in the target is touched.
DECRYPT_DIR=""
if [ "$FORMAT" = 3 ]; then
  ENC_ARGS=(--env-file "$ROOT/.env")
  [ -n "$ENC_KEY_FILE" ] && ENC_ARGS+=(--enc-key-file "$ENC_KEY_FILE")
  # The two dedicated keys must differ, exactly as at backup time.
  if ! python3 "$HMAC_HELPER" check-keys "${HMAC_ARGS[@]}" "${ENC_ARGS[@]:2}" >/dev/null; then
    fail "backup HMAC/encryption key check failed; nothing was changed"
  fi
  DECRYPT_DIR=$(mktemp -d)
  chmod 700 "$DECRYPT_DIR"
  trap 'rm -rf "$DECRYPT_DIR"' EXIT
  decrypt_one() { # $1=encrypted path; prints decrypted path
    local plain
    plain="$DECRYPT_DIR/$(basename "${1%.enc}")"
    python3 "$HMAC_HELPER" decrypt --in "$1" --out "$plain" "${ENC_ARGS[@]}" || return 1
    printf '%s' "$plain"
  }
  DB_FILE=$(decrypt_one "$DB_FILE") || fail "database artifact decryption failed; nothing was changed"
  if [ -n "$KEYS_FILE" ]; then
    KEYS_FILE=$(decrypt_one "$KEYS_FILE") || fail "keys artifact decryption failed; nothing was changed"
  fi
  if [ -n "$DATA_FILE" ]; then
    DATA_FILE=$(decrypt_one "$DATA_FILE") || fail "data artifact decryption failed; nothing was changed"
  fi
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

if [ "$FORMAT" = 3 ]; then HMAC_STATE="hmac-sha256 verified, artifacts decrypted (aes-256-ctr+hmac-sha256-etm)";
elif [ "$FORMAT" = 2 ]; then HMAC_STATE="hmac-sha256 verified, plaintext legacy set explicitly allowed";
else HMAC_STATE="unsigned plaintext legacy manifest explicitly allowed"; fi
echo "backup set verified: created=$CREATED quiesced=${QUIESCED:-?} migration_version=${MIGRATION:-unknown} $HMAC_STATE"
echo "  db:   $(basename "$DB_FILE")"
[ -n "$KEYS_FILE" ] && echo "  keys: $(basename "$KEYS_FILE")"
[ -n "$DATA_FILE" ] && echo "  data: $(basename "$DATA_FILE")"
if [ "$VERIFY_ONLY" -eq 1 ]; then
  echo "verify-only: nothing changed"
  exit 0
fi

# --- Database preflight: everything checkable, before any modification ------
if [ "$RESTORE_DB" -eq 1 ]; then
  [ -f "$FILTER_AWK" ] || fail "dump filter missing: $FILTER_AWK (restore.sh needs the full scripts/ directory); nothing was changed"
  # Emptiness = no user objects in ANY schema (tables, views, sequences,
  # functions, ...), not just tables in public. A database holding objects
  # elsewhere is not empty and must not receive a dump over them. Proven
  # emptiness here is also what lets interrupted-restore recovery tell a
  # committed load (non-empty) from a rolled-back one (still empty).
  db_objects_probe || fail "cannot inspect target database (is postgres running, credentials/permissions ok?); nothing was changed"
  if [ "$DB_OBJECTS" -gt 0 ]; then
    fail "target database $PGDATABASE_NAME already holds $DB_OBJECTS user objects; refusing to load over it. Restore into a new empty database and keep this one (nothing was changed)"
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
trap 'rm -rf "$STAGE"; [ -n "$DECRYPT_DIR" ] && rm -rf "$DECRYPT_DIR"' EXIT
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

# Journal the pre-restore state before swapping anything, so abrupt death
# from here on is recoverable by the next restore into this target.
for name in keys data; do
  if [ -d "$STAGE/$name" ]; then NEW_TREE[$name]=1; else NEW_TREE[$name]=0; fi
  if [ -e "$TARGET_DIR/$name" ] || [ -L "$TARGET_DIR/$name" ]; then HAD_OLD[$name]=1; else HAD_OLD[$name]=0; fi
done
JOURNAL_FILE="$TARGET_DIR/.restore-journal-$TS"
journal_write prepared
test_kill_point after-journal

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
    test_kill_point "after-$1-aside"
  fi
  SWAPPED+=("$1")
  mv "$STAGE/$1" "$TARGET_DIR/$1" || return 1
  echo "restored $TARGET_DIR/$1"
  test_kill_point "after-$1-in"
}
if ! swap_in keys || ! swap_in data; then
  if rollback_files; then
    rm -f "$JOURNAL_FILE"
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
  # From here, abrupt death leaves phase=db-pending; recovery proves from
  # database emptiness whether this load committed before deciding which
  # file trees belong with it.
  journal_write db-pending
  test_kill_point before-db-load
  if ! gzip -dc "$DB_FILE" | filter_dump_stream | "${COMPOSE_CMD[@]}" exec -T postgres \
      psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -v ON_ERROR_STOP=1 --single-transaction -q; then
    if rollback_files; then
      rm -f "$JOURNAL_FILE"
      fail "database load failed and was rolled back; file trees rolled back to the pre-restore state (new trees kept as *.failed-restore-$TS). Install unchanged"
    else
      fail "database load failed and was rolled back, but file rollback was incomplete; journal left at $JOURNAL_FILE, inspect $TARGET_DIR (*.pre-restore-$TS / *.failed-restore-$TS) before starting ARTEX"
    fi
  fi
  test_kill_point after-db-load
  echo "database restored into $PGDATABASE_NAME"
else
  echo "database not loaded (pass --restore-db to load it); dump verified at $DB_FILE"
fi
journal_write committed
rm -f "$JOURNAL_FILE"
fsync_path "$TARGET_DIR"
echo "restore complete"
