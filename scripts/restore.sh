#!/usr/bin/env bash
# Restore an ARTEX backup set produced by scripts/backup.sh.
#
# Usage:
#   scripts/restore.sh --db backups/artex-db-<ts>.sql.gz \
#                      --keys backups/artex-keys-<ts>.tar.gz \
#                      [--data backups/artex-data-<ts>.tar.gz] \
#                      [--target-dir DIR] [--sql-out FILE] [--force] \
#                      [--allow-nonempty-db]
#
# The ARTEX server must be stopped and, in the default mode, the target
# PostgreSQL database must be empty: the dump is piped to psql inside the
# postgres compose service with ON_ERROR_STOP, after keys/ (and data/, when
# given) are extracted into the target directory. A non-empty public schema
# is refused unless --allow-nonempty-db is given.
#
# --sql-out FILE is the rehearsal mode: the decompressed dump is written to
# FILE instead of being sent to PostgreSQL, so a restore can be proven into
# a disposable directory without touching a live stack.
#
# Existing keys/ or data/ in the target are refused unless --force is given,
# in which case exactly those two directories are replaced. Archives are
# validated before anything is extracted: every member must live under the
# expected top-level directory (keys/ or data/), and symlink/hardlink
# members are rejected, so a crafted archive cannot write outside the
# target. If the dump holds encrypted secrets (enc:v1:) but neither a keys
# archive nor ARTEX_SECRET_KEY is available, the restore fails up front
# instead of producing an installation that cannot decrypt them.
set -euo pipefail

DB_ARCHIVE=""
KEYS_ARCHIVE=""
DATA_ARCHIVE=""
TARGET_DIR=""
SQL_OUT=""
FORCE=0
ALLOW_NONEMPTY_DB=0
while [ $# -gt 0 ]; do
  case "$1" in
    --db) DB_ARCHIVE="${2:?}"; shift 2 ;;
    --keys) KEYS_ARCHIVE="${2:?}"; shift 2 ;;
    --data) DATA_ARCHIVE="${2:?}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:?}"; shift 2 ;;
    --sql-out) SQL_OUT="${2:?}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --allow-nonempty-db) ALLOW_NONEMPTY_DB=1; shift ;;
    -h|--help) sed -n '2,29p' "$0" | sed -E 's/^# ?//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$DB_ARCHIVE" ] || { echo "--db is required" >&2; exit 2; }

# Resolve caller-relative paths before changing directory.
abs() { case "$1" in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$PWD" "$1" ;; esac; }
DB_ARCHIVE=$(abs "$DB_ARCHIVE")
[ -z "$KEYS_ARCHIVE" ] || KEYS_ARCHIVE=$(abs "$KEYS_ARCHIVE")
[ -z "$DATA_ARCHIVE" ] || DATA_ARCHIVE=$(abs "$DATA_ARCHIVE")
[ -z "$SQL_OUT" ] || SQL_OUT=$(abs "$SQL_OUT")
SCRIPT_ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "$TARGET_DIR" ]; then TARGET_DIR="$SCRIPT_ROOT"; else TARGET_DIR=$(abs "$TARGET_DIR"); fi
case "$TARGET_DIR" in
  /|"") echo "refusing unsafe --target-dir: $TARGET_DIR" >&2; exit 2 ;;
esac

umask 077
for f in "$DB_ARCHIVE" "$KEYS_ARCHIVE" "$DATA_ARCHIVE"; do
  [ -z "$f" ] || [ -f "$f" ] || { echo "archive not found: $f" >&2; exit 1; }
done
gzip -t "$DB_ARCHIVE" || { echo "database archive is not valid gzip: $DB_ARCHIVE" >&2; exit 1; }

# A dump with sealed secrets is unrestorable without the secret key; fail
# before extracting or touching the database. Subshell without pipefail:
# grep -q exits on first match and gzip would otherwise die with SIGPIPE.
if (set +o pipefail; gzip -dc "$DB_ARCHIVE" | grep -q 'enc:v1:'); then
  if [ -z "$KEYS_ARCHIVE" ] && [ -z "${ARTEX_SECRET_KEY:-}" ]; then
    echo "restore refused: the dump contains encrypted secrets (enc:v1:) but no --keys archive was given and ARTEX_SECRET_KEY is not set" >&2
    exit 1
  fi
fi

# validate_archive ARCHIVE TOPDIR: members only under TOPDIR/, no links.
# Names come from tar -tzf (full line, so spaces survive); member types from
# the first column of tar -tvzf. A count mismatch (e.g. a newline inside a
# member name) refuses the archive rather than guessing.
validate_archive() {
  local archive="$1" top="$2" names verbose i name type
  names=$(tar -tzf "$archive") || { echo "archive is not a readable tar.gz: $archive" >&2; exit 1; }
  verbose=$(tar -tvzf "$archive") || { echo "archive is not a readable tar.gz: $archive" >&2; exit 1; }
  local -a name_lines verbose_lines
  mapfile -t name_lines <<< "$names"
  mapfile -t verbose_lines <<< "$verbose"
  if [ "${#name_lines[@]}" -ne "${#verbose_lines[@]}" ]; then
    echo "restore refused: cannot parse member list of $archive" >&2; exit 1
  fi
  for i in "${!name_lines[@]}"; do
    name=${name_lines[$i]}
    type=${verbose_lines[$i]:0:1}
    case "$type" in
      l|h) echo "restore refused: link member in $archive: $name" >&2; exit 1 ;;
      -|d) ;;
      *) echo "restore refused: unsupported member type in $archive: $name" >&2; exit 1 ;;
    esac
    case "$name" in
      "$top"|"$top"/) ;;
      "$top"/*)
        case "/$name/" in
          */../*) echo "restore refused: path traversal in $archive: $name" >&2; exit 1 ;;
        esac
        ;;
      *) echo "restore refused: member outside $top/ in $archive: $name" >&2; exit 1 ;;
    esac
  done
}
[ -z "$KEYS_ARCHIVE" ] || validate_archive "$KEYS_ARCHIVE" keys
[ -z "$DATA_ARCHIVE" ] || validate_archive "$DATA_ARCHIVE" data

# Refuse to clobber an existing installation unless explicitly forced.
for dir in keys data; do
  archive_var=KEYS_ARCHIVE; [ "$dir" = data ] && archive_var=DATA_ARCHIVE
  if [ -n "${!archive_var}" ] && [ -e "$TARGET_DIR/$dir" ] && [ "$FORCE" -ne 1 ]; then
    echo "restore refused: $TARGET_DIR/$dir already exists (use --force to replace it)" >&2
    exit 1
  fi
done
if [ -n "$SQL_OUT" ] && [ -e "$SQL_OUT" ] && [ "$FORCE" -ne 1 ]; then
  echo "restore refused: $SQL_OUT already exists (use --force to replace it)" >&2
  exit 1
fi

mkdir -p "$TARGET_DIR"
extract() { # ARCHIVE TOPDIR
  if [ "$FORCE" -eq 1 ]; then rm -rf "${TARGET_DIR:?}/$2"; fi
  tar -xzf "$1" -C "$TARGET_DIR" --no-same-owner
  echo "restored $TARGET_DIR/$2 from $1"
}
[ -z "$KEYS_ARCHIVE" ] || extract "$KEYS_ARCHIVE" keys
if [ -d "$TARGET_DIR/keys" ]; then
  chmod 700 "$TARGET_DIR/keys"
  find "$TARGET_DIR/keys" -type f -exec chmod 600 {} +
fi
[ -z "$DATA_ARCHIVE" ] || extract "$DATA_ARCHIVE" data

if [ -n "$SQL_OUT" ]; then
  mkdir -p "$(dirname "$SQL_OUT")"
  tmp_out="$SQL_OUT.tmp.$$"
  gzip -dc "$DB_ARCHIVE" > "$tmp_out"
  chmod 600 "$tmp_out"
  mv "$tmp_out" "$SQL_OUT"
  echo "wrote decompressed dump to $SQL_OUT (rehearsal mode; PostgreSQL untouched)"
  echo "restore complete (rehearsal)"
  exit 0
fi

# Live mode: pipe the dump into the postgres compose service.
cd "$SCRIPT_ROOT"
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
PGUSER_NAME="${POSTGRES_USER:-artex}"
PGDATABASE_NAME="${POSTGRES_DB:-artex}"
COMPOSE_CMD=()
if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  ver="$(docker-compose --version 2>/dev/null || true)"
  if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
    COMPOSE_CMD=(docker-compose)
  fi
fi
[ "${#COMPOSE_CMD[@]}" -gt 0 ] || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

if [ "$ALLOW_NONEMPTY_DB" -ne 1 ]; then
  tables=$("${COMPOSE_CMD[@]}" exec -T postgres \
    psql -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" -Atc \
    "SELECT count(*) FROM pg_tables WHERE schemaname='public'") \
    || { echo "cannot inspect target database (is the postgres service running?)" >&2; exit 1; }
  case "$tables" in
    ''|*[!0-9]*) echo "unexpected table count from target database: $tables" >&2; exit 1 ;;
  esac
  if [ "$tables" -ne 0 ]; then
    echo "restore refused: target database already holds $tables public table(s); restore into an empty database or pass --allow-nonempty-db" >&2
    exit 1
  fi
fi

gzip -dc "$DB_ARCHIVE" | "${COMPOSE_CMD[@]}" exec -T postgres \
  psql -v ON_ERROR_STOP=1 -U "$PGUSER_NAME" -d "$PGDATABASE_NAME" >/dev/null
echo "database restored from $DB_ARCHIVE"
echo "restore complete"
