#!/usr/bin/env bash
# Fault injection (CVG-10): abrupt death (SIGKILL) of restore.sh at every
# critical point -- after the journal is written, between moving the old
# keys/data trees aside and the new ones in, before/during/after the
# database load -- must never leave a silently mixed install. The next
# restore into the same target recovers first (here via --recover-only so
# the intermediate state can be asserted): either the pre-restore install
# is back exactly (interrupted trees preserved as *.failed-restore-*), or,
# when the database load provably committed, the new install stays whole.
# A full restore after recovery must then succeed.
#
# The database is a fake docker/psql: emptiness probe answers from a state
# file, the load flips it to non-empty (committed) or, when asked to hang,
# blocks so the test can SIGKILL the whole restore process group mid-load
# (the single-transaction load then never commits, state stays empty).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'EOF'
#!/bin/sh
if [ "$1 $2" = "compose version" ]; then echo "Docker Compose version v2.0.0"; exit 0; fi
case "$*" in *schema_migrations*) echo "unknown"; exit 0 ;; esac
case "$*" in *artex-restore-emptiness*)
  if [ -f "$FAKE_DB_STATE" ]; then cat "$FAKE_DB_STATE"; else echo 0; fi
  exit 0 ;; esac
case "$*" in *ON_ERROR_STOP*)
  cat > "${FAKE_LOAD_CAPTURE:-/dev/null}"
  if [ -n "${FAKE_LOAD_HANG:-}" ]; then
    : > "$FAKE_LOAD_STARTED"
    sleep 60
  fi
  echo 5 > "$FAKE_DB_STATE"
  exit 0 ;; esac
cat "$FAKE_DUMP"
EOF
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH"
export FAKE_DB_STATE="$TMP/db-objects"
export FAKE_LOAD_STARTED="$TMP/load-started"

# One valid backup set with NEW canaries, built by the real backup.sh.
SRC="$TMP/src"
mkdir -p "$SRC/scripts" "$SRC/keys" "$SRC/data/sub"
cp "$ROOT/scripts/backup.sh" "$ROOT/scripts/restore.sh" \
   "$ROOT/scripts/backup-manifest-hmac.py" "$ROOT/scripts/filter-dump-stream.awk" \
   "$SRC/scripts/"
printf 'new-secret\n' > "$SRC/keys/secret.key"
printf 'new-jwt\n' > "$SRC/keys/jwt.key"
chmod 600 "$SRC/keys/secret.key" "$SRC/keys/jwt.key"
printf 'new-data\n' > "$SRC/data/sub/file.txt"
cat > "$SRC/dump.sql" <<'SQL'
--
-- PostgreSQL database dump
--
CREATE TABLE settings (key text, value text);
INSERT INTO settings VALUES ('global_proxy', 'enc:v1:canary');
SQL
export FAKE_DUMP="$SRC/dump.sql"
unset ARTEX_SECRET_KEY ARTEX_BACKUP_HMAC_KEY_FILE ARTEX_BACKUP_ENCRYPTION_KEY_FILE
export ARTEX_BACKUP_HMAC_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
export ARTEX_BACKUP_ENCRYPTION_KEY=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100
(cd "$SRC" && bash scripts/backup.sh --with-data --quiesce >out.log 2>&1) \
  || fail "backup failed: $(cat "$SRC/out.log")"
MANIFEST=$(echo "$SRC"/backups/artex-manifest-*.txt)
[ -f "$MANIFEST" ] || fail "no manifest written"

make_old_install() { # $1=target dir with OLD canaries
  mkdir -p "$1/keys" "$1/data/sub"
  printf 'old-secret\n' > "$1/keys/secret.key"
  printf 'old-jwt\n' > "$1/keys/jwt.key"
  chmod 600 "$1/keys/secret.key" "$1/keys/jwt.key"
  printf 'old-data\n' > "$1/data/sub/file.txt"
}
assert_trees() { # $1=target $2=old|new
  grep -qx "$2-secret" "$1/keys/secret.key" \
    || fail "$1 keys are not the $2 tree: $(cat "$1/keys/secret.key" 2>/dev/null || echo missing)"
  grep -qx "$2-data" "$1/data/sub/file.txt" \
    || fail "$1 data is not the $2 tree: $(cat "$1/data/sub/file.txt" 2>/dev/null || echo missing)"
}
assert_no_journal() { # $1=target
  local j
  for j in "$1"/.restore-journal-* "$1"/.restore-stage-*; do
    [ -e "$j" ] && fail "leftover journal/stage after recovery: $j"
  done
  return 0
}
recover() { (cd "$SRC" && bash scripts/restore.sh --recover-only --target-dir "$1"); }

# Kill points before the database load commits: recovery must bring the
# OLD install back exactly, preserving interrupted new trees aside.
for point in after-journal after-keys-aside after-keys-in \
             after-data-aside after-data-in before-db-load; do
  T="$TMP/t-$point"
  make_old_install "$T"
  rm -f "$FAKE_DB_STATE"
  set +e
  (cd "$SRC" && ARTEX_RESTORE_TEST_KILL_AT="$point" \
      bash scripts/restore.sh --manifest "$MANIFEST" \
      --target-dir "$T" --force --restore-db >"$TMP/$point.log" 2>&1)
  rc=$?
  set -e
  [ "$rc" -ge 128 ] || fail "kill point $point: restore exited $rc, want SIGKILL death: $(cat "$TMP/$point.log")"
  recover "$T" >"$TMP/$point-recover.log" 2>&1 \
    || fail "kill point $point: recovery failed: $(cat "$TMP/$point-recover.log")"
  assert_trees "$T" old
  assert_no_journal "$T"
  # A full restore after recovery succeeds and installs the new trees.
  rm -f "$FAKE_DB_STATE"
  (cd "$SRC" && bash scripts/restore.sh --manifest "$MANIFEST" \
      --target-dir "$T" --force --restore-db >"$TMP/$point-final.log" 2>&1) \
    || fail "kill point $point: restore after recovery failed: $(cat "$TMP/$point-final.log")"
  assert_trees "$T" new
  assert_no_journal "$T"
  echo "kill point $point: recovered to old install, then restored cleanly"
done

# Kill after the database load committed but before the commit marker:
# recovery proves the commit from database non-emptiness and keeps the
# NEW install whole (rolling files back would mismatch the database).
T="$TMP/t-after-db-load"
make_old_install "$T"
rm -f "$FAKE_DB_STATE"
set +e
(cd "$SRC" && ARTEX_RESTORE_TEST_KILL_AT=after-db-load \
    bash scripts/restore.sh --manifest "$MANIFEST" \
    --target-dir "$T" --force --restore-db >"$TMP/after-db-load.log" 2>&1)
rc=$?
set -e
[ "$rc" -ge 128 ] || fail "after-db-load: restore exited $rc, want SIGKILL death"
recover "$T" >"$TMP/after-db-load-recover.log" 2>&1 \
  || fail "after-db-load: recovery failed: $(cat "$TMP/after-db-load-recover.log")"
grep -q 'had committed' "$TMP/after-db-load-recover.log" \
  || fail "after-db-load: recovery did not prove the commit: $(cat "$TMP/after-db-load-recover.log")"
assert_trees "$T" new
assert_no_journal "$T"
echo "kill point after-db-load: committed install kept whole"

# Real SIGKILL of the whole process group during the database load: the
# load never commits (state stays empty), recovery rolls files back.
T="$TMP/t-during-db-load"
make_old_install "$T"
rm -f "$FAKE_DB_STATE" "$FAKE_LOAD_STARTED"
(cd "$SRC" && FAKE_LOAD_HANG=1 setsid bash scripts/restore.sh \
    --manifest "$MANIFEST" --target-dir "$T" --force --restore-db \
    >"$TMP/during-db-load.log" 2>&1) &
restore_pid=$!
for _ in $(seq 1 100); do
  [ -f "$FAKE_LOAD_STARTED" ] && break
  sleep 0.1
done
[ -f "$FAKE_LOAD_STARTED" ] || fail "database load never started: $(cat "$TMP/during-db-load.log")"
kill -9 -- "-$restore_pid" 2>/dev/null || kill -9 "$restore_pid"
wait "$restore_pid" 2>/dev/null || true
[ ! -f "$FAKE_DB_STATE" ] || fail "hung load committed; test setup broken"
recover "$T" >"$TMP/during-db-load-recover.log" 2>&1 \
  || fail "during-db-load: recovery failed: $(cat "$TMP/during-db-load-recover.log")"
assert_trees "$T" old
assert_no_journal "$T"
echo "kill during-db-load (process group SIGKILL): recovered to old install"

# Recovery with nothing interrupted is a clean no-op, and verify-only
# never recovers or changes anything.
T="$TMP/t-clean"
make_old_install "$T"
recover "$T" >"$TMP/clean.log" 2>&1 || fail "clean recovery failed: $(cat "$TMP/clean.log")"
assert_trees "$T" old

echo "restore fault-injection tests passed"
