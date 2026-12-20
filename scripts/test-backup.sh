#!/usr/bin/env bash
# backup.sh must archive keys/ with every dump (a dump without secret.key
# cannot restore encrypted secrets), keep artifacts mode 0600, and fail when
# the dump holds encrypted secrets but no key is available. A fake docker in
# PATH serves pg_dump output; each case runs in a temp copy of the layout.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# Fake docker: compose version succeeds; pg_dump prints $FAKE_DUMP.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'EOF'
#!/bin/sh
if [ "$1 $2" = "compose version" ]; then echo "Docker Compose version v2.0.0"; exit 0; fi
cat "$FAKE_DUMP"
EOF
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH"

setup_case() { # $1=name $2=dump-content; leaves $CASE at the fake repo root
  CASE="$TMP/$1"
  mkdir -p "$CASE/scripts"
  cp "$ROOT/scripts/backup.sh" "$CASE/scripts/backup.sh"
  printf '%s\n' "$2" > "$CASE/dump.sql"
  export FAKE_DUMP="$CASE/dump.sql"
  unset ARTEX_SECRET_KEY
}

# 1. Encrypted dump with keys/: keys archived in db-only and --with-data
#    modes, contents and 0600 permissions proven.
setup_case with-keys "INSERT INTO settings VALUES ('enc:v1:canary');"
mkdir -p "$CASE/keys" "$CASE/data"
printf 'secret-canary\n' > "$CASE/keys/secret.key"
printf 'jwt-canary\n' > "$CASE/keys/jwt.key"
chmod 600 "$CASE/keys/secret.key" "$CASE/keys/jwt.key"
printf 'artifact\n' > "$CASE/data/file.txt"
(cd "$CASE" && bash scripts/backup.sh --with-data >out.log 2>&1) || fail "with-keys backup failed: $(cat "$CASE/out.log")"
db=$(echo "$CASE"/backups/artex-db-*.sql.gz)
keys=$(echo "$CASE"/backups/artex-keys-*.tar.gz)
data=$(echo "$CASE"/backups/artex-data-*.tar.gz)
[ -f "$db" ] && [ -f "$keys" ] && [ -f "$data" ] || fail "missing artifact in $CASE/backups"
grep -qx 'keys/secret.key' < <(tar -tzf "$keys") || fail "keys archive lacks keys/secret.key"
grep -qx 'keys/jwt.key' < <(tar -tzf "$keys") || fail "keys archive lacks keys/jwt.key"
grep -qx 'secret-canary' < <(tar -xzOf "$keys" keys/secret.key) || fail "secret.key content not archived"
for f in "$db" "$keys" "$data"; do
  [ "$(mode "$f")" = 600 ] || fail "$f mode $(mode "$f"), want 600"
done
[ "$(mode "$CASE/backups")" = 700 ] || fail "backups dir mode $(mode "$CASE/backups"), want 700"

# 2. Encrypted dump, no key anywhere: clear failure, no success message.
setup_case no-key "INSERT INTO settings VALUES ('enc:v1:canary');"
if (cd "$CASE" && bash scripts/backup.sh >out.log 2>&1); then
  fail "encrypted dump without key reported success"
fi
grep -q 'keys/secret.key' "$CASE/out.log" || fail "failure does not name the missing key: $(cat "$CASE/out.log")"
grep -q 'backup complete' "$CASE/out.log" && fail "incomplete backup claimed complete"

# 3. Plain dump, no keys/: succeeds with a warning (fresh install).
setup_case plain "CREATE TABLE t (id int);"
(cd "$CASE" && bash scripts/backup.sh >out.log 2>&1) || fail "plain backup failed: $(cat "$CASE/out.log")"
grep -q 'warning: no keys/' "$CASE/out.log" || fail "plain backup gave no keys warning"

# 4. Encrypted dump with ARTEX_SECRET_KEY and no key file: succeeds, warns
#    the env value must be backed up separately, never archives the value.
setup_case env-key "INSERT INTO settings VALUES ('enc:v1:canary');"
(cd "$CASE" && ARTEX_SECRET_KEY=env-canary bash scripts/backup.sh >out.log 2>&1) \
  || fail "env-key backup failed: $(cat "$CASE/out.log")"
grep -q 'ARTEX_SECRET_KEY' "$CASE/out.log" || fail "env-key backup gave no warning"
grep -rq 'env-canary' "$CASE/backups" && fail "ARTEX_SECRET_KEY value written into backup"

# 5. Keys archives rotate with --keep like dumps.
setup_case rotate "CREATE TABLE t (id int);"
mkdir -p "$CASE/keys" "$CASE/backups"
printf 'secret-canary\n' > "$CASE/keys/secret.key"
touch -d '2020-01-01' "$CASE/backups/artex-keys-20200101T000000Z.tar.gz"
touch -d '2020-01-02' "$CASE/backups/artex-keys-20200102T000000Z.tar.gz"
(cd "$CASE" && bash scripts/backup.sh --keep 1 >out.log 2>&1) || fail "rotate backup failed: $(cat "$CASE/out.log")"
count=$(ls "$CASE"/backups/artex-keys-*.tar.gz | wc -l)
[ "$count" -eq 1 ] || fail "keys rotation kept $count archives, want 1"

echo "backup tests passed"
