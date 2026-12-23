#!/usr/bin/env bash
# backup.sh must archive keys/ with every dump (a dump without secret.key
# cannot restore encrypted secrets), encrypt every artifact at rest under
# the dedicated encryption key (no plaintext canary in the set), keep
# artifacts mode 0600, sign the format=3 manifest with the dedicated
# backup HMAC key, and fail when the dump holds encrypted secrets but no
# key is available or when either dedicated key is missing/invalid/the
# same. A fake docker in PATH serves pg_dump output; each case runs in a
# temp copy of the layout.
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
  cp "$ROOT/scripts/backup.sh" "$ROOT/scripts/backup-manifest-hmac.py" "$CASE/scripts/"
  printf '%s\n' "$2" > "$CASE/dump.sql"
  export FAKE_DUMP="$CASE/dump.sql"
  unset ARTEX_SECRET_KEY ARTEX_BACKUP_HMAC_KEY_FILE ARTEX_BACKUP_ENCRYPTION_KEY_FILE
  # Deterministic test-only dedicated key (32 bytes, hex). It is separate
  # from keys/secret.key and must never be written into the backup set.
  export ARTEX_BACKUP_HMAC_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
  export ARTEX_BACKUP_ENCRYPTION_KEY=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100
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
db=$(echo "$CASE"/backups/artex-db-*.sql.gz.enc)
keys=$(echo "$CASE"/backups/artex-keys-*.tar.gz.enc)
data=$(echo "$CASE"/backups/artex-data-*.tar.gz.enc)
[ -f "$db" ] && [ -f "$keys" ] && [ -f "$data" ] || fail "missing encrypted artifact in $CASE/backups"
ls "$CASE"/backups/*.sql.gz "$CASE"/backups/*.tar.gz >/dev/null 2>&1 \
  && fail "plaintext artifact published next to encrypted ones"
grep -rq 'secret-canary' "$CASE/backups" && fail "secret.key plaintext present in backup set"
grep -rq 'enc:v1:canary' "$CASE/backups" && fail "dump plaintext present in backup set"
decrypt() { python3 "$ROOT/scripts/backup-manifest-hmac.py" decrypt --in "$1" --out - --env-file "$CASE/.env"; }
grep -qx 'keys/secret.key' < <(decrypt "$keys" | tar -tzf -) || fail "keys archive lacks keys/secret.key"
grep -qx 'keys/jwt.key' < <(decrypt "$keys" | tar -tzf -) || fail "keys archive lacks keys/jwt.key"
grep -qx 'secret-canary' < <(decrypt "$keys" | tar -xzOf - keys/secret.key) || fail "secret.key content not archived"
for f in "$db" "$keys" "$data"; do
  [ "$(mode "$f")" = 600 ] || fail "$f mode $(mode "$f"), want 600"
done
[ "$(mode "$CASE/backups")" = 700 ] || fail "backups dir mode $(mode "$CASE/backups"), want 700"
manifest=$(echo "$CASE"/backups/artex-manifest-*.txt)
[ -f "$manifest" ] || fail "signed manifest missing"
grep -qx 'format=3' "$manifest" || fail "manifest is not format=3"
grep -qx 'encryption_alg=aes-256-ctr+hmac-sha256-etm' "$manifest" || fail "manifest lacks encryption_alg"
grep -qx 'hmac_alg=hmac-sha256' "$manifest" || fail "manifest lacks hmac_alg"
grep -Eq '^hmac_sha256=[0-9a-f]{64}$' "$manifest" || fail "manifest lacks a full HMAC-SHA256 signature"
[ "$(mode "$manifest")" = 600 ] || fail "manifest mode $(mode "$manifest"), want 600"
grep -rq "$ARTEX_BACKUP_HMAC_KEY" "$CASE/backups" "$CASE/out.log" \
  && fail "backup HMAC key value written into backup or log"
grep -rq "$ARTEX_BACKUP_ENCRYPTION_KEY" "$CASE/backups" "$CASE/out.log" \
  && fail "backup encryption key value written into backup or log"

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

# 5. No dedicated HMAC key: fail before producing a manifest that looks
#    complete. An invalid key fails the same way; neither falls back to the
#    archived keys/secret.key.
setup_case no-hmac-key "CREATE TABLE t (id int);"
mkdir -p "$CASE/keys"
printf 'secret-canary\n' > "$CASE/keys/secret.key"
if (cd "$CASE" && env -u ARTEX_BACKUP_HMAC_KEY bash scripts/backup.sh >out.log 2>&1); then
  fail "backup without a dedicated HMAC key reported success"
fi
grep -q 'ARTEX_BACKUP_HMAC_KEY' "$CASE/out.log" || fail "missing-HMAC failure does not name the key: $(cat "$CASE/out.log")"
[ ! -e "$CASE/backups" ] || fail "missing-HMAC backup created output before failing"
setup_case bad-hmac-key "CREATE TABLE t (id int);"
if (cd "$CASE" && ARTEX_BACKUP_HMAC_KEY=too-short bash scripts/backup.sh >out.log 2>&1); then
  fail "backup with an invalid HMAC key reported success"
fi
grep -q '32-byte' "$CASE/out.log" || fail "invalid-HMAC failure does not explain the key format"
[ ! -e "$CASE/backups" ] || fail "invalid-HMAC backup created output before failing"

# 6. The dedicated key may live in a separate 0600 key file instead of the
#    environment/.env; a group/world-readable key file is refused.
setup_case no-enc-key "CREATE TABLE t (id int);"
if (cd "$CASE" && env -u ARTEX_BACKUP_ENCRYPTION_KEY bash scripts/backup.sh >out.log 2>&1); then
  fail "backup without a dedicated encryption key reported success"
fi
grep -q 'ARTEX_BACKUP_ENCRYPTION_KEY' "$CASE/out.log" || fail "missing-encryption-key failure does not name the key: $(cat "$CASE/out.log")"
[ ! -e "$CASE/backups" ] || fail "missing-encryption-key backup created output before failing"
setup_case same-keys "CREATE TABLE t (id int);"
if (cd "$CASE" && ARTEX_BACKUP_ENCRYPTION_KEY="$ARTEX_BACKUP_HMAC_KEY" bash scripts/backup.sh >out.log 2>&1); then
  fail "backup with identical HMAC and encryption keys reported success"
fi
grep -q 'identical' "$CASE/out.log" || fail "identical-keys failure not explained"
[ ! -e "$CASE/backups" ] || fail "identical-keys backup created output before failing"
setup_case hmac-key-file "CREATE TABLE t (id int);"
printf '%s\n' "$ARTEX_BACKUP_HMAC_KEY" > "$CASE/backup-hmac.key"
chmod 600 "$CASE/backup-hmac.key"
(cd "$CASE" && env -u ARTEX_BACKUP_HMAC_KEY bash scripts/backup.sh \
    --hmac-key-file "$CASE/backup-hmac.key" >out.log 2>&1) \
  || fail "key-file backup failed: $(cat "$CASE/out.log")"
grep -Eq '^hmac_sha256=[0-9a-f]{64}$' "$CASE"/backups/artex-manifest-*.txt \
  || fail "key-file backup manifest is not signed"
setup_case loose-hmac-key-file "CREATE TABLE t (id int);"
printf '%s\n' "$ARTEX_BACKUP_HMAC_KEY" > "$CASE/backup-hmac.key"
chmod 644 "$CASE/backup-hmac.key"
if (cd "$CASE" && env -u ARTEX_BACKUP_HMAC_KEY bash scripts/backup.sh \
      --hmac-key-file "$CASE/backup-hmac.key" >out.log 2>&1); then
  fail "backup accepted a group/world-readable HMAC key file"
fi
grep -q 'group/world-accessible' "$CASE/out.log" || fail "loose key file not identified"

# 7. Keys archives rotate with --keep like dumps.
setup_case rotate "CREATE TABLE t (id int);"
mkdir -p "$CASE/keys" "$CASE/backups"
printf 'secret-canary\n' > "$CASE/keys/secret.key"
touch -d '2020-01-01' "$CASE/backups/artex-keys-20200101T000000Z.tar.gz.enc"
touch -d '2020-01-02' "$CASE/backups/artex-keys-20200102T000000Z.tar.gz.enc"
(cd "$CASE" && bash scripts/backup.sh --keep 1 >out.log 2>&1) || fail "rotate backup failed: $(cat "$CASE/out.log")"
count=$(ls "$CASE"/backups/artex-keys-*.tar.gz.enc | wc -l)
[ "$count" -eq 1 ] || fail "keys rotation kept $count archives, want 1"

echo "backup tests passed"
