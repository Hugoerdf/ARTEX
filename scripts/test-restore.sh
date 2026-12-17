#!/usr/bin/env bash
# restore.sh must verify a backup set against its manifest and fail closed:
# tampered, missing, loose-permission or corrupt artifacts restore nothing,
# an existing install is never replaced without --force (and then only moved
# aside), and a valid set restores keys/data with private permissions.
# Sets are produced by the real backup.sh against a fake docker pg_dump.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'EOF'
#!/bin/sh
if [ "$1 $2" = "compose version" ]; then echo "Docker Compose version v2.0.0"; exit 0; fi
# psql migration-version probe: answer like an empty schema_migrations.
case "$*" in *schema_migrations*) echo "unknown"; exit 0 ;; esac
# restore.sh target probe: answer like an empty database.
case "$*" in *pg_tables*) echo "0"; exit 0 ;; esac
# restore.sh database load: capture the exact stream psql would receive.
case "$*" in *ON_ERROR_STOP*) cat > "${FAKE_LOAD_CAPTURE:-/dev/null}"; exit 0 ;; esac
cat "$FAKE_DUMP"
EOF
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH"

# Build one valid set: encrypted dump + keys + data, quiesced capture.
SRC="$TMP/src"
mkdir -p "$SRC/scripts" "$SRC/keys" "$SRC/data/sub"
cp "$ROOT/scripts/backup.sh" "$ROOT/scripts/restore.sh" "$SRC/scripts/"
printf 'secret-canary\n' > "$SRC/keys/secret.key"
printf 'jwt-canary\n' > "$SRC/keys/jwt.key"
chmod 600 "$SRC/keys/secret.key" "$SRC/keys/jwt.key"
printf 'artifact-bytes\n' > "$SRC/data/sub/file.txt"
cat > "$SRC/dump.sql" <<'SQL'
--
-- PostgreSQL database dump
--
CREATE TABLE settings (key text, value text);
INSERT INTO settings VALUES ('global_proxy', 'enc:v1:canary');
SQL
export FAKE_DUMP="$SRC/dump.sql"
unset ARTEX_SECRET_KEY
(cd "$SRC" && bash scripts/backup.sh --with-data --quiesce >out.log 2>&1) \
  || fail "backup failed: $(cat "$SRC/out.log")"
MANIFEST=$(echo "$SRC"/backups/artex-manifest-*.txt)
[ -f "$MANIFEST" ] || fail "no manifest written"
grep -q '^format=1$' "$MANIFEST" || fail "manifest lacks format=1"
grep -q '^quiesced=1$' "$MANIFEST" || fail "manifest does not record quiescence"
grep -q '^migration_version=unknown$' "$MANIFEST" || fail "manifest migration version not recorded honestly"
[ "$(grep -c '^artifact=' "$MANIFEST")" -eq 3 ] || fail "manifest should list 3 artifacts"
[ "$(mode "$MANIFEST")" = 600 ] || fail "manifest mode $(mode "$MANIFEST"), want 600"

restore() { (cd "$SRC" && bash scripts/restore.sh --manifest "$MANIFEST" "$@"); }

# 1. Verify-only passes and changes nothing.
restore --verify-only --target-dir "$TMP/t1" >"$TMP/v.log" 2>&1 \
  || fail "verify-only failed: $(cat "$TMP/v.log")"
[ ! -e "$TMP/t1" ] || fail "verify-only created the target dir"

# 2. Valid set restores keys/data, private modes, exact bytes.
restore --target-dir "$TMP/t2" >"$TMP/r.log" 2>&1 || fail "restore failed: $(cat "$TMP/r.log")"
grep -qx 'secret-canary' "$TMP/t2/keys/secret.key" || fail "secret.key not restored"
grep -qx 'artifact-bytes' "$TMP/t2/data/sub/file.txt" || fail "data file not restored"
[ "$(mode "$TMP/t2/keys")" = 700 ] || fail "keys dir mode $(mode "$TMP/t2/keys"), want 700"
[ "$(mode "$TMP/t2/keys/secret.key")" = 600 ] || fail "secret.key mode wrong after restore"

# 3. Existing install refused without --force; with --force the old tree is
#    moved aside, not deleted, and a repeat restore is predictable.
if restore --target-dir "$TMP/t2" >"$TMP/r2.log" 2>&1; then
  fail "restore over existing install reported success without --force"
fi
grep -q 'already exists' "$TMP/r2.log" || fail "refusal does not explain itself"
printf 'live-key\n' > "$TMP/t2/keys/secret.key"
restore --target-dir "$TMP/t2" --force >"$TMP/r3.log" 2>&1 || fail "forced restore failed: $(cat "$TMP/r3.log")"
grep -qx 'secret-canary' "$TMP/t2/keys/secret.key" || fail "forced restore did not install backup key"
moved=$(echo "$TMP"/t2/keys.pre-restore-*/secret.key)
grep -qx 'live-key' "$moved" || fail "previous install was not preserved aside"

# 4. Tampered artifact: checksum mismatch, nothing restored.
cp -r "$SRC/backups" "$TMP/tampered"
chmod 700 "$TMP/tampered"
db=$(echo "$TMP"/tampered/artex-db-*.sql.gz)
printf 'x' >> "$db"
if (cd "$SRC" && bash scripts/restore.sh --manifest "$TMP"/tampered/artex-manifest-*.txt \
      --target-dir "$TMP/t4" >"$TMP/t4.log" 2>&1); then
  fail "tampered backup restored"
fi
grep -qi 'mismatch\|size' "$TMP/t4.log" || fail "tamper not identified: $(cat "$TMP/t4.log")"
[ ! -e "$TMP/t4/keys" ] || fail "tampered set partially restored"

# 5. Missing artifact listed in the manifest: incomplete set refused.
cp -r "$SRC/backups" "$TMP/missing"
chmod 700 "$TMP/missing"
rm "$TMP"/missing/artex-data-*.tar.gz
if (cd "$SRC" && bash scripts/restore.sh --manifest "$TMP"/missing/artex-manifest-*.txt \
      --target-dir "$TMP/t5" >"$TMP/t5.log" 2>&1); then
  fail "incomplete backup restored"
fi
grep -q 'missing' "$TMP/t5.log" || fail "missing artifact not identified"

# 6. Loose permissions on an artifact: identified and refused.
cp -r "$SRC/backups" "$TMP/loose"
chmod 700 "$TMP/loose"
chmod 644 "$TMP"/loose/artex-keys-*.tar.gz
if (cd "$SRC" && bash scripts/restore.sh --manifest "$TMP"/loose/artex-manifest-*.txt \
      --target-dir "$TMP/t6" >"$TMP/t6.log" 2>&1); then
  fail "loose-permission backup restored"
fi
grep -q 'group/world' "$TMP/t6.log" || fail "loose permissions not identified"

# 7. Corrupt dump (valid gzip, no pg_dump header) with a manifest that
#    honestly hashes it: still refused before any change.
mkdir -p "$TMP/corrupt"
chmod 700 "$TMP/corrupt"
printf 'not a dump at all\n' | gzip > "$TMP/corrupt/artex-db-20200101T000000Z.sql.gz"
cp "$SRC"/backups/artex-keys-*.tar.gz "$TMP/corrupt/"
chmod 600 "$TMP/corrupt"/*
{
  echo "format=1"; echo "created_at=20200101T000000Z"; echo "quiesced=0"
  echo "with_data=0"; echo "migration_version=unknown"
  for f in "$TMP/corrupt"/artex-db-* "$TMP/corrupt"/artex-keys-*; do
    echo "artifact=$(basename "$f") sha256=$(sha256sum "$f" | cut -d' ' -f1) size=$(wc -c < "$f" | tr -d ' ')"
  done
} > "$TMP/corrupt/artex-manifest-20200101T000000Z.txt"
chmod 600 "$TMP/corrupt/artex-manifest-20200101T000000Z.txt"
if (cd "$SRC" && bash scripts/restore.sh \
      --manifest "$TMP/corrupt/artex-manifest-20200101T000000Z.txt" \
      --target-dir "$TMP/t7" >"$TMP/t7.log" 2>&1); then
  fail "corrupt dump restored"
fi
grep -q 'pg_dump header' "$TMP/t7.log" || fail "corrupt dump not identified: $(cat "$TMP/t7.log")"
[ ! -e "$TMP/t7/keys" ] || fail "corrupt set partially restored"

# 8. Encrypted dump with no keys artifact and no env key: fail-closed.
mkdir -p "$TMP/nokey"
chmod 700 "$TMP/nokey"
cp "$SRC"/backups/artex-db-*.sql.gz "$TMP/nokey/"
chmod 600 "$TMP/nokey"/*
{
  echo "format=1"; echo "created_at=20200101T000000Z"; echo "quiesced=0"
  echo "with_data=0"; echo "migration_version=unknown"
  for f in "$TMP/nokey"/artex-db-*; do
    echo "artifact=$(basename "$f") sha256=$(sha256sum "$f" | cut -d' ' -f1) size=$(wc -c < "$f" | tr -d ' ')"
  done
} > "$TMP/nokey/artex-manifest-20200101T000000Z.txt"
chmod 600 "$TMP/nokey/artex-manifest-20200101T000000Z.txt"
if (cd "$SRC" && env -u ARTEX_SECRET_KEY bash scripts/restore.sh \
      --manifest "$TMP/nokey/artex-manifest-20200101T000000Z.txt" \
      --target-dir "$TMP/t8" >"$TMP/t8.log" 2>&1); then
  fail "encrypted dump without key material restored"
fi
grep -q 'encrypted secrets' "$TMP/t8.log" || fail "missing key material not identified"

# 9. Dump from a newer pg_dump than the server: header SET
#    transaction_timeout and \restrict/\unrestrict are filtered from the
#    load stream only. The artifact stays byte-identical (manifest
#    checksums keep meaning), while an unknown SET and data lines that
#    merely mention transaction_timeout reach psql untouched -- unknown
#    parameters must still fail under ON_ERROR_STOP, never be masked.
SRC2="$TMP/src2"
mkdir -p "$SRC2/scripts" "$SRC2/keys"
cp "$ROOT/scripts/backup.sh" "$ROOT/scripts/restore.sh" "$SRC2/scripts/"
printf 'secret-canary\n' > "$SRC2/keys/secret.key"
printf 'jwt-canary\n' > "$SRC2/keys/jwt.key"
chmod 600 "$SRC2/keys/secret.key" "$SRC2/keys/jwt.key"
cat > "$SRC2/dump.sql" <<'SQL'
--
-- PostgreSQL database dump
--
\restrict abc123
SET statement_timeout = 0;
SET transaction_timeout = 0;
SET totally_unknown_param = 1;
SELECT pg_catalog.set_config('search_path', '', false);
CREATE TABLE settings (key text, value text);
INSERT INTO settings VALUES ('note', 'SET transaction_timeout = 0;');
INSERT INTO settings VALUES ('global_proxy', 'enc:v1:canary');
COPY settings (key, value) FROM stdin;
\unrestrict not-a-meta-command
\.
\unrestrict abc123
SQL
export FAKE_DUMP="$SRC2/dump.sql"
(cd "$SRC2" && bash scripts/backup.sh >out.log 2>&1) \
  || fail "backup of newer-pg_dump set failed: $(cat "$SRC2/out.log")"
MANIFEST2=$(echo "$SRC2"/backups/artex-manifest-*.txt)
DB2=$(echo "$SRC2"/backups/artex-db-*.sql.gz)
sha_before=$(sha256sum "$DB2" | cut -d' ' -f1)
export FAKE_LOAD_CAPTURE="$TMP/load.sql"
(cd "$SRC2" && bash scripts/restore.sh --manifest "$MANIFEST2" \
    --target-dir "$TMP/t9" --restore-db >"$TMP/t9.log" 2>&1) \
  || fail "restore-db of newer-pg_dump set failed: $(cat "$TMP/t9.log")"
[ -f "$FAKE_LOAD_CAPTURE" ] || fail "database load stream was not captured"
if grep -q '^SET transaction_timeout' "$FAKE_LOAD_CAPTURE"; then
  fail "SET transaction_timeout reached psql; older server would reject the load"
fi
if grep -q '^\\restrict' "$FAKE_LOAD_CAPTURE"; then
  fail "\\restrict reached psql"
fi
if grep -qx '\\unrestrict abc123' "$FAKE_LOAD_CAPTURE"; then
  fail "trailing \\unrestrict reached psql"
fi
grep -qx 'SET totally_unknown_param = 1;' "$FAKE_LOAD_CAPTURE" \
  || fail "unknown SET was masked by the filter; it must still fail loudly"
grep -qF "INSERT INTO settings VALUES ('note', 'SET transaction_timeout = 0;');" "$FAKE_LOAD_CAPTURE" \
  || fail "data line mentioning transaction_timeout was eaten by the filter"
grep -qx '\\unrestrict not-a-meta-command' "$FAKE_LOAD_CAPTURE" \
  || fail "COPY data row was eaten by the filter"
[ "$(sha256sum "$DB2" | cut -d' ' -f1)" = "$sha_before" ] \
  || fail "restore modified the dump artifact; manifest checksum would break"
gzip -dc "$DB2" | grep -q '^SET transaction_timeout' \
  || fail "artifact lost its original header lines"

echo "restore tests passed"
