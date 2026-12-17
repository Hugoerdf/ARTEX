#!/usr/bin/env bash
# Disposable end-to-end backup/restore proof (delivery F).
#
# Builds a throwaway installation (keys/ + data/ + a database dump holding
# real enc:v1: AES-256-GCM ciphertexts in ARTEX's exact format and AADs),
# backs it up with the real scripts/backup.sh --with-data, destroys the
# source installation, restores into a fresh directory with the real
# scripts/restore.sh, and then verifies:
#   - keys/ and data/ come back byte-identical (SHA-256) with safe modes;
#   - the restored dump loads into a relational database, every foreign
#     key resolves (no orphan rows) and row counts/joins match the source;
#   - every artifact path referenced by the database exists in restored
#     data/, and restored data/ holds no file the database does not
#     reference (no orphan files);
#   - sealed secrets decrypt with the restored keys/secret.key, and fail
#     with a wrong key, a wrong AAD, or a tampered ciphertext;
#   - orphan rows, orphan/missing files, unsafe archives and clobbering an
#     existing restore are all detected/refused (negative controls).
#
# The pg_dump/psql transport is faked (a fake docker serves the dump, and
# the dump is restored into SQLite), because this proof must run without
# Docker or PostgreSQL; the backup/restore scripts, archives, crypto
# format and relational checks are the real ones. Real Docker/PostgreSQL
# restore remains delivery G. Needs: bash, tar, gzip, python3, openssl,
# and Go (for the enc:v1: seal/open helper; $GO_BIN overrides discovery).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

GO_BIN="${GO_BIN:-$(command -v go || true)}"
[ -n "$GO_BIN" ] || GO_BIN="$HOME/workspace/tools/go/bin/go"
[ -x "$GO_BIN" ] || fail "Go not found (set GO_BIN); needed for the enc:v1: helper"
command -v python3 >/dev/null 2>&1 || fail "python3 not found"
command -v openssl >/dev/null 2>&1 || fail "openssl not found"

# --- enc:v1: helper: ARTEX format, base64(nonce||AES-256-GCM) with AAD. ---
mkdir -p "$TMP/helper"
cat > "$TMP/helper/main.go" <<'EOF'
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func key(path string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	s := strings.TrimSpace(string(raw))
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k
	}
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k
	}
	panic("key must be 32 bytes, base64 or hex")
}

func main() {
	// seal KEYFILE AAD PLAINTEXT | open KEYFILE AAD enc:v1:...
	mode, keyFile, aad, value := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	block, err := aes.NewCipher(key(keyFile))
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	switch mode {
	case "seal":
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			panic(err)
		}
		fmt.Print("enc:v1:" + base64.StdEncoding.EncodeToString(
			gcm.Seal(nonce, nonce, []byte(value), []byte(aad))))
	case "open":
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil || len(raw) < gcm.NonceSize() {
			fmt.Fprintln(os.Stderr, "malformed ciphertext")
			os.Exit(1)
		}
		plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(aad))
		if err != nil {
			fmt.Fprintln(os.Stderr, "authentication failed")
			os.Exit(1)
		}
		fmt.Print(string(plain))
	default:
		panic("unknown mode " + mode)
	}
}
EOF
(cd "$TMP/helper" && "$GO_BIN" build -o "$TMP/enc-helper" main.go)
seal() { "$TMP/enc-helper" seal "$@"; }
open_secret() { "$TMP/enc-helper" open "$@"; }

# --- Relational checker: restore SQL into SQLite, verify FKs/counts. ---
cat > "$TMP/check_db.py" <<'EOF'
import sqlite3, sys

mode, db_path = sys.argv[1], sys.argv[2]
con = sqlite3.connect(db_path)
if mode == "restore":
    with open(sys.argv[3], encoding="utf-8") as fh:
        con.executescript(fh.read())
    con.commit()
elif mode == "orphan":
    con.execute("PRAGMA foreign_keys=OFF")
    con.execute("INSERT INTO artifacts VALUES (99, 999, 'data/ghost.txt')")
    con.commit()
    sys.exit(0)
elif mode == "query":
    print(con.execute(sys.argv[3]).fetchone()[0])
    sys.exit(0)
elif mode != "check":
    sys.exit("unknown mode " + mode)

orphans = con.execute("PRAGMA foreign_key_check").fetchall()
if orphans:
    sys.exit(f"orphan rows (foreign_key_check): {orphans}")
counts = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
          for t in ("companies", "explorations", "exploration_nodes",
                    "assets", "llm_profiles", "artifacts")}
want = {"companies": 1, "explorations": 1, "exploration_nodes": 2,
        "assets": 1, "llm_profiles": 1, "artifacts": 3}
if counts != want:
    sys.exit(f"row counts {counts}, want {want}")
joined = con.execute(
    "SELECT count(*) FROM artifacts a JOIN explorations e"
    " ON e.id = a.exploration_id JOIN companies c ON c.id = e.company_id"
).fetchone()[0]
if joined != 3:
    sys.exit(f"artifact->exploration->company join = {joined}, want 3")
print("database check ok:", counts)
EOF

# --- Source installation. ---
SRC="$TMP/source"
mkdir -p "$SRC/scripts" "$SRC/keys" \
  "$SRC/data/tasks/1" "$SRC/data/evidence" "$SRC/data/transcripts"
cp "$ROOT/scripts/backup.sh" "$SRC/scripts/backup.sh"
openssl rand -base64 32 > "$SRC/keys/secret.key"
openssl rand -hex 32 > "$SRC/keys/jwt.key"
chmod 700 "$SRC/keys"; chmod 600 "$SRC/keys/secret.key" "$SRC/keys/jwt.key"
printf 'task artifact canary\n' > "$SRC/data/tasks/1/artifact.txt"
head -c 4096 /dev/urandom > "$SRC/data/evidence/blob.bin"
printf '{"session":"canary"}\n' > "$SRC/data/transcripts/session.json"

API_PLAIN='llm-api-key-canary'
AUTH_PLAIN='[{"password":"asset-password-canary","user":"canary"}]'
API_SEALED=$(seal "$SRC/keys/secret.key" llm_profiles.api_key "$API_PLAIN")
AUTH_SEALED=$(seal "$SRC/keys/secret.key" assets.auth "$AUTH_PLAIN")
cat > "$SRC/dump.sql" <<EOF
PRAGMA foreign_keys=ON;
CREATE TABLE companies (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE explorations (id INTEGER PRIMARY KEY, company_id INTEGER REFERENCES companies(id));
CREATE TABLE exploration_nodes (id INTEGER PRIMARY KEY, exploration_id INTEGER NOT NULL REFERENCES explorations(id), label TEXT);
CREATE TABLE assets (id INTEGER PRIMARY KEY, exploration_id INTEGER REFERENCES explorations(id), auth TEXT);
CREATE TABLE llm_profiles (id INTEGER PRIMARY KEY, name TEXT, api_key TEXT);
CREATE TABLE artifacts (id INTEGER PRIMARY KEY, exploration_id INTEGER NOT NULL REFERENCES explorations(id), path TEXT NOT NULL);
INSERT INTO companies VALUES (1, 'canary-co');
INSERT INTO explorations VALUES (1, 1);
INSERT INTO exploration_nodes VALUES (1, 1, 'root'), (2, 1, 'leaf');
INSERT INTO assets VALUES (1, 1, '{"__artex_enc":"$AUTH_SEALED"}');
INSERT INTO llm_profiles VALUES (1, 'canary-profile', '$API_SEALED');
INSERT INTO artifacts VALUES (1, 1, 'data/tasks/1/artifact.txt');
INSERT INTO artifacts VALUES (2, 1, 'data/evidence/blob.bin');
INSERT INTO artifacts VALUES (3, 1, 'data/transcripts/session.json');
EOF
grep -q 'enc:v1:' "$SRC/dump.sql" || fail "dump holds no sealed secret"
grep -q "$API_PLAIN" "$SRC/dump.sql" && fail "plaintext API key leaked into dump"
grep -q 'asset-password-canary' "$SRC/dump.sql" && fail "plaintext asset password leaked into dump"

# Expected hashes of everything that must survive, recorded before backup.
(cd "$SRC" && find keys data -type f | LC_ALL=C sort | while IFS= read -r f; do sha256 "$f"; done) \
  > "$TMP/expected.sha256"
[ "$(wc -l < "$TMP/expected.sha256")" -eq 5 ] || fail "expected manifest should hold 5 files"

# Fake docker: compose version succeeds; pg_dump prints the source dump.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'EOF'
#!/bin/sh
if [ "$1 $2" = "compose version" ]; then echo "Docker Compose version v2.0.0"; exit 0; fi
cat "$FAKE_DUMP"
EOF
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH" FAKE_DUMP="$SRC/dump.sql"
unset ARTEX_SECRET_KEY

# --- Backup with the real script, then destroy the source. ---
(cd "$SRC" && bash scripts/backup.sh --with-data --output-dir "$TMP/backups" >"$TMP/backup.log" 2>&1) \
  || fail "backup failed: $(cat "$TMP/backup.log")"
db_archive=$(echo "$TMP"/backups/artex-db-*.sql.gz)
keys_archive=$(echo "$TMP"/backups/artex-keys-*.tar.gz)
data_archive=$(echo "$TMP"/backups/artex-data-*.tar.gz)
for f in "$db_archive" "$keys_archive" "$data_archive"; do
  [ -f "$f" ] || fail "missing backup artifact: $f"
  [ "$(mode "$f")" = 600 ] || fail "$f mode $(mode "$f"), want 600"
done

rm -rf "$SRC"
[ ! -e "$SRC" ] || fail "source installation was not destroyed"

# --- Restore into a fresh directory with the real script. ---
RESTORED="$TMP/restored"
bash "$ROOT/scripts/restore.sh" --db "$db_archive" --keys "$keys_archive" \
  --data "$data_archive" --target-dir "$RESTORED" \
  --sql-out "$RESTORED/restore.sql" >"$TMP/restore.log" 2>&1 \
  || fail "restore failed: $(cat "$TMP/restore.log")"

(cd "$RESTORED" && sha256 -c "$TMP/expected.sha256" >/dev/null) \
  || fail "restored keys/data differ from source hashes"
[ "$(mode "$RESTORED/keys")" = 700 ] || fail "restored keys/ mode $(mode "$RESTORED/keys"), want 700"
for f in "$RESTORED/keys/secret.key" "$RESTORED/keys/jwt.key"; do
  [ "$(mode "$f")" = 600 ] || fail "$f mode $(mode "$f"), want 600"
done

# Database: load, FK/orphan check, counts, joins.
python3 "$TMP/check_db.py" restore "$TMP/restored.db" "$RESTORED/restore.sql" \
  || fail "restored database failed relational checks"

# Artifact references <-> restored files, both directions (no orphans).
check_files() {
  local referenced actual p
  referenced=$(python3 "$TMP/check_db.py" query "$TMP/restored.db" \
    "SELECT group_concat(path, char(10)) FROM (SELECT path FROM artifacts ORDER BY path)")
  actual=$(cd "$RESTORED" && find data -type f | LC_ALL=C sort)
  [ "$referenced" = "$actual" ] || { echo "referenced: $referenced / actual: $actual" >&2; return 1; }
  while IFS= read -r p; do [ -f "$RESTORED/$p" ] || return 1; done <<EOF2
$referenced
EOF2
}
check_files || fail "artifact references and restored data/ disagree (orphan/missing file)"

# Decryption with the restored key, both sealed columns.
api_cipher=$(python3 "$TMP/check_db.py" query "$TMP/restored.db" \
  "SELECT api_key FROM llm_profiles WHERE id=1")
auth_cipher=$(python3 "$TMP/check_db.py" query "$TMP/restored.db" \
  "SELECT auth FROM assets WHERE id=1" | sed -E 's/.*"__artex_enc":"([^"]+)".*/\1/')
[ "$(open_secret "$RESTORED/keys/secret.key" llm_profiles.api_key "$api_cipher")" = "$API_PLAIN" ] \
  || fail "llm_profiles.api_key did not decrypt with restored key"
[ "$(open_secret "$RESTORED/keys/secret.key" assets.auth "$auth_cipher")" = "$AUTH_PLAIN" ] \
  || fail "assets.auth did not decrypt with restored key"

# --- Negative controls: each must be detected/refused. ---
openssl rand -base64 32 > "$TMP/wrong.key"
open_secret "$TMP/wrong.key" llm_profiles.api_key "$api_cipher" >/dev/null 2>&1 \
  && fail "wrong key decrypted a sealed secret"
open_secret "$RESTORED/keys/secret.key" assets.auth "$api_cipher" >/dev/null 2>&1 \
  && fail "wrong AAD decrypted a sealed secret"
tampered="${api_cipher%?}$( [ "${api_cipher: -1}" = A ] && echo B || echo A )"
open_secret "$RESTORED/keys/secret.key" llm_profiles.api_key "$tampered" >/dev/null 2>&1 \
  && fail "tampered ciphertext decrypted"

cp "$TMP/restored.db" "$TMP/orphan.db"
python3 "$TMP/check_db.py" orphan "$TMP/orphan.db"
python3 "$TMP/check_db.py" check "$TMP/orphan.db" >/dev/null 2>&1 \
  && fail "orphan row was not detected"

touch "$RESTORED/data/orphan.txt"
check_files 2>/dev/null && fail "orphan file was not detected"
rm "$RESTORED/data/orphan.txt"
mv "$RESTORED/data/evidence/blob.bin" "$TMP/blob.bin"
check_files 2>/dev/null && fail "missing referenced file was not detected"
mv "$TMP/blob.bin" "$RESTORED/data/evidence/blob.bin"
check_files || fail "file check did not recover after negative controls"

# Clobber refusal, then forced re-restore proves reusability.
bash "$ROOT/scripts/restore.sh" --db "$db_archive" --keys "$keys_archive" \
  --data "$data_archive" --target-dir "$RESTORED" \
  --sql-out "$RESTORED/restore.sql" >/dev/null 2>&1 \
  && fail "restore clobbered an existing installation without --force"
bash "$ROOT/scripts/restore.sh" --db "$db_archive" --keys "$keys_archive" \
  --data "$data_archive" --target-dir "$RESTORED" \
  --sql-out "$RESTORED/restore.sql" --force >/dev/null 2>&1 \
  || fail "forced re-restore failed"
(cd "$RESTORED" && sha256 -c "$TMP/expected.sha256" >/dev/null) \
  || fail "forced re-restore changed restored content"

# Unsafe archives: member outside keys/, and a symlink member.
mkdir -p "$TMP/evil/etc" "$TMP/evil-link/keys"
printf 'x\n' > "$TMP/evil/etc/passwd"
tar -czf "$TMP/evil-keys.tar.gz" -C "$TMP/evil" etc
bash "$ROOT/scripts/restore.sh" --db "$db_archive" --keys "$TMP/evil-keys.tar.gz" \
  --target-dir "$TMP/evil-target" --sql-out "$TMP/evil.sql" >/dev/null 2>&1 \
  && fail "archive with member outside keys/ was accepted"
ln -s /etc/passwd "$TMP/evil-link/keys/secret.key"
tar -czf "$TMP/evil-link.tar.gz" -C "$TMP/evil-link" keys
bash "$ROOT/scripts/restore.sh" --db "$db_archive" --keys "$TMP/evil-link.tar.gz" \
  --target-dir "$TMP/evil-target2" --sql-out "$TMP/evil2.sql" >/dev/null 2>&1 \
  && fail "archive with symlink member was accepted"
[ ! -e "$TMP/evil-target/etc" ] && [ ! -e "$TMP/evil-target2/keys" ] \
  || fail "unsafe archive was extracted before refusal"

# Sealed dump without any key source is refused up front.
bash "$ROOT/scripts/restore.sh" --db "$db_archive" \
  --target-dir "$TMP/nokey-target" --sql-out "$TMP/nokey.sql" >/dev/null 2>&1 \
  && fail "sealed dump restored without keys or ARTEX_SECRET_KEY"

echo "backup/restore proof passed: backup -> source destroyed -> restore ->"
echo "  hashes identical, modes 700/600, FK check clean (no orphan rows),"
echo "  artifact references match data/ exactly (no orphan/missing files),"
echo "  sealed secrets decrypt with restored key; wrong key/AAD/tamper,"
echo "  orphan row/file, missing file, unsafe archives and clobber refused."
echo "  (pg_dump/psql transport faked; real Docker/PostgreSQL is delivery G.)"
