package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Delivery F: a clean installation must recover the database, the key
// material and the encrypted records, and decrypt them through the normal
// db interfaces. This test performs the real round trip against PostgreSQL:
// seed encrypted records (LLM API-key profile, chat-bridge/link config,
// assets.auth) -> pg_dump -> destroy nothing but restore into a brand-new
// database -> Open (schema/migrations, the app startup layer) ->
// InitSecrets with the restored key file -> read everything back in clear
// and compare with the originals. It then proves the negative paths:
// wrong key and missing key both fail closed at startup, and a tampered
// ciphertext fails authentication. Comparing ciphertexts or key-file
// existence would not prove recovery; decryption does.
//
// Skips honestly when PostgreSQL or the pg_dump/psql clients are absent
// (local runs); the fork CI provides both.
func TestBackupRestoreRoundTripDecrypts(t *testing.T) {
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Skip("pg_dump client unavailable")
	}
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql client unavailable")
	}
	src, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer src.Close()
	srcDSN, _, err := DSN()
	if err != nil {
		SkipPGUnavailable(t, err)
	}

	// Key material as a restored keys/ directory would carry it.
	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keyDir, secretKeyFile)
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(testSecretKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, "")
	if err := src.InitSecrets(keyDir); err != nil {
		t.Fatal(err)
	}

	const (
		apiKeyPlain = "sk-restore-e2e-synthetic"
		bridgeToken = "link-bridge-token-synthetic"
		assetPass   = "asset-auth-pass-synthetic"
		profileName = "t-restore-e2e"
		bridgeKind  = "telegram"
		assetDomain = "restore-e2e.example"
	)
	// Clear leftovers from a previously interrupted run of this test.
	_, _ = src.Exec(`DELETE FROM assets WHERE domain=$1`, assetDomain)
	_, _ = src.Exec(`DELETE FROM llm_profiles WHERE name=$1`, profileName)
	profileID, err := src.SaveProfile(&LLMProfile{
		Name: profileName, Format: "openai", Model: "m", APIKey: apiKeyPlain,
		BaseURL: "https://llm.example.invalid/v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeCfg := fmt.Sprintf(`{"bot_token":%q,"mode":"link"}`, bridgeToken)
	if _, err := src.SaveChatBridge(context.Background(), &ChatBridge{
		Kind: bridgeKind, Enabled: true, Config: json.RawMessage(bridgeCfg),
		AllowedChats: []string{"42"},
	}, true); err != nil {
		t.Fatal(err)
	}
	sealedAuth, err := mergedSealedAuth("[]", []map[string]any{
		{"type": "basic", "username": "admin", "password": assetPass},
	})
	if err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err := src.QueryRow(`INSERT INTO assets(type, domain, root_domain, auth)
		VALUES ('root_domain', $1, $1, $2::jsonb) RETURNING id`, assetDomain, sealedAuth).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = src.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID)
		_, _ = src.Exec(`DELETE FROM chat_bridges WHERE kind=$1`, bridgeKind)
		_, _ = src.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	})

	// At rest everything is sealed; the dump must carry no plaintext secret.
	var rawKey, rawBridge, rawAuth string
	if err := src.QueryRow(`SELECT
		(SELECT api_key FROM llm_profiles WHERE id=$1),
		(SELECT config::text FROM chat_bridges WHERE kind=$2),
		(SELECT auth::text FROM assets WHERE id=$3)`,
		profileID, bridgeKind, assetID).Scan(&rawKey, &rawBridge, &rawAuth); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawKey) || !isSealed(colChatBridgeConfig, rawBridge) || !isSealed(colAssetAuth, rawAuth) {
		t.Fatal("seeded secrets are not sealed at rest")
	}

	// Backup: real pg_dump of the source database.
	backupStart := time.Now()
	dumpPath := filepath.Join(t.TempDir(), "artex-db-e2e.sql")
	if out, err := exec.Command(pgDump, "--no-owner", "--no-privileges", "-f", dumpPath, srcDSN).CombinedOutput(); err != nil {
		t.Fatalf("pg_dump: %v\n%s", err, out)
	}
	backupDur := time.Since(backupStart)
	dump, err := os.ReadFile(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{apiKeyPlain, bridgeToken, assetPass} {
		if strings.Contains(string(dump), plain) {
			t.Fatalf("plaintext secret %q present in dump", plain)
		}
	}
	if !strings.Contains(string(dump), secretPrefix) {
		t.Fatal("dump holds no encrypted secrets; round trip would prove nothing")
	}

	// Clean installation: a brand-new database, restored from the dump only.
	u, err := url.Parse(srcDSN)
	if err != nil {
		t.Fatal(err)
	}
	targetName := fmt.Sprintf("artex_restore_e2e_%d", os.Getpid())
	adminURL := *u
	adminURL.Path = "/postgres"
	admin, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	_, _ = admin.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1`, targetName)
	if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + targetName); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE DATABASE ` + targetName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1`, targetName)
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + targetName)
	})
	targetURL := *u
	targetURL.Path = "/" + targetName
	targetDSN := targetURL.String()

	restoreStart := time.Now()
	// Same tolerant stream as scripts/restore.sh: pg_dump newer than the
	// server (CI: PG17+ client, PG16 server) emits header lines the server
	// rejects under ON_ERROR_STOP (SET transaction_timeout,
	// \restrict/\unrestrict). Filter exactly those from the stream fed to
	// psql -- the dump artifact stays untouched -- so this round trip
	// proves the real restore path instead of a client/server version
	// accident. Unknown SETs and real errors still fail the load.
	load := exec.Command(psql, targetDSN, "-X", "-q", "-v", "ON_ERROR_STOP=1",
		"--single-transaction")
	load.Stdin = bytes.NewReader(filterNewerPgDumpLines(dump))
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("psql restore: %v\n%s", err, out)
	}
	restoreDur := time.Since(restoreStart)
	t.Logf("delivery F measured: backup(pg_dump)=%s restore(psql)=%s dump_bytes=%d",
		backupDur.Round(time.Millisecond), restoreDur.Round(time.Millisecond), len(dump))

	// Startup layer of the restored install: Open applies schema/migrations,
	// InitSecrets loads the restored key file and key-checks every sealed
	// column before any read is served.
	dst, err := Open(targetDSN)
	if err != nil {
		t.Fatalf("open restored database: %v", err)
	}
	defer dst.Close()
	restoredKeyDir := t.TempDir()
	if err := os.Chmod(restoredKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoredKeyDir, secretKeyFile), keyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dst.InitSecrets(restoredKeyDir); err != nil {
		t.Fatalf("InitSecrets on restored install: %v", err)
	}

	// Decryption through the normal interfaces, equality with the originals.
	prof, err := dst.ProfileByID(profileID)
	if err != nil || prof == nil {
		t.Fatalf("restored profile unreadable: %v", err)
	}
	if prof.APIKey != apiKeyPlain || prof.Name != profileName || prof.Format != "openai" {
		t.Fatalf("restored LLM API-key config mismatch: %+v", prof)
	}
	bridge, err := dst.ChatBridgeByKind(context.Background(), bridgeKind)
	if err != nil {
		t.Fatalf("restored chat bridge unreadable: %v", err)
	}
	var bridgeCfgGot map[string]any
	if err := json.Unmarshal(bridge.Config, &bridgeCfgGot); err != nil ||
		bridgeCfgGot["bot_token"] != bridgeToken || bridgeCfgGot["mode"] != "link" {
		t.Fatalf("restored link-mode config mismatch: %s (%v)", bridge.Config, err)
	}
	var restoredAuth string
	if err := dst.QueryRow(`SELECT auth::text FROM assets WHERE id=$1`, assetID).Scan(&restoredAuth); err != nil {
		t.Fatal(err)
	}
	plainAuth, err := openSecret(colAssetAuth, restoredAuth)
	if err != nil {
		t.Fatalf("restored assets.auth does not decrypt: %v", err)
	}
	var authItems []map[string]any
	if err := json.Unmarshal([]byte(plainAuth), &authItems); err != nil ||
		len(authItems) != 1 || authItems[0]["password"] != assetPass {
		t.Fatalf("restored assets.auth mismatch: %s (%v)", plainAuth, err)
	}

	// Negative: wrong key fails explicitly at startup key check.
	wrongDir := t.TempDir()
	wrongKey := base64.StdEncoding.EncodeToString([]byte("ffffffffffffffffffffffffffffffff"))
	if err := os.WriteFile(filepath.Join(wrongDir, secretKeyFile), []byte(wrongKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dst.InitSecrets(wrongDir); err == nil || !strings.Contains(err.Error(), "secret key check") {
		t.Fatalf("wrong key must fail the startup key check, got %v", err)
	}

	// Negative: missing key is fail-closed and generates no replacement key
	// over encrypted data.
	emptyDir := t.TempDir()
	if err := dst.InitSecrets(emptyDir); err == nil || !strings.Contains(err.Error(), "no key is available") {
		t.Fatalf("missing key must refuse startup, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(emptyDir, secretKeyFile)); !os.IsNotExist(err) {
		t.Fatal("a new key was generated over restored encrypted data")
	}

	// Negative: a tampered ciphertext fails authentication, never returns
	// garbage or plaintext.
	tampered := []byte(rawKey)
	if tampered[len(tampered)-2] == 'A' {
		tampered[len(tampered)-2] = 'B'
	} else {
		tampered[len(tampered)-2] = 'A'
	}
	if _, err := dst.Exec(`UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, string(tampered), profileID); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.ProfileByID(profileID); err == nil {
		t.Fatal("tampered ciphertext decrypted without error")
	}
	// Restore the good value and prove the install still reads cleanly
	// (repeat restore/read is predictable, failure left nothing corrupt).
	if _, err := dst.Exec(`UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, rawKey, profileID); err != nil {
		t.Fatal(err)
	}
	if prof, err := dst.ProfileByID(profileID); err != nil || prof.APIKey != apiKeyPlain {
		t.Fatalf("restored install not readable after negative cases: %v", err)
	}
}

var (
	reSetTransactionTimeout = regexp.MustCompile(`^SET\s+transaction_timeout\s*=`)
	reRestrict              = regexp.MustCompile(`^\\restrict(\s|$)`)
	reUnrestrict            = regexp.MustCompile(`^\\unrestrict(\s|$)`)
	reHeaderSet             = regexp.MustCompile(`^SET\s`)
	reSetConfig             = regexp.MustCompile(`^SELECT\s+pg_catalog\.set_config\(`)
	reCopyStdin             = regexp.MustCompile(`^COPY\s.*\sFROM\s+stdin;`)
)

// filterNewerPgDumpLines mirrors filter_dump_stream in scripts/restore.sh:
// drop only the allowlisted newer-pg_dump header lines (SET
// transaction_timeout and \restrict before the first real instruction,
// \unrestrict as a whole line outside COPY data). Everything else passes
// through byte-identical, so data rows that merely mention
// transaction_timeout and unknown SET parameters survive -- the latter
// still fail under ON_ERROR_STOP, as they should.
func filterNewerPgDumpLines(dump []byte) []byte {
	var out bytes.Buffer
	header, copyData := true, false
	for _, line := range strings.SplitAfter(string(dump), "\n") {
		trimmed := strings.TrimRight(line, "\r\n")
		if copyData {
			out.WriteString(line)
			if trimmed == `\.` {
				copyData = false
			}
			continue
		}
		if header && (reSetTransactionTimeout.MatchString(trimmed) ||
			reRestrict.MatchString(trimmed)) {
			continue
		}
		if header && strings.TrimSpace(trimmed) != "" &&
			!strings.HasPrefix(trimmed, "--") &&
			!reHeaderSet.MatchString(trimmed) &&
			!reSetConfig.MatchString(trimmed) {
			header = false
		}
		if !header && reUnrestrict.MatchString(trimmed) {
			continue
		}
		if reCopyStdin.MatchString(trimmed) {
			copyData = true
		}
		out.WriteString(line)
	}
	return out.Bytes()
}

func TestFilterNewerPgDumpLines(t *testing.T) {
	dump := "--\n-- PostgreSQL database dump\n--\n" +
		"\\restrict abc123\n" +
		"SET statement_timeout = 0;\n" +
		"SET transaction_timeout = 0;\n" +
		"SET totally_unknown_param = 1;\n" +
		"SELECT pg_catalog.set_config('search_path', '', false);\n" +
		"CREATE TABLE t (v text);\n" +
		"INSERT INTO t VALUES ('SET transaction_timeout = 0;');\n" +
		"COPY t (v) FROM stdin;\n" +
		"\\unrestrict not-a-meta-command\n" +
		"\\.\n" +
		"\\unrestrict abc123\n"
	got := string(filterNewerPgDumpLines([]byte(dump)))
	for _, gone := range []string{"\\restrict abc123", "SET transaction_timeout = 0;\nSET totally", "\\unrestrict abc123"} {
		if strings.Contains(got, gone) {
			t.Fatalf("allowlisted line survived filter: %q in:\n%s", gone, got)
		}
	}
	for _, kept := range []string{
		"SET statement_timeout = 0;",
		"SET totally_unknown_param = 1;",
		"INSERT INTO t VALUES ('SET transaction_timeout = 0;');",
		"\\unrestrict not-a-meta-command",
	} {
		if !strings.Contains(got, kept) {
			t.Fatalf("line must survive filter: %q missing from:\n%s", kept, got)
		}
	}
}

// TestFilterDumpStreamConformance proves the Go mirror above and the
// shell-side implementation (scripts/filter-dump-stream.awk, run by
// restore.sh) produce identical output, so the round trip above proves
// the real restore stream and the two cannot drift apart silently.
// The only tolerated difference is awk terminating a final unterminated
// line, which psql does not care about.
func TestFilterDumpStreamConformance(t *testing.T) {
	awk, err := exec.LookPath("awk")
	if err != nil {
		t.Skip("awk unavailable")
	}
	script := filepath.Join("..", "scripts", "filter-dump-stream.awk")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("shell filter missing: %v", err)
	}
	cases := map[string]string{
		"standard header and copy": "--\n-- PostgreSQL database dump\n--\n" +
			"\\restrict abc123\n" +
			"SET statement_timeout = 0;\n" +
			"SET transaction_timeout = 0;\n" +
			"SET totally_unknown_param = 1;\n" +
			"SELECT pg_catalog.set_config('search_path', '', false);\n" +
			"CREATE TABLE t (v text);\n" +
			"INSERT INTO t VALUES ('SET transaction_timeout = 0;');\n" +
			"COPY t (v) FROM stdin;\n" +
			"\\unrestrict not-a-meta-command\n" +
			"\\.\n" +
			"\\unrestrict abc123\n",
		"crlf": "-- PostgreSQL database dump\r\n" +
			"\\restrict abc123\r\n" +
			"SET transaction_timeout = 0;\r\n" +
			"CREATE TABLE t (v text);\r\n" +
			"COPY t (v) FROM stdin;\r\n" +
			"\\unrestrict data-row\r\n" +
			"\\.\r\n" +
			"\\unrestrict abc123\r\n",
		"after header kept": "CREATE TABLE t (v text);\n" +
			"\\restrict abc123\n" +
			"SET transaction_timeout = 0;\n",
		"unrestrict in header": "\\unrestrict abc123\n" +
			"SET transaction_timeout = 0;\n" +
			"CREATE TABLE t (v text);\n",
		"copy terminator needs exact line": "CREATE TABLE t (v text);\n" +
			"COPY public.t (v) FROM stdin;\n" +
			"\\. \n" +
			"\\unrestrict still-data\n" +
			"\\.\n" +
			"\\unrestrict abc123\n",
		"leading space ends header": "  -- not a comment to the filter\n" +
			"SET transaction_timeout = 0;\n",
		"edge spellings": "\\restrictXYZ\n" +
			"SET transaction_timeoutXYZ = 0;\n" +
			"SET  transaction_timeout\t= 0;\n" +
			"CREATE TABLE t (v text);\n",
		"blank and set header": "\n   \n-- comment\n" +
			"SET client_encoding = 'UTF8';\n" +
			"\\restrict abc123\n" +
			"SET transaction_timeout = 0;\n" +
			"CREATE TABLE t (v text);\n",
		"empty":              "",
		"only dropped lines": "\\restrict abc123\nSET transaction_timeout = 0;\n",
		"no trailing newline kept": "-- PostgreSQL database dump\n" +
			"CREATE TABLE t (v text);",
		"no trailing newline dropped": "CREATE TABLE t (v text);\n" +
			"\\unrestrict abc123",
	}
	for name, dump := range cases {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(awk, "-f", script)
			cmd.Stdin = strings.NewReader(dump)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("awk filter: %v", err)
			}
			want := string(filterNewerPgDumpLines([]byte(dump)))
			got := string(out)
			// awk terminates a final unterminated line; Go preserves it.
			if got != want && got != want+"\n" {
				t.Fatalf("shell/Go filter drift\ninput:\n%q\nawk:\n%q\ngo:\n%q", dump, got, want)
			}
		})
	}
}
