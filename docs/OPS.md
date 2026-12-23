# ARTEX operations

## 1. Startup

Docker (recommended):

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN; optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

The `--profile build-only` build is required: `artex-worker` and `artex-egress-proxy` are
build-only services the runner instantiates per task, and a plain `docker compose up -d --build`
skips them (the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open `http://localhost:8787`. The first visit to `/setup` asks for the one-time setup
token printed at startup (`[auth] no admin password is set. Setup token for the /setup
page: ...` in `server/auth.go`).

From source (no embedded UI):

```bash
go run ./cmd/artex                       # backend only, 127.0.0.1:8787
cd web && npm run dev                    # UI on :5173, /api proxied to the backend
# or: ./dev.sh                           # both, plus the traffic proxy on :8788
```

The process prints one `[config] snapshot {...}` line at startup. It is the authoritative
record of the effective configuration: config path, DSN source and **redacted** DSN,
data/skill/key directories, listen address, proxy, noise profile, untrusted-output
boundary and trusted proxies. No password or token value is ever logged there.

## 2. Configuration precedence

| Setting | Resolution order | Code |
| --- | --- | --- |
| Config file | `ARTEX_CONFIG` → `./config.json` → `config.json` next to the binary | `config.Path` |
| PostgreSQL DSN | `ARTEX_PG_DSN` → `ARTEX_PG_HOST` / `ARTEX_PG_PORT` / `ARTEX_PG_USER` / `ARTEX_PG_PASSWORD` / `ARTEX_PG_DBNAME` / `ARTEX_PG_SSLMODE` → `database.dsn` → assembled `host/port/user/password/dbname` | `config.PostgresDSN` |
| Skill directory | `ARTEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `config.SkillDir` |
| JWT / secret key directory | `ARTEX_JWT_KEY_DIR` → `<binary dir>` (never the browsable data dir) | `config.KeyDir` |
| Secret encryption key | `ARTEX_SECRET_KEY` → `<key dir>/secret.key` → newly generated key file | `db.InitSecrets` |
| Noise profile | `ARTEX_NOISE_PROFILE` (`off` default; `quiet`, `balanced`, `aggressive`), also settable in UI | `egress.ProfileFromEnv` |
| Untrusted-output boundary | on by default; `ARTEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` disables it | `agent/untrusted_boundary.go` |
| Trusted proxies for login rate limit | `ARTEX_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; empty trusts none) | `server.ParseTrustedProxies` |
| Target user agent | `ARTEX_TARGET_USER_AGENT` (applied by non-`off` noise profiles) | `egress.ProfileByName` |
| Budgets | `ARTEX_TASK_BUDGET_TOKENS` / `_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `agent/budget.go` |
| Live model judge test | `ARTEX_REVIEW_LIVE_CONFIG` (opt-in integration test only) | `server/intercept_live_test.go` |

Agent profiles, providers, notifications and other runtime settings live in the database
and are edited in **System → LLM / Settings / Notify**, not in `config.json`.

## 3. Backup and restore

```bash
scripts/backup.sh                       # database dump + keys, 14 rotations
scripts/backup.sh --with-data --keep 30 # also archive the data/ bind mount
scripts/backup.sh --with-data --quiesce # stop artex during capture (consistent DB+files)
```

Every artifact is encrypted at rest (AES-256-CTR + HMAC-SHA256
encrypt-then-MAC, `.enc` suffix) under a dedicated encryption key from
`ARTEX_BACKUP_ENCRYPTION_KEY`, `ARTEX_BACKUP_ENCRYPTION_KEY_FILE` (a
mode-0600 file), or the same assignments in `.env`, so a stolen backup set
carries neither `keys/` nor the dump in clear. Every run also writes
`backups/artex-manifest-<ts>.txt` (format 3, creation time, quiesced or
not, schema migration version, SHA-256 + size per encrypted artifact) and
signs every preceding manifest byte with HMAC-SHA256 under a second
dedicated key from `ARTEX_BACKUP_HMAC_KEY`,
`ARTEX_BACKUP_HMAC_KEY_FILE`, or the same assignments in `.env` (both keys
32 bytes, hex or base64; generate each with `openssl rand -hex 32`; they
must differ). Backup fails before dumping if either key is missing,
invalid, or identical to the other. Store copies of both keys separately
from the backup set (for example in a password manager): without the HMAC
key restore refuses the set, and without the encryption key the set cannot
be decrypted at all -- losing it makes every backup under it
irrecoverable. The archived `keys/secret.key` is deliberately neither key,
because a key carried inside the set cannot protect that set.
Signing/encryption/decryption need `python3` and `openssl`. Artifacts are
mode 0600; still treat the backup directory as secret material; no key
material is ever written to logs.

Restore verifies the manifest HMAC before trusting any manifest line or
touching anything, decrypts format 3 artifacts into a private temp dir
(authentication tag verified before any plaintext is produced), then fails
closed on tampered, missing, corrupt or loose-permission artifacts.
Replacing an artifact and recomputing its hash in the manifest, editing
manifest metadata, stripping the signature, tampering with ciphertext, or
using the wrong/missing encryption key all fail verification. Plaintext
legacy sets (signed format 2, unsigned format 1) are refused as a
downgrade unless the operator explicitly passes
`--allow-plaintext-legacy-backup` (plus `--allow-unsigned-legacy-manifest`
for format 1) as a migration escape hatch; signed formats never bypass
the HMAC:

```bash
scripts/restore.sh --manifest backups/artex-manifest-<ts>.txt --verify-only
scripts/restore.sh --manifest backups/artex-manifest-<ts>.txt --restore-db
```

Archive members are validated before extraction: only `keys/` or `data/`
paths (no absolute paths, no `..`); `keys/` holds regular files and
directories only — symlinks, hard links and special files (devices, FIFOs)
are refused — and `data/` links must provably resolve inside `data/`.
Extraction never preserves archive owners or privileged permissions;
controlled permissions are applied afterwards. A dump holding encrypted
secrets (`enc:v1:`) requires the keys artifact or `ARTEX_SECRET_KEY`
(environment or `.env`).

`--restore-db` loads the dump in a single transaction with `ON_ERROR_STOP`
(a failed load rolls back). The target database must be empty — no user
objects in any schema, not just `public` — and there is deliberately no
`--force-db` (it never truly replaced a database; restore into a new empty
database, keep the previous one, and point ARTEX at the new one). All
database preflight checks (Compose present, Postgres reachable,
permissions, emptiness) and full staging extraction/validation run before
any file is modified; if the load then fails, the file trees are rolled
back to their pre-restore state, so files and database never end up
silently mismatched. Abrupt death mid-restore (SIGKILL, crash, power loss)
is covered by a journal: before swapping any tree, restore writes and
fsyncs `<target>/.restore-journal-<ts>` recording the pre-restore state,
and the next restore into the same target recovers first — file trees
roll back to the pre-restore install (interrupted trees preserved as
`*.failed-restore-<ts>`), unless the database load provably committed
(the target was empty at preflight and is non-empty at recovery), in
which case the new install stays whole. `scripts/restore.sh
--recover-only --target-dir DIR` runs only that recovery. If recovery
cannot prove which side committed, it refuses and leaves the journal in
place rather than guessing. Client/server version skew is tolerated for the header lines
only newer `pg_dump` emits (`SET transaction_timeout`, `\restrict` /
`\unrestrict`): restore filters exactly those from the load stream so an
older server (e.g. PostgreSQL 16) accepts a dump taken with a newer client,
without modifying the artifact or its manifest checksum. Any other unknown
parameter still fails the load loudly. Prefer matching `pg_dump`/`psql`
client and server major versions when you can; the filter is a safety net,
not a version-downgrade path. An existing `keys/` or `data/` is never replaced without
`--force`, and then only moved aside to `<name>.pre-restore-<ts>`. Restore
`keys/` before starting ARTEX against the restored dump: startup key-checks
every sealed column and refuses a wrong or missing key. Manual equivalent (emergency only; bypasses manifest verification):

```bash
python3 scripts/backup-manifest-hmac.py decrypt \
    --in backups/artex-db-<ts>.sql.gz.enc --out - | gunzip -c | \
  docker compose exec -T postgres \
    sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Back up the key directory as well: without it, JWTs cannot be verified and sealed
secrets cannot be decrypted. Keep it outside the database backup but under the same
access controls.

Known pending hardening (tracked, not yet implemented): `--quiesce`
stops the `artex` service, but proof that every writer (workers, MCP
components with independent lifecycles) has stopped is still owed before
calling a quiesced backup fully consistent. The shell regression tests
(`scripts/test-backup.sh`, `scripts/test-restore.sh`,
`scripts/test-restore-fault-injection.sh`) and ShellCheck over
`scripts/restore.sh` are prepared for the CI `shell` job; until that
workflow change lands they run locally only. The dump-stream filter is
`scripts/filter-dump-stream.awk` (restore.sh requires the full `scripts/`
directory for `--restore-db`), mirrored in Go with a conformance test
proving both implementations agree.

Schema migrations are forward-only (`db/migrations/`, rules in `db/db.go`): there are
no down migrations. An older binary refuses to start against a database that has a
migration it does not ship. To roll back an upgrade, take a dump before upgrading,
then restore that dump into an empty database and start the previous release.

When rehearsing a restore with v0.7.0, keep the ARTEX server stopped if the restored
tasks and integrations must stay idle. This release has no read-only console mode.
During startup the server starts the scheduler, restores eligible tasks,
and starts tool discovery for enabled MCP servers with an empty tool cache.
To verify saved records without starting this work, inspect the restored PostgreSQL
copy in a read-only transaction.

## 4. Key rotation

- **`jwt.key`** — signing key for the 7-day HS256 session tokens. Replacing it
  invalidates every existing session; all users must log in again. Existing key files
  are never overwritten by startup (`loadOrCreateJWTKey`).
- **`secret.key`** (or `ARTEX_SECRET_KEY`) — AES-256-GCM key for API keys, MCP env,
  task credentials and captured auth headers. Startup never overwrites an existing key.
  If it changes, values sealed under the old key cannot be decrypted (the code returns
  an error rather than leaking ciphertext as plaintext). Re-enter those secrets in the
  UI, or keep the previous key available until the migration is complete.

Plan a short maintenance window for either rotation.

## 5. Diagnostics and local verification

- `GET /api/health` — liveness, build version and provider health.
- `GET /api/logs`, `GET /api/logs/stream` — live backend log sink; the UI shows it under
  **System → Logs**. The startup snapshot line is here too.
- At startup the log sink allows five seconds to restore the last 100 rows.
  If stderr reports `[logsink] db restore`, the live stream still works and
  the writer continues with queued entries. Each database insert has its own
  five-second deadline. Match `[logsink] db write: timeout seq=…` or
  `[logsink] db write: failed seq=…` to the live entry's `seq` within the same
  process. Only `db_id` survives a restart. A timed-out insert may already
  have committed, so the writer skips retries to avoid duplicate rows.
  A full queue or shutdown can also leave gaps in persisted history.
- `GET /api/logs/history` returns persisted entries oldest first. Use the first
  entry's `db_id` as `before` to read the next older page while `has_more` is true.
  The database read has a five-second timeout, including time spent waiting for
  a connection. HTTP 504 indicates a timeout. For HTTP 500, check server stderr
  for `[logsink] history read`. Disconnecting cancels the read.
- `scripts/verify.sh` — reproduces the CI checks locally (gofmt, build, vet, tests,
  web type-check and unit tests, shellcheck, python checks). `--full` adds `-race` and
  the web static build; `--go-only` / `--web-only` narrow the run.
- `./scripts/backup.sh --help` — backup options.

When Postgres is not configured, database-dependent tests skip themselves; that is
expected. Set `ARTEX_PG_DSN` to run them. CI uses `go test -p 1 ./...` because test
packages share a Postgres service and use suffixed per-package databases
(`SuffixTestDatabase`).

## Rotating `jwt.key` and `secret.key`

Run `scripts/rotate-secrets.sh` whenever key material may have been exposed (for
example after running unisolated or after an incident):

```bash
# With PostgreSQL (re-encrypts all enc:v1:* rows and bumps auth.password_version atomically):
ARTEX_PG_DSN="$ARTEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# Inside Docker Compose:
docker compose exec artex /app/scripts/rotate-secrets.sh --key-dir /app/keys --dsn "$ARTEX_PG_DSN" --artex-bin /app/artex
docker compose restart artex
```

What the script does:
1. Tightens `--key-dir` to `0700` and stages new `jwt.key` and `secret.key` files
   in the same directory with `umask 077` (`0600`).
2. Re-encrypts every sealed column and secret setting in PostgreSQL from the old
   `secret.key` to the new `secret.key` and increments `auth.password_version`
   inside a single database transaction **before** moving `secret.key` into place.
   If the database transaction fails, neither key file changes.
3. Atomically replaces `secret.key` and `jwt.key` via `mv` and `fsync`s the directory.
4. Invalidates all existing JWT sessions (both by replacing `jwt.key` and by
   incrementing `auth.password_version`). Restart ARTEX immediately afterwards so
   the running server loads the new keys.

## 6. Operation readiness runbook

Reproducible operation, in order. No step publishes a release; public
releases remain a separate operator decision.

### Install
1. `cp .env.example .env`, fill `POSTGRES_PASSWORD`,
   `ARTEX_RUNNER_TOKEN`, `ARTEX_BACKUP_HMAC_KEY` and
   `ARTEX_BACKUP_ENCRYPTION_KEY` (`openssl rand -hex 32` each, all
   different), `chmod 600 .env`, and store both backup keys separately
   from future backup sets (losing the encryption key makes backups
   irrecoverable).
2. `scripts/ops-preflight.sh` — fail-closed: secret presence (values never
   printed), env/key permissions, sandbox required, disk headroom,
   Docker/Compose/buildx/engine, latest backup manifest verification.
3. Build both image sets and start (section 1); confirm
   `curl -fsS http://127.0.0.1:8787/api/health` and the startup
   `[config] snapshot` line.

### Update
1. `scripts/backup.sh --with-data --quiesce`, then
   `scripts/restore.sh --manifest backups/artex-manifest-<ts>.txt --verify-only`.
2. `ARTEX_UPDATE_BACKUP=1 ./update.sh` (takes its own pre-update backup,
   rebuilds panel+runner+sandbox images, recreates, and gates success on
   `/api/health` answering within ~60s).
3. Rollback is restore-into-empty-database with the previous build
   (migrations are forward-only, section 3); there is no downgrade path.

### Staging rehearsal
```bash
cp .env .env.staging   # staging-only secrets, chmod 600
scripts/ops-preflight.sh --staging --env-file .env.staging
docker compose -p artex-staging --env-file .env.staging \
  -f docker-compose.yml -f docker-compose.staging.yml up -d
curl -fsS http://127.0.0.1:18787/api/health
```
The staging overlay is loopback-only (18787/18788), resource-capped and
labelled; the dedicated project name keeps its volumes/networks separate.
Rehearse restore + upgrade in staging before touching production data.
Tear down with the same `-p artex-staging ... down` (add `-v` only when
the staging data is disposable).

### Observability
- Liveness/version/provider health: `GET /api/health`.
- Logs: `docker compose logs -f artex` (json-file rotation 10m x3 is set
  in compose), `GET /api/logs`, `/api/logs/stream`, `/api/logs/history`
  (section 5). Alert on container restart loops, health failures and
  disk headroom (`ops-preflight.sh --min-free-gb`).
- The startup `[config] snapshot` line is the effective-config record;
  diff it after every update.

### Recovery
1. Stop the stack; keep the failed data/keys aside, never delete first.
2. Verify the backup manifest (`--verify-only`), restore into a new
   empty database plus `keys/`/`data/` (section 3), start, health-check.
3. If keys are lost, sealed secrets are unrecoverable by design: restore
   the database, generate new keys and re-enter secrets in the UI.
