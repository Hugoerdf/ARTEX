#!/usr/bin/env bash
# Delivery G harness: real Docker / Kubernetes / Chromium / restore proof for
# deliveries A (controlled DNS), B (browser egress guard) and F (backup and
# restore), plus the sandbox egress containment suite.
#
# Usage:
#   scripts/e2e-g.sh [docker|kube|browser|restore|all] [--build] [--strict]
#
#   docker   ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox -run 'TestDockerSandboxE2E'
#            Needs a Docker daemon and the artex-worker:local /
#            artex-egress-proxy:local images (--build builds them first).
#   kube     ARTEX_SANDBOX_KUBE_E2E=1 go test ./sandbox -run TestKubeSandboxE2E
#            Needs kubectl, a cluster with the Helm release deployed
#            (backend=kubernetes), ARTEX_RUNNER_TOKEN, and optionally
#            ARTEX_E2E_NAMESPACE / ARTEX_E2E_KUBECONTEXT /
#            ARTEX_E2E_INTERNET=1 (allowed-egress check; off by default).
#   browser  ARTEX_BROWSER_E2E=1 go test ./server -run TestSharedBrowserE2ENetGuard
#            Needs a Chromium discoverable by findChromium
#            (ARTEX_BROWSER_EXECUTABLE, Playwright browsers path, or PATH).
#   restore  scripts/test-backup.sh + scripts/test-restore.sh (no Docker
#            daemon or PostgreSQL needed; the transport is faked, the
#            scripts, archives and crypto format are real).
#   all      Every suite above. A suite whose prerequisites are missing is
#            reported SKIP with the reason, never silently passed.
#
# --strict turns any SKIP into a failure. Exit status is non-zero when any
# executed suite fails (or, with --strict, when any suite is skipped).
# Nothing here needs internet access unless ARTEX_E2E_INTERNET=1 is set.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

MODE=all
BUILD=0
STRICT=0
for arg in "$@"; do
  case "$arg" in
    docker|kube|browser|restore|all) MODE=$arg ;;
    --build) BUILD=1 ;;
    --strict) STRICT=1 ;;
    -h|--help) sed -n '2,33p' "$0" | sed -E 's/^# ?//'; exit 0 ;;
    *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

PASS=()
SKIP=()
FAIL=()

note_skip() { SKIP+=("$1: $2"); echo "SKIP $1 — $2"; }
note_pass() { PASS+=("$1"); echo "PASS $1"; }
note_fail() { FAIL+=("$1"); echo "FAIL $1" >&2; }

run_suite() {
  local name=$1; shift
  echo "== $name: $*"
  if "$@"; then note_pass "$name"; else note_fail "$name"; fi
}

suite_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    note_skip docker "docker CLI not found"; return
  fi
  if ! docker info >/dev/null 2>&1; then
    note_skip docker "Docker daemon not reachable"; return
  fi
  if [ "$BUILD" = 1 ]; then
    docker build -f Dockerfile.worker -t artex-worker:local . || { note_fail docker-build-worker; return; }
    docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local . || { note_fail docker-build-proxy; return; }
  fi
  local img
  for img in artex-worker:local artex-egress-proxy:local; do
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      note_skip docker "image $img missing (rerun with --build)"; return
    fi
  done
  run_suite docker env ARTEX_SANDBOX_DOCKER_TEST=1 \
    go test ./sandbox -run 'TestDockerSandboxE2E' -count=1 -timeout 20m -v
}

suite_kube() {
  if ! command -v kubectl >/dev/null 2>&1; then
    note_skip kube "kubectl not found"; return
  fi
  if [ -z "${ARTEX_RUNNER_TOKEN:-}" ]; then
    note_skip kube "ARTEX_RUNNER_TOKEN not set (the Helm release's runner token)"; return
  fi
  local ns=${ARTEX_E2E_NAMESPACE:-artex}
  local ctx=()
  if [ -n "${ARTEX_E2E_KUBECONTEXT:-}" ]; then ctx=(--context "$ARTEX_E2E_KUBECONTEXT"); fi
  if ! kubectl "${ctx[@]}" -n "$ns" get deploy -l app.kubernetes.io/component=runner >/dev/null 2>&1; then
    note_skip kube "no runner deployment in namespace $ns (deploy the Helm chart with backend=kubernetes first)"; return
  fi
  run_suite kube env ARTEX_SANDBOX_KUBE_E2E=1 \
    go test ./sandbox -run 'TestKubeSandboxE2E' -count=1 -timeout 20m -v
}

suite_browser() {
  local found=""
  if [ -n "${ARTEX_BROWSER_EXECUTABLE:-}" ] && [ -x "${ARTEX_BROWSER_EXECUTABLE}" ]; then
    found=$ARTEX_BROWSER_EXECUTABLE
  else
    local roots=() d
    if [ -n "${PLAYWRIGHT_BROWSERS_PATH:-}" ] && [ "${PLAYWRIGHT_BROWSERS_PATH}" != "0" ]; then
      roots+=("$PLAYWRIGHT_BROWSERS_PATH")
    fi
    roots+=("$HOME/.cache/ms-playwright")
    for d in "${roots[@]}"; do
      # shellcheck disable=SC2012 # newest revision dir; names are chromium-<rev>
      local cand
      cand=$(ls -d "$d"/chromium-*/chrome-linux*/chrome 2>/dev/null | sort -V | tail -1)
      if [ -n "$cand" ] && [ -x "$cand" ]; then found=$cand; break; fi
    done
    if [ -z "$found" ]; then
      local n
      for n in chromium chromium-browser google-chrome chrome; do
        if command -v "$n" >/dev/null 2>&1; then found=$(command -v "$n"); break; fi
      done
    fi
  fi
  if [ -z "$found" ]; then
    note_skip browser "no Chromium found (set ARTEX_BROWSER_EXECUTABLE or install Playwright chromium)"; return
  fi
  echo "browser: using $found"
  run_suite browser env ARTEX_BROWSER_E2E=1 \
    go test ./server -run 'TestSharedBrowserE2ENetGuard' -count=1 -timeout 5m -v
}

suite_restore() {
  run_suite restore-backup bash scripts/test-backup.sh
  run_suite restore-restore bash scripts/test-restore.sh
}

case "$MODE" in
  docker) suite_docker ;;
  kube) suite_kube ;;
  browser) suite_browser ;;
  restore) suite_restore ;;
  all) suite_docker; suite_kube; suite_browser; suite_restore ;;
esac

echo
echo "== delivery G summary"
for s in "${PASS[@]}"; do echo "PASS $s"; done
for s in "${SKIP[@]}"; do echo "SKIP $s"; done
for s in "${FAIL[@]}"; do echo "FAIL $s"; done

if [ "${#FAIL[@]}" -gt 0 ]; then exit 1; fi
if [ "$STRICT" = 1 ] && [ "${#SKIP[@]}" -gt 0 ]; then
  echo "--strict: skipped suites count as failure" >&2
  exit 1
fi
exit 0
