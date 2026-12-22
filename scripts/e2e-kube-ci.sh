#!/usr/bin/env bash
# Delivery G3 real proof: deploy the Helm chart on a throwaway k3d (k3s)
# cluster and run TestKubeSandboxE2E against it, requiring the PASS marker.
#
# Why k3s and not kind: the proof is NetworkPolicy ENFORCEMENT. k3s embeds
# kube-router's network-policy controller (on by default; only
# --disable-network-policy turns it off), so the chart's default-deny and
# per-task policies actually drop traffic. Stock kind's kindnet does not
# enforce NetworkPolicy, so a green run there would prove nothing.
#
# Needs: docker, k3d, kubectl, helm, go, python3. Fails loudly when any is
# missing — this script is only run explicitly (CI workflow_dispatch job
# kube-e2e, or by hand), never as an optional suite that may skip.
#
# Env: ARTEX_E2E_KUBE_KEEP=1 keeps the cluster for debugging.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

CLUSTER=artex-g
NS=artex
CTX="k3d-$CLUSTER"
EVIDENCE_DIR="${ARTEX_E2E_EVIDENCE_DIR:-$(mktemp -d)}"
mkdir -p "$EVIDENCE_DIR"

for tool in docker k3d kubectl helm go python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "e2e-kube-ci: required tool missing: $tool" >&2
    exit 1
  fi
done
docker info >/dev/null

cleanup() {
  if [ "${ARTEX_E2E_KUBE_KEEP:-}" != "1" ]; then
    k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

diagnostics() {
  echo "== diagnostics (namespace $NS)" >&2
  kubectl --context "$CTX" -n "$NS" get pods,svc,networkpolicy -o wide >&2 || true
  kubectl --context "$CTX" -n "$NS" describe pods >&2 || true
  kubectl --context "$CTX" -n "$NS" logs -l app.kubernetes.io/component=runner --tail=100 >&2 || true
  kubectl --context "$CTX" -n "$NS" logs -l app.kubernetes.io/component=panel --tail=100 >&2 || true
}

k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
# No traefik/servicelb: nothing here needs ingress or LoadBalancer, and
# ServiceLB pods are a known NetworkPolicy blind spot (node-origin traffic).
# Pod/service CIDRs are pinned here, not assumed from k3s defaults, because
# the helm values below list exactly these ranges in sandbox.clusterCIDRs.
k3d cluster create "$CLUSTER" --agents 0 --wait --timeout 300s \
  --k3s-arg '--disable=traefik@server:0' \
  --k3s-arg '--disable=servicelb@server:0' \
  --k3s-arg '--cluster-cidr=10.42.0.0/16@server:0' \
  --k3s-arg '--service-cidr=10.43.0.0/16@server:0'
kubectl --context "$CTX" wait --for=condition=Ready node --all --timeout=180s

# Discover the CIDRs the chart requires instead of hard-coding k3d's
# defaults: pod/service ranges are k3s defaults, but the node (docker
# network) subnet varies per host.
NODE_IP=$(kubectl --context "$CTX" get nodes \
  -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
API_IP=$(kubectl --context "$CTX" -n default get svc kubernetes \
  -o jsonpath='{.spec.clusterIP}')
# First IPv4 subnet: a dual-stack docker network would otherwise hand the
# chart an IPv6 range where the node range is expected.
DOCKER_SUBNET=$(docker network inspect "k3d-$CLUSTER" \
  --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' \
  | awk '{for (i = 1; i <= NF; i++) if ($i ~ /\./) {print $i; exit}}')
# The /32 apiServerCIDRs below assume IPv4; fail loudly rather than build
# wrong CIDRs from an IPv6 node/service address.
case "$NODE_IP" in *.*) ;; *) NODE_IP="" ;; esac
case "$API_IP" in *.*) ;; *) API_IP="" ;; esac
if [ -z "$NODE_IP" ] || [ -z "$API_IP" ] || [ -z "$DOCKER_SUBNET" ]; then
  echo "e2e-kube-ci: could not discover IPv4 node/api/docker addresses" >&2
  exit 1
fi
echo "node=$NODE_IP api=$API_IP docker_subnet=$DOCKER_SUBNET"

echo "== building images"
docker build -q -t artex:ci .
docker build -q -f Dockerfile.runner -t artex-runner:ci .
docker build -q -f Dockerfile.worker -t artex-worker:ci .
docker build -q -f Dockerfile.egress-proxy -t artex-egress-proxy:ci .
k3d image import -c "$CLUSTER" artex:ci artex-runner:ci artex-worker:ci artex-egress-proxy:ci

kubectl --context "$CTX" create namespace "$NS"
RUNNER_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
PG_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
kubectl --context "$CTX" -n "$NS" create secret generic artex-secrets \
  --from-literal=POSTGRES_PASSWORD="$PG_PASSWORD" \
  --from-literal=ARTEX_RUNNER_TOKEN="$RUNNER_TOKEN"

echo "== helm install"
# No --rollback-on-failure/--atomic here, deliberately: values.yaml asks for
# it on real installs so a failed install cannot leave the runner running
# without admission policies, but this cluster is throwaway (deleted by the
# trap, fake secrets) and rolling back would destroy the pods diagnostics()
# needs to explain the failure.
# apiServerCIDRs: the kubernetes Service IP plus the node IP, which in this
# single-server k3d cluster is also the API server endpoint address.
if ! helm --kube-context "$CTX" install artex deploy/helm/artex -n "$NS" \
  --set images.tag=ci \
  --set images.pullPolicy=Never \
  --set images.artex.repository=artex \
  --set images.runner.repository=artex-runner \
  --set images.worker.repository=artex-worker \
  --set images.egressProxy.repository=artex-egress-proxy \
  --set existingSecret=artex-secrets \
  --set-json "sandbox.clusterCIDRs=[\"10.42.0.0/16\",\"10.43.0.0/16\",\"$DOCKER_SUBNET\"]" \
  --set-json "networkPolicy.apiServerCIDRs=[\"$API_IP/32\",\"$NODE_IP/32\"]" \
  --wait --timeout 10m; then
  diagnostics
  exit 1
fi
RUNNER_DEPLOY=$(kubectl --context "$CTX" -n "$NS" get deploy \
  -l app.kubernetes.io/component=runner -o jsonpath='{.items[0].metadata.name}')
if [ -z "$RUNNER_DEPLOY" ]; then
  echo "e2e-kube-ci: no runner deployment in namespace $NS" >&2
  diagnostics
  exit 1
fi
kubectl --context "$CTX" -n "$NS" rollout status "deploy/$RUNNER_DEPLOY" --timeout=300s

echo "== TestKubeSandboxE2E (required, marker-checked)"
# A marker left by an earlier run in a reused evidence dir must never
# satisfy the grep below for a test that did not run this time.
rm -f "$EVIDENCE_DIR/ARTEX_E2E_REAL_KUBE=PASS.txt"
if ! ARTEX_SANDBOX_KUBE_E2E=1 \
  ARTEX_E2E_REAL_REQUIRED=1 \
  ARTEX_RUNNER_TOKEN="$RUNNER_TOKEN" \
  ARTEX_E2E_NAMESPACE="$NS" \
  ARTEX_E2E_KUBECONTEXT="$CTX" \
  ARTEX_E2E_INTERNET=1 \
  ARTEX_E2E_EVIDENCE_DIR="$EVIDENCE_DIR" \
  go test -v -count=1 -timeout 20m -run 'TestKubeSandboxE2E' ./sandbox/; then
  diagnostics
  exit 1
fi
grep -qx 'ARTEX_E2E_REAL_KUBE=PASS' "$EVIDENCE_DIR/ARTEX_E2E_REAL_KUBE=PASS.txt"
echo "ARTEX_E2E_REAL_KUBE=PASS (marker verified)"
