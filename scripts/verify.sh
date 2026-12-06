#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

pass() { printf '  [PASS] %s\n' "$*"; }
fail() { printf '  [FAIL] %s\n' "$*" >&2; exit 1; }
section() { printf '\n=== %s ===\n' "$*"; }

section "1. Kubernetes Cluster & Nodes (${KUBE_CONTEXT})"
kubectl config get-contexts "${KUBE_CONTEXT}" >/dev/null 2>&1 || fail "Context ${KUBE_CONTEXT} not found"
kubectl --context "${KUBE_CONTEXT}" get nodes -o wide
NOT_READY="$(kubectl --context "${KUBE_CONTEXT}" get nodes --no-headers | awk '$2 != "Ready" {print $1}')"
if [[ -n "${NOT_READY}" ]]; then
  fail "Nodes not Ready: ${NOT_READY}"
fi
NODE_COUNT="$(kubectl --context "${KUBE_CONTEXT}" get nodes --no-headers | wc -l | tr -d ' ')"
pass "All ${NODE_COUNT} nodes are Ready."

section "2. Cilium & Hubble Relay Status"
cilium status --context "${KUBE_CONTEXT}"
kubectl --context "${KUBE_CONTEXT}" -n kube-system get pods -l 'k8s-app in (cilium,hubble-relay)' -o wide
pass "Cilium and Hubble Relay are healthy."

section "3. Hubble CLI Connectivity & Live Flows"
HUBBLE_PORT=14245
kubectl --context "${KUBE_CONTEXT}" -n kube-system port-forward svc/hubble-relay "${HUBBLE_PORT}:80" >/dev/null 2>&1 &
PIDS+=($!)
for _ in $(seq 1 20); do
  if hubble status --server "localhost:${HUBBLE_PORT}" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
hubble status --server "localhost:${HUBBLE_PORT}" || fail "Cannot connect to Hubble Relay on localhost:${HUBBLE_PORT}"
FLOW_SAMPLE="$(hubble observe --server "localhost:${HUBBLE_PORT}" --namespace "${ONLINE_BOUTIQUE_NAMESPACE}" --last 10 -o compact 2>/dev/null || true)"
if [[ -z "${FLOW_SAMPLE}" ]]; then
  fail "No live Hubble flows observed in namespace '${ONLINE_BOUTIQUE_NAMESPACE}'"
fi
echo "${FLOW_SAMPLE}"
pass "Hubble CLI connected to Relay and retrieved live flows from '${ONLINE_BOUTIQUE_NAMESPACE}'."

section "4. Argo CD Status & Local Access"
kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get pods
kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get applications.argoproj.io online-boutique
SYNC_STATUS="$(kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get application online-boutique -o jsonpath='{.status.sync.status}')"
HEALTH_STATUS="$(kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get application online-boutique -o jsonpath='{.status.health.status}')"
[[ "${SYNC_STATUS}" == "Synced" ]] || fail "Argo CD Application sync status is '${SYNC_STATUS}' (expected Synced)"
[[ "${HEALTH_STATUS}" == "Healthy" ]] || fail "Argo CD Application health status is '${HEALTH_STATUS}' (expected Healthy)"

ARGOCD_PORT=18443
kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" port-forward svc/argocd-server "${ARGOCD_PORT}:443" >/dev/null 2>&1 &
PIDS+=($!)
ARGOCD_HTTP=""
for _ in $(seq 1 15); do
  ARGOCD_HTTP="$(curl --noproxy 'localhost,127.0.0.1' -sk -o /dev/null -w '%{http_code}' "https://localhost:${ARGOCD_PORT}/" || true)"
  if [[ "${ARGOCD_HTTP}" == "200" || "${ARGOCD_HTTP}" == "307" ]]; then
    break
  fi
  sleep 1
done
[[ "${ARGOCD_HTTP}" == "200" || "${ARGOCD_HTTP}" == "307" ]] || fail "Argo CD UI not reachable via port-forward (HTTP ${ARGOCD_HTTP})"
pass "Argo CD is healthy, reachable locally (HTTP ${ARGOCD_HTTP}), and manages online-boutique (${SYNC_STATUS}/${HEALTH_STATUS})."

section "5. Online Boutique Workloads & Frontend Reachability"
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" get deployments,pods,svc
EXPECTED_DEPLOYMENTS=(
  adservice cartservice checkoutservice currencyservice emailservice
  frontend loadgenerator paymentservice productcatalogservice
  recommendationservice redis-cart shippingservice
)
for deploy in "${EXPECTED_DEPLOYMENTS[@]}"; do
  ready="$(kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" get deployment "${deploy}" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo 0)"
  if [[ "${ready:-0}" -lt 1 ]]; then
    fail "Deployment '${deploy}' has readyReplicas=${ready:-0}"
  fi
done
pass "All ${#EXPECTED_DEPLOYMENTS[@]} Online Boutique deployments are Ready."

FRONTEND_PORT=18080
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" port-forward svc/frontend "${FRONTEND_PORT}:80" >/dev/null 2>&1 &
PIDS+=($!)
FRONTEND_HTTP=""
for _ in $(seq 1 15); do
  FRONTEND_HTTP="$(curl --noproxy 'localhost,127.0.0.1' -s -o /dev/null -w '%{http_code}' "http://localhost:${FRONTEND_PORT}/" || true)"
  if [[ "${FRONTEND_HTTP}" == "200" ]]; then
    break
  fi
  sleep 1
done
[[ "${FRONTEND_HTTP}" == "200" ]] || fail "Online Boutique frontend returned HTTP ${FRONTEND_HTTP} (expected 200)"
pass "Online Boutique frontend is reachable via local port-forward (HTTP ${FRONTEND_HTTP})."

section "6. Load Generator Traffic Verification"
LOADGEN_LOGS="$(kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" logs deployment/loadgenerator --tail=20 2>/dev/null || true)"
echo "${LOADGEN_LOGS}"
if [[ -z "${LOADGEN_LOGS}" ]]; then
  fail "Load generator produced no logs"
fi
pass "Load generator is running and producing traffic."

section "7. Collected Sample Artifacts Check"
for f in data/samples/flows.jsonl data/samples/external-flows.jsonl data/samples/configs.json data/samples/cilium-metadata.json; do
  if [[ -s "${REPO_ROOT}/${f}" ]]; then
    pass "Found non-empty sample file: ${f} ($(du -h "${REPO_ROOT}/${f}" | awk '{print $1}'))"
  else
    echo "  [WARN] Sample file not yet generated or empty: ${f} (run ./scripts/collect-samples.sh)"
  fi
done

printf '\nAll Phase 1 verification checks passed!\n'
