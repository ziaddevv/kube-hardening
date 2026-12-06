#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

SAMPLES_DIR="${REPO_ROOT}/data/samples"
mkdir -p "${SAMPLES_DIR}"

HUBBLE_PORT=14246
PROBE_POD="external-traffic-probe"
PF_PID=""
OBS_PID=""

cleanup() {
  if [[ -n "${OBS_PID}" ]]; then
    kill "${OBS_PID}" >/dev/null 2>&1 || true
    wait "${OBS_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${PF_PID}" ]]; then
    kill "${PF_PID}" >/dev/null 2>&1 || true
    wait "${PF_PID}" >/dev/null 2>&1 || true
  fi
  kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" delete pod "${PROBE_POD}" \
    --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== Connecting to Hubble Relay (${KUBE_CONTEXT}) ==="
kubectl --context "${KUBE_CONTEXT}" -n kube-system port-forward svc/hubble-relay "${HUBBLE_PORT}:80" >/dev/null 2>&1 &
PF_PID=$!

for _ in $(seq 1 20); do
  if hubble status --server "localhost:${HUBBLE_PORT}" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
hubble status --server "localhost:${HUBBLE_PORT}"

# 1. Capture bounded sample of live Online Boutique flows (unfiltered by internal/external destination)
FLOWS_FILE="${SAMPLES_DIR}/flows.jsonl"
FLOW_LIMIT=250
echo "=== Capturing up to ${FLOW_LIMIT} live Hubble flows from namespace '${ONLINE_BOUTIQUE_NAMESPACE}' -> data/samples/flows.jsonl ==="
set +o pipefail
timeout 30s hubble observe \
  --server "localhost:${HUBBLE_PORT}" \
  --namespace "${ONLINE_BOUTIQUE_NAMESPACE}" \
  --follow \
  -o json 2>/dev/null | head -n "${FLOW_LIMIT}" > "${FLOWS_FILE}"
set -o pipefail

FLOW_COUNT="$(wc -l < "${FLOWS_FILE}" | tr -d ' ')"
if [[ "${FLOW_COUNT}" -eq 0 ]]; then
  echo "ERROR: Captured 0 flows in ${FLOWS_FILE}." >&2
  exit 1
fi
jq -e 'select(.flow != null)' "${FLOWS_FILE}" >/dev/null
echo "Captured ${FLOW_COUNT} valid JSONL flow events in ${FLOWS_FILE}."

# 2. Generate small controlled benign external traffic from a temporary probe pod and capture flows
EXT_FLOWS_FILE="${SAMPLES_DIR}/external-flows.jsonl"
echo "=== Testing external egress visibility with temporary pod '${PROBE_POD}' -> data/samples/external-flows.jsonl ==="
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" delete pod "${PROBE_POD}" \
  --ignore-not-found --wait=true >/dev/null 2>&1 || true

# Start Hubble observer scoped to the probe pod before traffic starts
hubble observe \
  --server "localhost:${HUBBLE_PORT}" \
  --pod "${ONLINE_BOUTIQUE_NAMESPACE}/${PROBE_POD}" \
  --follow \
  -o json > "${EXT_FLOWS_FILE}" 2>/dev/null &
OBS_PID=$!
sleep 2

# Reuse the pinned busybox image already present in the Online Boutique deployment
BUSYBOX_IMAGE="busybox:1.38.0@sha256:dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616"
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" run "${PROBE_POD}" \
  --image="${BUSYBOX_IMAGE}" \
  --restart=Never \
  --labels="app=${PROBE_POD},purpose=phase1-egress-verification" \
  --command -- sh -c '
    nslookup example.com || true
    wget -T 5 -qO /dev/null http://example.com || true
    wget -T 5 -qO /dev/null http://1.1.1.1 || true
    sleep 3
  ' >/dev/null

kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" wait \
  --for=jsonpath='{.status.phase}'=Succeeded "pod/${PROBE_POD}" --timeout=60s || true
sleep 3

kill "${OBS_PID}" >/dev/null 2>&1 || true
wait "${OBS_PID}" >/dev/null 2>&1 || true
OBS_PID=""

# Bound external flows file to at most 100 events
if [[ "$(wc -l < "${EXT_FLOWS_FILE}" | tr -d ' ')" -gt 100 ]]; then
  head -n 100 "${EXT_FLOWS_FILE}" > "${EXT_FLOWS_FILE}.tmp"
  mv "${EXT_FLOWS_FILE}.tmp" "${EXT_FLOWS_FILE}"
fi

# Delete temporary probe pod before capturing static configs so it does not pollute configs.json
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" delete pod "${PROBE_POD}" \
  --ignore-not-found --wait=true >/dev/null 2>&1 || true

EXT_COUNT="$(wc -l < "${EXT_FLOWS_FILE}" | tr -d ' ')"
if [[ "${EXT_COUNT}" -eq 0 ]]; then
  echo "ERROR: Captured 0 external flows in ${EXT_FLOWS_FILE}." >&2
  exit 1
fi
jq -e 'select(.flow != null)' "${EXT_FLOWS_FILE}" >/dev/null
echo "Captured ${EXT_COUNT} valid JSONL external probe flow events in ${EXT_FLOWS_FILE}."

# 3. Collect sanitized Kubernetes resource configurations from 'boutique' (explicitly excluding Secrets)
CONFIGS_FILE="${SAMPLES_DIR}/configs.json"
echo "=== Collecting sanitized Kubernetes configurations from '${ONLINE_BOUTIQUE_NAMESPACE}' -> data/samples/configs.json ==="
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" get \
  deployments.apps,replicasets.apps,pods,services,endpointslices.discovery.k8s.io,networkpolicies.networking.k8s.io,serviceaccounts,configmaps \
  -o json \
  | jq '
    .items |= map(
      del(.metadata.managedFields)
      | if .metadata.annotations then
          .metadata.annotations |= del(.["kubectl.kubernetes.io/last-applied-configuration"])
        else . end
      | walk(
          if type == "object" and has("name") and has("value") and (.name | type == "string") and (.name | test("(?i)(password|secret|token|api_key|private_key|credential)")) then
            .value = "<REDACTED>"
          else . end
        )
    )
    | {
        capturedAt: (now | todate),
        clusterContext: $ctx,
        namespace: $ns,
        excludedResourceTypes: ["Secret"],
        itemCount: (.items | length),
        items: .items
      }
  ' --arg ctx "${KUBE_CONTEXT}" --arg ns "${ONLINE_BOUTIQUE_NAMESPACE}" > "${CONFIGS_FILE}"

# Verify no Secret objects were included
if jq -e '.items[] | select(.kind == "Secret")' "${CONFIGS_FILE}" >/dev/null 2>&1; then
  echo "ERROR: Secret object detected in ${CONFIGS_FILE}!" >&2
  exit 1
fi
ITEM_COUNT="$(jq '.itemCount' "${CONFIGS_FILE}")"
echo "Saved ${ITEM_COUNT} sanitized Kubernetes objects in ${CONFIGS_FILE}."

# 4. Collect namespace and Cilium policy/endpoint metadata separately
CILIUM_META_FILE="${SAMPLES_DIR}/cilium-metadata.json"
echo "=== Collecting namespace and Cilium metadata -> data/samples/cilium-metadata.json ==="
NS_JSON="$(kubectl --context "${KUBE_CONTEXT}" get namespace "${ONLINE_BOUTIQUE_NAMESPACE}" -o json | jq 'del(.metadata.managedFields)')"
CNP_JSON="$(kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" get ciliumnetworkpolicies.cilium.io -o json | jq '.items | map(del(.metadata.managedFields))')"
CCNP_JSON="$(kubectl --context "${KUBE_CONTEXT}" get ciliumclusterwidenetworkpolicies.cilium.io -o json | jq '.items | map(del(.metadata.managedFields))')"
CEP_JSON="$(kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" get ciliumendpoints.cilium.io -o json | jq '.items | map(del(.metadata.managedFields))')"

jq -n \
  --arg ctx "${KUBE_CONTEXT}" \
  --arg ns "${ONLINE_BOUTIQUE_NAMESPACE}" \
  --argjson namespaceObj "${NS_JSON}" \
  --argjson cnp "${CNP_JSON}" \
  --argjson ccnp "${CCNP_JSON}" \
  --argjson cep "${CEP_JSON}" \
  '{
    capturedAt: (now | todate),
    clusterContext: $ctx,
    namespace: $namespaceObj,
    ciliumNetworkPolicies: $cnp,
    ciliumClusterwideNetworkPolicies: $ccnp,
    ciliumEndpoints: $cep
  }' > "${CILIUM_META_FILE}"

echo "Saved Cilium metadata in ${CILIUM_META_FILE}."
ls -lh "${SAMPLES_DIR}"
