#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

log() {
  printf '\n[%s] %s\n' "$(date '+%H:%M:%S')" "$*"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required command '$1' is not installed or not in PATH." >&2
    exit 1
  fi
}

log "Checking required tools..."
for cmd in docker kind kubectl helm cilium hubble curl jq; do
  require_cmd "$cmd"
done

docker info >/dev/null 2>&1 || {
  echo "ERROR: Docker daemon is not accessible." >&2
  exit 1
}

# 1. Create kind cluster if it does not already exist
if kind get clusters 2>/dev/null | grep -qx "${KIND_CLUSTER_NAME}"; then
  log "kind cluster '${KIND_CLUSTER_NAME}' already exists; skipping creation."
else
  log "Creating kind cluster '${KIND_CLUSTER_NAME}' from infrastructure/kind/cluster.yaml..."
  # Unset loopback HTTP(S)_PROXY vars before kind create so kind does not inject
  # unreachable host-loopback proxy addresses into the node containers' containerd.
  KIND_ENV_ARGS=()
  for var in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
    val="${!var:-}"
    if [[ "${val}" =~ ^https?://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$ ]]; then
      KIND_ENV_ARGS+=(-u "${var}")
    fi
  done
  env "${KIND_ENV_ARGS[@]}" kind create cluster \
    --name "${KIND_CLUSTER_NAME}" \
    --config "${REPO_ROOT}/infrastructure/kind/cluster.yaml"
fi

# Verify kubectl context exists
kubectl config get-contexts "${KUBE_CONTEXT}" >/dev/null 2>&1 || {
  echo "ERROR: Expected kubectl context '${KUBE_CONTEXT}' not found." >&2
  exit 1
}

# 2. Install or upgrade Cilium with Hubble & Hubble Relay via Helm
log "Adding/updating Cilium Helm repository..."
helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm repo update cilium >/dev/null

log "Installing/upgrading Cilium ${CILIUM_VERSION} in kube-system (context: ${KUBE_CONTEXT})..."
helm upgrade --install cilium cilium/cilium \
  --kube-context "${KUBE_CONTEXT}" \
  --namespace kube-system \
  --version "${CILIUM_VERSION}" \
  -f "${REPO_ROOT}/infrastructure/cilium/values.yaml" \
  --wait \
  --timeout 10m

log "Waiting for all Kubernetes nodes to become Ready..."
kubectl --context "${KUBE_CONTEXT}" wait --for=condition=Ready nodes --all --timeout=5m

log "Waiting for Cilium and Hubble Relay to report healthy..."
cilium status --context "${KUBE_CONTEXT}" --wait --wait-duration 5m

# 3. Install Argo CD in dedicated namespace
log "Ensuring namespace '${ARGOCD_NAMESPACE}' exists..."
kubectl --context "${KUBE_CONTEXT}" create namespace "${ARGOCD_NAMESPACE}" \
  --dry-run=client -o yaml | kubectl --context "${KUBE_CONTEXT}" apply -f -

ARGOCD_MANIFEST_URL="https://raw.githubusercontent.com/argoproj/argo-cd/${ARGOCD_VERSION}/manifests/install.yaml"
log "Installing Argo CD ${ARGOCD_VERSION} from ${ARGOCD_MANIFEST_URL}..."
kubectl --context "${KUBE_CONTEXT}" apply --server-side --force-conflicts \
  -n "${ARGOCD_NAMESPACE}" \
  -f "${ARGOCD_MANIFEST_URL}"

log "Waiting for Argo CD core deployments to become available..."
for deploy in argocd-server argocd-repo-server argocd-applicationset-controller argocd-dex-server argocd-notifications-controller argocd-redis; do
  if kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get deployment "${deploy}" >/dev/null 2>&1; then
    kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" rollout status "deployment/${deploy}" --timeout=5m
  fi
done
kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" rollout status statefulset/argocd-application-controller --timeout=5m

# 4. Apply declarative Argo CD Application for Online Boutique
log "Applying Argo CD Application for Online Boutique (${ONLINE_BOUTIQUE_VERSION})..."
kubectl --context "${KUBE_CONTEXT}" apply -f "${REPO_ROOT}/infrastructure/argocd/application.yaml"

log "Waiting for Argo CD to sync Online Boutique into namespace '${ONLINE_BOUTIQUE_NAMESPACE}'..."
for i in $(seq 1 60); do
  sync_status="$(kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get application online-boutique -o jsonpath='{.status.sync.status}' 2>/dev/null || true)"
  health_status="$(kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get application online-boutique -o jsonpath='{.status.health.status}' 2>/dev/null || true)"
  echo "  [${i}/60] online-boutique: sync=${sync_status:-Pending}, health=${health_status:-Pending}"
  if [[ "${sync_status}" == "Synced" && "${health_status}" == "Healthy" ]]; then
    break
  fi
  sleep 10
done

log "Checking Online Boutique deployments rollout status..."
kubectl --context "${KUBE_CONTEXT}" -n "${ONLINE_BOUTIQUE_NAMESPACE}" wait \
  --for=condition=Available deployment --all --timeout=5m

log "Phase 1 infrastructure bootstrap complete!"
echo "Run './scripts/verify.sh' to perform full environment verification."
