#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/infrastructure/versions.env"

NS="${KUBE_HARDENING_NAMESPACE:-kube-hardening}"
IMAGE="${GOV_IMAGE:-kube-hardening/governance:v0.1.0}"
OP_SECRET="argus-governance-operator-token"

log() {
  echo "[deploy-governance] $*"
}

log "Ensuring namespace '${NS}' and allowlisted RBAC test namespace 'argus-rbac-test' exist..."
kubectl --context "${KUBE_CONTEXT}" get namespace "${NS}" >/dev/null
kubectl --context "${KUBE_CONTEXT}" get namespace argus-rbac-test >/dev/null

log "Ensuring operator token Secret '${OP_SECRET}' exists (never printed or committed)..."
if ! kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${OP_SECRET}" >/dev/null 2>&1; then
  OP_TOKEN="$(openssl rand -hex 24)"
  kubectl --context "${KUBE_CONTEXT}" -n "${NS}" create secret generic "${OP_SECRET}" \
    --from-literal="ARGUS_OPERATOR_TOKEN=${OP_TOKEN}" >/dev/null
  unset OP_TOKEN
  log "Created Secret '${OP_SECRET}' in '${NS}'."
else
  log "Reusing existing Secret '${OP_SECRET}' in '${NS}'."
fi

log "Initializing RBAC GitOps directory in argus-gitops-0 (if absent)..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec argus-gitops-0 -- sh -c '
  set -e
  REPO=/var/lib/argus-gitops/argus-policies.git
  TARGET="clusters/security-lab/namespaces/argus-rbac-test/rbac/.gitkeep"
  if ! git --git-dir="$REPO" ls-tree -r --name-only main | grep -qx "$TARGET"; then
    TMP=$(mktemp -d)
    trap "rm -rf $TMP" EXIT
    git clone "$REPO" "$TMP" >/dev/null 2>&1
    cd "$TMP"
    git config user.name "Argus Governance Init"
    git config user.email "argus-governance@kube-hardening.local"
    mkdir -p "$(dirname "$TARGET")"
    printf "# Argus Phase 7C RBAC GitOps directory (argus-rbac-test only)\n" > "$TARGET"
    git add "$TARGET"
    git commit -m "chore(gitops): initialize argus-rbac-test rbac directory" >/dev/null
    git push origin main >/dev/null 2>&1
    echo "initialized $TARGET"
  else
    echo "already initialized $TARGET"
  fi
'

log "Building governance container image ${IMAGE}..."
docker build -f "${ROOT_DIR}/collector/Dockerfile.governance" -t "${IMAGE}" "${ROOT_DIR}/collector"

log "Loading ${IMAGE} into kind cluster '${KIND_CLUSTER_NAME}' nodes..."
for node in $(kind get nodes --name "${KIND_CLUSTER_NAME}"); do
  docker save "${IMAGE}" | docker exec -i "${node}" ctr --namespace=k8s.io images import --digests - >/dev/null
done

log "Applying restricted Argo CD AppProject & Application for argus-rbac-test RBAC..."
kubectl --context "${KUBE_CONTEXT}" apply -f "${ROOT_DIR}/deployments/gitops/argocd-rbac-app.yaml"

log "Applying Argus Governance RBAC, Deployment, and Service..."
kubectl --context "${KUBE_CONTEXT}" apply -f "${ROOT_DIR}/deployments/governance/rbac.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${ROOT_DIR}/deployments/governance/service.yaml"
kubectl --context "${KUBE_CONTEXT}" apply -f "${ROOT_DIR}/deployments/governance/deployment.yaml"

log "Waiting for governance rollout in '${NS}'..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" rollout restart deployment/governance >/dev/null 2>&1 || true
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" rollout status deployment/governance --timeout=120s

log "Checking governance health and Argo CD RBAC Application status..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get pods -l app.kubernetes.io/name=governance
kubectl --context "${KUBE_CONTEXT}" -n "${ARGOCD_NAMESPACE}" get application argus-rbac-test-rbac -o wide || true

log "Argus Governance deployment complete."
