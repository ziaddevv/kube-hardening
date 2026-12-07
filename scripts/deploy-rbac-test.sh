#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="${KIND_CLUSTER_NAME:-security-lab}"
KUBE_CONTEXT="kind-${CLUSTER_NAME}"
IMAGE="kube-hardening/rbac-test-worker:v0.1.0"

echo "==> Tidying Go module for rbac-test-worker"
(cd "${ROOT_DIR}/applications/rbac-test" && go mod tidy)

echo "==> Building ${IMAGE}"
docker build -t "${IMAGE}" "${ROOT_DIR}/applications/rbac-test"

echo "==> Loading ${IMAGE} into kind cluster ${CLUSTER_NAME}"
if ! kind load docker-image "${IMAGE}" --name "${CLUSTER_NAME}"; then
  echo "kind load failed; importing via ctr into kind nodes..."
  for node in $(kind get nodes --name "${CLUSTER_NAME}"); do
    docker save "${IMAGE}" | docker exec -i "${node}" ctr --namespace=k8s.io images import --digests -
  done
fi

echo "==> Applying controlled RBAC test manifests in namespace argus-rbac-test"
kubectl --context "${KUBE_CONTEXT}" apply -f "${ROOT_DIR}/applications/rbac-test/manifests/"

echo "==> Waiting for all 6 argus-rbac-test deployments to become Ready"
for dep in inventory-reader pod-observer config-writer rare-worker shared-worker-a shared-worker-b; do
  kubectl --context "${KUBE_CONTEXT}" -n argus-rbac-test rollout status "deployment/${dep}" --timeout=2m
done

kubectl --context "${KUBE_CONTEXT}" -n argus-rbac-test get pods -o wide
