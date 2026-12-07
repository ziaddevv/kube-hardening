#!/usr/bin/env bash
set -euo pipefail

# Controlled RBAC Drift Scenario Driver (Scenarios G & H) in isolated namespace argus-rbac-test.
# Usage:
#   ./scripts/run-rbac-scenarios.sh --trigger-config-drift
#   ./scripts/run-rbac-scenarios.sh --trigger-runtime-drift
#   ./scripts/run-rbac-scenarios.sh --cleanup

CLUSTER_NAME="${KIND_CLUSTER_NAME:-security-lab}"
KUBE_CONTEXT="kind-${CLUSTER_NAME}"
NS="argus-rbac-test"

case "${1:-}" in
  --trigger-config-drift)
    echo "==> Scenario G: Applying temporary RBAC configuration drift Role + RoleBinding in ${NS}"
    kubectl --context "${KUBE_CONTEXT}" apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: drift-test-extra-role
  namespace: argus-rbac-test
  labels:
    app.kubernetes.io/part-of: argus-rbac-test
    argus.security/scenario: "scenario-g-config-drift"
rules:
  - apiGroups: [""]
    resources: ["endpoints"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: drift-test-extra-binding
  namespace: argus-rbac-test
  labels:
    app.kubernetes.io/part-of: argus-rbac-test
    argus.security/scenario: "scenario-g-config-drift"
subjects:
  - kind: ServiceAccount
    name: inventory-reader
    namespace: argus-rbac-test
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: drift-test-extra-role
EOF
    ;;

  --trigger-runtime-drift)
    echo "==> Scenario H: Enabling RARE_EVENT_ENABLED=true on deployment/rare-worker in ${NS}"
    kubectl --context "${KUBE_CONTEXT}" -n "${NS}" set env deployment/rare-worker RARE_EVENT_ENABLED=true
    kubectl --context "${KUBE_CONTEXT}" -n "${NS}" rollout status deployment/rare-worker --timeout=90s
    ;;

  --cleanup)
    echo "==> Cleaning up Scenario G & H drift triggers in ${NS}"
    kubectl --context "${KUBE_CONTEXT}" -n "${NS}" delete rolebinding drift-test-extra-binding --ignore-not-found
    kubectl --context "${KUBE_CONTEXT}" -n "${NS}" delete role drift-test-extra-role --ignore-not-found
    kubectl --context "${KUBE_CONTEXT}" -n "${NS}" set env deployment/rare-worker RARE_EVENT_ENABLED=false
    kubectl --context "${KUBE_CONTEXT}" -n "${NS}" rollout status deployment/rare-worker --timeout=90s
    ;;

  *)
    echo "Usage: $0 [--trigger-config-drift | --trigger-runtime-drift | --cleanup]" >&2
    exit 1
    ;;
esac
