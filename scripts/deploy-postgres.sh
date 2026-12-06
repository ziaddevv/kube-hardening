#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

NS="${KUBE_HARDENING_NAMESPACE:-kube-hardening}"
SECRET_NAME="postgres-credentials"

log() {
  printf '\n[%s] %s\n' "$(date '+%H:%M:%S')" "$*"
}

kubectl config get-contexts "${KUBE_CONTEXT}" >/dev/null 2>&1 || {
  echo "ERROR: Expected kubectl context '${KUBE_CONTEXT}' not found." >&2
  exit 1
}

log "Ensuring namespace '${NS}' exists..."
kubectl --context "${KUBE_CONTEXT}" apply -f "${REPO_ROOT}/deployments/collector/namespace.yaml"

if kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${SECRET_NAME}" >/dev/null 2>&1; then
  log "Secret '${NS}/${SECRET_NAME}' already exists; preserving existing credentials."
else
  log "Generating random PostgreSQL credentials in Kubernetes Secret '${NS}/${SECRET_NAME}'..."
  ADMIN_PASS="$(openssl rand -hex 20)"
  APP_PASS="$(openssl rand -hex 20)"
  APP_DSN="postgres://${POSTGRES_APP_USER}:${APP_PASS}@postgres.${NS}.svc.cluster.local:5432/${POSTGRES_DB}?sslmode=disable"

  kubectl --context "${KUBE_CONTEXT}" -n "${NS}" create secret generic "${SECRET_NAME}" \
    --from-literal="POSTGRES_DB=${POSTGRES_DB}" \
    --from-literal="POSTGRES_ADMIN_USER=postgres" \
    --from-literal="POSTGRES_ADMIN_PASSWORD=${ADMIN_PASS}" \
    --from-literal="APP_DB_USER=${POSTGRES_APP_USER}" \
    --from-literal="APP_DB_PASSWORD=${APP_PASS}" \
    --from-literal="DATABASE_URL=${APP_DSN}" >/dev/null
fi

log "Applying PostgreSQL declarative manifests..."
kubectl --context "${KUBE_CONTEXT}" apply -f "${REPO_ROOT}/deployments/postgres/"

log "Waiting for StatefulSet/postgres rollout..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" rollout status statefulset/postgres --timeout=3m

log "Verifying PostgreSQL connectivity and non-superuser application role..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get pvc,pod,svc,networkpolicy -l app.kubernetes.io/name=postgres
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec postgres-0 -- sh -c \
  'psql -U "$APP_DB_USER" -d "$POSTGRES_DB" -c "SELECT current_user, current_database(), rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user;"'

log "PostgreSQL deployment ready."
