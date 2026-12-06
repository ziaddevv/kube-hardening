#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

NS="${KUBE_HARDENING_NAMESPACE:-kube-hardening}"
SECRET_NAME="postgres-credentials"
API_SECRET_NAME="postgres-api-credentials"
RO_USER="${POSTGRES_RO_USER:-kube_hardening_ro}"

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
  log "Secret '${NS}/${SECRET_NAME}' already exists; preserving existing collector credentials."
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

if kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${API_SECRET_NAME}" >/dev/null 2>&1; then
  log "Secret '${NS}/${API_SECRET_NAME}' already exists; preserving existing read-only API credentials."
else
  log "Generating dedicated read-only API credentials in Kubernetes Secret '${NS}/${API_SECRET_NAME}'..."
  RO_PASS="$(openssl rand -hex 20)"
  RO_DSN="postgres://${RO_USER}:${RO_PASS}@postgres.${NS}.svc.cluster.local:5432/${POSTGRES_DB}?sslmode=disable"

  kubectl --context "${KUBE_CONTEXT}" -n "${NS}" create secret generic "${API_SECRET_NAME}" \
    --from-literal="RO_DB_USER=${RO_USER}" \
    --from-literal="RO_DB_PASSWORD=${RO_PASS}" \
    --from-literal="DATABASE_URL=${RO_DSN}" >/dev/null
fi

log "Applying PostgreSQL declarative manifests..."
kubectl --context "${KUBE_CONTEXT}" apply -f "${REPO_ROOT}/deployments/postgres/"

log "Waiting for StatefulSet/postgres rollout..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" rollout status statefulset/postgres --timeout=3m

log "Ensuring dedicated read-only PostgreSQL role '${RO_USER}' has strictly SELECT-only permissions..."
RO_PASS_LIVE="$(kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${API_SECRET_NAME}" -o jsonpath='{.data.RO_DB_PASSWORD}' | base64 -d)"
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec -i postgres-0 -- sh -c '
  RO_PASS="$(cat)"
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" \
    -v ro_user="'"${RO_USER}"'" \
    -v ro_pass="${RO_PASS}" \
    -v db_name="$POSTGRES_DB" <<-EOSQL
    SELECT format('\''CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION'\'', :'\''ro_user'\'', :'\''ro_pass'\'')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'\''ro_user'\'')\gexec
    SELECT format('\''ALTER ROLE %I WITH PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION'\'', :'\''ro_user'\'', :'\''ro_pass'\'')\gexec
    SELECT format('\''GRANT CONNECT ON DATABASE %I TO %I'\'', :'\''db_name'\'', :'\''ro_user'\'')\gexec
EOSQL
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v ro_user="'"${RO_USER}"'" \
    -v app_user="$APP_DB_USER" <<-EOSQL
    SELECT format('\''REVOKE CREATE ON SCHEMA public FROM %I'\'', :'\''ro_user'\'')\gexec
    SELECT format('\''GRANT USAGE ON SCHEMA public TO %I'\'', :'\''ro_user'\'')\gexec
    SELECT format('\''GRANT SELECT ON ALL TABLES IN SCHEMA public TO %I'\'', :'\''ro_user'\'')\gexec
    SELECT format('\''ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT ON TABLES TO %I'\'', :'\''app_user'\'', :'\''ro_user'\'')\gexec
EOSQL
' <<< "${RO_PASS_LIVE}"

log "Verifying PostgreSQL roles (app user + read-only API user)..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec postgres-0 -- sh -c \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname IN ('\''$APP_DB_USER'\'', '\''"'"${RO_USER}"'"'\'') ORDER BY rolname;"'

log "PostgreSQL deployment and read-only role ready."
