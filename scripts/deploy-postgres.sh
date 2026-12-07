#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

NS="${KUBE_HARDENING_NAMESPACE:-kube-hardening}"
SECRET_NAME="postgres-credentials"
API_SECRET_NAME="postgres-api-credentials"
AI_SECRET_NAME="postgres-ai-credentials"
GOV_SECRET_NAME="postgres-gov-credentials"
RO_USER="${POSTGRES_RO_USER:-kube_hardening_ro}"
AI_USER="${POSTGRES_AI_USER:-kube_hardening_ai}"
AI_SCHEMA="${POSTGRES_AI_SCHEMA:-argus_ai}"
GOV_USER="${POSTGRES_GOV_USER:-kube_hardening_gov}"
GOV_SCHEMA="${POSTGRES_GOV_SCHEMA:-argus_gov}"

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

if kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${AI_SECRET_NAME}" >/dev/null 2>&1; then
  log "Secret '${NS}/${AI_SECRET_NAME}' already exists; preserving existing AI engine credentials."
else
  log "Generating dedicated AI engine credentials in Kubernetes Secret '${NS}/${AI_SECRET_NAME}'..."
  AI_PASS="$(openssl rand -hex 20)"
  AI_DSN="postgres://${AI_USER}:${AI_PASS}@postgres.${NS}.svc.cluster.local:5432/${POSTGRES_DB}?sslmode=disable"

  kubectl --context "${KUBE_CONTEXT}" -n "${NS}" create secret generic "${AI_SECRET_NAME}" \
    --from-literal="AI_DB_USER=${AI_USER}" \
    --from-literal="AI_DB_PASSWORD=${AI_PASS}" \
    --from-literal="AI_DB_SCHEMA=${AI_SCHEMA}" \
    --from-literal="DATABASE_URL=${AI_DSN}" >/dev/null
fi

if kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${GOV_SECRET_NAME}" >/dev/null 2>&1; then
  log "Secret '${NS}/${GOV_SECRET_NAME}' already exists; preserving existing governance credentials."
else
  log "Generating dedicated governance credentials in Kubernetes Secret '${NS}/${GOV_SECRET_NAME}'..."
  GOV_PASS="$(openssl rand -hex 20)"
  GOV_DSN="postgres://${GOV_USER}:${GOV_PASS}@postgres.${NS}.svc.cluster.local:5432/${POSTGRES_DB}?sslmode=disable"

  kubectl --context "${KUBE_CONTEXT}" -n "${NS}" create secret generic "${GOV_SECRET_NAME}" \
    --from-literal="GOV_DB_USER=${GOV_USER}" \
    --from-literal="GOV_DB_PASSWORD=${GOV_PASS}" \
    --from-literal="GOV_DB_SCHEMA=${GOV_SCHEMA}" \
    --from-literal="DATABASE_URL=${GOV_DSN}" >/dev/null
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

log "Ensuring dedicated AI engine role '${AI_USER}' owns isolated schema '${AI_SCHEMA}' with zero write/read access to public collector tables..."
AI_PASS_LIVE="$(kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${AI_SECRET_NAME}" -o jsonpath='{.data.AI_DB_PASSWORD}' | base64 -d)"
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec -i postgres-0 -- sh -c '
  AI_PASS="$(cat)"
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" \
    -v ai_user="'"${AI_USER}"'" \
    -v ai_pass="${AI_PASS}" \
    -v db_name="$POSTGRES_DB" <<-EOSQL
    SELECT format('\''CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION'\'', :'\''ai_user'\'', :'\''ai_pass'\'')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'\''ai_user'\'')\gexec
    SELECT format('\''ALTER ROLE %I WITH PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION'\'', :'\''ai_user'\'', :'\''ai_pass'\'')\gexec
    SELECT format('\''GRANT CONNECT ON DATABASE %I TO %I'\'', :'\''db_name'\'', :'\''ai_user'\'')\gexec
EOSQL
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v ai_user="'"${AI_USER}"'" \
    -v ai_schema="'"${AI_SCHEMA}"'" <<-EOSQL
    SELECT format('\''CREATE SCHEMA IF NOT EXISTS %I AUTHORIZATION %I'\'', :'\''ai_schema'\'', :'\''ai_user'\'')\gexec
    SELECT format('\''ALTER ROLE %I IN DATABASE %I SET search_path = %I'\'', :'\''ai_user'\'', current_database(), :'\''ai_schema'\'')\gexec
    SELECT format('\''REVOKE ALL ON SCHEMA public FROM %I'\'', :'\''ai_user'\'')\gexec
    SELECT format('\''REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I'\'', :'\''ai_user'\'')\gexec
EOSQL
' <<< "${AI_PASS_LIVE}"

log "Ensuring dedicated governance role '${GOV_USER}' owns schema '${GOV_SCHEMA}' with read-only access to public & argus_ai (and zero AI access to ${GOV_SCHEMA})..."
GOV_PASS_LIVE="$(kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret "${GOV_SECRET_NAME}" -o jsonpath='{.data.GOV_DB_PASSWORD}' | base64 -d)"
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec -i postgres-0 -- sh -c '
  GOV_PASS="$(cat)"
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" \
    -v gov_user="'"${GOV_USER}"'" \
    -v gov_pass="${GOV_PASS}" \
    -v db_name="$POSTGRES_DB" <<-EOSQL
    SELECT format('\''CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION'\'', :'\''gov_user'\'', :'\''gov_pass'\'')
    WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'\''gov_user'\'')\gexec
    SELECT format('\''ALTER ROLE %I WITH PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION'\'', :'\''gov_user'\'', :'\''gov_pass'\'')\gexec
    SELECT format('\''GRANT CONNECT ON DATABASE %I TO %I'\'', :'\''db_name'\'', :'\''gov_user'\'')\gexec
EOSQL
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v gov_user="'"${GOV_USER}"'" \
    -v gov_schema="'"${GOV_SCHEMA}"'" \
    -v app_user="$APP_DB_USER" \
    -v ai_user="'"${AI_USER}"'" \
    -v ai_schema="'"${AI_SCHEMA}"'" <<-EOSQL
    SELECT format('\''CREATE SCHEMA IF NOT EXISTS %I AUTHORIZATION %I'\'', :'\''gov_schema'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''ALTER ROLE %I IN DATABASE %I SET search_path = %I, public'\'', :'\''gov_user'\'', current_database(), :'\''gov_schema'\'')\gexec
    SELECT format('\''REVOKE CREATE ON SCHEMA public FROM %I'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''GRANT USAGE ON SCHEMA public TO %I'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''GRANT SELECT ON ALL TABLES IN SCHEMA public TO %I'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT ON TABLES TO %I'\'', :'\''app_user'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''GRANT USAGE ON SCHEMA %I TO %I'\'', :'\''ai_schema'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I'\'', :'\''ai_schema'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA %I GRANT SELECT ON TABLES TO %I'\'', :'\''ai_user'\'', :'\''ai_schema'\'', :'\''gov_user'\'')\gexec
    SELECT format('\''REVOKE ALL ON SCHEMA %I FROM %I'\'', :'\''gov_schema'\'', :'\''ai_user'\'')\gexec
    SELECT format('\''REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I'\'', :'\''gov_schema'\'', :'\''ai_user'\'')\gexec
EOSQL
' <<< "${GOV_PASS_LIVE}"

log "Verifying PostgreSQL roles (app + ro + ai + gov)..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" exec postgres-0 -- sh -c \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname IN ('\''$APP_DB_USER'\'', '\''"'"${RO_USER}"'"'\'', '\''"'"${AI_USER}"'"'\'', '\''"'"${GOV_USER}"'"'\'') ORDER BY rolname;"'

log "PostgreSQL deployment and least-privilege roles ready."
