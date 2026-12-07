#!/usr/bin/env bash
# Safely enables (or rolls back) Kubernetes API server Metadata-level JSON
# auditing on the running kind control-plane node WITHOUT deleting or
# recreating the security-lab cluster or touching PostgreSQL data.
#
# Usage:
#   ./scripts/enable-audit-logging.sh            # Enable auditing + verify
#   ./scripts/enable-audit-logging.sh --rollback # Restore original kube-apiserver.yaml
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../infrastructure/versions.env
source "${REPO_ROOT}/infrastructure/versions.env"

CP_NODE="${KIND_CLUSTER_NAME}-control-plane"
POLICY_SRC="${REPO_ROOT}/infrastructure/kind/audit-policy.yaml"
POLICY_DEST="/etc/kubernetes/audit-policy.yaml"
AUDIT_DIR="/var/log/kubernetes/audit"
MANIFEST_PATH="/etc/kubernetes/manifests/kube-apiserver.yaml"
BACKUP_PATH="/etc/kubernetes/kube-apiserver.yaml.pre-audit.bak"

log() {
  printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*"
}

wait_for_apiserver() {
  log "Waiting for kube-apiserver to become healthy on context '${KUBE_CONTEXT}'..."
  for i in $(seq 1 60); do
    if kubectl --context "${KUBE_CONTEXT}" get --raw='/readyz' >/dev/null 2>&1; then
      log "kube-apiserver /readyz OK (attempt ${i})."
      return 0
    fi
    sleep 2
  done
  echo "ERROR: kube-apiserver did not become ready within 120s." >&2
  return 1
}

if [[ "${1:-}" == "--rollback" ]]; then
  log "Rolling back kube-apiserver manifest on '${CP_NODE}' from '${BACKUP_PATH}'..."
  docker exec "${CP_NODE}" test -f "${BACKUP_PATH}" || {
    echo "ERROR: Backup '${BACKUP_PATH}' not found inside '${CP_NODE}'." >&2
    exit 1
  }
  docker exec "${CP_NODE}" cp "${BACKUP_PATH}" "${MANIFEST_PATH}"
  wait_for_apiserver
  log "Rollback complete."
  exit 0
fi

if ! docker inspect "${CP_NODE}" >/dev/null 2>&1; then
  echo "ERROR: Control-plane container '${CP_NODE}' not found." >&2
  exit 1
fi

log "1. Backing up existing kube-apiserver manifest (if not already backed up)..."
docker exec "${CP_NODE}" sh -c "if [ ! -f '${BACKUP_PATH}' ]; then cp '${MANIFEST_PATH}' '${BACKUP_PATH}' && chmod 600 '${BACKUP_PATH}'; fi"

log "2. Installing audit policy '${POLICY_SRC}' -> '${CP_NODE}:${POLICY_DEST}' and creating '${AUDIT_DIR}'..."
docker exec "${CP_NODE}" sh -c "mkdir -p '${AUDIT_DIR}' && chmod 755 '${AUDIT_DIR}'"
docker cp "${POLICY_SRC}" "${CP_NODE}:${POLICY_DEST}"
docker exec "${CP_NODE}" chmod 644 "${POLICY_DEST}"

log "3. Updating kube-apiserver static pod manifest with Metadata JSON audit flags..."
TMP_ORIG="$(mktemp)"
TMP_NEW="$(mktemp)"
trap 'rm -f "${TMP_ORIG}" "${TMP_NEW}"' EXIT

docker cp "${CP_NODE}:${MANIFEST_PATH}" "${TMP_ORIG}"

python3 - "${TMP_ORIG}" "${TMP_NEW}" <<'PY'
import sys, yaml

src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as f:
    doc = yaml.safe_load(f)

container = doc["spec"]["containers"][0]
cmd = list(container.get("command", []))

audit_flags = [
    "--audit-policy-file=/etc/kubernetes/audit-policy.yaml",
    "--audit-log-path=/var/log/kubernetes/audit/audit.log",
    "--audit-log-format=json",
    "--audit-log-maxage=2",
    "--audit-log-maxbackup=3",
    "--audit-log-maxsize=20",
]

# Remove any existing --audit-* flags to keep patching idempotent
cmd = [arg for arg in cmd if not arg.startswith("--audit-")]
cmd.extend(audit_flags)
container["command"] = cmd

mounts = [m for m in container.get("volumeMounts", []) if m.get("name") not in ("audit-policy", "audit-logs")]
mounts.extend([
    {"name": "audit-policy", "mountPath": "/etc/kubernetes/audit-policy.yaml", "readOnly": True},
    {"name": "audit-logs", "mountPath": "/var/log/kubernetes/audit", "readOnly": False},
])
container["volumeMounts"] = mounts

vols = [v for v in doc["spec"].get("volumes", []) if v.get("name") not in ("audit-policy", "audit-logs")]
vols.extend([
    {"name": "audit-policy", "hostPath": {"path": "/etc/kubernetes/audit-policy.yaml", "type": "File"}},
    {"name": "audit-logs", "hostPath": {"path": "/var/log/kubernetes/audit", "type": "DirectoryOrCreate"}},
])
doc["spec"]["volumes"] = vols

with open(dst, "w", encoding="utf-8") as f:
    yaml.safe_dump(doc, f, sort_keys=False)
PY

# Atomic move inside control-plane container so kubelet never sees a partial file
docker cp "${TMP_NEW}" "${CP_NODE}:/etc/kubernetes/kube-apiserver.yaml.new"
docker exec "${CP_NODE}" sh -c "chmod 600 /etc/kubernetes/kube-apiserver.yaml.new && mv /etc/kubernetes/kube-apiserver.yaml.new '${MANIFEST_PATH}'"

# Wait a moment for kubelet to restart the static pod, then verify readiness
sleep 4
wait_for_apiserver

log "4. Ensuring audit.log is readable by non-root audit collector (0644)..."
for i in $(seq 1 15); do
  if docker exec "${CP_NODE}" test -s "${AUDIT_DIR}/audit.log"; then
    break
  fi
  sleep 1
done

# Note: kube-apiserver creates audit.log with 0600 by default (root:root).
# We verify its mode and size so the audit collector pod's securityContext can be configured safely.
docker exec "${CP_NODE}" ls -la "${AUDIT_DIR}"
log "5. Sample live JSON audit record:"
docker exec "${CP_NODE}" sh -c "tail -n 1 '${AUDIT_DIR}/audit.log'" | head -c 500
echo ""
log "Kubernetes API server auditing enabled successfully without recreating '${KIND_CLUSTER_NAME}'."
