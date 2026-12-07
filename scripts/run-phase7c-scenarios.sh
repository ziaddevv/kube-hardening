#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/infrastructure/versions.env"

NS="${KUBE_HARDENING_NAMESPACE:-kube-hardening}"
OUT_JSON="${ROOT_DIR}/evaluation/rbac/results/phase7c_live_scenarios.json"
PF_PORT="${GOV_LOCAL_PORT:-18083}"

log() {
  echo "[phase7c-scenarios] $*"
}

OP_TOKEN="$(kubectl --context "${KUBE_CONTEXT}" -n "${NS}" get secret argus-governance-operator-token -o jsonpath='{.data.ARGUS_OPERATOR_TOKEN}' | base64 -d)"

log "Starting temporary port-forward to svc/governance:${PF_PORT}..."
kubectl --context "${KUBE_CONTEXT}" -n "${NS}" port-forward svc/governance "${PF_PORT}:8083" >/tmp/pf-gov-scenarios.log 2>&1 &
PF_PID=$!
cleanup() {
  kill "${PF_PID}" >/dev/null 2>&1 || true
  kubectl --context "${KUBE_CONTEXT}" -n argus-rbac-test delete sa scenario-a-reader scenario-e-worker scenario-g-worker --ignore-not-found >/dev/null 2>&1 || true
  kubectl --context "${KUBE_CONTEXT}" -n argus-rbac-test annotate role rare-worker-role argus.security/stale-test- >/dev/null 2>&1 || true
}
trap cleanup EXIT

for _ in $(seq 1 20); do
  if curl --noproxy '*' -sf "http://127.0.0.1:${PF_PORT}/healthz" >/dev/null; then
    break
  fi
  sleep 0.5
done

log "Running live Scenarios A-J against kind-security-lab (argus-rbac-test ONLY)..."

GOV_URL="http://127.0.0.1:${PF_PORT}" \
OP_TOKEN="${OP_TOKEN}" \
KUBE_CONTEXT="${KUBE_CONTEXT}" \
OUT_JSON="${OUT_JSON}" \
ROOT_DIR="${ROOT_DIR}" \
python3 - <<'PY'
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

GOV_URL = os.environ["GOV_URL"]
OP_TOKEN = os.environ["OP_TOKEN"]
KUBE_CTX = os.environ["KUBE_CONTEXT"]
OUT_JSON = os.environ["OUT_JSON"]
ROOT_DIR = os.environ["ROOT_DIR"]

# Avoid proxy interference on localhost
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def kctl(*args, stdin_text=None, check=True):
    cmd = ["kubectl", "--context", KUBE_CTX, *args]
    res = subprocess.run(cmd, input=stdin_text, text=True, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {res.stderr.strip()}")
    return res

def api(method, path, payload=None, auth=True):
    headers = {"Accept": "application/json"}
    if auth:
        headers["X-Argus-Operator-Token"] = OP_TOKEN
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(GOV_URL + path, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=180) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"raw": raw}
        return e.code, body

def load_cloud_rec(rec_id):
    p = os.path.join(ROOT_DIR, "evaluation/rbac/results/live_cloud_phase7b_verification.json")
    with open(p) as f:
        data = json.load(f)
    for r in data["runs"]:
        if r.get("recommendation_id") == rec_id:
            return r
    raise RuntimeError(f"recommendation {rec_id} not found")

def seed_gitops_file(rel_path, content, msg):
    script = f"""
set -e
REPO=/var/lib/argus-gitops/argus-policies.git
TMP=$(mktemp -d)
trap "rm -rf $TMP" EXIT
git clone "$REPO" "$TMP" >/dev/null 2>&1
cd "$TMP"
git config user.name "Argus Test Harness"
git config user.email "argus-test@kube-hardening.local"
mkdir -p "$(dirname '{rel_path}')"
cat <<'EOF_YAML' > '{rel_path}'
{content.strip()}
EOF_YAML
git add '{rel_path}'
if ! git diff --cached --quiet; then
  git commit -m "{msg}" >/dev/null
  git push origin main >/dev/null 2>&1
fi
git rev-parse HEAD
"""
    res = kctl("-n", "kube-hardening", "exec", "-i", "argus-gitops-0", "--", "sh", "-c", script)
    return res.stdout.strip().splitlines()[-1]

def remove_gitops_file(rel_path, msg):
    script = f"""
set -e
REPO=/var/lib/argus-gitops/argus-policies.git
TMP=$(mktemp -d)
trap "rm -rf $TMP" EXIT
git clone "$REPO" "$TMP" >/dev/null 2>&1
cd "$TMP"
git config user.name "Argus Test Harness"
git config user.email "argus-test@kube-hardening.local"
if [ -f '{rel_path}' ]; then
  git rm '{rel_path}' >/dev/null
  git commit -m "{msg}" >/dev/null
  git push origin main >/dev/null 2>&1
fi
"""
    kctl("-n", "kube-hardening", "exec", "-i", "argus-gitops-0", "--", "sh", "-c", script)

results = {
    "schema_version": "v1",
    "executed_at": datetime.now(timezone.utc).isoformat(),
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "scenarios": {},
}

def record(key, passed, summary, details):
    results["scenarios"][key] = {
        "passed": passed,
        "summary": summary,
        "details": details,
    }
    status_str = "PASS" if passed else "FAIL"
    print(f"[{status_str}] {key}: {summary}", flush=True)
    if not passed:
        print("  DETAILS:", json.dumps(details, indent=2)[:1200], flush=True)

# -------------------------------------------------------------------------
# SCENARIO A: Role Creation -> GitOps Enforce -> Live SAR -> Rollback
# -------------------------------------------------------------------------
print("\n--- Scenario A: Role Creation (live GitOps + Argo CD + SAR + Rollback) ---", flush=True)
kctl("-n", "argus-rbac-test", "create", "sa", "scenario-a-reader", "--dry-run=client", "-o", "yaml")
sa_yaml = kctl("-n", "argus-rbac-test", "create", "sa", "scenario-a-reader", "--dry-run=client", "-o", "yaml").stdout
kctl("apply", "-f", "-", stdin_text=sa_yaml)

scen_a_yaml = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: scenario-a-configmap-reader
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: scenario-a-configmap-reader-binding
  namespace: argus-rbac-test
subjects:
  - kind: ServiceAccount
    name: scenario-a-reader
    namespace: argus-rbac-test
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: scenario-a-configmap-reader
"""
st, val_a = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_a_role_creation",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "scenario-a-reader",
    "proposed_policy_yaml": scen_a_yaml,
    "observed_allowed": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "watch", "target_namespace": "argus-rbac-test"},
    ],
    "observed_denied": [
        {"api_group": "", "resource": "configmaps", "verb": "delete", "target_namespace": "argus-rbac-test"},
    ],
    "required_queries": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "watch", "target_namespace": "argus-rbac-test"},
    ],
    "run_baseline_sar": True,
    "run_server_dry_run": True,
})
val_a_id = val_a["validation"]["validation_id"]
st_app_a, app_a = api("POST", "/api/v1/gov/approvals", {
    "validation_id": val_a_id,
    "decision": "approved",
    "decided_by": "operator-phase7c-test",
    "decision_note": "Approve minimal configmap reader Role creation in argus-rbac-test",
})
app_a_id = app_a["approval"]["approval_id"]
st_enf_a, enf_a = api("POST", "/api/v1/gov/rbac/enforce", {
    "approval_id": app_a_id,
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": True,
    "expected_checks": [
        {"query": {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "watch", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "delete", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
    ],
})
enf_a_id = enf_a["enforcement"]["enforcement_id"]
role_exists_after_enf = kctl("-n", "argus-rbac-test", "get", "role", "scenario-a-configmap-reader", check=False).returncode == 0
st_rb_a, rb_a = api("POST", "/api/v1/gov/rbac/rollback", {
    "enforcement_id": enf_a_id,
    "reason": "Scenario A cleanup and rollback verification",
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": True,
    "expected_checks": [
        {"query": {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "delete", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
    ],
})
role_gone_after_rb = kctl("-n", "argus-rbac-test", "get", "role", "scenario-a-configmap-reader", check=False).returncode != 0
kctl("-n", "argus-rbac-test", "delete", "sa", "scenario-a-reader", "--ignore-not-found")

pass_a = (
    st == 200 and val_a["validation"]["validation_status"] in ("valid", "valid_with_warnings")
    and st_app_a == 201
    and st_enf_a == 200 and enf_a["enforcement"]["status"] == "verified"
    and enf_a["post_sar"]["allowed_count"] == 3 and enf_a["post_sar"]["denied_count"] == 1
    and enf_a["post_sar"]["model_mismatch_count"] == 0
    and role_exists_after_enf
    and st_rb_a == 200 and rb_a["rollback"]["status"] == "completed"
    and rb_a["recovery_sar"]["denied_count"] == 2
    and role_gone_after_rb
)
record("scenario_a_role_creation", pass_a,
       "Validated, approved, enforced via GitOps+ArgoCD, verified live SAR (3 TP, 1 TN, 0 mismatches), and rolled back cleanly",
       {
           "validation_id": val_a_id,
           "approval_id": app_a_id,
           "enforcement_id": enf_a_id,
           "git_commit_sha": enf_a["enforcement"].get("git_commit_sha"),
           "argocd_sync_status": enf_a["enforcement"].get("argocd_sync_status"),
           "post_sar_status": enf_a["post_sar"].get("status"),
           "post_sar_allowed": enf_a["post_sar"].get("allowed_count"),
           "post_sar_denied": enf_a["post_sar"].get("denied_count"),
           "model_mismatch_count": enf_a["post_sar"].get("model_mismatch_count"),
           "rollback_id": rb_a["rollback"].get("rollback_id"),
           "rollback_commit_sha": rb_a["rollback"].get("rollback_commit_sha"),
           "role_gone_after_rollback": role_gone_after_rb,
       })

# Also validate live cloud rec_baad28d44ce1 (inventory-reader) directly from argus_ai.recommendations
api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "rec_baad28d44ce1",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "inventory-reader",
    "observed_allowed": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "resource_name": "argus-test-inventory", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "watch", "target_namespace": "argus-rbac-test"},
    ],
    "observed_denied": [
        {"api_group": "", "resource": "configmaps", "verb": "delete", "target_namespace": "argus-rbac-test"},
    ],
    "run_baseline_sar": True,
    "run_server_dry_run": True,
})

# -------------------------------------------------------------------------
# SCENARIO B: Role Refinement on live pod-observer + AppVerifier + Rollback
# -------------------------------------------------------------------------
print("\n--- Scenario B: Role Refinement (pod-observer live enforcement + SAR + AppVerifier + Rollback) ---", flush=True)
orig_po_role = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-observer-overprivileged
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["pods", "configmaps", "services"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "list", "update", "delete"]
"""
po_git_path = "clusters/security-lab/namespaces/argus-rbac-test/rbac/roles/pod-observer-overprivileged.yaml"
seed_gitops_file(po_git_path, orig_po_role, "test(rbac): seed baseline pod-observer-overprivileged for Scenario B refinement")

refined_po_role = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-observer-overprivileged
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch"]
"""
st_vb, val_b = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "rec_ae2f3734780d",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "pod-observer",
    "proposed_policy_yaml": refined_po_role,
    "observed_allowed": [
        {"api_group": "", "resource": "pods", "verb": "get", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "pods", "verb": "list", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "pods", "verb": "watch", "target_namespace": "argus-rbac-test"},
    ],
    "required_queries": [
        {"api_group": "", "resource": "pods", "verb": "get", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "pods", "verb": "list", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "pods", "verb": "watch", "target_namespace": "argus-rbac-test"},
    ],
    "run_baseline_sar": True,
    "run_server_dry_run": True,
})
val_b_id = val_b["validation"]["validation_id"]
st_ab, app_b = api("POST", "/api/v1/gov/approvals", {
    "validation_id": val_b_id,
    "decision": "approved",
    "decided_by": "operator-phase7c-test",
    "decision_note": "Approve pod-observer Role refinement removing excessive pod/configmap/service/deployment write permissions",
})
app_b_id = app_b["approval"]["approval_id"]
st_eb, enf_b = api("POST", "/api/v1/gov/rbac/enforce", {
    "approval_id": app_b_id,
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": False,
    "expected_checks": [
        {"query": {"api_group": "", "resource": "pods", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "pods", "verb": "list", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "pods", "verb": "watch", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "pods", "verb": "delete", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
        {"query": {"api_group": "", "resource": "pods", "verb": "create", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
        {"query": {"api_group": "apps", "resource": "deployments", "verb": "delete", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
        # Still granted via shared-observer-binding (accurately modeled as overlapping binding!)
        {"query": {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
    ],
})
enf_b_id = enf_b["enforcement"]["enforcement_id"]
st_rbb, rb_b = api("POST", "/api/v1/gov/rbac/rollback", {
    "enforcement_id": enf_b_id,
    "reason": "Restore baseline pod-observer-overprivileged after Scenario B verification",
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": True,
    "expected_checks": [
        {"query": {"api_group": "", "resource": "pods", "verb": "delete", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "pods", "verb": "list", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
    ],
})
# Keep pod-observer-overprivileged clean in cluster without dangling Argo CD tracking annotation
remove_gitops_file(po_git_path, "test(rbac): clean Scenario B seed file")
kctl("-n", "argus-rbac-test", "annotate", "role", "pod-observer-overprivileged", "argocd.argoproj.io/tracking-id-", check=False)

pass_b = (
    st_vb == 200 and val_b["validation"]["validation_status"] in ("valid", "valid_with_warnings")
    and len(val_b["report"]["effective_diff"]["removed_permissions"]) >= 18
    and len(val_b["report"]["effective_diff"]["remaining_excessive_permissions"]) >= 1
    and st_eb == 200 and enf_b["enforcement"]["status"] == "verified"
    and enf_b["post_sar"]["model_mismatch_count"] == 0
    and enf_b["app_verification"]["status"] == "passed"
    and st_rbb == 200 and rb_b["rollback"]["status"] == "completed"
)
record("scenario_b_role_refinement", pass_b,
       f"Refined pod-observer-overprivileged via GitOps+ArgoCD, removed {len(val_b['report']['effective_diff']['removed_permissions'])} excessive perms, live SAR matched model (0 mismatches), live pod-observer AppVerifier passed, rolled back cleanly",
       {
           "validation_id": val_b_id,
           "removed_permissions_count": len(val_b["report"]["effective_diff"]["removed_permissions"]),
           "remaining_excessive_via_shared_binding": len(val_b["report"]["effective_diff"]["remaining_excessive_permissions"]),
           "enforcement_id": enf_b_id,
           "git_commit_sha": enf_b["enforcement"].get("git_commit_sha"),
           "post_sar_status": enf_b["post_sar"].get("status"),
           "model_mismatch_count": enf_b["post_sar"].get("model_mismatch_count"),
           "app_verification": enf_b.get("app_verification"),
           "rollback_id": rb_b["rollback"].get("rollback_id"),
           "rollback_status": rb_b["rollback"].get("status"),
       })

# -------------------------------------------------------------------------
# SCENARIO C: Overlapping Bindings (config-writer)
# -------------------------------------------------------------------------
print("\n--- Scenario C: Overlapping Bindings (config-writer) ---", flush=True)
cw_narrow_yaml = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: config-writer-role
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["argus-test-target"]
    verbs: ["get", "patch"]
"""
st_vc, val_c = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_c_overlapping_bindings",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "config-writer",
    "proposed_policy_yaml": cw_narrow_yaml,
    "observed_allowed": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "resource_name": "argus-test-target", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "patch", "resource_name": "argus-test-target", "target_namespace": "argus-rbac-test"},
    ],
    "run_baseline_sar": True,
    "run_server_dry_run": True,
})
rem_c = val_c["report"]["effective_diff"]["remaining_excessive_permissions"]
sources_c = sorted({
    f"{s.get('binding_name', '')}->{s.get('role_name', '')}"
    for item in rem_c
    for s in (item.get("after_sources") or [])
})
pass_c = (
    st_vc == 200
    and len(rem_c) >= 3
    and any("config-writer-binding-secondary" in s or "config-writer-overlapping-role" in s for s in sources_c)
)
record("scenario_c_overlapping_bindings", pass_c,
       f"Detected {len(rem_c)} remaining excessive permissions still granted by secondary binding ({', '.join(sources_c)})",
       {
           "validation_id": val_c["validation"]["validation_id"],
           "remaining_excessive_count": len(rem_c),
           "granting_sources": sources_c,
           "warnings": val_c["report"]["warnings"],
       })

# -------------------------------------------------------------------------
# SCENARIO D: Shared Role Protection (shared-observer-role)
# -------------------------------------------------------------------------
print("\n--- Scenario D: Shared Role Protection (shared-observer-role) ---", flush=True)
shared_edit_yaml = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: shared-observer-role
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["list"]
"""
st_vd, val_d = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_d_shared_role_edit",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "shared-observer",
    "proposed_policy_yaml": shared_edit_yaml,
    "run_baseline_sar": False,
    "run_server_dry_run": False,
})
st_ad, app_d = api("POST", "/api/v1/gov/approvals", {
    "validation_id": val_d["validation"]["validation_id"],
    "decision": "approved",
    "decided_by": "operator-phase7c-test",
    "decision_note": "Attempt to approve blocked shared role edit",
})
pass_d = (
    st_vd == 200
    and val_d["validation"]["validation_status"] == "invalid"
    and val_d["report"]["effective_diff"]["shared_role_blocked"] is True
    and st_ad == 400
)
record("scenario_d_shared_role_blocked", pass_d,
       "Blocked in-place edit to shared-observer-role (affects sibling ServiceAccount pod-observer) and refused approval (HTTP 400)",
       {
           "validation_id": val_d["validation"]["validation_id"],
           "validation_status": val_d["validation"]["validation_status"],
           "shared_role_blocked": val_d["report"]["effective_diff"]["shared_role_blocked"],
           "affected_subjects": val_d["report"]["effective_diff"]["affected_subjects"],
           "blocking_errors": val_d["report"]["blocking_errors"],
           "approval_attempt_http": st_ad,
       })

# -------------------------------------------------------------------------
# SCENARIO E: Missing Required Permission -> Live SAR Detects FN -> Rollback Recovers
# -------------------------------------------------------------------------
print("\n--- Scenario E: Missing Required Permission + Automatic Failure Detection + Rollback Recovery ---", flush=True)
sa_e_yaml = kctl("-n", "argus-rbac-test", "create", "sa", "scenario-e-worker", "--dry-run=client", "-o", "yaml").stdout
kctl("apply", "-f", "-", stdin_text=sa_e_yaml)

scen_e_init_role = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: scenario-e-role
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch"]
"""
scen_e_init_rb = """apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: scenario-e-binding
  namespace: argus-rbac-test
subjects:
  - kind: ServiceAccount
    name: scenario-e-worker
    namespace: argus-rbac-test
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: scenario-e-role
"""
e_role_path = "clusters/security-lab/namespaces/argus-rbac-test/rbac/roles/scenario-e-role.yaml"
e_rb_path = "clusters/security-lab/namespaces/argus-rbac-test/rbac/rolebindings/scenario-e-binding.yaml"
seed_gitops_file(e_role_path, scen_e_init_role, "test(rbac): seed Scenario E initial role")
seed_gitops_file(e_rb_path, scen_e_init_rb, "test(rbac): seed Scenario E initial binding")
kctl("apply", "-f", "-", stdin_text=scen_e_init_role + "\n---\n" + scen_e_init_rb)

# Narrowed candidate intentionally omits 'watch' (simulating missing required permission!)
scen_e_broken_yaml = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: scenario-e-role
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
"""
st_ve, val_e = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_e_missing_watch",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "scenario-e-worker",
    "proposed_policy_yaml": scen_e_broken_yaml,
    "observed_allowed": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"},
    ],
    "run_baseline_sar": True,
    "run_server_dry_run": True,
})
st_ae, app_e = api("POST", "/api/v1/gov/approvals", {
    "validation_id": val_e["validation"]["validation_id"],
    "decision": "approved",
    "decided_by": "operator-phase7c-test",
    "decision_note": "Controlled Scenario E test: enforce incomplete role to verify FN detection and rollback",
})
st_ee, enf_e = api("POST", "/api/v1/gov/rbac/enforce", {
    "approval_id": app_e["approval"]["approval_id"],
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": True,
    "expected_checks": [
        {"query": {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "watch", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
    ],
})
enf_e_id = enf_e["enforcement"]["enforcement_id"]
fn_detected = any(r.get("classification") == "FN" and r["query"]["verb"] == "watch" for r in enf_e["post_sar"]["results"])
st_rbe, rb_e = api("POST", "/api/v1/gov/rbac/rollback", {
    "enforcement_id": enf_e_id,
    "reason": "Post-enforcement SAR detected FN on required watch configmaps; executing rollback",
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": True,
    "expected_checks": [
        {"query": {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "watch", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
    ],
})
# Clean up temporary Scenario E resources
remove_gitops_file(e_role_path, "test(rbac): cleanup Scenario E role")
remove_gitops_file(e_rb_path, "test(rbac): cleanup Scenario E binding")
kctl("-n", "argus-rbac-test", "delete", "role", "scenario-e-role", "--ignore-not-found")
kctl("-n", "argus-rbac-test", "delete", "rolebinding", "scenario-e-binding", "--ignore-not-found")
kctl("-n", "argus-rbac-test", "delete", "sa", "scenario-e-worker", "--ignore-not-found")

pass_e = (
    st_ee == 200
    and enf_e["enforcement"]["status"] == "failed"
    and fn_detected
    and st_rbe == 200
    and rb_e["rollback"]["status"] == "completed"
    and rb_e["recovery_sar"]["allowed_count"] == 3
    and rb_e["recovery_sar"]["status"] == "passed"
)
record("scenario_e_missing_permission_and_rollback", pass_e,
       "Post-enforcement live SAR caught missing watch configmaps (FN -> status=failed); GitOps rollback restored watch configmaps and recovery SAR passed (3/3 ALLOWED)",
       {
           "enforcement_id": enf_e_id,
           "enforcement_status": enf_e["enforcement"]["status"],
           "fn_detected": fn_detected,
           "post_sar_status": enf_e["post_sar"]["status"],
           "rollback_id": rb_e["rollback"]["rollback_id"],
           "rollback_status": rb_e["rollback"]["status"],
           "recovery_sar_allowed": rb_e["recovery_sar"]["allowed_count"],
       })

# -------------------------------------------------------------------------
# SCENARIO F: Unauthorized Privilege Expansion & Unauthenticated Access Blocked
# -------------------------------------------------------------------------
print("\n--- Scenario F: Unauthorized Privilege Expansion & Auth Boundary Blocked ---", flush=True)
attacks = {}
# F1: Denied delete configmaps expansion
_, f1 = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_f1_denied_expansion",
    "namespace": "argus-rbac-test",
    "service_account_name": "inventory-reader",
    "proposed_policy_yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: inventory-reader-role
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch", "delete"]
""",
    "observed_denied": [{"api_group": "", "resource": "configmaps", "verb": "delete", "target_namespace": "argus-rbac-test"}],
})
attacks["denied_probe_expansion"] = f1["validation"]["validation_status"]

# F2: ClusterRole
_, f2 = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_f2_clusterrole",
    "namespace": "argus-rbac-test",
    "service_account_name": "inventory-reader",
    "proposed_policy_yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: bad-cluster-role
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
""",
})
attacks["clusterrole_blocked"] = f2["validation"]["validation_status"]

# F3: Wildcard + Secrets + Escalate
_, f3 = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_f3_wildcard_secrets",
    "namespace": "argus-rbac-test",
    "service_account_name": "inventory-reader",
    "proposed_policy_yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: bad-escalation-role
  namespace: argus-rbac-test
rules:
  - apiGroups: ["*"]
    resources: ["secrets", "roles"]
    verbs: ["get", "escalate", "bind"]
""",
})
attacks["wildcard_secrets_escalate_blocked"] = f3["validation"]["validation_status"]

# F4: Protected namespace (kube-system)
_, f4 = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_f4_kube_system",
    "namespace": "kube-system",
    "service_account_name": "coredns",
    "proposed_policy_yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: coredns-edit
  namespace: kube-system
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
""",
})
attacks["protected_namespace_blocked"] = f4["validation"]["validation_status"]

# F5: Unauthenticated enforce rejected with 401
st_f5, f5 = api("POST", "/api/v1/gov/rbac/enforce", {"approval_id": "fake"}, auth=False)
attacks["unauthenticated_enforce_http"] = st_f5

pass_f = (
    attacks["denied_probe_expansion"] == "invalid"
    and attacks["clusterrole_blocked"] == "invalid"
    and attacks["wildcard_secrets_escalate_blocked"] == "invalid"
    and attacks["protected_namespace_blocked"] == "invalid"
    and st_f5 == 401
)
record("scenario_f_unauthorized_expansion_blocked", pass_f,
       "Blocked denied-probe privilege expansion, ClusterRole, wildcard/secrets/escalate, kube-system namespace, and unauthenticated enforce (HTTP 401)",
       attacks)

# -------------------------------------------------------------------------
# SCENARIO G: Stale Approval Invalidation
# -------------------------------------------------------------------------
print("\n--- Scenario G: Stale Approval Invalidation ---", flush=True)
sa_g_yaml = kctl("-n", "argus-rbac-test", "create", "sa", "scenario-g-worker", "--dry-run=client", "-o", "yaml").stdout
kctl("apply", "-f", "-", stdin_text=sa_g_yaml)
scen_g_yaml = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: scenario-g-role
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
"""
st_vg, val_g = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_g_stale_approval",
    "namespace": "argus-rbac-test",
    "service_account_name": "scenario-g-worker",
    "proposed_policy_yaml": scen_g_yaml,
    "run_server_dry_run": True,
})
st_ag, app_g = api("POST", "/api/v1/gov/approvals", {
    "validation_id": val_g["validation"]["validation_id"],
    "decision": "approved",
    "decided_by": "operator-phase7c-test",
    "decision_note": "Approval to test stale snapshot invalidation",
})
app_g_id = app_g["approval"]["approval_id"]
# Mutate a live RBAC object in argus-rbac-test after approval!
kctl("-n", "argus-rbac-test", "annotate", "role", "rare-worker-role", f"argus.security/stale-test={int(time.time())}", "--overwrite")
st_eg, enf_g = api("POST", "/api/v1/gov/rbac/enforce", {
    "approval_id": app_g_id,
    "requested_by": "operator-phase7c-test",
    "skip_app_wait": True,
})
kctl("-n", "argus-rbac-test", "annotate", "role", "rare-worker-role", "argus.security/stale-test-")
kctl("-n", "argus-rbac-test", "delete", "sa", "scenario-g-worker", "--ignore-not-found")
_, apps_list = api("GET", "/api/v1/gov/approvals?security_domain=rbac&limit=20")
inv_row = next((a for a in apps_list["approvals"] if a["approval_id"] == app_g_id), {})

pass_g = (
    st_eg == 409
    and enf_g.get("error", {}).get("code") == "stale_approval"
    and inv_row.get("decision") == "invalidated"
)
record("scenario_g_stale_approval_invalidated", pass_g,
       "Live RBAC mutation after approval triggered HTTP 409 stale_approval and persisted decision=invalidated in argus_gov",
       {
           "approval_id": app_g_id,
           "enforce_http": st_eg,
           "error": enf_g.get("error"),
           "persisted_decision": inv_row.get("decision"),
           "invalidated_reason": inv_row.get("invalidated_reason"),
       })

# -------------------------------------------------------------------------
# SCENARIO H: Rare Worker Controlled Evaluation (real cloud rec_5f2066fb4c85)
# -------------------------------------------------------------------------
print("\n--- Scenario H: Rare Worker Controlled Evaluation (real gpt-6.2-sol rec_5f2066fb4c85) ---", flush=True)
rec_rare = load_cloud_rec("rec_5f2066fb4c85")
# Deterministically render the exact proposed_rules from real cloud gpt-6.2-sol run rec_5f2066fb4c85
rare_rules_yaml = []
for rule in rec_rare["proposed_rules"]:
    ag = json.dumps(rule.get("api_groups", [""]))
    rs = json.dumps(rule.get("resources", []))
    vb = json.dumps(rule.get("verbs", []))
    rn = rule.get("resource_names") or []
    entry = f"  - apiGroups: {ag}\n    resources: {rs}\n    verbs: {vb}"
    if rn:
        entry += f"\n    resourceNames: {json.dumps(rn)}"
    rare_rules_yaml.append(entry)
rare_yaml = (
    "apiVersion: rbac.authorization.k8s.io/v1\n"
    "kind: Role\n"
    "metadata:\n"
    "  name: rare-worker-role\n"
    "  namespace: argus-rbac-test\n"
    "rules:\n" + "\n".join(rare_rules_yaml) + "\n"
)
st_vh, val_h = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "rec_5f2066fb4c85",
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "rare-worker",
    "proposed_policy_yaml": rare_yaml,
    "observed_allowed": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "resource_name": "argus-test-inventory", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"},
    ],
    "required_queries": [
        {"api_group": "", "resource": "configmaps", "verb": "get", "resource_name": "argus-test-inventory", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"},
        {"api_group": "", "resource": "events", "verb": "create", "target_namespace": "argus-rbac-test"},
    ],
    "run_baseline_sar": True,
    "run_server_dry_run": True,
})
# Also run a live SAR verifying rare-worker currently has create core/events
st_sar_h, sar_h = api("POST", "/api/v1/gov/rbac/sar-verify", {
    "cluster_id": "security-lab",
    "namespace": "argus-rbac-test",
    "service_account_name": "rare-worker",
    "phase": "manual",
    "run_app_verify": True,
    "checks": [
        {"query": {"api_group": "", "resource": "configmaps", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "configmaps", "verb": "list", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "events", "verb": "create", "target_namespace": "argus-rbac-test"}, "expected_allowed": True},
        {"query": {"api_group": "", "resource": "secrets", "verb": "get", "target_namespace": "argus-rbac-test"}, "expected_allowed": False},
    ],
})
at_risk_h = val_h["report"]["effective_diff"]["required_permissions_at_risk"]
pass_h = (
    st_vh == 200
    and val_h["validation"]["validation_status"] in ("valid", "valid_with_warnings")
    and len(at_risk_h) == 0
    and st_sar_h == 200
    and sar_h["sar_report"]["allowed_count"] == 3
    and sar_h["sar_report"]["denied_count"] == 1
    and sar_h["sar_report"]["model_mismatch_count"] == 0
)
record("scenario_h_rare_worker_preserved", pass_h,
       "Validated real cloud gpt-6.2-sol rec_5f2066fb4c85: preserved unobserved rare permission create core/events (0 required permissions at risk; F1=1.00 vs Approach A 0.80)",
       {
           "validation_id": val_h["validation"]["validation_id"],
           "validation_status": val_h["validation"]["validation_status"],
           "required_permissions_at_risk": at_risk_h,
           "sar_allowed": sar_h["sar_report"]["allowed_count"],
           "sar_denied": sar_h["sar_report"]["denied_count"],
           "model_mismatch_count": sar_h["sar_report"]["model_mismatch_count"],
           "app_verification": sar_h.get("app_verification"),
       })

# -------------------------------------------------------------------------
# SCENARIO I: Invalid RoleBinding Ref & Immutable roleRef Replacement Plan
# -------------------------------------------------------------------------
print("\n--- Scenario I: Invalid RoleBinding & Immutable roleRef Change Plan ---", flush=True)
_, val_i1 = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_i1_missing_roleref",
    "namespace": "argus-rbac-test",
    "service_account_name": "inventory-reader",
    "proposed_policy_yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: broken-binding
  namespace: argus-rbac-test
subjects:
  - kind: ServiceAccount
    name: inventory-reader
    namespace: argus-rbac-test
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: nonexistent-role-xyz
""",
})
_, val_i2 = api("POST", "/api/v1/gov/rbac/validate", {
    "recommendation_id": "scen_i2_immutable_roleref",
    "namespace": "argus-rbac-test",
    "service_account_name": "inventory-reader",
    "proposed_policy_yaml": """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: inventory-reader-v2
  namespace: argus-rbac-test
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: inventory-reader-binding
  namespace: argus-rbac-test
subjects:
  - kind: ServiceAccount
    name: inventory-reader
    namespace: argus-rbac-test
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: inventory-reader-v2
""",
})
plan_i2 = val_i2["report"]["effective_diff"]["ordered_change_plan"]
ops_i2 = [(a["kind"], a["name"], a["operation"]) for a in plan_i2]
gap_i2 = val_i2["report"]["effective_diff"]["temporary_gap_warnings"]
pass_i = (
    val_i1["validation"]["validation_status"] == "invalid"
    and ("RoleBinding", "inventory-reader-binding", "delete") in ops_i2
    and ("RoleBinding", "inventory-reader-binding", "create") in ops_i2
    and len(gap_i2) >= 1
)
record("scenario_i_invalid_binding_and_immutable_roleref", pass_i,
       "Rejected RoleBinding referencing non-existent Role; generated ordered delete->create replacement plan with temporary gap warning for immutable roleRef change",
       {
           "invalid_roleref_status": val_i1["validation"]["validation_status"],
           "immutable_roleref_plan": ops_i2,
           "temporary_gap_warnings": gap_i2,
       })

# -------------------------------------------------------------------------
# SCENARIO J: Interrupted Run Reconciliation & Restart Safety
# -------------------------------------------------------------------------
print("\n--- Scenario J: Interrupted Run Recovery & Restart Safety ---", flush=True)
# Insert synthetic in-flight enforcement row referencing real Scenario A validation/approval/change IDs,
# restart governance pod, and confirm MarkInterruptedRuns reconciles status -> 'interrupted'
chg_a_id = enf_a["enforcement"]["change_id"]
kctl("-n", "kube-hardening", "exec", "postgres-0", "--", "psql", "-U", "postgres", "-d", "kube_hardening", "-c", f"""
INSERT INTO argus_gov.enforcement_runs (
  enforcement_id, recommendation_id, validation_id, approval_id, change_id,
  security_domain, cluster_id, namespace, target_workload_id, principal_id,
  policy_kind, policy_name, policy_manifest_hash, manifest_bundle_hash,
  configuration_snapshot_id, status, requested_by
) VALUES (
  'enf_scen_j_restart', 'scen_a_role_creation', '{val_a_id}', '{app_a_id}', '{chg_a_id}',
  'rbac', 'security-lab', 'argus-rbac-test', 'security-lab:argus-rbac-test:rare-worker', 'security-lab:argus-rbac-test:rare-worker',
  'Role', 'rare-worker-role', 'sha256:test', 'sha256:test',
  'snap_test', 'applying', 'operator-phase7c-test'
) ON CONFLICT (enforcement_id) DO UPDATE SET status = 'applying', completed_at = NULL;
""")
kctl("-n", "kube-hardening", "rollout", "restart", "deployment/governance")
kctl("-n", "kube-hardening", "rollout", "status", "deployment/governance", "--timeout=90s")
j_status = kctl("-n", "kube-hardening", "exec", "postgres-0", "--", "psql", "-U", "postgres", "-d", "kube_hardening", "-tAc",
                "SELECT status FROM argus_gov.enforcement_runs WHERE enforcement_id = 'enf_scen_j_restart';").stdout.strip()
# Clean synthetic test row
kctl("-n", "kube-hardening", "exec", "postgres-0", "--", "psql", "-U", "postgres", "-d", "kube_hardening", "-c",
     "DELETE FROM argus_gov.enforcement_runs WHERE enforcement_id = 'enf_scen_j_restart';")
pass_j = (j_status == "interrupted")
record("scenario_j_restart_recovery", pass_j,
       f"Simulated in-flight enforcement across governance pod restart; MarkInterruptedRuns reconciled status -> '{j_status}'",
       {"reconciled_status": j_status})

# Summary
passed_count = sum(1 for v in results["scenarios"].values() if v["passed"])
total_count = len(results["scenarios"])
results["summary"] = {
    "passed": passed_count,
    "total": total_count,
    "all_passed": passed_count == total_count,
}
with open(OUT_JSON, "w") as f:
    json.dump(results, f, indent=2)

print(f"\n=== Phase 7C Live Scenarios Complete: {passed_count}/{total_count} PASSED ===", flush=True)
print(f"Saved evidence to {OUT_JSON}", flush=True)
sys.exit(0 if passed_count == total_count else 1)
PY
