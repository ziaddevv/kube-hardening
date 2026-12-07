# Argus Agentic RBAC Security Hardening Engine (`Phase 7B`)

Argus extends the existing isolated Python 3.12 + FastAPI + LangGraph `hardening-engine` service (`hardening-engine:v0.2.0`) into a **dual-domain (NetworkPolicy + RBAC)** advisory hardening engine while preserving strict isolation (`automountServiceAccountToken: false`, zero direct Kubernetes API access, isolated PostgreSQL schema `argus_ai`).

## 1. Research Grounding vs. Argus Extensions

- **KubeGuard (`arXiv:2509.04191`) Reproduced Methodology**:
  - Uses Aggregated Audit Logs (AALs) and Kubernetes workload/RBAC manifests to drive structured **Role Creation** (`role_creation`) and **Role Refinement** (`role_refinement`) workflows.
- **Argus Phase 7B Extensions**:
  - **11 Bounded Read-Only RBAC Tools** (`hardening-engine/app/tools/registry.py`) plus `get_workload_configuration`, strictly scoped to a single cluster and documented Argus REST API endpoints:
    `get_service_account`, `get_service_account_workloads`, `get_service_account_roles`, `get_service_account_bindings`, `get_granted_permissions`, `get_aggregated_audit_logs`, `get_rbac_security_context`, `get_rbac_configuration_history`, `get_rbac_findings`, `get_audit_events`, `get_audit_collection_health`.
  - **Shared-ServiceAccount & Shared-Role Safety**: Preserves multi-workload attribution ambiguity and forbids in-place edits to Roles shared across multiple subjects.
  - **Overlapping-Binding Provenance**: Explains additive Kubernetes RBAC semantics so operators know when another `RoleBinding` or `ClusterRoleBinding` continues to grant a permission.
  - **Deterministic RBAC Drift Detection & Investigation** (`hardening-engine/app/workflows/rbac_drift.py`): Pure deterministic set comparison (zero LLM calls) detecting both **Runtime Permission Usage Drift** (`new_api_operation`, `new_subresource_access`, `new_cross_namespace_access`, `new_resource_access`, `new_denied_request`) and **RBAC Configuration Drift** (`new_role_binding`, `new_cluster_role_binding`, `role_rules_expanded`, `new_wildcard_permission`, `new_sensitive_resource_access`), backed by `argus_ai.rbac_baselines` and `argus_ai.rbac_drift_events` (`002_phase7b_rbac_hardening.sql`), with user-triggered `rbac_drift_investigation`.

## 2. Deterministic Manifest Compilation & Safety Validator

Implemented in [`hardening-engine/app/validation/rbac_validator.py`](../hardening-engine/app/validation/rbac_validator.py):

- The LLM returns strict JSON conforming to `StructuredRBACLLMOutput` (never raw unvalidated YAML).
- Argus deterministically compiles ONLY namespaced `rbac.authorization.k8s.io/v1` `Role` and `RoleBinding` manifests tagged with `app.kubernetes.io/managed-by: argus-advisory` and `argus.security/enforced: "false"`.
- **Hard Deterministic Rejection Checks** (failures mark the recommendation `validation_failed`):
  1. `evidence_references_grounded` — rejects fabricated or unretrieved evidence identifiers.
  2. `no_cluster_scoped_rbac` — rejects `ClusterRole` and `ClusterRoleBinding` proposals.
  3. `no_system_managed_role_edit` — rejects modifying or targeting `system:*` or system-managed roles.
  4. `no_in_place_shared_role_edit` — rejects modifying a shared Role in place during `role_refinement`.
  5. `no_wildcard_permissions` — rejects `*` in `apiGroups`, `resources`, or `verbs`.
  6. `no_privilege_escalation_rules` — rejects `bind`, `escalate`, `impersonate`, and `create serviceaccounts/token`.
  7. `no_denied_request_privilege_expansion` — rejects any proposed rule that grants a `(apiGroup, resource, subresource, verb)` observed **only** as `denied` in audit logs and not already granted.
  8. `role_binding_subject_match` & `role_binding_roleref_match` — verifies exact subject and `roleRef` binding.
- **Advisory Warnings**: Flags sensitive resources (`secrets`, `pods/exec`, `nodes`, webhooks) and degraded audit collection coverage.

## 3. Strict Advisory-Only Scope Boundary

Phase 7B is strictly **advisory-only**:
- Zero automated Kubernetes RBAC enforcement or cluster mutations.
- Zero AI-driven privilege expansion on denied requests.
- Authoritative `SubjectAccessReview` / effective RBAC evaluation, human-approved RBAC GitOps sync, and rollback are deferred to **Phase 7C**.

## 4. API & Dashboard

- New AI API endpoints documented in [`docs/ai-openapi.yaml`](./ai-openapi.yaml): `POST/GET /api/v1/ai/rbac/baselines`, `POST /api/v1/ai/rbac/drift/check`, `GET /api/v1/ai/rbac/drift/events`, plus `security_domain` and `service_account_id` support on `/api/v1/ai/analyses` and `/api/v1/ai/recommendations`.

![RBAC Drift Detection](./screenshots/14-rbac-drift.png)
