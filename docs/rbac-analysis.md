# Argus RBAC Analysis, Permission Inventory & AAL Engine (`Phase 7B`)

This document covers RBAC resource discovery, ServiceAccount-to-workload mapping, KubeGuard-inspired Aggregated Audit Logs (AALs), deterministic RBAC Permission Inventory resolution, preliminary security findings, and the 14 read-only RBAC/Audit REST API endpoints.

## 1. RBAC Resource Discovery & Least-Privilege Collector RBAC

- `collector/internal/kubernetes/discovery.go` and [`deployments/collector/rbac.yaml`](../deployments/collector/rbac.yaml) extend read-only discovery (`get`, `list`, `watch`) to `rbac.authorization.k8s.io/v1`:
  - `Role`, `RoleBinding`, `ClusterRole`, `ClusterRoleBinding`.
- **Zero `Secret` or ServiceAccount token access**: `Secret` remains strictly omitted from RBAC and blocked with HTTP `403` at the API layer.

## 2. ServiceAccount <-> Workload Identity Resolution

- Implemented in `collector/internal/audit/store.go` (`SyncServiceAccountWorkloads`) writing to `public.service_account_workloads`.
- Resolves each workload's `spec.template.spec.serviceAccountName` (defaulting to `default` in the workload's namespace when omitted).
- **Shared-ServiceAccount ambiguity preservation**: Whenever more than one active workload uses the same ServiceAccount (e.g., `shared-worker-a` and `shared-worker-b` sharing `argus-rbac-test/shared-observer`), Argus sets `shared_workload_ambiguity: true` and `attribution_ambiguous: true` on the ServiceAccount summary and AAL. Argus never falsely claims to know which specific workload emitted an API call from the Kubernetes audit principal alone.

## 3. KubeGuard-Inspired Aggregated Audit Logs (AALs)

- Implemented in `collector/internal/rbac/service.go` (`GetServiceAccountAAL`).
- Groups 5-minute `aggregated_audit_permissions` buckets by full permission tuple `(api_group, resource, subresource, resource_name, verb, target_namespace, is_non_resource, non_resource_url)` while separating:
  - `authorized_operations` (allowed requests)
  - `denied_operations` (denied requests — never merged into allowed operations!)
  - `other_operations` (auth failures / unknown)
- Computes exact raw-vs-aggregated byte compression (`raw_json_bytes` vs `aggregated_json_bytes`, `byte_reduction_pct`) and approximate token estimates (~4 bytes/token heuristic).
- **Measured live compression on `argus-rbac-test`**: `98.9%–99.1%` UTF-8 JSON byte reduction across all 5 active test ServiceAccounts.

## 4. Deterministic RBAC Permission Inventory & 3-Way Comparison

Implemented in `collector/internal/rbac/resolver.go` and `findings.go`:

- Resolves direct `ServiceAccount`, `User` (`system:serviceaccount:<ns>:<name>`), and built-in `Group` (`system:serviceaccounts:<ns>`, `system:serviceaccounts`, `system:authenticated`) subject bindings.
- Properly scopes `RoleBinding -> ClusterRole` grants to the `RoleBinding`'s namespace (never misreporting them as cluster-wide).
- Handles aggregated `ClusterRole` (`aggregationRule.clusterRoleSelectors`) metadata and tracks `is_shared_role`, `bound_subjects_count`, and multi-source overlapping bindings (`source_count > 1`).
- **3-Way Permission Comparison** (`PermissionComparison`):
  1. `granted_and_observed`: Granted by current RBAC and observed as authorized in the AAL window.
  2. `granted_not_observed`: Granted by current RBAC but unobserved in the window (explicitly noted as **not** proven unnecessary).
  3. `observed_denied`: Attempted at runtime and denied by Kubernetes RBAC (never automatically granted).
- **Preliminary RBAC Findings**: Flags cluster-admin/wildcard rules, sensitive resource access (`secrets`, `pods/exec`, `serviceaccounts/token`), privilege-escalation verbs (`bind`/`escalate`/`impersonate`), shared ServiceAccounts, shared Roles, and overlapping bindings. These are preliminary inventory diagnostics; authoritative `SubjectAccessReview` / cluster-wide effective permission simulation is deferred to Phase 7C.

## 5. Read-Only REST API Endpoints (`api:v0.2.0`)

All 14 new endpoints are served by the strictly read-only Go API (`kube_hardening_ro` DB role, zero K8s API access) and documented in [`docs/openapi.yaml`](./openapi.yaml):

- `GET /api/v1/serviceaccounts`
- `GET /api/v1/serviceaccounts/{id}`
- `GET /api/v1/serviceaccounts/{id}/workloads`
- `GET /api/v1/serviceaccounts/{id}/permissions`
- `GET /api/v1/serviceaccounts/{id}/bindings`
- `GET /api/v1/serviceaccounts/{id}/aal`
- `GET /api/v1/serviceaccounts/{id}/security-context`
- `GET /api/v1/rbac/roles` & `GET /api/v1/rbac/roles/{id}` (`?format=yaml`)
- `GET /api/v1/rbac/bindings`
- `GET /api/v1/rbac/findings`
- `GET /api/v1/audit/events` & `GET /api/v1/audit/events/{id}`
- `GET /api/v1/workloads/{workloadId}/rbac`
- Plus live `audit` health telemetry embedded in `GET /api/v1/status`.

## 6. Dashboard Integration (`frontend:v0.3.0`)

![RBAC Explorer](./screenshots/11-rbac-explorer.png)

![Audit Logs Explorer](./screenshots/13-audit-logs.png)
