# Argus Governance Architecture (Phase 7C)

Argus enforces a strict separation between **AI-assisted recommendation** and **deterministic validation, human approval, controlled GitOps enforcement, live verification, and rollback**.

```mermaid
flowchart LR
    AI["Argus AI Engine (Advisory Only, :8082)"] -->|"Proposed Role / RoleBinding YAML"| VAL["4-Stage RBAC Validator & Effective Analyzer (:8083)"]
    K8S["Live Kubernetes RBAC Snapshot"] --> VAL
    VAL -->|"Validation + Diff + Baseline SAR"| HUM["Human Operator Review (X-Argus-Operator-Token)"]
    HUM -->|"Bound to manifest_bundle_hash + snapshot_id"| GIT["GitOps Repo Commit (argus-gitops :8085)"]
    GIT -->|"Revision-Pinned Manual Sync"| ARGO["Argo CD (argus-rbac-test-rbac)"]
    ARGO -->|"Reconciles argus-rbac-test ONLY"| SAR["Live SubjectAccessReview + AppVerifier"]
    SAR -->|"Pass"| DONE["Verified"]
    SAR -->|"FN / Regression"| RB["Conflict-Checked GitOps Rollback + Recovery SAR"]
```

## 1. Security Boundary & Least-Privilege Isolation

- **Advisory LLM Isolation**: `hardening-engine` runs with `automountServiceAccountToken: false`, zero Kubernetes API access, and zero privileges on PostgreSQL schema `argus_gov`.
- **Governance Service Scope (`deployments/governance/rbac.yaml`)**:
  - Cluster-wide scope is strictly read-only (`namespaces`, `serviceaccounts`, `roles`, `rolebindings`, `clusterroles`, `clusterrolebindings` `get/list`) plus `authorization.k8s.io/v1` `subjectaccessreviews` (`create`).
  - Argo CD sync scope is restricted by `resourceNames` to `argus-rbac-test-rbac` and `argus-policy-test-netpols` only.
  - Namespace scope is restricted strictly to `argus-rbac-test` (pod logs `get/list` + dry-run validation of `roles`/`rolebindings` and non-sensitive test resources).
  - **Zero** `cluster-admin`, **zero** `secrets`, **zero** `serviceaccounts/token`, **zero** `bind`, **zero** `escalate`, **zero** `impersonate`, and **zero** write permissions in `kube-system`, `kube-hardening`, `argocd`, or `boutique`.
- **Operator Authentication**: Privileged endpoints (`POST /api/v1/gov/approvals`, `/rbac/enforce`, `/rbac/rollback`, `/rbac/sar-verify`) require constant-time verified `X-Argus-Operator-Token` backed by Secret `argus-governance-operator-token`. Unauthenticated attempts return `HTTP 401` and are logged to `argus_gov.audit_events`.
- **Database Isolation**: `governance` connects as `kube_hardening_gov` (`NOSUPERUSER`), owning `argus_gov` with read-only `SELECT` on `public` and `argus_ai`.

## 2. Four-Stage Deterministic RBAC Validator (`collector/internal/rbac/validator.go`)

1. **Stage 1 — Schema, Structural & Security Boundary Validation**:
   - Enforces `rbac.authorization.k8s.io/v1` namespaced `Role` and `RoleBinding` only (`ClusterRole`/`ClusterRoleBinding` rejected).
   - Rejects protected namespaces, namespaces outside `ALLOWED_RBAC_NAMESPACES` (`argus-rbac-test`), system-managed Roles (`system:*`, `cluster-admin`, `admin`, `edit`, `view`), wildcard `*` apiGroups/resources/verbs, `secrets`, `serviceaccounts/token` create, `pods/exec`, `pods/attach`, `pods/portforward`, and `escalate`/`bind`/`impersonate`.
2. **Stage 2 — Cluster Referential & Discovery Validation**:
   - Validates API groups and resources against live Kubernetes API discovery (`ServerPreferredResources`).
   - Verifies target `ServiceAccount` exists and every `RoleBinding.roleRef` resolves to an existing or same-bundle `Role`.
3. **Stage 3 — Effective Permission Diff & Safety Analysis (`effective.go`, `diff.go`)**:
   - Models complete before-and-after effective permissions across all `RoleBindings` and `ClusterRoleBindings` referencing the ServiceAccount or its built-in groups (`system:serviceaccounts`, `system:serviceaccounts:<ns>`, `system:authenticated`).
   - Detects **overlapping bindings** (`remaining_excessive_permissions`) where narrowing one Role leaves permissions granted via another binding.
   - Blocks in-place modifications to **shared Roles** (`shared_role_blocked = true`) that impact sibling identities.
   - Blocks unauthorized privilege expansion for denied-only audit operations (`no_denied_request_privilege_expansion`).
   - Detects immutable `RoleBinding.roleRef` modifications and generates an ordered `delete -> create` replacement plan with explicit `temporary_gap_warnings`.
4. **Stage 4 — Live Kubernetes Server-Side Dry-Run**:
   - Executes `DryRun: ["All"]` against the live Kubernetes API server for `Role` and `RoleBinding` objects in `argus-rbac-test` (deferring anti-escalation lookup only when a `RoleBinding` references a brand-new `Role` created in the same bundle whose own Role dry-run passed).

## 3. Live `SubjectAccessReview` & Application Verification (`sar.go`, `appverify.go`)

- **Live SAR Verification**: Submits `authorization.k8s.io/v1` `SubjectAccessReview` as `system:serviceaccount:<ns>:<sa>` with groups `["system:serviceaccounts", "system:serviceaccounts:<ns>", "system:authenticated"]`, classifying outcomes as `TP`, `TN`, `FP`, `FN`, or `inconclusive` (never treating `evaluationError` as a pass), and cross-checking offline modeled decisions against live Kubernetes (`model_mismatch_count`).
- **Application Verification**: Inspects read-only pod logs in `argus-rbac-test` and recent `public.normalized_audit_events` for the target ServiceAccount — without creating tokens or impersonating workloads.

## 4. Governance Lifecycle & Stale Approval Protection

States: `Generated -> Validating -> Pending Review -> Approved / Rejected / Invalidated -> Ready -> Applying -> Verifying -> Verified / Failed / Rolled Back / Interrupted`.

- Approvals bind cryptographically to exact `manifest_bundle_hash`, `configuration_snapshot_id`, and live `resource_versions_snapshot`.
- Before enforcement, `governance` recomputes the live RBAC snapshot; any out-of-band RBAC mutation invalidates the approval (`decision = 'invalidated'`, `HTTP 409 stale_approval`).
- Startup reconciliation (`MarkInterruptedRuns`) marks any in-flight `ready`/`applying`/`verifying` runs as `interrupted` after restarts.

## 5. Governance REST API (`:8083`)

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz`, `/readyz`, `/api/v1/gov/status` | Public (local) | Service, DB, Argo CD, SAR, allowlist readiness |
| `GET /api/v1/gov/{validations,approvals,enforcements,rollbacks,audit}` | Public (local) | Read-only governance listings for Dashboard |
| `POST /api/v1/gov/rbac/validate` | Offline public; Dry-Run/SAR gated by Operator Token | 4-stage RBAC validation + before/after diff |
| `POST /api/v1/gov/approvals` | `X-Argus-Operator-Token` | Record human `approved` / `rejected` / `needs_investigation` decision |
| `POST /api/v1/gov/rbac/enforce` | `X-Argus-Operator-Token` | Stale check -> Git commit -> Argo CD sync -> live SAR + AppVerifier |
| `POST /api/v1/gov/rbac/rollback` | `X-Argus-Operator-Token` | Conflict check -> Git revert -> Argo CD sync (`prune=true`) -> recovery SAR |
| `POST /api/v1/gov/rbac/sar-verify` | `X-Argus-Operator-Token` | Standalone live `SubjectAccessReview` + modeled RBAC comparison |

## 6. Dashboard Integration

![Argus RBAC Governance Dashboard](screenshots/16-rbac-governance.png)
![Argus RBAC Enforcements and Rollbacks](screenshots/17-rbac-enforcements.png)
