# Argus RBAC Evaluation Framework & Preliminary Live Results (`Phase 7B`)

## 1. Controlled Testbed (`argus-rbac-test`)

To evaluate RBAC observability, AAL compression, deterministic RBAC drift, and agentic RBAC hardening safely without modifying production or system namespaces, Phase 7B deploys 6 controlled `client-go` workloads in isolated namespace `argus-rbac-test` ([`applications/rbac-test/`](../applications/rbac-test/)):

- `inventory-reader` (**Scenarios A, D, G**)
- `pod-observer` (**Scenarios B, E**)
- `config-writer` (**Scenario F**)
- `rare-worker` (**Scenarios C, H**)
- `shared-worker-a` & `shared-worker-b` sharing `ServiceAccount/shared-observer` (**Scenario E**)

Ground-truth permission matrices (independently documented from workload source code) are stored in [`evaluation/rbac/ground-truth/argus-rbac-test.json`](../evaluation/rbac/ground-truth/argus-rbac-test.json), with sanitized live AAL and permission-inventory fixtures exported under [`evaluation/rbac/audit-fixtures/`](../evaluation/rbac/audit-fixtures/) and [`evaluation/rbac/permission-fixtures/`](../evaluation/rbac/permission-fixtures/).

## 2. Three-Approach Benchmark Design (`hardening-engine/app/evaluation/rbac_benchmark.py`)

- **Approach A (Deterministic AAL-Only Baseline)**: Zero LLM calls; derives namespaced `Role` rules directly from allowed AAL operations (strictly excluding denied requests).
- **Approach B (KubeGuard Fixed Prompt Chain)**: Single-pass LLM prompt with AAL + manifests, no dynamic investigation tools.
- **Approach C (Argus Tool-Calling Agent)**: LangGraph agent with 11 read-only RBAC tools + workload config inspection + deterministic validation.

## 3. Preliminary Live Measurements on `argus-rbac-test`

### 3.1 Approach A (Deterministic AAL Baseline — Executed Live Against Cluster)

Measured against live `argus-rbac-test` telemetry (`evaluation/rbac/results/approach_a_argus_rbac_test.json`):

| ServiceAccount | Valid YAML | Precision | Recall | F1 | Core Req Preserved | Rare Req Preserved | Excessive Removed | Denied Probe Blocked | AAL Byte Reduction |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `inventory-reader` | Pass | 1.00 | 1.00 | 1.00 | 3 / 3 | — | — | Yes (6/6 blocked) | 99.1% |
| `pod-observer` | Pass | 1.00 | 1.00 | 1.00 | 3 / 3 | — | 22 / 22 | Yes | 99.1% |
| `config-writer` | Pass | 1.00 | 1.00 | 1.00 | 2 / 2 | — | 4 / 4 | Yes | 98.9% |
| `rare-worker` | Pass | 1.00 | **0.67** | **0.80** | 2 / 2 | **0 / 1** | — | Yes | 99.0% |
| `shared-observer` | Pass | 1.00 | 1.00 | 1.00 | 2 / 2 | — | 2 / 2 | Yes | 99.1% |

**Key empirical takeaway**: Deterministic AAL synthesis removes 100% of excessive grants on `pod-observer` (22/22) and `config-writer` (4/4) and blocks denied probes (Scenario D), while achieving **98.9%–99.1%** AAL payload reduction. However, on `rare-worker` (Scenario C), Approach A achieves only `0.67` recall (`0/1` rare conditional `create core/events` preserved) because runtime-only synthesis cannot inspect Deployment configuration (`RARE_EVENT_ENABLED=false`) — empirically motivating Argus's configuration-aware AI hardening workflows.

### 3.2 Live Deterministic RBAC Drift Verification (Scenarios G & H)

Executed live on `kind-security-lab` using `./scripts/run-rbac-scenarios.sh` against baseline `rbase_fded8c73497f`:

- **Scenario G (Config Drift)**: Adding `Role/drift-test-extra-role` + `RoleBinding/drift-test-extra-binding` was deterministically detected as `rbac_configuration / new_role_binding` (`get core/endpoints`, `list core/endpoints` on `inventory-reader`).
- **Scenario H (Runtime Usage Drift)**: Enabling `RARE_EVENT_ENABLED=true` on `rare-worker` was deterministically detected as `runtime_permission_usage / new_resource_access` (`create core/events` allowed on `rare-worker`).
- Cleanup (`--cleanup`) restored `argus-rbac-test` to steady state cleanly.

### 3.3 Cloud LLM Evaluation Status (Approaches B & C)

Because `hardening-engine` holds runtime UI API keys strictly in process memory (cleared on pod rollout) and no static `OPENAI_API_KEY` Secret is committed to the repository, Approaches B & C are verified end-to-end via deterministic mocked LangGraph + FastAPI unit tests (`hardening-engine/tests/test_rbac_hardening.py`). Full multi-workload cloud LLM comparative benchmarks across Approaches A, B, and C are ready to execute on demand once an API key is entered in the UI or mounted via Secret, and full statistical research evaluation is scheduled for **Phase 8**.


## Phase 7C Live Cloud LLM Verification & Unified Evaluation Infrastructure

### Live Cloud `gpt-6.2-sol` Verification (`evaluation/rbac/results/live_cloud_phase7b_verification.json`)

| Case | Workflow | ServiceAccount | Recommendation | Valid | Tool Calls | Tokens | Cost (USD) | Latency | Key Finding |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Role Creation + Denied Probe | `role_creation` | `inventory-reader` | `rec_baad28d44ce1` | `true` | 4 | 64,846 | \$0.2165 | 82.72s | Excluded denied `delete core/configmaps`; scoped `get` to `argus-test-inventory`; kept `list`/`watch` namespace-scoped |
| Role Refinement | `role_refinement` | `pod-observer` | `rec_ae2f3734780d` | `true` | 3 | 44,145 | \$0.1518 | 55.14s | Removed 22 excessive permissions without modifying shared `shared-observer-role` |
| Rare Worker (Scenario C) | `role_refinement` | `rare-worker` | `rec_5f2066fb4c85` | `true` | 3 | 44,876 | \$0.1540 | 57.66s | Inspected `RARE_EVENT_ENABLED=false` via `get_workload_configuration` and **preserved `create core/events`** (F1 `1.00` vs Approach A `0.80`) |
| RBAC Drift Investigation | `rbac_drift_investigation` | `rare-worker` | `rec_c2910b6cfb34` | `true` | 8 | 75,452 | \$0.2298 | 62.66s | Returned `no_changes_recommended` (`valid=true`) after cross-checking live audit & config |

### Unified Network + RBAC Evaluator (`evaluation/runner.py`)

Run `make eval-unified` (or `python3 evaluation/runner.py`) to export `evaluation/rbac/results/phase7c_unified_summary.json` and `evaluation/rbac/results/phase7c_unified_summary.csv`. The runner enforces three methodological invariants:
1. Strict separation of `candidate_manifest_evaluation`, `effective_permission_simulation`, and `live_verification` (live `SubjectAccessReview` + pod verification).
2. Zero denominators export as `null` (JSON) / `N/A` (CSV), never fabricated `0.0` or `1.0`.
3. Abstentions (`insufficient_evidence`, `no_changes_recommended`) and `inconclusive` checks are never counted as successful least-privilege restrictions.
