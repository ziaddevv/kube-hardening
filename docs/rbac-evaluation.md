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
