# Argus Agentic AI Security Hardening Engine (Phase 6)

The **Argus Hardening Engine** (`hardening-engine/`) is an isolated, strictly advisory Python + FastAPI + LangGraph service that investigates Kubernetes workload communication and generates human-reviewed least-privilege network policy recommendations covering both internal (east-west) and external (egress) communication.

> [!IMPORTANT]
> **Advisory-Only Safety Boundary**: Phase 6 never creates, modifies, deletes, or enforces Kubernetes `NetworkPolicy` or `CiliumNetworkPolicy` objects. The container runs with `automountServiceAccountToken: false`, has zero Kubernetes API access, and exposes no policy enforcement endpoints. Accepting a recommendation in the UI records a human review status in the isolated PostgreSQL schema `argus_ai` only.

---

## 1. Architecture Overview

The Hardening Engine is deliberately separated from the Go Collector (`collector/`), the Go read-only REST API (`collector/cmd/api`), and the React Dashboard (`frontend/`):

- **Telemetry & Config Ingestion**: Exclusively through the Phase 4/5 Go Read-Only REST API (`http://api.kube-hardening.svc.cluster.local:8081`) via 19 validated, cluster-scoped read-only tools.
- **Persistent AI State**: Exclusively in the dedicated PostgreSQL schema `argus_ai` owned by the restricted role `kube_hardening_ai` (zero privileges on `public.*` telemetry/inventory tables).
- **Dashboard Access**: Exposed through the Nginx same-origin proxy (`/api/v1/ai/*` -> `hardening-engine.kube-hardening.svc.cluster.local:8082`).

```mermaid
flowchart LR
  UI["Argus Dashboard (React + Nginx)<br/>/api/v1/ai/*"] --> HE["Argus Hardening Engine<br/>(Python 3.12 + FastAPI + LangGraph :8082)<br/>automountServiceAccountToken: false"]
  HE -->|"19 Read-Only Tools (HTTP GET)"| API["Argus Read-Only Go API (:8081)<br/>kube_hardening_ro (SELECT-only)"]
  API -->|"SELECT public.*"| PG_PUB[("PostgreSQL 17<br/>schema: public")]
  HE -->|"Read/Write argus_ai.*"| PG_AI[("PostgreSQL 17<br/>schema: argus_ai<br/>role: kube_hardening_ai")]
  HE -->|"Explicit user-confirmed requests<br/>OpenAI Responses API (/v1/responses)<br/>store=false"| LLM["Configured Cloud LLM<br/>gpt-6.2-sol via agentrouter.org/v1"]
```

### LangGraph Workflow Architecture

Every user-triggered analysis executes inside a bounded LangGraph `StateGraph` (`hardening-engine/app/agents/graph.py`):

```mermaid
flowchart TD
  Start([POST /api/v1/ai/analyses]) --> V["validate_request<br/>(verify workflow, cluster, workload_id)"]
  V --> C["retrieve_initial_context<br/>(WorkloadSecurityContext, ANL, candidate policies,<br/>target policy / drift event, collection health)"]
  C --> L["llm_analysis<br/>(sanitized prompt + untrusted-evidence delimiters<br/>-> OpenAI Responses API, store=false)"]
  L -->|"Tool calls requested<br/>(count < LLM_MAX_TOOL_CALLS)"| T["execute_tools<br/>(19 read-only Argus tools,<br/>Pydantic arg validation, audited in argus_ai)"]
  T --> L
  L -->|"Structured JSON output<br/>or tool budget reached"| Val["validate_output<br/>(deterministic manifest builder + unified diff +<br/>preliminary validator + evidence-ID audit)"]
  Val --> Persist[("Persist RecommendationRecord &<br/>AnalysisRunRecord in argus_ai")]
  Persist --> Done([Return advisory recommendation<br/>pending human review])
```

---

## 2. Deterministic Engine vs. LLM Reasoning

Argus strictly avoids calling an LLM where deterministic computation is faster, cheaper, auditable, and more reliable:

| Responsibility | Execution Mode | Implementation |
| --- | --- | --- |
| Flow ingestion, normalization, workload identity resolution | **Deterministic (Go)** | `collector/internal/{normalization,identity,aggregation}` |
| Aggregated Network Logs (ANLs) & `WorkloadSecurityContext` | **Deterministic (Go)** | `collector/internal/securitycontext` |
| Communication baseline capture (`POST /api/v1/ai/baselines`) | **Deterministic (Python)** | `hardening-engine/app/workflows/drift.py` |
| Drift detection & misleading-flag computation (`POST /api/v1/ai/drift/check`) | **Deterministic (Python)** | `hardening-engine/app/workflows/drift.py` |
| Cloud secret/token redaction & untrusted-data wrapping | **Deterministic (Python)** | `hardening-engine/app/services/sanitizer.py` |
| Kubernetes `NetworkPolicy` / `CiliumNetworkPolicy` YAML compilation & unified diff | **Deterministic (Python)** | `hardening-engine/app/validation/policy_validator.py` |
| Preliminary manifest validation (schema, selector match, CIDR/ports, DNS check, evidence-ID verification) | **Deterministic (Python)** | `hardening-engine/app/validation/policy_validator.py` |
| **Policy Creation**: synthesizing controller specs, Services, env hints, ANLs, and missing/idle dependencies into structured rules + rationale | **LLM + Read-Only Tools** | `hardening-engine/app/agents/graph.py` |
| **Policy Refinement**: comparing existing policy permissions against observed traffic without blindly deleting silent-but-legitimate rules | **LLM + Read-Only Tools** | `hardening-engine/app/agents/graph.py` |
| **Drift Investigation**: correlating newly observed connections with recent config changes, peer workloads, dropped flows, and collection gaps | **LLM + Read-Only Tools** | `hardening-engine/app/agents/graph.py` |

---

## 3. Research Grounding: KubeGuard (`arXiv:2509.04191`) vs. Argus Extensions

Our architecture is directly grounded in **KubeGuard: LLM-Assisted Kubernetes Hardening via Configuration Files and Runtime Logs Analysis** ([arXiv:2509.04191](https://arxiv.org/abs/2509.04191)). We explicitly distinguish what is reproduced from KubeGuard, what reflects our engineering decisions, and where Argus extends the research:

| Category | Capability | Details |
| --- | --- | --- |
| **Reproduced from KubeGuard** | Aggregated Network Logs (ANLs) | Deterministic deduplication and aggregation of raw runtime network flows per workload (KubeGuard Section 3.1.3), built in Phase 3. |
| **Reproduced from KubeGuard** | Policy Creation & Refinement Workflows | Combining workload configuration manifests, Services, candidate policies, and ANLs to recommend least-privilege `NetworkPolicy` manifests (KubeGuard Section 3.2), with explicit human-in-the-loop review rather than autonomous enforcement. |
| **Reproduced from KubeGuard** | Epistemic Caution on Silent Permissions | Absence of observed traffic in a bounded window does not prove an existing policy rule is unnecessary; refinement preserves uncertainty and flags low-frequency/failover paths for human verification. |
| **Argus Engineering Decisions** | LangGraph StateGraph + OpenAI Responses API | Stateful bounded tool-calling graph (`LLM_MAX_TOOL_CALLS=12`), `store=false`, `reasoning={"effort": "high"}`, typed provider abstraction (`app/providers/base.py`) ready for future local models. |
| **Argus Engineering Decisions** | Structured JSON -> Deterministic YAML Compilation | The LLM emits a strict Pydantic schema (`StructuredLLMOutput`), never trusted free-form YAML; Argus compiles manifests and unified diffs deterministically and cross-checks every cited `evidence_id` against actual tool outputs. |
| **Argus Extensions Beyond KubeGuard** | 19 Read-Only Investigation Tools | Rather than a static one-shot prompt bundle, the agent selectively inspects peer workloads, resource configuration history, edge drop reasons, bounded flow samples, and collection health. |
| **Argus Extensions Beyond KubeGuard** | External Egress Parity (Honest DNS Handling) | Full support for external IPv4/IPv6 CIDR egress (`NetworkPolicy` `ipBlock`) and `CiliumNetworkPolicy` `toFQDNs` **only** when actual DNS evidence exists in Hubble telemetry (never fabricated from reverse-guessed domains). *Note: KubeGuard's published evaluation primarily focused on internal cluster communication and did not evaluate external domain-based egress policy generation.* |
| **Argus Extensions Beyond KubeGuard** | Deterministic Baselines & Continuous Drift Investigation | Explicit runtime baselines (`argus_ai.communication_baselines`), deterministic drift detection with `misleading_flags`, and on-demand agentic drift investigation (`drift_investigation`). |
| **Argus Extensions Beyond KubeGuard** | Full Interactive Dashboard & Isolated Audit Persistence | Dedicated React UI tabs/pages, real progress stages, tool-call audit logs, token/cost tracking, and human review workflow stored in `argus_ai`. |

---

## 4. Read-Only Tool Catalog (19 Tools)

All tools in `hardening-engine/app/tools/registry.py` are strictly cluster-scoped HTTP `GET` wrappers over the Go Read-Only REST API. Unknown tools (e.g., `run_shell`, `kubectl_apply`, `query_sql`, `get_secret`) are rejected with `status="denied"` and audited in `argus_ai.analysis_tool_calls`.

1. `list_namespaces` — Active namespaces and workload/policy counts.
2. `list_workloads` — Logical workloads (`wl:<id>`) and labels in a namespace.
3. `get_workload_details` — Metadata, labels, pods, candidate services, and traffic summary.
4. `get_workload_configuration` — Sanitized Kubernetes controller manifest (`spec`, ports, env hints, labels).
5. `get_workload_pods` — Owned Pods, container images, ports, and security contexts.
6. `get_workload_services` — Kubernetes Services whose selectors match the workload.
7. `get_resource_history` — Historical `SNAPSHOT`/`ADDED`/`MODIFIED`/`DELETED` versions for `<cluster>:<uid>`.
8. `get_workload_anl` — KubeGuard-inspired Aggregated Network Log over a window.
9. `get_workload_security_context` — Complete `WorkloadSecurityContext` bundle.
10. `get_workload_connections` — Aggregated inbound/outbound directed edges (`edge_<id>`).
11. `get_workload_flows` — Bounded individual normalized Hubble flow samples.
12. `get_communication_graph` — Bounded Cytoscape graph nodes and edges for a namespace or workload.
13. `get_edge_details` — Directed edge inspection (verdicts, drop reasons, DNS evidence, samples).
14. `get_edge_flows` — Bounded individual flow samples matching a specific `edge_<id>`.
15. `list_network_policies` — Existing `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` objects.
16. `get_network_policy` — Full policy spec and candidate workloads by `<cluster>:<uid>`.
17. `get_workload_candidate_policies` — Selector/namespace candidate policy associations for a workload.
18. `get_collection_health` — Hubble freshness, inventory sync, processing backlog, and 24h loss/interruption counters.
19. `get_observation_coverage` — Earliest/latest retained raw events, normalized flows, and 5-minute buckets.

---

## 5. Prompt Methodology, AI Security & Cloud Privacy Boundary

### Prompt Versioning (`v1.0.0-kubeguard-argus`)

Prompt templates live in `hardening-engine/app/prompts/templates.py` and are stamped onto every `analysis_runs` and `recommendations` row for reproducibility. Every workflow prompt enforces:
- **Anti-injection framing**: All Kubernetes names, labels, annotations, args, and network telemetry are treated strictly as untrusted data inside `<untrusted_evidence source="...">...</untrusted_evidence>` blocks; instructions embedded inside cluster metadata must be ignored.
- **Honest abstention**: If telemetry is missing, degraded, or inconclusive, the model must return `analysis_status: "insufficient_evidence"` with explicit `uncertainties` and `additional_information_required` rather than guessing.
- **Grounded evidence IDs**: Every finding and rule must cite real IDs observed in tool responses; the deterministic validator rejects fabricated references.
- **No fabricated domains**: `CiliumNetworkPolicy` `toFQDNs` rules are permitted only when DNS names appear in Hubble observations; otherwise the model must use `ipBlock` CIDRs or report an uncertainty.
- **No private chain-of-thought storage**: Internal reasoning tokens are never persisted or exposed via the API; only structured findings, evidence references, and tool-call audit summaries are returned.

### Cloud Privacy Boundary & Sanitization

Before any context leaves the cluster for the configured cloud LLM (`https://agentrouter.org/v1`):
1. **Explicit User Confirmation**: Every analysis requires `confirm_cloud_submission: true` and an interactive checkbox in the dashboard. No automatic background or cron LLM calls exist.
2. **Pre-Cloud Sanitization (`app/services/sanitizer.py`)**:
   - Rejects `Secret` resources entirely (`ArgusAPIClient` raises HTTP 403 on `kind=Secret`).
   - Redacts sensitive env var names (`*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*`, `*CREDENTIAL*`, `*AUTH*`), `secretKeyRef`, bearer tokens, JWTs, PEM private keys, and sensitive annotations (`kubectl.kubernetes.io/last-applied-configuration`, `managedFields`).
   - Truncates oversized payloads deterministically.
3. **Retention Disclosure**: Argus sends `store=false` to the OpenAI Responses API. **However, `store=false` is a client request and does not guarantee zero provider-side retention or logging.** Phase 6 is intended for local development and non-sensitive lab environments (such as Online Boutique in `kind-security-lab`). Do not submit sensitive production cluster data to third-party cloud LLM endpoints without an organizational DPA or a self-hosted local model.

---

## 6. Preliminary Evaluation Framework (Baseline A vs. Baseline B vs. Approach C)

`hardening-engine/app/evaluation/benchmark.py` provides a reproducible harness comparing three approaches against an independent `ExpectedPermissionSpec` (derived from microservice architecture rather than blindly mirroring observed flows):

- **Baseline A (Deterministic ANL-Only)**: Purely deterministic policy synthesis from observed ANL traffic (zero LLM calls).
- **Baseline B (KubeGuard-Style Fixed Prompt Chain)**: Single-pass LLM generation from workload config + ANL without iterative tool calling.
- **Approach C (Argus Tool-Calling Agent)**: Full LangGraph agent with bounded read-only Argus investigation tools and deterministic validation.

Metrics recorded per workload: `yaml_valid`, `selector_matches_workload`, `validation_passed`, `expected_ports_preserved_ratio`, `extra_unrequested_ports`, `tool_calls`, `total_tokens`, `latency_ms`, and `analysis_status`.

### Live Baseline A Measurement on `kind-security-lab` (Online Boutique `v0.10.7`, 15m Window)

Evaluated directly against the live Online Boutique cluster (`GET /api/v1/workloads/{id}/security-context?window=15m`, `2026-12-06`):

| Workload | Approach | YAML Valid | Selector OK | Expected Ports Preserved | Extra Unrequested Ports | Latency | Key Finding |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `boutique/frontend` | **Baseline A** (Deterministic ANL) | Yes | Yes | `1.000` (`11/11`) | `0` | `9 ms` | High-churn HTTP/gRPC traffic exercised all expected downstream ports plus DNS during the 15m window. |
| `boutique/cartservice` | **Baseline A** (Deterministic ANL) | Yes | Yes | `0.667` (`2/3`) | `1` | `5 ms` | **Missed CoreDNS UDP/53** because `cartservice` held a persistent TCP connection to `redis-cart:6379` without re-resolving DNS during the 15m window; also included 1 unrequested observed port. |

> [!NOTE]
> **Why this empirical result matters**: Even on a busy 15-minute traffic window, purely deterministic traffic-only policy synthesis (Baseline A) dropped a critical dependency (`UDP/53` DNS) for `cartservice` due to persistent TCP connection pooling. Combining Kubernetes configuration context (env vars like `REDIS_ADDR=redis-cart:6379` that require DNS on pod restart) with runtime ANLs and investigative tool calls (Approaches B and C) directly addresses this blind spot.
>
> **Pending Live Cloud Benchmarks**: Baseline B and Approach C live cloud runs against `gpt-6.2-sol` require a valid `OPENAI_API_KEY` and are pending user-supplied credentials (both code paths are unit-tested end-to-end with mocked responses in `hardening-engine/tests/test_evaluation_and_postgres.py`).

---

## 7. Dashboard UI Verification (Live Screenshots)

All three Phase 6 dashboard views were verified live in headless Chrome (`1440x900`) against the deployed `frontend:v0.2.0` -> `hardening-engine:v0.1.0` -> `api:v0.1.1` stack with zero console or page errors:

### Workload Hardening Tab (`Network Graph` -> `frontend` -> `Hardening`)
![Workload Hardening Tab](screenshots/08-workload-hardening-tab.png)

### AI Security Recommendations Page (`/recommendations`)
![AI Security Recommendations Page](screenshots/09-ai-recommendations.png)

### Communication Drift Investigation Page (`/drift`)
![Communication Drift Investigation Page](screenshots/10-drift-detection.png)

---

## 8. Running, Configuring & Deploying

### Prerequisites

- PostgreSQL deployed with the Phase 6 `kube_hardening_ai` role and `argus_ai` schema (`./scripts/deploy-postgres.sh`).
- Argus Go Read-Only API running (`api.kube-hardening.svc.cluster.local:8081` in-cluster or `make port-forward-api` locally).
- Optional for live cloud LLM runs: an `OPENAI_API_KEY` valid for `OPENAI_BASE_URL` (default `https://agentrouter.org/v1`). **Never commit API keys to Git.**

### Run Tests (No API Key Required)

```bash
# Install Python dependencies into hardening-engine/.venv via uv
make ai-install

# Run unit + mocked workflow + security + evaluation tests (14 tests)
make ai-test

# Run full suite including live PostgreSQL argus_ai integration tests
make port-forward-postgres   # in another terminal
make ai-test-postgres
```

### Configure `OPENAI_API_KEY` & Deploy In-Cluster

```bash
# 1. Create the runtime-only Secret (never committed to Git)
kubectl --context kind-security-lab -n kube-hardening create secret generic hardening-engine-llm-credentials \
  --from-literal=OPENAI_API_KEY='<your-api-key>' \
  --dry-run=client -o yaml | kubectl --context kind-security-lab apply -f -

# 2. Build, load into kind nodes, and deploy hardening-engine + frontend
make ai-docker && make ai-deploy
make frontend-docker && make frontend-deploy

# 3. Verify readiness & status (never echoes the API key)
make port-forward-ai
curl -s http://127.0.0.1:8082/api/v1/ai/status | jq .
```

### Run Locally Against Port-Forwarded PostgreSQL & Go API

```bash
cp hardening-engine/.env.example hardening-engine/.env
# Edit hardening-engine/.env to add OPENAI_API_KEY (gitignored) and AI_DATABASE_URL (from `make ai-dsn`)
make ai-run
```

For full OpenAPI endpoint definitions, see [docs/ai-openapi.yaml](ai-openapi.yaml). For Kubernetes manifest details, see [deployments/hardening-engine/README.md](../deployments/hardening-engine/README.md).

---

## 9. Known Limitations & Phase 7 Roadmap

- **Live Cloud LLM Verification Pending Credentials**: Without `OPENAI_API_KEY`, the engine starts cleanly, serves deterministic baselines/drift checks and stored history, reports `provider_configured: false`, and returns `HTTP 503 llm_provider_not_configured` on `POST /api/v1/ai/analyses`. Live cloud runs against `gpt-6.2-sol` (Policy Creation, Refinement, Drift Investigation, and Baseline B/C comparative scores) remain to be executed once credentials are provided.
- **Preliminary Validation Only**: `app/validation/policy_validator.py` checks YAML syntax, label selector alignment, ports/CIDRs, CoreDNS presence, and evidence-ID grounding. Authoritative effective Kubernetes/Cilium policy evaluation (NP-Guard / multi-policy union/intersection semantics) is deferred to Phase 7.
- **No DNS / L7 Telemetry Without Visibility Policies**: Because Hubble runs at L3/L4 in `kind-security-lab`, `destination_names` and `l7` fields are empty by default; external rules are therefore IP/CIDR-grounded unless DNS visibility is explicitly enabled later.
- **Advisory Only (No Cluster Enforcement)**: Kubernetes policy application, dry-run admission checks, canary/audit enforcement, and GitOps PR/Argo CD sync workflows are intentionally deferred to Phase 7.
- **Single-Cluster Local Access (No User Auth)**: Like the Phase 4/5 API and Dashboard, the Hardening Engine runs on an internal `ClusterIP` service for local `port-forward` use. OIDC/JWT authentication and RBAC are mandatory before any shared or non-local exposure.
- **Future Provider Extensibility**: `app/providers/base.py` abstracts provider calls so self-hosted local models (e.g., Ollama / vLLM) can be added in Phase 7+ without modifying LangGraph workflows or tool schemas.
