# AGENTS.md — Argus (Agentic Kubernetes Security Hardening Platform)

This document provides persistent project context, architectural principles, technology decisions, and development constraints for contributors and AI coding agents working in this repository.

## 1. Project Objective

Build an **AI-assisted continuous least-privilege security hardening platform for Kubernetes workloads** covering both:

- **Internal workload-to-workload communication** (east-west traffic within and across namespaces).
- **External network communication** (egress traffic to external IP addresses, domains, and services).

The platform collects actual runtime network telemetry and Kubernetes resource configurations, builds a workload communication graph, compares observed behavior against existing network permissions, and recommends human-reviewed least-privilege security policies.

This is a university cybersecurity graduation project developed by a team of six students.

## 2. Security Problem

Kubernetes microservices communicate with internal services and external dependencies. Without explicit least-privilege network policies:

- Workloads inherit overly broad network connectivity by default.
- Lateral movement, unauthorized service access, command-and-control (C2) channels, and data exfiltration become significantly easier after a single pod compromise.
- Hand-crafting and maintaining accurate `NetworkPolicy` and `CiliumNetworkPolicy` manifests as microservices evolve is error-prone and difficult to audit.

## 3. Research Foundation & References

Primary research inspiration:

- **KubeGuard: LLM-Assisted Kubernetes Hardening via Configuration Files and Runtime Logs Analysis** — <https://arxiv.org/abs/2509.04191>
  - Uses runtime logs, Kubernetes manifests, structured log aggregation, and LLM prompt chaining to generate and refine security configurations.
  - Note: KubeGuard's published evaluation primarily targets internal Kubernetes communication. External domain-based egress policy management is an extension we design our architecture to support rather than an already validated capability of the paper.

Additional inspiration and infrastructure references (we build our own application codebase rather than forking these):

- Cilium & Hubble (<https://github.com/cilium/cilium>, <https://github.com/cilium/hubble>) — eBPF CNI and network observability provider.
- Otterize Network Mapper (<https://github.com/otterize/network-mapper>) — architectural inspiration for intent/traffic discovery.
- NP-Guard (<https://github.com/np-guard>) — reference for deterministic policy analysis and validation.

## 4. High-Level Architecture & Planned Components

The platform consists of four modular components consuming telemetry and configuration from any Kubernetes cluster running Cilium and Hubble Relay:

1. **Component 1 — Data Collection (Go Collector, Implemented in Phase 2)**
   - Located in `collector/` (`cmd/collector`, `internal/{config,models,output,hubble,kubernetes}`) with multi-stage `collector/Dockerfile` and least-privilege read-only manifests in `deployments/collector/`.
   - Connects directly to the **Hubble Relay gRPC API** (`github.com/cilium/cilium v1.19.11` `Observer.GetFlows`) to ingest raw internal and external network flow events (source/destination IPs, pod/namespace/workload metadata when available, ports, protocols, traffic direction, timestamps, verdicts, drop reasons, reply indicators, Cilium identities, and DNS/L7 metadata when available), with automatic jittered exponential-backoff reconnection and stream interruption / lost-event recording.
   - Connects directly to the **Kubernetes API** (`k8s.io/client-go v0.35.10` dynamic + discovery clients) to discover 13 core Kubernetes resources plus 3 optional Cilium CRDs (`CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`, `CiliumEndpoint`), emit initial synchronized `SNAPSHOT` records, continuously watch `ADDED`/`MODIFIED`/`DELETED` mutations, and sanitize all outputs (zero `Secret` access, `ConfigMap` data excluded by default, sensitive env/args/annotations/L7 headers redacted).
   - Decoupled from storage via `internal/output.Sink`; Phase 2 provides `FileSink` writing bounded rotating JSONL (`network-flows.jsonl`, `resource-events.jsonl`) and atomic `resource-snapshot.json` into `data/runtime/` (gitignored).
   - **Data Contracts (`schema_version: "v1"`)**:
     - `NetworkEvent`: `schema_version`, `cluster_id`, `collected_at`, `observed_at`, `event_kind` (`flow`, `lost_events`, `node_status`, `stream_interruption`), `node_name`, `original_network_event` (protojson), `stream_metadata`.
     - `ResourceEvent`: `schema_version`, `cluster_id`, `collected_at`, `event_type` (`SNAPSHOT`, `ADDED`, `MODIFIED`, `DELETED`), `api_version`, `kind`, `namespace`, `name`, `uid`, `resource_version`, `resource`.
     - `ResourceSnapshot`: `schema_version`, `cluster_id`, `captured_at`, `synced`, `discovered_resources`, `skipped_optional_crds`, `resource_counts`, `items`.
   - **Critical constraint**: Never discard external network events just because an endpoint cannot be mapped to a Kubernetes Pod.

2. **Component 2 — Data Processing & Persistent Storage (Implemented in Phase 3)**
   - **PostgreSQL 17** (`postgres:17.4-alpine`) deployed declaratively in `kube-hardening` (`deployments/postgres/`, `scripts/deploy-postgres.sh`) with `2Gi` PVC (`standard` local-path), dedicated non-superuser role `kube_hardening_app`, secret credentials never committed to Git, and `NetworkPolicy/postgres-allow-kube-hardening`.
   - Embedded versioned SQL migrations (`collector/migrations/001_initial_schema.sql`) managing 8 core tables: `network_events`, `resources`, `resource_history`, `pod_ip_history`, `workloads`, `communication_edges`, `collection_health`, and `schema_migrations`.
   - `PostgresSink` (`internal/storage/postgres`) and `MultiSink` (`internal/output`) supporting `STORAGE_MODE=file|postgres|both` with `pgx/v5` pooling, batched UUID-idempotent network inserts, stronger ordered/retrying resource inventory persistence (`internal/inventory`) with automatic resync callback on resource loss, and observable drop/error counters.
   - Incremental, restart-safe processing & bounded retention engine (`internal/processor`):
     - `internal/normalization`: evidence-based endpoint classification (`k8s_workload`, `standalone_pod`, `k8s_infrastructure`, `node_host`, `external_ip`, `external_domain`, `unknown`), IPv4/IPv6 + TCP/UDP/SCTP/ICMP, 3-state reply status (`reply`, `non_reply`, `unknown`).
     - `internal/identity`: stable workload resolution (`Pod -> ReplicaSet -> Deployment`, `StatefulSet`, `DaemonSet`, `Pod -> Job -> CronJob`, standalone Pod) using observation-time `pod_ip_history` and delayed reconciliation for late-arriving Kubernetes metadata.
     - `internal/aggregation`: 5-minute communication edge aggregation excluding reply traffic and folding egress/ingress into directed application edges + KubeGuard-inspired deterministic `AggregatedNetworkLog` (ANL) builder.
     - `internal/securitycontext` + `cmd/context-export`: internal Go `QueryService` API (supporting exact `normalized_flows` queries for short windows with transparent `hybrid`/`coarse_buckets` fallback) and CLI (`make context-export WORKLOAD=frontend NAMESPACE=boutique`) returning workload config, Pods, candidate Services/Policies, ANL, resource history, and collection health.

3. **Component 3 — Read-Only Backend REST API & Custom Dashboard (Implemented in Phases 4 & 5)**
   - **Read-Only Backend REST API (Phase 4 + Phase 5 flow explorer extension)**: Go stdlib `net/http` service (`collector/cmd/api`, `collector/internal/api/`, `collector/Dockerfile.api`, `deployments/api/`) exposing 26 strictly read-only endpoints (`/healthz`, `/readyz`, `/api/v1/{status,clusters,graph,workloads,edges,flows,resources,policies}`), backed by dedicated read-only PostgreSQL role `kube_hardening_ro` (`SELECT`-only, Secret `postgres-api-credentials`), `automountServiceAccountToken: false`, restricted local CORS allowlist, Cytoscape.js-ready communication graph with `ETag` / `304 Not Modified` polling, JSON/YAML config views, defense-in-depth Secret protection, and OpenAPI 3.0.3 spec (`docs/openapi.yaml`).
   - **Custom Frontend Dashboard (Implemented in Phase 5)**: Built from scratch in `frontend/` using **React 18**, **TypeScript 5.7 (strict)**, **Vite 6**, **Cytoscape.js + Dagre**, **Tailwind CSS**, **TanStack Query v5**, and **React Router v6** (not a fork of Hubble UI or Otterize). Includes 6 main pages (Overview, Network Graph, Workloads, Network Flows, Policies, System Health), incremental non-resetting ETag polling, right-side Workload (7 tabs incl. YAML/JSON config, Configuration History diff, ANL & Security Context) and Edge inspection panels, dark/light themes, multi-stage non-root Nginx container (`frontend/Dockerfile`, same-origin `/api/*` proxy), declarative manifests in `deployments/frontend/`, Vitest suite, and live Chrome verification (`docs/frontend.md`, `docs/screenshots/`).

4. **Component 4 — Argus Agentic AI Security Hardening Engine (Implemented in Phase 6 — Advisory Only)**
   - Separate Python `3.12` + FastAPI + LangGraph (`langgraph 0.6.11`) + OpenAI Responses API (`openai 1.109.1`, `https://agentrouter.org/v1`, `gpt-6.2-sol`, `store=False`, `reasoning={"effort": "high"}`) service in `hardening-engine/` with multi-stage non-root `hardening-engine/Dockerfile` and in-cluster manifests in `deployments/hardening-engine/`.
   - **Strict isolation & zero cluster writes**: `automountServiceAccountToken: false`, zero direct Kubernetes API access, zero shell/SQL/Secret/write tools; consumes cluster context exclusively via 19 validated, cluster-scoped read-only Argus REST API tools (`app/tools/registry.py`) and persists state exclusively in the dedicated PostgreSQL schema `argus_ai` (`kube_hardening_ai` role, `REVOKE ALL` on `public.*`).
   - Three core user-triggered workflows (explicit `confirm_cloud_submission: true` required; zero background paid LLM calls):
     1. **Policy Creation** — recommend least-privilege policies for unprotected workloads.
     2. **Policy Refinement** — narrow overly permissive existing policies without blindly removing silent-but-legitimate rules.
     3. **Drift Investigation** — investigate deterministically detected communication drift (`argus_ai.communication_baselines` + `argus_ai.drift_events`) using configuration history and runtime evidence.
   - Outputs strict structured JSON (`StructuredLLMOutput`) compiled deterministically into `NetworkPolicy` or (only when DNS telemetry evidence exists) `CiliumNetworkPolicy` YAML + unified diff + preliminary validation (`app/validation/policy_validator.py`).
   - **Safety invariants**:
     - The LLM must **never** directly mutate Kubernetes cluster resources.
     - All recommendations undergo deterministic preliminary validation and **explicit human review**; Kubernetes policy enforcement and GitOps automation are deferred to Phase 7.
     - Observed traffic is **not** automatically assumed legitimate or necessary.
     - Absence of observed traffic does **not** prove an existing permission is unnecessary.
     - Preserve uncertainty and return `insufficient_evidence` whenever telemetry or configuration evidence is insufficient.
   - Includes a Baseline A (deterministic ANL) / Baseline B (KubeGuard fixed prompt) / Approach C (Argus tool-calling agent) preliminary evaluation framework (`app/evaluation/benchmark.py`) and full React dashboard integration (Workload Hardening tab, AI Recommendations page, Drift Detection page, `frontend:v0.2.0`).

## 5. Technology Decisions

| Layer | Choice | Rationale |
| --- | --- | --- |
| Local Dev Cluster | `kind` (`security-lab`, 1 control-plane + 2 workers, Kubernetes `v1.35.5`) | Reproducible multi-node local Kubernetes environment; application logic remains distribution-agnostic and never relies on kind-specific APIs. |
| CNI & Policy Engine | Cilium `1.20.5` (`ipam.mode=kubernetes`, `kubeProxyReplacement=false`) | Industry-standard eBPF CNI supporting both Kubernetes `NetworkPolicy` and `CiliumNetworkPolicy` without writing custom eBPF programs. |
| Network Observability | Hubble + Hubble Relay (`hubble.ui.enabled=false`) | Cluster-wide gRPC flow API (`hubble-relay.kube-system.svc.cluster.local:80`) for both internal and external traffic; Hubble UI disabled because we build our own frontend. |
| GitOps Controller | Argo CD `v3.6.4` (namespace `argocd`) | Declarative GitOps management for test workloads and future platform deployments. |
| Initial Test Workload | Google Online Boutique `v0.10.7` (namespace `boutique`) | Realistic 12-service microservice application with built-in Locust load generator; matches the KubeGuard evaluation benchmark. |
| Collector (Phase 2) | Go `1.26.0`, `cilium v1.19.11` protobuf/gRPC API, `client-go v0.35.10`, `slog` | Native gRPC and Kubernetes dynamic informer support; `cilium v1.19.11` matches Go `1.26.0` and `client-go v0.35.10` while staying wire-compatible with Hubble Relay `v1.20.5`. |
| Storage & Processing (Phase 3) | PostgreSQL `17.4-alpine` (`pgx/v5`), embedded SQL migrations (`001`, `002`), Go processing packages | Single-instance `StatefulSet` + `2Gi` PVC in `kube-hardening` with non-superuser `kube_hardening_app` (write) and `kube_hardening_ro` (read-only API); relational + JSONB schema, 2 GiB PVC-calibrated retention (`1h` raw / `2h` normalized / `168h` 5m edges), exact short-window queries, and KubeGuard-inspired ANL/Security Context engine. |
| Read-Only Backend API (Phase 4/5) | Go `1.26.0` stdlib `net/http`, `pgx/v5`, `sigs.k8s.io/yaml`, distroless nonroot | Zero-framework read-only REST API (`:8081`, 26 endpoints), `kube_hardening_ro` DB role, no K8s API access, Cytoscape.js graph + ETag `304`, OpenAPI 3.0.3 (`docs/openapi.yaml`). |
| Custom Frontend Dashboard (Phases 5–7C) | React `18.3.1`, TypeScript `5.7.2`, Vite `6.0.7`, Cytoscape.js `3.30.4` + Dagre, Tailwind CSS `3.4.17`, TanStack Query `5.62.7`, unprivileged Nginx | Custom Argus interactive security observatory (`frontend/`, `deployments/frontend/`, `v0.4.0`), same-origin `/api` (`:8081`), `/api/v1/ai/` (`:8082`), and `/api/v1/gov/` (`:8083`) proxy, non-root `readOnlyRootFilesystem`, XSS-safe YAML/JSON & diff viewers, RBAC Explorer, Audit Logs, Governance Before/After/SAR diff & enforcement history. |
| Hardening Engine (Phase 6–7B) | Python `3.12.3`, `uv`, FastAPI `0.165.2`, LangGraph `0.6.11`, OpenAI SDK `1.109.1`, `psycopg 3.3.9` | Isolated advisory-only AI engine (`hardening-engine/`, `deployments/hardening-engine/`, `v0.2.0`), 19 network + 11 RBAC read-only Argus API tools, `kube_hardening_ai` owning isolated schema `argus_ai`, `automountServiceAccountToken: false`, OpenAI Responses API (`gpt-6.2-sol`, `store=false`), deterministic baselines/drift/manifest compiler/validator, OpenAPI 3.0.3 (`docs/ai-openapi.yaml`). |
| Governance & GitOps Engine (Phase 7C) | Go `1.26.0`, `pgx/v5`, `client-go v0.35.10`, `argus-gitops-0`, Argo CD `v3.6.4` | Isolated deterministic RBAC validation, Effective RBAC Permission Analyzer, live `SubjectAccessReview`, pod-log+audit `AppVerifier`, human approval with stale-snapshot invalidation, conflict-checked GitOps commits/rollbacks, and restricted Argo CD app `argus-rbac-test-rbac` (`kube-hardening/governance:v0.1.0`, `:8083`, `kube_hardening_gov` / `argus_gov`). |

## 6. Current Implementation Phase & Known Limitations

- **Completed Phases**:
  - **Phase 1 — Infrastructure and Test Environment**: Reproducible `kind` cluster (`security-lab`), Cilium + Hubble Relay, Argo CD, Online Boutique managed via Argo CD with active Locust traffic, automated scripts, and bounded sample fixtures in `data/samples/`.
  - **Phase 2 — Network Flow Collector & Kubernetes Configuration Retriever**: Go collector (`collector/`), unit & live integration tests, local `FileSink` writing to `data/runtime/`, multi-stage non-root `Dockerfile`, least-privilege read-only RBAC and in-cluster manifests (`deployments/collector/`), and `docs/collector.md`.
  - **Phase 3 — PostgreSQL, Data Normalization, and Security Context Engine**: PostgreSQL `17.4-alpine` deployment (`deployments/postgres/`), embedded migrations (`collector/migrations/`), `PostgresSink` + `MultiSink` (`STORAGE_MODE=file|postgres|both`), resource inventory + `pod_ip_history`, normalization, workload identity resolution, communication edge aggregation, KubeGuard-inspired ANL & Go Security Context API (`internal/{inventory,normalization,identity,aggregation,securitycontext,processor}`), `cmd/context-export`, bounded retention, `docs/database.md`, `docs/processing.md`, and exported fixtures (`data/samples/context-frontend.json`, `data/samples/anl-frontend.json`).
  - **Phase 4 — Backend REST API & Communication Graph Interface**: Addressed Phase 3 polish items (collector refresh, 2 GiB PVC-calibrated retention & `pg_database_size()` budget monitoring, 5-minute buckets + exact `normalized_flows` short-window queries, atomic stale edge cleanup during identity reconciliation); provisioned dedicated read-only PostgreSQL role `kube_hardening_ro`; implemented and deployed strictly read-only Go REST API (`collector/cmd/api`, `collector/internal/api/`, `collector/Dockerfile.api`, `deployments/api/`) with Cytoscape.js graph + ETag `304`, JSON/YAML configs, read-only PostgreSQL integration tests, `docs/api.md`, and `docs/openapi.yaml`.
  - **Phase 5 — Custom Kubernetes Security Dashboard & Interactive Network Graph**: Extended read-only API with `/api/v1/flows`, `/api/v1/flows/{flowId}`, `active_pod_count`, and `include_internal` (26 total endpoints); built custom React + TypeScript + Vite + Cytoscape.js + Tailwind + TanStack Query dashboard (`frontend/`) with 6 main pages, incremental non-resetting polling, right-side Workload (7 tabs incl. YAML/JSON, History diff, ANL/Security Context) and Edge inspection panels, unprivileged Nginx deployment (`deployments/frontend/`), Vitest suite (15 tests), live headless Chrome verification with 7 screenshots (`docs/screenshots/`), and `docs/frontend.md`.
  - **Phase 6 — Argus Agentic AI Security Hardening Engine**: Provisioned isolated PostgreSQL role `kube_hardening_ai` owning schema `argus_ai` (`REVOKE ALL` on `public.*`, Secret `postgres-ai-credentials`); built Python 3.12 + FastAPI + LangGraph + OpenAI Responses API service (`hardening-engine/`, 12 endpoints, 19 read-only Argus API tools, cloud sanitizer, deterministic manifest builder & preliminary validator, explicit communication baselines & deterministic drift detector, Baseline A/B/C evaluation harness, 14 Pytest security/workflow/PostgreSQL tests); integrated Hardening tab, AI Refinements page, and Drift Detection page into Argus Dashboard (`frontend:v0.2.4`); deployed `hardening-engine:v0.1.2` (`automountServiceAccountToken: false`); verified live `gpt-6.2-sol` runs on `boutique/checkoutservice` and `boutique/adservice`, plus `docs/ai-engine.md` and `docs/ai-openapi.yaml`.
  - **Phase 7B — Argus RBAC Observability and Agentic Security Hardening**: Enabled live `kube-apiserver` Metadata JSON audit logging in-place (`infrastructure/kind/audit-policy.yaml`, `scripts/enable-audit-logging.sh` with `--rollback`); deployed hardened `audit-collector` + RBAC-enabled `collector:v0.3.0` (read-only `Role`/`RoleBinding`/`ClusterRole`/`ClusterRoleBinding`, zero Secret access) and PostgreSQL migration `003_phase7b_rbac_audit.sql` (`audit_events`, `normalized_audit_events`, `audit_checkpoints`, `service_account_workloads`, `aggregated_audit_permissions`); implemented KubeGuard-inspired AALs (98.9%–99.1% measured byte reduction), deterministic RBAC Permission Inventory, 3-way Permission Comparison, preliminary findings, and 14 read-only RBAC/Audit REST API endpoints (`api:v0.2.0`, `docs/openapi.yaml`); extended `hardening-engine:v0.2.0` (`002_phase7b_rbac_hardening.sql`, 11 read-only RBAC tools, Role Creation / Role Refinement / RBAC Drift Investigation workflows, deterministic namespaced `Role`/`RoleBinding` builder & safety validator, deterministic runtime + config RBAC drift detector, `docs/ai-openapi.yaml`); integrated RBAC Explorer, Cytoscape Identity Graph, Audit Logs Explorer, Workload RBAC tab, RBAC AI Refinements, RBAC Drift tab, and System Health Audit card (`frontend:v0.3.0`); deployed controlled `argus-rbac-test` workloads (Scenarios A–H, `applications/rbac-test/`) and `evaluation/` benchmark harness with verified live Approach A results and live Scenario G/H drift detection (`docs/{audit-collection,rbac-analysis,rbac-hardening,rbac-evaluation}.md`).
  - **Phase 7C — Argus RBAC Validation, Governance, Enforcement and Evaluation Infrastructure**: Completed 4 live cloud `gpt-6.2-sol` RBAC verification runs (`evaluation/rbac/results/live_cloud_phase7b_verification.json`, incl. Rare Worker F1 `1.00` vs Approach A `0.80`); built complete deterministic 4-stage RBAC Validator + Effective RBAC Permission Analyzer + before/after comparison + shared-role blocking & overlapping-binding detection (`collector/internal/rbac/{effective,diff,validator}.go`); deployed isolated Governance REST API (`kube-hardening/governance:v0.1.0`, `:8083`, `argus_gov` schema + migration `002_phase7c_rbac_governance.sql`, operator-token auth, live `SubjectAccessReview`, pod-log+audit `AppVerifier`, stale-approval invalidation, restart reconciliation); configured cluster-internal GitOps RBAC bundles (`collector/internal/gitops/rbac.go`) and restricted Argo CD `AppProject/argus-rbac-test` + `Application/argus-rbac-test-rbac` (manual sync only, `argus-rbac-test` only, `Role`/`RoleBinding` only); integrated RBAC Governance UI (`frontend:v0.4.0`, `/governance`) with Before/Proposed/Verified SAR comparison & enforcement/rollback history; verified all 10 live integration Scenarios A–J (`scripts/run-phase7c-scenarios.sh`, `evaluation/rbac/results/phase7c_live_scenarios.json`); built unified Network + RBAC evaluator (`evaluation/runner.py`) exporting JSON + CSV summaries (`docs/governance.md`, `docs/gitops.md`).
- **Known Limitations (Phase 7C)**:
  - Controlled RBAC enforcement is strictly allowlisted to `argus-rbac-test` (`Role`/`RoleBinding` only); cluster-wide RBAC (`ClusterRole`/`ClusterRoleBinding`), system-managed roles, protected namespaces (`kube-system`, `kube-hardening`, `argocd`, `boutique`), and AI-driven privilege escalation on denied requests remain permanently blocked.
  - The AI Hardening Engine (`hardening-engine`) remains 100% advisory-only with `automountServiceAccountToken: false` and zero access to `argus_gov` or `argus-gitops`.
  - Live cloud LLM runs against `gpt-6.2-sol` require `OPENAI_API_KEY` via runtime UI entry (`POST /api/v1/ai/credentials`) or Secret `argus-llm-credentials`; `store=false` is requested on OpenAI Responses API calls, intended for local dev/testbed workloads only.
  - Full multi-model comparative Network + RBAC research benchmarking (including self-hosted local models) is deferred to **Phase 8**.
  - Hubble runs at L3/L4 without injected DNS/L7 proxies; `destination_names` and `l7` are unavailable unless DNS/L7 visibility policies are explicitly configured later.
  - API, Hardening Engine, Governance API, and Frontend run on internal `ClusterIP` services for local `port-forward` access; full production authentication/authorization (OIDC/JWT/mTLS) is mandatory before any shared or production exposure.
- **Remaining Phases (Not Yet Implemented — do not build until requested)**:
  - Phase 8 — Multi-Model Comparative Network + RBAC Research Evaluation (cloud + self-hosted local LLMs) and Final Capstone Thesis Analysis.

## 7. Development Constraints & Rules

1. **Incremental delivery**: Only implement the explicitly requested phase. Do not add placeholder services, empty directories, or speculative infrastructure (no Istio, Kafka, Prometheus, Grafana, PostgreSQL, or Elasticsearch in Phase 1).
2. **Internal + external parity**: Never introduce architectural assumptions or permanent Hubble filters that drop or exclude external network endpoints.
3. **Distribution neutrality**: Keep future application components strictly decoupled from `kind` and from the `infrastructure/` layer.
4. **Declarative & pinned**: Pin container image tags/digests, Helm chart versions, and Git revisions in `infrastructure/versions.env` and declarative manifests.
5. **Context safety**: Always pass `--context kind-security-lab` (or `--kube-context kind-security-lab`) in scripts and commands so unrelated clusters are never affected.
6. **Secret hygiene**: Never commit Kubernetes `Secret` objects, credentials, tokens, or Argo CD admin passwords into Git or `data/samples/`.
7. **Evidence-based verification**: Test every setup, script, and claim directly against the live cluster before reporting success.
