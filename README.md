# Argus — Agentic Kubernetes Security Hardening Platform

An AI-assisted continuous least-privilege network security hardening platform for Kubernetes workloads covering both **internal east-west communication** and **external egress communication**.

Inspired by [KubeGuard: LLM-Assisted Kubernetes Hardening via Configuration Files and Runtime Logs Analysis](https://arxiv.org/abs/2509.04191), **Argus** collects runtime network flows from Cilium/Hubble Relay and resource configurations from the Kubernetes API, builds an interactive internal/external communication graph, and uses pretrained LLMs with bounded read-only investigation tools, deterministic validation, and explicit human review to create, refine, and investigate least-privilege `NetworkPolicy` and `CiliumNetworkPolicy` manifests.

## Current Implementation Status

| Phase | Scope | Status |
| --- | --- | --- |
| **Phase 1** | Reproducible local `kind` cluster (`security-lab`), Cilium CNI, Hubble + Hubble Relay, Argo CD, Google Online Boutique with active Locust load generator, sample telemetry & config collection, verification scripts, and architecture documentation. | **Implemented & Verified** |
| **Phase 2** | Go Network Flow Collector (Hubble Relay native gRPC `GetFlows` + reconnection) and Kubernetes Configuration Retriever (`client-go` dynamic discovery, initial snapshot, live `ADDED`/`MODIFIED`/`DELETED` watch, sanitization), bounded local `FileSink` (`data/runtime/`), least-privilege read-only RBAC, multi-stage `Dockerfile`, and `kind` deployment manifests. | **Implemented & Verified** |
| **Phase 3** | PostgreSQL `17.4-alpine` persistent deployment (`StatefulSet` + PVC + least-privilege roles + `NetworkPolicy`), versioned SQL migrations, `PostgresSink` & `MultiSink` (`file`/`postgres`/`both`), Kubernetes resource inventory + history, network normalization, workload identity resolution, 5-minute communication edge aggregation + exact short-window queries, KubeGuard-inspired Aggregated Network Logs (ANL), Go Security Context API, `context-export` CLI, and 2 GiB PVC-calibrated retention & storage monitoring. | **Implemented & Verified** |
| **Phase 4** | Strictly read-only Go REST API (`collector/cmd/api`, 26 endpoints on `:8081` incl. cluster flow explorer), dedicated read-only PostgreSQL role (`kube_hardening_ro`), Cytoscape.js-ready communication graph with `ETag`/`304` polling, workload/edge/flow/resource/policy/ANL/Security Context inspection, JSON/YAML config views, non-root distroless container (`Dockerfile.api`), in-cluster deployment (`deployments/api/`), OpenAPI 3.0.3 spec (`docs/openapi.yaml`), and live read-only PostgreSQL integration tests. | **Implemented & Verified** |
| **Phase 5** | Custom React + TypeScript + Vite + Cytoscape.js + Tailwind + TanStack Query security dashboard (`frontend/`) with Overview, interactive Network Graph (incremental polling, namespace grouping, workload & edge inspection panels, YAML/JSON & History Diff viewers, ANL/Security Context), Workloads, Network Flows, Policies, and System Health pages, unprivileged Nginx reverse-proxy deployment (`deployments/frontend/`), Vitest suite, and live browser verification (`docs/frontend.md`). | **Implemented & Verified** |
| **Phase 6** | **Argus Hardening Engine** (`hardening-engine/`): isolated Python 3.12 + FastAPI + LangGraph + OpenAI Responses API (`gpt-6.2-sol`, `store=false`) advisory service with 19 read-only Argus REST API tools, isolated PostgreSQL role/schema (`kube_hardening_ai` / `argus_ai`), Policy Creation / Refinement / Drift Investigation workflows, deterministic baselines & drift detection, deterministic manifest compilation + preliminary validation, Baseline A/B/C evaluation harness, Pytest suite, Argus Dashboard Hardening/Recommendations/Drift views (`frontend:v0.2.0`), `docs/ai-engine.md`, and `docs/ai-openapi.yaml`. | **Implemented & Verified (Advisory Only)** |
| **Phase 7B** | **Argus RBAC Observability & Agentic Security Hardening**: Live `kube-apiserver` Metadata JSON audit logging (`infrastructure/kind/audit-policy.yaml`, `scripts/enable-audit-logging.sh`), hardened `audit-collector` (`collector:v0.3.0`), RBAC resource discovery (`Role`, `RoleBinding`, `ClusterRole`, `ClusterRoleBinding`), PostgreSQL audit schema (`003_phase7b_rbac_audit.sql`), KubeGuard-inspired Aggregated Audit Logs (AALs, 98.9%–99.1% byte reduction), deterministic RBAC Permission Inventory + 3-way Permission Comparison + preliminary findings, 14 read-only RBAC/Audit REST API endpoints (`api:v0.2.0`), 11 read-only RBAC agent tools + Role Creation / Role Refinement / RBAC Drift Investigation workflows + deterministic RBAC manifest validator (`hardening-engine:v0.2.0`, `002_phase7b_rbac_hardening.sql`), RBAC Explorer + Cytoscape Identity Graph + Audit Logs Explorer + Workload RBAC tab (`frontend:v0.3.0`), controlled `argus-rbac-test` workloads (Scenarios A–H), `evaluation/` benchmark harness, and live Approach A & Scenario G/H drift verification. | **Implemented & Verified (Advisory Only)** |
| **Phase 7C** | **Argus RBAC Validation, Governance, Enforcement & Evaluation Infrastructure**: Live cloud `gpt-6.2-sol` RBAC verification (incl. Rare Worker F1 `1.00` vs Approach A `0.80`), 4-stage RBAC validator + Effective RBAC Permission Analyzer + before/after diff + shared-role & overlapping-binding checks (`collector/internal/rbac/`), isolated Governance REST API (`governance:v0.1.0`, `:8083`, `argus_gov` schema), live `SubjectAccessReview` + pod-log/audit `AppVerifier`, operator-token human approvals with stale-snapshot invalidation, conflict-checked GitOps RBAC bundles + restricted Argo CD `AppProject/argus-rbac-test` + `Application/argus-rbac-test-rbac` (manual sync, `argus-rbac-test` only), Governance Dashboard UI (`frontend:v0.4.0`), live Scenarios A–J verification, and unified Network + RBAC evaluation exporter (`evaluation/runner.py`, `docs/governance.md`, `docs/gitops.md`). | **Implemented & Verified (Controlled Test Namespace)** |
| **Phase 8A–8C** | **Argus Multi-Model Comparative Research Evaluation (Foundation, Providers & Bounded Pilot)**: 12 frozen SHA-256 evaluation snapshots (`evaluation/snapshots/frozen/`), isolated Network & RBAC ground-truth universes, semantic effective-permission scorer (`evaluation/metrics/scorer.py`), fair M1/M2/M3 + ablation (`A1/A5/A6`) implementations, `LocalOpenAICompatibleProvider` for Ollama/vLLM, hardware profiler, 8/8 model capability suite, 5/5 security robustness suite (`S1`–`S5`), non-destructive live verification, budget-enforced resumable benchmark runner, bounded Phase 8C pilot (`27` records, `\$2.48` consolidated spend), statistical analysis, 7 PNG+SVG figures (`evaluation/figures/`), 13 `Makefile` `eval-*` targets, and research docs (`docs/{research-methodology,experimental-setup,research-results,threats-to-validity}.md`). | **Implemented & Verified (Pilot Complete; Phase 8D Awaiting Approval)** |

## Repository Structure

```text
.
├── AGENTS.md                        # Persistent project context and architectural rules
├── README.md                        # Setup, collector, access, verification, and teardown guide
├── Makefile                         # Convenience targets for Phase 1 & Phase 2 operations
├── .gitignore                       # Secret, kubeconfig, binary, and data/runtime/ exclusions
├── infrastructure/
│   ├── versions.env                 # Pinned component and image versions
│   ├── kind/
│   │   └── cluster.yaml             # 3-node kind cluster (1 control-plane + 2 workers)
│   ├── cilium/
│   │   └── values.yaml              # Cilium 1.20.5 + Hubble Relay Helm values (UI disabled)
│   └── argocd/
│       └── application.yaml         # Declarative Argo CD Application for Online Boutique
├── applications/
│   └── online-boutique/
│       └── README.md                # Pinned Online Boutique deployment & local overrides
├── collector/
│   ├── cmd/collector/main.go        # Go collector service entrypoint
│   ├── internal/
│   │   ├── config/                  # Flags, env, optional JSON config & context validation
│   │   ├── hubble/                  # Hubble Relay gRPC client, reconnect, filters, L7 sanitizer
│   │   ├── kubernetes/              # Dynamic discovery, informers, watch lifecycle, sanitizer
│   │   ├── models/                  # Versioned NetworkEvent, ResourceEvent, ResourceSnapshot
│   │   └── output/                  # Storage-agnostic Sink interface & bounded FileSink
│   ├── go.mod / go.sum              # Go 1.26 module dependencies
│   └── Dockerfile                   # Multi-stage non-root distroless container build
├── deployments/
│   └── collector/                   # Namespace, ServiceAccount, read-only RBAC, ConfigMap, Deployment
├── scripts/
│   ├── setup.sh                     # Idempotent Phase 1 bootstrap script
│   ├── verify.sh                    # End-to-end health and visibility verification script
│   ├── collect-samples.sh           # Bounded Phase 1 sample collector
│   └── teardown.sh                  # Safely deletes ONLY the 'security-lab' kind cluster
├── data/
│   ├── samples/                     # Phase 1 checked-in fixtures
│   └── runtime/                     # Phase 2 collector runtime output (gitignored)
└── docs/
    ├── architecture.md              # Planned system architecture, Mermaid diagrams, and decisions
    └── collector.md                 # Phase 2 collector architecture, schemas, RBAC, and limitations
```

## Required Tools & Selected Versions

Verified on Ubuntu 24.04.4 LTS (Linux kernel `7.0.0-34-generic`, 16 vCPU, 15 GiB RAM):

| Tool / Component | Version | Notes |
| --- | --- | --- |
| Docker | `29.1.3` | `systemd` cgroup driver |
| `kind` | `v0.32.0-alpha` | Manages `security-lab` local cluster |
| Kubernetes (`kindest/node`) | `v1.35.5` | Pinned by digest in `infrastructure/kind/cluster.yaml` |
| `kubectl` | `v1.36.0` | All commands scoped to `--context kind-security-lab` |
| Helm | `v4.3.0` | Installs Cilium chart |
| Cilium / Hubble Relay | `1.20.5` | Chart `cilium/cilium`, `ipam.mode=kubernetes`, `kubeProxyReplacement=false`, `hubble.ui.enabled=false` |
| Cilium CLI | `v0.20.3` | Installed in `~/.local/bin/cilium` |
| Hubble CLI | `v1.20.4` | Installed in `~/.local/bin/hubble` |
| Argo CD | `v3.6.4` | Official upstream `manifests/install.yaml` in `argocd` namespace |
| Google Online Boutique | `v0.10.7` | Official upstream `helm-chart` managed by Argo CD in `boutique` namespace |
| `jq`, `curl`, `git` | `1.7`, `8.5.0`, `2.43.0` | Used by setup, verification, and sample collection scripts |

All pinned versions are centralized in [`infrastructure/versions.env`](infrastructure/versions.env).

## Quick Start (Automated Bootstrap)

Run the idempotent setup script to create the cluster, install Cilium + Hubble Relay, install Argo CD, and deploy Online Boutique via Argo CD:

```bash
./scripts/setup.sh
# or: make setup
```

> **Context safety**: Every script explicitly passes `--context kind-security-lab` (or `--kube-context kind-security-lab`) so unrelated clusters and kubeconfig contexts are never modified.

### Step-by-Step Breakdown (What `setup.sh` Runs)

1. **Create the `kind` cluster (`security-lab`)**:
   ```bash
   kind create cluster --name security-lab --config infrastructure/kind/cluster.yaml
   ```
2. **Install Cilium & Hubble Relay**:
   ```bash
   helm repo add cilium https://helm.cilium.io/
   helm repo update cilium
   helm upgrade --install cilium cilium/cilium \
     --kube-context kind-security-lab \
     --namespace kube-system \
     --version 1.20.5 \
     -f infrastructure/cilium/values.yaml \
     --wait --timeout 10m
   ```
3. **Install Argo CD**:
   ```bash
   kubectl --context kind-security-lab create namespace argocd
   kubectl --context kind-security-lab apply --server-side --force-conflicts \
     -n argocd \
     -f https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.4/manifests/install.yaml
   ```
4. **Deploy Online Boutique via Argo CD**:
   ```bash
   kubectl --context kind-security-lab apply -f infrastructure/argocd/application.yaml
   ```

## Accessing Services Locally

### 1. Online Boutique Storefront

```bash
kubectl --context kind-security-lab -n boutique port-forward svc/frontend 8080:80
# or: make port-forward-boutique
```

Open <http://localhost:8080> in your browser.

### 1b. Custom Security Dashboard (Phase 5)

```bash
kubectl --context kind-security-lab -n kube-hardening port-forward svc/frontend 3000:3000
# or: make port-forward-frontend
```

Open <http://localhost:3000> in your browser.

### 2. Argo CD Dashboard

Start local port-forwarding (do not expose Argo CD publicly):

```bash
kubectl --context kind-security-lab -n argocd port-forward svc/argocd-server 8443:443
# or: make port-forward-argocd
```

Open <https://localhost:8443> (accept the local self-signed TLS certificate) and sign in with:

- **Username**: `admin`
- **Initial Password** (retrieved dynamically from the cluster — never commit this value):
  ```bash
  kubectl --context kind-security-lab -n argocd get secret argocd-initial-admin-secret \
    -o jsonpath='{.data.password}' | base64 -d; echo
  # or: make argocd-password
  ```

### 3. Connecting to Hubble Relay & Observing Network Flows

Port-forward Hubble Relay's gRPC service locally:

```bash
kubectl --context kind-security-lab -n kube-system port-forward svc/hubble-relay 4245:80
# or: make port-forward-hubble
```

In a second terminal, check Hubble Relay health and observe live flows:

```bash
# Check connected nodes and flow rate
hubble status --server localhost:4245

# Stream compact live flows in the boutique namespace
hubble observe --server localhost:4245 --namespace boutique --follow

# Stream raw JSON flow events (preserving full schema for collector development)
hubble observe --server localhost:4245 --namespace boutique --follow -o json

# Observe cluster-wide external ('world') flows across all namespaces
hubble observe --server localhost:4245 --to-identity world --follow
```

## Collecting Sample Telemetry & Kubernetes Configurations

To regenerate the bounded Phase 1 development fixtures under `data/samples/`:

```bash
./scripts/collect-samples.sh
# or: make collect-samples
```

This script:
- Captures up to 250 live JSONL flow events from `boutique` into `data/samples/flows.jsonl`.
- Runs a temporary benign probe pod (`external-traffic-probe`, automatically deleted on exit) making controlled DNS/HTTP requests to `example.com` and `1.1.1.1`, saving its flows into `data/samples/external-flows.jsonl`.
- Exports sanitized `boutique` Kubernetes objects (`Deployment`, `ReplicaSet`, `Pod`, `Service`, `EndpointSlice`, `NetworkPolicy`, `ServiceAccount`, `ConfigMap`) into `data/samples/configs.json`, **explicitly excluding `Secret` objects** and redacting sensitive environment variable patterns.
- Exports namespace and Cilium metadata (`CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`, `CiliumEndpoint`) into `data/samples/cilium-metadata.json`.

## Running the Phase 2 Go Collector

The Go collector (`collector/`) streams network flows from Hubble Relay via native gRPC and retrieves/watches sanitized Kubernetes and Cilium resources via `client-go`.

### 1. Run Locally (Development Mode)

First, port-forward Hubble Relay in one terminal:

```bash
kubectl --context kind-security-lab -n kube-system port-forward svc/hubble-relay 4245:80
# or: make port-forward-hubble
```

Then run the collector in a second terminal, explicitly targeting `kind-security-lab` (local mode refuses to start without an explicit `--kube-context` / `KUBE_CONTEXT`):

```bash
cd collector
go run ./cmd/collector \
  --cluster-id security-lab \
  --mode local \
  --kube-context kind-security-lab \
  --hubble-address localhost:4245 \
  --hubble-insecure=true \
  --output-dir ../data/runtime
# or from repo root: make collector-run
```

For bounded testing runs, pass `--duration 30s` and/or `--max-flows 500`.

### 2. Configuration Options

Precedence: CLI flags > environment variables > optional JSON config file (`--config` / `CONFIG_FILE`) > defaults.

| Env Variable | Flag | Default | Purpose |
| --- | --- | --- | --- |
| `CLUSTER_ID` | `--cluster-id` | `security-lab` | Logical cluster identifier attached to all events |
| `EXECUTION_MODE` | `--mode` | `local` | `local` (kubeconfig + context) or `in-cluster` (ServiceAccount) |
| `KUBE_CONTEXT` | `--kube-context` | `kind-security-lab` | Explicit kubeconfig context (required in `local` mode) |
| `HUBBLE_ADDRESS` | `--hubble-address` | `localhost:4245` (`local`) / `hubble-relay.kube-system.svc.cluster.local:80` (`in-cluster`) | Hubble Relay gRPC endpoint |
| `HUBBLE_INSECURE` | `--hubble-insecure` | `true` | Plaintext gRPC for local dev; set `false` + TLS files for TLS/mTLS |
| `FILTER_NAMESPACES` | `--namespaces` | *(empty = all namespaces)* | Optional comma-separated namespace filter (preserves external egress) |
| `FILTER_VERDICTS` | `--verdicts` | *(empty = all)* | Optional Hubble verdict filter (e.g., `FORWARDED,DROPPED`) |
| `FILTER_PROTOCOLS` | `--protocols` | *(empty = all)* | Optional protocol filter (e.g., `TCP,UDP`) |
| `OUTPUT_DIR` | `--output-dir` | `data/runtime` | Directory for local JSONL and snapshot outputs |
| `OUTPUT_MAX_FILE_BYTES` | `--max-file-bytes` | `10485760` (10 MiB) | Max bytes per JSONL file before single-file `.1` rotation |
| `MAX_DURATION` | `--duration` | `0s` (continuous) | Optional bounded run duration |
| `MAX_FLOW_EVENTS` | `--max-flows` | `0` (unlimited) | Optional max flow events before graceful exit |
| `LOG_LEVEL` | `--log-level` | `info` | `debug`, `info`, `warn`, or `error` |

### 3. Accessing Collected Runtime Data

Runtime data is written to `data/runtime/` (excluded from Git via `.gitignore`):

- `data/runtime/network-flows.jsonl` — Hubble flow, lost-event, node-status, and stream-interruption records.
- `data/runtime/resource-events.jsonl` — Initial `SNAPSHOT` and live `ADDED`/`MODIFIED`/`DELETED` Kubernetes/Cilium resource events.
- `data/runtime/resource-snapshot.json` — Atomically updated synchronized cluster inventory.

Example inspection commands:

```bash
jq '{synced, discovered: (.discovered_resources | length), resource_counts}' data/runtime/resource-snapshot.json
jq -c 'select(.event_kind == "flow") | {observed_at, verdict: .original_network_event.verdict, src: .original_network_event.source.pod_name, dst: (.original_network_event.destination.pod_name // .original_network_event.IP.destination)}' data/runtime/network-flows.jsonl | head -n 10
```

### 4. Running Automated Collector Tests

```bash
cd collector && go vet ./... && go test -race -v ./...
# or: make collector-test
```

### 5. Building the Docker Image & Deploying Inside `kind`

Build the multi-stage non-root image, load it into `security-lab`, and deploy into the `kube-hardening` namespace with least-privilege read-only RBAC:

```bash
make collector-docker
kubectl --context kind-security-lab apply -f deployments/collector/namespace.yaml
kubectl --context kind-security-lab apply -f deployments/collector/
kubectl --context kind-security-lab -n kube-hardening rollout status deployment/collector
kubectl --context kind-security-lab -n kube-hardening logs -f deployment/collector
# or: make collector-docker && make collector-deploy
```

To remove the in-cluster collector deployment:

```bash
kubectl --context kind-security-lab delete -f deployments/collector/ --ignore-not-found
# or: make collector-undeploy
```

## Phase 3: PostgreSQL Storage, Processing & Security Context Export

### 1. Deploy PostgreSQL (`kube-hardening` Namespace)

```bash
./scripts/deploy-postgres.sh
# or: make postgres-deploy
```

This creates random credentials in Kubernetes Secret `kube-hardening/postgres-credentials` (never committed to Git), deploys `postgres:17.4-alpine` with a `2Gi` PVC, provisions the non-superuser `kube_hardening_app` role, and applies `NetworkPolicy/postgres-allow-kube-hardening`.

### 2. Local PostgreSQL Port-Forwarding & Collector Execution

Forward PostgreSQL locally (and Hubble Relay on `:4245` if running the collector locally):

```bash
kubectl --context kind-security-lab -n kube-hardening port-forward svc/postgres 5432:5432
# or: make port-forward-postgres
```

Run the collector locally against PostgreSQL with the Phase 3 processing engine enabled:

```bash
make collector-run-postgres
```

Or run both file and PostgreSQL outputs simultaneously with `--storage-mode both`.

### 3. Exporting Workload Security Context & Evaluating Log Aggregation

With PostgreSQL port-forwarded on `localhost:5432`:

```bash
# Export full JSON security context for a workload
make context-export WORKLOAD=frontend NAMESPACE=boutique

# Export compact KubeGuard-inspired Aggregated Network Logs (ANL) only
make context-export WORKLOAD=frontend NAMESPACE=boutique FORMAT=anl

# Measure raw Hubble vs normalized vs ANL byte and estimated token reduction
make context-eval NAMESPACE=boutique WINDOW=1h
```

Representative checked-in exports live at `data/samples/context-frontend.json` and `data/samples/anl-frontend.json`.

### 4. Running PostgreSQL Integration Tests

With PostgreSQL port-forwarded on `localhost:5432`:

```bash
make collector-test-postgres
```

## Phase 4: Read-Only Backend REST API & Communication Graph

### 1. Build & Deploy In-Cluster (`kube-hardening` Namespace)

```bash
make api-docker
make api-deploy
```

The API runs as a non-root distroless container (`kube-hardening/api:v0.1.0`) with `automountServiceAccountToken: false` and connects strictly via the read-only PostgreSQL role `kube_hardening_ro` (`Secret/postgres-api-credentials`).

### 2. Local Access & Smoke Testing

```bash
# Forward ClusterIP service/api:8081 locally
make port-forward-api

# Query system status and Online Boutique communication graph (exact 15m window)
curl --noproxy 'localhost,127.0.0.1' -sS "http://127.0.0.1:8081/api/v1/status?cluster_id=security-lab" | jq '{database_read_only, collection, processing, storage: {status: .storage.status, size: .storage.database_size_human, usage_pct: .storage.usage_pct}}'
curl --noproxy 'localhost,127.0.0.1' -sS "http://127.0.0.1:8081/api/v1/graph?cluster_id=security-lab&namespace=boutique&window=15m&include_external=true&include_dropped=true" | jq '{resolution: .metadata.observation_window.resolution, nodes: (.nodes|length), edges: (.edges|length)}'
```

### 3. Running API Unit & Read-Only PostgreSQL Tests

```bash
make api-test
```

See [`docs/api.md`](docs/api.md) and [`docs/openapi.yaml`](docs/openapi.yaml) for all 26 endpoints, query parameters, ETag polling, and security boundaries.

## Phase 5: Custom Security Dashboard & Interactive Network Graph

### 1. Build & Deploy In-Cluster (`kube-hardening` Namespace)

```bash
make frontend-test
make frontend-docker
make frontend-deploy
make port-forward-frontend
```

Open <http://localhost:3000> to explore the live cluster overview, interactive Cytoscape.js communication graph, workload YAML/JSON & Configuration History diff, edge observations, flow explorer, policies, and system health.

### 2. Local Frontend Development (Vite Dev Server)

```bash
# Terminal 1: forward the read-only REST API
make port-forward-api

# Terminal 2: start Vite dev server on http://localhost:3000
make frontend-install
make frontend-dev
```

See [`docs/frontend.md`](docs/frontend.md) and [`deployments/frontend/README.md`](deployments/frontend/README.md) for architecture details and screenshots.

## Phase 6: Argus Agentic AI Security Hardening Engine (Advisory Only)

### 1. Run Automated Pytest Suite (No API Key Required)

```bash
make ai-install
make ai-test
# Or include live PostgreSQL argus_ai integration tests (with `make port-forward-postgres`):
make ai-test-postgres
```

### 2. Configure `OPENAI_API_KEY` (Optional for Live Cloud LLM Runs) & Deploy In-Cluster

```bash
# Runtime-only Kubernetes Secret (never commit API keys to Git)
kubectl --context kind-security-lab -n kube-hardening create secret generic hardening-engine-llm-credentials \
  --from-literal=OPENAI_API_KEY='<your-api-key>' \
  --dry-run=client -o yaml | kubectl --context kind-security-lab apply -f -

# Build, load into kind, and deploy hardening-engine + updated Argus frontend
make ai-docker && make ai-deploy
make frontend-docker && make frontend-deploy

# Access Hardening Engine directly (:8082) or via the Argus Dashboard (:3000)
make port-forward-ai
curl -s http://127.0.0.1:8082/api/v1/ai/status | jq .
```

See [`docs/ai-engine.md`](docs/ai-engine.md), [`docs/ai-openapi.yaml`](docs/ai-openapi.yaml), and [`deployments/hardening-engine/README.md`](deployments/hardening-engine/README.md) for LangGraph architecture, 19 read-only tools, cloud privacy boundary, preliminary Baseline A/B/C evaluation, and screenshots.

## Verifying the Environment

Run the full automated Phase 1 verification suite:

```bash
./scripts/verify.sh
# or: make verify
```

It validates node readiness, Cilium and Hubble Relay health, live Hubble flow streaming, Argo CD health and `online-boutique` `Synced`/`Healthy` status, Argo CD UI reachability, all 12 Online Boutique deployments, frontend HTTP `200`, Locust load generator traffic logs, and sample fixture files.

## Safely Removing Only This Project's Cluster

To tear down **only** the `security-lab` kind cluster without affecting any other clusters, repositories, or Docker containers:

```bash
./scripts/teardown.sh
# or: make teardown
```

## Further Documentation

- [`AGENTS.md`](AGENTS.md) — persistent project context, research foundation, technology choices, and development constraints.
- [`docs/architecture.md`](docs/architecture.md) — planned 4-component architecture, Mermaid data-flow diagrams, Phase 1 vs. future scope, and observed Hubble telemetry field analysis.
- [`docs/collector.md`](docs/collector.md) — Phase 2 Go collector design, data contracts, reconnection/backpressure behavior, RBAC, sanitization, and telemetry limitations.
- [`docs/database.md`](docs/database.md) — Phase 3 PostgreSQL deployment, ER diagram, embedded SQL migrations, storage modes, and bounded retention.
- [`docs/processing.md`](docs/processing.md) — Phase 3 normalization, workload identity resolution, communication edge aggregation, KubeGuard-inspired ANL format, and Security Context Go API.
- [`docs/api.md`](docs/api.md) — Phase 4 read-only REST API architecture, endpoints, Cytoscape.js graph semantics, verified `curl` examples, and security posture.
- [`docs/openapi.yaml`](docs/openapi.yaml) — OpenAPI 3.0.3 specification covering all 26 read-only endpoints and schemas.
- [`docs/frontend.md`](docs/frontend.md) — Phase 5–6 Argus React + TypeScript + Cytoscape.js custom dashboard architecture, polling behavior, security boundaries, and live screenshots.
- [`docs/ai-engine.md`](docs/ai-engine.md) — Phase 6 Argus Hardening Engine LangGraph workflows, 19 read-only tools, KubeGuard vs. Argus extensions, cloud privacy boundary, Baseline A/B/C evaluation, and screenshots.
- [`docs/ai-openapi.yaml`](docs/ai-openapi.yaml) — OpenAPI 3.0.3 specification for the Hardening Engine advisory API (`/api/v1/ai/*`).
- [`applications/online-boutique/README.md`](applications/online-boutique/README.md) — Online Boutique deployment configuration and workload inventory.
- [`deployments/collector/README.md`](deployments/collector/README.md) — in-cluster Kubernetes deployment guide and future Argo CD GitOps integration plan.
- [`deployments/postgres/README.md`](deployments/postgres/README.md) — PostgreSQL StatefulSet, PVC, least-privilege roles (`kube_hardening_app`, `kube_hardening_ro`, `kube_hardening_ai` / `argus_ai`), and local port-forward guide.
- [`deployments/api/README.md`](deployments/api/README.md) — in-cluster read-only REST API deployment and port-forward guide.
- [`deployments/frontend/README.md`](deployments/frontend/README.md) — in-cluster non-root Nginx SPA + `/api` & `/api/v1/ai` reverse-proxy deployment guide.
- [`deployments/hardening-engine/README.md`](deployments/hardening-engine/README.md) — in-cluster advisory-only AI Hardening Engine deployment and credential Secret guide.
