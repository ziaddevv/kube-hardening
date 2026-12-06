# System Architecture & Technical Design

This document describes the long-term architecture of the **Agentic Kubernetes Security Hardening Platform**, clearly separating what is **implemented in Phase 1** from what is **planned for subsequent phases**, and documenting key technical decisions and observed telemetry capabilities.

## 1. Planned End-to-End System Data Flow

The platform consumes runtime network telemetry from Cilium/Hubble Relay and resource configurations from the Kubernetes API to support continuous least-privilege hardening across both **internal east-west** and **external egress** network traffic.

```mermaid
flowchart TD
    subgraph K8s["Target Kubernetes Cluster (Distribution-Agnostic)"]
        App["Workloads (e.g., Online Boutique)"]
        Cilium["Cilium eBPF CNI + Hubble Agents"]
        Relay["Hubble Relay (Cluster-Wide gRPC API)"]
        KubeAPI["Kubernetes API Server"]
        App --> Cilium
        Cilium --> Relay
    end

    subgraph C1["Component 1: Data Collection (Planned - Go)"]
        FlowCol["Hubble Flow Collector (Internal + External)"]
        CfgCol["Kubernetes Config & Policy Retriever"]
    end

    subgraph C2["Component 2: Processing & Storage (Planned)"]
        DB[("PostgreSQL (Flows, Configs, Graph, Audit)")]
        Pipe["Normalizer, Workload Resolver, Graph Builder & Drift Detector"]
    end

    subgraph C3["Component 3: Custom Dashboard (Planned)"]
        UI["React + TypeScript + Cytoscape.js Web App"]
    end

    subgraph C4["Component 4: Agentic Hardening Engine (Planned)"]
        LLM["LLM Agent Workflows (Create / Refine / Investigate Drift)"]
        Val["Deterministic Policy Validator"]
        Human["Explicit Human Review & Approval"]
    end

    Relay -->|"gRPC Raw Flows (Internal + External)"| FlowCol
    KubeAPI -->|"Workloads, Services, EndpointSlices, Policies"| CfgCol
    FlowCol --> DB
    CfgCol --> DB
    DB --> Pipe
    Pipe --> DB
    Pipe --> UI
    Pipe --> LLM
    LLM -->|"Recommended NetworkPolicy / CiliumNetworkPolicy"| Val
    Val -->|"Validated Diff & Evidence"| Human
    Human -->|"Approved Enforcement (GitOps / Apply)"| KubeAPI
```

### Core Safety & Architectural Invariants

1. **Internal + External Parity**: External endpoints (public IP addresses, observed DNS names, infrastructure endpoints) are first-class entities in the data model and communication graph. Raw flows are never discarded when a source or destination cannot be mapped to a Kubernetes Pod.
2. **Uncertainty Preservation**: Domain-to-IP mappings are many-to-many and time-bound (CDNs, shared IPs, DNS TTLs). Observed traffic does **not** automatically prove legitimacy, and absence of observed traffic does **not** prove an existing permission is unused.
3. **Human-in-the-Loop Enforcement**: The LLM engine never directly mutates the cluster. Every generated or refined policy passes deterministic validation and requires explicit human approval before enforcement.
4. **Distribution Neutrality**: Application components interact only with standard Kubernetes APIs and Hubble Relay's gRPC API — never with `kind`-specific mechanics.

---

## 2. Phase 1 Implemented Infrastructure Topology

Phase 1 delivers the reproducible local infrastructure and realistic traffic testbed required to develop Components 1–4.

```mermaid
flowchart LR
    subgraph Host["Local Linux Host (Docker)"]
        subgraph Kind["kind Cluster: security-lab (Kubernetes v1.35.5)"]
            CP["control-plane (kube-apiserver, etcd, kube-proxy, cilium)"]
            W1["worker (kube-proxy, cilium, pods)"]
            W2["worker2 (kube-proxy, cilium, pods)"]
            Relay["kube-system: hubble-relay (gRPC :80 -> :4245)"]
            Argo["argocd: Argo CD v3.6.4"]
            subgraph Boutique["namespace: boutique (Online Boutique v0.10.7)"]
                LG["loadgenerator (Locust)"]
                FE["frontend"]
                MS["10 Backend Microservices + redis-cart"]
                LG -->|"HTTP :8080"| FE
                FE -->|"gRPC"| MS
            end
        end
    end

    Ext["External Internet (DNS / HTTP / HTTPS)"]
    Argo -.->|"GitOps Sync (Pinned v0.10.7 Helm Chart)"| Boutique
    CP --- Relay
    W1 --- Relay
    W2 --- Relay
    Boutique -.->|"Controlled Egress Probe"| Ext
```

---

## 3. Implemented vs. Planned Capabilities

| Capability | Phase 1 Status | Planned Future Phase |
| --- | --- | --- |
| Reproducible multi-node `kind` cluster (`security-lab`) | **Implemented** (`infrastructure/kind/cluster.yaml`) | Retained as local dev/eval cluster |
| Cilium CNI with NetworkPolicy & CiliumNetworkPolicy support | **Implemented** (`infrastructure/cilium/values.yaml`) | Optional DNS/L7 visibility config when FQDN/L7 hardening is added |
| Hubble + Hubble Relay cluster-wide gRPC flow API | **Implemented** (`hubble.relay.enabled=true`, `hubble.ui.enabled=false`) | Consumed directly by the Go Collector via gRPC |
| Argo CD GitOps controller managing Online Boutique | **Implemented** (`infrastructure/argocd/application.yaml`) | Extended to manage platform services & approved policy manifests |
| Continuous realistic microservice traffic (Locust) | **Implemented** (`boutique/loadgenerator`) | Additional external-egress and policy-drift test workloads |
| Bounded sample telemetry & sanitized config fixtures | **Implemented** (`data/samples/*.jsonl`, `data/samples/*.json`) | Used to design schemas, unit tests, and LLM prompts |
| Go Collector (Hubble Relay gRPC + Kubernetes API) | **Implemented in Phase 2** (`collector/`) | Continuously extended with new sources if needed |
| PostgreSQL persistence, normalization, workload resolution, 5-minute edge aggregation, exact short-window queries, ANL & Security Context Go API | **Implemented in Phase 3** (hardened in Phase 4) (`deployments/postgres/`, `collector/migrations/`, `collector/internal/{storage/postgres,inventory,normalization,identity,aggregation,securitycontext,processor}`) | Powers Phase 4 REST API and future UI / LLM agents |
| Read-Only Backend REST API & Cytoscape.js Communication Graph Interface | **Implemented in Phase 4** (extended in Phase 5) (`collector/cmd/api`, `collector/internal/api/`, `deployments/api/`, `docs/api.md`, `docs/openapi.yaml`) | Powers Phase 5 dashboard and future Phase 6 LLM agents |
| Custom React + TypeScript + Cytoscape.js Web Dashboard | **Implemented in Phase 5** (extended in Phase 6) (`frontend/`, `deployments/frontend/`, `docs/frontend.md`) | Extended with Phase 7 enforcement approval & RBAC UX |
| Argus AI Hardening Engine (Policy Creation / Refinement / Drift Investigation + Deterministic Baselines & Preliminary Validator) | **Implemented in Phase 6 (Advisory Only)** (`hardening-engine/`, `deployments/hardening-engine/`, `docs/ai-engine.md`, `docs/ai-openapi.yaml`) | Phase 7: Authoritative effective policy evaluation, human-approved enforcement/GitOps, local LLM support, and auth |

---

## 4. Key Technical Decisions & Rationale

| Decision | Choice Made | Rationale |
| --- | --- | --- |
| **Cluster Topology** | 1 control-plane + 2 workers (`kindest/node:v1.35.5` pinned by SHA256) | Host has 16 CPU cores and 15 GiB RAM (+ 18 GiB swap), comfortably supporting realistic multi-node cross-node Pod traffic and verifying Hubble Relay multi-node aggregation (`3/3` nodes). |
| **Cilium IPAM & kube-proxy** | `ipam.mode: kubernetes`, `kubeProxyReplacement: false` | Follows Cilium's official `kind` guide while retaining `kube-proxy` initially per Phase 1 constraints, avoiding unnecessary datapath complexity before application development begins. |
| **Hubble Configuration** | `hubble.enabled: true`, `hubble.relay.enabled: true`, `hubble.ui.enabled: false`, `eventBufferCapacity: "8191"` | Exposes cluster-wide gRPC flows without permanent filters excluding external destinations; disables Hubble UI since we will build our own custom frontend; doubles per-node ring buffer to handle Online Boutique bursts. |
| **Online Boutique via Argo CD** | Upstream `microservices-demo` `v0.10.7` `helm-chart` with `frontend.externalService: false` | Keeps the Argo CD Application declarative and pinned to a public upstream tag without pushing a fork. Disabling the unused `LoadBalancer` Service prevents a permanently `Pending` external IP in `kind`, allowing Argo CD to report `Synced` + `Healthy` cleanly while `svc/frontend` remains accessible via `port-forward`. |
| **Loopback Proxy Isolation in `setup.sh`** | Strip `127.0.0.1` / `localhost` `HTTP(S)_PROXY` env vars for `kind create cluster` only | Prevents `kind` from copying unreachable host-loopback proxy addresses into node containers' `containerd` environment, avoiding `ImagePullBackOff` on hosts running local proxies. |
| **Secret Hygiene** | Exclude `Secret` objects from `configs.json`, redact sensitive env patterns, retrieve Argo CD password dynamically | Prevents credentials, tokens, or cluster secrets from ever being written to sample fixtures or Git. |

---

## 5. Observed Hubble Telemetry Fields & Limitations (Phase 1 Baseline)

Direct inspection of `data/samples/flows.jsonl` and `data/samples/external-flows.jsonl` confirms the following baseline telemetry behavior from Cilium `1.20.5` without injected L7 proxies or policies:

### Fields Available Out of the Box

- **Timestamps & Identifiers**: `time`, `uuid`, `node_name`, `node_labels`, `event_type`, `trace_observation_point`, `trace_reason`, `is_reply`.
- **Network & Transport (L3/L4)**: `IP.source`, `IP.destination`, `IP.ipVersion`, `ethernet`, `l4.TCP` (`source_port`, `destination_port`, TCP `flags`), `l4.UDP` (`source_port`, `destination_port`), `Summary`.
- **Policy & Direction**: `verdict` (`FORWARDED`, `DROPPED`, etc.), `traffic_direction` (`INGRESS`, `EGRESS`).
- **Kubernetes & Cilium Endpoint Identity**:
  - For internal Pods: `source`/`destination` contain `identity` (numeric Cilium security identity), `namespace`, `pod_name`, `labels` (including `k8s:app=...`, `k8s:io.kubernetes.pod.namespace=...`, service account), and `workloads` (`[{name, kind}]`, e.g., `Deployment`).
  - For cluster infrastructure: `kube-system` CoreDNS pods (`coredns-*`) and host endpoints (`reserved:host`, identity `1`, e.g., kubelet probes).
  - For external destinations: `destination.identity: 2`, `destination.labels: ["reserved:world"]`, and the concrete external IP in `IP.destination` (e.g., `104.20.23.154:80`, `1.1.1.1:80`, `1.1.1.1:443`).
- **Kubernetes Configuration Correlation (`configs.json` & `cilium-metadata.json`)**:
  - `Deployment`, `ReplicaSet`, `Pod` (`ownerReferences` for resolving ephemeral Pods to stable workloads), `Service`, `EndpointSlice`, `NetworkPolicy`, `ServiceAccount`, `ConfigMap`, `CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`, and `CiliumEndpoint` (mapping Cilium security identities to pod IPs and labels).

### Current Telemetry Limitations & Future Requirements

1. **DNS Query/Response Names (`l7.dns` / `destination_names`)**:
   - In Phase 1 (no policies or proxies injected), UDP/53 flows to CoreDNS and external IP flows (`reserved:world`) are observed at L3/L4, while `l7` is absent and `destination_names` is `null`.
   - **Why**: Cilium only intercepts DNS payloads in its DNS proxy (populating `l7.dns` and `destination_names` IP-to-FQDN cache) when DNS visibility is explicitly enabled (via a `CiliumNetworkPolicy` / `CiliumClusterwideNetworkPolicy` with `rules.dns` or legacy visibility annotations).
   - **Phase 2+ Design Implication**: Keep raw external IP flows visible regardless of DNS visibility, and introduce opt-in Cilium DNS proxy observation when implementing FQDN-aware egress hardening — while always preserving domain-to-IP uncertainty.
2. **Layer 7 HTTP/gRPC Metadata (`l7.http`)**:
   - Online Boutique microservices communicate over HTTP and gRPC, which appear as `Type: "L3_L4"` TCP flows in Phase 1.
   - **Why**: L7 parsing requires routing traffic through Cilium's Envoy proxy via L7 `CiliumNetworkPolicy` rules or visibility configuration. We intentionally avoid injecting proxy policies in Phase 1.
3. **Kubelet Probe & Reply Traffic**:
   - Flows include kubelet health checks (`reserved:host -> pod`) and reply packets (`is_reply: true`). Component 2's processing pipeline must distinguish infrastructure health checks and TCP replies from application-initiated connections when constructing the workload communication graph.
4. **Hubble Relay Local Transport Security**:
   - By default in this local dev chart configuration, intra-cluster Hubble agent-to-relay uses auto-generated TLS while `hubble.relay.tls.server.enabled` is `false` (accessed only via local `kubectl port-forward`). Production deployments should enable server TLS / mTLS on Hubble Relay.
