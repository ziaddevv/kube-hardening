# AGENTS.md — Agentic Kubernetes Security Hardening Platform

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

2. **Component 2 — Data Processing & Persistent Storage (Planned — Phase 3)**
   - Normalizes raw flows, resolves ephemeral Pods to stable workload identities, classifies endpoint types (Kubernetes workload, Kubernetes infrastructure, external IP, observed external domain), preserves domain-to-IP uncertainty, aggregates communication edges, detects connection drift, and compares observed flows against effective policies.
   - Initial persistent database candidate: **PostgreSQL** (replaces `FileSink` via `output.Sink`).

3. **Component 3 — Custom Dashboard & Visualization (Planned — Phase 4)**
   - Built from scratch using **React**, **TypeScript**, and a graph visualization library such as **Cytoscape.js** (not a fork of Hubble UI or Otterize).
   - Displays interactive internal, cross-namespace, and external communication graphs alongside workload YAML/JSON specs, flow logs, active policies, blocked attempts, potentially excessive permissions, and hardening recommendations.

4. **Component 4 — Agentic Security Hardening Engine (Planned — Phase 5)**
   - Pretrained LLMs using prompt chaining and tool-calling agents (no model training from scratch).
   - Three core workflows:
     1. **Policy Creation** — recommend least-privilege policies for unprotected workloads.
     2. **Policy Refinement** — narrow overly permissive existing policies without breaking legitimate traffic.
     3. **Drift Investigation** — investigate newly observed connections using configuration and runtime evidence.
   - Supports standard Kubernetes `NetworkPolicy` and, where needed (e.g., FQDN/egress or L7), `CiliumNetworkPolicy`.
   - **Safety invariants**:
     - The LLM must **never** directly mutate Kubernetes cluster resources.
     - All recommendations undergo deterministic validation and **explicit human approval** prior to enforcement.
     - Observed traffic is **not** automatically assumed legitimate or necessary.
     - Absence of observed traffic does **not** prove an existing permission is unnecessary.
     - Preserve uncertainty and escalate to human investigation whenever evidence is insufficient.

## 5. Technology Decisions

| Layer | Choice | Rationale |
| --- | --- | --- |
| Local Dev Cluster | `kind` (`security-lab`, 1 control-plane + 2 workers, Kubernetes `v1.35.5`) | Reproducible multi-node local Kubernetes environment; application logic remains distribution-agnostic and never relies on kind-specific APIs. |
| CNI & Policy Engine | Cilium `1.20.5` (`ipam.mode=kubernetes`, `kubeProxyReplacement=false`) | Industry-standard eBPF CNI supporting both Kubernetes `NetworkPolicy` and `CiliumNetworkPolicy` without writing custom eBPF programs. |
| Network Observability | Hubble + Hubble Relay (`hubble.ui.enabled=false`) | Cluster-wide gRPC flow API (`hubble-relay.kube-system.svc.cluster.local:80`) for both internal and external traffic; Hubble UI disabled because we build our own frontend. |
| GitOps Controller | Argo CD `v3.6.4` (namespace `argocd`) | Declarative GitOps management for test workloads and future platform deployments. |
| Initial Test Workload | Google Online Boutique `v0.10.7` (namespace `boutique`) | Realistic 12-service microservice application with built-in Locust load generator; matches the KubeGuard evaluation benchmark. |
| Collector (Phase 2) | Go `1.26.0`, `cilium v1.19.11` protobuf/gRPC API, `client-go v0.35.10`, `slog` | Native gRPC and Kubernetes dynamic informer support; `cilium v1.19.11` matches Go `1.26.0` and `client-go v0.35.10` while staying wire-compatible with Hubble Relay `v1.20.5`. |
| Future Storage | PostgreSQL | Relational + JSONB support for flows, graph snapshots, policies, and audit trails. |
| Future Frontend | React + TypeScript + Cytoscape.js | Custom interactive graph and security investigation UX. |

## 6. Current Implementation Phase & Known Limitations

- **Completed Phases**:
  - **Phase 1 — Infrastructure and Test Environment**: Reproducible `kind` cluster (`security-lab`), Cilium + Hubble Relay, Argo CD, Online Boutique managed via Argo CD with active Locust traffic, automated scripts, and bounded sample fixtures in `data/samples/`.
  - **Phase 2 — Network Flow Collector & Kubernetes Configuration Retriever**: Go collector (`collector/`), unit & live integration tests, local `FileSink` writing to `data/runtime/`, multi-stage non-root `Dockerfile`, least-privilege read-only RBAC and in-cluster manifests (`deployments/collector/`), and `docs/collector.md`.
- **Known Limitations (Phase 2)**:
  - Hubble runs at L3/L4 without injected DNS/L7 proxies; `destination_names` and `l7` are unavailable unless DNS/L7 visibility policies are explicitly configured later.
  - `FileSink` uses a bounded async queue (`drop-newest` under overload with drop counters) and rotating files; it is best-effort rather than lossless/exactly-once.
  - `HUBBLE_INSECURE=true` is used for local dev because Phase 1 Relay disables server TLS (`hubble.relay.tls.server.enabled=false`).
  - Multiple Hubble events can correspond to a single TCP connection; deduplication and edge aggregation are deferred to Phase 3.
- **Remaining Phases (Not Yet Implemented — do not build until requested)**:
  - Phase 3: PostgreSQL persistence, flow normalization, workload identity resolution, communication graph construction, drift detection, and effective policy analysis.
  - Phase 4: Backend API and React + TypeScript + Cytoscape.js custom dashboard.
  - Phase 5: LLM hardening engine (Policy Creation, Policy Refinement, Drift Investigation), deterministic policy validator, and human-approved enforcement workflow.

## 7. Development Constraints & Rules

1. **Incremental delivery**: Only implement the explicitly requested phase. Do not add placeholder services, empty directories, or speculative infrastructure (no Istio, Kafka, Prometheus, Grafana, PostgreSQL, or Elasticsearch in Phase 1).
2. **Internal + external parity**: Never introduce architectural assumptions or permanent Hubble filters that drop or exclude external network endpoints.
3. **Distribution neutrality**: Keep future application components strictly decoupled from `kind` and from the `infrastructure/` layer.
4. **Declarative & pinned**: Pin container image tags/digests, Helm chart versions, and Git revisions in `infrastructure/versions.env` and declarative manifests.
5. **Context safety**: Always pass `--context kind-security-lab` (or `--kube-context kind-security-lab`) in scripts and commands so unrelated clusters are never affected.
6. **Secret hygiene**: Never commit Kubernetes `Secret` objects, credentials, tokens, or Argo CD admin passwords into Git or `data/samples/`.
7. **Evidence-based verification**: Test every setup, script, and claim directly against the live cluster before reporting success.
