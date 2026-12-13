# Argus — Kubernetes Least-Privilege Security Hardening Platform

Argus is an AI-assisted continuous least-privilege security hardening platform for Kubernetes clusters. It observes actual runtime behavior alongside cluster configurations to help teams build, refine, and audit least-privilege **NetworkPolicies** (internal east-west and external egress) and **RBAC** permissions.

Inspired by [KubeGuard](https://arxiv.org/abs/2509.04191), Argus pairs eBPF network telemetry and Kubernetes API audit logs with an isolated tool-calling LLM agent, deterministic validation, and human-reviewed GitOps workflows.

## What It Does

- **Runtime Telemetry & Configuration Collection** (`collector/`): Streams live internal and external network flows from Cilium / Hubble Relay, tails Kubernetes API server Metadata audit logs, and watches sanitized Kubernetes and Cilium resources without ever reading `Secret` contents.
- **Aggregation & Storage** (PostgreSQL): Resolves ephemeral pod IPs to logical workloads, maps ServiceAccounts to workloads, aggregates traffic into 5-minute communication edges, and builds compact Aggregated Network Logs (ANLs) and Aggregated Audit Logs (AALs).
- **Interactive Security Dashboard** (`frontend/`): A custom React, TypeScript, and Cytoscape.js web UI backed by a read-only Go REST API for exploring the workload communication graph, RBAC identity graph, flows, audit logs, policies, and drift events.
- **Isolated AI Hardening Engine** (`hardening-engine/`): A FastAPI + LangGraph service with bounded read-only investigation tools that creates and refines least-privilege `NetworkPolicy`, `CiliumNetworkPolicy`, and namespaced `Role` / `RoleBinding` manifests. Structured outputs are deterministically compiled into YAML and validated before human review.
- **Governance & GitOps Enforcement**: Deterministic effective-permission analysis, live `SubjectAccessReview` verification, human approval gates, and restricted Argo CD sync with rollback support.
- **Research Evaluation Suite** (`evaluation/`): Frozen snapshot replay, independent ground-truth scoring, multi-model benchmarks, and security robustness tests.

## Tech Stack

- **Cluster & Observability**: Kubernetes (`kind`), Cilium, Hubble Relay, Argo CD
- **Backend & Collectors**: Go, `client-go`, PostgreSQL 17 (`pgx/v5`)
- **AI Engine**: Python 3.12, FastAPI, LangGraph, OpenAI & OpenAI-compatible local providers
- **Frontend**: React 18, TypeScript, Vite, Cytoscape.js, Tailwind CSS, TanStack Query, Nginx

## Repository Layout

```text
.
├── collector/          # Go network/audit collector, processing engine, read-only API, and governance service
├── hardening-engine/   # Python FastAPI + LangGraph AI hardening service
├── frontend/           # React + TypeScript + Cytoscape.js security dashboard
├── deployments/        # Kubernetes manifests for PostgreSQL, collector, API, AI engine, governance, and frontend
├── infrastructure/     # Local kind cluster, Cilium/Hubble, audit policy, and Argo CD configs
├── applications/       # Demo and test workloads (Online Boutique and controlled RBAC workloads)
├── evaluation/         # Snapshots, ground truth, benchmark runner, and analysis scripts
├── scripts/            # Bootstrap, deployment, verification, and teardown helpers
└── docs/               # Architecture, API specs, and evaluation documentation
```

## Quick Start

```bash
# Bootstrap local cluster, Cilium/Hubble, Argo CD, and demo workloads
make setup

# Open the Argus dashboard locally at http://localhost:3000
make port-forward-frontend

# Tear down only the local security-lab cluster
make teardown
```

Run `make help` to see all available build, test, deployment, and evaluation targets.
