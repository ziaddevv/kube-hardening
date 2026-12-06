# Phase 5 — Custom Kubernetes Security Dashboard & Interactive Network Graph

This document describes the Phase 5 custom web dashboard (`frontend/`) developed from scratch in React, TypeScript, Tailwind CSS, TanStack Query, and Cytoscape.js on top of the Phase 4 read-only Go REST API.

---

## 1. Frontend Architecture

```text
Browser (http://localhost:3000)
          │
          │  HTTP GET (SPA assets + same-origin /api/v1/*)
          ▼
┌────────────────────────────────────────────────────────┐
│  kube-hardening/frontend (nginx-unprivileged, UID 101) │
│  - Serves static React + TypeScript + Cytoscape.js SPA │
│  - SPA fallback (try_files -> /index.html)             │
│  - Same-origin reverse proxy /api/* -> svc/api:8081    │
│  - automountServiceAccountToken: false                 │
│  - readOnlyRootFilesystem: true                        │
└──────────────────────────┬─────────────────────────────┘
                           │  Internal ClusterIP HTTP
                           ▼
             service/api.kube-hardening:8081
          (Strictly read-only Go API + kube_hardening_ro)
```

In local Vite development (`make frontend-dev`), `vite.config.ts` proxies `/api`, `/healthz`, and `/readyz` to `http://127.0.0.1:8081` (`make port-forward-api`), or to a custom `VITE_API_BASE_URL` if configured. Neither PostgreSQL nor Hubble Relay is ever exposed directly to the browser.

---

## 2. Technology Choices & Pinned Versions

| Category | Library / Tool | Version | Purpose |
| --- | --- | --- | --- |
| UI Framework | `react`, `react-dom` | `18.3.1` | Component UI |
| Language | `typescript` | `5.7.2` | Strict type checking (`strict`, `noUnusedLocals`, `noUncheckedIndexedAccess`) |
| Bundler | `vite`, `@vitejs/plugin-react` | `6.0.7` / `4.3.4` | Fast local dev proxy & production SPA build (Node 22 LTS) |
| Graph Engine | `cytoscape`, `cytoscape-dagre`, `dagre` | `3.30.4` / `2.5.0` / `0.8.5` | Interactive directed topology with compound namespace grouping & incremental updates |
| Data Fetching | `@tanstack/react-query` | `5.62.7` | Caching, polling, abort-signal cancellation, `keepPreviousData` |
| Routing | `react-router-dom` | `6.28.0` | Six main dashboard routes with SPA reload support |
| Styling & Icons | `tailwindcss`, `lucide-react`, `clsx`, `tailwind-merge` | `3.4.17` / `0.468.0` | Dark & light security operations theme + accessible UI primitives |
| Config & Diff | `js-yaml`, `diff` + custom `CodeViewer` | `4.1.0` / `7.0.0` | XSS-safe pure-React YAML/JSON syntax highlighting, search, copy, and line-level version diff |
| Testing | `vitest`, `@testing-library/react`, `jsdom` | `2.1.8` / `16.1.0` / `25.0.1` | Unit, API client, XSS safety, and component integration tests |

---

## 3. Implemented Pages & Inspection Workflows

1. **Overview (`/`)** — Live cluster selector, active namespaces table (clicking any namespace opens its graph), KPI summary cards (active workloads/pods, internal/external relationships, forwarded/dropped observations, existing policies), observation/retention bounds, and explicit count definitions & caveats.
2. **Network Graph (`/graph`)** — Primary interactive Cytoscape.js topology view:
   - Distinct node shapes and colors for Deployments, StatefulSets, DaemonSets, Jobs/CronJobs, Standalone Pods, Infrastructure/Host, External IPs, External Domains, and Unknown endpoints, plus toggleable compound namespace containers.
   - Distinct directed edge styles for forwarded-only (solid blue), dropped-only (dashed red), mixed forwarded+dropped (solid amber with red arrow), and uncertain identity (dotted amber).
   - Incremental in-place Cytoscape reconciliation on 5-second background polling: preserves node positions, zoom level, pan, and current selection without resetting the layout.
   - Interactive controls: instant node search, workload scope, protocol, destination port, traffic category toggles (`Internal`, `External`, `Infra`, `Dropped`, `Inactive`, `Historical`), layout modes (`Left → Right`, `Top → Bottom`, `Concentric`), Zoom In/Out, Fit, Reset Layout, Legend toggle, Fullscreen mode, and truncation / resolution / telemetry gap badges.
3. **Workload Inspection Panel (Right Drawer)** — Opens on workload click without leaving the graph, with 7 tabs: **Overview**, **Comm**, **Config** (YAML/JSON toggle, search, copy, read-only), **History** (opaque `resourceVersion` timeline + readable line-by-line version **Diff Viewer**), **Flows** (paginated), **Policies** (candidate associations notice), and **Security Context** (KubeGuard-inspired ANL + full copyable JSON).
4. **Communication Edge Inspection Panel (Right Drawer)** — Displays source/target endpoints & namespaces, protocol & destination port, observation timestamps, forwarded/dropped counts, drop reason histograms (`POLICY_DENIED`, etc.), separated external IP vs observed DNS evidence (never inferred), and paginated individual Hubble flows with clear retention explanations when backed by 5-minute buckets.
5. **Workloads Explorer (`/workloads`)** — Searchable, sortable, paginated workload inventory using stable `wl:<id>` identifiers, active Pod counts, and quick actions (`Config`, `History`, `Focus in Graph`).
6. **Network Flow Explorer (`/flows`)** — Server-side paginated cluster-wide observation log (`GET /api/v1/flows`) with filters for namespace, workload, port, protocol, verdict, direction, search, and replies; distinguishes missing (`—`) from zero (`0`), shows reply status and node name, and expands any row via `GET /api/v1/flows/{flowId}` to inspect the original sanitized Hubble event JSON (or retention notice if aged out).
7. **Policy Explorer (`/policies`)** — Read-only inspection of `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` objects with selectors, ingress/egress summaries, candidate workloads, YAML/JSON viewer, and prominent non-authoritative association notices.
8. **System Health (`/health`)** — Explicitly separates API availability, read-only PostgreSQL role enforcement, Hubble collection freshness/lag, Kubernetes inventory sync, processing backlog, 24-hour reliability counters, historical coverage & retention profile, and PostgreSQL storage usage vs. the 2 GiB configured budget.

---

## 4. API Integration, ETag Polling & Live Refresh

- Typed API client in [`frontend/src/api/client.ts`](../frontend/src/api/client.ts) integrates with all 26 read-only endpoints in [`docs/openapi.yaml`](openapi.yaml).
- Graph queries send `If-None-Match` with the last received `ETag` and seamlessly return the cached payload on `HTTP 304 Not Modified`.
- TanStack Query polling intervals (automatically paused when browser tab is hidden via `refetchIntervalInBackground: false`, or paused manually via the **Live / Paused** toggle, or auto-paused on Custom UTC historical ranges):
  - Graph: `5s`
  - Overview & System Health: `10s`
  - Workload details & connections: `12s`
- In-flight requests receive TanStack Query's `AbortSignal`, preventing stale responses from overwriting newer filter selections.

---

## 5. Captured Screenshots (Live `security-lab` Cluster)

### Cluster Overview
![Cluster Overview](screenshots/01-overview.png)

### Online Boutique Interactive Network Graph (`boutique` Namespace)
![Online Boutique Network Graph](screenshots/02-network-graph-boutique.png)

### Workload Configuration Inspection (`frontend` Deployment YAML)
![Workload Config Inspection](screenshots/03-workload-config-inspection.png)

### Communication Edge Inspection (`frontend → cartservice` TCP/7070)
![Edge Inspection](screenshots/04-edge-inspection.png)

### External & Policy-Dropped Traffic (`phase5-e2e-test` Controlled Probe)
![External and Dropped Traffic](screenshots/05-external-dropped-graph.png)

### Policy Explorer & System Health
![Policy Explorer](screenshots/06-policies-explorer.png)
![System Health](screenshots/07-system-health.png)

---

## 6. Development & Deployment Commands

### Local Development (Vite + Port-Forwarded API)

```bash
# Terminal 1: forward the in-cluster read-only REST API to localhost:8081
make port-forward-api

# Terminal 2: install dependencies and start Vite on http://localhost:3000
make frontend-install
make frontend-dev
```

### Production Build, Tests & In-Cluster Deployment

```bash
# Run strict TypeScript check, Vitest suite, and production build
make frontend-test
make frontend-build

# Build multi-stage Docker image, load into kind nodes, and deploy into kube-hardening
make frontend-docker
make frontend-deploy

# Access the deployed dashboard at http://localhost:3000
make port-forward-frontend
```

---

## 7. Security Boundaries, Limitations & Phase 6 Integration Points

- **XSS Safety**: All Kubernetes manifests, labels, annotations, and Hubble event payloads are rendered strictly as React text nodes (`CodeViewer` never uses `dangerouslySetInnerHTML`), verified by automated unit tests.
- **Strictly Read-Only**: No policy creation, editing, deletion, or cluster mutation UI exists; the backend enforces read-only HTTP methods (`405`) and read-only PostgreSQL privileges (`kube_hardening_ro`).
- **Authentication Scope**: Deployed as an internal `ClusterIP` service for local `kubectl port-forward` access only; user authentication/authorization must be added before any shared or production exposure.
- **Honest Telemetry Limitations**: Hubble runs at L3/L4 without DNS/L7 proxies (domains are never inferred from IPs); observation counts are not unique TCP connections; candidate policy associations are not authoritative effective permissions; storage usage reflects `pg_database_size()` against the configured 2 GiB budget rather than host filesystem `df`.
- **Phase 6 Integration (Implemented in `frontend:v0.2.0`)**:
  - Nginx (`frontend/nginx.conf`) and Vite (`frontend/vite.config.ts`) proxy `/api/v1/ai/*` to `hardening-engine.kube-hardening.svc.cluster.local:8082` (or `http://127.0.0.1:8082` locally) while keeping `/api/*` routed to the Go Read-Only API (`:8081`).
  - Added the **Hardening** tab to `WorkloadInspectionPanel` (model/credential readiness status, cloud privacy notice, explicit submission confirmation checkbox, Policy Creation / Refinement / Drift triggers, real backend progress stages, and recent run history).
  - Added the **AI Recommendations (`/recommendations`)** page (advisory-only banner, findings, traceable evidence IDs, YAML/JSON/Diff viewer, `.yaml` download, preliminary validation checks, and persistent human review controls).
  - Added the **Drift Detection (`/drift`)** page (explicit baseline capture, deterministic drift check, misleading-condition flags, and user-confirmed agentic investigation trigger).
  - Verified live screenshots are embedded in [`docs/ai-engine.md`](ai-engine.md) (`docs/screenshots/08-workload-hardening-tab.png`, `09-ai-recommendations.png`, `10-drift-detection.png`).
