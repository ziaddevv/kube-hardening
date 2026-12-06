# Phase 4 — Read-Only Backend REST API & Communication Graph Interface

This document describes the Phase 4 read-only HTTP REST API implemented in Go (`collector/cmd/api`, `collector/internal/api/`) to power the future React + TypeScript + Cytoscape.js dashboard and Phase 5 LLM security hardening agents.

For the full machine-readable contract (parameters, schemas, status codes), see [openapi.yaml](openapi.yaml).

---

## 1. Architecture & Security Boundaries

The API is a dedicated, strictly read-only Go service using the standard library `net/http` router (`Go 1.26` method + path patterns) and `pgx/v5` against PostgreSQL 17:

```text
React Dashboard / LLM Agents / curl
              │
              │  HTTP GET / HEAD / OPTIONS (:8081)
              ▼
   ┌──────────────────────────────────────────┐
   │  kube-hardening/api (distroless nonroot) │
   │  - Middleware: RequestLogger,            │
   │    SecurityHeaders, CORS allowlist,      │
   │    ReadOnly (405 on writes)              │
   │  - automountServiceAccountToken: false   │
   │  - Zero Kubernetes API / Hubble access   │
   └────────────────────┬─────────────────────┘
                        │  SELECT-only SQL
                        │  (role: kube_hardening_ro)
                        ▼
             PostgreSQL 17 (kube-hardening)
```

### Defense-in-Depth Enforcements

1. **Read-Only HTTP Middleware**: Only `GET`, `HEAD`, and `OPTIONS` are accepted; `POST`, `PUT`, `PATCH`, and `DELETE` return `405 Method Not Allowed`.
2. **Read-Only PostgreSQL Role (`kube_hardening_ro`)**: Provisioned by `scripts/deploy-postgres.sh` with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION` and strictly `USAGE` + `SELECT` privileges (`ALTER DEFAULT PRIVILEGES` included). Stored separately in Secret `kube-hardening/postgres-api-credentials`.
3. **Zero Kubernetes API Access**: `deployments/api/deployment.yaml` sets `automountServiceAccountToken: false` and creates no RBAC bindings.
4. **No Secret Exposure**: The collector never watches Kubernetes `Secret` objects, `GET /api/v1/resources?kind=Secret` explicitly returns `403 Forbidden`, and API handlers apply defense-in-depth redaction (`sanitizeRawResource`) before serializing JSON or YAML.
5. **Restricted CORS & Safe Defaults**: CORS is restricted to explicit local development origins (`http://localhost:3000`, `http://localhost:5173`, `http://127.0.0.1:3000`, `http://127.0.0.1:5173`) via `API_CORS_ORIGINS`; never wildcard `*`.
6. **Authentication Scope**: The local `kind` deployment runs on an internal `ClusterIP` service (`service/api:8081`) accessed via `kubectl port-forward`. **Authentication/authorization (e.g., OIDC/JWT or mTLS) MUST be placed in front of the API before any shared, multi-user, or production exposure.**

---

## 2. Endpoint Reference

| Category | Method & Path | Purpose |
| --- | --- | --- |
| **Health & Status** | `GET /healthz` | Process liveness probe |
| | `GET /readyz` | Readiness probe checking PostgreSQL connectivity |
| | `GET /api/v1/status` | Collector freshness, inventory sync, processing backlog, DB read-only status, historical coverage, and 2 GiB storage budget telemetry |
| **Clusters** | `GET /api/v1/clusters` | List discovered clusters and observation bounds |
| | `GET /api/v1/clusters/{clusterId}/overview` | Cluster metrics, explicit count definitions, and telemetry caveats |
| | `GET /api/v1/clusters/{clusterId}/namespaces` | Namespace inventory with active workload, pod, and policy counts |
| **Graph** | `GET /api/v1/graph` | Cytoscape.js-ready communication graph with filtering, truncation metadata, and `ETag` / `304 Not Modified` polling |
| **Workloads** | `GET /api/v1/workloads` | Paginated workload inventory (`namespace`, `kind`, `search`, `include_deleted`) |
| | `GET /api/v1/workloads/{workloadId}` | Workload summary, pods, candidate services, policy count, traffic summary |
| | `GET /api/v1/workloads/{workloadId}/connections` | Aggregated inbound and outbound directed edges for a workload |
| | `GET /api/v1/workloads/{workloadId}/flows` | Paginated normalized network flows for a workload |
| | `GET /api/v1/workloads/{workloadId}/configuration` | Sanitized controller manifest (`?format=json` or `?format=yaml`) |
| | `GET /api/v1/workloads/{workloadId}/pods` | Owned Pods with container images, ports, resources, and security contexts |
| | `GET /api/v1/workloads/{workloadId}/services` | Candidate Kubernetes Services matching workload labels |
| | `GET /api/v1/workloads/{workloadId}/policies` | Candidate network policies with non-authoritative association notice |
| | `GET /api/v1/workloads/{workloadId}/anl` | KubeGuard-inspired `AggregatedNetworkLog` (ANL) JSON |
| | `GET /api/v1/workloads/{workloadId}/security-context` | Complete `WorkloadSecurityContext` bundle (UI + Phase 5 LLM agents) |
| **Edges & Flows** | `GET /api/v1/edges/{edgeId}` | Directed edge metrics, source/target nodes, and representative flow samples |
| | `GET /api/v1/edges/{edgeId}/flows` | Paginated normalized flows matching a specific edge tuple |
| | `GET /api/v1/flows` | Cluster-wide paginated normalized network flow explorer (filters: namespace, workload, protocol, verdict, direction, port, search, time window) |
| | `GET /api/v1/flows/{flowId}` | Single normalized observation plus original sanitized Hubble event JSON (when retained) |
| **Resources** | `GET /api/v1/resources` | Paginated sanitized Kubernetes/Cilium resources (`kind=Secret` -> `403`) |
| | `GET /api/v1/resources/{resourceId}` | Sanitized resource manifest (`?format=json` or `?format=yaml`) |
| | `GET /api/v1/resources/{resourceId}/history` | Chronological `SNAPSHOT`/`ADDED`/`MODIFIED`/`DELETED` events |
| **Policies** | `GET /api/v1/policies` | Existing `NetworkPolicy`, `CiliumNetworkPolicy`, and `CiliumClusterwideNetworkPolicy` objects |
| | `GET /api/v1/policies/{policyId}` | Single policy specification (`?format=json` or `?format=yaml`) and candidate workloads |

### Stable Identifier Formats

- **Workload ID (`workloadId`)**: `wl:<int64>` (e.g., `wl:20`) — unique across deleted and recreated workloads.
- **Edge ID (`edgeId`)**: `edge_<base64url(cluster|srcKey|dstKey|PROTO|port_or_none)>` — deterministic and stable across exact, hybrid, and coarse time-window queries and repeated polling.
- **Resource & Policy ID (`resourceId`, `policyId`)**: `<cluster_id>:<uid>`.

---

## 3. Time-Window Accuracy & Resolution Semantics

To balance **exact short-window accuracy** (`5m`, `15m`, `1h`) with **7-day historical coverage** inside the local `2Gi` PostgreSQL PVC:

1. **Exact Window (`resolution: "exact_flows"`)**: Whenever `start` falls within the retained `normalized_flows` horizon (default 2 hours), queries aggregate directly over indexed `normalized_flows` (`idx_normalized_flows_exact_window`), producing exact timestamps and exact observation counts for `5m`, `15m`, `30m`, and `1h` windows.
2. **Hybrid Window (`resolution: "hybrid"`)**: When a requested window spans across the `normalized_flows` retention boundary, older buckets come from 5-minute `communication_edges` (`coarse_bucket_size: "5m"`) and recent data comes from exact `normalized_flows`.
3. **Coarse Window (`resolution: "coarse_buckets"`)**: When the entire requested range predates `normalized_flows` retention, queries read 5-minute `communication_edges` buckets (retained for 7 days) and transparently report `resolution: "coarse_buckets"`.

All timestamps are UTC RFC3339. Reply traffic (`reply_status = 'reply'`) is excluded from communication edges and default flow listings (`include_replies=false`).

---

## 4. Communication Graph Design (`GET /api/v1/graph`)

- **Cytoscape.js-Ready Schema**: Returns `nodes[]`, `edges[]`, and `metadata`. Every node carries a stable `id`, `type` (`workload`, `standalone_pod`, `infrastructure`, `node_host`, `external_ip`, `external_domain`, `unknown`), optional `workload_id` for drill-down, `namespace`, `kind`, `status`, and `has_traffic`. Every edge carries a deterministic `id`, `source`, `target`, `protocol`, `destination_port`, `forwarded_observations`, `dropped_observations`, `drop_reasons`, `cross_namespace`, `is_external`, `first_seen`, and `last_seen`.
- **Internal + External Parity**: Filtering by `namespace=boutique` never silently drops external destinations or cross-namespace peers communicating with `boutique` workloads when `include_external=true` (default).
- **Conditional Polling**: Responses include a semantic `ETag` (hashing stable graph elements and `latest_observation_at`, excluding volatile `generated_at`). Polling clients sending `If-None-Match` receive `304 Not Modified` when nothing has changed.
- **Bounded Responses**: Default caps `max_nodes=250`, `max_edges=1000`; if truncated, `metadata.truncated=true` is set explicitly.

---

## 5. Running the API

### In-Cluster Deployment (Recommended)

```bash
# Ensure PostgreSQL and read-only role/secret exist
make deploy-postgres

# Build image, import into kind nodes, and deploy into kube-hardening
make api-docker
make api-deploy

# Forward service/api:8081 to localhost:8081
make port-forward-api
```

### Local Development Execution

```bash
# In terminal 1: port-forward PostgreSQL
make port-forward-postgres

# In terminal 2: fetch the read-only credentials from the cluster secret and run locally
RO_PASS=$(kubectl --context kind-security-lab -n kube-hardening get secret postgres-api-credentials -o jsonpath='{.data.POSTGRES_PASSWORD}' | base64 -d)
POSTGRES_DSN="postgres://kube_hardening_ro:${RO_PASS}@127.0.0.1:5432/kube_hardening?sslmode=disable" \
  DEFAULT_CLUSTER_ID=security-lab \
  make api-run
```

---

## 6. Verified `curl` Examples

> **Note**: If your shell environment sets `HTTP_PROXY` / `HTTPS_PROXY`, pass `--noproxy 'localhost,127.0.0.1'` when calling local port-forwards.

```bash
BASE="http://127.0.0.1:8081"

# 1. Health & system/storage status
curl --noproxy 'localhost,127.0.0.1' -sS "$BASE/api/v1/status?cluster_id=security-lab" | jq '{database_read_only, collection, processing, storage: {status: .storage.status, size: .storage.database_size_human, usage_pct: .storage.usage_pct}}'

# 2. Online Boutique communication graph (exact 15-minute window)
curl --noproxy 'localhost,127.0.0.1' -sS \
  "$BASE/api/v1/graph?cluster_id=security-lab&namespace=boutique&window=15m&include_external=true&include_dropped=true" | \
  jq '{resolution: .metadata.observation_window.resolution, nodes: (.nodes|length), edges: (.edges|length)}'

# 3. Conditional ETag polling (returns HTTP 304 if unchanged)
ETAG=$(curl --noproxy 'localhost,127.0.0.1' -sSI "$BASE/api/v1/graph?cluster_id=security-lab&namespace=boutique&window=15m" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')
curl --noproxy 'localhost,127.0.0.1' -sS -o /dev/null -w "HTTP %{http_code}\n" -H "If-None-Match: $ETAG" \
  "$BASE/api/v1/graph?cluster_id=security-lab&namespace=boutique&window=15m"

# 4. List Online Boutique workloads & inspect frontend YAML configuration
FRONTEND_ID=$(curl --noproxy 'localhost,127.0.0.1' -sS "$BASE/api/v1/workloads?cluster_id=security-lab&namespace=boutique" | jq -r '.workloads[] | select(.name=="frontend") | .id')
curl --noproxy 'localhost,127.0.0.1' -sS "$BASE/api/v1/workloads/$FRONTEND_ID/configuration?format=yaml" | head -n 20

# 5. Fetch KubeGuard-inspired ANL and full Security Context for frontend
curl --noproxy 'localhost,127.0.0.1' -sS "$BASE/api/v1/workloads/$FRONTEND_ID/anl?window=15m" | jq '{workload, inbound: (.inbound|length), outbound: (.outbound|length), caveat}'
curl --noproxy 'localhost,127.0.0.1' -sS "$BASE/api/v1/workloads/$FRONTEND_ID/security-context?window=15m" | jq '{workload: .workload.name, services: (.candidate_services|length), policies: (.candidate_policies|length), policy_evaluation_notice}'

# 6. Verify read-only and Secret protection guards
curl --noproxy 'localhost,127.0.0.1' -sS -o /dev/null -w "POST -> %{http_code}\n" -X POST "$BASE/api/v1/workloads"
curl --noproxy 'localhost,127.0.0.1' -sS -o /dev/null -w "kind=Secret -> %{http_code}\n" "$BASE/api/v1/resources?kind=Secret"
```

---

## 7. Known Telemetry & Scope Limitations (Phase 4)

- **L3/L4 Telemetry Baseline**: Hubble runs at L3/L4 without injected DNS or L7 Envoy proxies; external endpoints appear by IP (`external_ip`) unless DNS/L7 visibility policies are explicitly configured later.
- **Observation Counts**: `forwarded_observations` and `dropped_observations` count Hubble flow events, not unique TCP sessions or transferred bytes.
- **Candidate Policies Only**: Policy endpoints expose selector/namespace candidate associations only; authoritative effective policy simulation and enforcement remain out of scope for Phase 4.
- **Retention vs. 2 GiB PVC**: Default retention keeps raw `network_events` for `1h`, `normalized_flows` for `2h`, and 5-minute `communication_edges` + `resource_history` for `168h` (7 days) so the database stays safely within the `2Gi` local-path PVC budget.
