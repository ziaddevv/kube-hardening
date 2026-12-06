# Phase 3 Data Processing & Security Context Engine

This document describes the normalization, workload identity resolution, communication relationship aggregation, KubeGuard-inspired Aggregated Network Logs (ANL), and internal Go Security Context query API implemented in Phase 3.

---

## 1. End-to-End Processing Pipeline

```mermaid
flowchart TD
    NE["network_events (Raw Sanitized Hubble JSONB)"]
    RI["resources + resource_history + pod_ip_history"]

    subgraph Proc["Incremental Processing Engine (internal/processor)"]
        Norm["1. Normalization (internal/normalization)"]
        ID["2. Workload Identity Resolution (internal/identity)"]
        Recon["3. Unresolved Identity Reconciliation"]
        Agg["4. Communication Edge Aggregation (internal/aggregation)"]
        Ret["5. Bounded Retention Cleanup"]
    end

    NF["normalized_flows (UNIQUE network_event_id)"]
    WL["workloads (Logical Controllers & Standalone Pods)"]
    CE["communication_edges (5m Aggregated Windows)"]
    CH["collection_health (Interruptions, Drops, Gaps)"]
    SC["Security Context Query API (internal/securitycontext)"]
    CLI["cmd/context-export CLI (JSON / ANL Export)"]

    NE -->|"WHERE normalized_at IS NULL"| Norm
    Norm --> ID
    RI --> ID
    ID --> WL
    ID --> NF
    NF -->|"WHERE identity_status = 'unresolved'"| Recon
    RI --> Recon
    Recon --> NF
    NF -->|"WHERE aggregated_at IS NULL"| Agg
    Agg --> CE
    Ret -.->|"Bounded Deletes (Preserves Unprocessed)"| NE
    Ret -.-> NF
    Ret -.-> CE
    Ret -.-> CH
    WL --> SC
    RI --> SC
    CE --> SC
    NF --> SC
    CH --> SC
    SC --> CLI
```

All processing steps advance explicit watermarks (`network_events.normalized_at`, `normalized_flows.aggregated_at`) inside the same PostgreSQL transaction as downstream inserts, making processing **restart-safe and duplicate-safe**.

---

## 2. Kubernetes Resource Inventory Behavior (`internal/inventory`)

- Keyed by `(cluster_id, uid)` so recreated workloads with the same name receive a distinct identity while deleted predecessors keep their `deleted_at` timestamp and history.
- Kubernetes `resource_version` values are treated as **opaque strings** (never cast to integers). Stale overwrites are prevented using `collected_at` ordering and never resurrecting deleted UIDs.
- Duplicate `SNAPSHOT` restarts with identical `resource_version` do not spam `resource_history`.
- Incomplete or unsynced snapshots (`synced == false`) are recorded in `collection_health` (`k8s_sync_incomplete`) and **never** delete previously known inventory records.
- Pod resources automatically maintain `pod_ip_history` time intervals (`first_seen_at`, `last_seen_at`, `deleted_at`) to support observation-time IP attribution across Pod restarts and IP reuse.

---

## 3. Network Event Normalization Rules (`internal/normalization`)

Each raw Hubble flow in `network_events` is normalized without fabricating unavailable fields:

- **Endpoint classification**:
  - `external_ip`: `reserved:world` / `reserved:world-ipv4` / `reserved:world-ipv6` (Cilium identity `2`) without directly observed DNS names.
  - `external_domain`: external endpoint when `destination_names` / `source_names` or L7 DNS evidence directly supports a domain name (raw IP is always preserved alongside observed DNS names; no reverse DNS or external enrichment is performed).
  - `node_host`: `reserved:host`, `reserved:remote-node`, `reserved:health`.
  - `k8s_infrastructure`: `reserved:kube-apiserver`, `reserved:init`, or workloads in infrastructure namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `argocd`, `local-path-storage`, `cilium-secrets`).
  - `k8s_workload`: Pod controlled by a Kubernetes workload controller.
  - `standalone_pod`: Pod with no `ownerReferences`.
  - `unknown`: Endpoint lacking both pod metadata and recognized reserved labels.
- **Protocols & ports**: Handles IPv4 and IPv6, `TCP`, `UDP`, `SCTP`, `ICMPv4`, `ICMPv6`, and portless events (`src_port`/`dst_port` remain `NULL`).
- **Reply status**: Preserves three distinct states from Hubble's protobuf `BoolValue`:
  - `reply` (`is_reply: true`)
  - `non_reply` (`is_reply: false`)
  - `unknown` (`is_reply` absent, e.g., certain `DROPPED` SYN observations)

---

## 4. Workload Identity Resolution (`internal/identity`)

Resolves ephemeral Pods into stable logical workloads so Pod restarts do not fragment the communication graph:

1. **Direct Pod lookup**: Looks up `(cluster_id, namespace, pod_name)` in `resources` relevant to the event's `observed_at` timestamp.
2. **Observation-time Pod IP fallback**: When Pod metadata is absent from a flow, queries `pod_ip_history` for intervals overlapping `observed_at`.
   - 1 match -> resolves to that Pod and its owner chain.
   - >1 overlapping matches (IP reuse overlap) -> marks `identity_status = "ambiguous"` explicitly.
   - 0 matches -> marks `identity_status = "unresolved"`.
3. **Ownership chain traversal**: Walks `ownerReferences` up to 4 hops:
   - `Pod -> ReplicaSet -> Deployment`
   - `Pod -> StatefulSet`
   - `Pod -> DaemonSet`
   - `Pod -> Job -> CronJob`
   - Standalone `Pod` -> kept as `standalone_pod`.
4. **Hubble workload hint fallback**: If a network flow arrives before the Pod object lands in `resources`, uses Hubble's `workloads[]` metadata cross-checked against controller resources in the same namespace (never confusing a `Service` with its backing workload, and never merging identically named workloads across different namespaces).
5. **Delayed reconciliation & stale edge cleanup**: `Engine.ReconcileUnresolved` periodically re-evaluates `unresolved` flows once Kubernetes metadata arrives. Whenever a previously aggregated flow is newly resolved, `ReconcileUnresolved` atomically decrements/removes the stale unresolved count from `communication_edges` and resets `aggregated_at = NULL` so the next aggregation pass writes the clean resolved edge without duplicating counts or leaving phantom unresolved edges.

---

## 5. Communication Aggregation Rules & Exact Time-Window Resolution (`internal/aggregation`, `internal/securitycontext`)

- **Aggregation key**: `(cluster_id, window_start [5m UTC], src_endpoint_key, dst_endpoint_key, protocol, dst_port)` (`-1` sentinel for portless protocols, exposed as `null`/omitted in Go/JSON).
- **Exact vs. coarse query resolution (`QueryCommunicationEdges`)**:
  - Recent windows (`5m`, `15m`, `1h`) covered by retained `normalized_flows` (default 2 hours) query `normalized_flows` directly using partial index `idx_normalized_flows_exact_window` and report `resolution: "exact_flows"`.
  - Windows spanning across the `normalized_flows` retention horizon combine 5-minute `communication_edges` buckets with exact `normalized_flows` (`resolution: "hybrid"`).
  - Older windows beyond `normalized_flows` retention query 5-minute `communication_edges` buckets (`resolution: "coarse_buckets"`, `coarse_bucket_size: "5m"`).
- **Correctness invariants**:
  - **No reverse reply dependencies**: Confirmed `reply_status == "reply"` observations are excluded from edge generation.
  - **Single directed dependency across observation points**: Because `traffic_direction` (`EGRESS` vs `INGRESS`) is excluded from the edge key, source egress and destination ingress observations of `frontend -> cartservice:7070` fold into one directed edge instead of two separate dependencies.
  - **Honest observation terminology**: Counters are named `forwarded_observations`, `dropped_observations`, and `other_verdict_observations` — never labeled "connection counts" and never estimating transferred bytes.
  - **Separate dropped traffic**: `DROPPED` observations are aggregated alongside a `drop_reasons` histogram (`{"POLICY_DENIED": N}`) without ever being merged into `forwarded_observations`.

---

## 6. KubeGuard-Inspired Aggregated Network Logs & Security Context API

Inspired by KubeGuard Section 3.1.3 / Figure 13, `aggregation.BuildAggregatedNetworkLog` produces a deterministic, compact JSON structure preserving `(peer, namespace, endpoint_type, protocol, destination_port, verdicts, drop_reasons, observed_dns_names, timestamps)` while cleanly separating:

- `outbound` (workload-to-workload forwarded egress)
- `inbound` (workload-to-workload forwarded ingress)
- `external_destinations` (external IPs and evidenced domains)
- `infrastructure` (`kube-system` CoreDNS, `reserved:host` probes, etc.)
- `dropped_attempts` (all denied/dropped traffic with direction and `drop_reasons`)
- `unresolved_relationships` (`unknown` / `ambiguous` / `unresolved` endpoints)
- `collection_health` (stream interruptions, Hubble lost events, collector drops, retention gaps, and explicit `telemetry_limitations`)
- `configuration_references` (controller, candidate Services, candidate Policies)

The internal Go `securitycontext.QueryService` interface (`internal/securitycontext/service.go`) exposes:

- `GetWorkloadContext(ctx, WorkloadQuery)`
- `ListWorkloads(ctx, clusterID, namespace)`
- `ListCommunicationEdges(ctx, clusterID, namespace, window)`
- `ListWorkloadFlows(ctx, clusterID, namespace, workloadName, window, limit)`
- `ListEdgeFlows(ctx, clusterID, srcKey, dstKey, protocol, dstPort, window, limit)`
- `GetResourceHistory(ctx, clusterID, uid, limit)`

> **Important Security Notice**: Candidate Services and Policies are selector/namespace associations only. Authoritative effective network permission evaluation, drift decisions, frontend visualization, and LLM policy generation are intentionally deferred to later phases. Observed traffic does not prove legitimacy, and unobserved traffic does not prove an existing permission is unnecessary.
