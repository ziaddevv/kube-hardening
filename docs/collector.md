# Phase 2 Collector Architecture & Design (`collector/`)

This document details the Go-based **Network Flow Collector and Kubernetes Configuration Retriever** implemented in Phase 2.

---

## 1. Architecture Overview

The collector runs as a single Go binary with two independent, concurrent collection modules publishing through a shared storage-agnostic `output.Sink` interface:

```mermaid
flowchart LR
    Relay["Hubble Relay (gRPC Observer API)"] -->|"GetFlows (Follow)"| HC["internal/hubble (Collector)"]
    K8s["Kubernetes API Server"] -->|"Dynamic Discovery + Informers"| KR["internal/kubernetes (Retriever)"]

    HC -->|"models.NetworkEvent"| Sink["internal/output.Sink Interface"]
    KR -->|"models.ResourceEvent + ResourceSnapshot"| Sink

    Sink -->|"Local Mode (FileSink)"| Files["data/runtime/ (JSONL + Atomic Snapshot)"]
    Sink -->|"Phase 3 Postgres Mode (PostgresSink)"| PG[("PostgreSQL 17 + Processing Engine")]
```

### Package Boundaries

| Package | Responsibility |
| --- | --- |
| `collector/cmd/collector` | Entrypoint, `slog` JSON logging, OS signal handling (`SIGINT`/`SIGTERM`), bounded duration/flow limits, concurrent lifecycle management. |
| `collector/internal/config` | Configuration loading (CLI flags > env vars > optional JSON file > defaults) and safety validation (explicit `KUBE_CONTEXT` required in local mode; no hardcoded workload namespaces). |
| `collector/internal/models` | Versioned Phase 2 data contracts (`NetworkEvent`, `ResourceEvent`, `ResourceSnapshot`, `StreamMetadata`). |
| `collector/internal/hubble` | Direct Hubble Relay gRPC client (`observerpb.ObserverClient`), reconnect loop with jittered exponential backoff, optional whitelist filtering that preserves external egress, L7 header/query sanitization. |
| `collector/internal/kubernetes` | `client-go` local/in-cluster REST config, Discovery API probing for optional Cilium CRDs, dynamic shared informers for initial sync + live watch (`ADDED`/`MODIFIED`/`DELETED`), strict object sanitization. |
| `collector/internal/output` | Storage-agnostic `Sink` interface and `FileSink` (bounded async queue, rotating JSONL writers, atomic temp-file + `fsync` + rename snapshots). |

---

## 2. Network Collection Mechanism (`internal/hubble`)

### Native gRPC Integration

- Imports official Cilium/Hubble protobuf and gRPC definitions from `github.com/cilium/cilium v1.19.11` (`api/v1/observer` and `api/v1/flow`), whose `Observer` gRPC service is wire-compatible with the cluster's Cilium/Hubble Relay `v1.20.5` while aligning directly with Go `1.26.0` and `k8s.io/client-go v0.35.10` (matching Kubernetes `v1.35.5`).
- Queries `Observer.ServerStatus` on each connection to log Relay version, flow buffer utilization, and connected node count, then opens `Observer.GetFlows` with `Follow: true`.
- Supports:
  - **Local development**: `localhost:4245` with explicit `HUBBLE_INSECURE=true` over `kubectl port-forward -n kube-system svc/hubble-relay 4245:80`.
  - **In-cluster execution**: `hubble-relay.kube-system.svc.cluster.local:80` (verified directly against `kube-system/svc/hubble-relay`, which maps port `80 -> grpc/4245`).
  - **TLS / mTLS**: Configurable `HUBBLE_INSECURE=false`, `HUBBLE_TLS_CA_FILE`, `HUBBLE_TLS_SERVER_NAME`, `HUBBLE_TLS_CERT_FILE`, and `HUBBLE_TLS_KEY_FILE` for TLS-enabled Relay deployments.

### Internal & External Filtering Invariant

- When no namespace filter is configured (default), `GetFlowsRequest.Whitelist` is `nil`, collecting all internal, cross-namespace, infrastructure (`reserved:host`, CoreDNS), and external (`reserved:world`) events.
- When `FILTER_NAMESPACES` is set, `BuildWhitelist` emits **two** `FlowFilter` entries (evaluated by Hubble with logical OR): one matching `SourcePod: ["<ns>/"]` and one matching `DestinationPod: ["<ns>/"]`. This guarantees external egress flows (`pod -> reserved:world`) are never dropped when scoping to specific namespaces.

### Reconnection & Stream Notifications

- If `ServerStatus` or `stream.Recv()` fails while the parent context is active:
  1. The collector emits a `NetworkEvent` with `event_kind: "stream_interruption"` and `stream_metadata: {reason, attempt}`.
  2. Sleeps using exponential backoff (`HUBBLE_BACKOFF_INITIAL` doubling up to `HUBBLE_BACKOFF_MAX`, default `1s` to `30s`) with up to +20% jitter, cancelable immediately via `ctx.Done()`.
  3. Resets backoff to `HUBBLE_BACKOFF_INITIAL` once a healthy event is received on the new stream.
- Hubble `LostEvents` and `NodeStatus` responses are also captured as `event_kind: "lost_events"` and `"node_status"` records rather than silently discarded.

### Go API Representation vs. Phase 1 Hubble CLI JSON Fixtures

- The Phase 1 CLI (`hubble observe -o json`) emits the outer `observer.GetFlowsResponse` JSON object (`{"flow": {...}, "node_name": "...", "time": "..."}`).
- The Phase 2 Go collector unwraps `GetFlowsResponse`, extracts `observed_at` (`flow.Time`) and `node_name` into the top-level `NetworkEvent` envelope alongside `collected_at`, and marshals the inner `*flowpb.Flow` using `protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: false}` into `original_network_event`.
- Both representations use the exact same official protobuf snake_case field names (`pod_name`, `destination_port`, `traffic_direction`, `drop_reason_desc`, `is_reply`, etc.) and have been verified interoperable in unit tests against `data/samples/*.jsonl`.

---

## 3. Kubernetes Resource Retrieval & Watching (`internal/kubernetes`)

### Execution Modes & Context Safety

- **Local mode (`EXECUTION_MODE=local`)**: Uses kubeconfig with an **explicitly required** `KUBE_CONTEXT` (default `kind-security-lab`). The client verifies the named context exists in kubeconfig and refuses to fall back to any other cluster context.
- **In-cluster mode (`EXECUTION_MODE=in-cluster`)**: Uses `rest.InClusterConfig()` backed by the `kube-hardening/collector` ServiceAccount.

### Dynamic Resource Discovery & Supported Types

At startup, `DiscoverResources` probes the Kubernetes Discovery API for 13 required core/workload/networking resources and 3 optional Cilium CRDs (plus optional ConfigMap metadata if explicitly enabled):

- **Core / Infrastructure**: `v1/namespaces`, `v1/nodes`, `v1/serviceaccounts`
- **Workloads**: `v1/pods`, `apps/v1/deployments`, `apps/v1/replicasets`, `apps/v1/statefulsets`, `apps/v1/daemonsets`, `batch/v1/jobs`, `batch/v1/cronjobs`
- **Networking & Policy**: `v1/services`, `discovery.k8s.io/v1/endpointslices`, `networking.k8s.io/v1/networkpolicies`
- **Optional Cilium CRDs**: `cilium.io/v2/ciliumnetworkpolicies`, `cilium.io/v2/ciliumclusterwidenetworkpolicies`, `cilium.io/v2/ciliumendpoints`
- **Excluded by design**: `v1/secrets` is never discovered, watched, or permitted in RBAC. `v1/configmaps` is disabled by default (`INCLUDE_CONFIGMAP_METADATA=false`).

If any optional Cilium CRD is absent on a cluster, it is logged and recorded in `ResourceSnapshot.skipped_optional_crds` while collection proceeds normally.

### Initial Sync, Watching, and Resynchronization

1. Registers `dynamicinformer` shared informers for all discovered GVRs.
2. Attaches a `WatchErrorHandler` that logs watch disconnections and expired `resourceVersion` (`410 Gone`) errors while `client-go`'s `Reflector` automatically reconnects and re-lists.
3. Calls `cache.WaitForCacheSync` across **every** registered informer before marking `synced = true`. If shutdown occurs prior to full sync, no `synced: true` snapshot is emitted.
4. Once synced, publishes deterministic `SNAPSHOT` `ResourceEvent` records and writes the atomic `resource-snapshot.json`.
5. Transitions to live watch events (`ADDED`, `MODIFIED`, `DELETED`), filtering out no-op periodic resync updates (`old.resourceVersion == new.resourceVersion`) and debouncing atomic snapshot updates (`1s` debounce + final flush on shutdown).

---

## 4. Event Schemas (`internal/models`)

### Network Event (`network-flows.jsonl`)

```json
{
  "schema_version": "v1",
  "cluster_id": "security-lab",
  "collected_at": "2026-12-06T01:09:24.195926247Z",
  "observed_at": "2026-12-06T01:09:22.536322506Z",
  "event_kind": "flow",
  "node_name": "security-lab-worker",
  "original_network_event": { "...official protojson flowpb.Flow..." }
}
```

- `observed_at` (Hubble eBPF observation time) is kept strictly separate from `collected_at` (collector ingestion time).
- Non-flow stream notifications use `event_kind` of `"lost_events"`, `"node_status"`, or `"stream_interruption"` with structured `stream_metadata`.

### Kubernetes Resource Event (`resource-events.jsonl`)

```json
{
  "schema_version": "v1",
  "cluster_id": "security-lab",
  "collected_at": "2026-12-06T01:09:20.689631651Z",
  "event_type": "SNAPSHOT | ADDED | MODIFIED | DELETED",
  "api_version": "apps/v1",
  "kind": "Deployment",
  "namespace": "boutique",
  "name": "frontend",
  "uid": "ebf333dc-f588-48fb-9262-2b2905843980",
  "resource_version": "2186",
  "resource": { "...sanitized Kubernetes API object..." }
}
```

### Resource Snapshot (`resource-snapshot.json`)

Contains `schema_version`, `cluster_id`, `captured_at`, `synced`, `discovered_resources`, `skipped_optional_crds`, `resource_counts`, and `items` keyed by canonical `<group>/<version>/<resource>` (sorted deterministically by `namespace/name`).

---

## 5. Output Abstraction, Backpressure, and Delivery Semantics (`internal/output`)

`output.Sink` isolates collection from storage so Phase 3 can implement a PostgreSQL sink without changing `internal/hubble` or `internal/kubernetes`.

`FileSink` characteristics:

- **Bounded async queue** (`OUTPUT_QUEUE_SIZE`, default `2048`) serviced by a dedicated writer goroutine with periodic flushing (`500ms`) and full drain on `Close()`.
- **Backpressure policy**: Non-blocking enqueue. If disk I/O falls behind and the queue fills, the newest incoming event is dropped, an atomic drop counter (`dropped_network_events` / `dropped_resource_events`) is incremented, and a throttled warning is logged so upstream gRPC/watch loops never deadlock.
- **Delivery guarantee**: Best-effort, at-least-once / may-drop-under-overload (NOT lossless or exactly-once). Downstream Phase 3 processing must tolerate duplicate observations (e.g., multiple Hubble trace points for the same TCP connection, or watch reconnects).
- **Bounded disk growth**: Each JSONL file rotates (`<file>.jsonl` -> `<file>.jsonl.1`) once it exceeds `OUTPUT_MAX_FILE_BYTES` (default `10 MiB`), capping disk usage at `~2x` the limit per file.
- **Atomic snapshots**: `resource-snapshot.json` is written to a hidden temp file in the same directory, `fsync`'d, closed, and atomically renamed over `resource-snapshot.json`.

---

## 6. Security, Sanitization, and Least-Privilege RBAC

### Kubernetes RBAC (`deployments/collector/rbac.yaml`)

The in-cluster `collector` ServiceAccount in `kube-hardening` is bound to `ClusterRole/kube-hardening-collector`, granting **only** `get`, `list`, and `watch` on the 16 required/optional resource types. It explicitly **does not grant**:

- `secrets` or `configmaps`
- Any mutating verbs (`create`, `update`, `patch`, `delete`)
- `pods/exec`, `pods/attach`, `pods/portforward`
- `cluster-admin` or wildcard (`*`) rules

### Data Sanitization & Retention

| Retained | Redacted or Excluded |
| --- | --- |
| Resource metadata (`apiVersion`, `kind`, `name`, `namespace`, `uid`, `resourceVersion`, `creationTimestamp`, `labels`, safe annotations, `ownerReferences`) | `Secret` objects (rejected outright), `metadata.managedFields`, `kubectl.kubernetes.io/last-applied-configuration` |
| Workload specs (`containers[].name`, `image`, ports, `env[].valueFrom.secretKeyRef`, `configMapKeyRef`, non-sensitive `env` & `args`) | Literal `env[].value` matching sensitive names (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `CREDENTIAL`, `DSN`, etc.) or secret formats (PEM keys, JWTs, `Bearer`/`Basic` tokens, URL credentials); sensitive CLI flags (`--password=...`, `--token ...`) |
| `Pod` IP, `nodeName`, `Service` selectors/ClusterIP/ports, `EndpointSlice` endpoints, `NetworkPolicy` & `CiliumNetworkPolicy` rules | Sensitive annotations matching secret/token/password/credential/auth/cookie patterns |
| Optional `ConfigMap` metadata (`data_keys`, `binary_data_keys`) when explicitly opted in | `ConfigMap.data` and `ConfigMap.binaryData` values (always stripped) |
| Non-sensitive Hubble L3/L4/DNS/L7 metadata | Sensitive Hubble L7 HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, etc.) and sensitive URL query params (`token`, `secret`, `password`, `key`) |

---

## 7. Security Distinction & Known Telemetry Limitations

### Observed Communication vs. Authorized Communication

- **Observed traffic != legitimate/authorized traffic**: A `FORWARDED` flow in `network-flows.jsonl` only proves that traffic occurred under current (possibly overly permissive) cluster policies — it could be legitimate application traffic, a misconfiguration, or lateral movement/exfiltration.
- **Unobserved traffic != unnecessary permission**: Absence of flows during a collection window does not prove a rule in an existing `NetworkPolicy` is unused (e.g., periodic batch jobs, failover paths, or rare checkout errors).

### Known Phase 2 Limitations

1. **No guaranteed DNS or L7 visibility yet**: Under the Phase 1 Cilium configuration (no L7/DNS proxy policies injected), Hubble emits L3/L4 flows (`Type: "L3_L4"`) where `destination_names` is `null` and `l7` is absent. External endpoints appear with `destination.labels: ["reserved:world"]` and raw external IPs (`1.1.1.1`, `104.20.23.154`), while DNS requests appear as UDP/53 flows to CoreDNS. Do not infer domain names without explicit DNS visibility evidence.
2. **Multiple observations per underlying connection**: Hubble emits separate flow events at multiple eBPF trace points (`TO_OVERLAY`, `TO_ENDPOINT`, `TO_STACK`), for TCP lifecycle packets (`SYN`, `ACK`, `FIN`), for replies (`is_reply: true`), and for kubelet probes (`reserved:host`). Deduplication and connection/edge aggregation belong to Phase 3.
3. **Local insecure Hubble Relay transport**: `HUBBLE_INSECURE=true` is enabled for the local `kind` cluster because `hubble.relay.tls.server.enabled` is `false` in Phase 1. Production deployments should enable Hubble Relay server TLS/mTLS and set `HUBBLE_INSECURE=false`.
4. **Ephemeral in-cluster storage**: The in-cluster Deployment writes to a bounded `64Mi` `emptyDir` volume until PostgreSQL persistence is introduced in Phase 3.
