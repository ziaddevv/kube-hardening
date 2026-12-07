# Argus Kubernetes API Server Audit Collection (`Phase 7B`)

This document describes how Argus collects, sanitizes, normalizes, and retains live Kubernetes API server audit logs without modifying workload configurations or accessing `Secret` payloads.

## 1. Architecture Overview

```mermaid
flowchart LR
  APIServer["kube-apiserver (Metadata JSON audit)"] --> LogFile["/var/log/kubernetes/audit/audit.log (0600 root:root, rotated)"]
  LogFile -->|readOnly hostPath| AuditCollector["audit-collector (collector:v0.3.0, DAC_READ_SEARCH, readOnlyRootFilesystem)"]
  AuditCollector -->|Sanitized Metadata + checkpoint| PG["PostgreSQL public.audit_events + audit_checkpoints"]
  Collector["collector (collector:v0.3.0)"] -->|Incremental normalizer & 5m AAL aggregator| PG2["normalized_audit_events + aggregated_audit_permissions"]
```

## 2. Kubernetes Audit Policy & Live Enablement

- **Policy file**: [`infrastructure/kind/audit-policy.yaml`](../infrastructure/kind/audit-policy.yaml) (`audit.k8s.io/v1`).
- **Audit level**: Strictly `Metadata` (`omitStages: ["RequestReceived"]`). Request bodies and response bodies are **never** recorded by `kube-apiserver` or ingested by Argus.
- **Captured events**:
  - `ResponseComplete` and `ResponseStarted` (capturing long-lived `watch` streams cleanly).
  - All denied (`403`) / auth-failed (`401`) requests across the cluster.
  - All workload ServiceAccount API requests in application and test namespaces (e.g., `argus-rbac-test`, `boutique`, `kube-hardening`, `argocd`).
  - Noisy low-signal control-plane heartbeats (`/healthz`, `/readyz`, `/livez`, `/metrics`, `kube-system` leader-election `leases`) are filtered at the policy level.
- **Live Cluster Enablement (Zero Cluster Recreation)**:
  - Enabled in-place on `kind-security-lab` via [`scripts/enable-audit-logging.sh`](../scripts/enable-audit-logging.sh), which backs up `/etc/kubernetes/manifests/kube-apiserver.yaml` to `/etc/kubernetes/kube-apiserver.yaml.pre-audit.bak` inside `security-lab-control-plane`, mounts the audit policy and `/var/log/kubernetes/audit`, configures JSON rotation (`--audit-log-maxage=2`, `--audit-log-maxbackup=3`, `--audit-log-maxsize=25`), and waits for `kube-apiserver` `/readyz` and all 3 nodes to return `Ready`.
  - Reversible at any time via `./scripts/enable-audit-logging.sh --rollback`.
  - Also baked into [`infrastructure/kind/cluster.yaml`](../infrastructure/kind/cluster.yaml) for future reproducible clusters.

## 3. Reliable Audit Tailer & Security Isolation

- Implemented in `collector/internal/audit/` (`types.go`, `normalizer.go`, `store.go`, `tailer.go`, `audit_test.go`).
- Deployed declaratively in [`deployments/collector/audit-collector.yaml`](../deployments/collector/audit-collector.yaml) using the same `kube-hardening/collector:v0.3.0` image with `ENABLE_AUDIT=true`, `ENABLE_HUBBLE=false`, `ENABLE_K8S=false`.
- **Hardened pod security**:
  - `automountServiceAccountToken: false` (zero Kubernetes API credentials).
  - `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`.
  - Mounts **only** `/var/log/kubernetes/audit` with `readOnly: true`.
  - `capabilities: {drop: [ALL], add: [DAC_READ_SEARCH]}` to read `kube-apiserver`'s `0600 root:root` rotated log file safely without write access.
- **Reliability & deduplication**:
  - Tracks file inode + byte offset in PostgreSQL `audit_checkpoints`, handling log truncation, `lumberjack` rotation, and collector restarts cleanly.
  - Sanitizes every raw event before persistence (strips any accidental `requestObject`/`responseObject`, `user.extra`, and query token parameters).
  - Separates raw stage records (`UNIQUE (cluster_id, audit_id, stage)` in `audit_events`) from deduplicated API operations (`UNIQUE (cluster_id, audit_id)` in `normalized_audit_events`), allowing `ResponseComplete` to supersede `ResponseStarted` without double-counting.
  - **Authorization vs HTTP status separation**: Parses `annotations["authorization.k8s.io/decision"]` independently from `responseStatus.code` (e.g., `allow` + HTTP `404` is normalized as `authorization_decision = "allowed"`, never misclassified as denied). Preserves subresources (e.g., `pods/log`, `pods/status`) distinctly from parent resources.

## 4. Bounded Retention Profile

Configured in `collector/internal/config/config.go` and enforced incrementally by `collector/internal/processor/engine.go` to fit the 2 GiB PostgreSQL PVC budget:

| Table | Retention Window | Purpose |
| --- | --- | --- |
| `audit_events` | `2h` | Sanitized raw Metadata audit JSON for recent Audit Log Explorer inspection |
| `normalized_audit_events` | `6h` | Deduplicated normalized API operations for exact querying and debugging |
| `aggregated_audit_permissions` | `7d` (`168h`) | 5-minute aggregated permission tuples powering AALs and RBAC drift |
