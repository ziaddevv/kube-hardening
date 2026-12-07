# Phase 3 PostgreSQL Storage & Schema Architecture

This document covers the PostgreSQL deployment, least-privilege security posture, embedded versioned SQL migrations, relational + JSONB schema, entity relationships, and configurable data retention implemented in Phase 3.

---

## 1. PostgreSQL Deployment (`deployments/postgres/`)

PostgreSQL runs as a single-instance `StatefulSet` in the `kube-hardening` namespace — intentionally simple without an operator or HA cluster for local development:

| Setting | Value | Rationale |
| --- | --- | --- |
| Image | `postgres:17.4-alpine` | Pinned stable PostgreSQL 17 with low memory footprint |
| Storage | `2Gi` PVC via `kind` `standard` (`rancher.io/local-path`, `RWO`) | Verified persistent across `pod/postgres-0` restarts |
| Data Directory | `/var/lib/postgresql/data/pgdata` | Subdirectory avoids `lost+found` `initdb` conflicts |
| Security Context | `runAsNonRoot: true`, UID/GID `70`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault` | Hardened non-root container execution |
| Application Write Role | `kube_hardening_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION`) | Dedicated least-privilege DB user owning `kube_hardening` database (used by Collector & migrations) |
| Read-Only API Role | `kube_hardening_ro` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION`) | Strictly `USAGE` + `SELECT`-only role (with `ALTER DEFAULT PRIVILEGES`) used exclusively by the Phase 4 REST API |
| Isolated AI Engine Role | `kube_hardening_ai` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION`) | Owns isolated schema `argus_ai` (`search_path = argus_ai`) with `REVOKE ALL` on `public` and all `public.*` tables; used exclusively by the Phase 6 Hardening Engine |
| Credentials | Kubernetes Secrets `kube-hardening/postgres-credentials` (write), `postgres-api-credentials` (read-only), and `postgres-ai-credentials` (isolated `argus_ai`) generated locally by `scripts/deploy-postgres.sh` | Zero passwords committed to Git |
| Network Exposure | Internal `ClusterIP` `postgres.kube-hardening.svc.cluster.local:5432` + `NetworkPolicy/postgres-allow-kube-hardening` | Restricts TCP `5432` ingress to pods in `kube-hardening`; local dev uses `kubectl port-forward` |
| Probes & Resources | `pg_isready` liveness & readiness probes; `100m/256Mi` requests, `500m/768Mi` limits | Bounded local cluster resource usage |

---

## 2. Database Entity Relationship Diagram

```mermaid
erDiagram
    network_events ||--o| normalized_flows : "normalizes to (UNIQUE network_event_id)"
    workloads ||--o{ normalized_flows : "src_workload_id"
    workloads ||--o{ normalized_flows : "dst_workload_id"
    workloads ||--o{ communication_edges : "src_workload_id"
    workloads ||--o{ communication_edges : "dst_workload_id"
    resources ||--o{ resource_history : "tracks changes by (cluster_id, uid)"
    resources ||--o{ pod_ip_history : "tracks pod IP intervals by (cluster_id, pod_uid)"

    network_events {
        bigserial id PK
        text cluster_id
        text event_uuid "UNIQUE partial index with cluster_id"
        text event_kind "flow | lost_events | node_status | stream_interruption"
        timestamptz observed_at
        timestamptz collected_at
        text node_name
        jsonb original_event
        jsonb stream_metadata
        timestamptz normalized_at "processing watermark"
    }

    resources {
        text cluster_id PK
        text uid PK
        text api_version
        text kind
        text namespace
        text name
        text resource_version "opaque Kubernetes RV"
        jsonb labels
        jsonb owner_references
        jsonb resource_json
        text pod_ip
        text node_name
        timestamptz first_seen_at
        timestamptz last_updated_at
        timestamptz deleted_at
    }

    resource_history {
        bigserial id PK
        text cluster_id
        text uid
        text event_type "SNAPSHOT | ADDED | MODIFIED | DELETED"
        text api_version
        text kind
        text namespace
        text name
        text resource_version
        jsonb resource_json
        timestamptz collected_at
    }

    pod_ip_history {
        bigserial id PK
        text cluster_id
        text pod_uid
        text namespace
        text pod_name
        text pod_ip
        timestamptz first_seen_at
        timestamptz last_seen_at
        timestamptz deleted_at
    }

    workloads {
        bigserial id PK
        text cluster_id
        text namespace
        text kind
        text name
        text controller_uid
        text workload_key
        jsonb labels
        timestamptz first_seen_at
        timestamptz last_seen_at
        timestamptz deleted_at
    }

    normalized_flows {
        bigserial id PK
        bigint network_event_id FK
        text cluster_id
        timestamptz observed_at
        text src_endpoint_key
        text dst_endpoint_key
        text src_endpoint_type
        text dst_endpoint_type
        text src_identity_status
        text dst_identity_status
        text protocol
        int src_port
        int dst_port
        text verdict
        text drop_reason
        text traffic_direction
        text reply_status "reply | non_reply | unknown"
        timestamptz aggregated_at "aggregation watermark"
    }

    communication_edges {
        bigserial id PK
        text cluster_id
        timestamptz window_start
        timestamptz window_end
        text src_endpoint_key
        text dst_endpoint_key
        text protocol
        int dst_port "-1 sentinel for portless protocols"
        timestamptz first_seen_at
        timestamptz last_seen_at
        bigint forwarded_observations
        bigint dropped_observations
        bigint other_verdict_observations
        jsonb drop_reasons
        jsonb dst_dns_names
    }

    collection_health {
        bigserial id PK
        text cluster_id
        text component
        text event_type
        text severity
        bigint count
        text message
        jsonb details
        timestamptz recorded_at
    }
```

---

## 3. Migrations (`collector/migrations/`)

- SQL migrations are embedded into the Go binary via `//go:embed *.sql` (`collector/migrations/embed.go`).
- `Store.Migrate(ctx)` tracks applied versions in `schema_migrations (version, name, applied_at)` and executes each pending migration inside a transaction.
- Re-running `Migrate` on collector restarts is completely idempotent.

---

## 4. Storage Modes, Backpressure, and Reliability Guarantees

Configured via `STORAGE_MODE` / `--storage-mode`:

- **`file`**: Existing rotating JSONL + atomic snapshot `FileSink` (`data/runtime/`) for offline development and debugging.
- **`postgres`**: `PostgresSink` backed by `pgx/v5` `pgxpool` with batched inserts, parameterized SQL, retries, and health tracking.
- **`both`**: `MultiSink` writing to both `FileSink` and `PostgresSink`.

### Differentiated Reliability Policy

| Stream | Mechanism | Delivery Guarantee |
| --- | --- | --- |
| **Network telemetry (`network_events`)** | Bounded async queue (`4096`), `pgx.Batch` inserts (`128` rows or `250ms`), exponential-backoff retries (`200ms -> 5s`), `ON CONFLICT (cluster_id, event_uuid) DO NOTHING` | Best-effort, idempotent by event UUID. Under prolonged DB outage or queue overflow, drops newest events, increments `DroppedNetworkEvents`, and records `sink_queue_dropped` in `collection_health` — strictly separated from Hubble `hubble_lost_events` and `hubble_stream_interruption`. |
| **Kubernetes resource inventory (`resources` & `resource_history`)** | Dedicated ordered worker queue (`2048`) with brief backpressure wait + retries | Stronger reliability than network telemetry. If any resource event is lost during a prolonged DB outage, `PostgresSink` flags `resyncNeeded`, invokes `Retriever.TriggerResync()` upon recovery to push a fresh complete `ResourceSnapshot`, and records `k8s_resync_triggered` in `collection_health`. |

---

## 5. Indexing Strategy

Indexes are targeted strictly to operational and query patterns (avoiding blanket GIN indexes on every JSONB column):

- `uq_network_events_cluster_uuid`: partial unique index enabling idempotent UUID deduplication.
- `idx_network_events_unnormalized`: partial index `(cluster_id, id) WHERE normalized_at IS NULL AND event_kind = 'flow'` for fast incremental normalization scans.
- `idx_resources_lookup`, `idx_resources_active_kind`, `idx_resources_pod_ip`: fast workload/Pod/Service/Policy lookups.
- `idx_pod_ip_history_lookup`: observation-time IP attribution across Pod restarts and IP reuse.
- `idx_normalized_flows_unaggregated` & `idx_normalized_flows_unresolved`: partial indexes for incremental aggregation and delayed identity reconciliation.
- `idx_normalized_flows_exact_window` & `idx_normalized_flows_exact_endpoints` (added in `002_phase4_api_indexes.sql`): partial indexes (`WHERE reply_status <> 'reply'`) accelerating exact short-window graph and edge-flow queries.
- `idx_collection_health_cluster_recorded` (added in `002_phase4_api_indexes.sql`): fast status/health counter lookups.
- `idx_comm_edges_src_workload`, `idx_comm_edges_dst_workload`, `idx_comm_edges_window`: fast workload Security Context and ANL queries.

---

## 6. Data Retention & Storage Capacity Monitoring (`internal/processor`)

Based on live traffic measurements (~50 flows/s in `security-lab`, producing ~440 MB/h in `network_events` and ~190 MB/h in `normalized_flows`), default retention windows are calibrated specifically for the local `2Gi` PVC so storage remains safely bounded while preserving 7-day aggregated communication history:

| Table | Default Retention (2 GiB PVC) | Env Variable / Flag | Safety Rule |
| --- | --- | --- | --- |
| `network_events` | `1 hour` (`1h`) | `RETENTION_RAW` / `--retention-raw` | Only deletes rows where `normalized_at IS NOT NULL` (or non-flow); aged unprocessed flows are skipped and logged as `retention_gap`. |
| `normalized_flows` | `2 hours` (`2h`) | `RETENTION_NORMALIZED` / `--retention-normalized` | Only deletes rows where `aggregated_at IS NOT NULL`; enables exact short-window API queries (`5m`, `15m`, `1h`). Aged unaggregated flows are logged as `retention_gap`. |
| `communication_edges` | `7 days` (`168h`) | `RETENTION_EDGES` / `--retention-edges` | Deletes 5-minute buckets with `window_end < cutoff` in bounded batches (`LIMIT 10000`, up to 3 passes per 5m retention cycle). |
| `resource_history` | `7 days` (`168h`) | `RETENTION_RESOURCE_HISTORY` / `--retention-resource-history` | Bounded batch deletes (`LIMIT 10000`). |
| `resources` | **Never pruned by retention** | — | Current cluster inventory is preserved independently of historical retention. |

Storage usage is continuously monitored via `pg_database_size(current_database())` against `DB_STORAGE_BUDGET_MB` (default `2048` MiB; `DB_STORAGE_WARN_PCT=70`, `DB_STORAGE_CRITICAL_PCT=85`) because `df` inside `kind` `local-path` volumes reports host disk space rather than the PVC quota. Threshold breaches are recorded in `collection_health` (`storage_warning`, `storage_critical`) and exposed via `GET /api/v1/status`. For longer raw retention (e.g., 7 days), provision a larger PVC and override `RETENTION_RAW`/`RETENTION_NORMALIZED`.

---

## 7. Phase 6 Isolated AI Schema (`argus_ai`)

To keep AI workflow state completely isolated from Phase 3 telemetry and inventory tables, `scripts/deploy-postgres.sh` provisions a dedicated non-superuser role `kube_hardening_ai` that owns schema `argus_ai` (`search_path = argus_ai`) and has **zero privileges** on `public` or any `public.*` table (verified live: `SELECT COUNT(*) FROM public.network_events` fails with `ERROR: permission denied`).

Migrations in `hardening-engine/migrations/001_ai_hardening_schema.sql` manage six tables inside `argus_ai`:

| Table (`argus_ai.*`) | Purpose |
| --- | --- |
| `ai_schema_migrations` | Version tracking for idempotent startup migrations. |
| `analysis_runs` | Lifecycle state (`queued`/`running`/`completed`/`insufficient_evidence`/`failed`/`interrupted`), progress stage, token counts, estimated USD cost, model & prompt version. |
| `recommendations` | Advisory-only structured findings, evidence references, deterministically compiled YAML/JSON manifests, unified diff, preliminary validation result, and human review status/notes. |
| `analysis_tool_calls` | Ordered audit trail of every read-only Argus API tool call (including denied unauthorized tools), sanitized arguments, evidence IDs, and duration. |
| `communication_baselines` | Explicitly captured runtime observation baselines (`relationships`, `config_versions`, `collection_coverage`) with honest caveat metadata. |
| `drift_events` | Deterministically detected new/changed relationships, verdict summaries, `misleading_flags`, and links to optional user-triggered investigation runs. |


---

## 6. Phase 7C Governance Schema (`argus_gov`)

Owned exclusively by non-superuser role `kube_hardening_gov` (Secret `postgres-gov-credentials`), with `SELECT`-only access on `public` and `argus_ai`, and `REVOKE ALL` on `argus_gov` from `kube_hardening_ai`. Embedded migrations live in `collector/migrations_gov/` (`001_governance_schema.sql`, `002_phase7c_rbac_governance.sql`).

| Table | Purpose |
| --- | --- |
| `argus_gov.policy_validations` | Persists 4-stage RBAC/Network validation reports, `manifest_bundle_hash`, `configuration_snapshot_id`, before/after effective permissions, overlapping/remaining excessive permissions, ordered change plans, and baseline SAR results. |
| `argus_gov.policy_approvals` | Binds human operator decisions (`approved` / `rejected` / `needs_investigation` / `invalidated`) to exact `manifest_bundle_hash` and `resource_versions_snapshot`. |
| `argus_gov.policy_changes` | Tracks deterministic change records across GitOps commits. |
| `argus_gov.enforcement_runs` | Records full GitOps enforcement traceability (`git_commit_sha`, `argocd_sync_status`, `baseline_authz_run_id`, `post_authz_run_id`, `app_test_summary`, `bundle_files`, status lifecycle including `interrupted`). |
| `argus_gov.rollback_runs` | Records non-destructive conflict-checked Git revert commits, Argo CD recovery sync status, and recovery SAR runs. |
| `argus_gov.rbac_authz_test_runs` & `rbac_authz_test_results` | Persists every live `SubjectAccessReview` batch and per-tuple classification (`TP`/`TN`/`FP`/`FN`/`inconclusive`) plus offline-vs-live `model_matches_live`. |
| `argus_gov.audit_events` | Append-only governance audit trail (including `auth_denied` events for missing/invalid `X-Argus-Operator-Token`). |
