-- Phase 7B: Kubernetes Audit Log & RBAC Observability Schema
-- Reuses public.resources and public.resource_history for Role, RoleBinding,
-- ClusterRole, ClusterRoleBinding, ServiceAccount, and Workload manifests.

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    cluster_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    username TEXT NOT NULL DEFAULT '',
    original_event JSONB NOT NULL,
    normalized_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_events_cluster_audit_stage
    ON audit_events (cluster_id, audit_id, stage);

CREATE INDEX IF NOT EXISTS idx_audit_events_unnormalized
    ON audit_events (cluster_id, id)
    WHERE normalized_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_events_observed
    ON audit_events (cluster_id, observed_at DESC);

-- One deduplicated logical API operation per (cluster_id, audit_id).
-- When ResponseComplete arrives after ResponseStarted for the same audit_id,
-- the row is updated in place so multiple lifecycle stages are never double-counted.
CREATE TABLE IF NOT EXISTS normalized_audit_events (
    id BIGSERIAL PRIMARY KEY,
    audit_event_id BIGINT NOT NULL REFERENCES audit_events(id) ON DELETE CASCADE,
    cluster_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    principal_name TEXT NOT NULL,
    impersonated_user TEXT NOT NULL DEFAULT '',
    service_account_namespace TEXT NOT NULL DEFAULT '',
    service_account_name TEXT NOT NULL DEFAULT '',
    is_non_resource BOOLEAN NOT NULL DEFAULT FALSE,
    non_resource_url TEXT NOT NULL DEFAULT '',
    api_group TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL DEFAULT '',
    subresource TEXT NOT NULL DEFAULT '',
    resource_name TEXT NOT NULL DEFAULT '',
    verb TEXT NOT NULL DEFAULT '',
    target_namespace TEXT NOT NULL DEFAULT '',
    authorization_decision TEXT NOT NULL,
    authorization_reason TEXT NOT NULL DEFAULT '',
    response_code INTEGER NOT NULL DEFAULT 0,
    observed_at TIMESTAMPTZ NOT NULL,
    aggregated_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_normalized_audit_cluster_audit_id
    ON normalized_audit_events (cluster_id, audit_id);

CREATE INDEX IF NOT EXISTS idx_normalized_audit_unaggregated
    ON normalized_audit_events (cluster_id, id)
    WHERE aggregated_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_normalized_audit_sa_observed
    ON normalized_audit_events (cluster_id, service_account_namespace, service_account_name, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_audit_observed
    ON normalized_audit_events (cluster_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_audit_decision
    ON normalized_audit_events (cluster_id, authorization_decision, observed_at DESC);

-- Persistent restart-safe audit tailer checkpoints (survives pod recreation).
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    cluster_id TEXT NOT NULL,
    source_path TEXT NOT NULL,
    inode BIGINT NOT NULL DEFAULT 0,
    byte_offset BIGINT NOT NULL DEFAULT 0,
    last_observed_at TIMESTAMPTZ NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (cluster_id, source_path)
);

-- ServiceAccount <-> Workload identity mapping resolved from Pod specs and workload ownership.
-- Preserves multiple workloads sharing the same ServiceAccount without collapsing ambiguity.
CREATE TABLE IF NOT EXISTS service_account_workloads (
    id BIGSERIAL PRIMARY KEY,
    cluster_id TEXT NOT NULL,
    service_account_uid TEXT NOT NULL DEFAULT '',
    service_account_namespace TEXT NOT NULL,
    service_account_name TEXT NOT NULL,
    workload_id BIGINT NOT NULL REFERENCES workloads(id) ON DELETE CASCADE,
    workload_kind TEXT NOT NULL,
    workload_name TEXT NOT NULL,
    is_default_sa BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sa_workloads_mapping
    ON service_account_workloads (cluster_id, service_account_namespace, service_account_name, workload_id);

CREATE INDEX IF NOT EXISTS idx_sa_workloads_workload
    ON service_account_workloads (cluster_id, workload_id);

-- Time-windowed (5-minute) aggregated runtime API permission usage.
-- Uniqueness includes the full permission tuple so unrelated fields are never cross-merged.
CREATE TABLE IF NOT EXISTS aggregated_audit_permissions (
    id BIGSERIAL PRIMARY KEY,
    cluster_id TEXT NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    principal_id TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    service_account_namespace TEXT NOT NULL DEFAULT '',
    service_account_name TEXT NOT NULL DEFAULT '',
    is_non_resource BOOLEAN NOT NULL DEFAULT FALSE,
    non_resource_url TEXT NOT NULL DEFAULT '',
    api_group TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL DEFAULT '',
    subresource TEXT NOT NULL DEFAULT '',
    resource_name TEXT NOT NULL DEFAULT '',
    verb TEXT NOT NULL DEFAULT '',
    target_namespace TEXT NOT NULL DEFAULT '',
    authorized_count BIGINT NOT NULL DEFAULT 0,
    denied_count BIGINT NOT NULL DEFAULT 0,
    auth_failed_count BIGINT NOT NULL DEFAULT 0,
    api_error_count BIGINT NOT NULL DEFAULT 0,
    unknown_count BIGINT NOT NULL DEFAULT 0,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agg_audit_perm_tuple
    ON aggregated_audit_permissions (
        cluster_id,
        window_start,
        principal_id,
        is_non_resource,
        non_resource_url,
        api_group,
        resource,
        subresource,
        resource_name,
        verb,
        target_namespace
    );

CREATE INDEX IF NOT EXISTS idx_agg_audit_perm_sa_window
    ON aggregated_audit_permissions (cluster_id, service_account_namespace, service_account_name, window_end DESC);

CREATE INDEX IF NOT EXISTS idx_agg_audit_perm_window
    ON aggregated_audit_permissions (cluster_id, window_end DESC);
