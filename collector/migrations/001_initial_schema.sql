-- Phase 3 Initial Schema for Agentic Kubernetes Security Hardening Platform
-- Stores original sanitized Hubble observations, Kubernetes resource inventory
-- and history, historical Pod IP attributions, logical workloads, normalized
-- network flows, time-windowed communication edges, and collection health.

CREATE TABLE IF NOT EXISTS network_events (
    id              BIGSERIAL PRIMARY KEY,
    cluster_id      TEXT        NOT NULL,
    event_uuid      TEXT,
    event_kind      TEXT        NOT NULL,
    observed_at     TIMESTAMPTZ,
    collected_at    TIMESTAMPTZ NOT NULL,
    node_name       TEXT        NOT NULL DEFAULT '',
    original_event  JSONB,
    stream_metadata JSONB,
    normalized_at   TIMESTAMPTZ
);

-- Prevent duplicate ingestion when Hubble supplies a reliable event UUID,
-- while allowing stream notifications or events without UUIDs.
CREATE UNIQUE INDEX IF NOT EXISTS uq_network_events_cluster_uuid
    ON network_events (cluster_id, event_uuid)
    WHERE event_uuid IS NOT NULL AND event_uuid <> '';

CREATE INDEX IF NOT EXISTS idx_network_events_cluster_collected
    ON network_events (cluster_id, collected_at DESC);

CREATE INDEX IF NOT EXISTS idx_network_events_cluster_observed
    ON network_events (cluster_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_network_events_unnormalized
    ON network_events (cluster_id, id)
    WHERE normalized_at IS NULL AND event_kind = 'flow';

-- Current Kubernetes & Cilium resource inventory keyed by (cluster_id, uid).
-- Recreated resources with the same name receive a new Kubernetes UID and
-- therefore remain distinct from deleted predecessors.
CREATE TABLE IF NOT EXISTS resources (
    cluster_id       TEXT        NOT NULL,
    uid              TEXT        NOT NULL,
    api_version      TEXT        NOT NULL,
    kind             TEXT        NOT NULL,
    namespace        TEXT        NOT NULL DEFAULT '',
    name             TEXT        NOT NULL,
    resource_version TEXT        NOT NULL,
    labels           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    owner_references JSONB       NOT NULL DEFAULT '[]'::jsonb,
    resource_json    JSONB       NOT NULL,
    pod_ip           TEXT        NOT NULL DEFAULT '',
    node_name        TEXT        NOT NULL DEFAULT '',
    first_seen_at    TIMESTAMPTZ NOT NULL,
    last_updated_at  TIMESTAMPTZ NOT NULL,
    deleted_at       TIMESTAMPTZ,
    PRIMARY KEY (cluster_id, uid)
);

CREATE INDEX IF NOT EXISTS idx_resources_lookup
    ON resources (cluster_id, kind, namespace, name);

CREATE INDEX IF NOT EXISTS idx_resources_active_kind
    ON resources (cluster_id, kind)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_resources_pod_ip
    ON resources (cluster_id, pod_ip)
    WHERE pod_ip <> '';

-- Resource configuration change history (opaque resource_version preserved as TEXT).
CREATE TABLE IF NOT EXISTS resource_history (
    id               BIGSERIAL PRIMARY KEY,
    cluster_id       TEXT        NOT NULL,
    uid              TEXT        NOT NULL,
    event_type       TEXT        NOT NULL,
    api_version      TEXT        NOT NULL,
    kind             TEXT        NOT NULL,
    namespace        TEXT        NOT NULL DEFAULT '',
    name             TEXT        NOT NULL,
    resource_version TEXT        NOT NULL,
    resource_json    JSONB       NOT NULL,
    collected_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_resource_history_uid_time
    ON resource_history (cluster_id, uid, collected_at DESC);

CREATE INDEX IF NOT EXISTS idx_resource_history_lookup
    ON resource_history (cluster_id, kind, namespace, name, collected_at DESC);

CREATE INDEX IF NOT EXISTS idx_resource_history_collected
    ON resource_history (collected_at);

-- Historical Pod IP intervals supporting observation-time attribution across Pod restarts and IP reuse.
CREATE TABLE IF NOT EXISTS pod_ip_history (
    id            BIGSERIAL PRIMARY KEY,
    cluster_id    TEXT        NOT NULL,
    pod_uid       TEXT        NOT NULL,
    namespace     TEXT        NOT NULL,
    pod_name      TEXT        NOT NULL,
    pod_ip        TEXT        NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at  TIMESTAMPTZ NOT NULL,
    deleted_at    TIMESTAMPTZ,
    UNIQUE (cluster_id, pod_uid, pod_ip)
);

CREATE INDEX IF NOT EXISTS idx_pod_ip_history_lookup
    ON pod_ip_history (cluster_id, pod_ip, first_seen_at, last_seen_at);

-- Stable logical Kubernetes workloads (Deployments, StatefulSets, DaemonSets, CronJobs, Jobs, standalone Pods).
CREATE TABLE IF NOT EXISTS workloads (
    id             BIGSERIAL PRIMARY KEY,
    cluster_id     TEXT        NOT NULL,
    namespace      TEXT        NOT NULL,
    kind           TEXT        NOT NULL,
    name           TEXT        NOT NULL,
    controller_uid TEXT        NOT NULL DEFAULT '',
    workload_key   TEXT        NOT NULL,
    labels         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at  TIMESTAMPTZ NOT NULL,
    last_seen_at   TIMESTAMPTZ NOT NULL,
    deleted_at     TIMESTAMPTZ,
    UNIQUE (cluster_id, namespace, kind, name, controller_uid)
);

CREATE INDEX IF NOT EXISTS idx_workloads_ns_name
    ON workloads (cluster_id, namespace, name);

CREATE INDEX IF NOT EXISTS idx_workloads_key
    ON workloads (cluster_id, workload_key);

-- Normalized and identity-resolved network observations.
-- UNIQUE (network_event_id) guarantees idempotent, restart-safe normalization.
CREATE TABLE IF NOT EXISTS normalized_flows (
    id                  BIGSERIAL PRIMARY KEY,
    network_event_id    BIGINT      NOT NULL UNIQUE REFERENCES network_events(id) ON DELETE CASCADE,
    cluster_id          TEXT        NOT NULL,
    observed_at         TIMESTAMPTZ NOT NULL,
    collected_at        TIMESTAMPTZ NOT NULL,
    src_ip              TEXT        NOT NULL DEFAULT '',
    dst_ip              TEXT        NOT NULL DEFAULT '',
    ip_version          TEXT        NOT NULL DEFAULT 'UNKNOWN',
    src_endpoint_type   TEXT        NOT NULL,
    dst_endpoint_type   TEXT        NOT NULL,
    src_namespace       TEXT        NOT NULL DEFAULT '',
    dst_namespace       TEXT        NOT NULL DEFAULT '',
    src_pod_name        TEXT        NOT NULL DEFAULT '',
    dst_pod_name        TEXT        NOT NULL DEFAULT '',
    src_pod_uid         TEXT        NOT NULL DEFAULT '',
    dst_pod_uid         TEXT        NOT NULL DEFAULT '',
    src_workload_id     BIGINT      REFERENCES workloads(id) ON DELETE SET NULL,
    dst_workload_id     BIGINT      REFERENCES workloads(id) ON DELETE SET NULL,
    src_workload_kind   TEXT        NOT NULL DEFAULT '',
    src_workload_name   TEXT        NOT NULL DEFAULT '',
    dst_workload_kind   TEXT        NOT NULL DEFAULT '',
    dst_workload_name   TEXT        NOT NULL DEFAULT '',
    src_endpoint_key    TEXT        NOT NULL,
    dst_endpoint_key    TEXT        NOT NULL,
    src_identity_status TEXT        NOT NULL,
    dst_identity_status TEXT        NOT NULL,
    src_cilium_identity BIGINT,
    dst_cilium_identity BIGINT,
    src_dns_names       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    dst_dns_names       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    protocol            TEXT        NOT NULL,
    src_port            INTEGER,
    dst_port            INTEGER,
    tcp_flags           JSONB,
    verdict             TEXT        NOT NULL,
    drop_reason         TEXT        NOT NULL DEFAULT '',
    traffic_direction   TEXT        NOT NULL,
    observation_point   TEXT        NOT NULL DEFAULT '',
    reply_status        TEXT        NOT NULL,
    aggregated_at       TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_normalized_flows_observed
    ON normalized_flows (cluster_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_flows_src
    ON normalized_flows (cluster_id, src_endpoint_key, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_flows_dst
    ON normalized_flows (cluster_id, dst_endpoint_key, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_flows_unaggregated
    ON normalized_flows (cluster_id, id)
    WHERE aggregated_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_normalized_flows_unresolved
    ON normalized_flows (cluster_id, observed_at DESC)
    WHERE src_identity_status = 'unresolved' OR dst_identity_status = 'unresolved';

-- Time-windowed (1-hour UTC bucket) aggregated communication relationships.
-- dst_port uses -1 for protocols without transport ports (e.g. ICMP) so the
-- composite UNIQUE key remains deterministic across PostgreSQL versions.
CREATE TABLE IF NOT EXISTS communication_edges (
    id                         BIGSERIAL PRIMARY KEY,
    cluster_id                 TEXT        NOT NULL,
    window_start               TIMESTAMPTZ NOT NULL,
    window_end                 TIMESTAMPTZ NOT NULL,
    src_endpoint_key           TEXT        NOT NULL,
    dst_endpoint_key           TEXT        NOT NULL,
    src_endpoint_type          TEXT        NOT NULL,
    dst_endpoint_type          TEXT        NOT NULL,
    src_namespace              TEXT        NOT NULL DEFAULT '',
    dst_namespace              TEXT        NOT NULL DEFAULT '',
    src_workload_kind          TEXT        NOT NULL DEFAULT '',
    src_workload_name          TEXT        NOT NULL DEFAULT '',
    dst_workload_kind          TEXT        NOT NULL DEFAULT '',
    dst_workload_name          TEXT        NOT NULL DEFAULT '',
    src_workload_id            BIGINT      REFERENCES workloads(id) ON DELETE SET NULL,
    dst_workload_id            BIGINT      REFERENCES workloads(id) ON DELETE SET NULL,
    protocol                   TEXT        NOT NULL,
    dst_port                   INTEGER     NOT NULL DEFAULT -1,
    first_seen_at              TIMESTAMPTZ NOT NULL,
    last_seen_at               TIMESTAMPTZ NOT NULL,
    forwarded_observations     BIGINT      NOT NULL DEFAULT 0,
    dropped_observations       BIGINT      NOT NULL DEFAULT 0,
    other_verdict_observations BIGINT      NOT NULL DEFAULT 0,
    drop_reasons               JSONB       NOT NULL DEFAULT '{}'::jsonb,
    dst_dns_names              JSONB       NOT NULL DEFAULT '[]'::jsonb,
    UNIQUE (cluster_id, window_start, src_endpoint_key, dst_endpoint_key, protocol, dst_port)
);

CREATE INDEX IF NOT EXISTS idx_comm_edges_window
    ON communication_edges (cluster_id, window_start DESC);

CREATE INDEX IF NOT EXISTS idx_comm_edges_src_workload
    ON communication_edges (cluster_id, src_namespace, src_workload_name, window_start DESC);

CREATE INDEX IF NOT EXISTS idx_comm_edges_dst_workload
    ON communication_edges (cluster_id, dst_namespace, dst_workload_name, window_start DESC);

-- Collection, ingestion, synchronization, and retention observability log.
CREATE TABLE IF NOT EXISTS collection_health (
    id          BIGSERIAL PRIMARY KEY,
    cluster_id  TEXT        NOT NULL,
    component   TEXT        NOT NULL,
    event_type  TEXT        NOT NULL,
    severity    TEXT        NOT NULL,
    count       BIGINT      NOT NULL DEFAULT 1,
    message     TEXT        NOT NULL,
    details     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_collection_health_cluster_time
    ON collection_health (cluster_id, recorded_at DESC);
