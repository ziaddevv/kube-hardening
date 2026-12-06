-- Phase 4 Migration: Query indexes for exact time-window aggregation and REST API lookups.

-- Speed up exact time-window graph and edge queries over non-reply normalized observations.
CREATE INDEX IF NOT EXISTS idx_normalized_flows_exact_window
    ON normalized_flows (cluster_id, observed_at DESC)
    WHERE reply_status <> 'reply';

-- Speed up namespace-scoped exact time-window queries for graph and workload APIs.
CREATE INDEX IF NOT EXISTS idx_normalized_flows_src_ns_obs
    ON normalized_flows (cluster_id, src_namespace, observed_at DESC)
    WHERE reply_status <> 'reply';

CREATE INDEX IF NOT EXISTS idx_normalized_flows_dst_ns_obs
    ON normalized_flows (cluster_id, dst_namespace, observed_at DESC)
    WHERE reply_status <> 'reply';

-- Speed up collection_health filtering by event_type and recency for /api/v1/status.
CREATE INDEX IF NOT EXISTS idx_collection_health_type_time
    ON collection_health (cluster_id, event_type, recorded_at DESC);
