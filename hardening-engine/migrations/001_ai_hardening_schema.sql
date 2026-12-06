-- Phase 6: Argus Hardening Engine isolated schema (argus_ai)
-- Owned exclusively by kube_hardening_ai; collector (public.*) and Go API (kube_hardening_ro) remain strictly isolated.

CREATE TABLE IF NOT EXISTS ai_schema_migrations (
    version TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    analysis_id TEXT PRIMARY KEY,
    workflow TEXT NOT NULL CHECK (workflow IN ('policy_creation', 'policy_refinement', 'drift_investigation')),
    cluster_id TEXT NOT NULL,
    workload_id TEXT NOT NULL,
    workload_namespace TEXT NOT NULL DEFAULT '',
    workload_name TEXT NOT NULL DEFAULT '',
    observation_window JSONB NOT NULL,
    target_policy_id TEXT,
    drift_event_id TEXT,
    model_provider TEXT NOT NULL,
    model_name TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'insufficient_evidence', 'failed', 'cancelled', 'interrupted')),
    progress_stage TEXT NOT NULL DEFAULT 'queued',
    progress_detail TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    tool_call_count INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_analysis_runs_cluster_created
    ON analysis_runs (cluster_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analysis_runs_workload
    ON analysis_runs (cluster_id, workload_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analysis_runs_status
    ON analysis_runs (status);

CREATE TABLE IF NOT EXISTS recommendations (
    recommendation_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL UNIQUE REFERENCES analysis_runs (analysis_id) ON DELETE CASCADE,
    workflow TEXT NOT NULL CHECK (workflow IN ('policy_creation', 'policy_refinement', 'drift_investigation')),
    cluster_id TEXT NOT NULL,
    workload_id TEXT NOT NULL,
    workload_namespace TEXT NOT NULL DEFAULT '',
    workload_name TEXT NOT NULL DEFAULT '',
    observation_window JSONB NOT NULL,
    analysis_status TEXT NOT NULL CHECK (analysis_status IN ('recommendation_generated', 'no_changes_recommended', 'insufficient_evidence', 'analysis_failed', 'validation_failed')),
    summary TEXT NOT NULL,
    findings JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    proposed_ingress_rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    proposed_egress_rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    original_policy JSONB,
    proposed_policy JSONB,
    original_policy_yaml TEXT,
    proposed_policy_yaml TEXT,
    policy_diff TEXT,
    potential_impact JSONB NOT NULL DEFAULT '[]'::jsonb,
    uncertainties JSONB NOT NULL DEFAULT '[]'::jsonb,
    additional_information_required JSONB NOT NULL DEFAULT '[]'::jsonb,
    validation_result JSONB NOT NULL DEFAULT '{}'::jsonb,
    review_status TEXT NOT NULL DEFAULT 'pending_review' CHECK (review_status IN ('pending_review', 'reviewed', 'accepted_for_future_enforcement', 'rejected', 'requires_additional_investigation')),
    review_note TEXT NOT NULL DEFAULT '',
    reviewed_at TIMESTAMPTZ,
    model_provider TEXT NOT NULL,
    model_name TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_recommendations_cluster_created
    ON recommendations (cluster_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_recommendations_workload
    ON recommendations (cluster_id, workload_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_recommendations_review_status
    ON recommendations (review_status);

CREATE TABLE IF NOT EXISTS analysis_tool_calls (
    id BIGSERIAL PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analysis_runs (analysis_id) ON DELETE CASCADE,
    sequence_no INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    sanitized_args JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL CHECK (status IN ('ok', 'error', 'denied')),
    evidence_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    result_summary TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_analysis_tool_calls_analysis
    ON analysis_tool_calls (analysis_id, sequence_no ASC);

CREATE TABLE IF NOT EXISTS communication_baselines (
    baseline_id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('workload', 'namespace')),
    namespace TEXT NOT NULL,
    workload_id TEXT,
    workload_name TEXT,
    observation_start TIMESTAMPTZ NOT NULL,
    observation_end TIMESTAMPTZ NOT NULL,
    window_resolution TEXT NOT NULL DEFAULT 'unknown',
    relationships JSONB NOT NULL DEFAULT '[]'::jsonb,
    config_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    collection_coverage JSONB NOT NULL DEFAULT '{}'::jsonb,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_comm_baselines_scope
    ON communication_baselines (cluster_id, namespace, created_at DESC);

CREATE TABLE IF NOT EXISTS drift_events (
    drift_event_id TEXT PRIMARY KEY,
    baseline_id TEXT NOT NULL REFERENCES communication_baselines (baseline_id) ON DELETE CASCADE,
    cluster_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    workload_id TEXT,
    workload_name TEXT,
    comparison_start TIMESTAMPTZ NOT NULL,
    comparison_end TIMESTAMPTZ NOT NULL,
    drift_type TEXT NOT NULL CHECK (drift_type IN (
        'new_internal_communication',
        'new_external_communication',
        'new_destination_port',
        'new_dropped_communication',
        'changed_verdict',
        'post_config_change_communication'
    )),
    src_endpoint_key TEXT NOT NULL,
    dst_endpoint_key TEXT NOT NULL,
    protocol TEXT NOT NULL,
    destination_port INTEGER,
    verdict_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    baseline_observation JSONB,
    current_observation JSONB NOT NULL DEFAULT '{}'::jsonb,
    misleading_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
    investigation_status TEXT NOT NULL DEFAULT 'uninvestigated' CHECK (investigation_status IN (
        'uninvestigated',
        'investigating',
        'recommendation_available',
        'insufficient_evidence',
        'dismissed'
    )),
    latest_analysis_id TEXT REFERENCES analysis_runs (analysis_id) ON DELETE SET NULL,
    latest_recommendation_id TEXT REFERENCES recommendations (recommendation_id) ON DELETE SET NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_drift_events_baseline
    ON drift_events (baseline_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_drift_events_cluster_ns
    ON drift_events (cluster_id, namespace, detected_at DESC);
