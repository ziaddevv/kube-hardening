-- Phase 7B: Multi-domain (Network + RBAC) AI hardening schema extensions in argus_ai
-- Strictly isolated from public.* (owned exclusively by kube_hardening_ai).

-- 1. Extend analysis_runs for RBAC workflows & ServiceAccount targeting
ALTER TABLE analysis_runs
    DROP CONSTRAINT IF EXISTS analysis_runs_workflow_check;

ALTER TABLE analysis_runs
    ADD CONSTRAINT analysis_runs_workflow_check CHECK (
        workflow IN (
            'policy_creation',
            'policy_refinement',
            'drift_investigation',
            'role_creation',
            'role_refinement',
            'rbac_drift_investigation'
        )
    );

ALTER TABLE analysis_runs
    ADD COLUMN IF NOT EXISTS security_domain TEXT NOT NULL DEFAULT 'network'
        CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS service_account_id TEXT,
    ADD COLUMN IF NOT EXISTS service_account_namespace TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS service_account_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS target_role_id TEXT,
    ADD COLUMN IF NOT EXISTS rbac_drift_event_id TEXT;

CREATE INDEX IF NOT EXISTS idx_analysis_runs_domain_created
    ON analysis_runs (security_domain, cluster_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analysis_runs_sa
    ON analysis_runs (cluster_id, service_account_id, created_at DESC)
    WHERE service_account_id IS NOT NULL;

-- 2. Extend recommendations for RBAC recommendations (backward-compatible with NetworkPolicy records)
ALTER TABLE recommendations
    DROP CONSTRAINT IF EXISTS recommendations_workflow_check;

ALTER TABLE recommendations
    ADD CONSTRAINT recommendations_workflow_check CHECK (
        workflow IN (
            'policy_creation',
            'policy_refinement',
            'drift_investigation',
            'role_creation',
            'role_refinement',
            'rbac_drift_investigation'
        )
    );

ALTER TABLE recommendations
    ADD COLUMN IF NOT EXISTS security_domain TEXT NOT NULL DEFAULT 'network'
        CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS service_account_id TEXT,
    ADD COLUMN IF NOT EXISTS service_account_namespace TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS service_account_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS current_permissions JSONB,
    ADD COLUMN IF NOT EXISTS observed_operations JSONB,
    ADD COLUMN IF NOT EXISTS proposed_permissions JSONB,
    ADD COLUMN IF NOT EXISTS original_manifests JSONB,
    ADD COLUMN IF NOT EXISTS proposed_manifests JSONB,
    ADD COLUMN IF NOT EXISTS permission_diff JSONB,
    ADD COLUMN IF NOT EXISTS affected_subjects JSONB;

CREATE INDEX IF NOT EXISTS idx_recommendations_domain_created
    ON recommendations (security_domain, cluster_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_recommendations_sa
    ON recommendations (cluster_id, service_account_id, created_at DESC)
    WHERE service_account_id IS NOT NULL;

-- 3. Explicit RBAC permission & configuration baselines
CREATE TABLE IF NOT EXISTS rbac_baselines (
    baseline_id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('service_account', 'namespace')),
    namespace TEXT NOT NULL,
    service_account_id TEXT,
    service_account_name TEXT,
    observation_start TIMESTAMPTZ NOT NULL,
    observation_end TIMESTAMPTZ NOT NULL,
    observed_operations JSONB NOT NULL DEFAULT '[]'::jsonb,
    granted_permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    role_binding_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    audit_coverage JSONB NOT NULL DEFAULT '{}'::jsonb,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rbac_baselines_scope
    ON rbac_baselines (cluster_id, namespace, created_at DESC);

-- 4. Deterministically detected RBAC drift events (runtime usage drift + RBAC config drift)
CREATE TABLE IF NOT EXISTS rbac_drift_events (
    drift_event_id TEXT PRIMARY KEY,
    baseline_id TEXT NOT NULL REFERENCES rbac_baselines (baseline_id) ON DELETE CASCADE,
    cluster_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    service_account_id TEXT NOT NULL,
    service_account_name TEXT NOT NULL DEFAULT '',
    comparison_start TIMESTAMPTZ NOT NULL,
    comparison_end TIMESTAMPTZ NOT NULL,
    drift_category TEXT NOT NULL CHECK (drift_category IN ('runtime_permission_usage', 'rbac_configuration')),
    drift_type TEXT NOT NULL CHECK (drift_type IN (
        'new_api_operation',
        'new_denied_request',
        'new_subresource_access',
        'new_cross_namespace_access',
        'new_resource_access',
        'new_role_binding',
        'role_rules_expanded',
        'role_rules_changed',
        'new_wildcard_permission',
        'new_sensitive_resource_access',
        'new_cluster_role_binding',
        'service_account_reassigned'
    )),
    api_group TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL DEFAULT '',
    subresource TEXT NOT NULL DEFAULT '',
    verb TEXT NOT NULL DEFAULT '',
    target_namespace TEXT NOT NULL DEFAULT '',
    authorization_decision TEXT NOT NULL DEFAULT '',
    baseline_state JSONB,
    current_state JSONB NOT NULL DEFAULT '{}'::jsonb,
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

CREATE INDEX IF NOT EXISTS idx_rbac_drift_events_baseline
    ON rbac_drift_events (baseline_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_rbac_drift_events_cluster_ns
    ON rbac_drift_events (cluster_id, namespace, detected_at DESC);
