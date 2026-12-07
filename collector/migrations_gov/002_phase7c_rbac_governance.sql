-- Phase 7C: Extend argus_gov schema to support dual-domain (Network + RBAC) validation,
-- human approval, GitOps enforcement, SubjectAccessReview verification, and rollback.

-- 1. Extend policy_validations for security_domain='rbac'
ALTER TABLE policy_validations
    ADD COLUMN IF NOT EXISTS security_domain               TEXT NOT NULL DEFAULT 'network' CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS principal_id                  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS manifest_bundle_hash          TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS affected_subjects             JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS permissions_before            JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS permissions_after             JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS newly_granted                 JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS removed_permissions           JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS remaining_excessive_perms     JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS required_permissions_at_risk  JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS ordered_change_plan           JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS authorization_baseline        JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS proposed_manifests_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS original_manifests_json       JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_policy_validations_domain
    ON policy_validations (security_domain, cluster_id, validated_at DESC);

-- 2. Extend policy_approvals for security_domain='rbac' and principal binding
ALTER TABLE policy_approvals
    ADD COLUMN IF NOT EXISTS security_domain               TEXT NOT NULL DEFAULT 'network' CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS principal_id                  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS manifest_bundle_hash          TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS resource_versions_snapshot    JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_policy_approvals_domain
    ON policy_approvals (security_domain, cluster_id, decided_at DESC);

-- 3. Extend policy_changes for multi-manifest RBAC bundles
ALTER TABLE policy_changes
    ADD COLUMN IF NOT EXISTS security_domain               TEXT NOT NULL DEFAULT 'network' CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS principal_id                  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS bundle_files_json             JSONB NOT NULL DEFAULT '[]'::jsonb;

-- 4. Extend enforcement_runs for RBAC GitOps + SubjectAccessReview + App verification
ALTER TABLE enforcement_runs
    ADD COLUMN IF NOT EXISTS security_domain               TEXT NOT NULL DEFAULT 'network' CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS principal_id                  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS manifest_bundle_hash          TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS previous_git_commit_sha       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS affected_resources            JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS ordered_change_plan           JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS baseline_authz_run_id         TEXT,
    ADD COLUMN IF NOT EXISTS post_authz_run_id             TEXT;

CREATE INDEX IF NOT EXISTS idx_enforcement_runs_domain
    ON enforcement_runs (security_domain, cluster_id, started_at DESC);

-- 5. Extend rollback_runs for multi-file RBAC restoration + post-rollback SAR recovery
ALTER TABLE rollback_runs
    ADD COLUMN IF NOT EXISTS security_domain               TEXT NOT NULL DEFAULT 'network' CHECK (security_domain IN ('network', 'rbac')),
    ADD COLUMN IF NOT EXISTS principal_id                  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS restored_resources            JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS recovery_authz_run_id         TEXT;

-- 6. Live Kubernetes SubjectAccessReview & RBAC Application Verification Runs
CREATE TABLE IF NOT EXISTS rbac_authz_test_runs (
    authz_run_id                TEXT PRIMARY KEY,
    cluster_id                  TEXT NOT NULL,
    namespace                   TEXT NOT NULL,
    principal_id                TEXT NOT NULL,
    principal_name              TEXT NOT NULL,
    enforcement_id              TEXT REFERENCES enforcement_runs(enforcement_id),
    rollback_id                 TEXT REFERENCES rollback_runs(rollback_id),
    phase                       TEXT NOT NULL DEFAULT 'manual', -- baseline | post_enforcement | post_rollback | manual
    status                      TEXT NOT NULL, -- running | passed | failed | inconclusive | error
    total_checks                INT NOT NULL DEFAULT 0,
    allowed_count               INT NOT NULL DEFAULT 0,
    denied_count                INT NOT NULL DEFAULT 0,
    inconclusive_count          INT NOT NULL DEFAULT 0,
    model_mismatch_count        INT NOT NULL DEFAULT 0,
    metrics                     JSONB NOT NULL DEFAULT '{}'::jsonb,
    app_verification            JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at                TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_rbac_authz_runs_ns
    ON rbac_authz_test_runs (cluster_id, namespace, started_at DESC);

CREATE TABLE IF NOT EXISTS rbac_authz_test_results (
    id                          BIGSERIAL PRIMARY KEY,
    authz_run_id                TEXT NOT NULL REFERENCES rbac_authz_test_runs(authz_run_id) ON DELETE CASCADE,
    api_group                   TEXT NOT NULL DEFAULT '',
    resource                    TEXT NOT NULL DEFAULT '',
    subresource                 TEXT NOT NULL DEFAULT '',
    verb                        TEXT NOT NULL DEFAULT '',
    target_namespace            TEXT NOT NULL DEFAULT '',
    resource_name               TEXT NOT NULL DEFAULT '',
    non_resource_url            TEXT NOT NULL DEFAULT '',
    modeled_allowed             BOOLEAN,
    expected_allowed            BOOLEAN,
    sar_allowed                 BOOLEAN NOT NULL DEFAULT FALSE,
    sar_denied                  BOOLEAN NOT NULL DEFAULT FALSE,
    sar_reason                  TEXT NOT NULL DEFAULT '',
    evaluation_error            TEXT NOT NULL DEFAULT '',
    classification              TEXT NOT NULL DEFAULT '', -- TP | FP | TN | FN | INCONCLUSIVE | ERROR
    model_matches_live          BOOLEAN NOT NULL DEFAULT TRUE,
    latency_ms                  INT NOT NULL DEFAULT 0,
    executed_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rbac_authz_results_run
    ON rbac_authz_test_results (authz_run_id);
