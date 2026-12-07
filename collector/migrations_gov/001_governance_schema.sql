-- Phase 7 Governance Schema (argus_gov)
-- Owned exclusively by non-superuser role kube_hardening_gov.
-- AI service role kube_hardening_ai has zero privileges on argus_gov.*.

CREATE TABLE IF NOT EXISTS gov_schema_migrations (
    version     TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. Deterministic Policy Validations & Effective Connectivity Analysis
CREATE TABLE IF NOT EXISTS policy_validations (
    validation_id                   TEXT PRIMARY KEY,
    recommendation_id               TEXT NOT NULL,
    cluster_id                      TEXT NOT NULL,
    target_workload_id              TEXT NOT NULL,
    target_namespace                TEXT NOT NULL,
    target_workload_name            TEXT NOT NULL DEFAULT '',
    policy_kind                     TEXT NOT NULL DEFAULT 'NetworkPolicy',
    policy_name                     TEXT NOT NULL DEFAULT '',
    policy_manifest_hash            TEXT NOT NULL,
    configuration_snapshot_id       TEXT NOT NULL,
    validated_at                    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    validation_status               TEXT NOT NULL, -- valid | valid_with_warnings | invalid | incomplete_analysis | unsupported_policy_semantics | stale_recommendation
    schema_validation               JSONB NOT NULL DEFAULT '{}'::jsonb,
    resource_validation             JSONB NOT NULL DEFAULT '{}'::jsonb,
    security_validation             JSONB NOT NULL DEFAULT '{}'::jsonb,
    server_side_validation          JSONB NOT NULL DEFAULT '{}'::jsonb,
    semantic_analysis               JSONB NOT NULL DEFAULT '{}'::jsonb,
    connectivity_before             JSONB NOT NULL DEFAULT '[]'::jsonb,
    connectivity_after              JSONB NOT NULL DEFAULT '[]'::jsonb,
    newly_allowed                   JSONB NOT NULL DEFAULT '[]'::jsonb,
    newly_denied                    JSONB NOT NULL DEFAULT '[]'::jsonb,
    required_dependencies_at_risk   JSONB NOT NULL DEFAULT '[]'::jsonb,
    observed_dependencies_at_risk   JSONB NOT NULL DEFAULT '[]'::jsonb,
    unsupported_semantics           JSONB NOT NULL DEFAULT '[]'::jsonb,
    warnings                        JSONB NOT NULL DEFAULT '[]'::jsonb,
    blocking_errors                 JSONB NOT NULL DEFAULT '[]'::jsonb,
    evaluated_universe              JSONB NOT NULL DEFAULT '{}'::jsonb,
    proposed_policy_yaml            TEXT NOT NULL DEFAULT '',
    original_policy_yaml            TEXT NOT NULL DEFAULT '',
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_policy_validations_rec ON policy_validations (recommendation_id, validated_at DESC);
CREATE INDEX IF NOT EXISTS idx_policy_validations_cluster_ns ON policy_validations (cluster_id, target_namespace, validated_at DESC);

-- 2. Explicit Human Approval & Rejection Decisions (bound to exact manifest hash & snapshot)
CREATE TABLE IF NOT EXISTS policy_approvals (
    approval_id                 TEXT PRIMARY KEY,
    recommendation_id           TEXT NOT NULL,
    validation_id               TEXT NOT NULL REFERENCES policy_validations(validation_id),
    cluster_id                  TEXT NOT NULL,
    target_namespace            TEXT NOT NULL,
    target_workload_id          TEXT NOT NULL,
    policy_manifest_hash        TEXT NOT NULL,
    configuration_snapshot_id   TEXT NOT NULL,
    decision                    TEXT NOT NULL, -- approved | rejected | needs_investigation | invalidated
    decided_by                  TEXT NOT NULL,
    decision_note               TEXT NOT NULL DEFAULT '',
    invalidated_reason          TEXT NOT NULL DEFAULT '',
    decided_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    invalidated_at              TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_policy_approvals_rec ON policy_approvals (recommendation_id, decided_at DESC);

-- 3. Policy Changes (before/after resource snapshots & hashes for safe rollback)
CREATE TABLE IF NOT EXISTS policy_changes (
    change_id                   TEXT PRIMARY KEY,
    recommendation_id           TEXT NOT NULL,
    validation_id               TEXT NOT NULL REFERENCES policy_validations(validation_id),
    approval_id                 TEXT NOT NULL REFERENCES policy_approvals(approval_id),
    cluster_id                  TEXT NOT NULL,
    namespace                   TEXT NOT NULL,
    policy_kind                 TEXT NOT NULL,
    policy_name                 TEXT NOT NULL,
    operation                   TEXT NOT NULL, -- create | update | delete
    git_file_path               TEXT NOT NULL,
    previous_policy_yaml        TEXT NOT NULL DEFAULT '',
    previous_policy_hash        TEXT NOT NULL DEFAULT '',
    proposed_policy_yaml        TEXT NOT NULL,
    proposed_policy_hash        TEXT NOT NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_policy_changes_rec ON policy_changes (recommendation_id, created_at DESC);

-- 4. Enforcement Runs (Git revision + Argo CD sync + Verification lifecycle)
CREATE TABLE IF NOT EXISTS enforcement_runs (
    enforcement_id              TEXT PRIMARY KEY,
    recommendation_id           TEXT NOT NULL,
    validation_id               TEXT NOT NULL REFERENCES policy_validations(validation_id),
    approval_id                 TEXT NOT NULL REFERENCES policy_approvals(approval_id),
    change_id                   TEXT NOT NULL REFERENCES policy_changes(change_id),
    cluster_id                  TEXT NOT NULL,
    namespace                   TEXT NOT NULL,
    target_workload_id          TEXT NOT NULL,
    target_workload_name        TEXT NOT NULL DEFAULT '',
    policy_kind                 TEXT NOT NULL,
    policy_name                 TEXT NOT NULL,
    policy_manifest_hash        TEXT NOT NULL,
    configuration_snapshot_id   TEXT NOT NULL,
    status                      TEXT NOT NULL, -- ready | applying | verifying | verified | failed | rolled_back | interrupted
    enforcement_mode            TEXT NOT NULL DEFAULT 'argocd_gitops', -- argocd_gitops
    git_repo_url                TEXT NOT NULL DEFAULT '',
    git_branch                  TEXT NOT NULL DEFAULT 'main',
    git_commit_sha              TEXT NOT NULL DEFAULT '',
    git_commit_message          TEXT NOT NULL DEFAULT '',
    argocd_app_name             TEXT NOT NULL DEFAULT '',
    argocd_sync_status          TEXT NOT NULL DEFAULT '',
    argocd_health_status        TEXT NOT NULL DEFAULT '',
    argocd_operation_message    TEXT NOT NULL DEFAULT '',
    auto_rollback_authorized    BOOLEAN NOT NULL DEFAULT FALSE,
    requested_by                TEXT NOT NULL,
    baseline_connectivity       JSONB NOT NULL DEFAULT '{}'::jsonb,
    post_connectivity_run_id    TEXT,
    app_test_summary            JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message               TEXT NOT NULL DEFAULT '',
    started_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at                TIMESTAMPTZ,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_enforcement_runs_rec ON enforcement_runs (recommendation_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_enforcement_runs_status ON enforcement_runs (status, started_at DESC);

-- 5. Connectivity & Application Verification Runs
CREATE TABLE IF NOT EXISTS connectivity_test_runs (
    test_run_id                 TEXT PRIMARY KEY,
    cluster_id                  TEXT NOT NULL,
    namespace                   TEXT NOT NULL,
    scenario_id                 TEXT NOT NULL DEFAULT '',
    enforcement_id              TEXT REFERENCES enforcement_runs(enforcement_id),
    rollback_id                 TEXT,
    phase                       TEXT NOT NULL DEFAULT 'manual', -- baseline | post_enforcement | post_rollback | manual
    status                      TEXT NOT NULL, -- running | passed | failed | inconclusive | error | interrupted
    total_tests                 INT NOT NULL DEFAULT 0,
    passed_tests                INT NOT NULL DEFAULT 0,
    failed_tests                INT NOT NULL DEFAULT 0,
    inconclusive_tests          INT NOT NULL DEFAULT 0,
    error_tests                 INT NOT NULL DEFAULT 0,
    metrics                     JSONB NOT NULL DEFAULT '{}'::jsonb,
    app_test_result             JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at                TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_connectivity_test_runs_ns ON connectivity_test_runs (cluster_id, namespace, started_at DESC);

-- 6. Individual Connectivity Test Results
CREATE TABLE IF NOT EXISTS connectivity_test_results (
    id                          BIGSERIAL PRIMARY KEY,
    test_run_id                 TEXT NOT NULL REFERENCES connectivity_test_runs(test_run_id) ON DELETE CASCADE,
    test_id                     TEXT NOT NULL,
    source_workload             TEXT NOT NULL,
    source_pod                  TEXT NOT NULL DEFAULT '',
    destination                 TEXT NOT NULL,
    protocol                    TEXT NOT NULL,
    destination_port            INT NOT NULL,
    expected_result             TEXT NOT NULL, -- ALLOW | DENY
    actual_result               TEXT NOT NULL, -- ALLOWED | DENIED | INCONCLUSIVE | ERROR
    passed                      BOOLEAN NOT NULL DEFAULT FALSE,
    classification              TEXT NOT NULL DEFAULT '', -- TP | FP | TN | FN | INCONCLUSIVE | ERROR
    latency_ms                  INT NOT NULL DEFAULT 0,
    hubble_verdict              TEXT NOT NULL DEFAULT '',
    detail                      TEXT NOT NULL DEFAULT '',
    description                 TEXT NOT NULL DEFAULT '',
    executed_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connectivity_test_results_run ON connectivity_test_results (test_run_id);

-- 7. Rollback Runs (non-destructive Git revert commit + Argo CD sync + recovery verification)
CREATE TABLE IF NOT EXISTS rollback_runs (
    rollback_id                 TEXT PRIMARY KEY,
    enforcement_id              TEXT NOT NULL REFERENCES enforcement_runs(enforcement_id),
    cluster_id                  TEXT NOT NULL,
    namespace                   TEXT NOT NULL,
    policy_name                 TEXT NOT NULL,
    reason                      TEXT NOT NULL,
    requested_by                TEXT NOT NULL,
    status                      TEXT NOT NULL, -- running | completed | failed | halted_conflict | interrupted
    previous_policy_yaml        TEXT NOT NULL DEFAULT '',
    reverted_policy_yaml        TEXT NOT NULL DEFAULT '',
    revert_git_commit_sha       TEXT NOT NULL DEFAULT '',
    argocd_sync_status          TEXT NOT NULL DEFAULT '',
    argocd_health_status        TEXT NOT NULL DEFAULT '',
    recovery_test_run_id        TEXT REFERENCES connectivity_test_runs(test_run_id),
    error_message               TEXT NOT NULL DEFAULT '',
    started_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at                TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_rollback_runs_enf ON rollback_runs (enforcement_id, started_at DESC);

-- 8. Append-Oriented Governance Audit Log
CREATE TABLE IF NOT EXISTS audit_events (
    event_id                    BIGSERIAL PRIMARY KEY,
    cluster_id                  TEXT NOT NULL,
    namespace                   TEXT NOT NULL DEFAULT '',
    actor                       TEXT NOT NULL,
    action                      TEXT NOT NULL,
    entity_type                 TEXT NOT NULL, -- recommendation | validation | approval | enforcement | rollback | test_run | auth
    entity_id                   TEXT NOT NULL,
    outcome                     TEXT NOT NULL, -- success | denied | failed | warning
    summary                     TEXT NOT NULL,
    details                     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_time ON audit_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_entity ON audit_events (entity_type, entity_id);
