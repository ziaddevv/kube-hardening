package rbacgov

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	govmigrations "github.com/kube-hardening/collector/migrations_gov"
)

var (
	ErrNotFound            = errors.New("governance record not found")
	ErrConcurrentEnforce   = errors.New("another enforcement or rollback is already active for this namespace/principal")
	ErrStaleApproval       = errors.New("approval invalidated: live RBAC configuration changed since validation")
	ErrInvalidApproval     = errors.New("valid human approval matching exact manifest bundle hash is required")
)

// GovStore provides atomic PostgreSQL persistence in the isolated argus_gov schema.
type GovStore struct {
	pool *pgxpool.Pool
}

func NewGovStore(pool *pgxpool.Pool) *GovStore {
	return &GovStore{pool: pool}
}

func (s *GovStore) Pool() *pgxpool.Pool { return s.pool }

func (s *GovStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// RunMigrations applies all embedded SQL migrations in collector/migrations_gov/ idempotently.
func (s *GovStore) RunMigrations(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS gov_schema_migrations (
			version TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)
	`); err != nil {
		return fmt.Errorf("create gov_schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(govmigrations.Files, ".")
	if err != nil {
		return fmt.Errorf("read embedded gov migrations: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		ver := strings.SplitN(name, "_", 2)[0]
		var exists int
		err := s.pool.QueryRow(ctx, `SELECT 1 FROM gov_schema_migrations WHERE version = $1`, ver).Scan(&exists)
		if err == nil {
			continue
		}
		if err != pgx.ErrNoRows {
			return fmt.Errorf("check gov migration %s: %w", name, err)
		}
		sqlBytes, err := fs.ReadFile(govmigrations.Files, name)
		if err != nil {
			return fmt.Errorf("read gov migration %s: %w", name, err)
		}
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("exec gov migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO gov_schema_migrations (version, name) VALUES ($1, $2) ON CONFLICT DO NOTHING`, ver, name); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

// MarkInterruptedRuns reconciles any enforcement/rollback runs left in-flight across a restart (Scenario J).
func (s *GovStore) MarkInterruptedRuns(ctx context.Context) (int64, error) {
	t1, err := s.pool.Exec(ctx, `
		UPDATE enforcement_runs
		SET status = 'interrupted',
		    error_message = COALESCE(NULLIF(error_message, ''), 'Governance service restarted before enforcement finished; inspect live cluster and reconcile.'),
		    completed_at = COALESCE(completed_at, NOW()),
		    updated_at = NOW()
		WHERE status IN ('ready', 'applying', 'verifying')
	`)
	if err != nil {
		return 0, err
	}
	t2, err := s.pool.Exec(ctx, `
		UPDATE rollback_runs
		SET status = 'interrupted',
		    error_message = COALESCE(NULLIF(error_message, ''), 'Governance service restarted before rollback finished; inspect live cluster and reconcile.'),
		    completed_at = COALESCE(completed_at, NOW())
		WHERE status = 'running'
	`)
	if err != nil {
		return t1.RowsAffected(), err
	}
	return t1.RowsAffected() + t2.RowsAffected(), nil
}

// GovernanceAuditEvent represents an append-only governance audit record.
type GovernanceAuditEvent struct {
	EventID    int64          `json:"event_id"`
	ClusterID  string         `json:"cluster_id"`
	Namespace  string         `json:"namespace"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	EntityType string         `json:"entity_type"`
	EntityID   string         `json:"entity_id"`
	Outcome    string         `json:"outcome"`
	Summary    string         `json:"summary"`
	Details    map[string]any `json:"details"`
	CreatedAt  time.Time      `json:"created_at"`
}

func (s *GovStore) RecordAudit(ctx context.Context, clusterID, ns, actor, action, entityType, entityID, outcome, summary string, details any) {
	b, _ := json.Marshal(details)
	if len(b) == 0 || string(b) == "null" {
		b = []byte("{}")
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_events (cluster_id, namespace, actor, action, entity_type, entity_id, outcome, summary, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, clusterID, ns, actor, action, entityType, entityID, outcome, summary, b)
}

func (s *GovStore) ListAuditEvents(ctx context.Context, limit int) ([]GovernanceAuditEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT event_id, cluster_id, namespace, actor, action, entity_type, entity_id, outcome, summary, details, created_at
		FROM audit_events
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GovernanceAuditEvent{}
	for rows.Next() {
		var ev GovernanceAuditEvent
		var raw []byte
		if err := rows.Scan(&ev.EventID, &ev.ClusterID, &ev.Namespace, &ev.Actor, &ev.Action, &ev.EntityType, &ev.EntityID, &ev.Outcome, &ev.Summary, &raw, &ev.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &ev.Details)
		out = append(out, ev)
	}
	return out, nil
}

// ValidationRecord is the persisted Phase 7C validation row (supporting network & rbac).
type ValidationRecord struct {
	ValidationID              string          `json:"validation_id"`
	RecommendationID          string          `json:"recommendation_id"`
	SecurityDomain            string          `json:"security_domain"`
	ClusterID                 string          `json:"cluster_id"`
	TargetNamespace           string          `json:"target_namespace"`
	PrincipalID               string          `json:"principal_id"`
	TargetName                string          `json:"target_name"`
	ManifestBundleHash        string          `json:"manifest_bundle_hash"`
	ConfigurationSnapshotID   string          `json:"configuration_snapshot_id"`
	ValidationStatus          string          `json:"validation_status"`
	AffectedSubjects          json.RawMessage `json:"affected_subjects"`
	PermissionsBefore         json.RawMessage `json:"permissions_before"`
	PermissionsAfter          json.RawMessage `json:"permissions_after"`
	NewlyGranted              json.RawMessage `json:"newly_granted"`
	RemovedPermissions        json.RawMessage `json:"removed_permissions"`
	RemainingExcessivePerms   json.RawMessage `json:"remaining_excessive_permissions"`
	RequiredPermissionsAtRisk json.RawMessage `json:"required_permissions_at_risk"`
	OrderedChangePlan         json.RawMessage `json:"ordered_change_plan"`
	UnsupportedSemantics      json.RawMessage `json:"unsupported_semantics"`
	AuthorizationBaseline     json.RawMessage `json:"authorization_baseline"`
	Warnings                  json.RawMessage `json:"warnings"`
	BlockingErrors            json.RawMessage `json:"blocking_errors"`
	EvaluatedUniverse         json.RawMessage `json:"evaluated_universe"`
	ProposedYAML              string          `json:"proposed_policy_yaml"`
	OriginalYAML              string          `json:"original_policy_yaml"`
	ProposedManifestsJSON     json.RawMessage `json:"proposed_manifests_json"`
	ChecksJSON                json.RawMessage `json:"checks"`
	ValidatedAt               time.Time       `json:"validated_at"`
}

func marshalOrDefault(v any, fallback string) []byte {
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || string(b) == "null" {
		return []byte(fallback)
	}
	return b
}

func (s *GovStore) SaveRBACValidation(ctx context.Context, r ValidationRecord) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO policy_validations (
			validation_id, recommendation_id, security_domain, cluster_id,
			target_workload_id, target_namespace, target_workload_name, principal_id,
			policy_kind, policy_name, policy_manifest_hash, manifest_bundle_hash,
			configuration_snapshot_id, validation_status,
			schema_validation, affected_subjects, permissions_before, permissions_after,
			newly_granted, removed_permissions, remaining_excessive_perms,
			required_permissions_at_risk, ordered_change_plan, unsupported_semantics,
			authorization_baseline, warnings, blocking_errors, evaluated_universe,
			proposed_policy_yaml, original_policy_yaml, proposed_manifests_json, validated_at
		) VALUES (
			$1, $2, 'rbac', $3,
			$4, $5, $6, $4,
			'Role', $6, $7, $7,
			$8, $9,
			$10, $11, $12, $13,
			$14, $15, $16,
			$17, $18, $19,
			$20, $21, $22, $23,
			$24, $25, $26, $27
		)
	`,
		r.ValidationID, r.RecommendationID, r.ClusterID,
		r.PrincipalID, r.TargetNamespace, r.TargetName,
		r.ManifestBundleHash, r.ConfigurationSnapshotID, r.ValidationStatus,
		nonEmptyJSON(r.ChecksJSON, "[]"),
		nonEmptyJSON(r.AffectedSubjects, "[]"),
		nonEmptyJSON(r.PermissionsBefore, "[]"),
		nonEmptyJSON(r.PermissionsAfter, "[]"),
		nonEmptyJSON(r.NewlyGranted, "[]"),
		nonEmptyJSON(r.RemovedPermissions, "[]"),
		nonEmptyJSON(r.RemainingExcessivePerms, "[]"),
		nonEmptyJSON(r.RequiredPermissionsAtRisk, "[]"),
		nonEmptyJSON(r.OrderedChangePlan, "[]"),
		nonEmptyJSON(r.UnsupportedSemantics, "[]"),
		nonEmptyJSON(r.AuthorizationBaseline, "{}"),
		nonEmptyJSON(r.Warnings, "[]"),
		nonEmptyJSON(r.BlockingErrors, "[]"),
		nonEmptyJSON(r.EvaluatedUniverse, "{}"),
		r.ProposedYAML, r.OriginalYAML,
		nonEmptyJSON(r.ProposedManifestsJSON, "[]"),
		r.ValidatedAt,
	)
	return err
}

func nonEmptyJSON(raw json.RawMessage, fallback string) []byte {
	if len(raw) == 0 || string(raw) == "null" {
		return []byte(fallback)
	}
	return raw
}

func (s *GovStore) GetValidation(ctx context.Context, validationID string) (*ValidationRecord, error) {
	var r ValidationRecord
	err := s.pool.QueryRow(ctx, `
		SELECT validation_id, recommendation_id, security_domain, cluster_id, target_namespace,
		       COALESCE(NULLIF(principal_id,''), target_workload_id), target_workload_name,
		       COALESCE(NULLIF(manifest_bundle_hash,''), policy_manifest_hash), configuration_snapshot_id,
		       validation_status, affected_subjects, permissions_before, permissions_after,
		       newly_granted, removed_permissions, remaining_excessive_perms, required_permissions_at_risk,
		       ordered_change_plan, unsupported_semantics, authorization_baseline,
		       warnings, blocking_errors, evaluated_universe, proposed_policy_yaml, original_policy_yaml,
		       proposed_manifests_json, schema_validation, validated_at
		FROM policy_validations
		WHERE validation_id = $1
	`, validationID).Scan(
		&r.ValidationID, &r.RecommendationID, &r.SecurityDomain, &r.ClusterID, &r.TargetNamespace,
		&r.PrincipalID, &r.TargetName, &r.ManifestBundleHash, &r.ConfigurationSnapshotID,
		&r.ValidationStatus, &r.AffectedSubjects, &r.PermissionsBefore, &r.PermissionsAfter,
		&r.NewlyGranted, &r.RemovedPermissions, &r.RemainingExcessivePerms, &r.RequiredPermissionsAtRisk,
		&r.OrderedChangePlan, &r.UnsupportedSemantics, &r.AuthorizationBaseline,
		&r.Warnings, &r.BlockingErrors, &r.EvaluatedUniverse, &r.ProposedYAML, &r.OriginalYAML,
		&r.ProposedManifestsJSON, &r.ChecksJSON, &r.ValidatedAt,
	)
	if err == pgx.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *GovStore) ListValidations(ctx context.Context, domain, namespace string, limit int) ([]ValidationRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	clauses := []string{}
	args := []any{}
	idx := 1
	if domain != "" {
		clauses = append(clauses, fmt.Sprintf("security_domain = $%d", idx))
		args = append(args, domain)
		idx++
	}
	if namespace != "" {
		clauses = append(clauses, fmt.Sprintf("target_namespace = $%d", idx))
		args = append(args, namespace)
		idx++
	}
	where := ""
	if len(clauses) > 0 {
		where = "WHERE " + strings.Join(clauses, " AND ")
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT validation_id, recommendation_id, security_domain, cluster_id, target_namespace,
		       COALESCE(NULLIF(principal_id,''), target_workload_id), target_workload_name,
		       COALESCE(NULLIF(manifest_bundle_hash,''), policy_manifest_hash), configuration_snapshot_id,
		       validation_status, affected_subjects, permissions_before, permissions_after,
		       newly_granted, removed_permissions, remaining_excessive_perms, required_permissions_at_risk,
		       ordered_change_plan, unsupported_semantics, authorization_baseline,
		       warnings, blocking_errors, evaluated_universe, proposed_policy_yaml, original_policy_yaml,
		       proposed_manifests_json, schema_validation, validated_at
		FROM policy_validations
		%s
		ORDER BY validated_at DESC
		LIMIT $%d
	`, where, idx), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ValidationRecord{}
	for rows.Next() {
		var r ValidationRecord
		if err := rows.Scan(
			&r.ValidationID, &r.RecommendationID, &r.SecurityDomain, &r.ClusterID, &r.TargetNamespace,
			&r.PrincipalID, &r.TargetName, &r.ManifestBundleHash, &r.ConfigurationSnapshotID,
			&r.ValidationStatus, &r.AffectedSubjects, &r.PermissionsBefore, &r.PermissionsAfter,
			&r.NewlyGranted, &r.RemovedPermissions, &r.RemainingExcessivePerms, &r.RequiredPermissionsAtRisk,
			&r.OrderedChangePlan, &r.UnsupportedSemantics, &r.AuthorizationBaseline,
			&r.Warnings, &r.BlockingErrors, &r.EvaluatedUniverse, &r.ProposedYAML, &r.OriginalYAML,
			&r.ProposedManifestsJSON, &r.ChecksJSON, &r.ValidatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// ApprovalRecord binds a human decision to an exact validation, manifest bundle hash, and snapshot.
type ApprovalRecord struct {
	ApprovalID              string            `json:"approval_id"`
	RecommendationID        string            `json:"recommendation_id"`
	ValidationID            string            `json:"validation_id"`
	SecurityDomain          string            `json:"security_domain"`
	ClusterID               string            `json:"cluster_id"`
	TargetNamespace         string            `json:"target_namespace"`
	PrincipalID             string            `json:"principal_id"`
	ManifestBundleHash      string            `json:"manifest_bundle_hash"`
	ConfigurationSnapshotID string            `json:"configuration_snapshot_id"`
	ResourceVersions        map[string]string `json:"resource_versions_snapshot"`
	Decision                string            `json:"decision"` // approved | rejected | needs_investigation | invalidated
	DecidedBy               string            `json:"decided_by"`
	DecisionNote            string            `json:"decision_note"`
	InvalidatedReason       string            `json:"invalidated_reason,omitempty"`
	DecidedAt               time.Time         `json:"decided_at"`
	InvalidatedAt           *time.Time        `json:"invalidated_at,omitempty"`
}

func (s *GovStore) SaveApproval(ctx context.Context, a ApprovalRecord) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO policy_approvals (
			approval_id, recommendation_id, validation_id, security_domain, cluster_id,
			target_namespace, target_workload_id, principal_id,
			policy_manifest_hash, manifest_bundle_hash, configuration_snapshot_id,
			resource_versions_snapshot, decision, decided_by, decision_note, decided_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8,$8,$9,$10,$11,$12,$13,$14)
	`,
		a.ApprovalID, a.RecommendationID, a.ValidationID, a.SecurityDomain, a.ClusterID,
		a.TargetNamespace, a.PrincipalID, a.ManifestBundleHash, a.ConfigurationSnapshotID,
		marshalOrDefault(a.ResourceVersions, "{}"), a.Decision, a.DecidedBy, a.DecisionNote, a.DecidedAt,
	)
	return err
}

func (s *GovStore) GetApproval(ctx context.Context, approvalID string) (*ApprovalRecord, error) {
	var a ApprovalRecord
	var rvs []byte
	err := s.pool.QueryRow(ctx, `
		SELECT approval_id, recommendation_id, validation_id, security_domain, cluster_id,
		       target_namespace, COALESCE(NULLIF(principal_id,''), target_workload_id),
		       COALESCE(NULLIF(manifest_bundle_hash,''), policy_manifest_hash), configuration_snapshot_id,
		       resource_versions_snapshot, decision, decided_by, decision_note, invalidated_reason, decided_at, invalidated_at
		FROM policy_approvals
		WHERE approval_id = $1
	`, approvalID).Scan(
		&a.ApprovalID, &a.RecommendationID, &a.ValidationID, &a.SecurityDomain, &a.ClusterID,
		&a.TargetNamespace, &a.PrincipalID, &a.ManifestBundleHash, &a.ConfigurationSnapshotID,
		&rvs, &a.Decision, &a.DecidedBy, &a.DecisionNote, &a.InvalidatedReason, &a.DecidedAt, &a.InvalidatedAt,
	)
	if err == pgx.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rvs, &a.ResourceVersions)
	return &a, nil
}

func (s *GovStore) InvalidateApproval(ctx context.Context, approvalID, reason string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE policy_approvals
		SET decision = 'invalidated', invalidated_reason = $2, invalidated_at = NOW()
		WHERE approval_id = $1
	`, approvalID, reason)
	return err
}

func (s *GovStore) ListApprovals(ctx context.Context, domain string, limit int) ([]ApprovalRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	where := ""
	args := []any{}
	if domain != "" {
		where = "WHERE security_domain = $1"
		args = append(args, domain)
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT approval_id, recommendation_id, validation_id, security_domain, cluster_id,
		       target_namespace, COALESCE(NULLIF(principal_id,''), target_workload_id),
		       COALESCE(NULLIF(manifest_bundle_hash,''), policy_manifest_hash), configuration_snapshot_id,
		       resource_versions_snapshot, decision, decided_by, decision_note, invalidated_reason, decided_at, invalidated_at
		FROM policy_approvals
		%s
		ORDER BY decided_at DESC
		LIMIT $%d
	`, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ApprovalRecord{}
	for rows.Next() {
		var a ApprovalRecord
		var rvs []byte
		if err := rows.Scan(
			&a.ApprovalID, &a.RecommendationID, &a.ValidationID, &a.SecurityDomain, &a.ClusterID,
			&a.TargetNamespace, &a.PrincipalID, &a.ManifestBundleHash, &a.ConfigurationSnapshotID,
			&rvs, &a.Decision, &a.DecidedBy, &a.DecisionNote, &a.InvalidatedReason, &a.DecidedAt, &a.InvalidatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rvs, &a.ResourceVersions)
		out = append(out, a)
	}
	return out, nil
}

// SaveAuthzRun persists a complete live SubjectAccessReview + AppVerification run.
func (s *GovStore) SaveAuthzRun(ctx context.Context, rep *SARBatchReport, appRep *AppVerificationReport, enforcementID, rollbackID *string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, `
		INSERT INTO rbac_authz_test_runs (
			authz_run_id, cluster_id, namespace, principal_id, principal_name,
			enforcement_id, rollback_id, phase, status,
			total_checks, allowed_count, denied_count, inconclusive_count, model_mismatch_count,
			metrics, app_verification, started_at, completed_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
	`,
		rep.AuthzRunID, rep.ClusterID, rep.Namespace, rep.PrincipalID, rep.PrincipalName,
		enforcementID, rollbackID, rep.Phase, rep.Status,
		rep.TotalChecks, rep.AllowedCount, rep.DeniedCount, rep.InconclusiveCount, rep.ModelMismatchCount,
		marshalOrDefault(map[string]any{"authorizer_notice": rep.AuthorizerNotice}, "{}"),
		marshalOrDefault(appRep, "{}"),
		rep.StartedAt, rep.CompletedAt,
	)
	if err != nil {
		return err
	}

	for _, r := range rep.Results {
		_, err = tx.Exec(ctx, `
			INSERT INTO rbac_authz_test_results (
				authz_run_id, api_group, resource, subresource, verb, target_namespace,
				resource_name, non_resource_url, modeled_allowed, expected_allowed,
				sar_allowed, sar_denied, sar_reason, evaluation_error,
				classification, model_matches_live, latency_ms, executed_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
		`,
			rep.AuthzRunID, r.Query.APIGroup, r.Query.Resource, r.Query.Subresource, r.Query.Verb, r.Query.TargetNamespace,
			r.Query.ResourceName, r.Query.NonResourceURL, r.ModeledAllowed, r.ExpectedAllowed,
			r.Allowed, r.Denied, r.Reason, r.EvaluationError,
			r.Classification, r.ModelMatchesLive, r.LatencyMS, r.ExecutedAt,
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// EnforcementRecord represents a persisted Phase 7C RBAC/Network enforcement run.
type EnforcementRecord struct {
	EnforcementID       string          `json:"enforcement_id"`
	RecommendationID    string          `json:"recommendation_id"`
	ValidationID        string          `json:"validation_id"`
	ApprovalID          string          `json:"approval_id"`
	ChangeID            string          `json:"change_id"`
	SecurityDomain      string          `json:"security_domain"`
	ClusterID           string          `json:"cluster_id"`
	Namespace           string          `json:"namespace"`
	PrincipalID         string          `json:"principal_id"`
	TargetName          string          `json:"target_name"`
	ManifestBundleHash  string          `json:"manifest_bundle_hash"`
	SnapshotID          string          `json:"configuration_snapshot_id"`
	Status              string          `json:"status"`
	EnforcementMode     string          `json:"enforcement_mode"`
	GitRepoURL          string          `json:"git_repo_url"`
	PreviousGitCommit   string          `json:"previous_git_commit_sha"`
	GitCommitSHA        string          `json:"git_commit_sha"`
	ArgoCDAppName       string          `json:"argocd_app_name"`
	ArgoCDSyncStatus    string          `json:"argocd_sync_status"`
	ArgoCDHealthStatus  string          `json:"argocd_health_status"`
	RequestedBy         string          `json:"requested_by"`
	BaselineAuthzRunID  string          `json:"baseline_authz_run_id,omitempty"`
	PostAuthzRunID      string          `json:"post_authz_run_id,omitempty"`
	AppTestSummary      json.RawMessage `json:"app_test_summary"`
	AffectedResources   json.RawMessage `json:"affected_resources"`
	BundleFilesJSON     json.RawMessage `json:"bundle_files,omitempty"`
	ErrorMessage        string          `json:"error_message,omitempty"`
	StartedAt           time.Time       `json:"started_at"`
	CompletedAt         *time.Time      `json:"completed_at,omitempty"`
}

// BeginEnforcementAtomically checks for active concurrent runs in a transaction and inserts policy_changes + enforcement_runs.
func (s *GovStore) BeginEnforcementAtomically(ctx context.Context, rec EnforcementRecord, changeYAML string, bundleFilesJSON []byte) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var active int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*) FROM enforcement_runs
		WHERE cluster_id = $1 AND namespace = $2 AND status IN ('ready', 'applying', 'verifying')
	`, rec.ClusterID, rec.Namespace).Scan(&active); err != nil {
		return err
	}
	if active > 0 {
		return ErrConcurrentEnforce
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO policy_changes (
			change_id, recommendation_id, validation_id, approval_id, security_domain,
			cluster_id, namespace, principal_id, policy_kind, policy_name, operation,
			git_file_path, proposed_policy_yaml, proposed_policy_hash, bundle_files_json
		) VALUES ($1,$2,$3,$4,'rbac',$5,$6,$7,'Role',$8,'apply','rbac-bundle',$9,$10,$11)
	`, rec.ChangeID, rec.RecommendationID, rec.ValidationID, rec.ApprovalID,
		rec.ClusterID, rec.Namespace, rec.PrincipalID, rec.TargetName, changeYAML, rec.ManifestBundleHash,
		nonEmptyJSON(bundleFilesJSON, "[]"),
	); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO enforcement_runs (
			enforcement_id, recommendation_id, validation_id, approval_id, change_id,
			security_domain, cluster_id, namespace, target_workload_id, principal_id,
			target_workload_name, policy_kind, policy_name, policy_manifest_hash, manifest_bundle_hash,
			configuration_snapshot_id, status, enforcement_mode, git_repo_url,
			argocd_app_name, requested_by, started_at
		) VALUES ($1,$2,$3,$4,$5,'rbac',$6,$7,$8,$8,$9,'Role',$9,$10,$10,$11,'applying','argocd_gitops',$12,$13,$14,$15)
	`, rec.EnforcementID, rec.RecommendationID, rec.ValidationID, rec.ApprovalID, rec.ChangeID,
		rec.ClusterID, rec.Namespace, rec.PrincipalID, rec.TargetName, rec.ManifestBundleHash,
		rec.SnapshotID, rec.GitRepoURL, rec.ArgoCDAppName, rec.RequestedBy, rec.StartedAt,
	); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *GovStore) UpdateEnforcement(ctx context.Context, rec EnforcementRecord, bundleFilesJSON []byte) error {
	if len(bundleFilesJSON) > 0 {
		_, _ = s.pool.Exec(ctx, `UPDATE policy_changes SET bundle_files_json = $2 WHERE change_id = $1`, rec.ChangeID, bundleFilesJSON)
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE enforcement_runs
		SET status = $2,
		    previous_git_commit_sha = COALESCE(NULLIF($3,''), previous_git_commit_sha),
		    git_commit_sha = COALESCE(NULLIF($4,''), git_commit_sha),
		    argocd_sync_status = COALESCE(NULLIF($5,''), argocd_sync_status),
		    argocd_health_status = COALESCE(NULLIF($6,''), argocd_health_status),
		    baseline_authz_run_id = COALESCE(NULLIF($7,''), baseline_authz_run_id),
		    post_authz_run_id = COALESCE(NULLIF($8,''), post_authz_run_id),
		    app_test_summary = $9,
		    affected_resources = $10,
		    error_message = $11,
		    completed_at = $12,
		    updated_at = NOW()
		WHERE enforcement_id = $1
	`, rec.EnforcementID, rec.Status, rec.PreviousGitCommit, rec.GitCommitSHA,
		rec.ArgoCDSyncStatus, rec.ArgoCDHealthStatus, rec.BaselineAuthzRunID, rec.PostAuthzRunID,
		nonEmptyJSON(rec.AppTestSummary, "{}"), nonEmptyJSON(rec.AffectedResources, "[]"),
		rec.ErrorMessage, rec.CompletedAt,
	)
	return err
}

func (s *GovStore) GetEnforcement(ctx context.Context, enforcementID string) (*EnforcementRecord, error) {
	var e EnforcementRecord
	err := s.pool.QueryRow(ctx, `
		SELECT e.enforcement_id, e.recommendation_id, e.validation_id, e.approval_id, e.change_id,
		       e.security_domain, e.cluster_id, e.namespace, COALESCE(NULLIF(e.principal_id,''), e.target_workload_id),
		       e.target_workload_name, COALESCE(NULLIF(e.manifest_bundle_hash,''), e.policy_manifest_hash),
		       e.configuration_snapshot_id, e.status, e.enforcement_mode, e.git_repo_url,
		       e.previous_git_commit_sha, e.git_commit_sha, e.argocd_app_name, e.argocd_sync_status,
		       e.argocd_health_status, e.requested_by, COALESCE(e.baseline_authz_run_id,''), COALESCE(e.post_authz_run_id,''),
		       e.app_test_summary, e.affected_resources, COALESCE(c.bundle_files_json, '[]'::jsonb),
		       e.error_message, e.started_at, e.completed_at
		FROM enforcement_runs e
		LEFT JOIN policy_changes c ON c.change_id = e.change_id
		WHERE e.enforcement_id = $1
	`, enforcementID).Scan(
		&e.EnforcementID, &e.RecommendationID, &e.ValidationID, &e.ApprovalID, &e.ChangeID,
		&e.SecurityDomain, &e.ClusterID, &e.Namespace, &e.PrincipalID,
		&e.TargetName, &e.ManifestBundleHash, &e.SnapshotID, &e.Status, &e.EnforcementMode, &e.GitRepoURL,
		&e.PreviousGitCommit, &e.GitCommitSHA, &e.ArgoCDAppName, &e.ArgoCDSyncStatus,
		&e.ArgoCDHealthStatus, &e.RequestedBy, &e.BaselineAuthzRunID, &e.PostAuthzRunID,
		&e.AppTestSummary, &e.AffectedResources, &e.BundleFilesJSON,
		&e.ErrorMessage, &e.StartedAt, &e.CompletedAt,
	)
	if err == pgx.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *GovStore) ListEnforcements(ctx context.Context, domain string, limit int) ([]EnforcementRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	where := ""
	args := []any{}
	if domain != "" {
		where = "WHERE e.security_domain = $1"
		args = append(args, domain)
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT e.enforcement_id, e.recommendation_id, e.validation_id, e.approval_id, e.change_id,
		       e.security_domain, e.cluster_id, e.namespace, COALESCE(NULLIF(e.principal_id,''), e.target_workload_id),
		       e.target_workload_name, COALESCE(NULLIF(e.manifest_bundle_hash,''), e.policy_manifest_hash),
		       e.configuration_snapshot_id, e.status, e.enforcement_mode, e.git_repo_url,
		       e.previous_git_commit_sha, e.git_commit_sha, e.argocd_app_name, e.argocd_sync_status,
		       e.argocd_health_status, e.requested_by, COALESCE(e.baseline_authz_run_id,''), COALESCE(e.post_authz_run_id,''),
		       e.app_test_summary, e.affected_resources, COALESCE(c.bundle_files_json, '[]'::jsonb),
		       e.error_message, e.started_at, e.completed_at
		FROM enforcement_runs e
		LEFT JOIN policy_changes c ON c.change_id = e.change_id
		%s
		ORDER BY e.started_at DESC
		LIMIT $%d
	`, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnforcementRecord{}
	for rows.Next() {
		var e EnforcementRecord
		if err := rows.Scan(
			&e.EnforcementID, &e.RecommendationID, &e.ValidationID, &e.ApprovalID, &e.ChangeID,
			&e.SecurityDomain, &e.ClusterID, &e.Namespace, &e.PrincipalID,
			&e.TargetName, &e.ManifestBundleHash, &e.SnapshotID, &e.Status, &e.EnforcementMode, &e.GitRepoURL,
			&e.PreviousGitCommit, &e.GitCommitSHA, &e.ArgoCDAppName, &e.ArgoCDSyncStatus,
			&e.ArgoCDHealthStatus, &e.RequestedBy, &e.BaselineAuthzRunID, &e.PostAuthzRunID,
			&e.AppTestSummary, &e.AffectedResources, &e.BundleFilesJSON,
			&e.ErrorMessage, &e.StartedAt, &e.CompletedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// RollbackRecord represents a persisted non-destructive RBAC rollback run.
type RollbackRecord struct {
	RollbackID         string          `json:"rollback_id"`
	EnforcementID      string          `json:"enforcement_id"`
	SecurityDomain     string          `json:"security_domain"`
	ClusterID          string          `json:"cluster_id"`
	Namespace          string          `json:"namespace"`
	PrincipalID        string          `json:"principal_id"`
	Reason             string          `json:"reason"`
	RequestedBy        string          `json:"requested_by"`
	Status             string          `json:"status"`
	RevertGitCommitSHA string          `json:"revert_git_commit_sha"`
	ArgoCDSyncStatus   string          `json:"argocd_sync_status"`
	ArgoCDHealthStatus string          `json:"argocd_health_status"`
	RecoveryAuthzRunID string          `json:"recovery_authz_run_id,omitempty"`
	RestoredResources  json.RawMessage `json:"restored_resources"`
	ErrorMessage       string          `json:"error_message,omitempty"`
	StartedAt          time.Time       `json:"started_at"`
	CompletedAt        *time.Time      `json:"completed_at,omitempty"`
}

func (s *GovStore) SaveRollback(ctx context.Context, r RollbackRecord) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO rollback_runs (
			rollback_id, enforcement_id, security_domain, cluster_id, namespace,
			principal_id, policy_name, reason, requested_by, status,
			revert_git_commit_sha, argocd_sync_status, argocd_health_status,
			recovery_authz_run_id, restored_resources, error_message, started_at, completed_at
		) VALUES ($1,$2,'rbac',$3,$4,$5,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT (rollback_id) DO UPDATE SET
			status = EXCLUDED.status,
			revert_git_commit_sha = EXCLUDED.revert_git_commit_sha,
			argocd_sync_status = EXCLUDED.argocd_sync_status,
			argocd_health_status = EXCLUDED.argocd_health_status,
			recovery_authz_run_id = EXCLUDED.recovery_authz_run_id,
			restored_resources = EXCLUDED.restored_resources,
			error_message = EXCLUDED.error_message,
			completed_at = EXCLUDED.completed_at
	`,
		r.RollbackID, r.EnforcementID, r.ClusterID, r.Namespace,
		r.PrincipalID, r.Reason, r.RequestedBy, r.Status,
		r.RevertGitCommitSHA, r.ArgoCDSyncStatus, r.ArgoCDHealthStatus,
		r.RecoveryAuthzRunID, nonEmptyJSON(r.RestoredResources, "[]"),
		r.ErrorMessage, r.StartedAt, r.CompletedAt,
	)
	return err
}

func (s *GovStore) ListRollbacks(ctx context.Context, domain string, limit int) ([]RollbackRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	where := ""
	args := []any{}
	if domain != "" {
		where = "WHERE security_domain = $1"
		args = append(args, domain)
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT rollback_id, enforcement_id, security_domain, cluster_id, namespace,
		       COALESCE(NULLIF(principal_id,''), policy_name), reason, requested_by, status,
		       revert_git_commit_sha, argocd_sync_status, argocd_health_status,
		       COALESCE(recovery_authz_run_id,''), restored_resources, error_message, started_at, completed_at
		FROM rollback_runs
		%s
		ORDER BY started_at DESC
		LIMIT $%d
	`, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RollbackRecord{}
	for rows.Next() {
		var r RollbackRecord
		if err := rows.Scan(
			&r.RollbackID, &r.EnforcementID, &r.SecurityDomain, &r.ClusterID, &r.Namespace,
			&r.PrincipalID, &r.Reason, &r.RequestedBy, &r.Status,
			&r.RevertGitCommitSHA, &r.ArgoCDSyncStatus, &r.ArgoCDHealthStatus,
			&r.RecoveryAuthzRunID, &r.RestoredResources, &r.ErrorMessage, &r.StartedAt, &r.CompletedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
