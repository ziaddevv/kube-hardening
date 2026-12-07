export interface GovStatusResponse {
  checked_at: string;
  service: string;
  database_connected: boolean;
  cluster_id: string;
  allowed_namespaces: string[];
  gitops_configured: boolean;
  argocd_rbac_app: string;
  sar_available: boolean;
  operator_auth_active: boolean;
  enforcement_boundary: string;
}

export interface PermissionQuery {
  api_group: string;
  resource: string;
  subresource?: string;
  verb: string;
  target_namespace: string;
  resource_name?: string;
  non_resource_url?: string;
}

export interface PermissionSource {
  binding_kind?: string;
  binding_namespace?: string;
  binding_name: string;
  role_kind?: string;
  role_namespace?: string;
  role_name: string;
}

export interface EffectivePermissionEntry {
  query: PermissionQuery;
  allowed?: boolean;
  before_allowed?: boolean;
  after_allowed?: boolean;
  status?: string;
  granting_sources?: string[];
  before_sources?: PermissionSource[];
  after_sources?: PermissionSource[];
  reason?: string;
}

export interface AffectedSubjectImpact {
  kind?: string;
  namespace?: string;
  name?: string;
  subject?: {
    kind: string;
    namespace?: string;
    name: string;
  };
  role_name?: string;
  binding_name?: string;
  impact?: string;
  target_principal?: boolean;
  impact_summary?: string;
  removed_count?: number;
  added_count?: number;
}

export interface RBACChangeAction {
  step?: number;
  order?: number;
  operation: 'create' | 'update' | 'delete';
  kind: 'Role' | 'RoleBinding';
  namespace: string;
  name: string;
  reason?: string;
  rationale?: string;
  gap_risk_note?: string;
}

export interface ValidationCheckResult {
  stage: string;
  check: string;
  passed: boolean;
  severity: 'info' | 'warning' | 'error';
  message: string;
}

export interface SARCheckResult {
  query: PermissionQuery;
  modeled_allowed?: boolean | null;
  expected_allowed?: boolean | null;
  allowed: boolean;
  denied: boolean;
  reason?: string;
  evaluation_error?: string;
  classification: 'TP' | 'TN' | 'FP' | 'FN' | 'inconclusive' | 'observed';
  model_matches_live?: boolean | null;
  latency_ms: number;
  executed_at: string;
}

export interface SARBatchReport {
  authz_run_id: string;
  cluster_id: string;
  namespace: string;
  principal_id: string;
  principal_name: string;
  phase: string;
  status: 'passed' | 'failed' | 'inconclusive';
  total_checks: number;
  allowed_count: number;
  denied_count: number;
  inconclusive_count: number;
  model_mismatch_count: number;
  authorizer_notice?: string;
  results: SARCheckResult[];
  started_at: string;
  completed_at: string;
}

export interface AppVerificationReport {
  cluster_id: string;
  namespace: string;
  service_account_name: string;
  passed: boolean;
  status: string;
  pods_checked: string[];
  forbidden_log_matches: number;
  recent_denied_audit_count: number;
  recent_allowed_audit_count: number;
  details: string[];
  checked_at: string;
}

export interface ValidationRecord {
  validation_id: string;
  recommendation_id: string;
  security_domain: 'network' | 'rbac';
  cluster_id: string;
  target_namespace: string;
  principal_id: string;
  target_name: string;
  manifest_bundle_hash: string;
  configuration_snapshot_id: string;
  validation_status:
    | 'valid'
    | 'valid_with_warnings'
    | 'invalid'
    | 'unsupported_policy_semantics';
  affected_subjects: AffectedSubjectImpact[];
  permissions_before: EffectivePermissionEntry[];
  permissions_after: EffectivePermissionEntry[];
  newly_granted: EffectivePermissionEntry[];
  removed_permissions: EffectivePermissionEntry[];
  remaining_excessive_permissions: EffectivePermissionEntry[];
  required_permissions_at_risk: EffectivePermissionEntry[];
  ordered_change_plan: RBACChangeAction[];
  unsupported_semantics: string[];
  authorization_baseline?: SARBatchReport | Record<string, never>;
  warnings: string[];
  blocking_errors: string[];
  evaluated_universe?: Record<string, unknown>;
  proposed_policy_yaml: string;
  original_policy_yaml: string;
  checks: ValidationCheckResult[];
  validated_at: string;
}

export interface ApprovalRecord {
  approval_id: string;
  recommendation_id: string;
  validation_id: string;
  security_domain: 'network' | 'rbac';
  cluster_id: string;
  target_namespace: string;
  principal_id: string;
  manifest_bundle_hash: string;
  configuration_snapshot_id: string;
  resource_versions_snapshot: Record<string, string>;
  decision: 'approved' | 'rejected' | 'needs_investigation' | 'invalidated';
  decided_by: string;
  decision_note: string;
  invalidated_reason?: string;
  decided_at: string;
  invalidated_at?: string | null;
}

export interface EnforcementRecord {
  enforcement_id: string;
  recommendation_id: string;
  validation_id: string;
  approval_id: string;
  change_id: string;
  security_domain: 'network' | 'rbac';
  cluster_id: string;
  namespace: string;
  principal_id: string;
  target_name: string;
  manifest_bundle_hash: string;
  configuration_snapshot_id: string;
  status: string;
  enforcement_mode: string;
  git_repo_url: string;
  previous_git_commit_sha: string;
  git_commit_sha: string;
  argocd_app_name: string;
  argocd_sync_status: string;
  argocd_health_status: string;
  requested_by: string;
  baseline_authz_run_id?: string;
  post_authz_run_id?: string;
  app_test_summary?: AppVerificationReport | Record<string, unknown>;
  affected_resources?: unknown[];
  error_message?: string;
  started_at: string;
  completed_at?: string | null;
}

export interface RollbackRecord {
  rollback_id: string;
  enforcement_id: string;
  security_domain: 'network' | 'rbac';
  cluster_id: string;
  namespace: string;
  principal_id: string;
  reason: string;
  requested_by: string;
  status: string;
  rollback_commit_sha: string;
  argocd_sync_status: string;
  recovery_authz_run_id?: string;
  app_test_summary?: AppVerificationReport | Record<string, unknown>;
  error_message?: string;
  started_at: string;
  completed_at?: string | null;
}

export interface GovernanceAuditEvent {
  event_id: number;
  cluster_id: string;
  namespace: string;
  actor: string;
  action: string;
  entity_type: string;
  entity_id: string;
  outcome: string;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}
