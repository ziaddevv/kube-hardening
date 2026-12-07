export type SecurityDomain = 'network' | 'rbac';

export type WorkflowType =
  | 'policy_creation'
  | 'policy_refinement'
  | 'drift_investigation'
  | 'role_creation'
  | 'role_refinement'
  | 'rbac_drift_investigation';

export type AnalysisRunStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'insufficient_evidence'
  | 'failed'
  | 'cancelled'
  | 'interrupted';

export type RecommendationAnalysisStatus =
  | 'recommendation_generated'
  | 'no_changes_recommended'
  | 'insufficient_evidence'
  | 'analysis_failed'
  | 'validation_failed';

export type ReviewStatus =
  | 'pending_review'
  | 'reviewed'
  | 'accepted_for_future_enforcement'
  | 'rejected'
  | 'requires_additional_investigation';

export interface AIStatusResponse {
  checked_at: string;
  service_available: boolean;
  database_connected: boolean;
  argus_api_reachable: boolean;
  provider: string;
  model: string;
  base_url: string;
  provider_configured: boolean;
  key_source?: 'none' | 'env_secret' | 'runtime_ui';
  allow_runtime_ui_api_key?: boolean;
  operational: boolean;
  store_responses_disabled: boolean;
  prompt_version: string;
  active_analyses: number;
  max_concurrent_analyses: number;
  cloud_privacy_notice: string;
  message: string;
}

export interface ToolCallAuditRecord {
  sequence_no: number;
  tool_name: string;
  sanitized_args: Record<string, unknown>;
  status: 'ok' | 'error' | 'denied';
  evidence_references: string[];
  result_summary: string;
  duration_ms: number;
  error_message?: string | null;
  created_at: string;
}

export interface AnalysisRunRecord {
  analysis_id: string;
  security_domain?: SecurityDomain;
  workflow: WorkflowType;
  cluster_id: string;
  workload_id: string;
  workload_namespace: string;
  workload_name: string;
  service_account_id?: string | null;
  service_account_namespace?: string;
  service_account_name?: string;
  observation_window: Record<string, unknown>;
  target_policy_id?: string | null;
  target_role_id?: string | null;
  drift_event_id?: string | null;
  rbac_drift_event_id?: string | null;
  model_provider: string;
  model_name: string;
  prompt_version: string;
  status: AnalysisRunStatus;
  progress_stage: string;
  progress_detail: string;
  started_at?: string | null;
  completed_at?: string | null;
  input_tokens: number;
  output_tokens: number;
  total_tokens: number;
  estimated_cost_usd: number;
  tool_call_count: number;
  error_code?: string | null;
  error_message?: string | null;
  recommendation_id?: string | null;
  tool_calls: ToolCallAuditRecord[];
  created_at: string;
  updated_at: string;
}

export interface SecurityFinding {
  title: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high';
  description: string;
  evidence_ids: string[];
}

export interface EvidenceReference {
  ref_type: string;
  ref_id: string;
  summary: string;
}

export interface ValidationCheckItem {
  check: string;
  passed: boolean;
  severity: 'info' | 'warning' | 'error';
  message: string;
}

export interface ValidationResult {
  valid: boolean;
  preliminary_notice: string;
  errors: string[];
  warnings: string[];
  checks: ValidationCheckItem[];
}

export interface RecommendationRecord {
  schema_version: string;
  security_domain?: SecurityDomain;
  recommendation_id: string;
  analysis_id: string;
  workflow: WorkflowType;
  cluster_id: string;
  workload_id: string;
  workload_namespace: string;
  workload_name: string;
  service_account_id?: string | null;
  service_account_namespace?: string;
  service_account_name?: string;
  observation_window: Record<string, unknown>;
  analysis_status: RecommendationAnalysisStatus;
  summary: string;
  findings: SecurityFinding[];
  evidence_references: EvidenceReference[];
  proposed_ingress_rules: unknown[];
  proposed_egress_rules: unknown[];
  original_policy?: Record<string, unknown> | null;
  proposed_policy?: Record<string, unknown> | null;
  original_policy_yaml?: string | null;
  proposed_policy_yaml?: string | null;
  policy_diff?: string | null;
  current_permissions?: Array<Record<string, unknown>> | null;
  observed_operations?: Array<Record<string, unknown>> | null;
  proposed_permissions?: Array<Record<string, unknown>> | null;
  original_manifests?: Array<Record<string, unknown>> | null;
  proposed_manifests?: Array<Record<string, unknown>> | null;
  permission_diff?: {
    added?: string[];
    removed?: string[];
    retained?: string[];
    unobserved_retained?: string[];
    denied_not_granted?: string[];
  } | null;
  affected_subjects?: string[] | null;
  potential_impact: string[];
  uncertainties: string[];
  additional_information_required: string[];
  validation_result: ValidationResult;
  review_status: ReviewStatus;
  review_note: string;
  reviewed_at?: string | null;
  enforcement_notice: string;
  model_provider: string;
  model_name: string;
  prompt_version: string;
  created_at: string;
  updated_at: string;
}

export interface BaselineRecord {
  baseline_id: string;
  cluster_id: string;
  scope_type: 'workload' | 'namespace';
  namespace: string;
  workload_id?: string | null;
  workload_name?: string | null;
  observation_start: string;
  observation_end: string;
  window_resolution: string;
  relationships: Array<Record<string, unknown>>;
  config_versions: Record<string, string>;
  collection_coverage: Record<string, unknown>;
  notes: string;
  caveat: string;
  created_at: string;
}

export interface DriftEventRecord {
  drift_event_id: string;
  baseline_id: string;
  cluster_id: string;
  namespace: string;
  workload_id?: string | null;
  workload_name?: string | null;
  comparison_start: string;
  comparison_end: string;
  drift_type: string;
  src_endpoint_key: string;
  dst_endpoint_key: string;
  protocol: string;
  destination_port?: number | null;
  verdict_summary: Record<string, unknown>;
  baseline_observation?: Record<string, unknown> | null;
  current_observation: Record<string, unknown>;
  misleading_flags: string[];
  investigation_status: string;
  latest_analysis_id?: string | null;
  latest_recommendation_id?: string | null;
  detected_at: string;
  updated_at: string;
}

export interface RBACBaselineRecord {
  baseline_id: string;
  cluster_id: string;
  scope_type: 'service_account' | 'namespace';
  namespace: string;
  service_account_id?: string | null;
  service_account_name?: string | null;
  observation_start: string;
  observation_end: string;
  observed_operations: Array<Record<string, unknown>>;
  granted_permissions: Array<Record<string, unknown>>;
  role_binding_versions: Record<string, string>;
  audit_coverage: Record<string, unknown>;
  notes: string;
  created_at: string;
}

export interface RBACDriftEventRecord {
  drift_event_id: string;
  baseline_id: string;
  cluster_id: string;
  namespace: string;
  service_account_id: string;
  service_account_name: string;
  comparison_start: string;
  comparison_end: string;
  drift_category: 'runtime_permission_usage' | 'rbac_configuration';
  drift_type: string;
  api_group: string;
  resource: string;
  subresource: string;
  verb: string;
  target_namespace: string;
  authorization_decision: string;
  baseline_state?: Record<string, unknown> | null;
  current_state: Record<string, unknown>;
  misleading_flags: string[];
  investigation_status: string;
  latest_analysis_id?: string | null;
  latest_recommendation_id?: string | null;
  detected_at: string;
  updated_at: string;
}
