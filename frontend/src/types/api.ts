export interface ApiErrorBody {
  code: string;
  message: string;
}

export interface ApiErrorResponse {
  error: ApiErrorBody;
}

export interface PaginationMeta {
  limit: number;
  offset: number;
  total: number;
  has_more: boolean;
}

export type WindowResolution = 'exact_flows' | 'hybrid' | 'coarse_buckets';

export interface TimeWindowMeta {
  start: string;
  end: string;
  resolution: WindowResolution;
  exact_coverage_from?: string;
  coarse_bucket_size?: string;
}

export interface TimeRangeSelection {
  preset?: '5m' | '15m' | '1h' | '6h' | '24h' | '7d' | 'custom';
  window?: string;
  start?: string;
  end?: string;
}

export interface ClusterSummary {
  cluster_id: string;
  active_workloads: number;
  active_pods: number;
  active_policies: number;
  earliest_observation?: string;
  latest_observation?: string;
}

export interface ClustersResponse {
  clusters: ClusterSummary[];
  total: number;
}

export interface NamespaceSummary {
  name: string;
  active_workloads: number;
  active_pods: number;
  active_policies: number;
  deleted: boolean;
}

export interface NamespacesResponse {
  cluster_id: string;
  namespaces: NamespaceSummary[];
  total: number;
}

export interface ObservationPeriod {
  start: string;
  end: string;
}

export interface ClusterOverviewResponse {
  cluster_id: string;
  generated_at: string;
  observation_window: TimeWindowMeta;
  namespaces: string[];
  active_workloads: number;
  total_known_workloads: number;
  active_pods: number;
  observed_relationships: number;
  internal_relationships: number;
  external_relationships: number;
  infrastructure_relationships: number;
  forwarded_observations: number;
  dropped_observations: number;
  existing_policy_count: number;
  collection_status: string;
  processing_status: string;
  last_resource_sync_at?: string;
  available_observation_period?: ObservationPeriod;
  count_definitions: Record<string, string>;
  caveats: string[];
}

export interface WorkloadItem {
  id: string;
  cluster_id: string;
  namespace: string;
  name: string;
  kind: string;
  controller_uid?: string;
  workload_key: string;
  labels?: Record<string, string>;
  status: 'active' | 'deleted';
  first_observed_at: string;
  last_observed_at: string;
  deleted_at?: string | null;
  configuration_available: boolean;
  active_pod_count: number;
}

export interface WorkloadsResponse {
  workloads: WorkloadItem[];
  pagination: PaginationMeta;
}

export interface ContainerDetail {
  name: string;
  image: string;
  ports?: unknown;
  resources?: unknown;
  security_context?: unknown;
}

export interface PodDetail {
  uid: string;
  name: string;
  namespace: string;
  pod_ip?: string;
  node_name?: string;
  phase?: string;
  labels?: Record<string, string>;
  containers?: ContainerDetail[];
  pod_security_context?: unknown;
  first_seen_at: string;
  last_updated_at: string;
  deleted_at?: string | null;
}

export interface ServiceSummary {
  uid: string;
  name: string;
  namespace: string;
  type?: string;
  cluster_ip?: string;
  selector?: Record<string, string>;
  ports?: unknown;
}

export interface WorkloadCommSummary {
  inbound_relationships: number;
  outbound_relationships: number;
  external_destinations: number;
  forwarded_observations: number;
  dropped_observations: number;
}

export interface WorkloadDetailResponse {
  workload: WorkloadItem;
  associated_pods: PodDetail[];
  candidate_services: ServiceSummary[];
  candidate_policy_count: number;
  communication_summary: WorkloadCommSummary;
  observation_window: TimeWindowMeta;
}

export type GraphNodeType =
  | 'workload'
  | 'standalone_pod'
  | 'infrastructure'
  | 'node_host'
  | 'external_ip'
  | 'external_domain'
  | 'unknown';

export interface GraphNode {
  id: string;
  name: string;
  namespace?: string;
  kind?: string;
  type: GraphNodeType;
  workload_id?: string;
  controller_uid?: string;
  status?: string;
  labels?: Record<string, string>;
  dns_names?: string[];
  external_ip?: string;
  has_traffic: boolean;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  protocol: string;
  destination_port?: number | null;
  forwarded_observations: number;
  dropped_observations: number;
  other_verdict_observations?: number;
  drop_reasons?: Record<string, number>;
  observed_dns_names?: string[];
  has_uncertain_origin: boolean;
  cross_namespace: boolean;
  is_external: boolean;
  first_seen: string;
  last_seen: string;
}

export interface CollectionHealthSummary {
  hubble_stream_interruptions: number;
  hubble_lost_events: number;
  collector_dropped_events: number;
  inventory_resyncs_triggered: number;
  retention_gaps: number;
  telemetry_limitations: string[];
}

export interface GraphMetadata {
  cluster_id: string;
  generated_at: string;
  latest_observation_at?: string;
  observation_window: TimeWindowMeta;
  node_count: number;
  edge_count: number;
  truncated: boolean;
  collection_health: CollectionHealthSummary;
  telemetry_limitations: string[];
  caveat: string;
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  metadata: GraphMetadata;
}

export interface FlowObservation {
  id: number;
  network_event_id: number;
  observed_at: string;
  src_endpoint_key: string;
  dst_endpoint_key: string;
  src_endpoint_type: string;
  dst_endpoint_type: string;
  src_ip?: string;
  dst_ip?: string;
  protocol: string;
  src_port?: number | null;
  dst_port?: number | null;
  verdict: string;
  drop_reason?: string;
  traffic_direction: string;
  reply_status: 'reply' | 'non_reply' | 'unknown' | string;
  src_identity_status: string;
  dst_identity_status: string;
  dst_dns_names?: string[];
  node_name?: string;
}

export interface EdgeDetailResponse {
  edge: GraphEdge;
  source_node: GraphNode;
  target_node: GraphNode;
  observation_window: TimeWindowMeta;
  representative_flows: FlowObservation[];
  telemetry_limitations: string[];
  notice: string;
}

export interface FlowsListResponse {
  cluster_id?: string;
  workload_id?: string;
  edge_id?: string;
  observation_window: TimeWindowMeta;
  flows: FlowObservation[];
  pagination: PaginationMeta;
  notice?: string;
}

export interface FlowDetailResponse {
  flow: FlowObservation;
  raw_event_retained: boolean;
  original_event?: unknown;
  retention_notice?: string;
}

export interface WorkloadConnectionsResponse {
  workload_id: string;
  workload: WorkloadItem;
  observation_window: TimeWindowMeta;
  outbound: GraphEdge[];
  inbound: GraphEdge[];
  notice: string;
}

export interface ResourceItem {
  id: string;
  cluster_id: string;
  uid: string;
  api_version: string;
  kind: string;
  namespace?: string;
  name: string;
  resource_version: string;
  labels?: Record<string, string>;
  status: 'active' | 'deleted';
  first_seen_at: string;
  last_updated_at: string;
  deleted_at?: string | null;
  resource?: unknown;
}

export interface ResourceHistoryEntry {
  id: number;
  uid: string;
  event_type: 'SNAPSHOT' | 'ADDED' | 'MODIFIED' | 'DELETED' | string;
  api_version: string;
  kind: string;
  namespace?: string;
  name: string;
  resource_version: string;
  collected_at: string;
  resource?: unknown;
}

export interface ResourceHistoryResponse {
  resource_id: string;
  history: ResourceHistoryEntry[];
  pagination: PaginationMeta;
}

export interface WorkloadConfigurationResponse {
  workload_id: string;
  workload: WorkloadItem;
  resource: ResourceItem;
  configuration: unknown;
}

export interface WorkloadPodsResponse {
  workload_id: string;
  pods: PodDetail[];
  total: number;
}

export interface WorkloadServicesResponse {
  workload_id: string;
  candidate_services: ServiceSummary[];
  total: number;
  notice: string;
}

export interface PolicyItem {
  id: string;
  cluster_id: string;
  uid: string;
  api_version: string;
  kind: 'NetworkPolicy' | 'CiliumNetworkPolicy' | 'CiliumClusterwideNetworkPolicy' | string;
  namespace?: string;
  name: string;
  policy_types?: string[];
  selector?: unknown;
  ingress_rules?: unknown;
  egress_rules?: unknown;
  candidate_workloads: WorkloadItem[];
  candidate_association_notice: string;
  configuration?: unknown;
  last_updated_at: string;
}

export interface PoliciesListResponse {
  policies: PolicyItem[];
  pagination: PaginationMeta;
  candidate_association_notice: string;
}

export interface CandidatePolicySummary {
  uid: string;
  api_version: string;
  kind: string;
  namespace?: string;
  name: string;
  selector_match_hint: boolean;
  policy_spec?: unknown;
}

export interface WorkloadPoliciesResponse {
  workload_id: string;
  workload: WorkloadItem;
  candidate_policies: CandidatePolicySummary[];
  total: number;
  candidate_association_notice: string;
}

export interface ANLPeerEntry {
  peer: string;
  peer_kind?: string;
  namespace?: string;
  endpoint_type: string;
  endpoint_key: string;
  protocol: string;
  destination_port?: number | null;
  forwarded_observations: number;
  dropped_observations: number;
  drop_reasons?: Record<string, number>;
  observed_dns_names?: string[];
  direction?: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AggregatedNetworkLog {
  schema_version: string;
  workload: {
    cluster_id: string;
    namespace: string;
    kind: string;
    name: string;
    controller_uid?: string;
  };
  observation_window: ObservationPeriod;
  inbound: ANLPeerEntry[];
  outbound: ANLPeerEntry[];
  external_destinations: ANLPeerEntry[];
  infrastructure: ANLPeerEntry[];
  dropped_attempts: ANLPeerEntry[];
  unresolved_relationships: ANLPeerEntry[];
  collection_health: CollectionHealthSummary;
  configuration_references: Array<{ kind: string; namespace?: string; name: string; uid?: string }>;
  caveat: string;
}

export interface WorkloadSecurityContext {
  schema_version: string;
  generated_at: string;
  workload: {
    id: number;
    cluster_id: string;
    namespace: string;
    kind: string;
    name: string;
    controller_uid?: string;
    workload_key: string;
    labels?: Record<string, string>;
  };
  observation_window: ObservationPeriod;
  configuration?: unknown;
  associated_pods: Array<{
    uid: string;
    name: string;
    namespace: string;
    pod_ip?: string;
    node_name?: string;
    phase?: string;
    container_images?: string[];
  }>;
  candidate_services: ServiceSummary[];
  candidate_policies: CandidatePolicySummary[];
  aggregated_network_logs: AggregatedNetworkLog;
  configuration_history: ResourceHistoryEntry[];
  collection_health: CollectionHealthSummary;
  policy_evaluation_notice: string;
}

export interface TableStorageInfo {
  table_name: string;
  total_bytes: number;
  total_size: string;
  row_count: number;
}

export interface SystemStatusResponse {
  checked_at: string;
  cluster_id: string;
  api_available: boolean;
  database_connected: boolean;
  database_read_only: boolean;
  collection: {
    status: 'active' | 'stale' | 'disconnected' | 'unknown' | string;
    last_observed_event_at?: string;
    last_collected_at?: string;
    seconds_since_last_observation?: number;
  };
  inventory: {
    status: 'synced' | 'stale' | 'unsynced' | string;
    last_successful_sync?: string;
    active_resource_count: number;
    active_workload_count: number;
  };
  processing: {
    status: 'healthy' | 'backlog' | 'idle' | string;
    unnormalized_raw_flows: number;
    unaggregated_normalized_flows: number;
    unresolved_identities: number;
  };
  storage: {
    status: 'ok' | 'warning' | 'critical' | 'unknown' | string;
    database_size_bytes: number;
    database_size_human: string;
    budget_bytes: number;
    usage_pct: number;
    tables: TableStorageInfo[];
    note: string;
  };
  historical_coverage: {
    oldest_raw_event_at?: string;
    oldest_normalized_flow_at?: string;
    oldest_aggregated_edge_at?: string;
    newest_observation_at?: string;
    oldest_resource_history_at?: string;
  };
  health_counters_24h: CollectionHealthSummary;
  audit?: {
    status: 'active' | 'stale' | 'disconnected' | 'unknown' | string;
    last_observed_audit_at?: string;
    seconds_since_last_audit?: number;
    audit_events_last_hour: number;
    unnormalized_audit_events: number;
    unaggregated_audit_events: number;
    audit_dropped_24h: number;
    oldest_raw_audit_at?: string;
    oldest_normalized_audit_at?: string;
    oldest_aggregated_audit_at?: string;
  };
}

// ---- Phase 7B: RBAC & Audit Types ----

export interface RBACPolicyRule {
  apiGroups?: string[];
  resources?: string[];
  resourceNames?: string[];
  verbs?: string[];
  nonResourceURLs?: string[];
}

export interface RBACSubject {
  kind: string;
  apiGroup?: string;
  name: string;
  namespace?: string;
}

export interface RBACRoleRef {
  apiGroup: string;
  kind: string;
  name: string;
}

export interface RBACRoleResource {
  id: string;
  cluster_id: string;
  uid: string;
  kind: 'Role' | 'ClusterRole' | string;
  namespace?: string;
  name: string;
  resource_version?: string;
  labels?: Record<string, string>;
  rules: RBACPolicyRule[];
  is_aggregated: boolean;
  aggregated_from_roles?: string[];
  is_system_managed: boolean;
  last_updated_at: string;
  configuration?: unknown;
  binding_count?: number;
  bound_subjects_count?: number;
}

export interface RBACBindingResource {
  id: string;
  cluster_id: string;
  uid: string;
  kind: 'RoleBinding' | 'ClusterRoleBinding' | string;
  namespace?: string;
  name: string;
  resource_version?: string;
  role_ref: RBACRoleRef;
  subjects: RBACSubject[];
  last_updated_at: string;
  configuration?: unknown;
}

export interface AssociatedWorkloadRef {
  workload_id: string;
  namespace: string;
  kind: string;
  name: string;
  is_default_sa: boolean;
  first_seen_at: string;
  last_seen_at: string;
  status: string;
}

export interface ServiceAccountSummary {
  id: string;
  cluster_id: string;
  uid?: string;
  namespace: string;
  name: string;
  principal_name: string;
  status: string;
  associated_workloads: AssociatedWorkloadRef[];
  shared_workload_ambiguity: boolean;
  binding_count: number;
  granted_rule_count: number;
  observed_authorized_ops: number;
  observed_denied_ops: number;
  finding_count: number;
  high_risk_finding_count: number;
  last_updated_at?: string;
}

export interface PermissionSource {
  binding_id: string;
  binding_kind: string;
  binding_namespace?: string;
  binding_name: string;
  role_id: string;
  role_kind: string;
  role_namespace?: string;
  role_name: string;
  scope_namespace: string;
  matched_via: string;
  shared_subjects?: RBACSubject[];
  is_shared_role: boolean;
  is_system_role: boolean;
  aggregated_from?: string[];
}

export interface GrantedPermission {
  api_group: string;
  resource: string;
  subresource?: string;
  verb: string;
  resource_names?: string[];
  non_resource_url?: string;
  namespace_scope: string;
  has_wildcard: boolean;
  sources: PermissionSource[];
  source_count: number;
}

export interface PermissionInventory {
  service_account_id: string;
  principal_name: string;
  namespace: string;
  service_account_name: string;
  bindings: RBACBindingResource[];
  roles: RBACRoleResource[];
  granted_permissions: GrantedPermission[];
  shared_role_warnings?: string[];
  unresolved_references?: string[];
  semantics_notice: string;
}

export interface RBACFinding {
  id: string;
  category: string;
  severity: 'high' | 'medium' | 'low' | 'info' | string;
  title: string;
  description: string;
  service_account_id?: string;
  namespace?: string;
  role_ref?: string;
  binding_ref?: string;
  evidence_ids?: string[];
  requires_context: boolean;
}

export interface AALEntry {
  api_group: string;
  resource: string;
  subresource?: string;
  resource_name?: string;
  verb: string;
  target_namespace?: string;
  is_non_resource?: boolean;
  non_resource_url?: string;
  authorized_count: number;
  denied_count: number;
  auth_failed_count?: number;
  api_error_count?: number;
  unknown_count?: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AALReductionStats {
  raw_audit_records: number;
  distinct_api_requests: number;
  aggregated_tuples: number;
  raw_json_bytes: number;
  aggregated_json_bytes: number;
  byte_reduction_pct: number;
  estimated_raw_tokens: number;
  estimated_aggregated_tokens: number;
  token_estimate_note: string;
}

export interface AggregatedAuditLog {
  schema_version: string;
  cluster_id: string;
  service_account_id: string;
  principal_name: string;
  namespace: string;
  service_account_name: string;
  window_start: string;
  window_end: string;
  attribution_ambiguous: boolean;
  associated_workload_count: number;
  authorized_operations: AALEntry[];
  denied_operations: AALEntry[];
  other_operations?: AALEntry[];
  reduction_stats: AALReductionStats;
  caveat: string;
}

export interface PermissionComparison {
  granted_and_observed: GrantedPermission[];
  granted_not_observed: GrantedPermission[];
  observed_denied: AALEntry[];
  note: string;
}

export interface RBACSecurityContext {
  schema_version: string;
  generated_at: string;
  cluster_id: string;
  identity: ServiceAccountSummary;
  service_account_configuration?: unknown;
  workload_configurations?: unknown[];
  permission_inventory: PermissionInventory;
  aggregated_audit_logs: AggregatedAuditLog;
  permission_comparison: PermissionComparison;
  security_findings: RBACFinding[];
  configuration_history: Array<{
    id: number;
    uid: string;
    event_type: string;
    kind: string;
    namespace?: string;
    name: string;
    resource_version: string;
    collected_at: string;
  }>;
  collection_quality: {
    status: string;
    last_observed_audit_at?: string;
    unnormalized_audit_events: number;
    unaggregated_audit_events: number;
    audit_dropped_24h: number;
    window_start: string;
    window_end: string;
  };
}

export interface AuditEventRow {
  id: number;
  audit_event_id: number;
  cluster_id: string;
  audit_id: string;
  stage: string;
  principal_type: string;
  principal_name: string;
  impersonated_user?: string;
  service_account_namespace?: string;
  service_account_name?: string;
  is_non_resource: boolean;
  non_resource_url?: string;
  api_group: string;
  resource: string;
  subresource?: string;
  resource_name?: string;
  verb: string;
  target_namespace?: string;
  authorization_decision: string;
  authorization_reason?: string;
  response_code: number;
  observed_at: string;
  original_event?: unknown;
  raw_event_retained?: boolean;
}
