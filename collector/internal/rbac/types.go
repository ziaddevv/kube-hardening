package rbac

import (
	"encoding/json"
	"time"
)

// PolicyRule mirrors rbac.authorization.k8s.io/v1 PolicyRule.
type PolicyRule struct {
	APIGroups       []string `json:"apiGroups,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	ResourceNames   []string `json:"resourceNames,omitempty"`
	Verbs           []string `json:"verbs,omitempty"`
	NonResourceURLs []string `json:"nonResourceURLs,omitempty"`
}

// Subject mirrors rbac.authorization.k8s.io/v1 Subject.
type Subject struct {
	Kind      string `json:"kind"`
	APIGroup  string `json:"apiGroup,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// RoleRef mirrors rbac.authorization.k8s.io/v1 RoleRef.
type RoleRef struct {
	APIGroup string `json:"apiGroup"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
}

// RoleResource represents an active or historical Role or ClusterRole from inventory.
type RoleResource struct {
	ID                     string            `json:"id"`
	ClusterID              string            `json:"cluster_id"`
	UID                    string            `json:"uid"`
	Kind                   string            `json:"kind"` // Role | ClusterRole
	Namespace              string            `json:"namespace,omitempty"`
	Name                   string            `json:"name"`
	ResourceVersion        string            `json:"resource_version,omitempty"`
	Labels                 map[string]string `json:"labels,omitempty"`
	Rules                  []PolicyRule      `json:"rules"`
	IsAggregated           bool              `json:"is_aggregated"`
	AggregatedFromRoles    []string          `json:"aggregated_from_roles,omitempty"`
	IsSystemManaged        bool              `json:"is_system_managed"`
	LastUpdatedAt          time.Time         `json:"last_updated_at"`
	RawConfiguration       json.RawMessage   `json:"configuration,omitempty"`
	BindingCount           int               `json:"binding_count,omitempty"`
	BoundSubjectsCount     int               `json:"bound_subjects_count,omitempty"`
}

// BindingResource represents a RoleBinding or ClusterRoleBinding from inventory.
type BindingResource struct {
	ID              string          `json:"id"`
	ClusterID       string          `json:"cluster_id"`
	UID             string          `json:"uid"`
	Kind            string          `json:"kind"` // RoleBinding | ClusterRoleBinding
	Namespace       string          `json:"namespace,omitempty"`
	Name            string          `json:"name"`
	ResourceVersion string          `json:"resource_version,omitempty"`
	RoleRef         RoleRef         `json:"role_ref"`
	Subjects        []Subject       `json:"subjects"`
	LastUpdatedAt   time.Time       `json:"last_updated_at"`
	RawConfiguration json.RawMessage `json:"configuration,omitempty"`
}

// AssociatedWorkload describes a workload referencing a ServiceAccount.
type AssociatedWorkload struct {
	WorkloadID   string    `json:"workload_id"`
	Namespace    string    `json:"namespace"`
	Kind         string    `json:"kind"`
	Name         string    `json:"name"`
	IsDefaultSA  bool      `json:"is_default_sa"`
	FirstSeenAt  time.Time `json:"first_seen_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	Status       string    `json:"status"`
}

// ServiceAccountSummary summarizes a Kubernetes ServiceAccount and its identity context.
type ServiceAccountSummary struct {
	ID                         string               `json:"id"` // <cluster>:<namespace>:<name>
	ClusterID                  string               `json:"cluster_id"`
	UID                        string               `json:"uid,omitempty"`
	Namespace                  string               `json:"namespace"`
	Name                       string               `json:"name"`
	PrincipalName              string               `json:"principal_name"` // system:serviceaccount:<ns>:<name>
	Status                     string               `json:"status"`         // active | deleted | audit_only
	AssociatedWorkloads        []AssociatedWorkload `json:"associated_workloads"`
	SharedWorkloadAmbiguity    bool                 `json:"shared_workload_ambiguity"`
	BindingCount               int                  `json:"binding_count"`
	GrantedRuleCount           int                  `json:"granted_rule_count"`
	ObservedAuthorizedOps      int64                `json:"observed_authorized_ops"`
	ObservedDeniedOps          int64                `json:"observed_denied_ops"`
	FindingCount               int                  `json:"finding_count"`
	HighRiskFindingCount       int                  `json:"high_risk_finding_count"`
	LastUpdatedAt              *time.Time           `json:"last_updated_at,omitempty"`
}

// PermissionSource traces where a granted permission originates.
type PermissionSource struct {
	BindingID       string    `json:"binding_id"`
	BindingKind     string    `json:"binding_kind"`
	BindingNamespace string   `json:"binding_namespace,omitempty"`
	BindingName     string    `json:"binding_name"`
	RoleID          string    `json:"role_id"`
	RoleKind        string    `json:"role_kind"`
	RoleNamespace   string    `json:"role_namespace,omitempty"`
	RoleName        string    `json:"role_name"`
	ScopeNamespace  string    `json:"scope_namespace"` // "" means cluster-wide
	MatchedVia      string    `json:"matched_via"`     // service_account | user | group:system:serviceaccounts:<ns> | group:system:serviceaccounts
	SharedSubjects  []Subject `json:"shared_subjects,omitempty"`
	IsSharedRole    bool      `json:"is_shared_role"`
	IsSystemRole    bool      `json:"is_system_role"`
	AggregatedFrom  []string  `json:"aggregated_from,omitempty"`
}

// GrantedPermission represents a normalized permission tuple granted by one or more RBAC sources.
type GrantedPermission struct {
	APIGroup        string             `json:"api_group"`
	Resource        string             `json:"resource"`
	Subresource     string             `json:"subresource,omitempty"`
	Verb            string             `json:"verb"`
	ResourceNames   []string           `json:"resource_names,omitempty"`
	NonResourceURL  string             `json:"non_resource_url,omitempty"`
	NamespaceScope  string             `json:"namespace_scope"` // "" means cluster-wide
	HasWildcard     bool               `json:"has_wildcard"`
	Sources         []PermissionSource `json:"sources"`
	SourceCount     int                `json:"source_count"`
}

// PermissionInventory holds all resolved RBAC bindings, roles, granted permissions, and caveats.
type PermissionInventory struct {
	ServiceAccountID        string              `json:"service_account_id"`
	PrincipalName           string              `json:"principal_name"`
	Namespace               string              `json:"namespace"`
	ServiceAccountName      string              `json:"service_account_name"`
	Bindings                []BindingResource   `json:"bindings"`
	Roles                   []RoleResource      `json:"roles"`
	GrantedPermissions      []GrantedPermission `json:"granted_permissions"`
	SharedRoleWarnings      []string            `json:"shared_role_warnings,omitempty"`
	UnresolvedReferences    []string            `json:"unresolved_references,omitempty"`
	SemanticsNotice         string              `json:"semantics_notice"`
}

// RBACFinding represents a deterministic preliminary security finding requiring contextual review.
type RBACFinding struct {
	ID               string   `json:"id"`
	Category         string   `json:"category"`
	Severity         string   `json:"severity"` // high | medium | low | info
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	ServiceAccountID string   `json:"service_account_id,omitempty"`
	Namespace        string   `json:"namespace,omitempty"`
	RoleRef          string   `json:"role_ref,omitempty"`
	BindingRef       string   `json:"binding_ref,omitempty"`
	EvidenceIDs      []string `json:"evidence_ids,omitempty"`
	RequiresContext  bool     `json:"requires_context"`
}

// AALEntry is a single preserved permission tuple in an Aggregated Audit Log.
type AALEntry struct {
	APIGroup        string    `json:"api_group"`
	Resource        string    `json:"resource"`
	Subresource     string    `json:"subresource,omitempty"`
	ResourceName    string    `json:"resource_name,omitempty"`
	Verb            string    `json:"verb"`
	TargetNamespace string    `json:"target_namespace,omitempty"`
	IsNonResource   bool      `json:"is_non_resource,omitempty"`
	NonResourceURL  string    `json:"non_resource_url,omitempty"`
	AuthorizedCount int64     `json:"authorized_count"`
	DeniedCount     int64     `json:"denied_count"`
	AuthFailedCount int64     `json:"auth_failed_count,omitempty"`
	APIErrorCount   int64     `json:"api_error_count,omitempty"`
	UnknownCount    int64     `json:"unknown_count,omitempty"`
	FirstSeenAt     time.Time `json:"first_seen_at"`
	LastSeenAt      time.Time `json:"last_seen_at"`
}

// AALReductionStats reports KubeGuard-style raw vs aggregated log compression measurements.
type AALReductionStats struct {
	RawAuditRecords         int64   `json:"raw_audit_records"`
	DistinctAPIRequests     int64   `json:"distinct_api_requests"`
	AggregatedTuples        int     `json:"aggregated_tuples"`
	RawJSONBytes            int64   `json:"raw_json_bytes"`
	AggregatedJSONBytes     int64   `json:"aggregated_json_bytes"`
	ByteReductionPct        float64 `json:"byte_reduction_pct"`
	EstimatedRawTokens      int64   `json:"estimated_raw_tokens"`
	EstimatedAggTokens      int64   `json:"estimated_aggregated_tokens"`
	TokenEstimateNote       string  `json:"token_estimate_note"`
}

// AggregatedAuditLog is the KubeGuard-inspired compact runtime API activity summary for a principal.
type AggregatedAuditLog struct {
	SchemaVersion           string            `json:"schema_version"`
	ClusterID               string            `json:"cluster_id"`
	ServiceAccountID        string            `json:"service_account_id"`
	PrincipalName           string            `json:"principal_name"`
	Namespace               string            `json:"namespace"`
	ServiceAccountName      string            `json:"service_account_name"`
	WindowStart             time.Time         `json:"window_start"`
	WindowEnd               time.Time         `json:"window_end"`
	AttributionAmbiguous    bool              `json:"attribution_ambiguous"`
	AssociatedWorkloadCount int               `json:"associated_workload_count"`
	AuthorizedOperations    []AALEntry        `json:"authorized_operations"`
	DeniedOperations        []AALEntry        `json:"denied_operations"`
	OtherOperations         []AALEntry        `json:"other_operations,omitempty"`
	ReductionStats          AALReductionStats `json:"reduction_stats"`
	Caveat                  string            `json:"caveat"`
}

// PermissionComparison explicitly separates granted+observed, granted-not-observed, and denied requests.
type PermissionComparison struct {
	GrantedAndObserved []GrantedPermission `json:"granted_and_observed"`
	GrantedNotObserved []GrantedPermission `json:"granted_not_observed"`
	ObservedDenied     []AALEntry          `json:"observed_denied"`
	Note               string              `json:"note"`
}

// AuditCollectionQuality summarizes audit data completeness for the observation window.
type AuditCollectionQuality struct {
	Status                  string     `json:"status"`
	LastObservedAuditAt     *time.Time `json:"last_observed_audit_at,omitempty"`
	UnnormalizedAuditEvents int64      `json:"unnormalized_audit_events"`
	UnaggregatedAuditEvents int64      `json:"unaggregated_audit_events"`
	AuditDropped24h         int64      `json:"audit_dropped_24h"`
	WindowStart             time.Time  `json:"window_start"`
	WindowEnd               time.Time  `json:"window_end"`
}

// AuditEventRow represents an individual normalized audit operation for the Audit Log Explorer.
type AuditEventRow struct {
	ID                      int64           `json:"id"`
	AuditEventID            int64           `json:"audit_event_id"`
	ClusterID               string          `json:"cluster_id"`
	AuditID                 string          `json:"audit_id"`
	Stage                   string          `json:"stage"`
	PrincipalType           string          `json:"principal_type"`
	PrincipalName           string          `json:"principal_name"`
	ImpersonatedUser        string          `json:"impersonated_user,omitempty"`
	ServiceAccountNamespace string          `json:"service_account_namespace,omitempty"`
	ServiceAccountName      string          `json:"service_account_name,omitempty"`
	IsNonResource           bool            `json:"is_non_resource"`
	NonResourceURL          string          `json:"non_resource_url,omitempty"`
	APIGroup                string          `json:"api_group"`
	Resource                string          `json:"resource"`
	Subresource             string          `json:"subresource,omitempty"`
	ResourceName            string          `json:"resource_name,omitempty"`
	Verb                    string          `json:"verb"`
	TargetNamespace         string          `json:"target_namespace,omitempty"`
	AuthorizationDecision   string          `json:"authorization_decision"`
	AuthorizationReason     string          `json:"authorization_reason,omitempty"`
	ResponseCode            int             `json:"response_code"`
	ObservedAt              time.Time       `json:"observed_at"`
	OriginalEvent           json.RawMessage `json:"original_event,omitempty"`
	RawEventRetained        bool            `json:"raw_event_retained,omitempty"`
}

// RBACConfigChange summarizes a recent RBAC or ServiceAccount configuration event.
type RBACConfigChange struct {
	ID              int64     `json:"id"`
	UID             string    `json:"uid"`
	EventType       string    `json:"event_type"`
	Kind            string    `json:"kind"`
	Namespace       string    `json:"namespace,omitempty"`
	Name            string    `json:"name"`
	ResourceVersion string    `json:"resource_version"`
	CollectedAt     time.Time `json:"collected_at"`
}

// RBACSecurityContext is the primary structured input consumed by the RBAC hardening agent.
type RBACSecurityContext struct {
	SchemaVersion         string                 `json:"schema_version"`
	GeneratedAt           time.Time              `json:"generated_at"`
	ClusterID             string                 `json:"cluster_id"`
	Identity              ServiceAccountSummary  `json:"identity"`
	ServiceAccountConfig  json.RawMessage        `json:"service_account_configuration,omitempty"`
	WorkloadConfigs       []json.RawMessage      `json:"workload_configurations,omitempty"`
	PermissionInventory   PermissionInventory    `json:"permission_inventory"`
	AggregatedAuditLogs   AggregatedAuditLog     `json:"aggregated_audit_logs"`
	PermissionComparison  PermissionComparison   `json:"permission_comparison"`
	SecurityFindings      []RBACFinding          `json:"security_findings"`
	ConfigurationHistory  []RBACConfigChange     `json:"configuration_history"`
	CollectionQuality     AuditCollectionQuality `json:"collection_quality"`
}
