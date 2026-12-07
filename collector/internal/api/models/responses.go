package models

import (
	"encoding/json"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

// ErrorBody is the standardized structured error payload returned across all API endpoints.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse wraps ErrorBody for consistent JSON error formatting.
type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

// PaginationMeta reports pagination bounds for list endpoints.
type PaginationMeta struct {
	Limit   int  `json:"limit"`
	Offset  int  `json:"offset"`
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

// TimeWindowMeta reports the effective UTC query window and data precision.
type TimeWindowMeta struct {
	Start             time.Time  `json:"start"`
	End               time.Time  `json:"end"`
	Resolution        string     `json:"resolution"`
	ExactCoverageFrom *time.Time `json:"exact_coverage_from,omitempty"`
	CoarseBucketSize  string     `json:"coarse_bucket_size,omitempty"`
}

// ClusterSummary describes a discovered cluster in /api/v1/clusters.
type ClusterSummary struct {
	ClusterID           string     `json:"cluster_id"`
	ActiveWorkloads     int        `json:"active_workloads"`
	ActivePods          int        `json:"active_pods"`
	ActivePolicies      int        `json:"active_policies"`
	EarliestObservation *time.Time `json:"earliest_observation,omitempty"`
	LatestObservation   *time.Time `json:"latest_observation,omitempty"`
}

// NamespaceSummary describes a namespace in /api/v1/clusters/{clusterId}/namespaces.
type NamespaceSummary struct {
	Name            string `json:"name"`
	ActiveWorkloads int    `json:"active_workloads"`
	ActivePods      int    `json:"active_pods"`
	ActivePolicies  int    `json:"active_policies"`
	Deleted         bool   `json:"deleted"`
}

// ClusterOverviewResponse powers /api/v1/clusters/{clusterId}/overview.
type ClusterOverviewResponse struct {
	ClusterID                   string                         `json:"cluster_id"`
	GeneratedAt                 time.Time                      `json:"generated_at"`
	ObservationWindow           TimeWindowMeta                 `json:"observation_window"`
	Namespaces                  []string                       `json:"namespaces"`
	ActiveWorkloads             int                            `json:"active_workloads"`
	TotalKnownWorkloads         int                            `json:"total_known_workloads"`
	ActivePods                  int                            `json:"active_pods"`
	ObservedRelationships       int                            `json:"observed_relationships"`
	InternalRelationships       int                            `json:"internal_relationships"`
	ExternalRelationships       int                            `json:"external_relationships"`
	InfrastructureRelationships int                            `json:"infrastructure_relationships"`
	ForwardedObservations       int64                          `json:"forwarded_observations"`
	DroppedObservations         int64                          `json:"dropped_observations"`
	ExistingPolicyCount         int                            `json:"existing_policy_count"`
	CollectionStatus            string                         `json:"collection_status"`
	ProcessingStatus            string                         `json:"processing_status"`
	LastResourceSyncAt          *time.Time                     `json:"last_resource_sync_at,omitempty"`
	AvailableObservationPeriod  *aggregation.ObservationWindow `json:"available_observation_period,omitempty"`
	CountDefinitions            map[string]string              `json:"count_definitions"`
	Caveats                     []string                       `json:"caveats"`
}

// WorkloadItem is the stable API representation of a logical Kubernetes workload.
type WorkloadItem struct {
	ID                     string            `json:"id"`
	ClusterID              string            `json:"cluster_id"`
	Namespace              string            `json:"namespace"`
	Name                   string            `json:"name"`
	Kind                   string            `json:"kind"`
	ControllerUID          string            `json:"controller_uid,omitempty"`
	WorkloadKey            string            `json:"workload_key"`
	Labels                 map[string]string `json:"labels,omitempty"`
	Status                 string            `json:"status"` // "active" or "deleted"
	FirstObservedAt        time.Time         `json:"first_observed_at"`
	LastObservedAt         time.Time         `json:"last_observed_at"`
	DeletedAt              *time.Time        `json:"deleted_at,omitempty"`
	ConfigurationAvailable bool              `json:"configuration_available"`
	ActivePodCount         int               `json:"active_pod_count"`
}

// WorkloadDetailResponse powers /api/v1/workloads/{workloadId}.
type WorkloadDetailResponse struct {
	Workload             WorkloadItem                     `json:"workload"`
	AssociatedPods       []PodDetail                      `json:"associated_pods"`
	CandidateServices    []securitycontext.ServiceSummary `json:"candidate_services"`
	CandidatePolicyCount int                              `json:"candidate_policy_count"`
	CommunicationSummary WorkloadCommSummary              `json:"communication_summary"`
	ObservationWindow    TimeWindowMeta                   `json:"observation_window"`
}

// WorkloadCommSummary summarizes observed traffic counts for a single workload.
type WorkloadCommSummary struct {
	InboundRelationships  int   `json:"inbound_relationships"`
	OutboundRelationships int   `json:"outbound_relationships"`
	ExternalDestinations  int   `json:"external_destinations"`
	ForwardedObservations int64 `json:"forwarded_observations"`
	DroppedObservations   int64 `json:"dropped_observations"`
}

// PodDetail extends PodSummary with container resource requests/limits and security contexts.
type PodDetail struct {
	UID                string            `json:"uid"`
	Name               string            `json:"name"`
	Namespace          string            `json:"namespace"`
	PodIP              string            `json:"pod_ip,omitempty"`
	NodeName           string            `json:"node_name,omitempty"`
	Phase              string            `json:"phase,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
	Containers         []ContainerDetail `json:"containers,omitempty"`
	PodSecurityContext json.RawMessage   `json:"pod_security_context,omitempty"`
	FirstSeenAt        time.Time         `json:"first_seen_at"`
	LastUpdatedAt      time.Time         `json:"last_updated_at"`
	DeletedAt          *time.Time        `json:"deleted_at,omitempty"`
}

// ContainerDetail exposes sanitized container runtime attributes for workload inspection.
type ContainerDetail struct {
	Name            string          `json:"name"`
	Image           string          `json:"image"`
	Ports           json.RawMessage `json:"ports,omitempty"`
	Resources       json.RawMessage `json:"resources,omitempty"`
	SecurityContext json.RawMessage `json:"security_context,omitempty"`
}

// GraphNode is directly consumable by Cytoscape.js while preserving rich endpoint metadata.
type GraphNode struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Namespace     string            `json:"namespace,omitempty"`
	Kind          string            `json:"kind,omitempty"`
	Type          string            `json:"type"` // workload, standalone_pod, infrastructure, node_host, external_ip, external_domain, unknown
	WorkloadID    string            `json:"workload_id,omitempty"`
	ControllerUID string            `json:"controller_uid,omitempty"`
	Status        string            `json:"status,omitempty"` // active, deleted, external, infrastructure
	Labels        map[string]string `json:"labels,omitempty"`
	DNSNames      []string          `json:"dns_names,omitempty"`
	ExternalIP    string            `json:"external_ip,omitempty"`
	HasTraffic    bool              `json:"has_traffic"`
}

// GraphEdge represents a directed protocol/port relationship between two GraphNodes.
type GraphEdge struct {
	ID                       string           `json:"id"`
	Source                   string           `json:"source"`
	Target                   string           `json:"target"`
	Protocol                 string           `json:"protocol"`
	DestinationPort          *int             `json:"destination_port,omitempty"`
	ForwardedObservations    int64            `json:"forwarded_observations"`
	DroppedObservations      int64            `json:"dropped_observations"`
	OtherVerdictObservations int64            `json:"other_verdict_observations,omitempty"`
	DropReasons              map[string]int64 `json:"drop_reasons,omitempty"`
	ObservedDNSNames         []string         `json:"observed_dns_names,omitempty"`
	HasUncertainOrigin       bool             `json:"has_uncertain_origin"`
	CrossNamespace           bool             `json:"cross_namespace"`
	IsExternal               bool             `json:"is_external"`
	FirstSeen                time.Time        `json:"first_seen"`
	LastSeen                 time.Time        `json:"last_seen"`
}

// GraphMetadata describes the observation window, freshness, limits, and caveats of a graph response.
type GraphMetadata struct {
	ClusterID            string                          `json:"cluster_id"`
	GeneratedAt          time.Time                       `json:"generated_at"`
	LatestObservationAt  *time.Time                      `json:"latest_observation_at,omitempty"`
	ObservationWindow    TimeWindowMeta                  `json:"observation_window"`
	NodeCount            int                             `json:"node_count"`
	EdgeCount            int                             `json:"edge_count"`
	Truncated            bool                            `json:"truncated"`
	CollectionHealth     aggregation.ANLCollectionHealth `json:"collection_health"`
	TelemetryLimitations []string                        `json:"telemetry_limitations"`
	Caveat               string                          `json:"caveat"`
}

// GraphResponse is the Cytoscape.js-ready response for GET /api/v1/graph.
type GraphResponse struct {
	Nodes    []GraphNode   `json:"nodes"`
	Edges    []GraphEdge   `json:"edges"`
	Metadata GraphMetadata `json:"metadata"`
}

// EdgeDetailResponse powers GET /api/v1/edges/{edgeId}.
type EdgeDetailResponse struct {
	Edge                 GraphEdge                         `json:"edge"`
	SourceNode           GraphNode                         `json:"source_node"`
	TargetNode           GraphNode                         `json:"target_node"`
	ObservationWindow    TimeWindowMeta                    `json:"observation_window"`
	RepresentativeFlows  []securitycontext.FlowObservation `json:"representative_flows"`
	TelemetryLimitations []string                          `json:"telemetry_limitations"`
	Notice               string                            `json:"notice"`
}

// ResourceItem represents a sanitized Kubernetes or Cilium resource in /api/v1/resources.
type ResourceItem struct {
	ID              string            `json:"id"`
	ClusterID       string            `json:"cluster_id"`
	UID             string            `json:"uid"`
	APIVersion      string            `json:"api_version"`
	Kind            string            `json:"kind"`
	Namespace       string            `json:"namespace,omitempty"`
	Name            string            `json:"name"`
	ResourceVersion string            `json:"resource_version"`
	Labels          map[string]string `json:"labels,omitempty"`
	Status          string            `json:"status"`
	FirstSeenAt     time.Time         `json:"first_seen_at"`
	LastUpdatedAt   time.Time         `json:"last_updated_at"`
	DeletedAt       *time.Time        `json:"deleted_at,omitempty"`
	Resource        json.RawMessage   `json:"resource,omitempty"`
}

// PolicyItem exposes an inspected NetworkPolicy, CiliumNetworkPolicy, or CiliumClusterwideNetworkPolicy.
type PolicyItem struct {
	ID                 string          `json:"id"`
	ClusterID          string          `json:"cluster_id"`
	UID                string          `json:"uid"`
	APIVersion         string          `json:"api_version"`
	Kind               string          `json:"kind"`
	Namespace          string          `json:"namespace,omitempty"`
	Name               string          `json:"name"`
	PolicyTypes        []string        `json:"policy_types,omitempty"`
	Selector           json.RawMessage `json:"selector,omitempty"`
	IngressRules       json.RawMessage `json:"ingress_rules,omitempty"`
	EgressRules        json.RawMessage `json:"egress_rules,omitempty"`
	CandidateWorkloads []WorkloadItem  `json:"candidate_workloads"`
	CandidateNotice    string          `json:"candidate_association_notice"`
	Configuration      json.RawMessage `json:"configuration,omitempty"`
	LastUpdatedAt      time.Time       `json:"last_updated_at"`
}

// TableStorageInfo reports per-table size and approximate row counts.
type TableStorageInfo struct {
	TableName  string `json:"table_name"`
	TotalBytes int64  `json:"total_bytes"`
	TotalSize  string `json:"total_size"`
	RowCount   int64  `json:"row_count"`
}

// SystemStatusResponse powers GET /api/v1/status, explicitly separating API health
// from collector, inventory sync, processing backlog, and storage capacity health.
type SystemStatusResponse struct {
	CheckedAt          time.Time                       `json:"checked_at"`
	ClusterID          string                          `json:"cluster_id"`
	APIAvailable       bool                            `json:"api_available"`
	DatabaseConnected  bool                            `json:"database_connected"`
	DatabaseReadOnly   bool                            `json:"database_read_only"`
	Collection         CollectionStatusDetail          `json:"collection"`
	Inventory          InventoryStatusDetail           `json:"inventory"`
	Processing         ProcessingStatusDetail          `json:"processing"`
	Storage            StorageStatusDetail             `json:"storage"`
	HistoricalCoverage HistoricalCoverageDetail        `json:"historical_coverage"`
	HealthCounters24h  aggregation.ANLCollectionHealth `json:"health_counters_24h"`
	Audit              *AuditStatusDetail              `json:"audit,omitempty"`
}

type AuditStatusDetail struct {
	Status                   string     `json:"status"` // "active", "stale", "disconnected", "no_data"
	LastObservedAuditAt      *time.Time `json:"last_observed_audit_at,omitempty"`
	SecondsSinceLastAudit    *int64     `json:"seconds_since_last_audit,omitempty"`
	AuditEventsLastHour      int64      `json:"audit_events_last_hour"`
	UnnormalizedAuditEvents  int64      `json:"unnormalized_audit_events"`
	UnaggregatedAuditEvents  int64      `json:"unaggregated_audit_events"`
	AuditDropped24h          int64      `json:"audit_dropped_24h"`
	OldestRawAuditAt         *time.Time `json:"oldest_raw_audit_at,omitempty"`
	OldestNormalizedAuditAt  *time.Time `json:"oldest_normalized_audit_at,omitempty"`
	OldestAggregatedAuditAt  *time.Time `json:"oldest_aggregated_audit_at,omitempty"`
}

type CollectionStatusDetail struct {
	Status              string     `json:"status"` // "active", "stale", "disconnected", "unknown"
	LastObservedEventAt *time.Time `json:"last_observed_event_at,omitempty"`
	LastCollectedAt     *time.Time `json:"last_collected_at,omitempty"`
	SecondsSinceLastObs *int64     `json:"seconds_since_last_observation,omitempty"`
}

type InventoryStatusDetail struct {
	Status              string     `json:"status"` // "synced", "stale", "unsynced"
	LastSuccessfulSync  *time.Time `json:"last_successful_sync,omitempty"`
	ActiveResourceCount int        `json:"active_resource_count"`
	ActiveWorkloadCount int        `json:"active_workload_count"`
}

type ProcessingStatusDetail struct {
	Status                string `json:"status"` // "healthy", "backlog", "idle"
	UnnormalizedRawFlows  int64  `json:"unnormalized_raw_flows"`
	UnaggregatedNormFlows int64  `json:"unaggregated_normalized_flows"`
	UnresolvedIdentities  int64  `json:"unresolved_identities"`
}

type StorageStatusDetail struct {
	Status            string             `json:"status"` // "ok", "warning", "critical"
	DatabaseSizeBytes int64              `json:"database_size_bytes"`
	DatabaseSizeHuman string             `json:"database_size_human"`
	BudgetBytes       int64              `json:"budget_bytes"`
	UsagePct          float64            `json:"usage_pct"`
	Tables            []TableStorageInfo `json:"tables"`
	Note              string             `json:"note"`
}

type HistoricalCoverageDetail struct {
	OldestRawEventAt        *time.Time `json:"oldest_raw_event_at,omitempty"`
	OldestNormalizedFlowAt  *time.Time `json:"oldest_normalized_flow_at,omitempty"`
	OldestAggregatedEdgeAt  *time.Time `json:"oldest_aggregated_edge_at,omitempty"`
	NewestObservationAt     *time.Time `json:"newest_observation_at,omitempty"`
	OldestResourceHistoryAt *time.Time `json:"oldest_resource_history_at,omitempty"`
}
