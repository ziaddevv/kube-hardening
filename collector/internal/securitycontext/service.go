package securitycontext

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kube-hardening/collector/internal/aggregation"
	"github.com/kube-hardening/collector/internal/storage/postgres"
)

// QueryService defines the internal Go query interface powering the future
// backend REST API, interactive dashboard, and LLM hardening engine tools.
type QueryService interface {
	GetWorkloadContext(ctx context.Context, req WorkloadQuery) (*WorkloadSecurityContext, error)
	ListWorkloads(ctx context.Context, clusterID, namespace string) ([]WorkloadSummary, error)
	ListCommunicationEdges(ctx context.Context, clusterID, namespace string, window aggregation.ObservationWindow) ([]aggregation.EdgeAggregate, error)
	ListWorkloadFlows(ctx context.Context, clusterID, namespace, workloadName string, window aggregation.ObservationWindow, limit int) ([]FlowObservation, error)
	ListEdgeFlows(ctx context.Context, clusterID, srcKey, dstKey, protocol string, dstPort *int, window aggregation.ObservationWindow, limit int) ([]FlowObservation, error)
	GetResourceHistory(ctx context.Context, clusterID, uid string, limit int) ([]ResourceHistoryEntry, error)
}

// WorkloadQuery specifies the target workload and observation window.
type WorkloadQuery struct {
	ClusterID    string
	Namespace    string
	WorkloadName string
	Window       aggregation.ObservationWindow
	HistoryLimit int
}

// WorkloadSummary describes a logical workload stored in the workloads table.
type WorkloadSummary struct {
	ID            int64             `json:"id"`
	ClusterID     string            `json:"cluster_id"`
	Namespace     string            `json:"namespace"`
	Kind          string            `json:"kind"`
	Name          string            `json:"name"`
	ControllerUID string            `json:"controller_uid,omitempty"`
	WorkloadKey   string            `json:"workload_key"`
	Labels        map[string]string `json:"labels,omitempty"`
	FirstSeenAt   time.Time         `json:"first_seen_at"`
	LastSeenAt    time.Time         `json:"last_seen_at"`
	DeletedAt     *time.Time        `json:"deleted_at,omitempty"`
}

// PodSummary captures sanitized runtime details for an associated Pod.
type PodSummary struct {
	UID             string            `json:"uid"`
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	PodIP           string            `json:"pod_ip,omitempty"`
	NodeName        string            `json:"node_name,omitempty"`
	Phase           string            `json:"phase,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	ContainerImages []string          `json:"container_images,omitempty"`
	FirstSeenAt     time.Time         `json:"first_seen_at"`
	LastUpdatedAt   time.Time         `json:"last_updated_at"`
	DeletedAt       *time.Time        `json:"deleted_at,omitempty"`
}

// ServiceSummary captures a Service whose selector appears to match the workload.
type ServiceSummary struct {
	UID       string            `json:"uid"`
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Type      string            `json:"type,omitempty"`
	ClusterIP string            `json:"cluster_ip,omitempty"`
	Selector  map[string]string `json:"selector,omitempty"`
	Ports     json.RawMessage   `json:"ports,omitempty"`
}

// CandidatePolicySummary captures an existing policy in the namespace/cluster
// alongside a non-authoritative selector hint (complete policy evaluation is Phase 4/5).
type CandidatePolicySummary struct {
	UID               string          `json:"uid"`
	APIVersion        string          `json:"api_version"`
	Kind              string          `json:"kind"`
	Namespace         string          `json:"namespace,omitempty"`
	Name              string          `json:"name"`
	SelectorMatchHint bool            `json:"selector_match_hint"`
	PolicySpec        json.RawMessage `json:"policy_spec,omitempty"`
}

// ResourceHistoryEntry captures a historical configuration change.
type ResourceHistoryEntry struct {
	ID              int64           `json:"id"`
	UID             string          `json:"uid"`
	EventType       string          `json:"event_type"`
	APIVersion      string          `json:"api_version"`
	Kind            string          `json:"kind"`
	Namespace       string          `json:"namespace,omitempty"`
	Name            string          `json:"name"`
	ResourceVersion string          `json:"resource_version"`
	CollectedAt     time.Time       `json:"collected_at"`
	Resource        json.RawMessage `json:"resource,omitempty"`
}

// FlowObservation is a normalized network observation returned by flow queries.
type FlowObservation struct {
	ID                int64     `json:"id"`
	NetworkEventID    int64     `json:"network_event_id"`
	ObservedAt        time.Time `json:"observed_at"`
	SrcEndpointKey    string    `json:"src_endpoint_key"`
	DstEndpointKey    string    `json:"dst_endpoint_key"`
	SrcEndpointType   string    `json:"src_endpoint_type"`
	DstEndpointType   string    `json:"dst_endpoint_type"`
	SrcIP             string    `json:"src_ip,omitempty"`
	DstIP             string    `json:"dst_ip,omitempty"`
	Protocol          string    `json:"protocol"`
	SrcPort           *int      `json:"src_port,omitempty"`
	DstPort           *int      `json:"dst_port,omitempty"`
	Verdict           string    `json:"verdict"`
	DropReason        string    `json:"drop_reason,omitempty"`
	TrafficDirection  string    `json:"traffic_direction"`
	ReplyStatus       string    `json:"reply_status"`
	SrcIdentityStatus string    `json:"src_identity_status"`
	DstIdentityStatus string    `json:"dst_identity_status"`
	DstDNSNames       []string  `json:"dst_dns_names,omitempty"`
}

// WorkloadSecurityContext aggregates all behavioral, structural, historical,
// and telemetry-health context for a single logical Kubernetes workload.
type WorkloadSecurityContext struct {
	SchemaVersion          string                           `json:"schema_version"`
	GeneratedAt            time.Time                        `json:"generated_at"`
	Workload               WorkloadSummary                  `json:"workload"`
	ObservationWindow      aggregation.ObservationWindow    `json:"observation_window"`
	Configuration          json.RawMessage                  `json:"configuration,omitempty"`
	AssociatedPods         []PodSummary                     `json:"associated_pods"`
	CandidateServices      []ServiceSummary                 `json:"candidate_services"`
	CandidatePolicies      []CandidatePolicySummary         `json:"candidate_policies"`
	AggregatedNetworkLogs  aggregation.AggregatedNetworkLog `json:"aggregated_network_logs"`
	ConfigurationHistory   []ResourceHistoryEntry           `json:"configuration_history"`
	CollectionHealth       aggregation.ANLCollectionHealth  `json:"collection_health"`
	PolicyEvaluationNotice string                           `json:"policy_evaluation_notice"`
}

// Service implements QueryService backed by PostgreSQL.
type Service struct {
	store *postgres.Store
}

// NewService constructs a PostgreSQL-backed Security Context QueryService.
func NewService(store *postgres.Store) *Service {
	return &Service{store: store}
}

func (s *Service) GetWorkloadContext(ctx context.Context, req WorkloadQuery) (*WorkloadSecurityContext, error) {
	if req.ClusterID == "" || req.Namespace == "" || req.WorkloadName == "" {
		return nil, errors.New("cluster_id, namespace, and workload_name are required")
	}
	if req.Window.End.IsZero() {
		req.Window.End = time.Now().UTC()
	}
	if req.Window.Start.IsZero() {
		req.Window.Start = req.Window.End.Add(-1 * time.Hour)
	}
	if req.HistoryLimit <= 0 {
		req.HistoryLimit = 20
	}

	// 1. Lookup logical workload (prefer active controller record if multiple UIDs exist historically).
	workload, err := s.findWorkload(ctx, req.ClusterID, req.Namespace, req.WorkloadName)
	if err != nil {
		return nil, err
	}

	// 2. Fetch current sanitized controller configuration & pod template labels.
	var configJSON json.RawMessage
	podLabels := make(map[string]string)
	for k, v := range workload.Labels {
		podLabels[k] = v
	}
	if workload.ControllerUID != "" {
		var raw []byte
		err = s.store.Pool().QueryRow(ctx, `
			SELECT resource_json FROM resources WHERE cluster_id = $1 AND uid = $2
		`, req.ClusterID, workload.ControllerUID).Scan(&raw)
		if err == nil {
			configJSON = json.RawMessage(raw)
			if tplLabels := extractPodTemplateLabels(raw); len(tplLabels) > 0 {
				podLabels = tplLabels
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("fetch workload config: %w", err)
		}
	}

	// 3. Find associated Pods, candidate Services, and candidate Policies.
	pods, err := s.findAssociatedPods(ctx, req.ClusterID, req.Namespace, workload.Name, workload.ControllerUID, podLabels)
	if err != nil {
		return nil, err
	}
	services, err := s.findCandidateServices(ctx, req.ClusterID, req.Namespace, podLabels)
	if err != nil {
		return nil, err
	}
	policies, err := s.findCandidatePolicies(ctx, req.ClusterID, req.Namespace, podLabels)
	if err != nil {
		return nil, err
	}

	// 4. Query outbound & inbound aggregated edges for this workload in the time window.
	outboundEdges, err := s.queryWorkloadEdges(ctx, req.ClusterID, req.Namespace, workload.Name, req.Window, true)
	if err != nil {
		return nil, err
	}
	inboundEdges, err := s.queryWorkloadEdges(ctx, req.ClusterID, req.Namespace, workload.Name, req.Window, false)
	if err != nil {
		return nil, err
	}

	// 5. Query collection health summary over the observation window.
	health, err := s.queryCollectionHealth(ctx, req.ClusterID, req.Window)
	if err != nil {
		return nil, err
	}

	// 6. Query workload configuration history.
	var history []ResourceHistoryEntry
	if workload.ControllerUID != "" {
		history, err = s.GetResourceHistory(ctx, req.ClusterID, workload.ControllerUID, req.HistoryLimit)
		if err != nil {
			return nil, err
		}
	}
	if history == nil {
		history = []ResourceHistoryEntry{}
	}

	// 7. Build configuration references & KubeGuard-inspired Aggregated Network Logs.
	configRefs := make([]aggregation.ConfigurationRef, 0, 1+len(services)+len(policies))
	if workload.ControllerUID != "" {
		configRefs = append(configRefs, aggregation.ConfigurationRef{
			Kind:      workload.Kind,
			Namespace: workload.Namespace,
			Name:      workload.Name,
			UID:       workload.ControllerUID,
			Relation:  "workload_controller",
		})
	}
	for _, svc := range services {
		configRefs = append(configRefs, aggregation.ConfigurationRef{
			Kind:      "Service",
			Namespace: svc.Namespace,
			Name:      svc.Name,
			UID:       svc.UID,
			Relation:  "candidate_service",
		})
	}
	for _, pol := range policies {
		configRefs = append(configRefs, aggregation.ConfigurationRef{
			Kind:      pol.Kind,
			Namespace: pol.Namespace,
			Name:      pol.Name,
			UID:       pol.UID,
			Relation:  "candidate_policy",
		})
	}

	anl := aggregation.BuildAggregatedNetworkLog(
		aggregation.WorkloadRef{
			ClusterID:     workload.ClusterID,
			Namespace:     workload.Namespace,
			Kind:          workload.Kind,
			Name:          workload.Name,
			ControllerUID: workload.ControllerUID,
		},
		req.Window,
		outboundEdges,
		inboundEdges,
		health,
		configRefs,
	)

	return &WorkloadSecurityContext{
		SchemaVersion:          "v1",
		GeneratedAt:            time.Now().UTC(),
		Workload:               *workload,
		ObservationWindow:      req.Window,
		Configuration:          configJSON,
		AssociatedPods:         pods,
		CandidateServices:      services,
		CandidatePolicies:      policies,
		AggregatedNetworkLogs:  anl,
		ConfigurationHistory:   history,
		CollectionHealth:       health,
		PolicyEvaluationNotice: "Candidate policies reflect namespace/selector associations only; authoritative effective network permission evaluation is deferred to a later phase.",
	}, nil
}

func (s *Service) ListWorkloads(ctx context.Context, clusterID, namespace string) ([]WorkloadSummary, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if strings.TrimSpace(namespace) != "" {
		rows, err = s.store.Pool().Query(ctx, `
			SELECT id, cluster_id, namespace, kind, name, controller_uid, workload_key, labels, first_seen_at, last_seen_at, deleted_at
			FROM workloads
			WHERE cluster_id = $1 AND namespace = $2
			ORDER BY namespace, kind, name, deleted_at NULLS FIRST
		`, clusterID, namespace)
	} else {
		rows, err = s.store.Pool().Query(ctx, `
			SELECT id, cluster_id, namespace, kind, name, controller_uid, workload_key, labels, first_seen_at, last_seen_at, deleted_at
			FROM workloads
			WHERE cluster_id = $1
			ORDER BY namespace, kind, name, deleted_at NULLS FIRST
		`, clusterID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []WorkloadSummary{}
	for rows.Next() {
		var w WorkloadSummary
		var labelsRaw []byte
		if err := rows.Scan(&w.ID, &w.ClusterID, &w.Namespace, &w.Kind, &w.Name, &w.ControllerUID, &w.WorkloadKey, &labelsRaw, &w.FirstSeenAt, &w.LastSeenAt, &w.DeletedAt); err != nil {
			return nil, err
		}
		if len(labelsRaw) > 0 {
			_ = json.Unmarshal(labelsRaw, &w.Labels)
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Service) ListCommunicationEdges(ctx context.Context, clusterID, namespace string, window aggregation.ObservationWindow) ([]aggregation.EdgeAggregate, error) {
	if window.End.IsZero() {
		window.End = time.Now().UTC()
	}
	if window.Start.IsZero() {
		window.Start = window.End.Add(-1 * time.Hour)
	}

	var (
		rows pgx.Rows
		err  error
	)
	if strings.TrimSpace(namespace) != "" {
		rows, err = s.store.Pool().Query(ctx, `
			SELECT
				src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
				src_namespace, dst_namespace, src_workload_kind, src_workload_name,
				dst_workload_kind, dst_workload_name, protocol, dst_port,
				MIN(first_seen_at), MAX(last_seen_at),
				SUM(forwarded_observations), SUM(dropped_observations), SUM(other_verdict_observations),
				COALESCE(jsonb_agg(drop_reasons), '[]'::jsonb),
				COALESCE(jsonb_agg(dst_dns_names), '[]'::jsonb)
			FROM communication_edges
			WHERE cluster_id = $1
			  AND window_end >= $2 AND window_start <= $3
			  AND (src_namespace = $4 OR dst_namespace = $4)
			GROUP BY src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
			         src_namespace, dst_namespace, src_workload_kind, src_workload_name,
			         dst_workload_kind, dst_workload_name, protocol, dst_port
			ORDER BY SUM(forwarded_observations) + SUM(dropped_observations) DESC, src_endpoint_key, dst_endpoint_key
		`, clusterID, window.Start.UTC(), window.End.UTC(), namespace)
	} else {
		rows, err = s.store.Pool().Query(ctx, `
			SELECT
				src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
				src_namespace, dst_namespace, src_workload_kind, src_workload_name,
				dst_workload_kind, dst_workload_name, protocol, dst_port,
				MIN(first_seen_at), MAX(last_seen_at),
				SUM(forwarded_observations), SUM(dropped_observations), SUM(other_verdict_observations),
				COALESCE(jsonb_agg(drop_reasons), '[]'::jsonb),
				COALESCE(jsonb_agg(dst_dns_names), '[]'::jsonb)
			FROM communication_edges
			WHERE cluster_id = $1
			  AND window_end >= $2 AND window_start <= $3
			GROUP BY src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
			         src_namespace, dst_namespace, src_workload_kind, src_workload_name,
			         dst_workload_kind, dst_workload_name, protocol, dst_port
			ORDER BY SUM(forwarded_observations) + SUM(dropped_observations) DESC, src_endpoint_key, dst_endpoint_key
		`, clusterID, window.Start.UTC(), window.End.UTC())
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanAggregatedEdges(rows, clusterID, window)
}

func (s *Service) ListWorkloadFlows(ctx context.Context, clusterID, namespace, workloadName string, window aggregation.ObservationWindow, limit int) ([]FlowObservation, error) {
	if limit <= 0 {
		limit = 100
	}
	if window.End.IsZero() {
		window.End = time.Now().UTC()
	}
	if window.Start.IsZero() {
		window.Start = window.End.Add(-1 * time.Hour)
	}
	rows, err := s.store.Pool().Query(ctx, `
		SELECT id, network_event_id, observed_at,
		       src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
		       src_ip, dst_ip, protocol, src_port, dst_port, verdict, drop_reason,
		       traffic_direction, reply_status, src_identity_status, dst_identity_status, dst_dns_names
		FROM normalized_flows
		WHERE cluster_id = $1
		  AND observed_at >= $2 AND observed_at <= $3
		  AND ((src_namespace = $4 AND src_workload_name = $5)
		    OR (dst_namespace = $4 AND dst_workload_name = $5))
		ORDER BY observed_at DESC
		LIMIT $6
	`, clusterID, window.Start.UTC(), window.End.UTC(), namespace, workloadName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFlowObservations(rows)
}

func (s *Service) ListEdgeFlows(ctx context.Context, clusterID, srcKey, dstKey, protocol string, dstPort *int, window aggregation.ObservationWindow, limit int) ([]FlowObservation, error) {
	if limit <= 0 {
		limit = 100
	}
	if window.End.IsZero() {
		window.End = time.Now().UTC()
	}
	if window.Start.IsZero() {
		window.Start = window.End.Add(-1 * time.Hour)
	}
	rows, err := s.store.Pool().Query(ctx, `
		SELECT id, network_event_id, observed_at,
		       src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
		       src_ip, dst_ip, protocol, src_port, dst_port, verdict, drop_reason,
		       traffic_direction, reply_status, src_identity_status, dst_identity_status, dst_dns_names
		FROM normalized_flows
		WHERE cluster_id = $1
		  AND observed_at >= $2 AND observed_at <= $3
		  AND src_endpoint_key = $4
		  AND dst_endpoint_key = $5
		  AND protocol = $6
		  AND (($7::int IS NULL AND dst_port IS NULL) OR dst_port = $7::int)
		ORDER BY observed_at DESC
		LIMIT $8
	`, clusterID, window.Start.UTC(), window.End.UTC(), srcKey, dstKey, protocol, dstPort, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFlowObservations(rows)
}

func (s *Service) GetResourceHistory(ctx context.Context, clusterID, uid string, limit int) ([]ResourceHistoryEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.store.Pool().Query(ctx, `
		SELECT id, uid, event_type, api_version, kind, namespace, name, resource_version, collected_at, resource_json
		FROM resource_history
		WHERE cluster_id = $1 AND uid = $2
		ORDER BY collected_at DESC, id DESC
		LIMIT $3
	`, clusterID, uid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ResourceHistoryEntry{}
	for rows.Next() {
		var e ResourceHistoryEntry
		var raw []byte
		if err := rows.Scan(&e.ID, &e.UID, &e.EventType, &e.APIVersion, &e.Kind, &e.Namespace, &e.Name, &e.ResourceVersion, &e.CollectedAt, &raw); err != nil {
			return nil, err
		}
		e.Resource = json.RawMessage(raw)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Service) findWorkload(ctx context.Context, clusterID, namespace, name string) (*WorkloadSummary, error) {
	var w WorkloadSummary
	var labelsRaw []byte
	err := s.store.Pool().QueryRow(ctx, `
		SELECT id, cluster_id, namespace, kind, name, controller_uid, workload_key, labels, first_seen_at, last_seen_at, deleted_at
		FROM workloads
		WHERE cluster_id = $1 AND namespace = $2 AND name = $3
		ORDER BY (deleted_at IS NULL) DESC, (controller_uid <> '') DESC, last_seen_at DESC
		LIMIT 1
	`, clusterID, namespace, name).Scan(&w.ID, &w.ClusterID, &w.Namespace, &w.Kind, &w.Name, &w.ControllerUID, &w.WorkloadKey, &labelsRaw, &w.FirstSeenAt, &w.LastSeenAt, &w.DeletedAt)
	if err == nil {
		if len(labelsRaw) > 0 {
			_ = json.Unmarshal(labelsRaw, &w.Labels)
		}
		return &w, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("lookup workload %s/%s: %w", namespace, name, err)
	}

	// Fallback: check resources table in case workload exists in Kubernetes inventory with no flows yet.
	var uid, kind string
	var firstSeen, lastUpdated time.Time
	var deletedAt *time.Time
	err = s.store.Pool().QueryRow(ctx, `
		SELECT uid, kind, labels, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND namespace = $2 AND name = $3
		  AND kind IN ('Deployment', 'StatefulSet', 'DaemonSet', 'CronJob', 'Job', 'Pod')
		ORDER BY (deleted_at IS NULL) DESC, last_updated_at DESC
		LIMIT 1
	`, clusterID, namespace, name).Scan(&uid, &kind, &labelsRaw, &firstSeen, &lastUpdated, &deletedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("workload %s/%s not found in cluster %s", namespace, name, clusterID)
		}
		return nil, err
	}
	w = WorkloadSummary{
		ClusterID:     clusterID,
		Namespace:     namespace,
		Kind:          kind,
		Name:          name,
		ControllerUID: uid,
		WorkloadKey:   fmt.Sprintf("%s/%s/%s", namespace, kind, name),
		FirstSeenAt:   firstSeen,
		LastSeenAt:    lastUpdated,
		DeletedAt:     deletedAt,
	}
	if len(labelsRaw) > 0 {
		_ = json.Unmarshal(labelsRaw, &w.Labels)
	}
	return &w, nil
}

func (s *Service) findAssociatedPods(ctx context.Context, clusterID, namespace, workloadName, controllerUID string, podLabels map[string]string) ([]PodSummary, error) {
	rows, err := s.store.Pool().Query(ctx, `
		SELECT uid, name, namespace, pod_ip, node_name, labels, owner_references, resource_json, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND namespace = $2 AND kind = 'Pod'
		ORDER BY (deleted_at IS NULL) DESC, last_updated_at DESC
	`, clusterID, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// Collect owned ReplicaSet/Job UIDs belonging to controllerUID when present.
	childOwnerUIDs := map[string]bool{}
	if controllerUID != "" {
		childOwnerUIDs[controllerUID] = true
		cRows, cErr := s.store.Pool().Query(ctx, `
			SELECT uid, owner_references
			FROM resources
			WHERE cluster_id = $1 AND namespace = $2 AND kind IN ('ReplicaSet', 'Job')
		`, clusterID, namespace)
		if cErr == nil {
			for cRows.Next() {
				var cUID string
				var ownersRaw []byte
				if scanErr := cRows.Scan(&cUID, &ownersRaw); scanErr == nil {
					if ownerRefsContainUID(ownersRaw, controllerUID) {
						childOwnerUIDs[cUID] = true
					}
				}
			}
			cRows.Close()
		}
	}

	out := []PodSummary{}
	for rows.Next() {
		var p PodSummary
		var labelsRaw, ownersRaw, resRaw []byte
		if err := rows.Scan(&p.UID, &p.Name, &p.Namespace, &p.PodIP, &p.NodeName, &labelsRaw, &ownersRaw, &resRaw, &p.FirstSeenAt, &p.LastUpdatedAt, &p.DeletedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(labelsRaw, &p.Labels)

		matched := false
		if p.UID == controllerUID {
			matched = true
		} else if len(childOwnerUIDs) > 0 {
			for ownerUID := range childOwnerUIDs {
				if ownerRefsContainUID(ownersRaw, ownerUID) {
					matched = true
					break
				}
			}
		}
		if !matched && len(podLabels) > 0 && labelsMatchSelector(p.Labels, podLabels) {
			matched = true
		}
		if !matched && p.Labels["app"] == workloadName {
			matched = true
		}
		if !matched {
			continue
		}

		p.Phase, p.ContainerImages = extractPodRuntimeInfo(resRaw)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Service) findCandidateServices(ctx context.Context, clusterID, namespace string, podLabels map[string]string) ([]ServiceSummary, error) {
	rows, err := s.store.Pool().Query(ctx, `
		SELECT uid, name, namespace, resource_json
		FROM resources
		WHERE cluster_id = $1 AND namespace = $2 AND kind = 'Service' AND deleted_at IS NULL
		ORDER BY name
	`, clusterID, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ServiceSummary{}
	for rows.Next() {
		var svc ServiceSummary
		var raw []byte
		if err := rows.Scan(&svc.UID, &svc.Name, &svc.Namespace, &raw); err != nil {
			return nil, err
		}
		var obj struct {
			Spec struct {
				Type      string            `json:"type"`
				ClusterIP string            `json:"clusterIP"`
				Selector  map[string]string `json:"selector"`
				Ports     json.RawMessage   `json:"ports"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			continue
		}
		if len(obj.Spec.Selector) == 0 || !labelsMatchSelector(podLabels, obj.Spec.Selector) {
			continue
		}
		svc.Type = obj.Spec.Type
		svc.ClusterIP = obj.Spec.ClusterIP
		svc.Selector = obj.Spec.Selector
		svc.Ports = obj.Spec.Ports
		out = append(out, svc)
	}
	return out, rows.Err()
}

func (s *Service) findCandidatePolicies(ctx context.Context, clusterID, namespace string, podLabels map[string]string) ([]CandidatePolicySummary, error) {
	rows, err := s.store.Pool().Query(ctx, `
		SELECT uid, api_version, kind, namespace, name, resource_json
		FROM resources
		WHERE cluster_id = $1
		  AND deleted_at IS NULL
		  AND (
		    (kind IN ('NetworkPolicy', 'CiliumNetworkPolicy') AND namespace = $2)
		    OR kind = 'CiliumClusterwideNetworkPolicy'
		  )
		ORDER BY kind, name
	`, clusterID, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []CandidatePolicySummary{}
	for rows.Next() {
		var p CandidatePolicySummary
		var raw []byte
		if err := rows.Scan(&p.UID, &p.APIVersion, &p.Kind, &p.Namespace, &p.Name, &raw); err != nil {
			return nil, err
		}
		var obj struct {
			Spec json.RawMessage `json:"spec"`
		}
		if err := json.Unmarshal(raw, &obj); err == nil {
			p.PolicySpec = obj.Spec
			p.SelectorMatchHint = policySelectorMatchesHint(obj.Spec, podLabels)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Service) queryWorkloadEdges(ctx context.Context, clusterID, namespace, workloadName string, window aggregation.ObservationWindow, outbound bool) ([]aggregation.EdgeAggregate, error) {
	colFilter := "src_namespace = $4 AND src_workload_name = $5"
	if !outbound {
		colFilter = "dst_namespace = $4 AND dst_workload_name = $5"
	}
	query := fmt.Sprintf(`
		SELECT
			src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
			src_namespace, dst_namespace, src_workload_kind, src_workload_name,
			dst_workload_kind, dst_workload_name, protocol, dst_port,
			MIN(first_seen_at), MAX(last_seen_at),
			SUM(forwarded_observations), SUM(dropped_observations), SUM(other_verdict_observations),
			COALESCE(jsonb_agg(drop_reasons), '[]'::jsonb),
			COALESCE(jsonb_agg(dst_dns_names), '[]'::jsonb)
		FROM communication_edges
		WHERE cluster_id = $1
		  AND window_end >= $2 AND window_start <= $3
		  AND %s
		GROUP BY src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
		         src_namespace, dst_namespace, src_workload_kind, src_workload_name,
		         dst_workload_kind, dst_workload_name, protocol, dst_port
	`, colFilter)

	rows, err := s.store.Pool().Query(ctx, query, clusterID, window.Start.UTC(), window.End.UTC(), namespace, workloadName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAggregatedEdges(rows, clusterID, window)
}

func (s *Service) queryCollectionHealth(ctx context.Context, clusterID string, window aggregation.ObservationWindow) (aggregation.ANLCollectionHealth, error) {
	h := aggregation.ANLCollectionHealth{
		TelemetryLimitations: aggregation.DefaultTelemetryLimitations(),
	}
	rows, err := s.store.Pool().Query(ctx, `
		SELECT event_type, COALESCE(SUM(count), 0)
		FROM collection_health
		WHERE cluster_id = $1 AND recorded_at >= $2 AND recorded_at <= $3
		GROUP BY event_type
	`, clusterID, window.Start.UTC(), window.End.UTC())
	if err != nil {
		return h, err
	}
	defer rows.Close()

	for rows.Next() {
		var eventType string
		var sum int64
		if err := rows.Scan(&eventType, &sum); err != nil {
			return h, err
		}
		switch eventType {
		case "hubble_stream_interruption":
			h.HubbleStreamInterruptions += sum
		case "hubble_lost_events":
			h.HubbleLostEvents += sum
		case "sink_queue_dropped":
			h.CollectorDroppedEvents += sum
		case "k8s_resync_triggered":
			h.InventoryResyncsTriggered += sum
		case "retention_gap":
			h.RetentionGaps += sum
		}
	}
	return h, rows.Err()
}

func scanAggregatedEdges(rows pgx.Rows, clusterID string, window aggregation.ObservationWindow) ([]aggregation.EdgeAggregate, error) {
	out := []aggregation.EdgeAggregate{}
	for rows.Next() {
		var (
			e          aggregation.EdgeAggregate
			dstPortVal int
			reasonsArr []byte
			dnsArr     []byte
		)
		if err := rows.Scan(
			&e.SrcEndpointKey, &e.DstEndpointKey, &e.SrcEndpointType, &e.DstEndpointType,
			&e.SrcNamespace, &e.DstNamespace, &e.SrcWorkloadKind, &e.SrcWorkloadName,
			&e.DstWorkloadKind, &e.DstWorkloadName, &e.Protocol, &dstPortVal,
			&e.FirstSeenAt, &e.LastSeenAt,
			&e.ForwardedObservations, &e.DroppedObservations, &e.OtherVerdictObservations,
			&reasonsArr, &dnsArr,
		); err != nil {
			return nil, err
		}
		e.ClusterID = clusterID
		e.WindowStart = window.Start
		e.WindowEnd = window.End
		if dstPortVal != aggregation.PortNone {
			p := dstPortVal
			e.DstPort = &p
		}
		e.DropReasons = mergeDropReasonMaps(reasonsArr)
		e.DstDNSNames = mergeDNSLists(dnsArr)
		out = append(out, e)
	}
	return out, rows.Err()
}

func scanFlowObservations(rows pgx.Rows) ([]FlowObservation, error) {
	out := []FlowObservation{}
	for rows.Next() {
		var f FlowObservation
		var dnsRaw []byte
		if err := rows.Scan(
			&f.ID, &f.NetworkEventID, &f.ObservedAt,
			&f.SrcEndpointKey, &f.DstEndpointKey, &f.SrcEndpointType, &f.DstEndpointType,
			&f.SrcIP, &f.DstIP, &f.Protocol, &f.SrcPort, &f.DstPort, &f.Verdict, &f.DropReason,
			&f.TrafficDirection, &f.ReplyStatus, &f.SrcIdentityStatus, &f.DstIdentityStatus, &dnsRaw,
		); err != nil {
			return nil, err
		}
		if len(dnsRaw) > 0 {
			_ = json.Unmarshal(dnsRaw, &f.DstDNSNames)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func mergeDropReasonMaps(raw []byte) map[string]int64 {
	var list []map[string]int64
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	merged := make(map[string]int64)
	for _, m := range list {
		for k, v := range m {
			if v > 0 {
				merged[k] += v
			}
		}
	}
	if len(merged) == 0 {
		return nil
	}
	return merged
}

func mergeDNSLists(raw []byte) []string {
	var lists [][]string
	if err := json.Unmarshal(raw, &lists); err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, l := range lists {
		for _, n := range l {
			if n != "" {
				seen[n] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func extractPodTemplateLabels(raw []byte) map[string]string {
	var obj struct {
		Spec struct {
			Template struct {
				Metadata struct {
					Labels map[string]string `json:"labels"`
				} `json:"metadata"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	return obj.Spec.Template.Metadata.Labels
}

func extractPodRuntimeInfo(raw []byte) (string, []string) {
	var obj struct {
		Spec struct {
			Containers []struct {
				Image string `json:"image"`
			} `json:"containers"`
		} `json:"spec"`
		Status struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", nil
	}
	imgs := make([]string, 0, len(obj.Spec.Containers))
	for _, c := range obj.Spec.Containers {
		if c.Image != "" {
			imgs = append(imgs, c.Image)
		}
	}
	return obj.Status.Phase, imgs
}

func ownerRefsContainUID(raw []byte, targetUID string) bool {
	var refs []struct {
		UID string `json:"uid"`
	}
	if err := json.Unmarshal(raw, &refs); err != nil {
		return false
	}
	for _, r := range refs {
		if r.UID == targetUID {
			return true
		}
	}
	return false
}

func labelsMatchSelector(labels, selector map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func policySelectorMatchesHint(specRaw json.RawMessage, podLabels map[string]string) bool {
	var spec struct {
		PodSelector *struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"podSelector"`
		EndpointSelector *struct {
			MatchLabels map[string]string `json:"matchLabels"`
		} `json:"endpointSelector"`
	}
	if err := json.Unmarshal(specRaw, &spec); err != nil {
		return false
	}
	if spec.PodSelector != nil {
		if len(spec.PodSelector.MatchLabels) == 0 {
			// Empty podSelector ({}) selects all pods in the namespace.
			return true
		}
		return labelsMatchSelector(podLabels, spec.PodSelector.MatchLabels)
	}
	if spec.EndpointSelector != nil {
		if len(spec.EndpointSelector.MatchLabels) == 0 {
			return true
		}
		return labelsMatchSelector(podLabels, spec.EndpointSelector.MatchLabels)
	}
	return false
}
