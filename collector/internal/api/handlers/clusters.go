package handlers

import (
	"net/http"
	"sort"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/normalization"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

func (s *Server) HandleListClusters(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.store.Pool().Query(ctx, `
		WITH all_clusters AS (
			SELECT DISTINCT cluster_id FROM resources
			UNION
			SELECT DISTINCT cluster_id FROM workloads
			UNION
			SELECT DISTINCT cluster_id FROM network_events
		)
		SELECT
			c.cluster_id,
			(SELECT COUNT(*) FROM workloads w WHERE w.cluster_id = c.cluster_id AND w.deleted_at IS NULL),
			(SELECT COUNT(*) FROM resources r WHERE r.cluster_id = c.cluster_id AND r.kind = 'Pod' AND r.deleted_at IS NULL),
			(SELECT COUNT(*) FROM resources r WHERE r.cluster_id = c.cluster_id AND r.kind IN ('NetworkPolicy','CiliumNetworkPolicy','CiliumClusterwideNetworkPolicy') AND r.deleted_at IS NULL),
			(SELECT MIN(observed_at) FROM normalized_flows nf WHERE nf.cluster_id = c.cluster_id),
			(SELECT MAX(observed_at) FROM normalized_flows nf WHERE nf.cluster_id = c.cluster_id)
		FROM all_clusters c
		ORDER BY c.cluster_id
	`)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed to query clusters")
		return
	}
	defer rows.Close()

	clusters := []apimodels.ClusterSummary{}
	for rows.Next() {
		var c apimodels.ClusterSummary
		if err := rows.Scan(&c.ClusterID, &c.ActiveWorkloads, &c.ActivePods, &c.ActivePolicies, &c.EarliestObservation, &c.LatestObservation); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_error", "failed to read cluster summary")
			return
		}
		clusters = append(clusters, c)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating clusters")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"clusters": clusters,
		"total":    len(clusters),
	}, false)
}

func (s *Server) HandleClusterNamespaces(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusterID := s.clusterIDParam(r)
	includeDeleted, err := parseBoolQuery(r, "include_deleted", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	rows, err := s.store.Pool().Query(ctx, `
		WITH ns_list AS (
			SELECT name, (deleted_at IS NOT NULL) AS is_deleted
			FROM resources
			WHERE cluster_id = $1 AND kind = 'Namespace'
			  AND ($2::bool OR deleted_at IS NULL)
		)
		SELECT
			n.name,
			(SELECT COUNT(*) FROM workloads w WHERE w.cluster_id = $1 AND w.namespace = n.name AND w.deleted_at IS NULL),
			(SELECT COUNT(*) FROM resources r WHERE r.cluster_id = $1 AND r.namespace = n.name AND r.kind = 'Pod' AND r.deleted_at IS NULL),
			(SELECT COUNT(*) FROM resources r WHERE r.cluster_id = $1 AND r.namespace = n.name AND r.kind IN ('NetworkPolicy','CiliumNetworkPolicy') AND r.deleted_at IS NULL),
			n.is_deleted
		FROM ns_list n
		ORDER BY n.name
	`, clusterID, includeDeleted)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed to query cluster namespaces")
		return
	}
	defer rows.Close()

	items := []apimodels.NamespaceSummary{}
	for rows.Next() {
		var ns apimodels.NamespaceSummary
		if err := rows.Scan(&ns.Name, &ns.ActiveWorkloads, &ns.ActivePods, &ns.ActivePolicies, &ns.Deleted); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_error", "failed reading namespace summary")
			return
		}
		items = append(items, ns)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating namespaces")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id": clusterID,
		"namespaces": items,
		"total":      len(items),
	}, true)
}

func (s *Server) HandleClusterOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusterID := s.clusterIDParam(r)
	window, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}

	// Namespaces
	nsRows, err := s.store.Pool().Query(ctx, `
		SELECT DISTINCT name FROM resources
		WHERE cluster_id = $1 AND kind = 'Namespace' AND deleted_at IS NULL
		ORDER BY name
	`, clusterID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying cluster overview")
		return
	}
	namespaces := []string{}
	for nsRows.Next() {
		var ns string
		if scanErr := nsRows.Scan(&ns); scanErr == nil {
			namespaces = append(namespaces, ns)
		}
	}
	nsRows.Close()
	sort.Strings(namespaces)

	var (
		activeWorkloads int
		totalWorkloads  int
		activePods      int
		policyCount     int
	)
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM workloads WHERE cluster_id = $1 AND deleted_at IS NULL),
			(SELECT COUNT(*) FROM workloads WHERE cluster_id = $1),
			(SELECT COUNT(*) FROM resources WHERE cluster_id = $1 AND kind = 'Pod' AND deleted_at IS NULL),
			(SELECT COUNT(*) FROM resources WHERE cluster_id = $1 AND kind IN ('NetworkPolicy','CiliumNetworkPolicy','CiliumClusterwideNetworkPolicy') AND deleted_at IS NULL)
	`, clusterID).Scan(&activeWorkloads, &totalWorkloads, &activePods, &policyCount)

	edgeRes, err := s.secCtx.QueryCommunicationEdges(ctx, securitycontext.EdgeQuery{
		ClusterID: clusterID,
		Window:    window,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying communication relationships")
		return
	}

	var (
		internalRels int
		externalRels int
		infraRels    int
		fwdTotal     int64
		dropTotal    int64
	)
	for _, e := range edgeRes.Edges {
		fwdTotal += e.ForwardedObservations
		dropTotal += e.DroppedObservations
		switch {
		case isExternalType(e.SrcEndpointType) || isExternalType(e.DstEndpointType):
			externalRels++
		case isInfraType(e.SrcEndpointType) || isInfraType(e.DstEndpointType):
			infraRels++
		default:
			internalRels++
		}
	}

	// Sync, collection, processing status & available period
	var (
		lastSync  *time.Time
		oldestObs *time.Time
		newestObs *time.Time
		unnormCnt int64
		unaggCnt  int64
	)
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT MAX(recorded_at) FROM collection_health
		WHERE cluster_id = $1 AND event_type = 'k8s_sync_complete'
	`, clusterID).Scan(&lastSync)
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			LEAST(
				(SELECT MIN(window_start) FROM communication_edges WHERE cluster_id = $1),
				(SELECT MIN(observed_at) FROM normalized_flows WHERE cluster_id = $1)
			),
			GREATEST(
				(SELECT MAX(last_seen_at) FROM communication_edges WHERE cluster_id = $1),
				(SELECT MAX(observed_at) FROM normalized_flows WHERE cluster_id = $1)
			)
	`, clusterID).Scan(&oldestObs, &newestObs)
	_ = s.store.Pool().QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM network_events WHERE cluster_id = $1 AND event_kind = 'flow' AND normalized_at IS NULL),
			(SELECT COUNT(*) FROM normalized_flows WHERE cluster_id = $1 AND aggregated_at IS NULL)
	`, clusterID).Scan(&unnormCnt, &unaggCnt)

	colStatus := "unknown"
	if newestObs != nil {
		age := time.Since(*newestObs)
		if age <= 2*time.Minute {
			colStatus = "active"
		} else if age <= 10*time.Minute {
			colStatus = "stale"
		} else {
			colStatus = "disconnected"
		}
	}
	procStatus := "healthy"
	if unnormCnt > 1000 || unaggCnt > 1000 {
		procStatus = "backlog"
	} else if newestObs == nil {
		procStatus = "idle"
	}

	var availPeriod *aggregation.ObservationWindow
	if oldestObs != nil && newestObs != nil {
		availPeriod = &aggregation.ObservationWindow{Start: oldestObs.UTC(), End: newestObs.UTC()}
	}

	resp := apimodels.ClusterOverviewResponse{
		ClusterID:   clusterID,
		GeneratedAt: time.Now().UTC(),
		ObservationWindow: apimodels.TimeWindowMeta{
			Start:             window.Start.UTC(),
			End:               window.End.UTC(),
			Resolution:        edgeRes.Resolution,
			ExactCoverageFrom: edgeRes.ExactCoverageFrom,
			CoarseBucketSize:  edgeRes.CoarseBucketSize,
		},
		Namespaces:                  namespaces,
		ActiveWorkloads:             activeWorkloads,
		TotalKnownWorkloads:         totalWorkloads,
		ActivePods:                  activePods,
		ObservedRelationships:       len(edgeRes.Edges),
		InternalRelationships:       internalRels,
		ExternalRelationships:       externalRels,
		InfrastructureRelationships: infraRels,
		ForwardedObservations:       fwdTotal,
		DroppedObservations:         dropTotal,
		ExistingPolicyCount:         policyCount,
		CollectionStatus:            colStatus,
		ProcessingStatus:            procStatus,
		LastResourceSyncAt:          lastSync,
		AvailableObservationPeriod:  availPeriod,
		CountDefinitions: map[string]string{
			"observed_relationships": "Distinct directed (source, destination, protocol, destination_port) tuples with non-reply observations in the requested window.",
			"forwarded_observations": "Hubble FORWARDED flow observations (not unique TCP connections or transferred bytes).",
			"dropped_observations":   "Hubble DROPPED flow observations (includes policy denials and unsupported protocols; not confirmed security incidents).",
			"existing_policy_count":  "Active NetworkPolicy, CiliumNetworkPolicy, and CiliumClusterwideNetworkPolicy objects in inventory.",
		},
		Caveats: []string{
			"Observed communication relationships do not represent authorized least-privilege permissions.",
			"Dropped observations are runtime telemetry signals and do not by themselves confirm malicious activity or security incidents.",
		},
	}

	writeJSON(w, r, http.StatusOK, resp, true)
}

func isExternalType(t string) bool {
	return t == normalization.EndpointTypeExternalIP || t == normalization.EndpointTypeExternalDomain
}

func isInfraType(t string) bool {
	return t == normalization.EndpointTypeK8sInfrastructure || t == normalization.EndpointTypeNodeHost
}
