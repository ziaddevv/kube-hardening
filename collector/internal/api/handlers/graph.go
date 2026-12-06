package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/normalization"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

func (s *Server) HandleGraph(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	clusterID := s.clusterIDParam(r)
	namespace := strings.TrimSpace(q.Get("namespace"))
	workloadName := strings.TrimSpace(q.Get("workload"))
	protocol := strings.TrimSpace(q.Get("protocol"))
	verdict := strings.TrimSpace(q.Get("verdict"))

	window, err := parseTimeWindow(r, 15*time.Minute)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}
	dstPort, err := parseOptionalPort(r, "destination_port")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeInternal, err := parseBoolQuery(r, "include_internal", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeExternal, err := parseBoolQuery(r, "include_external", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeInfra, err := parseBoolQuery(r, "include_infrastructure", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeDropped, err := parseBoolQuery(r, "include_dropped", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeInactive, err := parseBoolQuery(r, "include_inactive", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeHistorical, err := parseBoolQuery(r, "include_historical", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	maxNodes := DefaultGraphNodes
	if v := strings.TrimSpace(q.Get("max_nodes")); v != "" {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_param", "max_nodes must be a positive integer")
			return
		}
		if n > MaxGraphNodes {
			n = MaxGraphNodes
		}
		maxNodes = n
	}
	maxEdges := DefaultGraphEdges
	if v := strings.TrimSpace(q.Get("max_edges")); v != "" {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_param", "max_edges must be a positive integer")
			return
		}
		if n > MaxGraphEdges {
			n = MaxGraphEdges
		}
		maxEdges = n
	}

	edgeQuery := securitycontext.EdgeQuery{
		ClusterID: clusterID,
		Namespace: namespace,
		Protocol:  protocol,
		DstPort:   dstPort,
		Verdict:   verdict,
		Window:    window,
	}
	if workloadName != "" {
		edgeQuery.WorkloadNS = namespace
		edgeQuery.WorkloadName = workloadName
	}

	edgeRes, err := s.secCtx.QueryCommunicationEdges(ctx, edgeQuery)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying graph communication edges")
		return
	}

	// Preload workload metadata map (by id and by key) to enrich graph nodes with stable workload_id, labels, and status.
	wlByID, wlByKey, allWorkloads := s.loadWorkloadIndex(ctx, clusterID, namespace, includeHistorical)

	nodesByID := make(map[string]*apimodels.GraphNode)
	edgesOut := make([]apimodels.GraphEdge, 0, len(edgeRes.Edges))
	var latestObs *time.Time
	truncated := false

	for _, e := range edgeRes.Edges {
		if len(edgesOut) >= maxEdges {
			truncated = true
			break
		}

		isExt := isExternalType(e.SrcEndpointType) || isExternalType(e.DstEndpointType)
		isInfra := isInfraType(e.SrcEndpointType) || isInfraType(e.DstEndpointType)
		if !includeInternal && !isExt && !isInfra {
			continue
		}
		if !includeExternal && isExt {
			continue
		}
		if !includeInfra && isInfra {
			continue
		}
		if !includeDropped && e.ForwardedObservations == 0 && e.DroppedObservations > 0 {
			continue
		}

		// Filter out historical deleted workloads if include_historical=false (for both endpoints).
		if !includeHistorical {
			if e.SrcWorkloadID != nil {
				if wl, ok := wlByID[*e.SrcWorkloadID]; ok && wl.Status == "deleted" {
					continue
				}
			}
			if e.DstWorkloadID != nil {
				if wl, ok := wlByID[*e.DstWorkloadID]; ok && wl.Status == "deleted" {
					continue
				}
			}
		}

		// Ensure adding source + target nodes respects maxNodes (never emit an edge with missing nodes!).
		newNeeded := 0
		if _, ok := nodesByID[e.SrcEndpointKey]; !ok {
			newNeeded++
		}
		if e.DstEndpointKey != e.SrcEndpointKey {
			if _, ok := nodesByID[e.DstEndpointKey]; !ok {
				newNeeded++
			}
		}
		if len(nodesByID)+newNeeded > maxNodes {
			truncated = true
			continue
		}

		ensureGraphNode(nodesByID, e.SrcEndpointKey, e.SrcEndpointType, e.SrcNamespace, e.SrcWorkloadKind, e.SrcWorkloadName, e.SrcWorkloadID, nil, wlByID, wlByKey)
		ensureGraphNode(nodesByID, e.DstEndpointKey, e.DstEndpointType, e.DstNamespace, e.DstWorkloadKind, e.DstWorkloadName, e.DstWorkloadID, e.DstDNSNames, wlByID, wlByKey)

		ge := toGraphEdge(e, !includeDropped)
		edgesOut = append(edgesOut, ge)

		if latestObs == nil || e.LastSeenAt.After(*latestObs) {
			t := e.LastSeenAt.UTC()
			latestObs = &t
		}
	}

	// Optionally include active (or historical) workloads with zero observed traffic in the window.
	if includeInactive {
		for _, wl := range allWorkloads {
			if len(nodesByID) >= maxNodes {
				truncated = true
				break
			}
			if workloadName != "" && wl.Name != workloadName {
				continue
			}
			if !includeInfra && normalization.IsInfrastructureNamespace(wl.Namespace) {
				continue
			}
			epType := normalization.EndpointTypeK8sWorkload
			if normalization.IsInfrastructureNamespace(wl.Namespace) {
				epType = normalization.EndpointTypeK8sInfrastructure
			} else if wl.Kind == "Pod" {
				epType = normalization.EndpointTypeStandalonePod
			}
			nodeID := normalization.BuildWorkloadKey(epType, wl.Namespace, wl.Kind, wl.Name)
			if _, exists := nodesByID[nodeID]; !exists {
				nodesByID[nodeID] = &apimodels.GraphNode{
					ID:            nodeID,
					Name:          wl.Name,
					Namespace:     wl.Namespace,
					Kind:          wl.Kind,
					Type:          mapAPINodeType(epType),
					WorkloadID:    wl.ID,
					ControllerUID: wl.ControllerUID,
					Status:        wl.Status,
					Labels:        wl.Labels,
					HasTraffic:    false,
				}
			}
		}
	}

	nodesOut := make([]apimodels.GraphNode, 0, len(nodesByID))
	for _, n := range nodesByID {
		nodesOut = append(nodesOut, *n)
	}
	sort.Slice(nodesOut, func(i, j int) bool {
		if nodesOut[i].Namespace != nodesOut[j].Namespace {
			return nodesOut[i].Namespace < nodesOut[j].Namespace
		}
		if nodesOut[i].Name != nodesOut[j].Name {
			return nodesOut[i].Name < nodesOut[j].Name
		}
		return nodesOut[i].ID < nodesOut[j].ID
	})

	health := s.queryHealthSummary(ctx, clusterID, window)

	resp := apimodels.GraphResponse{
		Nodes: nodesOut,
		Edges: edgesOut,
		Metadata: apimodels.GraphMetadata{
			ClusterID:           clusterID,
			GeneratedAt:         time.Now().UTC(),
			LatestObservationAt: latestObs,
			ObservationWindow: apimodels.TimeWindowMeta{
				Start:             window.Start.UTC(),
				End:               window.End.UTC(),
				Resolution:        edgeRes.Resolution,
				ExactCoverageFrom: edgeRes.ExactCoverageFrom,
				CoarseBucketSize:  edgeRes.CoarseBucketSize,
			},
			NodeCount:            len(nodesOut),
			EdgeCount:            len(edgesOut),
			Truncated:            truncated,
			CollectionHealth:     health,
			TelemetryLimitations: health.TelemetryLimitations,
			Caveat:               "Observed graph edges represent runtime Hubble observations (not authorized permissions or unique TCP connections). Confirmed reply packets are excluded.",
		},
	}

	etagBasis := struct {
		Nodes      []apimodels.GraphNode `json:"nodes"`
		Edges      []apimodels.GraphEdge `json:"edges"`
		Latest     *time.Time            `json:"latest"`
		Resolution string                `json:"resolution"`
		Truncated  bool                  `json:"truncated"`
	}{
		Nodes:      resp.Nodes,
		Edges:      resp.Edges,
		Latest:     resp.Metadata.LatestObservationAt,
		Resolution: resp.Metadata.ObservationWindow.Resolution,
		Truncated:  resp.Metadata.Truncated,
	}
	writeJSONWithETag(w, r, http.StatusOK, resp, etagBasis, true)
}

func (s *Server) loadWorkloadIndex(ctx context.Context, clusterID, namespace string, includeDeleted bool) (map[int64]apimodels.WorkloadItem, map[string]apimodels.WorkloadItem, []apimodels.WorkloadItem) {
	byID := make(map[int64]apimodels.WorkloadItem)
	byKey := make(map[string]apimodels.WorkloadItem)
	all := []apimodels.WorkloadItem{}

	rows, err := s.store.Pool().Query(ctx, `
		SELECT
			w.id, w.cluster_id, w.namespace, w.kind, w.name, w.controller_uid, w.workload_key,
			w.labels, w.first_seen_at, w.last_seen_at, w.deleted_at,
			EXISTS (SELECT 1 FROM resources r WHERE r.cluster_id = w.cluster_id AND r.uid = w.controller_uid)
		FROM workloads w
		WHERE w.cluster_id = $1
		  AND ($2::bool OR w.deleted_at IS NULL)
		ORDER BY (w.deleted_at IS NULL) DESC, w.last_seen_at DESC
	`, clusterID, includeDeleted)
	if err != nil {
		return byID, byKey, all
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id        int64
			item      apimodels.WorkloadItem
			labelsRaw []byte
		)
		if err := rows.Scan(
			&id, &item.ClusterID, &item.Namespace, &item.Kind, &item.Name,
			&item.ControllerUID, &item.WorkloadKey, &labelsRaw,
			&item.FirstObservedAt, &item.LastObservedAt, &item.DeletedAt, &item.ConfigurationAvailable,
		); err != nil {
			continue
		}
		item.ID = FormatWorkloadID(id)
		if item.DeletedAt != nil {
			item.Status = "deleted"
		} else {
			item.Status = "active"
		}
		if len(labelsRaw) > 0 {
			_ = json.Unmarshal(labelsRaw, &item.Labels)
		}
		byID[id] = item
		if _, exists := byKey[item.WorkloadKey]; !exists {
			byKey[item.WorkloadKey] = item
		}
		if namespace == "" || item.Namespace == namespace {
			all = append(all, item)
		}
	}
	return byID, byKey, all
}

func ensureGraphNode(
	nodes map[string]*apimodels.GraphNode,
	endpointKey, endpointType, ns, kind, name string,
	wlID *int64,
	dnsNames []string,
	wlByID map[int64]apimodels.WorkloadItem,
	wlByKey map[string]apimodels.WorkloadItem,
) {
	if existing, ok := nodes[endpointKey]; ok {
		existing.HasTraffic = true
		if len(dnsNames) > 0 && len(existing.DNSNames) == 0 {
			existing.DNSNames = dnsNames
		}
		return
	}

	node := &apimodels.GraphNode{
		ID:         endpointKey,
		Name:       name,
		Namespace:  ns,
		Kind:       kind,
		Type:       mapAPINodeType(endpointType),
		DNSNames:   dnsNames,
		HasTraffic: true,
	}

	if wlID != nil {
		if wl, ok := wlByID[*wlID]; ok {
			node.WorkloadID = wl.ID
			node.ControllerUID = wl.ControllerUID
			node.Status = wl.Status
			node.Labels = wl.Labels
			if node.Name == "" {
				node.Name = wl.Name
			}
			if node.Kind == "" {
				node.Kind = wl.Kind
			}
		} else {
			node.WorkloadID = FormatWorkloadID(*wlID)
		}
	} else if ns != "" && kind != "" && name != "" {
		if wl, ok := wlByKey[ns+"/"+kind+"/"+name]; ok {
			node.WorkloadID = wl.ID
			node.ControllerUID = wl.ControllerUID
			node.Status = wl.Status
			node.Labels = wl.Labels
		}
	}

	switch endpointType {
	case normalization.EndpointTypeExternalIP:
		ip := strings.TrimPrefix(endpointKey, "ext-ip:")
		node.ExternalIP = ip
		node.Name = ip
		node.Status = "external"
	case normalization.EndpointTypeExternalDomain:
		trimmed := strings.TrimPrefix(endpointKey, "ext-domain:")
		parts := strings.SplitN(trimmed, "@", 2)
		node.Name = parts[0]
		if len(parts) == 2 {
			node.ExternalIP = parts[1]
		}
		node.Status = "external"
	case normalization.EndpointTypeNodeHost:
		node.Name = strings.TrimPrefix(endpointKey, "host:")
		node.Status = "infrastructure"
	case normalization.EndpointTypeK8sInfrastructure:
		if node.Name == "" {
			node.Name = strings.TrimPrefix(endpointKey, "infra:")
		}
		if node.Status == "" {
			node.Status = "infrastructure"
		}
	case normalization.EndpointTypeUnknown:
		if node.Name == "" {
			node.Name = endpointKey
		}
		node.Status = "unknown"
	default:
		if node.Name == "" {
			node.Name = endpointKey
		}
		if node.Status == "" {
			node.Status = "active"
		}
	}

	nodes[endpointKey] = node
}

func mapAPINodeType(endpointType string) string {
	switch endpointType {
	case normalization.EndpointTypeK8sWorkload:
		return "workload"
	case normalization.EndpointTypeStandalonePod:
		return "standalone_pod"
	case normalization.EndpointTypeK8sInfrastructure:
		return "infrastructure"
	case normalization.EndpointTypeNodeHost:
		return "node_host"
	case normalization.EndpointTypeExternalIP:
		return "external_ip"
	case normalization.EndpointTypeExternalDomain:
		return "external_domain"
	default:
		return "unknown"
	}
}

func toGraphEdge(e aggregation.EdgeAggregate, suppressDropped bool) apimodels.GraphEdge {
	dropped := e.DroppedObservations
	reasons := e.DropReasons
	if suppressDropped {
		dropped = 0
		reasons = nil
	}
	isExt := isExternalType(e.SrcEndpointType) || isExternalType(e.DstEndpointType)
	crossNS := e.SrcNamespace != "" && e.DstNamespace != "" && e.SrcNamespace != e.DstNamespace
	uncertain := strings.HasPrefix(e.SrcEndpointKey, "unknown:") ||
		strings.HasPrefix(e.DstEndpointKey, "unknown:") ||
		strings.HasPrefix(e.SrcEndpointKey, "ambiguous-ip:") ||
		strings.HasPrefix(e.DstEndpointKey, "ambiguous-ip:") ||
		strings.HasPrefix(e.SrcEndpointKey, "unresolved-pod:") ||
		strings.HasPrefix(e.DstEndpointKey, "unresolved-pod:")

	return apimodels.GraphEdge{
		ID:                       EncodeEdgeID(e.ClusterID, e.SrcEndpointKey, e.DstEndpointKey, e.Protocol, e.DstPort),
		Source:                   e.SrcEndpointKey,
		Target:                   e.DstEndpointKey,
		Protocol:                 e.Protocol,
		DestinationPort:          e.DstPort,
		ForwardedObservations:    e.ForwardedObservations,
		DroppedObservations:      dropped,
		OtherVerdictObservations: e.OtherVerdictObservations,
		DropReasons:              reasons,
		ObservedDNSNames:         e.DstDNSNames,
		HasUncertainOrigin:       uncertain,
		CrossNamespace:           crossNS,
		IsExternal:               isExt,
		FirstSeen:                e.FirstSeenAt.UTC(),
		LastSeen:                 e.LastSeenAt.UTC(),
	}
}

func (s *Server) queryHealthSummary(ctx context.Context, clusterID string, window aggregation.ObservationWindow) aggregation.ANLCollectionHealth {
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
		return h
	}
	defer rows.Close()
	for rows.Next() {
		var et string
		var cnt int64
		if rows.Scan(&et, &cnt) != nil {
			continue
		}
		switch et {
		case "hubble_stream_interruption":
			h.HubbleStreamInterruptions += cnt
		case "hubble_lost_events":
			h.HubbleLostEvents += cnt
		case "sink_queue_dropped":
			h.CollectorDroppedEvents += cnt
		case "k8s_resync_triggered":
			h.InventoryResyncsTriggered += cnt
		case "retention_gap":
			h.RetentionGaps += cnt
		}
	}
	return h
}
