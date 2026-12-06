package handlers

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/aggregation"
	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

func (s *Server) HandleGetEdge(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	desc, err := DecodeEdgeID(r.PathValue("edgeId"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_edge_id", err.Error())
		return
	}

	window, err := parseTimeWindow(r, 15*time.Minute)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}

	sampleLimit := 10
	if v := strings.TrimSpace(r.URL.Query().Get("sample_limit")); v != "" {
		n, parseErr := strconv.Atoi(v)
		if parseErr != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid_param", "sample_limit must be a non-negative integer")
			return
		}
		if n > 50 {
			n = 50
		}
		sampleLimit = n
	}

	edgeRes, err := s.secCtx.QueryCommunicationEdges(ctx, securitycontext.EdgeQuery{
		ClusterID: desc.ClusterID,
		Protocol:  desc.Protocol,
		DstPort:   desc.DstPort,
		Window:    window,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying edge details")
		return
	}

	var matched *aggregation.EdgeAggregate
	for i := range edgeRes.Edges {
		e := &edgeRes.Edges[i]
		if e.SrcEndpointKey == desc.SrcKey && e.DstEndpointKey == desc.DstKey {
			matched = e
			break
		}
	}
	if matched == nil {
		writeError(w, http.StatusNotFound, "edge_not_found", "no observations found for this edge in the requested observation window")
		return
	}

	wlByID, wlByKey, _ := s.loadWorkloadIndex(ctx, desc.ClusterID, "", true)
	nodes := map[string]*apimodels.GraphNode{}
	ensureGraphNode(nodes, matched.SrcEndpointKey, matched.SrcEndpointType, matched.SrcNamespace, matched.SrcWorkloadKind, matched.SrcWorkloadName, matched.SrcWorkloadID, nil, wlByID, wlByKey)
	ensureGraphNode(nodes, matched.DstEndpointKey, matched.DstEndpointType, matched.DstNamespace, matched.DstWorkloadKind, matched.DstWorkloadName, matched.DstWorkloadID, matched.DstDNSNames, wlByID, wlByKey)

	var flows []securitycontext.FlowObservation
	if sampleLimit > 0 {
		flows, err = s.secCtx.ListEdgeFlows(ctx, desc.ClusterID, desc.SrcKey, desc.DstKey, desc.Protocol, desc.DstPort, window, sampleLimit)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying representative edge flows")
			return
		}
	}
	if flows == nil {
		flows = []securitycontext.FlowObservation{}
	}

	resp := apimodels.EdgeDetailResponse{
		Edge:       toGraphEdge(*matched, false),
		SourceNode: *nodes[matched.SrcEndpointKey],
		TargetNode: *nodes[matched.DstEndpointKey],
		ObservationWindow: apimodels.TimeWindowMeta{
			Start:             window.Start.UTC(),
			End:               window.End.UTC(),
			Resolution:        edgeRes.Resolution,
			ExactCoverageFrom: edgeRes.ExactCoverageFrom,
			CoarseBucketSize:  edgeRes.CoarseBucketSize,
		},
		RepresentativeFlows:  flows,
		TelemetryLimitations: aggregation.DefaultTelemetryLimitations(),
		Notice:               "This edge aggregates observed non-reply Hubble flow events and does not represent a single unique TCP session or an authorized network permission.",
	}

	writeJSON(w, r, http.StatusOK, resp, true)
}

func (s *Server) HandleEdgeFlows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	desc, err := DecodeEdgeID(r.PathValue("edgeId"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_edge_id", err.Error())
		return
	}

	window, err := parseTimeWindow(r, 15*time.Minute)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}
	limit, offset, err := parsePagination(r, DefaultPageLimit, MaxPageLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	verdict := strings.TrimSpace(r.URL.Query().Get("verdict"))

	where := []string{
		"cluster_id = $1",
		"observed_at >= $2",
		"observed_at <= $3",
		"src_endpoint_key = $4",
		"dst_endpoint_key = $5",
		"UPPER(protocol) = UPPER($6)",
		"reply_status <> 'reply'",
	}
	args := []any{desc.ClusterID, window.Start.UTC(), window.End.UTC(), desc.SrcKey, desc.DstKey, desc.Protocol}
	idx := 7

	if desc.DstPort == nil {
		where = append(where, "dst_port IS NULL")
	} else {
		where = append(where, fmt.Sprintf("dst_port = $%d", idx))
		args = append(args, *desc.DstPort)
		idx++
	}
	if verdict != "" {
		where = append(where, fmt.Sprintf("UPPER(verdict) = UPPER($%d)", idx))
		args = append(args, verdict)
		idx++
	}

	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.store.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM normalized_flows WHERE "+whereSQL, args...).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting edge flows")
		return
	}

	listSQL := fmt.Sprintf(`
		SELECT id, network_event_id, observed_at,
		       src_endpoint_key, dst_endpoint_key, src_endpoint_type, dst_endpoint_type,
		       src_ip, dst_ip, protocol, src_port, dst_port, verdict, drop_reason,
		       traffic_direction, reply_status, src_identity_status, dst_identity_status, dst_dns_names
		FROM normalized_flows
		WHERE %s
		ORDER BY observed_at DESC, id DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, idx, idx+1)
	args = append(args, limit, offset)

	rows, err := s.store.Pool().Query(ctx, listSQL, args...)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying edge flows")
		return
	}
	defer rows.Close()

	flows, err := scanFlowRows(rows)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed reading edge flows")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"edge_id": r.PathValue("edgeId"),
		"observation_window": apimodels.TimeWindowMeta{
			Start:      window.Start.UTC(),
			End:        window.End.UTC(),
			Resolution: securitycontext.ResolutionExactFlows,
		},
		"flows": flows,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: offset+len(flows) < total,
		},
	}, false)
}
