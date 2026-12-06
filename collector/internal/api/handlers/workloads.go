package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

func (s *Server) HandleListWorkloads(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	clusterID := s.clusterIDParam(r)
	namespace := strings.TrimSpace(q.Get("namespace"))
	kind := strings.TrimSpace(q.Get("kind"))
	name := strings.TrimSpace(q.Get("name"))
	search := strings.TrimSpace(q.Get("search"))
	if search == "" {
		search = strings.TrimSpace(q.Get("q"))
	}
	state := strings.ToLower(strings.TrimSpace(q.Get("state")))
	if state == "" {
		if incDel, err := parseBoolQuery(r, "include_deleted", false); err == nil && incDel {
			state = "all"
		} else {
			state = "active"
		}
	}
	if state != "active" && state != "deleted" && state != "all" {
		writeError(w, http.StatusBadRequest, "invalid_param", "state must be one of: active, deleted, all")
		return
	}

	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	orderClause := "w.namespace ASC, w.name ASC, w.id ASC"
	switch sortBy {
	case "", "name":
		orderClause = "w.namespace ASC, w.name ASC, w.id ASC"
	case "last_seen", "last_observed":
		orderClause = "w.last_seen_at DESC, w.id ASC"
	case "kind":
		orderClause = "w.kind ASC, w.namespace ASC, w.name ASC"
	default:
		writeError(w, http.StatusBadRequest, "invalid_param", "sort must be one of: name, last_seen, kind")
		return
	}

	limit, offset, err := parsePagination(r, DefaultPageLimit, MaxPageLimit)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}

	where := []string{"w.cluster_id = $1"}
	args := []any{clusterID}
	idx := 2

	if namespace != "" {
		where = append(where, fmt.Sprintf("w.namespace = $%d", idx))
		args = append(args, namespace)
		idx++
	}
	if kind != "" {
		where = append(where, fmt.Sprintf("LOWER(w.kind) = LOWER($%d)", idx))
		args = append(args, kind)
		idx++
	}
	if name != "" {
		where = append(where, fmt.Sprintf("w.name = $%d", idx))
		args = append(args, name)
		idx++
	}
	if search != "" {
		where = append(where, fmt.Sprintf("(w.name ILIKE $%d OR w.namespace ILIKE $%d OR w.kind ILIKE $%d)", idx, idx, idx))
		args = append(args, "%"+search+"%")
		idx++
	}
	switch state {
	case "active":
		where = append(where, "w.deleted_at IS NULL")
	case "deleted":
		where = append(where, "w.deleted_at IS NOT NULL")
	}

	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := s.store.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM workloads w WHERE "+whereSQL, args...).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting workloads")
		return
	}

	listSQL := fmt.Sprintf(`
		SELECT
			w.id, w.cluster_id, w.namespace, w.kind, w.name, w.controller_uid, w.workload_key,
			w.labels, w.first_seen_at, w.last_seen_at, w.deleted_at,
			EXISTS (SELECT 1 FROM resources r WHERE r.cluster_id = w.cluster_id AND r.uid = w.controller_uid) AS has_cfg
		FROM workloads w
		WHERE %s
		ORDER BY %s
		LIMIT $%d OFFSET $%d
	`, whereSQL, orderClause, idx, idx+1)
	args = append(args, limit, offset)

	rows, err := s.store.Pool().Query(ctx, listSQL, args...)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying workloads")
		return
	}
	defer rows.Close()

	items := []apimodels.WorkloadItem{}
	for rows.Next() {
		item, scanErr := scanWorkloadItem(rows)
		if scanErr != nil {
			writeError(w, http.StatusInternalServerError, "scan_error", "failed scanning workload")
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating workloads")
		return
	}

	// Enrich workloads with active Pod counts in a single batched query per request.
	s.populateActivePodCounts(ctx, clusterID, namespace, items)

	writeJSON(w, r, http.StatusOK, map[string]any{
		"workloads": items,
		"pagination": apimodels.PaginationMeta{
			Limit:   limit,
			Offset:  offset,
			Total:   total,
			HasMore: offset+len(items) < total,
		},
	}, true)
}

func (s *Server) HandleGetWorkload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}

	window, err := parseTimeWindow(r, 1*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}

	pods, err := s.fetchWorkloadPodDetails(ctx, wl)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed loading associated pods")
		return
	}

	secCtx, err := s.secCtx.GetWorkloadContext(ctx, securitycontext.WorkloadQuery{
		ClusterID:    wl.ClusterID,
		Namespace:    wl.Namespace,
		WorkloadName: wl.Name,
		Window:       window,
		HistoryLimit: 1,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed loading workload context")
		return
	}

	edgeRes, err := s.secCtx.QueryCommunicationEdges(ctx, securitycontext.EdgeQuery{
		ClusterID:    wl.ClusterID,
		WorkloadNS:   wl.Namespace,
		WorkloadName: wl.Name,
		Window:       window,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed loading workload communication summary")
		return
	}

	var fwd, drp int64
	for _, e := range edgeRes.Edges {
		fwd += e.ForwardedObservations
		drp += e.DroppedObservations
	}

	resp := apimodels.WorkloadDetailResponse{
		Workload:             wl,
		AssociatedPods:       pods,
		CandidateServices:    secCtx.CandidateServices,
		CandidatePolicyCount: len(secCtx.CandidatePolicies),
		CommunicationSummary: apimodels.WorkloadCommSummary{
			InboundRelationships:  len(secCtx.AggregatedNetworkLogs.Inbound),
			OutboundRelationships: len(secCtx.AggregatedNetworkLogs.Outbound),
			ExternalDestinations:  len(secCtx.AggregatedNetworkLogs.ExternalDestinations),
			ForwardedObservations: fwd,
			DroppedObservations:   drp,
		},
		ObservationWindow: apimodels.TimeWindowMeta{
			Start:             window.Start.UTC(),
			End:               window.End.UTC(),
			Resolution:        edgeRes.Resolution,
			ExactCoverageFrom: edgeRes.ExactCoverageFrom,
			CoarseBucketSize:  edgeRes.CoarseBucketSize,
		},
	}

	writeJSON(w, r, http.StatusOK, resp, true)
}

func (s *Server) HandleWorkloadConnections(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
		return
	}

	window, err := parseTimeWindow(r, 15*time.Minute)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_window", err.Error())
		return
	}
	direction := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("direction")))
	if direction != "" && direction != "inbound" && direction != "outbound" {
		writeError(w, http.StatusBadRequest, "invalid_param", "direction must be inbound or outbound")
		return
	}
	includeExt, err := parseBoolQuery(r, "include_external", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeInfra, err := parseBoolQuery(r, "include_infrastructure", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeDropped, err := parseBoolQuery(r, "include_dropped", true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	protocol := strings.TrimSpace(r.URL.Query().Get("protocol"))
	verdict := strings.TrimSpace(r.URL.Query().Get("verdict"))

	edgeRes, err := s.secCtx.QueryCommunicationEdges(ctx, securitycontext.EdgeQuery{
		ClusterID:    wl.ClusterID,
		WorkloadNS:   wl.Namespace,
		WorkloadName: wl.Name,
		Direction:    direction,
		Protocol:     protocol,
		Verdict:      verdict,
		Window:       window,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying workload connections")
		return
	}

	outbound := []apimodels.GraphEdge{}
	inbound := []apimodels.GraphEdge{}
	for _, e := range edgeRes.Edges {
		isExt := isExternalType(e.SrcEndpointType) || isExternalType(e.DstEndpointType)
		isInfra := isInfraType(e.SrcEndpointType) || isInfraType(e.DstEndpointType)
		if !includeExt && isExt {
			continue
		}
		if !includeInfra && isInfra {
			continue
		}
		if !includeDropped && e.ForwardedObservations == 0 && e.DroppedObservations > 0 {
			continue
		}
		ge := toGraphEdge(e, !includeDropped)
		if e.SrcNamespace == wl.Namespace && e.SrcWorkloadName == wl.Name {
			outbound = append(outbound, ge)
		} else {
			inbound = append(inbound, ge)
		}
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id": wl.ID,
		"workload":    wl,
		"observation_window": apimodels.TimeWindowMeta{
			Start:             window.Start.UTC(),
			End:               window.End.UTC(),
			Resolution:        edgeRes.Resolution,
			ExactCoverageFrom: edgeRes.ExactCoverageFrom,
			CoarseBucketSize:  edgeRes.CoarseBucketSize,
		},
		"outbound": outbound,
		"inbound":  inbound,
		"notice":   "Counts represent Hubble flow observations rather than unique TCP connections.",
	}, true)
}

func (s *Server) HandleWorkloadFlows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wl, status, errMsg := s.lookupWorkloadByPath(ctx, r)
	if status != 0 {
		writeError(w, status, "workload_lookup_failed", errMsg)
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
	direction := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("direction")))
	if direction != "" && direction != "inbound" && direction != "outbound" {
		writeError(w, http.StatusBadRequest, "invalid_param", "direction must be inbound or outbound")
		return
	}
	protocol := strings.TrimSpace(r.URL.Query().Get("protocol"))
	verdict := strings.TrimSpace(r.URL.Query().Get("verdict"))
	includeReplies, err := parseBoolQuery(r, "include_replies", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	where := []string{
		"cluster_id = $1",
		"observed_at >= $2",
		"observed_at <= $3",
	}
	args := []any{wl.ClusterID, window.Start.UTC(), window.End.UTC()}
	idx := 4

	switch direction {
	case "outbound":
		where = append(where, fmt.Sprintf("(src_namespace = $%d AND src_workload_name = $%d)", idx, idx+1))
	case "inbound":
		where = append(where, fmt.Sprintf("(dst_namespace = $%d AND dst_workload_name = $%d)", idx, idx+1))
	default:
		where = append(where, fmt.Sprintf("((src_namespace = $%d AND src_workload_name = $%d) OR (dst_namespace = $%d AND dst_workload_name = $%d))", idx, idx+1, idx, idx+1))
	}
	args = append(args, wl.Namespace, wl.Name)
	idx += 2

	if !includeReplies {
		where = append(where, "reply_status <> 'reply'")
	}
	if protocol != "" {
		where = append(where, fmt.Sprintf("UPPER(protocol) = UPPER($%d)", idx))
		args = append(args, protocol)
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
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting workload flows")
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
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying workload flows")
		return
	}
	defer rows.Close()

	flows, err := scanFlowRows(rows)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed reading workload flows")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"workload_id": wl.ID,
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

func (s *Server) lookupWorkloadByPath(ctx context.Context, r *http.Request) (apimodels.WorkloadItem, int, string) {
	rawID := r.PathValue("workloadId")
	id, err := ParseWorkloadID(rawID)
	if err != nil {
		return apimodels.WorkloadItem{}, http.StatusBadRequest, err.Error()
	}

	row := s.store.Pool().QueryRow(ctx, `
		SELECT
			w.id, w.cluster_id, w.namespace, w.kind, w.name, w.controller_uid, w.workload_key,
			w.labels, w.first_seen_at, w.last_seen_at, w.deleted_at,
			EXISTS (SELECT 1 FROM resources r WHERE r.cluster_id = w.cluster_id AND r.uid = w.controller_uid) AS has_cfg
		FROM workloads w
		WHERE w.id = $1
	`, id)
	item, scanErr := scanWorkloadItem(row)
	if scanErr != nil {
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return apimodels.WorkloadItem{}, http.StatusNotFound, fmt.Sprintf("workload %q not found", rawID)
		}
		return apimodels.WorkloadItem{}, http.StatusServiceUnavailable, "failed querying workload"
	}
	return item, 0, ""
}

type scannableRow interface {
	Scan(dest ...any) error
}

func scanWorkloadItem(row scannableRow) (apimodels.WorkloadItem, error) {
	var (
		id        int64
		item      apimodels.WorkloadItem
		labelsRaw []byte
	)
	if err := row.Scan(
		&id, &item.ClusterID, &item.Namespace, &item.Kind, &item.Name,
		&item.ControllerUID, &item.WorkloadKey, &labelsRaw,
		&item.FirstObservedAt, &item.LastObservedAt, &item.DeletedAt, &item.ConfigurationAvailable,
	); err != nil {
		return apimodels.WorkloadItem{}, err
	}
	item.ID = FormatWorkloadID(id)
	item.FirstObservedAt = item.FirstObservedAt.UTC()
	item.LastObservedAt = item.LastObservedAt.UTC()
	if item.DeletedAt != nil {
		t := item.DeletedAt.UTC()
		item.DeletedAt = &t
		item.Status = "deleted"
	} else {
		item.Status = "active"
	}
	if len(labelsRaw) > 0 {
		_ = json.Unmarshal(labelsRaw, &item.Labels)
	}
	return item, nil
}

func (s *Server) fetchWorkloadPodDetails(ctx context.Context, wl apimodels.WorkloadItem) ([]apimodels.PodDetail, error) {
	// Fetch owned child RS/Job UIDs when controller_uid is known.
	ownerUIDs := map[string]bool{}
	if wl.ControllerUID != "" {
		ownerUIDs[wl.ControllerUID] = true
		cRows, err := s.store.Pool().Query(ctx, `
			SELECT uid, owner_references FROM resources
			WHERE cluster_id = $1 AND namespace = $2 AND kind IN ('ReplicaSet','Job')
		`, wl.ClusterID, wl.Namespace)
		if err == nil {
			for cRows.Next() {
				var cUID string
				var ownersRaw []byte
				if cRows.Scan(&cUID, &ownersRaw) == nil && jsonContainsOwnerUID(ownersRaw, wl.ControllerUID) {
					ownerUIDs[cUID] = true
				}
			}
			cRows.Close()
		}
	}

	rows, err := s.store.Pool().Query(ctx, `
		SELECT uid, name, namespace, pod_ip, node_name, labels, owner_references, resource_json, first_seen_at, last_updated_at, deleted_at
		FROM resources
		WHERE cluster_id = $1 AND namespace = $2 AND kind = 'Pod'
		ORDER BY (deleted_at IS NULL) DESC, last_updated_at DESC
	`, wl.ClusterID, wl.Namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pods := []apimodels.PodDetail{}
	for rows.Next() {
		var p apimodels.PodDetail
		var labelsRaw, ownersRaw, resRaw []byte
		if err := rows.Scan(&p.UID, &p.Name, &p.Namespace, &p.PodIP, &p.NodeName, &labelsRaw, &ownersRaw, &resRaw, &p.FirstSeenAt, &p.LastUpdatedAt, &p.DeletedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(labelsRaw, &p.Labels)

		matched := p.UID == wl.ControllerUID
		if !matched {
			for oUID := range ownerUIDs {
				if jsonContainsOwnerUID(ownersRaw, oUID) {
					matched = true
					break
				}
			}
		}
		if !matched && p.Labels["app"] == wl.Name {
			matched = true
		}
		if !matched {
			continue
		}

		var obj struct {
			Spec struct {
				SecurityContext json.RawMessage `json:"securityContext"`
				Containers      []struct {
					Name            string          `json:"name"`
					Image           string          `json:"image"`
					Ports           json.RawMessage `json:"ports"`
					Resources       json.RawMessage `json:"resources"`
					SecurityContext json.RawMessage `json:"securityContext"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		}
		if err := json.Unmarshal(resRaw, &obj); err == nil {
			p.Phase = obj.Status.Phase
			p.PodSecurityContext = obj.Spec.SecurityContext
			for _, c := range obj.Spec.Containers {
				p.Containers = append(p.Containers, apimodels.ContainerDetail{
					Name:            c.Name,
					Image:           c.Image,
					Ports:           c.Ports,
					Resources:       c.Resources,
					SecurityContext: c.SecurityContext,
				})
			}
		}
		p.FirstSeenAt = p.FirstSeenAt.UTC()
		p.LastUpdatedAt = p.LastUpdatedAt.UTC()
		pods = append(pods, p)
	}
	return pods, rows.Err()
}

func (s *Server) populateActivePodCounts(ctx context.Context, clusterID, namespace string, items []apimodels.WorkloadItem) {
	if len(items) == 0 {
		return
	}
	// Map ReplicaSet / Job UID -> parent controller UID (Deployment / CronJob).
	childToParent := map[string]string{}
	cSQL := `SELECT uid, owner_references FROM resources WHERE cluster_id = $1 AND deleted_at IS NULL AND kind IN ('ReplicaSet','Job')`
	cArgs := []any{clusterID}
	if namespace != "" {
		cSQL += ` AND namespace = $2`
		cArgs = append(cArgs, namespace)
	}
	if cRows, err := s.store.Pool().Query(ctx, cSQL, cArgs...); err == nil {
		for cRows.Next() {
			var uid string
			var ownersRaw []byte
			if cRows.Scan(&uid, &ownersRaw) == nil {
				var refs []struct {
					UID string `json:"uid"`
				}
				if json.Unmarshal(ownersRaw, &refs) == nil && len(refs) > 0 && refs[0].UID != "" {
					childToParent[uid] = refs[0].UID
				}
			}
		}
		cRows.Close()
	}

	pSQL := `SELECT uid, namespace, labels, owner_references FROM resources WHERE cluster_id = $1 AND deleted_at IS NULL AND kind = 'Pod'`
	pArgs := []any{clusterID}
	if namespace != "" {
		pSQL += ` AND namespace = $2`
		pArgs = append(pArgs, namespace)
	}
	pRows, err := s.store.Pool().Query(ctx, pSQL, pArgs...)
	if err != nil {
		return
	}
	defer pRows.Close()

	byControllerUID := map[string]int{}
	byNSApp := map[string]int{}
	for pRows.Next() {
		var pUID, pNS string
		var labelsRaw, ownersRaw []byte
		if pRows.Scan(&pUID, &pNS, &labelsRaw, &ownersRaw) != nil {
			continue
		}
		var refs []struct {
			UID string `json:"uid"`
		}
		matchedController := false
		if json.Unmarshal(ownersRaw, &refs) == nil && len(refs) > 0 {
			for _, ref := range refs {
				if ref.UID == "" {
					continue
				}
				if parent, ok := childToParent[ref.UID]; ok {
					byControllerUID[parent]++
					matchedController = true
				} else {
					byControllerUID[ref.UID]++
					matchedController = true
				}
			}
		}
		if !matchedController {
			byControllerUID[pUID]++
		}
		var labels map[string]string
		if json.Unmarshal(labelsRaw, &labels) == nil && labels["app"] != "" {
			byNSApp[pNS+"/"+labels["app"]]++
		}
	}

	for i := range items {
		if items[i].ControllerUID != "" {
			if cnt, ok := byControllerUID[items[i].ControllerUID]; ok {
				items[i].ActivePodCount = cnt
				continue
			}
		}
		if cnt, ok := byNSApp[items[i].Namespace+"/"+items[i].Name]; ok {
			items[i].ActivePodCount = cnt
		}
	}
}

func jsonContainsOwnerUID(raw []byte, target string) bool {
	var refs []struct {
		UID string `json:"uid"`
	}
	if err := json.Unmarshal(raw, &refs); err != nil {
		return false
	}
	for _, r := range refs {
		if r.UID == target {
			return true
		}
	}
	return false
}

func scanFlowRows(rows pgx.Rows) ([]securitycontext.FlowObservation, error) {
	out := []securitycontext.FlowObservation{}
	for rows.Next() {
		var f securitycontext.FlowObservation
		var dnsRaw []byte
		if err := rows.Scan(
			&f.ID, &f.NetworkEventID, &f.ObservedAt,
			&f.SrcEndpointKey, &f.DstEndpointKey, &f.SrcEndpointType, &f.DstEndpointType,
			&f.SrcIP, &f.DstIP, &f.Protocol, &f.SrcPort, &f.DstPort, &f.Verdict, &f.DropReason,
			&f.TrafficDirection, &f.ReplyStatus, &f.SrcIdentityStatus, &f.DstIdentityStatus, &dnsRaw,
		); err != nil {
			return nil, err
		}
		f.ObservedAt = f.ObservedAt.UTC()
		if len(dnsRaw) > 0 {
			_ = json.Unmarshal(dnsRaw, &f.DstDNSNames)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
