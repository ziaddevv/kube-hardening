package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apimodels "github.com/kube-hardening/collector/internal/api/models"
	"github.com/kube-hardening/collector/internal/securitycontext"
)

// HandleListFlows exposes server-side paginated cluster-wide normalized network observations
// for the Network Flow Explorer, preserving missing vs zero values and reply status.
func (s *Server) HandleListFlows(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	clusterID := s.clusterIDParam(r)
	namespace := strings.TrimSpace(q.Get("namespace"))
	workload := strings.TrimSpace(q.Get("workload"))
	protocol := strings.TrimSpace(q.Get("protocol"))
	verdict := strings.TrimSpace(q.Get("verdict"))
	direction := strings.ToUpper(strings.TrimSpace(q.Get("direction")))
	search := strings.TrimSpace(q.Get("search"))
	if search == "" {
		search = strings.TrimSpace(q.Get("q"))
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
	if direction != "" && direction != "INGRESS" && direction != "EGRESS" {
		writeError(w, http.StatusBadRequest, "invalid_param", "direction must be INGRESS or EGRESS")
		return
	}
	dstPort, err := parseOptionalPort(r, "destination_port")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}
	includeReplies, err := parseBoolQuery(r, "include_replies", false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_param", err.Error())
		return
	}

	where := []string{
		"nf.cluster_id = $1",
		"nf.observed_at >= $2",
		"nf.observed_at <= $3",
	}
	args := []any{clusterID, window.Start.UTC(), window.End.UTC()}
	idx := 4

	if !includeReplies {
		where = append(where, "nf.reply_status <> 'reply'")
	}
	if namespace != "" {
		where = append(where, fmt.Sprintf("(nf.src_namespace = $%d OR nf.dst_namespace = $%d)", idx, idx))
		args = append(args, namespace)
		idx++
	}
	if workload != "" {
		where = append(where, fmt.Sprintf("(nf.src_workload_name = $%d OR nf.dst_workload_name = $%d)", idx, idx))
		args = append(args, workload)
		idx++
	}
	if protocol != "" {
		where = append(where, fmt.Sprintf("UPPER(nf.protocol) = UPPER($%d)", idx))
		args = append(args, protocol)
		idx++
	}
	if verdict != "" {
		where = append(where, fmt.Sprintf("UPPER(nf.verdict) = UPPER($%d)", idx))
		args = append(args, verdict)
		idx++
	}
	if direction != "" {
		where = append(where, fmt.Sprintf("UPPER(nf.traffic_direction) = $%d", idx))
		args = append(args, direction)
		idx++
	}
	if dstPort != nil {
		where = append(where, fmt.Sprintf("nf.dst_port = $%d", idx))
		args = append(args, *dstPort)
		idx++
	}
	if search != "" {
		where = append(where, fmt.Sprintf("(nf.src_endpoint_key ILIKE $%d OR nf.dst_endpoint_key ILIKE $%d OR nf.src_ip ILIKE $%d OR nf.dst_ip ILIKE $%d OR nf.drop_reason ILIKE $%d)", idx, idx, idx, idx, idx))
		args = append(args, "%"+search+"%")
		idx++
	}

	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.store.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM normalized_flows nf WHERE "+whereSQL, args...).Scan(&total); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed counting flows")
		return
	}

	listSQL := fmt.Sprintf(`
		SELECT nf.id, nf.network_event_id, nf.observed_at,
		       nf.src_endpoint_key, nf.dst_endpoint_key, nf.src_endpoint_type, nf.dst_endpoint_type,
		       nf.src_ip, nf.dst_ip, nf.protocol, nf.src_port, nf.dst_port, nf.verdict, nf.drop_reason,
		       nf.traffic_direction, nf.reply_status, nf.src_identity_status, nf.dst_identity_status, nf.dst_dns_names,
		       COALESCE(ne.node_name, '')
		FROM normalized_flows nf
		LEFT JOIN network_events ne ON ne.id = nf.network_event_id
		WHERE %s
		ORDER BY nf.observed_at DESC, nf.id DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, idx, idx+1)
	args = append(args, limit, offset)

	rows, err := s.store.Pool().Query(ctx, listSQL, args...)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying flows")
		return
	}
	defer rows.Close()

	flows := []securitycontext.FlowObservation{}
	for rows.Next() {
		var f securitycontext.FlowObservation
		var dnsRaw []byte
		if err := rows.Scan(
			&f.ID, &f.NetworkEventID, &f.ObservedAt,
			&f.SrcEndpointKey, &f.DstEndpointKey, &f.SrcEndpointType, &f.DstEndpointType,
			&f.SrcIP, &f.DstIP, &f.Protocol, &f.SrcPort, &f.DstPort, &f.Verdict, &f.DropReason,
			&f.TrafficDirection, &f.ReplyStatus, &f.SrcIdentityStatus, &f.DstIdentityStatus, &dnsRaw,
			&f.NodeName,
		); err != nil {
			writeError(w, http.StatusInternalServerError, "scan_error", "failed reading flows")
			return
		}
		f.ObservedAt = f.ObservedAt.UTC()
		if len(dnsRaw) > 0 {
			_ = json.Unmarshal(dnsRaw, &f.DstDNSNames)
		}
		flows = append(flows, f)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "scan_error", "failed iterating flows")
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"cluster_id": clusterID,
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
		"notice": "Rows represent individual Hubble flow observations (not unique TCP connections or transferred bytes). Raw event JSON availability is bounded by raw retention.",
	}, false)
}

// HandleGetFlow returns a single normalized observation together with its original sanitized
// Hubble event JSON when still present within the raw network_events retention window.
func (s *Server) HandleGetFlow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rawID := strings.TrimSpace(r.PathValue("flowId"))
	flowID, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || flowID <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_flow_id", "flowId must be a positive integer")
		return
	}

	var (
		f          securitycontext.FlowObservation
		dnsRaw     []byte
		origRaw    []byte
		rawPresent bool
	)
	err = s.store.Pool().QueryRow(ctx, `
		SELECT nf.id, nf.network_event_id, nf.observed_at,
		       nf.src_endpoint_key, nf.dst_endpoint_key, nf.src_endpoint_type, nf.dst_endpoint_type,
		       nf.src_ip, nf.dst_ip, nf.protocol, nf.src_port, nf.dst_port, nf.verdict, nf.drop_reason,
		       nf.traffic_direction, nf.reply_status, nf.src_identity_status, nf.dst_identity_status, nf.dst_dns_names,
		       COALESCE(ne.node_name, ''),
		       (ne.id IS NOT NULL) AS raw_present,
		       ne.original_event
		FROM normalized_flows nf
		LEFT JOIN network_events ne ON ne.id = nf.network_event_id
		WHERE nf.id = $1
	`, flowID).Scan(
		&f.ID, &f.NetworkEventID, &f.ObservedAt,
		&f.SrcEndpointKey, &f.DstEndpointKey, &f.SrcEndpointType, &f.DstEndpointType,
		&f.SrcIP, &f.DstIP, &f.Protocol, &f.SrcPort, &f.DstPort, &f.Verdict, &f.DropReason,
		&f.TrafficDirection, &f.ReplyStatus, &f.SrcIdentityStatus, &f.DstIdentityStatus, &dnsRaw,
		&f.NodeName, &rawPresent, &origRaw,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "flow_not_found", fmt.Sprintf("flow %d not found", flowID))
			return
		}
		writeError(w, http.StatusServiceUnavailable, "database_error", "failed querying flow details")
		return
	}
	f.ObservedAt = f.ObservedAt.UTC()
	if len(dnsRaw) > 0 {
		_ = json.Unmarshal(dnsRaw, &f.DstDNSNames)
	}

	resp := map[string]any{
		"flow":               f,
		"raw_event_retained": rawPresent,
	}
	if rawPresent && len(origRaw) > 0 {
		resp["original_event"] = json.RawMessage(origRaw)
	} else {
		resp["retention_notice"] = "Original raw Hubble event JSON is no longer available due to bounded raw event retention."
	}

	writeJSON(w, r, http.StatusOK, resp, false)
}
