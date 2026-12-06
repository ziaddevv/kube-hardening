package securitycontext

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kube-hardening/collector/internal/aggregation"
)

// EdgeQueryResolution describes the exact time-window data source precision.
const (
	ResolutionExactFlows    = "exact_flows"
	ResolutionHybrid        = "hybrid"
	ResolutionCoarseBuckets = "coarse_buckets"
)

// EdgeQuery filters communication relationships over an exact observation window.
type EdgeQuery struct {
	ClusterID    string
	Namespace    string // matches src_namespace = ns OR dst_namespace = ns (preserving external/cross-ns)
	WorkloadNS   string // optional exact workload filter (matches src OR dst unless Direction is set)
	WorkloadName string
	Direction    string // "", "outbound", "inbound"
	Protocol     string
	DstPort      *int
	Verdict      string // "", "FORWARDED", "DROPPED"
	Window       aggregation.ObservationWindow
}

// EdgeQueryResult returns aggregated edges together with transparent resolution metadata.
type EdgeQueryResult struct {
	Edges             []aggregation.EdgeAggregate
	Resolution        string     `json:"resolution"`
	ExactCoverageFrom *time.Time `json:"exact_coverage_from,omitempty"`
	CoarseBucketSize  string     `json:"coarse_bucket_size,omitempty"`
}

// QueryCommunicationEdges computes accurate communication edges over [Window.Start, Window.End]:
//   - For any range covered by normalized_flows, aggregates directly from normalized_flows
//     using exact observed_at bounds (accurate to the second for 5m, 15m, 1h, custom windows).
//   - For older ranges beyond normalized_flows retention, seamlessly stitches or falls back
//     to communication_edges buckets and clearly reports resolution + exact_coverage_from.
func (s *Service) QueryCommunicationEdges(ctx context.Context, q EdgeQuery) (*EdgeQueryResult, error) {
	if q.Window.End.IsZero() {
		q.Window.End = time.Now().UTC()
	}
	if q.Window.Start.IsZero() {
		q.Window.Start = q.Window.End.Add(-15 * time.Minute)
	}
	q.Window.Start = q.Window.Start.UTC()
	q.Window.End = q.Window.End.UTC()

	// Determine earliest exact normalized flow coverage for this cluster.
	var exactFrom *time.Time
	if err := s.store.Pool().QueryRow(ctx, `
		SELECT MIN(observed_at) FROM normalized_flows WHERE cluster_id = $1
	`, q.ClusterID).Scan(&exactFrom); err != nil {
		return nil, fmt.Errorf("check normalized_flows coverage: %w", err)
	}

	// Case 1: No normalized flows retained at all -> use coarse communication_edges.
	if exactFrom == nil {
		edges, err := s.queryCoarseEdges(ctx, q, q.Window.Start, q.Window.End)
		if err != nil {
			return nil, err
		}
		return &EdgeQueryResult{
			Edges:            edges,
			Resolution:       ResolutionCoarseBuckets,
			CoarseBucketSize: "5m",
		}, nil
	}

	exactStart := exactFrom.UTC()

	// Case 2: Entire requested window falls within exact normalized_flows coverage (or starts after earliest retained flow).
	if !q.Window.Start.Before(exactStart) {
		edges, err := s.queryExactFlowEdges(ctx, q, q.Window.Start, q.Window.End)
		if err != nil {
			return nil, err
		}
		return &EdgeQueryResult{
			Edges:             edges,
			Resolution:        ResolutionExactFlows,
			ExactCoverageFrom: &exactStart,
		}, nil
	}

	// Case 3: Entire requested window is older than exact normalized_flows coverage.
	if !q.Window.End.After(exactStart) {
		edges, err := s.queryCoarseEdges(ctx, q, q.Window.Start, q.Window.End)
		if err != nil {
			return nil, err
		}
		return &EdgeQueryResult{
			Edges:             edges,
			Resolution:        ResolutionCoarseBuckets,
			ExactCoverageFrom: &exactStart,
			CoarseBucketSize:  "5m",
		}, nil
	}

	// Case 4: Hybrid window — stitch coarse buckets for [Start, exactStart) + exact flows for [exactStart, End].
	coarseEdges, err := s.queryCoarseEdges(ctx, q, q.Window.Start, exactStart)
	if err != nil {
		return nil, err
	}
	exactEdges, err := s.queryExactFlowEdges(ctx, q, exactStart, q.Window.End)
	if err != nil {
		return nil, err
	}
	merged := mergeEdgeSlices(coarseEdges, exactEdges, q.ClusterID, q.Window)
	return &EdgeQueryResult{
		Edges:             merged,
		Resolution:        ResolutionHybrid,
		ExactCoverageFrom: &exactStart,
		CoarseBucketSize:  "5m",
	}, nil
}

func (s *Service) queryExactFlowEdges(ctx context.Context, q EdgeQuery, from, to time.Time) ([]aggregation.EdgeAggregate, error) {
	where := []string{
		"cluster_id = $1",
		"observed_at >= $2",
		"observed_at <= $3",
		"reply_status <> 'reply'",
	}
	args := []any{q.ClusterID, from, to}
	argIdx := 4

	if strings.TrimSpace(q.Namespace) != "" {
		where = append(where, fmt.Sprintf("(src_namespace = $%d OR dst_namespace = $%d)", argIdx, argIdx))
		args = append(args, strings.TrimSpace(q.Namespace))
		argIdx++
	}
	if strings.TrimSpace(q.WorkloadName) != "" {
		switch q.Direction {
		case "outbound":
			where = append(where, fmt.Sprintf("(src_namespace = $%d AND src_workload_name = $%d)", argIdx, argIdx+1))
		case "inbound":
			where = append(where, fmt.Sprintf("(dst_namespace = $%d AND dst_workload_name = $%d)", argIdx, argIdx+1))
		default:
			where = append(where, fmt.Sprintf("((src_namespace = $%d AND src_workload_name = $%d) OR (dst_namespace = $%d AND dst_workload_name = $%d))", argIdx, argIdx+1, argIdx, argIdx+1))
		}
		args = append(args, strings.TrimSpace(q.WorkloadNS), strings.TrimSpace(q.WorkloadName))
		argIdx += 2
	}
	if strings.TrimSpace(q.Protocol) != "" {
		where = append(where, fmt.Sprintf("UPPER(protocol) = UPPER($%d)", argIdx))
		args = append(args, strings.TrimSpace(q.Protocol))
		argIdx++
	}
	if q.DstPort != nil {
		where = append(where, fmt.Sprintf("dst_port = $%d", argIdx))
		args = append(args, *q.DstPort)
		argIdx++
	}
	if strings.TrimSpace(q.Verdict) != "" {
		where = append(where, fmt.Sprintf("UPPER(verdict) = UPPER($%d)", argIdx))
		args = append(args, strings.TrimSpace(q.Verdict))
		argIdx++
	}

	sqlQuery := fmt.Sprintf(`
		SELECT
			src_endpoint_key, dst_endpoint_key,
			MAX(src_endpoint_type), MAX(dst_endpoint_type),
			MAX(src_namespace), MAX(dst_namespace),
			MAX(src_workload_kind), MAX(src_workload_name),
			MAX(dst_workload_kind), MAX(dst_workload_name),
			MAX(src_workload_id), MAX(dst_workload_id),
			protocol, COALESCE(dst_port, -1) AS port_val,
			MIN(observed_at), MAX(observed_at),
			COUNT(*) FILTER (WHERE verdict = 'FORWARDED') AS fwd,
			COUNT(*) FILTER (WHERE verdict = 'DROPPED') AS drp,
			COUNT(*) FILTER (WHERE verdict NOT IN ('FORWARDED', 'DROPPED')) AS oth,
			COALESCE(jsonb_agg(drop_reason) FILTER (WHERE verdict = 'DROPPED' AND drop_reason <> ''), '[]'::jsonb),
			COALESCE(jsonb_agg(dst_dns_names) FILTER (WHERE jsonb_array_length(dst_dns_names) > 0), '[]'::jsonb)
		FROM normalized_flows
		WHERE %s
		GROUP BY src_endpoint_key, dst_endpoint_key, protocol, COALESCE(dst_port, -1)
		ORDER BY COUNT(*) DESC, src_endpoint_key, dst_endpoint_key
	`, strings.Join(where, " AND "))

	rows, err := s.store.Pool().Query(ctx, sqlQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("query exact normalized_flows edges: %w", err)
	}
	defer rows.Close()

	return scanExactFlowEdges(rows, q.ClusterID, q.Window)
}

func (s *Service) queryCoarseEdges(ctx context.Context, q EdgeQuery, from, to time.Time) ([]aggregation.EdgeAggregate, error) {
	where := []string{
		"cluster_id = $1",
		"window_end > $2",
		"window_start < $3",
	}
	args := []any{q.ClusterID, from, to}
	argIdx := 4

	if strings.TrimSpace(q.Namespace) != "" {
		where = append(where, fmt.Sprintf("(src_namespace = $%d OR dst_namespace = $%d)", argIdx, argIdx))
		args = append(args, strings.TrimSpace(q.Namespace))
		argIdx++
	}
	if strings.TrimSpace(q.WorkloadName) != "" {
		switch q.Direction {
		case "outbound":
			where = append(where, fmt.Sprintf("(src_namespace = $%d AND src_workload_name = $%d)", argIdx, argIdx+1))
		case "inbound":
			where = append(where, fmt.Sprintf("(dst_namespace = $%d AND dst_workload_name = $%d)", argIdx, argIdx+1))
		default:
			where = append(where, fmt.Sprintf("((src_namespace = $%d AND src_workload_name = $%d) OR (dst_namespace = $%d AND dst_workload_name = $%d))", argIdx, argIdx+1, argIdx, argIdx+1))
		}
		args = append(args, strings.TrimSpace(q.WorkloadNS), strings.TrimSpace(q.WorkloadName))
		argIdx += 2
	}
	if strings.TrimSpace(q.Protocol) != "" {
		where = append(where, fmt.Sprintf("UPPER(protocol) = UPPER($%d)", argIdx))
		args = append(args, strings.TrimSpace(q.Protocol))
		argIdx++
	}
	if q.DstPort != nil {
		where = append(where, fmt.Sprintf("dst_port = $%d", argIdx))
		args = append(args, *q.DstPort)
		argIdx++
	}
	if strings.EqualFold(strings.TrimSpace(q.Verdict), "FORWARDED") {
		where = append(where, "forwarded_observations > 0")
	} else if strings.EqualFold(strings.TrimSpace(q.Verdict), "DROPPED") {
		where = append(where, "dropped_observations > 0")
	}

	sqlQuery := fmt.Sprintf(`
		SELECT
			src_endpoint_key, dst_endpoint_key,
			MAX(src_endpoint_type), MAX(dst_endpoint_type),
			MAX(src_namespace), MAX(dst_namespace),
			MAX(src_workload_kind), MAX(src_workload_name),
			MAX(dst_workload_kind), MAX(dst_workload_name),
			MAX(src_workload_id), MAX(dst_workload_id),
			protocol, dst_port,
			MIN(first_seen_at), MAX(last_seen_at),
			SUM(forwarded_observations), SUM(dropped_observations), SUM(other_verdict_observations),
			COALESCE(jsonb_agg(drop_reasons), '[]'::jsonb),
			COALESCE(jsonb_agg(dst_dns_names), '[]'::jsonb)
		FROM communication_edges
		WHERE %s
		GROUP BY src_endpoint_key, dst_endpoint_key, protocol, dst_port
		ORDER BY SUM(forwarded_observations) + SUM(dropped_observations) DESC, src_endpoint_key, dst_endpoint_key
	`, strings.Join(where, " AND "))

	rows, err := s.store.Pool().Query(ctx, sqlQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("query coarse communication_edges: %w", err)
	}
	defer rows.Close()

	return scanCoarseEdgesWithIDs(rows, q.ClusterID, q.Window)
}

func scanExactFlowEdges(rows pgx.Rows, clusterID string, window aggregation.ObservationWindow) ([]aggregation.EdgeAggregate, error) {
	out := []aggregation.EdgeAggregate{}
	for rows.Next() {
		var (
			e          aggregation.EdgeAggregate
			dstPortVal int
			reasonsArr []byte
			dnsArr     []byte
		)
		if err := rows.Scan(
			&e.SrcEndpointKey, &e.DstEndpointKey,
			&e.SrcEndpointType, &e.DstEndpointType,
			&e.SrcNamespace, &e.DstNamespace,
			&e.SrcWorkloadKind, &e.SrcWorkloadName,
			&e.DstWorkloadKind, &e.DstWorkloadName,
			&e.SrcWorkloadID, &e.DstWorkloadID,
			&e.Protocol, &dstPortVal,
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
		var reasonList []string
		if err := json.Unmarshal(reasonsArr, &reasonList); err == nil && len(reasonList) > 0 {
			m := make(map[string]int64)
			for _, r := range reasonList {
				if r != "" {
					m[r]++
				}
			}
			if len(m) > 0 {
				e.DropReasons = m
			}
		}
		e.DstDNSNames = mergeDNSLists(dnsArr)
		out = append(out, e)
	}
	return out, rows.Err()
}

func scanCoarseEdgesWithIDs(rows pgx.Rows, clusterID string, window aggregation.ObservationWindow) ([]aggregation.EdgeAggregate, error) {
	out := []aggregation.EdgeAggregate{}
	for rows.Next() {
		var (
			e          aggregation.EdgeAggregate
			dstPortVal int
			reasonsArr []byte
			dnsArr     []byte
		)
		if err := rows.Scan(
			&e.SrcEndpointKey, &e.DstEndpointKey,
			&e.SrcEndpointType, &e.DstEndpointType,
			&e.SrcNamespace, &e.DstNamespace,
			&e.SrcWorkloadKind, &e.SrcWorkloadName,
			&e.DstWorkloadKind, &e.DstWorkloadName,
			&e.SrcWorkloadID, &e.DstWorkloadID,
			&e.Protocol, &dstPortVal,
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

func mergeEdgeSlices(a, b []aggregation.EdgeAggregate, clusterID string, window aggregation.ObservationWindow) []aggregation.EdgeAggregate {
	type k struct {
		src, dst, proto string
		port            int
	}
	combined := make(map[k]*aggregation.EdgeAggregate)
	addAll := func(list []aggregation.EdgeAggregate) {
		for _, e := range list {
			pv := aggregation.PortNone
			if e.DstPort != nil {
				pv = *e.DstPort
			}
			key := k{src: e.SrcEndpointKey, dst: e.DstEndpointKey, proto: e.Protocol, port: pv}
			cur, ok := combined[key]
			if !ok {
				cp := e
				cp.ClusterID = clusterID
				cp.WindowStart = window.Start
				cp.WindowEnd = window.End
				if len(e.DropReasons) > 0 {
					cp.DropReasons = make(map[string]int64, len(e.DropReasons))
					for rk, rv := range e.DropReasons {
						cp.DropReasons[rk] = rv
					}
				}
				combined[key] = &cp
				continue
			}
			if e.FirstSeenAt.Before(cur.FirstSeenAt) {
				cur.FirstSeenAt = e.FirstSeenAt
			}
			if e.LastSeenAt.After(cur.LastSeenAt) {
				cur.LastSeenAt = e.LastSeenAt
			}
			cur.ForwardedObservations += e.ForwardedObservations
			cur.DroppedObservations += e.DroppedObservations
			cur.OtherVerdictObservations += e.OtherVerdictObservations
			if len(e.DropReasons) > 0 {
				if cur.DropReasons == nil {
					cur.DropReasons = make(map[string]int64)
				}
				for rk, rv := range e.DropReasons {
					cur.DropReasons[rk] += rv
				}
			}
			if len(e.DstDNSNames) > 0 {
				set := make(map[string]struct{})
				for _, n := range cur.DstDNSNames {
					set[n] = struct{}{}
				}
				for _, n := range e.DstDNSNames {
					set[n] = struct{}{}
				}
				mergedNames := make([]string, 0, len(set))
				for n := range set {
					mergedNames = append(mergedNames, n)
				}
				sort.Strings(mergedNames)
				cur.DstDNSNames = mergedNames
			}
		}
	}
	addAll(a)
	addAll(b)

	out := make([]aggregation.EdgeAggregate, 0, len(combined))
	for _, v := range combined {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].ForwardedObservations + out[i].DroppedObservations
		tj := out[j].ForwardedObservations + out[j].DroppedObservations
		if ti != tj {
			return ti > tj
		}
		if out[i].SrcEndpointKey != out[j].SrcEndpointKey {
			return out[i].SrcEndpointKey < out[j].SrcEndpointKey
		}
		return out[i].DstEndpointKey < out[j].DstEndpointKey
	})
	return out
}
