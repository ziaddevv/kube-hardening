package aggregation

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kube-hardening/collector/internal/normalization"
)

// PortNone is the sentinel stored in communication_edges.dst_port when a protocol
// (such as ICMPv4/ICMPv6) does not have transport-layer port numbers.
const PortNone = -1

// DefaultWindowSize buckets historical edges into 5-minute UTC intervals so
// coarse rollups remain granular for dashboard queries even after raw/normalized
// flows expire under bounded retention.
const DefaultWindowSize = 5 * time.Minute

// EdgeKey uniquely identifies an aggregated directed communication relationship
// within a time window. Note that traffic_direction is intentionally omitted so
// source EGRESS and destination INGRESS observations of the same dependency fold
// into one directed relationship rather than two separate dependencies.
type EdgeKey struct {
	ClusterID      string
	WindowStart    time.Time
	SrcEndpointKey string
	DstEndpointKey string
	Protocol       string
	DstPort        int // PortNone (-1) when portless
}

// EdgeAggregate represents an aggregated communication relationship ready for
// storage or query output. Counts strictly measure Hubble flow observations
// (not unique TCP connections or transferred bytes).
type EdgeAggregate struct {
	ClusterID                string
	WindowStart              time.Time
	WindowEnd                time.Time
	SrcEndpointKey           string
	DstEndpointKey           string
	SrcEndpointType          string
	DstEndpointType          string
	SrcNamespace             string
	DstNamespace             string
	SrcWorkloadKind          string
	SrcWorkloadName          string
	DstWorkloadKind          string
	DstWorkloadName          string
	SrcWorkloadID            *int64
	DstWorkloadID            *int64
	Protocol                 string
	DstPort                  *int // nil when portless
	FirstSeenAt              time.Time
	LastSeenAt               time.Time
	ForwardedObservations    int64
	DroppedObservations      int64
	OtherVerdictObservations int64
	DropReasons              map[string]int64
	DstDNSNames              []string
}

// AggregateFlows folds a batch of normalized flow observations into deterministic
// time-windowed EdgeAggregate records.
//
// Correctness invariants:
//   - Confirmed reply observations (reply_status == "reply") are excluded so
//     reply packets never create spurious reverse dependencies.
//   - Confirmed non-reply ("non_reply") and unknown reply status ("unknown",
//     e.g., dropped SYN packets where Hubble omits is_reply) are preserved.
//   - Forwarded and dropped observations are counted separately.
func AggregateFlows(flows []normalization.NormalizedFlow, windowSize time.Duration) []EdgeAggregate {
	if windowSize <= 0 {
		windowSize = DefaultWindowSize
	}

	byKey := make(map[EdgeKey]*EdgeAggregate)
	dnsSets := make(map[EdgeKey]map[string]struct{})

	for _, f := range flows {
		// Never generate a reverse dependency from reply traffic.
		if f.ReplyStatus == normalization.ReplyStatusReply {
			continue
		}

		winStart := f.ObservedAt.UTC().Truncate(windowSize)
		portVal := PortNone
		var portPtr *int
		if f.DstPort != nil {
			portVal = *f.DstPort
			p := *f.DstPort
			portPtr = &p
		}

		key := EdgeKey{
			ClusterID:      f.ClusterID,
			WindowStart:    winStart,
			SrcEndpointKey: f.Source.EndpointKey,
			DstEndpointKey: f.Destination.EndpointKey,
			Protocol:       f.Protocol,
			DstPort:        portVal,
		}

		edge, exists := byKey[key]
		if !exists {
			edge = &EdgeAggregate{
				ClusterID:       f.ClusterID,
				WindowStart:     winStart,
				WindowEnd:       winStart.Add(windowSize),
				SrcEndpointKey:  f.Source.EndpointKey,
				DstEndpointKey:  f.Destination.EndpointKey,
				SrcEndpointType: f.Source.EndpointType,
				DstEndpointType: f.Destination.EndpointType,
				SrcNamespace:    f.Source.Namespace,
				DstNamespace:    f.Destination.Namespace,
				SrcWorkloadKind: f.Source.WorkloadKind,
				SrcWorkloadName: f.Source.WorkloadName,
				DstWorkloadKind: f.Destination.WorkloadKind,
				DstWorkloadName: f.Destination.WorkloadName,
				SrcWorkloadID:   f.Source.WorkloadID,
				DstWorkloadID:   f.Destination.WorkloadID,
				Protocol:        f.Protocol,
				DstPort:         portPtr,
				FirstSeenAt:     f.ObservedAt.UTC(),
				LastSeenAt:      f.ObservedAt.UTC(),
				DropReasons:     make(map[string]int64),
			}
			byKey[key] = edge
			dnsSets[key] = make(map[string]struct{})
		}

		if f.ObservedAt.UTC().Before(edge.FirstSeenAt) {
			edge.FirstSeenAt = f.ObservedAt.UTC()
		}
		if f.ObservedAt.UTC().After(edge.LastSeenAt) {
			edge.LastSeenAt = f.ObservedAt.UTC()
		}
		if edge.SrcWorkloadID == nil && f.Source.WorkloadID != nil {
			edge.SrcWorkloadID = f.Source.WorkloadID
		}
		if edge.DstWorkloadID == nil && f.Destination.WorkloadID != nil {
			edge.DstWorkloadID = f.Destination.WorkloadID
		}

		switch f.Verdict {
		case "FORWARDED":
			edge.ForwardedObservations++
		case "DROPPED":
			edge.DroppedObservations++
			reason := f.DropReason
			if reason == "" {
				reason = "UNKNOWN"
			}
			edge.DropReasons[reason]++
		default:
			edge.OtherVerdictObservations++
		}

		for _, name := range f.Destination.DNSNames {
			dnsSets[key][name] = struct{}{}
		}
	}

	out := make([]EdgeAggregate, 0, len(byKey))
	for key, edge := range byKey {
		if len(dnsSets[key]) > 0 {
			names := make([]string, 0, len(dnsSets[key]))
			for n := range dnsSets[key] {
				names = append(names, n)
			}
			sort.Strings(names)
			edge.DstDNSNames = names
		}
		out = append(out, *edge)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].WindowStart.Equal(out[j].WindowStart) {
			return out[i].WindowStart.Before(out[j].WindowStart)
		}
		if out[i].SrcEndpointKey != out[j].SrcEndpointKey {
			return out[i].SrcEndpointKey < out[j].SrcEndpointKey
		}
		if out[i].DstEndpointKey != out[j].DstEndpointKey {
			return out[i].DstEndpointKey < out[j].DstEndpointKey
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return portOrSentinel(out[i].DstPort) < portOrSentinel(out[j].DstPort)
	})
	return out
}

// UpsertEdgesTx merges a batch of EdgeAggregate increments into communication_edges
// inside the caller's transaction so flow watermark updates and edge increments
// commit atomically.
func UpsertEdgesTx(ctx context.Context, tx pgx.Tx, edges []EdgeAggregate) error {
	for _, e := range edges {
		dstPort := portOrSentinel(e.DstPort)
		reasonsJSON := "{}"
		if len(e.DropReasons) > 0 {
			if b, err := json.Marshal(e.DropReasons); err == nil {
				reasonsJSON = string(b)
			}
		}
		dnsJSON := "[]"
		if len(e.DstDNSNames) > 0 {
			if b, err := json.Marshal(e.DstDNSNames); err == nil {
				dnsJSON = string(b)
			}
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO communication_edges (
				cluster_id, window_start, window_end,
				src_endpoint_key, dst_endpoint_key,
				src_endpoint_type, dst_endpoint_type,
				src_namespace, dst_namespace,
				src_workload_kind, src_workload_name,
				dst_workload_kind, dst_workload_name,
				src_workload_id, dst_workload_id,
				protocol, dst_port,
				first_seen_at, last_seen_at,
				forwarded_observations, dropped_observations, other_verdict_observations,
				drop_reasons, dst_dns_names
			) VALUES (
				$1, $2, $3,
				$4, $5,
				$6, $7,
				$8, $9,
				$10, $11,
				$12, $13,
				$14, $15,
				$16, $17,
				$18, $19,
				$20, $21, $22,
				$23::jsonb, $24::jsonb
			)
			ON CONFLICT (cluster_id, window_start, src_endpoint_key, dst_endpoint_key, protocol, dst_port)
			DO UPDATE SET
				first_seen_at = LEAST(communication_edges.first_seen_at, EXCLUDED.first_seen_at),
				last_seen_at = GREATEST(communication_edges.last_seen_at, EXCLUDED.last_seen_at),
				src_workload_id = COALESCE(communication_edges.src_workload_id, EXCLUDED.src_workload_id),
				dst_workload_id = COALESCE(communication_edges.dst_workload_id, EXCLUDED.dst_workload_id),
				forwarded_observations = communication_edges.forwarded_observations + EXCLUDED.forwarded_observations,
				dropped_observations = communication_edges.dropped_observations + EXCLUDED.dropped_observations,
				other_verdict_observations = communication_edges.other_verdict_observations + EXCLUDED.other_verdict_observations,
				drop_reasons = (
					SELECT COALESCE(jsonb_object_agg(k, v), '{}'::jsonb)
					FROM (
						SELECT key AS k, SUM((value)::bigint) AS v
						FROM (
							SELECT key, value FROM jsonb_each_text(communication_edges.drop_reasons)
							UNION ALL
							SELECT key, value FROM jsonb_each_text(EXCLUDED.drop_reasons)
						) combined
						GROUP BY key
					) summed
				),
				dst_dns_names = (
					SELECT COALESCE(jsonb_agg(DISTINCT elem ORDER BY elem), '[]'::jsonb)
					FROM (
						SELECT jsonb_array_elements_text(communication_edges.dst_dns_names) AS elem
						UNION
						SELECT jsonb_array_elements_text(EXCLUDED.dst_dns_names) AS elem
					) merged
				)
		`, e.ClusterID, e.WindowStart, e.WindowEnd,
			e.SrcEndpointKey, e.DstEndpointKey,
			e.SrcEndpointType, e.DstEndpointType,
			e.SrcNamespace, e.DstNamespace,
			e.SrcWorkloadKind, e.SrcWorkloadName,
			e.DstWorkloadKind, e.DstWorkloadName,
			e.SrcWorkloadID, e.DstWorkloadID,
			e.Protocol, dstPort,
			e.FirstSeenAt, e.LastSeenAt,
			e.ForwardedObservations, e.DroppedObservations, e.OtherVerdictObservations,
			reasonsJSON, dnsJSON)
		if err != nil {
			return fmt.Errorf("upsert communication edge %s -> %s: %w", e.SrcEndpointKey, e.DstEndpointKey, err)
		}
	}
	return nil
}

func portOrSentinel(p *int) int {
	if p == nil {
		return PortNone
	}
	return *p
}
