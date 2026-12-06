package aggregation

import (
	"sort"
	"strings"
	"time"

	"github.com/kube-hardening/collector/internal/normalization"
)

// ObservationWindow bounds the time period represented by an AggregatedNetworkLog.
type ObservationWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// WorkloadRef identifies the target logical Kubernetes workload.
type WorkloadRef struct {
	ClusterID     string `json:"cluster_id"`
	Namespace     string `json:"namespace"`
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	ControllerUID string `json:"controller_uid,omitempty"`
}

// ANLPeerFlow preserves the full tuple relationship (peer, protocol, port, verdicts, timestamps).
type ANLPeerFlow struct {
	Peer                  string           `json:"peer"`
	PeerKind              string           `json:"peer_kind,omitempty"`
	Namespace             string           `json:"namespace,omitempty"`
	EndpointType          string           `json:"endpoint_type"`
	EndpointKey           string           `json:"endpoint_key"`
	Protocol              string           `json:"protocol"`
	DestinationPort       *int             `json:"destination_port,omitempty"`
	ForwardedObservations int64            `json:"forwarded_observations"`
	DroppedObservations   int64            `json:"dropped_observations"`
	OtherObservations     int64            `json:"other_observations,omitempty"`
	DropReasons           map[string]int64 `json:"drop_reasons,omitempty"`
	ObservedDNSNames      []string         `json:"observed_dns_names,omitempty"`
	FirstSeenAt           time.Time        `json:"first_seen_at"`
	LastSeenAt            time.Time        `json:"last_seen_at"`
}

// ANLDroppedAttempt explicitly isolates denied / dropped traffic attempts.
type ANLDroppedAttempt struct {
	Direction           string           `json:"direction"` // "outbound" or "inbound"
	Peer                string           `json:"peer"`
	Namespace           string           `json:"namespace,omitempty"`
	EndpointType        string           `json:"endpoint_type"`
	EndpointKey         string           `json:"endpoint_key"`
	Protocol            string           `json:"protocol"`
	DestinationPort     *int             `json:"destination_port,omitempty"`
	DroppedObservations int64            `json:"dropped_observations"`
	DropReasons         map[string]int64 `json:"drop_reasons,omitempty"`
	ObservedDNSNames    []string         `json:"observed_dns_names,omitempty"`
	FirstSeenAt         time.Time        `json:"first_seen_at"`
	LastSeenAt          time.Time        `json:"last_seen_at"`
}

// ANLCollectionHealth summarizes known telemetry gaps and collector health during the window.
type ANLCollectionHealth struct {
	HubbleStreamInterruptions int64    `json:"hubble_stream_interruptions"`
	HubbleLostEvents          int64    `json:"hubble_lost_events"`
	CollectorDroppedEvents    int64    `json:"collector_dropped_events"`
	InventoryResyncsTriggered int64    `json:"inventory_resyncs_triggered"`
	RetentionGaps             int64    `json:"retention_gaps"`
	TelemetryLimitations      []string `json:"telemetry_limitations"`
}

// ConfigurationRef points to a sanitized Kubernetes object relevant to the workload.
type ConfigurationRef struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
	Relation  string `json:"relation"` // e.g. "workload_controller", "candidate_service", "candidate_policy"
}

// AggregatedNetworkLog is our KubeGuard-inspired compact behavioral representation
// designed for both dashboard display and future LLM hardening prompt chains.
// Observed communication does NOT imply legitimacy or authorization.
type AggregatedNetworkLog struct {
	SchemaVersion           string              `json:"schema_version"`
	Workload                WorkloadRef         `json:"workload"`
	ObservationWindow       ObservationWindow   `json:"observation_window"`
	Outbound                []ANLPeerFlow       `json:"outbound"`
	Inbound                 []ANLPeerFlow       `json:"inbound"`
	ExternalDestinations    []ANLPeerFlow       `json:"external_destinations"`
	Infrastructure          []ANLPeerFlow       `json:"infrastructure"`
	DroppedAttempts         []ANLDroppedAttempt `json:"dropped_attempts"`
	UnresolvedRelationships []ANLPeerFlow       `json:"unresolved_relationships"`
	CollectionHealth        ANLCollectionHealth `json:"collection_health"`
	ConfigurationReferences []ConfigurationRef  `json:"configuration_references"`
	Caveat                  string              `json:"caveat"`
}

// BuildAggregatedNetworkLog deterministically groups workload-related communication
// edges into compact, relationship-preserving ANL categories.
func BuildAggregatedNetworkLog(
	workload WorkloadRef,
	window ObservationWindow,
	outboundEdges []EdgeAggregate,
	inboundEdges []EdgeAggregate,
	health ANLCollectionHealth,
	configRefs []ConfigurationRef,
) AggregatedNetworkLog {
	if len(health.TelemetryLimitations) == 0 {
		health.TelemetryLimitations = DefaultTelemetryLimitations()
	}

	anl := AggregatedNetworkLog{
		SchemaVersion:           "v1",
		Workload:                workload,
		ObservationWindow:       window,
		Outbound:                []ANLPeerFlow{},
		Inbound:                 []ANLPeerFlow{},
		ExternalDestinations:    []ANLPeerFlow{},
		Infrastructure:          []ANLPeerFlow{},
		DroppedAttempts:         []ANLDroppedAttempt{},
		UnresolvedRelationships: []ANLPeerFlow{},
		CollectionHealth:        health,
		ConfigurationReferences: configRefs,
		Caveat:                  "Observed network behavior does not prove traffic is legitimate or authorized, and unobserved traffic does not prove an existing permission is unnecessary.",
	}
	if anl.ConfigurationReferences == nil {
		anl.ConfigurationReferences = []ConfigurationRef{}
	}

	// Process outbound edges (workload is the source).
	for _, e := range outboundEdges {
		peerName := displayPeer(e.DstWorkloadName, e.DstEndpointKey)
		pf := ANLPeerFlow{
			Peer:                  peerName,
			PeerKind:              e.DstWorkloadKind,
			Namespace:             e.DstNamespace,
			EndpointType:          e.DstEndpointType,
			EndpointKey:           e.DstEndpointKey,
			Protocol:              e.Protocol,
			DestinationPort:       e.DstPort,
			ForwardedObservations: e.ForwardedObservations,
			DroppedObservations:   e.DroppedObservations,
			OtherObservations:     e.OtherVerdictObservations,
			DropReasons:           nonEmptyMap(e.DropReasons),
			ObservedDNSNames:      e.DstDNSNames,
			FirstSeenAt:           e.FirstSeenAt,
			LastSeenAt:            e.LastSeenAt,
		}

		if e.DroppedObservations > 0 {
			anl.DroppedAttempts = append(anl.DroppedAttempts, ANLDroppedAttempt{
				Direction:           "outbound",
				Peer:                peerName,
				Namespace:           e.DstNamespace,
				EndpointType:        e.DstEndpointType,
				EndpointKey:         e.DstEndpointKey,
				Protocol:            e.Protocol,
				DestinationPort:     e.DstPort,
				DroppedObservations: e.DroppedObservations,
				DropReasons:         nonEmptyMap(e.DropReasons),
				ObservedDNSNames:    e.DstDNSNames,
				FirstSeenAt:         e.FirstSeenAt,
				LastSeenAt:          e.LastSeenAt,
			})
		}

		switch e.DstEndpointType {
		case normalization.EndpointTypeExternalIP, normalization.EndpointTypeExternalDomain:
			anl.ExternalDestinations = append(anl.ExternalDestinations, pf)
		case normalization.EndpointTypeK8sInfrastructure, normalization.EndpointTypeNodeHost:
			if e.ForwardedObservations > 0 || e.OtherVerdictObservations > 0 {
				anl.Infrastructure = append(anl.Infrastructure, pf)
			}
		case normalization.EndpointTypeUnknown:
			anl.UnresolvedRelationships = append(anl.UnresolvedRelationships, pf)
		default:
			if isUnresolvedKey(e.DstEndpointKey) {
				anl.UnresolvedRelationships = append(anl.UnresolvedRelationships, pf)
			} else if e.ForwardedObservations > 0 || e.OtherVerdictObservations > 0 {
				anl.Outbound = append(anl.Outbound, pf)
			}
		}
	}

	// Process inbound edges (workload is the destination).
	for _, e := range inboundEdges {
		peerName := displayPeer(e.SrcWorkloadName, e.SrcEndpointKey)
		pf := ANLPeerFlow{
			Peer:                  peerName,
			PeerKind:              e.SrcWorkloadKind,
			Namespace:             e.SrcNamespace,
			EndpointType:          e.SrcEndpointType,
			EndpointKey:           e.SrcEndpointKey,
			Protocol:              e.Protocol,
			DestinationPort:       e.DstPort,
			ForwardedObservations: e.ForwardedObservations,
			DroppedObservations:   e.DroppedObservations,
			OtherObservations:     e.OtherVerdictObservations,
			DropReasons:           nonEmptyMap(e.DropReasons),
			FirstSeenAt:           e.FirstSeenAt,
			LastSeenAt:            e.LastSeenAt,
		}

		if e.DroppedObservations > 0 {
			anl.DroppedAttempts = append(anl.DroppedAttempts, ANLDroppedAttempt{
				Direction:           "inbound",
				Peer:                peerName,
				Namespace:           e.SrcNamespace,
				EndpointType:        e.SrcEndpointType,
				EndpointKey:         e.SrcEndpointKey,
				Protocol:            e.Protocol,
				DestinationPort:     e.DstPort,
				DroppedObservations: e.DroppedObservations,
				DropReasons:         nonEmptyMap(e.DropReasons),
				FirstSeenAt:         e.FirstSeenAt,
				LastSeenAt:          e.LastSeenAt,
			})
		}

		switch e.SrcEndpointType {
		case normalization.EndpointTypeK8sInfrastructure, normalization.EndpointTypeNodeHost:
			if e.ForwardedObservations > 0 || e.OtherVerdictObservations > 0 {
				anl.Infrastructure = append(anl.Infrastructure, pf)
			}
		case normalization.EndpointTypeUnknown:
			anl.UnresolvedRelationships = append(anl.UnresolvedRelationships, pf)
		default:
			if isUnresolvedKey(e.SrcEndpointKey) {
				anl.UnresolvedRelationships = append(anl.UnresolvedRelationships, pf)
			} else if e.ForwardedObservations > 0 || e.OtherVerdictObservations > 0 {
				anl.Inbound = append(anl.Inbound, pf)
			}
		}
	}

	sortPeerFlows(anl.Outbound)
	sortPeerFlows(anl.Inbound)
	sortPeerFlows(anl.ExternalDestinations)
	sortPeerFlows(anl.Infrastructure)
	sortPeerFlows(anl.UnresolvedRelationships)
	sortDroppedAttempts(anl.DroppedAttempts)

	return anl
}

// DefaultTelemetryLimitations returns the honest baseline telemetry caveats for Phase 3.
func DefaultTelemetryLimitations() []string {
	return []string{
		"Hubble runs at L3/L4 without injected DNS or L7 Envoy proxies; external DNS names and HTTP/gRPC metadata are unavailable unless explicitly configured.",
		"Counts represent Hubble flow observations rather than unique TCP connections or transferred byte volumes.",
		"Candidate policy associations are selector hints only and do not represent authoritative effective network permission calculation.",
	}
}

func displayPeer(workloadName, endpointKey string) string {
	if strings.TrimSpace(workloadName) != "" {
		return workloadName
	}
	return endpointKey
}

func isUnresolvedKey(key string) bool {
	return strings.HasPrefix(key, "unresolved-pod:") ||
		strings.HasPrefix(key, "ambiguous-ip:") ||
		strings.HasPrefix(key, "unknown:")
}

func nonEmptyMap(m map[string]int64) map[string]int64 {
	if len(m) == 0 {
		return nil
	}
	return m
}

func sortPeerFlows(items []ANLPeerFlow) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Namespace != items[j].Namespace {
			return items[i].Namespace < items[j].Namespace
		}
		if items[i].Peer != items[j].Peer {
			return items[i].Peer < items[j].Peer
		}
		if items[i].Protocol != items[j].Protocol {
			return items[i].Protocol < items[j].Protocol
		}
		return portOrSentinel(items[i].DestinationPort) < portOrSentinel(items[j].DestinationPort)
	})
}

func sortDroppedAttempts(items []ANLDroppedAttempt) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Direction != items[j].Direction {
			return items[i].Direction < items[j].Direction
		}
		if items[i].Peer != items[j].Peer {
			return items[i].Peer < items[j].Peer
		}
		if items[i].Protocol != items[j].Protocol {
			return items[i].Protocol < items[j].Protocol
		}
		return portOrSentinel(items[i].DestinationPort) < portOrSentinel(items[j].DestinationPort)
	})
}
