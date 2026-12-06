package aggregation

import (
	"testing"
	"time"

	"github.com/kube-hardening/collector/internal/normalization"
)

func intPtr(v int) *int { return &v }

func TestAggregateFlowsExcludesRepliesMergesEgressIngressAndSeparatesDrops(t *testing.T) {
	base := time.Date(2026, 12, 6, 2, 15, 0, 0, time.UTC)

	flows := []normalization.NormalizedFlow{
		// Source EGRESS observation: frontend -> cartservice:7070 (FORWARDED, non_reply)
		{
			ClusterID: "security-lab", ObservedAt: base,
			Source:      normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/frontend", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "frontend"},
			Destination: normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/cartservice", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "cartservice"},
			Protocol:    "TCP", DstPort: intPtr(7070), Verdict: "FORWARDED",
			TrafficDirection: "EGRESS", ReplyStatus: normalization.ReplyStatusNonReply,
		},
		// Destination INGRESS observation of the SAME dependency: frontend -> cartservice:7070
		{
			ClusterID: "security-lab", ObservedAt: base.Add(10 * time.Millisecond),
			Source:      normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/frontend", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "frontend"},
			Destination: normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/cartservice", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "cartservice"},
			Protocol:    "TCP", DstPort: intPtr(7070), Verdict: "FORWARDED",
			TrafficDirection: "INGRESS", ReplyStatus: normalization.ReplyStatusNonReply,
		},
		// Reply packet from cartservice -> frontend:52664 MUST NOT create reverse edge!
		{
			ClusterID: "security-lab", ObservedAt: base.Add(20 * time.Millisecond),
			Source:      normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/cartservice", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "cartservice"},
			Destination: normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/frontend", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "frontend"},
			Protocol:    "TCP", DstPort: intPtr(52664), Verdict: "FORWARDED",
			TrafficDirection: "EGRESS", ReplyStatus: normalization.ReplyStatusReply,
		},
		// Dropped external egress attempt with unknown reply status (e.g., blocked SYN)
		{
			ClusterID: "security-lab", ObservedAt: base.Add(30 * time.Millisecond),
			Source:      normalization.EndpointInfo{EndpointKey: "k8s:boutique/Deployment/frontend", EndpointType: normalization.EndpointTypeK8sWorkload, Namespace: "boutique", WorkloadKind: "Deployment", WorkloadName: "frontend"},
			Destination: normalization.EndpointInfo{EndpointKey: "ext-ip:1.1.1.1", EndpointType: normalization.EndpointTypeExternalIP, IP: "1.1.1.1"},
			Protocol:    "TCP", DstPort: intPtr(80), Verdict: "DROPPED", DropReason: "POLICY_DENIED",
			TrafficDirection: "EGRESS", ReplyStatus: normalization.ReplyStatusUnknown,
		},
	}

	edges := AggregateFlows(flows, time.Hour)
	if len(edges) != 2 {
		t.Fatalf("expected exactly 2 edges (no reverse reply edge, egress+ingress merged), got %d: %+v", len(edges), edges)
	}

	var cartEdge, extEdge *EdgeAggregate
	for i := range edges {
		switch edges[i].DstEndpointKey {
		case "k8s:boutique/Deployment/cartservice":
			cartEdge = &edges[i]
		case "ext-ip:1.1.1.1":
			extEdge = &edges[i]
		default:
			t.Errorf("unexpected edge destination %q (possible reverse reply leak)", edges[i].DstEndpointKey)
		}
	}
	if cartEdge == nil || cartEdge.ForwardedObservations != 2 || cartEdge.DroppedObservations != 0 {
		t.Fatalf("unexpected cartEdge: %+v", cartEdge)
	}
	if extEdge == nil || extEdge.ForwardedObservations != 0 || extEdge.DroppedObservations != 1 || extEdge.DropReasons["POLICY_DENIED"] != 1 {
		t.Fatalf("unexpected extEdge: %+v", extEdge)
	}

	// Verify KubeGuard-inspired ANL grouping separates categories cleanly.
	anl := BuildAggregatedNetworkLog(
		WorkloadRef{ClusterID: "security-lab", Namespace: "boutique", Kind: "Deployment", Name: "frontend"},
		ObservationWindow{Start: base, End: base.Add(time.Hour)},
		edges,
		nil,
		ANLCollectionHealth{},
		[]ConfigurationRef{{Kind: "Deployment", Namespace: "boutique", Name: "frontend", Relation: "workload_controller"}},
	)
	if len(anl.Outbound) != 1 || anl.Outbound[0].Peer != "cartservice" {
		t.Errorf("unexpected ANL outbound: %+v", anl.Outbound)
	}
	if len(anl.ExternalDestinations) != 1 || anl.ExternalDestinations[0].EndpointKey != "ext-ip:1.1.1.1" {
		t.Errorf("unexpected ANL external_destinations: %+v", anl.ExternalDestinations)
	}
	if len(anl.DroppedAttempts) != 1 || anl.DroppedAttempts[0].DropReasons["POLICY_DENIED"] != 1 {
		t.Errorf("unexpected ANL dropped_attempts: %+v", anl.DroppedAttempts)
	}
}
