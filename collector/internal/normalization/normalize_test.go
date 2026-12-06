package normalization

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNormalizeInternalExternalDroppedReplyAndMissingFields(t *testing.T) {
	now := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)

	// 1. Internal pod-to-pod forwarded non-reply TCP flow
	internalJSON := `{
		"time": "2026-12-06T01:59:59Z",
		"verdict": "FORWARDED",
		"traffic_direction": "EGRESS",
		"trace_observation_point": "TO_ENDPOINT",
		"is_reply": false,
		"IP": {"source": "10.244.1.10", "destination": "10.244.2.20", "ipVersion": "IPv4"},
		"l4": {"TCP": {"source_port": 45123, "destination_port": 7070, "flags": {"SYN": true}}},
		"source": {"identity": 29727, "namespace": "boutique", "pod_name": "frontend-abc", "workloads": [{"name": "frontend", "kind": "Deployment"}]},
		"destination": {"identity": 31001, "namespace": "boutique", "pod_name": "cartservice-xyz", "workloads": [{"name": "cartservice", "kind": "Deployment"}]}
	}`
	nf, err := NormalizeFlow(1, "security-lab", nil, now, []byte(internalJSON))
	if err != nil {
		t.Fatalf("NormalizeFlow internal: %v", err)
	}
	if nf.Protocol != "TCP" || nf.DstPort == nil || *nf.DstPort != 7070 {
		t.Errorf("unexpected L4: proto=%s dstPort=%v", nf.Protocol, nf.DstPort)
	}
	if nf.ReplyStatus != ReplyStatusNonReply {
		t.Errorf("ReplyStatus = %q, want %q", nf.ReplyStatus, ReplyStatusNonReply)
	}
	if nf.Source.EndpointType != EndpointTypeK8sWorkload || nf.Destination.EndpointType != EndpointTypeK8sWorkload {
		t.Errorf("unexpected endpoint types: src=%s dst=%s", nf.Source.EndpointType, nf.Destination.EndpointType)
	}

	// 2. External IP without DNS names vs external domain with observed DNS name
	extIPJSON := `{
		"verdict": "DROPPED",
		"drop_reason": 133,
		"drop_reason_desc": "POLICY_DENIED",
		"traffic_direction": "EGRESS",
		"IP": {"source": "10.244.2.23", "destination": "1.1.1.1", "ipVersion": "IPv4"},
		"l4": {"TCP": {"source_port": 43930, "destination_port": 80}},
		"source": {"identity": 10920, "namespace": "test-ns", "pod_name": "probe-1"},
		"destination": {"identity": 2, "labels": ["reserved:world"]}
	}`
	extNF, err := NormalizeFlow(2, "security-lab", &now, now, []byte(extIPJSON))
	if err != nil {
		t.Fatalf("NormalizeFlow external IP: %v", err)
	}
	if extNF.Destination.EndpointType != EndpointTypeExternalIP || extNF.Destination.EndpointKey != "ext-ip:1.1.1.1" {
		t.Errorf("unexpected external IP classification: %+v", extNF.Destination)
	}
	if extNF.Verdict != "DROPPED" || extNF.DropReason != "POLICY_DENIED" {
		t.Errorf("unexpected drop metadata: verdict=%s reason=%s", extNF.Verdict, extNF.DropReason)
	}
	if extNF.ReplyStatus != ReplyStatusUnknown {
		t.Errorf("missing is_reply must map to %q, got %q", ReplyStatusUnknown, extNF.ReplyStatus)
	}

	extDomJSON := `{
		"verdict": "FORWARDED",
		"traffic_direction": "EGRESS",
		"is_reply": false,
		"IP": {"source": "10.244.2.23", "destination": "104.20.23.154", "ipVersion": "IPv4"},
		"l4": {"TCP": {"source_port": 44200, "destination_port": 443}},
		"source": {"namespace": "test-ns", "pod_name": "probe-1"},
		"destination": {"identity": 2, "labels": ["reserved:world"]},
		"destination_names": ["example.com."]
	}`
	domNF, err := NormalizeFlow(3, "security-lab", &now, now, []byte(extDomJSON))
	if err != nil {
		t.Fatalf("NormalizeFlow external domain: %v", err)
	}
	if domNF.Destination.EndpointType != EndpointTypeExternalDomain {
		t.Errorf("expected external_domain when DNS directly evidenced, got %s", domNF.Destination.EndpointType)
	}
	if len(domNF.Destination.DNSNames) != 1 || domNF.Destination.DNSNames[0] != "example.com" {
		t.Errorf("unexpected DNSNames: %v", domNF.Destination.DNSNames)
	}

	// 3. Portless IPv6 ICMP with missing pod metadata + reply indicator
	icmpJSON := `{
		"verdict": "DROPPED",
		"drop_reason_desc": "UNSUPPORTED_L3_PROTOCOL",
		"is_reply": true,
		"IP": {"source": "::", "destination": "ff02::16", "ipVersion": "IPv6"},
		"l4": {"ICMPv6": {"type": 143}},
		"destination": {"labels": ["reserved:unknown"]}
	}`
	icmpNF, err := NormalizeFlow(4, "security-lab", &now, now, []byte(icmpJSON))
	if err != nil {
		t.Fatalf("NormalizeFlow ICMPv6: %v", err)
	}
	if icmpNF.Protocol != "ICMPv6" || icmpNF.IPVersion != "IPv6" || icmpNF.DstPort != nil {
		t.Errorf("unexpected ICMPv6 metadata: proto=%s ipv=%s dstPort=%v", icmpNF.Protocol, icmpNF.IPVersion, icmpNF.DstPort)
	}
	if icmpNF.ReplyStatus != ReplyStatusReply {
		t.Errorf("ReplyStatus = %q, want reply", icmpNF.ReplyStatus)
	}
	if icmpNF.Destination.EndpointType != EndpointTypeUnknown {
		t.Errorf("expected unknown endpoint type, got %s", icmpNF.Destination.EndpointType)
	}

	// 4. Infrastructure CoreDNS + reserved:host
	infraJSON := `{
		"verdict": "FORWARDED",
		"traffic_direction": "EGRESS",
		"is_reply": false,
		"IP": {"source": "10.244.1.178", "destination": "10.244.2.242", "ipVersion": "IPv4"},
		"l4": {"UDP": {"source_port": 51234, "destination_port": 53}},
		"source": {"identity": 1, "labels": ["reserved:host"]},
		"destination": {"namespace": "kube-system", "pod_name": "coredns-abc", "workloads": [{"name": "coredns", "kind": "Deployment"}]}
	}`
	infraNF, err := NormalizeFlow(5, "security-lab", &now, now, []byte(infraJSON))
	if err != nil {
		t.Fatalf("NormalizeFlow infra: %v", err)
	}
	if infraNF.Source.EndpointType != EndpointTypeNodeHost || infraNF.Destination.EndpointType != EndpointTypeK8sInfrastructure {
		t.Errorf("unexpected infra types: src=%s dst=%s", infraNF.Source.EndpointType, infraNF.Destination.EndpointType)
	}
}

func TestNormalizePhase1SampleFixtures(t *testing.T) {
	fixtures := []string{
		filepath.Join("..", "..", "..", "data", "samples", "flows.jsonl"),
		filepath.Join("..", "..", "..", "data", "samples", "external-flows.jsonl"),
	}
	for _, path := range fixtures {
		f, err := os.Open(path)
		if err != nil {
			t.Skipf("fixture %s absent: %v", path, err)
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
		count := 0
		for scanner.Scan() && count < 30 {
			var wrapper struct {
				Flow json.RawMessage `json:"flow"`
			}
			if err := json.Unmarshal(scanner.Bytes(), &wrapper); err != nil {
				_ = f.Close()
				t.Fatalf("unmarshal fixture wrapper %s: %v", path, err)
			}
			if _, err := NormalizeFlow(int64(count+1), "security-lab", nil, time.Now().UTC(), wrapper.Flow); err != nil {
				_ = f.Close()
				t.Fatalf("NormalizeFlow fixture %s line %d: %v", path, count+1, err)
			}
			count++
		}
		_ = f.Close()
		if count == 0 {
			t.Fatalf("fixture %s had 0 events", path)
		}
	}
}
