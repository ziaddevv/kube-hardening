package normalization

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Endpoint classification categories (strictly evidence-based).
const (
	EndpointTypeK8sWorkload       = "k8s_workload"
	EndpointTypeStandalonePod     = "standalone_pod"
	EndpointTypeK8sInfrastructure = "k8s_infrastructure"
	EndpointTypeNodeHost          = "node_host"
	EndpointTypeExternalIP        = "external_ip"
	EndpointTypeExternalDomain    = "external_domain"
	EndpointTypeUnknown           = "unknown"
)

// Identity resolution status values.
const (
	IdentityStatusResolved      = "resolved"
	IdentityStatusAmbiguous     = "ambiguous"
	IdentityStatusUnresolved    = "unresolved"
	IdentityStatusNotApplicable = "not_applicable"
)

// Reply status values distinguishing confirmed non-reply from unknown reply metadata.
const (
	ReplyStatusReply    = "reply"
	ReplyStatusNonReply = "non_reply"
	ReplyStatusUnknown  = "unknown"
)

var infrastructureNamespaces = map[string]struct{}{
	"kube-system":        {},
	"kube-public":        {},
	"kube-node-lease":    {},
	"argocd":             {},
	"local-path-storage": {},
	"cilium-secrets":     {},
}

// EndpointInfo captures raw + normalized endpoint attributes for either source or destination.
type EndpointInfo struct {
	IP                string
	EndpointType      string
	Namespace         string
	PodName           string
	PodUID            string
	WorkloadID        *int64
	WorkloadKind      string
	WorkloadName      string
	EndpointKey       string
	IdentityStatus    string
	CiliumIdentity    *int64
	Labels            []string
	DNSNames          []string
	HubbleWorkload    string
	HubbleWorkloadKnd string
}

// NormalizedFlow is the normalized, storage-ready representation of a single Hubble flow observation.
type NormalizedFlow struct {
	NetworkEventID   int64
	ClusterID        string
	ObservedAt       time.Time
	CollectedAt      time.Time
	IPVersion        string
	Source           EndpointInfo
	Destination      EndpointInfo
	Protocol         string
	SrcPort          *int
	DstPort          *int
	TCPFlags         map[string]bool
	Verdict          string
	DropReason       string
	TrafficDirection string
	ObservationPoint string
	ReplyStatus      string
}

type rawFlow struct {
	Time                  string       `json:"time"`
	Verdict               string       `json:"verdict"`
	DropReason            int32        `json:"drop_reason"`
	DropReasonDesc        string       `json:"drop_reason_desc"`
	TrafficDirection      string       `json:"traffic_direction"`
	TraceObservationPoint string       `json:"trace_observation_point"`
	IsReply               *bool        `json:"is_reply"`
	IP                    *rawIP       `json:"IP"`
	L4                    *rawL4       `json:"l4"`
	Source                *rawEndpoint `json:"source"`
	Destination           *rawEndpoint `json:"destination"`
	SourceNames           []string     `json:"source_names"`
	DestinationNames      []string     `json:"destination_names"`
	L7                    *rawL7       `json:"l7"`
}

type rawIP struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	IPVersion   string `json:"ipVersion"`
}

type rawL4 struct {
	TCP    *rawTCP    `json:"TCP"`
	UDP    *rawUDP    `json:"UDP"`
	SCTP   *rawSCTP   `json:"SCTP"`
	ICMPv4 *rawICMPv4 `json:"ICMPv4"`
	ICMPv6 *rawICMPv6 `json:"ICMPv6"`
}

type rawTCP struct {
	SourcePort      int             `json:"source_port"`
	DestinationPort int             `json:"destination_port"`
	Flags           map[string]bool `json:"flags"`
}

type rawUDP struct {
	SourcePort      int `json:"source_port"`
	DestinationPort int `json:"destination_port"`
}

type rawSCTP struct {
	SourcePort      int `json:"source_port"`
	DestinationPort int `json:"destination_port"`
}

type rawICMPv4 struct {
	Type int `json:"type"`
	Code int `json:"code"`
}

type rawICMPv6 struct {
	Type int `json:"type"`
	Code int `json:"code"`
}

type rawEndpoint struct {
	Identity  *int64        `json:"identity"`
	Namespace string        `json:"namespace"`
	PodName   string        `json:"pod_name"`
	Labels    []string      `json:"labels"`
	Workloads []rawWorkload `json:"workloads"`
}

type rawWorkload struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type rawL7 struct {
	DNS *rawDNS `json:"dns"`
}

type rawDNS struct {
	Query string   `json:"query"`
	IPs   []string `json:"ips"`
}

// NormalizeFlow transforms a raw sanitized Hubble flow JSON document into a NormalizedFlow.
// It never invents missing fields and preserves uncertainty explicitly.
func NormalizeFlow(networkEventID int64, clusterID string, observedAt *time.Time, collectedAt time.Time, rawJSON []byte) (NormalizedFlow, error) {
	if len(rawJSON) == 0 {
		return NormalizedFlow{}, fmt.Errorf("empty original_event JSON for network_event_id=%d", networkEventID)
	}

	var rf rawFlow
	if err := json.Unmarshal(rawJSON, &rf); err != nil {
		return NormalizedFlow{}, fmt.Errorf("unmarshal original_event JSON: %w", err)
	}

	obsTime := collectedAt.UTC()
	if observedAt != nil && !observedAt.IsZero() {
		obsTime = observedAt.UTC()
	} else if rf.Time != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, rf.Time); err == nil {
			obsTime = parsed.UTC()
		}
	}

	nf := NormalizedFlow{
		NetworkEventID:   networkEventID,
		ClusterID:        clusterID,
		ObservedAt:       obsTime,
		CollectedAt:      collectedAt.UTC(),
		IPVersion:        "UNKNOWN",
		Protocol:         "UNKNOWN",
		Verdict:          normalizeEnum(rf.Verdict, "UNKNOWN"),
		DropReason:       normalizeDropReason(rf.DropReasonDesc, rf.DropReason),
		TrafficDirection: normalizeEnum(rf.TrafficDirection, "UNKNOWN"),
		ObservationPoint: strings.TrimSpace(rf.TraceObservationPoint),
		ReplyStatus:      normalizeReplyStatus(rf.IsReply),
	}

	if rf.IP != nil {
		nf.Source.IP = strings.TrimSpace(rf.IP.Source)
		nf.Destination.IP = strings.TrimSpace(rf.IP.Destination)
		nf.IPVersion = normalizeIPVersion(rf.IP.IPVersion, nf.Source.IP, nf.Destination.IP)
	}

	if rf.L4 != nil {
		switch {
		case rf.L4.TCP != nil:
			nf.Protocol = "TCP"
			sp := rf.L4.TCP.SourcePort
			dp := rf.L4.TCP.DestinationPort
			nf.SrcPort = &sp
			nf.DstPort = &dp
			if len(rf.L4.TCP.Flags) > 0 {
				nf.TCPFlags = rf.L4.TCP.Flags
			}
		case rf.L4.UDP != nil:
			nf.Protocol = "UDP"
			sp := rf.L4.UDP.SourcePort
			dp := rf.L4.UDP.DestinationPort
			nf.SrcPort = &sp
			nf.DstPort = &dp
		case rf.L4.SCTP != nil:
			nf.Protocol = "SCTP"
			sp := rf.L4.SCTP.SourcePort
			dp := rf.L4.SCTP.DestinationPort
			nf.SrcPort = &sp
			nf.DstPort = &dp
		case rf.L4.ICMPv4 != nil:
			nf.Protocol = "ICMPv4"
		case rf.L4.ICMPv6 != nil:
			nf.Protocol = "ICMPv6"
		}
	}

	srcNames := cleanDNSNames(rf.SourceNames)
	dstNames := cleanDNSNames(rf.DestinationNames)
	// Include directly observed L7 DNS query name only when L7 DNS telemetry is present
	// and destination matches an observed response IP or external world endpoint.
	if rf.L7 != nil && rf.L7.DNS != nil && strings.TrimSpace(rf.L7.DNS.Query) != "" {
		q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rf.L7.DNS.Query)), ".")
		for _, ip := range rf.L7.DNS.IPs {
			if ip == nf.Destination.IP && q != "" {
				dstNames = appendUniqueSorted(dstNames, q)
			}
		}
	}

	nf.Source = normalizeEndpoint(rf.Source, nf.Source.IP, srcNames)
	nf.Destination = normalizeEndpoint(rf.Destination, nf.Destination.IP, dstNames)

	return nf, nil
}

func normalizeEndpoint(ep *rawEndpoint, ip string, dnsNames []string) EndpointInfo {
	info := EndpointInfo{
		IP:             ip,
		DNSNames:       dnsNames,
		EndpointType:   EndpointTypeUnknown,
		IdentityStatus: IdentityStatusUnresolved,
	}

	if ep != nil {
		info.CiliumIdentity = ep.Identity
		info.Namespace = strings.TrimSpace(ep.Namespace)
		info.PodName = strings.TrimSpace(ep.PodName)
		if len(ep.Labels) > 0 {
			info.Labels = append([]string(nil), ep.Labels...)
		}
		if len(ep.Workloads) > 0 {
			info.HubbleWorkload = strings.TrimSpace(ep.Workloads[0].Name)
			info.HubbleWorkloadKnd = strings.TrimSpace(ep.Workloads[0].Kind)
		}
	}

	// 1. Explicit Cilium reserved identities take precedence when no pod is present.
	if hasAnyLabel(info.Labels, "reserved:world", "reserved:world-ipv4", "reserved:world-ipv6") || (info.CiliumIdentity != nil && *info.CiliumIdentity == 2) {
		info.IdentityStatus = IdentityStatusNotApplicable
		if len(info.DNSNames) > 0 {
			info.EndpointType = EndpointTypeExternalDomain
			info.EndpointKey = BuildExternalDomainKey(info.DNSNames[0], info.IP)
		} else {
			info.EndpointType = EndpointTypeExternalIP
			info.EndpointKey = BuildExternalIPKey(info.IP)
		}
		return info
	}

	if hasAnyLabel(info.Labels, "reserved:host", "reserved:remote-node", "reserved:health") || (info.CiliumIdentity != nil && (*info.CiliumIdentity == 1 || *info.CiliumIdentity == 4 || *info.CiliumIdentity == 6)) {
		info.EndpointType = EndpointTypeNodeHost
		info.IdentityStatus = IdentityStatusNotApplicable
		reservedLabel := firstReservedLabel(info.Labels)
		if reservedLabel == "" {
			reservedLabel = "reserved:host"
		}
		info.EndpointKey = "host:" + reservedLabel
		return info
	}

	if hasAnyLabel(info.Labels, "reserved:kube-apiserver", "reserved:init") {
		info.EndpointType = EndpointTypeK8sInfrastructure
		info.IdentityStatus = IdentityStatusNotApplicable
		info.EndpointKey = "infra:" + firstReservedLabel(info.Labels)
		return info
	}

	// 2. Kubernetes Pod / Workload endpoints (refined further by identity.Resolver).
	if info.Namespace != "" || info.PodName != "" || info.HubbleWorkload != "" {
		if IsInfrastructureNamespace(info.Namespace) {
			info.EndpointType = EndpointTypeK8sInfrastructure
		} else if info.HubbleWorkload != "" {
			info.EndpointType = EndpointTypeK8sWorkload
		} else {
			info.EndpointType = EndpointTypeStandalonePod
		}

		if info.HubbleWorkload != "" {
			kind := info.HubbleWorkloadKnd
			if kind == "" {
				kind = "Workload"
			}
			info.WorkloadKind = kind
			info.WorkloadName = info.HubbleWorkload
			info.IdentityStatus = IdentityStatusResolved
			info.EndpointKey = BuildWorkloadKey(info.EndpointType, info.Namespace, kind, info.HubbleWorkload)
		} else if info.PodName != "" {
			info.IdentityStatus = IdentityStatusUnresolved
			info.EndpointKey = fmt.Sprintf("pod:%s/%s", info.Namespace, info.PodName)
		} else {
			info.IdentityStatus = IdentityStatusUnresolved
			info.EndpointKey = fmt.Sprintf("unknown:%s", fallbackIP(info.IP))
		}
		return info
	}

	// 3. No pod or reserved identity metadata present.
	info.EndpointType = EndpointTypeUnknown
	info.IdentityStatus = IdentityStatusUnresolved
	info.EndpointKey = "unknown:" + fallbackIP(info.IP)
	return info
}

// IsInfrastructureNamespace reports whether a namespace hosts cluster control-plane or platform infrastructure.
func IsInfrastructureNamespace(ns string) bool {
	_, ok := infrastructureNamespaces[strings.TrimSpace(ns)]
	return ok
}

// BuildWorkloadKey formats a canonical stable endpoint key for Kubernetes workloads or infrastructure.
func BuildWorkloadKey(endpointType, namespace, kind, name string) string {
	prefix := "k8s"
	if endpointType == EndpointTypeK8sInfrastructure {
		prefix = "infra"
	} else if endpointType == EndpointTypeStandalonePod {
		prefix = "pod"
	}
	return fmt.Sprintf("%s:%s/%s/%s", prefix, namespace, kind, name)
}

// BuildExternalIPKey formats a canonical endpoint key for an external IP address.
func BuildExternalIPKey(ip string) string {
	return "ext-ip:" + fallbackIP(ip)
}

// BuildExternalDomainKey formats an external endpoint key preserving the IP alongside observed DNS evidence.
func BuildExternalDomainKey(domain, ip string) string {
	if ip == "" {
		return "ext-domain:" + domain
	}
	return fmt.Sprintf("ext-domain:%s@%s", domain, ip)
}

func fallbackIP(ip string) string {
	if strings.TrimSpace(ip) == "" {
		return "none"
	}
	return strings.TrimSpace(ip)
}

func normalizeReplyStatus(isReply *bool) string {
	if isReply == nil {
		return ReplyStatusUnknown
	}
	if *isReply {
		return ReplyStatusReply
	}
	return ReplyStatusNonReply
}

func normalizeEnum(val, fallback string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(val))
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func normalizeDropReason(desc string, code int32) string {
	if d := strings.TrimSpace(desc); d != "" && d != "DROP_REASON_UNKNOWN" {
		return d
	}
	if code > 0 {
		return fmt.Sprintf("DROP_CODE_%d", code)
	}
	return ""
}

func normalizeIPVersion(raw, srcIP, dstIP string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "IPV4", "4":
		return "IPv4"
	case "IPV6", "6":
		return "IPv6"
	}
	if strings.Contains(srcIP, ":") || strings.Contains(dstIP, ":") {
		return "IPv6"
	}
	if strings.Contains(srcIP, ".") || strings.Contains(dstIP, ".") {
		return "IPv4"
	}
	return "UNKNOWN"
}

func hasAnyLabel(labels []string, candidates ...string) bool {
	for _, l := range labels {
		for _, c := range candidates {
			if l == c {
				return true
			}
		}
	}
	return false
}

func firstReservedLabel(labels []string) string {
	for _, l := range labels {
		if strings.HasPrefix(l, "reserved:") {
			return l
		}
	}
	return ""
}

func cleanDNSNames(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		cleaned := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if cleaned == "" {
			continue
		}
		if _, dup := seen[cleaned]; !dup {
			seen[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	sort.Strings(out)
	return out
}

func appendUniqueSorted(existing []string, val string) []string {
	for _, e := range existing {
		if e == val {
			return existing
		}
	}
	out := append(existing, val)
	sort.Strings(out)
	return out
}
