package policyanalysis

import (
	"fmt"
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

// ParseK8sNetworkPolicies parses all standard Kubernetes NetworkPolicy objects from PolicyObject entries.
func ParseK8sNetworkPolicies(policies []PolicyObject) ([]*networkingv1.NetworkPolicy, []error) {
	var parsed []*networkingv1.NetworkPolicy
	var errs []error
	for _, p := range policies {
		if p.Kind != "" && p.Kind != "NetworkPolicy" {
			continue
		}
		var np networkingv1.NetworkPolicy
		if err := yaml.Unmarshal([]byte(p.RawYAML), &np); err != nil {
			errs = append(errs, fmt.Errorf("parse NetworkPolicy %s/%s: %w", p.Namespace, p.Name, err))
			continue
		}
		if np.Kind != "NetworkPolicy" {
			continue
		}
		if np.Namespace == "" {
			np.Namespace = p.Namespace
		}
		if np.Name == "" {
			np.Name = p.Name
		}
		parsed = append(parsed, &np)
	}
	return parsed, errs
}

func selectorMatches(sel *metav1.LabelSelector, lbls map[string]string) bool {
	if sel == nil {
		return true
	}
	s, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return false
	}
	return s.Matches(labels.Set(lbls))
}

func policyIsolatesDirection(np *networkingv1.NetworkPolicy, dir networkingv1.PolicyType) bool {
	if len(np.Spec.PolicyTypes) > 0 {
		for _, pt := range np.Spec.PolicyTypes {
			if pt == dir {
				return true
			}
		}
		return false
	}
	// Per K8s NetworkPolicy spec: if policyTypes is omitted, Ingress is always included,
	// and Egress is included iff spec.egress is non-empty.
	if dir == networkingv1.PolicyTypeIngress {
		return true
	}
	return len(np.Spec.Egress) > 0
}

func policiesSelectingWorkload(wl WorkloadSpec, policies []*networkingv1.NetworkPolicy, dir networkingv1.PolicyType) []*networkingv1.NetworkPolicy {
	var out []*networkingv1.NetworkPolicy
	for _, np := range policies {
		if np.Namespace != wl.Namespace {
			continue
		}
		if !policyIsolatesDirection(np, dir) {
			continue
		}
		if selectorMatches(&np.Spec.PodSelector, wl.Labels) {
			out = append(out, np)
		}
	}
	return out
}

func resolvePortMatch(rulePorts []networkingv1.NetworkPolicyPort, dstWL *WorkloadSpec, proto string, port int32) bool {
	// Empty ports list means all ports/protocols are allowed by this rule.
	if len(rulePorts) == 0 {
		return true
	}
	wantProto := strings.ToUpper(proto)
	if wantProto == "" {
		wantProto = "TCP"
	}
	for _, rp := range rulePorts {
		ruleProto := "TCP"
		if rp.Protocol != nil && *rp.Protocol != "" {
			ruleProto = strings.ToUpper(string(*rp.Protocol))
		}
		if ruleProto != wantProto {
			continue
		}
		if rp.Port == nil {
			// Protocol matches and no port specified => all ports on this protocol allowed.
			return true
		}
		switch rp.Port.Type {
		case intstr.Int:
			start := rp.Port.IntVal
			end := start
			if rp.EndPort != nil && *rp.EndPort >= start {
				end = *rp.EndPort
			}
			if port >= start && port <= end {
				return true
			}
		case intstr.String:
			// Named port resolution against destination workload container ports.
			if dstWL != nil {
				for _, cp := range dstWL.Ports {
					cpProto := strings.ToUpper(cp.Protocol)
					if cpProto == "" {
						cpProto = "TCP"
					}
					if cp.Name == rp.Port.StrVal && cpProto == wantProto && cp.ContainerPort == port {
						return true
					}
				}
			}
		}
	}
	return false
}

func ipMatchesBlock(ipStr string, block *networkingv1.IPBlock) bool {
	if block == nil || ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		// If ipStr is itself a CIDR, test prefix containment
		pref, pErr := netip.ParsePrefix(strings.TrimSpace(ipStr))
		if pErr != nil {
			return false
		}
		addr = pref.Addr()
	}
	parent, err := netip.ParsePrefix(block.CIDR)
	if err != nil {
		return false
	}
	if !parent.Contains(addr) {
		return false
	}
	for _, ex := range block.Except {
		exPref, exErr := netip.ParsePrefix(ex)
		if exErr == nil && exPref.Contains(addr) {
			return false
		}
	}
	return true
}

func peerMatchesWorkload(policyNS string, peer networkingv1.NetworkPolicyPeer, candidate WorkloadSpec, nsMap map[string]map[string]string) bool {
	if peer.IPBlock != nil && peer.PodSelector == nil && peer.NamespaceSelector == nil {
		// IPBlock alone does not match cluster pod identities without Pod IPs; handled separately for IP queries.
		return false
	}
	if peer.NamespaceSelector == nil && peer.PodSelector == nil {
		return false
	}
	if peer.NamespaceSelector != nil {
		nsLabels := nsMap[candidate.Namespace]
		if nsLabels == nil {
			nsLabels = map[string]string{"kubernetes.io/metadata.name": candidate.Namespace}
		}
		if !selectorMatches(peer.NamespaceSelector, nsLabels) {
			return false
		}
	} else {
		// No namespaceSelector => must be in policy's namespace
		if candidate.Namespace != policyNS {
			return false
		}
	}
	if peer.PodSelector != nil {
		if !selectorMatches(peer.PodSelector, candidate.Labels) {
			return false
		}
	}
	return true
}

// EvalWorkloadToWorkload evaluates exact additive Kubernetes NetworkPolicy semantics
// for src -> dst on (proto, port). Both src egress AND dst ingress must allow it!
func EvalWorkloadToWorkload(
	src WorkloadSpec,
	dst WorkloadSpec,
	proto string,
	port int32,
	policies []*networkingv1.NetworkPolicy,
	nsMap map[string]map[string]string,
) (allowed bool, srcEgressAllowed bool, dstIngressAllowed bool) {
	// 1. Evaluate src Egress (additive union across all egress-isolating policies selecting src)
	srcPolicies := policiesSelectingWorkload(src, policies, networkingv1.PolicyTypeEgress)
	if len(srcPolicies) == 0 {
		srcEgressAllowed = true
	} else {
		for _, np := range srcPolicies {
			for _, rule := range np.Spec.Egress {
				if !resolvePortMatch(rule.Ports, &dst, proto, port) {
					continue
				}
				if len(rule.To) == 0 {
					// Empty `to` matches all destinations
					srcEgressAllowed = true
					break
				}
				for _, peer := range rule.To {
					if peerMatchesWorkload(np.Namespace, peer, dst, nsMap) {
						srcEgressAllowed = true
						break
					}
				}
				if srcEgressAllowed {
					break
				}
			}
			if srcEgressAllowed {
				break
			}
		}
	}

	// 2. Evaluate dst Ingress (additive union across all ingress-isolating policies selecting dst)
	dstPolicies := policiesSelectingWorkload(dst, policies, networkingv1.PolicyTypeIngress)
	if len(dstPolicies) == 0 {
		dstIngressAllowed = true
	} else {
		for _, np := range dstPolicies {
			for _, rule := range np.Spec.Ingress {
				if !resolvePortMatch(rule.Ports, &dst, proto, port) {
					continue
				}
				if len(rule.From) == 0 {
					dstIngressAllowed = true
					break
				}
				for _, peer := range rule.From {
					if peerMatchesWorkload(np.Namespace, peer, src, nsMap) {
						dstIngressAllowed = true
						break
					}
				}
				if dstIngressAllowed {
					break
				}
			}
			if dstIngressAllowed {
				break
			}
		}
	}

	return srcEgressAllowed && dstIngressAllowed, srcEgressAllowed, dstIngressAllowed
}

// EvalWorkloadToExternalIP evaluates additive Kubernetes NetworkPolicy egress semantics
// for src -> external IP/CIDR on (proto, port).
func EvalWorkloadToExternalIP(
	src WorkloadSpec,
	destIP string,
	proto string,
	port int32,
	policies []*networkingv1.NetworkPolicy,
) bool {
	srcPolicies := policiesSelectingWorkload(src, policies, networkingv1.PolicyTypeEgress)
	if len(srcPolicies) == 0 {
		return true
	}
	for _, np := range srcPolicies {
		for _, rule := range np.Spec.Egress {
			if !resolvePortMatch(rule.Ports, nil, proto, port) {
				continue
			}
			if len(rule.To) == 0 {
				return true
			}
			for _, peer := range rule.To {
				if peer.IPBlock != nil && ipMatchesBlock(destIP, peer.IPBlock) {
					return true
				}
			}
		}
	}
	return false
}

// BuildNamespaceLabelMap ensures every namespace carries kubernetes.io/metadata.name.
func BuildNamespaceLabelMap(namespaces []NamespaceSpec) map[string]map[string]string {
	m := make(map[string]map[string]string, len(namespaces))
	for _, ns := range namespaces {
		lbls := make(map[string]string, len(ns.Labels)+1)
		for k, v := range ns.Labels {
			lbls[k] = v
		}
		if _, ok := lbls[corev1.LabelMetadataName]; !ok {
			lbls[corev1.LabelMetadataName] = ns.Name
		}
		m[ns.Name] = lbls
	}
	return m
}
