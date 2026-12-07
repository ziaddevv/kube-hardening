package validation

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

var dns1123SubdomainRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// ParsedPolicy holds the decoded metadata and typed Kubernetes NetworkPolicy (when kind == NetworkPolicy).
type ParsedPolicy struct {
	APIVersion string
	Kind       string
	Name       string
	Namespace  string
	NetworkPol *networkingv1.NetworkPolicy
	RawMap     map[string]any
}

// RunSchemaValidation executes Stage A using official k8s.io/api/networking/v1 strict unmarshaling
// (rejecting unknown or malformed fields) and strict structural validation for CiliumNetworkPolicy.
func RunSchemaValidation(rawYAML string) (StageResult, *ParsedPolicy) {
	res := StageResult{Passed: true, Checks: []CheckItem{}}
	add := func(name string, ok bool, sev, msg string) {
		res.Checks = append(res.Checks, CheckItem{Stage: "schema", Check: name, Passed: ok, Severity: sev, Message: msg})
		if !ok && sev == "error" {
			res.Passed = false
			res.Errors = append(res.Errors, msg)
		} else if !ok && sev == "warning" {
			res.Warnings = append(res.Warnings, msg)
		}
	}

	if strings.TrimSpace(rawYAML) == "" {
		add("non_empty_yaml", false, "error", "Proposed policy YAML is empty.")
		res.Summary = "Empty manifest"
		return res, nil
	}

	// Reject multi-document manifests in single-policy enforcement proposals
	if strings.Contains("\n"+strings.TrimSpace(rawYAML), "\n---\n") {
		add("single_document", false, "error", "Multi-document YAML is not permitted; submit one policy manifest per recommendation.")
		res.Summary = "Multi-document YAML rejected"
		return res, nil
	}

	var generic map[string]any
	if err := yaml.Unmarshal([]byte(rawYAML), &generic); err != nil || generic == nil {
		add("yaml_syntax", false, "error", fmt.Sprintf("Invalid YAML syntax: %v", err))
		res.Summary = "Invalid YAML"
		return res, nil
	}
	add("yaml_syntax", true, "info", "YAML parses cleanly as a structured object.")

	apiVer, _ := generic["apiVersion"].(string)
	kind, _ := generic["kind"].(string)
	meta, _ := generic["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	ns, _ := meta["namespace"].(string)

	parsed := &ParsedPolicy{
		APIVersion: apiVer,
		Kind:       kind,
		Name:       name,
		Namespace:  ns,
		RawMap:     generic,
	}

	// Explicitly forbid cluster-wide policy creation/modification through enforcement workflow
	if kind == "CiliumClusterwideNetworkPolicy" {
		add("clusterwide_forbidden", false, "error", "Creation or modification of CiliumClusterwideNetworkPolicy is forbidden in Phase 7 enforcement workflow.")
		res.Summary = "Cluster-wide policy forbidden"
		return res, parsed
	}

	switch {
	case apiVer == "networking.k8s.io/v1" && kind == "NetworkPolicy":
		add("api_and_kind", true, "info", "Supported resource networking.k8s.io/v1 NetworkPolicy.")
	case apiVer == "cilium.io/v2" && kind == "CiliumNetworkPolicy":
		add("api_and_kind", true, "info", "Supported resource cilium.io/v2 CiliumNetworkPolicy.")
	default:
		add("api_and_kind", false, "error", fmt.Sprintf("Unsupported apiVersion/kind: %q / %q (allowed: networking.k8s.io/v1 NetworkPolicy, cilium.io/v2 CiliumNetworkPolicy).", apiVer, kind))
		res.Summary = "Unsupported resource kind"
		return res, parsed
	}

	// Metadata name & namespace
	if name == "" || len(name) > 253 || !dns1123SubdomainRe.MatchString(name) {
		add("metadata_name", false, "error", fmt.Sprintf("Invalid metadata.name %q: must be a valid DNS-1123 subdomain.", name))
	} else {
		add("metadata_name", true, "info", fmt.Sprintf("metadata.name %q is valid.", name))
	}

	if ns == "" || len(ns) > 63 || !dns1123SubdomainRe.MatchString(ns) {
		add("metadata_namespace", false, "error", fmt.Sprintf("Invalid or missing metadata.namespace %q.", ns))
	} else {
		add("metadata_namespace", true, "info", fmt.Sprintf("metadata.namespace %q is valid.", ns))
	}

	if kind == "NetworkPolicy" {
		var np networkingv1.NetworkPolicy
		// Strict unmarshal rejects unknown/misspelled fields instead of silently ignoring them!
		if err := yaml.UnmarshalStrict([]byte(rawYAML), &np); err != nil {
			add("strict_k8s_schema", false, "error", fmt.Sprintf("Strict Kubernetes NetworkPolicy schema validation failed: %v", err))
			res.Summary = "Strict schema validation failed"
			return res, parsed
		}
		add("strict_k8s_schema", true, "info", "Strict k8s.io/api/networking/v1 NetworkPolicy schema decoded with no unknown fields.")
		parsed.NetworkPol = &np

		validateSelector(add, "spec.podSelector", &np.Spec.PodSelector)

		// Validate policyTypes
		for _, pt := range np.Spec.PolicyTypes {
			if pt != networkingv1.PolicyTypeIngress && pt != networkingv1.PolicyTypeEgress {
				add("policy_types", false, "error", fmt.Sprintf("Unsupported policyType %q.", pt))
			}
		}

		// Validate ingress rules
		for i, r := range np.Spec.Ingress {
			validatePorts(add, fmt.Sprintf("spec.ingress[%d].ports", i), r.Ports)
			for j, peer := range r.From {
				validatePeer(add, fmt.Sprintf("spec.ingress[%d].from[%d]", i, j), peer)
			}
		}

		// Validate egress rules
		for i, r := range np.Spec.Egress {
			validatePorts(add, fmt.Sprintf("spec.egress[%d].ports", i), r.Ports)
			for j, peer := range r.To {
				validatePeer(add, fmt.Sprintf("spec.egress[%d].to[%d]", i, j), peer)
			}
		}
	} else if kind == "CiliumNetworkPolicy" {
		validateCiliumSchema(add, generic)
	}

	if res.Passed {
		res.Summary = fmt.Sprintf("Schema valid (%s/%s)", apiVer, kind)
	} else {
		res.Summary = fmt.Sprintf("Schema validation failed (%d blocking error(s))", len(res.Errors))
	}
	return res, parsed
}

func validateSelector(add func(string, bool, string, string), path string, sel *metav1.LabelSelector) {
	if sel == nil {
		return
	}
	if _, err := metav1.LabelSelectorAsSelector(sel); err != nil {
		add("selector_"+path, false, "error", fmt.Sprintf("Invalid label selector at %s: %v", path, err))
	}
}

func validatePeer(add func(string, bool, string, string), path string, peer networkingv1.NetworkPolicyPeer) {
	if peer.IPBlock != nil && (peer.PodSelector != nil || peer.NamespaceSelector != nil) {
		add("peer_ipblock_exclusive", false, "error", fmt.Sprintf("%s: ipBlock cannot be combined with podSelector or namespaceSelector.", path))
	}
	if peer.PodSelector != nil {
		validateSelector(add, path+".podSelector", peer.PodSelector)
	}
	if peer.NamespaceSelector != nil {
		validateSelector(add, path+".namespaceSelector", peer.NamespaceSelector)
	}
	if peer.IPBlock != nil {
		validateIPBlock(add, path+".ipBlock", peer.IPBlock)
	}
}

func validateIPBlock(add func(string, bool, string, string), path string, block *networkingv1.IPBlock) {
	parent, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		add("cidr_"+path, false, "error", fmt.Sprintf("%s: invalid CIDR %q: %v", path, block.CIDR, err))
		return
	}
	for _, ex := range block.Except {
		child, cErr := netip.ParsePrefix(strings.TrimSpace(ex))
		if cErr != nil {
			add("except_cidr_"+path, false, "error", fmt.Sprintf("%s: invalid except CIDR %q: %v", path, ex, cErr))
			continue
		}
		if child.Addr().Is4() != parent.Addr().Is4() || child.Bits() < parent.Bits() || !parent.Contains(child.Addr()) {
			add("except_subset_"+path, false, "error", fmt.Sprintf("%s: except CIDR %q is not a valid subset of %q.", path, ex, block.CIDR))
		}
	}
}

func validatePorts(add func(string, bool, string, string), path string, ports []networkingv1.NetworkPolicyPort) {
	for i, p := range ports {
		if p.Protocol != nil {
			switch *p.Protocol {
			case corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP:
			default:
				add("protocol_"+path, false, "error", fmt.Sprintf("%s[%d]: unsupported protocol %q.", path, i, *p.Protocol))
			}
		}
		if p.Port != nil {
			if p.Port.Type == intstr.Int {
				if p.Port.IntVal < 1 || p.Port.IntVal > 65535 {
					add("port_range_"+path, false, "error", fmt.Sprintf("%s[%d]: port %d out of valid range 1..65535.", path, i, p.Port.IntVal))
				}
				if p.EndPort != nil {
					if *p.EndPort < p.Port.IntVal || *p.EndPort > 65535 {
						add("endport_"+path, false, "error", fmt.Sprintf("%s[%d]: invalid endPort %d (must be >= %d and <= 65535).", path, i, *p.EndPort, p.Port.IntVal))
					}
				}
			} else if p.Port.Type == intstr.String {
				if strings.TrimSpace(p.Port.StrVal) == "" {
					add("named_port_"+path, false, "error", fmt.Sprintf("%s[%d]: named port must not be empty.", path, i))
				}
				if p.EndPort != nil {
					add("named_endport_"+path, false, "error", fmt.Sprintf("%s[%d]: endPort cannot be set with named port %q.", path, i, p.Port.StrVal))
				}
			}
		} else if p.EndPort != nil {
			add("endport_without_port_"+path, false, "error", fmt.Sprintf("%s[%d]: endPort requires numeric port.", path, i))
		}
	}
}

func validateCiliumSchema(add func(string, bool, string, string), doc map[string]any) {
	allowedTop := map[string]bool{"apiVersion": true, "kind": true, "metadata": true, "spec": true, "specs": true}
	for k := range doc {
		if !allowedTop[k] {
			add("cilium_unknown_field", false, "error", fmt.Sprintf("Unknown top-level field %q in CiliumNetworkPolicy.", k))
		}
	}
	spec, hasSpec := doc["spec"].(map[string]any)
	specs, hasSpecs := doc["specs"].([]any)
	if !hasSpec && (!hasSpecs || len(specs) == 0) {
		add("cilium_spec_required", false, "error", "CiliumNetworkPolicy must define 'spec' or non-empty 'specs'.")
		return
	}
	if hasSpec {
		if _, hasES := spec["endpointSelector"]; !hasES {
			add("cilium_endpoint_selector", false, "error", "CiliumNetworkPolicy spec must include endpointSelector.")
		} else {
			add("cilium_endpoint_selector", true, "info", "CiliumNetworkPolicy spec.endpointSelector present.")
		}
		if egress, ok := spec["egress"].([]any); ok {
			for i, rawRule := range egress {
				if rule, ok := rawRule.(map[string]any); ok {
					if cidrs, ok := rule["toCIDR"].([]any); ok {
						for _, rawCidr := range cidrs {
							if s, ok := rawCidr.(string); ok {
								if _, err := netip.ParsePrefix(s); err != nil {
									add("cilium_cidr", false, "error", fmt.Sprintf("spec.egress[%d].toCIDR invalid CIDR %q: %v", i, s, err))
								}
							}
						}
					}
				}
			}
		}
	}
}
