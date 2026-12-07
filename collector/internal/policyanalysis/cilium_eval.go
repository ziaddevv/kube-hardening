package policyanalysis

import (
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// ciliumPolicyDoc is a focused structural representation of CiliumNetworkPolicy /
// CiliumClusterwideNetworkPolicy used to inspect supported vs unsupported semantics honestly.
type ciliumPolicyDoc struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec  *ciliumSpec   `json:"spec,omitempty"`
	Specs []ciliumSpec  `json:"specs,omitempty"`
}

type ciliumSpec struct {
	EndpointSelector  *metav1.LabelSelector    `json:"endpointSelector,omitempty"`
	NodeSelector      *metav1.LabelSelector    `json:"nodeSelector,omitempty"`
	EnableDefaultDeny map[string]any           `json:"enableDefaultDeny,omitempty"`
	Ingress           []map[string]any         `json:"ingress,omitempty"`
	Egress            []map[string]any         `json:"egress,omitempty"`
	IngressDeny       []map[string]any         `json:"ingressDeny,omitempty"`
	EgressDeny        []map[string]any         `json:"egressDeny,omitempty"`
}

// CiliumInspectionResult summarizes supported checks and any unsupported Cilium semantics found.
type CiliumInspectionResult struct {
	CiliumPoliciesCount int
	Unsupported         []UnsupportedSemantic
	DenyConflicts       []string
	Warnings            []string
}

// InspectCiliumPolicies inspects existing and proposed CiliumNetworkPolicy /
// CiliumClusterwideNetworkPolicy resources relative to the target workload.
// Any security-relevant unsupported Cilium semantic is explicitly returned so it is never silently ignored.
func InspectCiliumPolicies(
	target WorkloadSpec,
	existingPolicies []PolicyObject,
	proposed *PolicyObject,
) CiliumInspectionResult {
	var res CiliumInspectionResult

	inspectOne := func(p PolicyObject, isProposed bool) {
		if p.Kind != "CiliumNetworkPolicy" && p.Kind != "CiliumClusterwideNetworkPolicy" {
			return
		}
		res.CiliumPoliciesCount++
		var doc ciliumPolicyDoc
		if err := yaml.Unmarshal([]byte(p.RawYAML), &doc); err != nil {
			res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
				PolicyKind: p.Kind,
				PolicyName: p.Name,
				Namespace:  p.Namespace,
				Feature:    "unparseable_cilium_policy",
				Detail:     fmt.Sprintf("Failed to parse Cilium policy YAML: %v", err),
				Blocking:   true,
			})
			return
		}

		// Collect all specs (single spec or multi-spec list)
		var specs []ciliumSpec
		if doc.Spec != nil {
			specs = append(specs, *doc.Spec)
		}
		specs = append(specs, doc.Specs...)

		if p.Kind == "CiliumClusterwideNetworkPolicy" {
			// Check whether it may select the target workload
			for _, sp := range specs {
				if sp.NodeSelector != nil {
					res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
						PolicyKind: p.Kind,
						PolicyName: p.Name,
						Feature:    "nodeSelector",
						Detail:     "CiliumClusterwideNetworkPolicy uses nodeSelector; host-level Cilium semantics are not modeled.",
						Blocking:   true,
					})
				}
				if sp.EndpointSelector == nil || selectorMatches(sp.EndpointSelector, target.Labels) {
					res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
						PolicyKind: p.Kind,
						PolicyName: p.Name,
						Feature:    "clusterwide_policy_overlap",
						Detail:     fmt.Sprintf("Existing CiliumClusterwideNetworkPolicy '%s' may select target workload %s/%s; cluster-wide Cilium effective semantics are not fully simulated.", p.Name, target.Namespace, target.Name),
						Blocking:   true,
					})
				}
			}
			return
		}

		// Namespaced CiliumNetworkPolicy: only relevant if in target's namespace or isProposed
		policyNS := p.Namespace
		if policyNS == "" {
			policyNS = doc.Metadata.Namespace
		}
		if !isProposed && policyNS != target.Namespace {
			return
		}

		for _, sp := range specs {
			// Does this CNP select target workload?
			selectsTarget := isProposed || sp.EndpointSelector == nil || selectorMatches(sp.EndpointSelector, target.Labels)
			if !selectsTarget {
				continue
			}

			if len(sp.EnableDefaultDeny) > 0 {
				res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
					PolicyKind: p.Kind,
					PolicyName: p.Name,
					Namespace:  policyNS,
					Feature:    "enableDefaultDeny",
					Detail:     "Cilium enableDefaultDeny overrides standard isolation behavior and is not simulated by NP-Guard.",
					Blocking:   true,
				})
			}

			if len(sp.IngressDeny) > 0 || len(sp.EgressDeny) > 0 {
				msg := fmt.Sprintf("CiliumNetworkPolicy %s/%s contains explicit deny rules (ingressDeny=%d, egressDeny=%d) which take precedence over allow rules in Cilium.", policyNS, p.Name, len(sp.IngressDeny), len(sp.EgressDeny))
				res.DenyConflicts = append(res.DenyConflicts, msg)
				res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
					PolicyKind: p.Kind,
					PolicyName: p.Name,
					Namespace:  policyNS,
					Feature:    "cilium_deny_rules",
					Detail:     msg,
					Blocking:   true,
				})
			}

			// Inspect ingress/egress rules for unsupported Cilium-specific semantics
			checkRules := func(dir string, rules []map[string]any) {
				for _, r := range rules {
					for _, feat := range []string{"toFQDNs", "toEntities", "fromEntities", "toServices", "toGroups", "icmps", "authentication"} {
						if _, ok := r[feat]; ok {
							res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
								PolicyKind: p.Kind,
								PolicyName: p.Name,
								Namespace:  policyNS,
								Feature:    fmt.Sprintf("%s.%s", dir, feat),
								Detail:     fmt.Sprintf("Cilium %s rule uses '%s', which cannot be fully simulated statically (requires live Cilium identity/DNS dataplane).", dir, feat),
								Blocking:   true,
							})
						}
					}
					if toPorts, ok := r["toPorts"].([]any); ok {
						for _, tp := range toPorts {
							if tpMap, ok := tp.(map[string]any); ok {
								if l7Rules, hasL7 := tpMap["rules"]; hasL7 && l7Rules != nil {
									res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
										PolicyKind: p.Kind,
										PolicyName: p.Name,
										Namespace:  policyNS,
										Feature:    fmt.Sprintf("%s.toPorts.rules (L7)", dir),
										Detail:     "Cilium L7 proxy rules (HTTP/DNS/Kafka) are outside L3/L4 static semantic modeling.",
										Blocking:   true,
									})
								}
							}
						}
					}
				}
			}
			checkRules("ingress", sp.Ingress)
			checkRules("egress", sp.Egress)

			// Even a pure L3/L4 CNP is not evaluated by NP-Guard netpol-analyzer; warn clearly if existing or proposed.
			if isProposed && len(res.Unsupported) == 0 {
				res.Warnings = append(res.Warnings,
					"Proposed CiliumNetworkPolicy uses L3/L4 subset; NP-Guard evaluates standard NetworkPolicy only, so verify Cilium dataplane behavior with live connectivity tests.")
			} else if !isProposed && len(res.Unsupported) == 0 {
				// Existing L3/L4 CNP selecting the same target workload cannot be simulated by NP-Guard!
				res.Unsupported = append(res.Unsupported, UnsupportedSemantic{
					PolicyKind: p.Kind,
					PolicyName: p.Name,
					Namespace:  policyNS,
					Feature:    "existing_cilium_network_policy_overlap",
					Detail:     fmt.Sprintf("Existing CiliumNetworkPolicy %s/%s selects target workload %s/%s; NP-Guard does not combine CiliumNetworkPolicy with standard NetworkPolicy.", policyNS, p.Name, target.Namespace, target.Name),
					Blocking:   true,
				})
			}
		}
	}

	for _, p := range existingPolicies {
		inspectOne(p, false)
	}
	if proposed != nil && strings.HasPrefix(proposed.Kind, "Cilium") {
		inspectOne(*proposed, true)
	}
	return res
}
