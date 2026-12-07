package validation

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/kube-hardening/collector/internal/policyanalysis"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// RunSecurityValidation executes Stage C security checks, strictly distinguishing
// blocking errors from advisory warnings.
func RunSecurityValidation(
	req ValidationRequest,
	parsed *ParsedPolicy,
	resMeta ResourceValidationMeta,
	sem *policyanalysis.AnalysisOutput,
) StageResult {
	res := StageResult{Passed: true, Checks: []CheckItem{}}
	add := func(name string, ok bool, sev, msg string) {
		res.Checks = append(res.Checks, CheckItem{Stage: "security", Check: name, Passed: ok, Severity: sev, Message: msg})
		if !ok && sev == "error" {
			res.Passed = false
			res.Errors = append(res.Errors, msg)
		} else if !ok && sev == "warning" {
			res.Warnings = append(res.Warnings, msg)
		}
	}

	if parsed == nil {
		add("parsed_policy", false, "error", "Cannot run security validation without a valid parsed manifest.")
		res.Summary = "Skipped due to schema error"
		return res
	}

	if parsed.NetworkPol != nil {
		np := parsed.NetworkPol

		// 1. Empty podSelector affecting entire namespace (blocking error for workload-scoped hardening)
		if len(np.Spec.PodSelector.MatchLabels) == 0 && len(np.Spec.PodSelector.MatchExpressions) == 0 {
			add("empty_pod_selector", false, "error", "Empty spec.podSelector ({}) selects every Pod in the namespace rather than the target workload.")
		} else {
			add("empty_pod_selector", true, "info", "spec.podSelector is scoped to explicit workload labels.")
		}

		// 2. Unrestricted ingress checks
		for i, r := range np.Spec.Ingress {
			if len(r.From) == 0 {
				add(fmt.Sprintf("unrestricted_ingress_%d", i), false, "error", fmt.Sprintf("spec.ingress[%d] omits 'from', permitting unrestricted ingress from all sources.", i))
				continue
			}
			for j, peer := range r.From {
				if peer.PodSelector != nil && len(peer.PodSelector.MatchLabels) == 0 && len(peer.PodSelector.MatchExpressions) == 0 && peer.NamespaceSelector == nil {
					add(fmt.Sprintf("broad_ingress_pods_%d_%d", i, j), false, "warning", fmt.Sprintf("spec.ingress[%d].from[%d] uses empty podSelector ({}), allowing all pods in namespace %q.", i, j, np.Namespace))
				}
				if peer.NamespaceSelector != nil && len(peer.NamespaceSelector.MatchLabels) == 0 && len(peer.NamespaceSelector.MatchExpressions) == 0 && peer.PodSelector == nil {
					add(fmt.Sprintf("broad_ingress_ns_%d_%d", i, j), false, "error", fmt.Sprintf("spec.ingress[%d].from[%d] uses unrestricted namespaceSelector ({}) with no podSelector.", i, j))
				}
				if peer.IPBlock != nil {
					checkCIDRSecurity(add, fmt.Sprintf("ingress_%d_%d", i, j), peer.IPBlock.CIDR)
				}
			}
		}

		// 3. Unrestricted egress & DNS checks
		isolatesEgress := false
		for _, pt := range np.Spec.PolicyTypes {
			if pt == networkingv1.PolicyTypeEgress {
				isolatesEgress = true
			}
		}
		if len(np.Spec.PolicyTypes) == 0 && len(np.Spec.Egress) > 0 {
			isolatesEgress = true
		}

		hasDNSEgress := false
		for i, r := range np.Spec.Egress {
			for _, p := range r.Ports {
				if p.Port != nil && p.Port.Type == intstr.Int && p.Port.IntVal == 53 {
					hasDNSEgress = true
				}
			}
			if len(r.To) == 0 {
				add(fmt.Sprintf("unrestricted_egress_%d", i), false, "error", fmt.Sprintf("spec.egress[%d] omits 'to', permitting unrestricted egress to all destinations.", i))
				continue
			}
			for j, peer := range r.To {
				if peer.NamespaceSelector != nil && len(peer.NamespaceSelector.MatchLabels) == 0 && len(peer.NamespaceSelector.MatchExpressions) == 0 && peer.PodSelector == nil {
					add(fmt.Sprintf("broad_egress_ns_%d_%d", i, j), false, "error", fmt.Sprintf("spec.egress[%d].to[%d] uses unrestricted namespaceSelector ({}) with no podSelector.", i, j))
				}
				if peer.IPBlock != nil {
					checkCIDRSecurity(add, fmt.Sprintf("egress_%d_%d", i, j), peer.IPBlock.CIDR)
				}
			}
		}

		if isolatesEgress {
			needsDNS := resMeta.HasObservedDNS ||
				(resMeta.TargetWorkload != nil && (resMeta.TargetWorkload.DNSPolicy == "" || resMeta.TargetWorkload.DNSPolicy == "ClusterFirst"))
			if needsDNS && !hasDNSEgress {
				add("missing_dns_egress", false, "warning", "Policy isolates Egress without allowing UDP/TCP port 53 (CoreDNS); service name resolution may fail on pod restart.")
			} else if hasDNSEgress {
				add("dns_egress_present", true, "info", "Egress policy includes DNS port 53 allowance.")
			}
		}
	}

	// 4. Incomplete telemetry warning
	if req.CollectionDegraded {
		add("collection_completeness", false, "warning", "Recommendation was derived during telemetry gaps/interruptions; verify quiet dependencies carefully.")
	}

	// 5. Semantic-analysis-driven security findings
	if sem != nil {
		if len(sem.SemanticAnalysis.CiliumDenyConflicts) > 0 {
			for i, msg := range sem.SemanticAnalysis.CiliumDenyConflicts {
				add(fmt.Sprintf("cilium_deny_conflict_%d", i), false, "error", msg)
			}
		}
		if len(sem.RequiredDependenciesAtRisk) > 0 {
			for i, risk := range sem.RequiredDependenciesAtRisk {
				add(fmt.Sprintf("required_dep_at_risk_%d", i), false, "warning",
					fmt.Sprintf("Required dependency at risk of being blocked: %s -> %s (%s/%d).", risk.Source, risk.Destination, risk.Protocol, risk.Port))
			}
		}
		if len(sem.ObservedDependenciesAtRisk) > 0 {
			for i, risk := range sem.ObservedDependenciesAtRisk {
				add(fmt.Sprintf("observed_dep_at_risk_%d", i), false, "warning",
					fmt.Sprintf("Observed runtime communication may become blocked: %s -> %s (%s/%d).", risk.Source, risk.Destination, risk.Protocol, risk.Port))
			}
		}
		if len(sem.NewlyAllowed) > 0 {
			add("permission_expansion", false, "warning",
				fmt.Sprintf("Proposed change newly allows %d connection path(s); confirm expansion is justified.", len(sem.NewlyAllowed)))
		}
		if len(sem.SemanticAnalysis.ExcessivePermissionsRemain) > 0 {
			add("additive_excessive_remaining", false, "warning",
				fmt.Sprintf("Additive policy overlap leaves %d broad/excessive permission path(s) allowed after change.", len(sem.SemanticAnalysis.ExcessivePermissionsRemain)))
		}
	}

	if res.Passed {
		if len(res.Warnings) > 0 {
			res.Summary = fmt.Sprintf("No blocking security errors (%d warning(s))", len(res.Warnings))
		} else {
			res.Summary = "Security validation checks passed"
		}
	} else {
		res.Summary = fmt.Sprintf("Security validation blocked (%d error(s), %d warning(s))", len(res.Errors), len(res.Warnings))
	}
	return res
}

func checkCIDRSecurity(add func(string, bool, string, string), label, cidr string) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return
	}
	if p.Bits() == 0 {
		add("wildcard_cidr_"+label, false, "error", fmt.Sprintf("Unrestricted wildcard CIDR %q is not permitted in least-privilege hardening.", cidr))
		return
	}
	if (p.Addr().Is4() && p.Bits() <= 8) || (p.Addr().Is6() && p.Bits() <= 16) {
		add("broad_cidr_"+label, false, "warning", fmt.Sprintf("Broad external CIDR %q (%d-bit prefix); narrow to specific /24–/32 prefixes where possible.", cidr, p.Bits()))
	}
}
