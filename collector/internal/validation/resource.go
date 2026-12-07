package validation

import (
	"fmt"
	"strings"

	"github.com/kube-hardening/collector/internal/policyanalysis"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// ResourceValidationMeta holds resolved selector matches and staleness flags for Stage C.
type ResourceValidationMeta struct {
	TargetWorkload         *policyanalysis.WorkloadSpec
	MatchedTarget          bool
	MatchedUnrelatedNames  []string
	IsStale                bool
	StaleReasons           []string
	HasObservedDNS         bool
}

// RunResourceValidation executes Stage B against the live consistent cluster snapshot.
func RunResourceValidation(req ValidationRequest, parsed *ParsedPolicy) (StageResult, ResourceValidationMeta) {
	res := StageResult{Passed: true, Checks: []CheckItem{}}
	meta := ResourceValidationMeta{}

	add := func(name string, ok bool, sev, msg string) {
		res.Checks = append(res.Checks, CheckItem{Stage: "resource", Check: name, Passed: ok, Severity: sev, Message: msg})
		if !ok && sev == "error" {
			res.Passed = false
			res.Errors = append(res.Errors, msg)
		} else if !ok && sev == "warning" {
			res.Warnings = append(res.Warnings, msg)
		}
	}

	if parsed == nil {
		add("parsed_policy", false, "error", "Cannot run resource validation without a valid parsed manifest.")
		res.Summary = "Skipped due to schema error"
		return res, meta
	}

	// 1. Target namespace exists and matches manifest metadata.namespace
	nsMap := policyanalysis.BuildNamespaceLabelMap(req.Snapshot.Namespaces)
	if _, exists := nsMap[parsed.Namespace]; !exists {
		add("target_namespace_exists", false, "error", fmt.Sprintf("Target namespace %q does not exist in cluster snapshot.", parsed.Namespace))
	} else {
		add("target_namespace_exists", true, "info", fmt.Sprintf("Target namespace %q exists.", parsed.Namespace))
	}
	if req.TargetNamespace != "" && parsed.Namespace != req.TargetNamespace {
		add("namespace_matches_target", false, "error", fmt.Sprintf("Manifest namespace %q does not match target workload namespace %q.", parsed.Namespace, req.TargetNamespace))
	}

	// 2. Target workload exists & is active
	var targetWL *policyanalysis.WorkloadSpec
	for i := range req.Snapshot.Workloads {
		w := &req.Snapshot.Workloads[i]
		if (req.TargetWorkloadID != "" && w.ID == req.TargetWorkloadID) ||
			(w.Namespace == req.TargetNamespace && w.Name == req.TargetWorkloadName) {
			targetWL = w
			break
		}
	}
	if targetWL == nil {
		add("target_workload_exists", false, "error", fmt.Sprintf("Target workload %s/%s (%s) not found in current cluster snapshot.", req.TargetNamespace, req.TargetWorkloadName, req.TargetWorkloadID))
	} else if !targetWL.Active {
		add("target_workload_active", false, "error", fmt.Sprintf("Target workload %s/%s is no longer active.", targetWL.Namespace, targetWL.Name))
		meta.IsStale = true
		meta.StaleReasons = append(meta.StaleReasons, "Target workload is deleted/inactive.")
	} else {
		meta.TargetWorkload = targetWL
		add("target_workload_exists", true, "info", fmt.Sprintf("Target workload %s/%s (%s) is active.", targetWL.Namespace, targetWL.Name, targetWL.Kind))

		// Check staleness if caller provided an expected workload resourceVersion
		if req.ExpectedWorkloadRV != "" && targetWL.ResourceVersion != "" && req.ExpectedWorkloadRV != targetWL.ResourceVersion {
			msg := fmt.Sprintf("Stale recommendation: workload resourceVersion changed from %s to %s.", req.ExpectedWorkloadRV, targetWL.ResourceVersion)
			meta.IsStale = true
			meta.StaleReasons = append(meta.StaleReasons, msg)
			add("workload_freshness", false, "error", msg)
		}
	}

	// Check observed DNS dependency for target workload
	for _, dep := range req.Snapshot.ObservedDependencies {
		if dep.SourceNamespace == req.TargetNamespace && dep.SourceWorkload == req.TargetWorkloadName && dep.Port == 53 {
			meta.HasObservedDNS = true
			break
		}
	}

	// 3. Existing policy check for replace / delete operations
	if req.Operation == policyanalysis.OpReplace || req.Operation == policyanalysis.OpDelete {
		wantName := req.ReplacesPolicyName
		if wantName == "" {
			wantName = parsed.Name
		}
		foundExisting := false
		for _, p := range req.Snapshot.Policies {
			if p.Namespace == parsed.Namespace && p.Kind == parsed.Kind && p.Name == wantName {
				foundExisting = true
				break
			}
		}
		if !foundExisting {
			msg := fmt.Sprintf("Target existing policy %s/%s (%s) targeted for %s no longer exists.", parsed.Namespace, wantName, parsed.Kind, req.Operation)
			meta.IsStale = true
			meta.StaleReasons = append(meta.StaleReasons, msg)
			add("existing_policy_exists", false, "error", msg)
		} else {
			add("existing_policy_exists", true, "info", fmt.Sprintf("Existing policy %s/%s exists for %s.", parsed.Namespace, wantName, req.Operation))
		}
	}

	// 4. Selector matching against target workload AND sibling workloads (for NetworkPolicy)
	if parsed.NetworkPol != nil {
		sel, err := metav1.LabelSelectorAsSelector(&parsed.NetworkPol.Spec.PodSelector)
		if err == nil {
			var matched []policyanalysis.WorkloadSpec
			for _, w := range req.Snapshot.Workloads {
				if !w.Active || w.Namespace != parsed.Namespace {
					continue
				}
				if sel.Matches(labels.Set(w.Labels)) {
					matched = append(matched, w)
					if targetWL != nil && w.Namespace == targetWL.Namespace && w.Name == targetWL.Name {
						meta.MatchedTarget = true
					} else {
						meta.MatchedUnrelatedNames = append(meta.MatchedUnrelatedNames, fmt.Sprintf("%s/%s", w.Namespace, w.Name))
					}
				}
			}

			if len(matched) == 0 {
				add("selector_matches_pods", false, "error", fmt.Sprintf("podSelector %v matches ZERO active workloads in namespace %q.", parsed.NetworkPol.Spec.PodSelector.MatchLabels, parsed.Namespace))
			} else if targetWL != nil && !meta.MatchedTarget {
				add("selector_matches_target", false, "error", fmt.Sprintf("podSelector does not match target workload %s/%s (labels: %v).", targetWL.Namespace, targetWL.Name, targetWL.Labels))
			} else {
				add("selector_matches_target", true, "info", fmt.Sprintf("podSelector matches target workload %s/%s.", parsed.Namespace, req.TargetWorkloadName))
			}

			if len(meta.MatchedUnrelatedNames) > 0 {
				add("selector_unrelated_workloads", false, "error", fmt.Sprintf("podSelector unexpectedly also selects unrelated workload(s): %s.", strings.Join(meta.MatchedUnrelatedNames, ", ")))
			}
		}

		// 5. Referenced namespaceSelectors must match at least one existing namespace
		checkPeers := func(dir string, peers []struct {
			nsSel  *metav1.LabelSelector
			podSel *metav1.LabelSelector
		}) {
			for i, peer := range peers {
				if peer.nsSel == nil {
					continue
				}
				s, err := metav1.LabelSelectorAsSelector(peer.nsSel)
				if err != nil {
					continue
				}
				matchedNS := 0
				for _, lbls := range nsMap {
					if s.Matches(labels.Set(lbls)) {
						matchedNS++
					}
				}
				if matchedNS == 0 {
					add(fmt.Sprintf("peer_ns_%s_%d", dir, i), false, "error", fmt.Sprintf("%s rule references namespaceSelector %v that matches zero existing namespaces.", dir, peer.nsSel.MatchLabels))
				}
			}
		}

		var ingPeers, egrPeers []struct {
			nsSel  *metav1.LabelSelector
			podSel *metav1.LabelSelector
		}
		for _, r := range parsed.NetworkPol.Spec.Ingress {
			for _, p := range r.From {
				ingPeers = append(ingPeers, struct {
					nsSel  *metav1.LabelSelector
					podSel *metav1.LabelSelector
				}{p.NamespaceSelector, p.PodSelector})
			}
		}
		for _, r := range parsed.NetworkPol.Spec.Egress {
			for _, p := range r.To {
				egrPeers = append(egrPeers, struct {
					nsSel  *metav1.LabelSelector
					podSel *metav1.LabelSelector
				}{p.NamespaceSelector, p.PodSelector})
			}
		}
		checkPeers("ingress", ingPeers)
		checkPeers("egress", egrPeers)

		// 6. Named port resolution check on ingress rules targeting this workload
		if targetWL != nil {
			knownPortNames := map[string]bool{}
			for _, cp := range targetWL.Ports {
				if cp.Name != "" {
					knownPortNames[cp.Name] = true
				}
			}
			for i, r := range parsed.NetworkPol.Spec.Ingress {
				for _, rp := range r.Ports {
					if rp.Port != nil && rp.Port.Type == intstr.String {
						if !knownPortNames[rp.Port.StrVal] {
							add(fmt.Sprintf("named_port_resolve_%d", i), false, "warning", fmt.Sprintf("Ingress named port %q does not match any declared container port name on %s/%s.", rp.Port.StrVal, targetWL.Namespace, targetWL.Name))
						}
					}
				}
			}
		}
	}

	if res.Passed {
		res.Summary = "Target namespace, workload, and selectors verified against live snapshot"
	} else {
		res.Summary = fmt.Sprintf("Resource validation failed (%d blocking error(s))", len(res.Errors))
	}
	return res, meta
}
