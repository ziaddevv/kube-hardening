package policyanalysis

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
)

// Analyzer orchestrates effective network permission analysis and before-and-after
// semantic connectivity diffs using NP-Guard (netpol-analyzer v1.4.4) + native K8s
// dependency evaluation + Cilium semantic inspection.
type Analyzer struct {
	NPGuard *NPGuardRunner
}

func NewAnalyzer(npGuardBinary string) *Analyzer {
	return &Analyzer{
		NPGuard: NewNPGuardRunner(npGuardBinary),
	}
}

// ApplyProposedChange returns the post-change policy set without mutating existing policies.
func ApplyProposedChange(existing []PolicyObject, change ProposedChange) []PolicyObject {
	out := make([]PolicyObject, 0, len(existing)+1)
	replaceName := change.ReplacesPolicyName
	if replaceName == "" {
		replaceName = change.Policy.Name
	}

	replaced := false
	for _, p := range existing {
		sameTarget := p.Namespace == change.Policy.Namespace &&
			p.Kind == change.Policy.Kind &&
			p.Name == replaceName
		if sameTarget {
			if change.Operation == OpDelete {
				replaced = true
				continue
			}
			if change.Operation == OpReplace || change.Operation == OpCreate {
				out = append(out, change.Policy)
				replaced = true
				continue
			}
		}
		out = append(out, p)
	}
	if !replaced && change.Operation != OpDelete {
		out = append(out, change.Policy)
	}
	return out
}

// Analyze performs consistent before-and-after effective connectivity analysis.
func (a *Analyzer) Analyze(ctx context.Context, snap ClusterSnapshot, change ProposedChange) (*AnalysisOutput, error) {
	snapID := snap.SnapshotHash()
	nsMap := BuildNamespaceLabelMap(snap.Namespaces)
	afterPolicies := ApplyProposedChange(snap.Policies, change)

	// Locate target workload in snapshot
	var targetWL WorkloadSpec
	foundTarget := false
	wlByNSName := make(map[string]WorkloadSpec, len(snap.Workloads))
	for _, wl := range snap.Workloads {
		key := fmt.Sprintf("%s/%s", wl.Namespace, wl.Name)
		wlByNSName[key] = wl
		if (change.TargetWorkloadID != "" && wl.ID == change.TargetWorkloadID) ||
			(wl.Namespace == change.TargetNamespace && wl.Name == change.TargetWorkloadName) {
			targetWL = wl
			foundTarget = true
		}
	}
	if !foundTarget {
		targetWL = WorkloadSpec{
			ID:        change.TargetWorkloadID,
			ClusterID: snap.ClusterID,
			Namespace: change.TargetNamespace,
			Name:      change.TargetWorkloadName,
			Active:    true,
		}
	}

	// Parse standard K8s NetworkPolicies before & after
	beforeK8s, _ := ParseK8sNetworkPolicies(snap.Policies)
	afterK8s, _ := ParseK8sNetworkPolicies(afterPolicies)

	// Check additive overlapping policies on target workload!
	beforeIngPols := policiesSelectingWorkload(targetWL, beforeK8s, networkingv1.PolicyTypeIngress)
	beforeEgrPols := policiesSelectingWorkload(targetWL, beforeK8s, networkingv1.PolicyTypeEgress)
	afterIngPols := policiesSelectingWorkload(targetWL, afterK8s, networkingv1.PolicyTypeIngress)
	afterEgrPols := policiesSelectingWorkload(targetWL, afterK8s, networkingv1.PolicyTypeEgress)

	overlappingSet := map[string]bool{}
	for _, np := range append(append([]*networkingv1.NetworkPolicy{}, afterIngPols...), afterEgrPols...) {
		if np.Name != change.Policy.Name {
			overlappingSet[fmt.Sprintf("%s/%s", np.Namespace, np.Name)] = true
		}
	}
	var overlappingNames []string
	for name := range overlappingSet {
		overlappingNames = append(overlappingNames, name)
	}
	sort.Strings(overlappingNames)

	// Inspect Cilium policies (existing + proposed) for supported/unsupported semantics
	ciliumRes := InspectCiliumPolicies(targetWL, snap.Policies, &change.Policy)

	out := &AnalysisOutput{
		ConfigurationSnapshotID: snapID,
		SemanticAnalysis: SemanticAnalysisSummary{
			AdditiveOverlapDetected:     len(overlappingNames) > 0,
			OverlappingPolicies:         overlappingNames,
			CiliumDenyConflicts:         ciliumRes.DenyConflicts,
			TargetIsolatedIngressBefore: len(beforeIngPols) > 0,
			TargetIsolatedEgressBefore:  len(beforeEgrPols) > 0,
			TargetIsolatedIngressAfter:  len(afterIngPols) > 0,
			TargetIsolatedEgressAfter:   len(afterEgrPols) > 0,
		},
		ConnectivityBefore:         []ConnectivityEntry{},
		ConnectivityAfter:          []ConnectivityEntry{},
		DiffEntries:                []ConnectivityDiffEntry{},
		NewlyAllowed:               []ConnectivityDiffEntry{},
		NewlyDenied:                []ConnectivityDiffEntry{},
		RequiredDependenciesAtRisk: []DependencyRisk{},
		ObservedDependenciesAtRisk: []DependencyRisk{},
		UnsupportedSemantics:       ciliumRes.Unsupported,
		Warnings:                   append([]string{}, ciliumRes.Warnings...),
	}

	// Build evaluated universe metadata
	nsNames := make([]string, 0, len(snap.Namespaces))
	for _, n := range snap.Namespaces {
		nsNames = append(nsNames, n.Name)
	}
	sort.Strings(nsNames)
	out.EvaluatedUniverse = EvaluatedUniverse{
		ClusterID:                 snap.ClusterID,
		NamespacesEvaluated:       nsNames,
		WorkloadCount:             len(snap.Workloads),
		ExistingNetworkPolicies:   len(beforeK8s),
		ExistingCiliumPolicies:    ciliumRes.CiliumPoliciesCount,
		ExternalRepresentation:    "Symbolic IPv4/IPv6 CIDR intervals (0.0.0.0-255.255.255.255 via NP-Guard; concrete IPs tested against ipBlock rules)",
		ObservedDependenciesCount: len(snap.ObservedDependencies),
		RequiredDependenciesCount: len(snap.RequiredDependencies),
		Limitations: []string{
			"Static policy modeling does not execute dataplane packet forwarding or verify application-layer protocols (HTTP/gRPC auth).",
			"NP-Guard netpol-analyzer evaluates standard Kubernetes NetworkPolicies; Cilium-specific features (deny rules, toFQDNs, L7, CCNP) are flagged explicitly as unsupported rather than assumed absent.",
			"External attack surface is represented symbolically as CIDR blocks rather than enumerating individual internet hosts.",
		},
	}

	// Execute NP-Guard netpolicy on consistent before & after temp snapshot directories
	targetKey := fmt.Sprintf("%s/%s", targetWL.Namespace, targetWL.Name)
	if a.NPGuard != nil && a.NPGuard.Available() {
		tmpDir, err := os.MkdirTemp("", "argus-netpol-*")
		if err != nil {
			return nil, fmt.Errorf("create temp dir for NP-Guard: %w", err)
		}
		defer os.RemoveAll(tmpDir)

		beforeDir := tmpDir + "/before"
		afterDir := tmpDir + "/after"
		if err := WriteSnapshotDir(beforeDir, snap, snap.Policies); err != nil {
			return nil, fmt.Errorf("write before snapshot: %w", err)
		}
		if err := WriteSnapshotDir(afterDir, snap, afterPolicies); err != nil {
			return nil, fmt.Errorf("write after snapshot: %w", err)
		}

		beforeList, err := a.NPGuard.ListConnectivity(ctx, beforeDir)
		if err != nil {
			return nil, err
		}
		afterList, err := a.NPGuard.ListConnectivity(ctx, afterDir)
		if err != nil {
			return nil, err
		}
		diffs, err := a.NPGuard.DiffConnectivity(ctx, beforeDir, afterDir)
		if err != nil {
			return nil, err
		}

		out.SemanticAnalysis.Engine = "np-guard/netpol-analyzer"
		out.SemanticAnalysis.EngineVersion = "v1.4.4"
		out.ConnectivityBefore = filterOrLimitEntries(beforeList, targetKey, 150)
		out.ConnectivityAfter = filterOrLimitEntries(afterList, targetKey, 150)

		for _, d := range diffs {
			d.InvolvingTarget = d.Source == targetKey || d.Destination == targetKey
			out.DiffEntries = append(out.DiffEntries, d)
			switch d.ChangeType {
			case "newly_allowed":
				out.NewlyAllowed = append(out.NewlyAllowed, d)
				out.SemanticAnalysis.NewlyAllowedCount++
			case "newly_denied", "narrowed":
				out.NewlyDenied = append(out.NewlyDenied, d)
				out.SemanticAnalysis.NewlyDeniedCount++
			default:
				out.SemanticAnalysis.UnknownCount++
			}
		}

		// Compute unchanged allowed count involving target
		afterMap := map[string]string{}
		for _, e := range afterList {
			afterMap[e.Source+"->"+e.Destination] = e.Connections
		}
		for _, e := range beforeList {
			if e.Source != targetKey && e.Destination != targetKey {
				continue
			}
			if afterConn, ok := afterMap[e.Source+"->"+e.Destination]; ok && afterConn == e.Connections {
				out.SemanticAnalysis.UnchangedAllowedCount++
			}
		}
	} else {
		// Native Go fallback when netpolicy binary is not present (e.g. minimal unit test container)
		out.SemanticAnalysis.Engine = "argus-native-k8s-evaluator"
		out.SemanticAnalysis.EngineVersion = "v1"
		a.populateNativePairwiseSummary(out, snap, beforeK8s, afterK8s, nsMap, targetWL)
	}

	// Detect additive policy behavior: if overlapping policies still grant broad access (e.g. All Connections)
	// to or from the target workload even after adding the proposed restrictive policy!
	if len(overlappingNames) > 0 {
		out.Warnings = append(out.Warnings,
			fmt.Sprintf("Additive NetworkPolicy overlap detected: existing policies (%s) also select %s and combine via union semantics.", strings.Join(overlappingNames, ", "), targetKey))
		for _, e := range out.ConnectivityAfter {
			if (e.Source == targetKey || e.Destination == targetKey) &&
				(strings.EqualFold(e.Connections, "All Connections") || strings.Contains(e.Source, "0.0.0.0-255.255.255.255") || strings.Contains(e.Destination, "0.0.0.0-255.255.255.255")) {
				msg := fmt.Sprintf("Excessive permission remains allowed after change due to overlapping policy: %s -> %s (%s)", e.Source, e.Destination, e.Connections)
				out.SemanticAnalysis.ExcessivePermissionsRemain = append(out.SemanticAnalysis.ExcessivePermissionsRemain, msg)
			}
		}
		if len(out.SemanticAnalysis.ExcessivePermissionsRemain) > 0 {
			out.Warnings = append(out.Warnings,
				fmt.Sprintf("Proposed restrictive policy does NOT eliminate all excessive permissions because overlapping policies (%s) continue to grant broader access.", strings.Join(overlappingNames, ", ")))
		}
	}

	// Evaluate concrete ObservedDependencies and RequiredDependencies against exact native K8s semantics
	evalDeps := func(deps []ObservedDependency, isRequired bool) {
		for _, dep := range deps {
			srcKey := fmt.Sprintf("%s/%s", dep.SourceNamespace, dep.SourceWorkload)
			srcWL, srcOK := wlByNSName[srcKey]
			if !srcOK {
				continue
			}
			var allowBefore, allowAfter bool
			if dep.IsExternal || dep.DestIP != "" {
				ip := dep.DestIP
				if ip == "" {
					ip = strings.TrimPrefix(dep.DestEndpoint, "ext-ip:")
				}
				allowBefore = EvalWorkloadToExternalIP(srcWL, ip, dep.Protocol, dep.Port, beforeK8s)
				allowAfter = EvalWorkloadToExternalIP(srcWL, ip, dep.Protocol, dep.Port, afterK8s)
			} else {
				dstKey := fmt.Sprintf("%s/%s", dep.DestNamespace, dep.DestWorkload)
				dstWL, dstOK := wlByNSName[dstKey]
				if !dstOK {
					continue
				}
				allowBefore, _, _ = EvalWorkloadToWorkload(srcWL, dstWL, dep.Protocol, dep.Port, beforeK8s, nsMap)
				allowAfter, _, _ = EvalWorkloadToWorkload(srcWL, dstWL, dep.Protocol, dep.Port, afterK8s, nsMap)
			}

			if allowBefore && !allowAfter {
				risk := DependencyRisk{
					Source:      srcKey,
					Destination: dep.DestEndpoint,
					Protocol:    dep.Protocol,
					Port:        dep.Port,
					Before:      "allowed",
					After:       "denied",
					Description: dep.Description,
				}
				if isRequired {
					risk.RiskType = "required_blocked"
					out.RequiredDependenciesAtRisk = append(out.RequiredDependenciesAtRisk, risk)
				} else {
					risk.RiskType = "observed_blocked"
					out.ObservedDependenciesAtRisk = append(out.ObservedDependenciesAtRisk, risk)
				}
			}
		}
	}

	evalDeps(snap.ObservedDependencies, false)
	evalDeps(snap.RequiredDependencies, true)

	return out, nil
}

func (a *Analyzer) populateNativePairwiseSummary(
	out *AnalysisOutput,
	snap ClusterSnapshot,
	beforeK8s, afterK8s []*networkingv1.NetworkPolicy,
	nsMap map[string]map[string]string,
	targetWL WorkloadSpec,
) {
	targetKey := fmt.Sprintf("%s/%s", targetWL.Namespace, targetWL.Name)
	for _, peer := range snap.Workloads {
		if !peer.Active {
			continue
		}
		peerKey := fmt.Sprintf("%s/%s", peer.Namespace, peer.Name)
		if peerKey == targetKey {
			continue
		}
		// Check peer -> target on target's declared ports (or port 80 probe if none declared)
		targetPorts := targetWL.Ports
		if len(targetPorts) == 0 {
			targetPorts = []ContainerPortSpec{{ContainerPort: 80, Protocol: "TCP"}}
		}
		for _, p := range targetPorts {
			b, _, _ := EvalWorkloadToWorkload(peer, targetWL, p.Protocol, p.ContainerPort, beforeK8s, nsMap)
			af, _, _ := EvalWorkloadToWorkload(peer, targetWL, p.Protocol, p.ContainerPort, afterK8s, nsMap)
			conn := fmt.Sprintf("%s %d", strings.ToUpper(p.Protocol), p.ContainerPort)
			if b {
				out.ConnectivityBefore = append(out.ConnectivityBefore, ConnectivityEntry{Source: peerKey, Destination: targetKey, Connections: conn})
			}
			if af {
				out.ConnectivityAfter = append(out.ConnectivityAfter, ConnectivityEntry{Source: peerKey, Destination: targetKey, Connections: conn})
			}
			if b && !af {
				d := ConnectivityDiffEntry{Source: peerKey, Destination: targetKey, Before: conn, After: "No Connections", ChangeType: "newly_denied", Protocol: p.Protocol, Port: p.ContainerPort, InvolvingTarget: true}
				out.DiffEntries = append(out.DiffEntries, d)
				out.NewlyDenied = append(out.NewlyDenied, d)
				out.SemanticAnalysis.NewlyDeniedCount++
			} else if !b && af {
				d := ConnectivityDiffEntry{Source: peerKey, Destination: targetKey, Before: "No Connections", After: conn, ChangeType: "newly_allowed", Protocol: p.Protocol, Port: p.ContainerPort, InvolvingTarget: true}
				out.DiffEntries = append(out.DiffEntries, d)
				out.NewlyAllowed = append(out.NewlyAllowed, d)
				out.SemanticAnalysis.NewlyAllowedCount++
			} else if b && af {
				out.SemanticAnalysis.UnchangedAllowedCount++
			} else {
				out.SemanticAnalysis.UnchangedDeniedCount++
			}
		}
	}
}

func filterOrLimitEntries(entries []ConnectivityEntry, targetKey string, limit int) []ConnectivityEntry {
	var targetEntries, others []ConnectivityEntry
	for _, e := range entries {
		if e.Source == targetKey || e.Destination == targetKey {
			targetEntries = append(targetEntries, e)
		} else {
			others = append(others, e)
		}
	}
	res := append(targetEntries, others...)
	if len(res) > limit {
		return res[:limit]
	}
	return res
}
