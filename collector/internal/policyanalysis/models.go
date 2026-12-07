package policyanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

// EndpointRef identifies a modeled source or destination in the evaluated universe.
type EndpointRef struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"` // workload | external_cidr | external_ip
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels,omitempty"`
	CIDR      string            `json:"cidr,omitempty"`
}

// NamespaceSpec represents a Kubernetes namespace and its labels in a consistent snapshot.
type NamespaceSpec struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// ContainerPortSpec models an exposed workload port (for named-port resolution & NP-Guard).
type ContainerPortSpec struct {
	Name          string `json:"name,omitempty"`
	ContainerPort int32  `json:"container_port"`
	Protocol      string `json:"protocol"`
}

// ServicePortMapping models Service port -> targetPort mapping.
type ServicePortMapping struct {
	ServiceName string            `json:"service_name"`
	Namespace   string            `json:"namespace"`
	Selector    map[string]string `json:"selector,omitempty"`
	Port        int32             `json:"port"`
	TargetPort  string            `json:"target_port"` // numeric or named
	Protocol    string            `json:"protocol"`
}

// WorkloadSpec represents a logical workload (Deployment/StatefulSet/DaemonSet/Pod) in a snapshot.
type WorkloadSpec struct {
	ID              string              `json:"id"` // e.g. wl:20
	ClusterID       string              `json:"cluster_id"`
	Namespace       string              `json:"namespace"`
	Kind            string              `json:"kind"`
	Name            string              `json:"name"`
	ControllerUID   string              `json:"controller_uid,omitempty"`
	ResourceVersion string              `json:"resource_version,omitempty"`
	Labels          map[string]string   `json:"labels,omitempty"`
	Ports           []ContainerPortSpec `json:"ports,omitempty"`
	DNSPolicy       string              `json:"dns_policy,omitempty"`
	Active          bool                `json:"active"`
}

// PolicyObject holds a raw existing or proposed Kubernetes/Cilium policy manifest.
type PolicyObject struct {
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resource_version,omitempty"`
	APIVersion      string `json:"api_version"`
	Kind            string `json:"kind"` // NetworkPolicy | CiliumNetworkPolicy | CiliumClusterwideNetworkPolicy
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	RawYAML         string `json:"raw_yaml"`
}

// ObservedDependency represents a runtime observed edge (or explicitly declared required dependency).
type ObservedDependency struct {
	SourceNamespace string `json:"source_namespace,omitempty"`
	SourceWorkload  string `json:"source_workload"`
	SourceEndpoint  string `json:"source_endpoint"`
	DestNamespace   string `json:"dest_namespace,omitempty"`
	DestWorkload    string `json:"dest_workload,omitempty"`
	DestEndpoint    string `json:"dest_endpoint"`
	DestIP          string `json:"dest_ip,omitempty"`
	Protocol        string `json:"protocol"`
	Port            int32  `json:"port"`
	IsExternal      bool   `json:"is_external,omitempty"`
	Required        bool   `json:"required,omitempty"` // true only for independently specified required deps
	Description     string `json:"description,omitempty"`
}

// ClusterSnapshot is a single consistent configuration snapshot used for both before & after analysis.
type ClusterSnapshot struct {
	ClusterID            string               `json:"cluster_id"`
	CapturedAt           time.Time            `json:"captured_at"`
	Namespaces           []NamespaceSpec      `json:"namespaces"`
	Workloads            []WorkloadSpec       `json:"workloads"`
	Services             []ServicePortMapping `json:"services,omitempty"`
	Policies             []PolicyObject       `json:"policies"`
	ObservedDependencies []ObservedDependency `json:"observed_dependencies,omitempty"`
	RequiredDependencies []ObservedDependency `json:"required_dependencies,omitempty"`
}

// PolicyChangeOperation specifies how the proposed policy modifies the cluster policy set.
type PolicyChangeOperation string

const (
	OpCreate  PolicyChangeOperation = "create"
	OpReplace PolicyChangeOperation = "replace"
	OpDelete  PolicyChangeOperation = "delete"
)

// ProposedChange describes a candidate policy creation, replacement, or deletion.
type ProposedChange struct {
	Operation          PolicyChangeOperation `json:"operation"`
	TargetWorkloadID   string                `json:"target_workload_id"`
	TargetNamespace    string                `json:"target_namespace"`
	TargetWorkloadName string                `json:"target_workload_name"`
	Policy             PolicyObject          `json:"policy"`
	ReplacesPolicyName string                `json:"replaces_policy_name,omitempty"`
}

// ConnectivityEntry represents a symbolic or concrete allowed connection from semantic analysis.
type ConnectivityEntry struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Connections string `json:"connections"` // e.g. "TCP 7070", "All Connections", "UDP 53, TCP 53"
	SourceNS    string `json:"source_namespace,omitempty"`
	DestNS      string `json:"dest_namespace,omitempty"`
	IsExternal  bool   `json:"is_external,omitempty"`
}

// ConnectivityDiffEntry captures a single before-vs-after permission change.
type ConnectivityDiffEntry struct {
	Source         string `json:"source"`
	Destination    string `json:"destination"`
	Before         string `json:"before"` // e.g. "All Connections", "No Connections", "TCP 7070"
	After          string `json:"after"`
	ChangeType     string `json:"change_type"` // newly_allowed | newly_denied | narrowed | broadened | unchanged_allowed | unchanged_denied | unknown
	Protocol       string `json:"protocol,omitempty"`
	Port           int32  `json:"port,omitempty"`
	IsExternal     bool   `json:"is_external,omitempty"`
	InvolvingTarget bool  `json:"involving_target,omitempty"`
	Note           string `json:"note,omitempty"`
}

// DependencyRisk flags an observed or required dependency impacted by the proposed policy.
type DependencyRisk struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Port        int32  `json:"port"`
	Before      string `json:"before"` // allowed | denied | unknown
	After       string `json:"after"`
	RiskType    string `json:"risk_type"` // observed_blocked | required_blocked | excessive_remains_allowed
	Description string `json:"description,omitempty"`
}

// UnsupportedSemantic documents a Cilium or K8s policy feature outside deterministic modeling scope.
type UnsupportedSemantic struct {
	PolicyKind string `json:"policy_kind"`
	PolicyName string `json:"policy_name"`
	Namespace  string `json:"namespace,omitempty"`
	Feature    string `json:"feature"`
	Detail     string `json:"detail"`
	Blocking   bool   `json:"blocking"`
}

// EvaluatedUniverse explicitly documents the exact scope of semantic analysis.
type EvaluatedUniverse struct {
	ClusterID                 string   `json:"cluster_id"`
	NamespacesEvaluated       []string `json:"namespaces_evaluated"`
	WorkloadCount             int      `json:"workload_count"`
	ExistingNetworkPolicies   int      `json:"existing_network_policies"`
	ExistingCiliumPolicies    int      `json:"existing_cilium_policies"`
	ExternalRepresentation    string   `json:"external_representation"`
	ObservedDependenciesCount int      `json:"observed_dependencies_count"`
	RequiredDependenciesCount int      `json:"required_dependencies_count"`
	Limitations               []string `json:"limitations"`
}

// SemanticAnalysisSummary holds engine provenance, additive policy findings, and coverage.
type SemanticAnalysisSummary struct {
	Engine                       string   `json:"engine"`
	EngineVersion                string   `json:"engine_version"`
	AdditiveOverlapDetected      bool     `json:"additive_overlap_detected"`
	OverlappingPolicies          []string `json:"overlapping_policies,omitempty"`
	ExcessivePermissionsRemain   []string `json:"excessive_permissions_remain,omitempty"`
	CiliumDenyConflicts          []string `json:"cilium_deny_conflicts,omitempty"`
	UnchangedAllowedCount        int      `json:"unchanged_allowed_count"`
	UnchangedDeniedCount         int      `json:"unchanged_denied_count"`
	NewlyAllowedCount            int      `json:"newly_allowed_count"`
	NewlyDeniedCount             int      `json:"newly_denied_count"`
	UnknownCount                 int      `json:"unknown_count"`
	TargetIsolatedIngressBefore  bool     `json:"target_isolated_ingress_before"`
	TargetIsolatedEgressBefore   bool     `json:"target_isolated_egress_before"`
	TargetIsolatedIngressAfter   bool     `json:"target_isolated_ingress_after"`
	TargetIsolatedEgressAfter    bool     `json:"target_isolated_egress_after"`
}

// AnalysisOutput is the complete deterministic effective-permission & before/after diff result.
type AnalysisOutput struct {
	ConfigurationSnapshotID    string                  `json:"configuration_snapshot_id"`
	SemanticAnalysis           SemanticAnalysisSummary `json:"semantic_analysis"`
	ConnectivityBefore         []ConnectivityEntry     `json:"connectivity_before"`
	ConnectivityAfter          []ConnectivityEntry     `json:"connectivity_after"`
	DiffEntries                []ConnectivityDiffEntry `json:"diff_entries"`
	NewlyAllowed               []ConnectivityDiffEntry `json:"newly_allowed"`
	NewlyDenied                []ConnectivityDiffEntry `json:"newly_denied"`
	RequiredDependenciesAtRisk []DependencyRisk        `json:"required_dependencies_at_risk"`
	ObservedDependenciesAtRisk []DependencyRisk        `json:"observed_dependencies_at_risk"`
	UnsupportedSemantics       []UnsupportedSemantic   `json:"unsupported_semantics"`
	EvaluatedUniverse          EvaluatedUniverse       `json:"evaluated_universe"`
	Warnings                   []string                `json:"warnings"`
}

// SnapshotHash computes a deterministic SHA-256 fingerprint for a ClusterSnapshot.
// Any change to namespace labels, workload labels/ports/RVs, or policies changes the hash.
func (s *ClusterSnapshot) SnapshotHash() string {
	type nsKey struct {
		Name   string            `json:"n"`
		Labels map[string]string `json:"l,omitempty"`
	}
	type wlKey struct {
		NS     string              `json:"ns"`
		Kind   string              `json:"k"`
		Name   string              `json:"n"`
		RV     string              `json:"rv,omitempty"`
		Labels map[string]string   `json:"l,omitempty"`
		Ports  []ContainerPortSpec `json:"p,omitempty"`
		Active bool                `json:"a"`
	}
	type polKey struct {
		Kind string `json:"k"`
		NS   string `json:"ns,omitempty"`
		Name string `json:"n"`
		RV   string `json:"rv,omitempty"`
		Hash string `json:"h"`
	}

	nss := make([]nsKey, 0, len(s.Namespaces))
	for _, n := range s.Namespaces {
		nss = append(nss, nsKey{Name: n.Name, Labels: n.Labels})
	}
	sort.Slice(nss, func(i, j int) bool { return nss[i].Name < nss[j].Name })

	wls := make([]wlKey, 0, len(s.Workloads))
	for _, w := range s.Workloads {
		wls = append(wls, wlKey{
			NS: w.Namespace, Kind: w.Kind, Name: w.Name, RV: w.ResourceVersion,
			Labels: w.Labels, Ports: w.Ports, Active: w.Active,
		})
	}
	sort.Slice(wls, func(i, j int) bool {
		if wls[i].NS != wls[j].NS {
			return wls[i].NS < wls[j].NS
		}
		if wls[i].Kind != wls[j].Kind {
			return wls[i].Kind < wls[j].Kind
		}
		return wls[i].Name < wls[j].Name
	})

	pols := make([]polKey, 0, len(s.Policies))
	for _, p := range s.Policies {
		h := sha256.Sum256([]byte(p.RawYAML))
		pols = append(pols, polKey{
			Kind: p.Kind, NS: p.Namespace, Name: p.Name, RV: p.ResourceVersion,
			Hash: hex.EncodeToString(h[:8]),
		})
	}
	sort.Slice(pols, func(i, j int) bool {
		if pols[i].NS != pols[j].NS {
			return pols[i].NS < pols[j].NS
		}
		if pols[i].Kind != pols[j].Kind {
			return pols[i].Kind < pols[j].Kind
		}
		return pols[i].Name < pols[j].Name
	})

	blob, _ := json.Marshal(struct {
		Cluster string   `json:"c"`
		NS      []nsKey  `json:"ns"`
		WL      []wlKey  `json:"wl"`
		Pol     []polKey `json:"pol"`
	}{
		Cluster: s.ClusterID,
		NS:      nss,
		WL:      wls,
		Pol:     pols,
	})
	sum := sha256.Sum256(blob)
	return "snap_" + hex.EncodeToString(sum[:12])
}

// CanonicalHash returns a SHA-256 hex digest of a manifest string.
func CanonicalHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}
