package validation

import (
	"time"

	"github.com/kube-hardening/collector/internal/policyanalysis"
)

// ValidationStatus classifies the deterministic validation outcome honestly.
// Never uses misleading labels such as "guaranteed safe".
type ValidationStatus string

const (
	StatusValid                      ValidationStatus = "valid"
	StatusValidWithWarnings          ValidationStatus = "valid_with_warnings"
	StatusInvalid                    ValidationStatus = "invalid"
	StatusIncompleteAnalysis         ValidationStatus = "incomplete_analysis"
	StatusUnsupportedPolicySemantics ValidationStatus = "unsupported_policy_semantics"
	StatusStaleRecommendation        ValidationStatus = "stale_recommendation"
)

// CheckItem records an individual deterministic check result.
type CheckItem struct {
	Stage    string `json:"stage"`    // schema | resource | security | server_side | semantic
	Check    string `json:"check"`
	Passed   bool   `json:"passed"`
	Severity string `json:"severity"` // info | warning | error
	Message  string `json:"message"`
}

// StageResult summarizes one deterministic validation stage.
type StageResult struct {
	Passed   bool        `json:"passed"`
	Skipped  bool        `json:"skipped,omitempty"`
	Summary  string      `json:"summary"`
	Errors   []string    `json:"errors,omitempty"`
	Warnings []string    `json:"warnings,omitempty"`
	Checks   []CheckItem `json:"checks"`
}

// ValidationRequest encapsulates all inputs needed for full 4-stage + semantic validation.
type ValidationRequest struct {
	RecommendationID      string
	ClusterID             string
	TargetWorkloadID      string
	TargetNamespace       string
	TargetWorkloadName    string
	Operation             policyanalysis.PolicyChangeOperation
	ProposedYAML          string
	OriginalYAML          string
	ReplacesPolicyName    string
	ExpectedWorkloadRV    string // optional resourceVersion from recommendation to detect staleness
	CollectionDegraded    bool
	AllowlistedNamespaces map[string]bool
	Snapshot              policyanalysis.ClusterSnapshot
}

// ValidationResult is the versioned Phase 7 policy validation and semantic connectivity contract.
type ValidationResult struct {
	SchemaVersion              string                                `json:"schema_version"`
	ValidationID               string                                `json:"validation_id"`
	RecommendationID           string                                `json:"recommendation_id"`
	ClusterID                  string                                `json:"cluster_id"`
	TargetWorkloadID           string                                `json:"target_workload_id"`
	TargetNamespace            string                                `json:"target_namespace"`
	TargetWorkloadName         string                                `json:"target_workload_name"`
	PolicyKind                 string                                `json:"policy_kind"`
	PolicyName                 string                                `json:"policy_name"`
	PolicyManifestHash         string                                `json:"policy_manifest_hash"`
	ConfigurationSnapshotID    string                                `json:"configuration_snapshot_id"`
	ValidatedAt                time.Time                             `json:"validated_at"`
	SchemaValidation           StageResult                           `json:"schema_validation"`
	ResourceValidation         StageResult                           `json:"resource_validation"`
	SecurityValidation         StageResult                           `json:"security_validation"`
	ServerSideValidation       StageResult                           `json:"server_side_validation"`
	SemanticAnalysis           policyanalysis.SemanticAnalysisSummary `json:"semantic_analysis"`
	ConnectivityBefore         []policyanalysis.ConnectivityEntry     `json:"connectivity_before"`
	ConnectivityAfter          []policyanalysis.ConnectivityEntry     `json:"connectivity_after"`
	DiffEntries                []policyanalysis.ConnectivityDiffEntry `json:"diff_entries"`
	NewlyAllowed               []policyanalysis.ConnectivityDiffEntry `json:"newly_allowed"`
	NewlyDenied                []policyanalysis.ConnectivityDiffEntry `json:"newly_denied"`
	RequiredDependenciesAtRisk []policyanalysis.DependencyRisk        `json:"required_dependencies_at_risk"`
	ObservedDependenciesAtRisk []policyanalysis.DependencyRisk        `json:"observed_dependencies_at_risk"`
	UnsupportedSemantics       []policyanalysis.UnsupportedSemantic   `json:"unsupported_semantics"`
	EvaluatedUniverse          policyanalysis.EvaluatedUniverse       `json:"evaluated_universe"`
	Warnings                   []string                              `json:"warnings"`
	BlockingErrors             []string                              `json:"blocking_errors"`
	ValidationStatus           ValidationStatus                      `json:"validation_status"`
	ProposedPolicyYAML         string                                `json:"proposed_policy_yaml"`
	OriginalPolicyYAML         string                                `json:"original_policy_yaml,omitempty"`
	Notice                     string                                `json:"notice"`
}

// CanApprove reports whether the validation result allows explicit human approval.
func (r *ValidationResult) CanApprove() bool {
	if len(r.BlockingErrors) > 0 {
		return false
	}
	return r.ValidationStatus == StatusValid || r.ValidationStatus == StatusValidWithWarnings
}
