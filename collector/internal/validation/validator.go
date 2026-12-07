package validation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/kube-hardening/collector/internal/policyanalysis"
)

// Validator orchestrates Stages A–D and effective connectivity semantic analysis.
type Validator struct {
	Analyzer  *policyanalysis.Analyzer
	DryRunner ServerSideDryRunner
}

func NewValidator(npGuardBinary string, dryRunner ServerSideDryRunner) *Validator {
	return &Validator{
		Analyzer:  policyanalysis.NewAnalyzer(npGuardBinary),
		DryRunner: dryRunner,
	}
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(b))
}

// Validate runs all four deterministic stages plus before-and-after semantic connectivity analysis.
func (v *Validator) Validate(ctx context.Context, req ValidationRequest) (*ValidationResult, error) {
	now := time.Now().UTC()
	manifestHash := policyanalysis.CanonicalHash(req.ProposedYAML)
	snapID := req.Snapshot.SnapshotHash()

	out := &ValidationResult{
		SchemaVersion:              "v1",
		ValidationID:               newID("val"),
		RecommendationID:           req.RecommendationID,
		ClusterID:                  req.ClusterID,
		TargetWorkloadID:           req.TargetWorkloadID,
		TargetNamespace:            req.TargetNamespace,
		TargetWorkloadName:         req.TargetWorkloadName,
		PolicyManifestHash:         manifestHash,
		ConfigurationSnapshotID:    snapID,
		ValidatedAt:                now,
		ConnectivityBefore:         []policyanalysis.ConnectivityEntry{},
		ConnectivityAfter:          []policyanalysis.ConnectivityEntry{},
		DiffEntries:                []policyanalysis.ConnectivityDiffEntry{},
		NewlyAllowed:               []policyanalysis.ConnectivityDiffEntry{},
		NewlyDenied:                []policyanalysis.ConnectivityDiffEntry{},
		RequiredDependenciesAtRisk: []policyanalysis.DependencyRisk{},
		ObservedDependenciesAtRisk: []policyanalysis.DependencyRisk{},
		UnsupportedSemantics:       []policyanalysis.UnsupportedSemantic{},
		Warnings:                   []string{},
		BlockingErrors:             []string{},
		ProposedPolicyYAML:         req.ProposedYAML,
		OriginalPolicyYAML:         req.OriginalYAML,
		Notice: "Deterministic validation checks structural syntax, live resource selectors, security rules, and modeled connectivity. " +
			"A valid policy is NOT guaranteed safe for production without live connectivity and application verification.",
	}

	// Stage A: Strict Schema Validation
	schemaRes, parsed := RunSchemaValidation(req.ProposedYAML)
	out.SchemaValidation = schemaRes
	if parsed != nil {
		out.PolicyKind = parsed.Kind
		out.PolicyName = parsed.Name
	}

	// Stage B: Resource Validation
	resStage, resMeta := RunResourceValidation(req, parsed)
	out.ResourceValidation = resStage

	// Semantic Effective Connectivity & Before/After Diff (run whenever schema parsed cleanly)
	var sem *policyanalysis.AnalysisOutput
	var semErr error
	if parsed != nil && schemaRes.Passed {
		op := req.Operation
		if op == "" {
			op = policyanalysis.OpCreate
		}
		change := policyanalysis.ProposedChange{
			Operation:          op,
			TargetWorkloadID:   req.TargetWorkloadID,
			TargetNamespace:    req.TargetNamespace,
			TargetWorkloadName: req.TargetWorkloadName,
			ReplacesPolicyName: req.ReplacesPolicyName,
			Policy: policyanalysis.PolicyObject{
				APIVersion: parsed.APIVersion,
				Kind:       parsed.Kind,
				Namespace:  parsed.Namespace,
				Name:       parsed.Name,
				RawYAML:    req.ProposedYAML,
			},
		}
		sem, semErr = v.Analyzer.Analyze(ctx, req.Snapshot, change)
		if semErr == nil && sem != nil {
			out.SemanticAnalysis = sem.SemanticAnalysis
			out.ConnectivityBefore = sem.ConnectivityBefore
			out.ConnectivityAfter = sem.ConnectivityAfter
			out.DiffEntries = sem.DiffEntries
			out.NewlyAllowed = sem.NewlyAllowed
			out.NewlyDenied = sem.NewlyDenied
			out.RequiredDependenciesAtRisk = sem.RequiredDependenciesAtRisk
			out.ObservedDependenciesAtRisk = sem.ObservedDependenciesAtRisk
			out.UnsupportedSemantics = sem.UnsupportedSemantics
			out.EvaluatedUniverse = sem.EvaluatedUniverse
			out.Warnings = append(out.Warnings, sem.Warnings...)
		}
	}

	// Stage C: Security Validation
	secRes := RunSecurityValidation(req, parsed, resMeta, sem)
	out.SecurityValidation = secRes

	// Stage D: Kubernetes Server-Side Dry-Run Validation
	if schemaRes.Passed {
		out.ServerSideValidation = RunServerSideValidation(ctx, req, parsed, v.DryRunner)
	} else {
		out.ServerSideValidation = StageResult{
			Passed:  false,
			Skipped: true,
			Summary: "Skipped server-side dry-run because schema validation failed",
		}
	}

	// Aggregate blocking errors & warnings
	out.BlockingErrors = append(out.BlockingErrors, schemaRes.Errors...)
	out.BlockingErrors = append(out.BlockingErrors, resStage.Errors...)
	out.BlockingErrors = append(out.BlockingErrors, secRes.Errors...)
	if !out.ServerSideValidation.Skipped {
		out.BlockingErrors = append(out.BlockingErrors, out.ServerSideValidation.Errors...)
	}

	out.Warnings = append(out.Warnings, schemaRes.Warnings...)
	out.Warnings = append(out.Warnings, resStage.Warnings...)
	out.Warnings = append(out.Warnings, secRes.Warnings...)
	out.Warnings = append(out.Warnings, out.ServerSideValidation.Warnings...)

	// Determine honest overall validation status
	hasBlockingUnsupported := false
	for _, u := range out.UnsupportedSemantics {
		if u.Blocking {
			hasBlockingUnsupported = true
			out.BlockingErrors = append(out.BlockingErrors, fmt.Sprintf("Unsupported policy semantics (%s/%s: %s): %s", u.PolicyKind, u.PolicyName, u.Feature, u.Detail))
		}
	}

	switch {
	case resMeta.IsStale:
		out.ValidationStatus = StatusStaleRecommendation
	case hasBlockingUnsupported:
		out.ValidationStatus = StatusUnsupportedPolicySemantics
	case semErr != nil:
		out.BlockingErrors = append(out.BlockingErrors, fmt.Sprintf("Semantic connectivity analysis incomplete: %v", semErr))
		out.ValidationStatus = StatusIncompleteAnalysis
	case len(out.BlockingErrors) > 0:
		out.ValidationStatus = StatusInvalid
	case len(out.Warnings) > 0:
		out.ValidationStatus = StatusValidWithWarnings
	default:
		out.ValidationStatus = StatusValid
	}

	return out, nil
}
