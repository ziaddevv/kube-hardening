package rbacgov

import (
	"context"
	"fmt"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/kube-hardening/collector/internal/rbac"
)

// SARCheckInput pairs a concrete PermissionQuery with optional offline modeled and ground-truth expectations.
type SARCheckInput struct {
	Query           rbac.PermissionQuery `json:"query"`
	ModeledAllowed  *bool                `json:"modeled_allowed,omitempty"`
	ExpectedAllowed *bool                `json:"expected_allowed,omitempty"`
}

// SARCheckResult records the live Kubernetes SubjectAccessReview outcome and model comparison.
type SARCheckResult struct {
	Query            rbac.PermissionQuery `json:"query"`
	PrincipalName    string               `json:"principal_name"`
	Groups           []string             `json:"groups"`
	Allowed          bool                 `json:"allowed"`
	Denied           bool                 `json:"denied"`
	Reason           string               `json:"reason,omitempty"`
	EvaluationError  string               `json:"evaluation_error,omitempty"`
	ModeledAllowed   *bool                `json:"modeled_allowed,omitempty"`
	ExpectedAllowed  *bool                `json:"expected_allowed,omitempty"`
	ModelMatchesLive bool                 `json:"model_matches_live"`
	Classification   string               `json:"classification"` // TP | FP | TN | FN | INCONCLUSIVE | ERROR
	LatencyMS        int                  `json:"latency_ms"`
	ExecutedAt       time.Time            `json:"executed_at"`
}

// SARBatchReport summarizes a complete batch of live SubjectAccessReview checks.
type SARBatchReport struct {
	AuthzRunID         string           `json:"authz_run_id"`
	ClusterID          string           `json:"cluster_id"`
	Namespace          string           `json:"namespace"`
	PrincipalID        string           `json:"principal_id"`
	PrincipalName      string           `json:"principal_name"`
	Phase              string           `json:"phase"`  // baseline | post_enforcement | post_rollback | manual
	Status             string           `json:"status"` // passed | failed | inconclusive | error
	TotalChecks        int              `json:"total_checks"`
	AllowedCount       int              `json:"allowed_count"`
	DeniedCount        int              `json:"denied_count"`
	InconclusiveCount  int              `json:"inconclusive_count"`
	ModelMismatchCount int              `json:"model_mismatch_count"`
	Results            []SARCheckResult `json:"results"`
	AuthorizerNotice   string           `json:"authorizer_notice"`
	StartedAt          time.Time        `json:"started_at"`
	CompletedAt        time.Time        `json:"completed_at"`
}

// SubjectAccessReviewer executes live authorization.k8s.io/v1 SubjectAccessReview calls.
type SubjectAccessReviewer struct {
	Client kubernetes.Interface
}

// ReviewBatch executes live SubjectAccessReview for each check under the target ServiceAccount's
// exact Kubernetes principal and standard authenticated groups.
// Evaluation errors or API errors are NEVER counted as successful authorization decisions.
func (s *SubjectAccessReviewer) ReviewBatch(
	ctx context.Context,
	authzRunID, clusterID, saNamespace, saName, phase string,
	checks []SARCheckInput,
) *SARBatchReport {
	started := time.Now().UTC()
	principal := fmt.Sprintf("system:serviceaccount:%s:%s", saNamespace, saName)
	saID := fmt.Sprintf("%s:%s:%s", clusterID, saNamespace, saName)
	groups := []string{
		"system:serviceaccounts",
		fmt.Sprintf("system:serviceaccounts:%s", saNamespace),
		"system:authenticated",
	}

	rep := &SARBatchReport{
		AuthzRunID:    authzRunID,
		ClusterID:     clusterID,
		Namespace:     saNamespace,
		PrincipalID:   saID,
		PrincipalName: principal,
		Phase:         phase,
		Status:        "passed",
		TotalChecks:   len(checks),
		Results:       make([]SARCheckResult, 0, len(checks)),
		AuthorizerNotice: "Live Kubernetes SubjectAccessReview (authorization.k8s.io/v1) reflects the active API server authorizer chain " +
			"(Node,RBAC on security-lab) and evaluates LIVE cluster state only, not unapplied hypothetical manifests.",
		StartedAt: started,
	}

	if s == nil || s.Client == nil {
		rep.Status = "error"
		rep.InconclusiveCount = len(checks)
		rep.CompletedAt = time.Now().UTC()
		return rep
	}

	anyFailedExpectation := false
	for _, chk := range checks {
		t0 := time.Now()
		spec := authzv1.SubjectAccessReviewSpec{
			User:   principal,
			Groups: groups,
		}
		if chk.Query.IsNonResource || chk.Query.NonResourceURL != "" {
			spec.NonResourceAttributes = &authzv1.NonResourceAttributes{
				Path: chk.Query.NonResourceURL,
				Verb: chk.Query.Verb,
			}
		} else {
			spec.ResourceAttributes = &authzv1.ResourceAttributes{
				Namespace:   chk.Query.TargetNamespace,
				Verb:        chk.Query.Verb,
				Group:       chk.Query.APIGroup,
				Resource:    chk.Query.Resource,
				Subresource: chk.Query.Subresource,
				Name:        chk.Query.ResourceName,
			}
		}

		res := SARCheckResult{
			Query:            chk.Query,
			PrincipalName:    principal,
			Groups:           groups,
			ModeledAllowed:   chk.ModeledAllowed,
			ExpectedAllowed:  chk.ExpectedAllowed,
			ModelMatchesLive: true,
			ExecutedAt:       time.Now().UTC(),
		}

		sarResp, err := s.Client.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{
			Spec: spec,
		}, metav1.CreateOptions{})
		res.LatencyMS = int(time.Since(t0).Milliseconds())

		if err != nil {
			res.EvaluationError = fmt.Sprintf("SubjectAccessReview API error: %v", err)
			res.Classification = "ERROR"
			res.ModelMatchesLive = false
			rep.InconclusiveCount++
			rep.Results = append(rep.Results, res)
			continue
		}

		res.Allowed = sarResp.Status.Allowed
		res.Denied = sarResp.Status.Denied || (!sarResp.Status.Allowed && sarResp.Status.EvaluationError == "")
		res.Reason = sarResp.Status.Reason
		res.EvaluationError = sarResp.Status.EvaluationError

		// Critical safety invariant: evaluationError MUST be treated as INCONCLUSIVE, never allowed/denied!
		if res.EvaluationError != "" || (sarResp.Status.Allowed && sarResp.Status.Denied) {
			res.Classification = "INCONCLUSIVE"
			res.ModelMatchesLive = false
			rep.InconclusiveCount++
			rep.Results = append(rep.Results, res)
			continue
		}

		if res.Allowed {
			rep.AllowedCount++
		} else {
			rep.DeniedCount++
		}

		if chk.ModeledAllowed != nil && *chk.ModeledAllowed != res.Allowed {
			res.ModelMatchesLive = false
			rep.ModelMismatchCount++
		}

		if chk.ExpectedAllowed != nil {
			exp := *chk.ExpectedAllowed
			switch {
			case exp && res.Allowed:
				res.Classification = "TP"
			case !exp && res.Allowed:
				res.Classification = "FP"
				anyFailedExpectation = true
			case exp && !res.Allowed:
				res.Classification = "FN"
				anyFailedExpectation = true
			default:
				res.Classification = "TN"
			}
		} else {
			if res.Allowed {
				res.Classification = "ALLOWED"
			} else {
				res.Classification = "DENIED"
			}
		}

		rep.Results = append(rep.Results, res)
	}

	if rep.InconclusiveCount > 0 && rep.AllowedCount == 0 && rep.DeniedCount == 0 {
		rep.Status = "inconclusive"
	} else if anyFailedExpectation {
		rep.Status = "failed"
	} else if rep.InconclusiveCount > 0 {
		rep.Status = "inconclusive"
	} else {
		rep.Status = "passed"
	}

	rep.CompletedAt = time.Now().UTC()
	return rep
}
