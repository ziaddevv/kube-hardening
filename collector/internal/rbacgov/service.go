package rbacgov

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/kube-hardening/collector/internal/gitops"
	"github.com/kube-hardening/collector/internal/rbac"
)

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// Service orchestrates deterministic RBAC validation, live SubjectAccessReview verification,
// explicit human approval, controlled GitOps enforcement via Argo CD, and safe rollback.
type Service struct {
	ClusterID         string
	AllowedNamespaces []string
	Store             *GovStore
	KubeClient        kubernetes.Interface
	SAR               *SubjectAccessReviewer
	AppVerifier       *AppVerifier
	Repo              *gitops.RepoClient
	ArgoSync          *gitops.ArgoCDSynchronizer
	AppVerifyWait     time.Duration
}

// ValidateRBACRequest is the input payload to POST /api/v1/gov/rbac/validate.
type ValidateRBACRequest struct {
	RecommendationID   string                 `json:"recommendation_id"`
	ClusterID          string                 `json:"cluster_id"`
	Namespace          string                 `json:"namespace"`
	ServiceAccountName string                 `json:"service_account_name"`
	ProposedYAML       string                 `json:"proposed_policy_yaml"`
	ExtraDeleteActions []rbac.RBACChangeAction `json:"extra_delete_actions,omitempty"`
	ObservedAllowed    []rbac.PermissionQuery `json:"observed_allowed,omitempty"`
	ObservedDenied     []rbac.PermissionQuery `json:"observed_denied,omitempty"`
	RequiredQueries    []rbac.PermissionQuery `json:"required_queries,omitempty"`
	RunBaselineSAR     bool                   `json:"run_baseline_sar"`
	RunServerDryRun    bool                   `json:"run_server_dry_run"`
}

// ApprovalRequest is the input payload to POST /api/v1/gov/approvals.
type ApprovalRequest struct {
	ValidationID string `json:"validation_id"`
	Decision     string `json:"decision"` // approved | rejected | needs_investigation
	DecidedBy    string `json:"decided_by"`
	DecisionNote string `json:"decision_note"`
}

// EnforceRBACRequest is the input payload to POST /api/v1/gov/rbac/enforce.
type EnforceRBACRequest struct {
	ApprovalID         string                   `json:"approval_id"`
	RequestedBy        string                   `json:"requested_by"`
	ExtraDeleteActions []rbac.RBACChangeAction  `json:"extra_delete_actions,omitempty"`
	ExpectedChecks     []SARCheckInput          `json:"expected_checks,omitempty"`
	SkipAppWait        bool                     `json:"skip_app_wait,omitempty"`
}

// RollbackRBACRequest is the input payload to POST /api/v1/gov/rbac/rollback.
type RollbackRBACRequest struct {
	EnforcementID  string          `json:"enforcement_id"`
	Reason         string          `json:"reason"`
	RequestedBy    string          `json:"requested_by"`
	ExpectedChecks []SARCheckInput `json:"expected_checks,omitempty"`
	SkipAppWait    bool            `json:"skip_app_wait,omitempty"`
}

// LoadLiveRBACSnapshot queries the live Kubernetes API for all Roles, ClusterRoles, RoleBindings,
// and ClusterRoleBindings to construct a consistent, content-addressed RBACSnapshot.
func (svc *Service) LoadLiveRBACSnapshot(ctx context.Context, clusterID string) (rbac.RBACSnapshot, map[string]string, error) {
	if svc.KubeClient == nil {
		return rbac.NewRBACSnapshot(clusterID, nil, nil), map[string]string{}, nil
	}
	var roles []rbac.RoleResource
	var bindings []rbac.BindingResource
	rvs := make(map[string]string)

	rList, err := svc.KubeClient.RbacV1().Roles(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return rbac.RBACSnapshot{}, nil, fmt.Errorf("list roles: %w", err)
	}
	for _, r := range rList.Items {
		raw, _ := json.Marshal(r)
		rr := rbac.ParseRoleFromJSON(clusterID, string(r.UID), "Role", r.Namespace, r.Name, r.ResourceVersion, raw)
		roles = append(roles, rr)
		rvs[fmt.Sprintf("Role/%s/%s", r.Namespace, r.Name)] = r.ResourceVersion
	}

	crList, err := svc.KubeClient.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
	if err != nil {
		return rbac.RBACSnapshot{}, nil, fmt.Errorf("list clusterroles: %w", err)
	}
	for _, cr := range crList.Items {
		raw, _ := json.Marshal(cr)
		rr := rbac.ParseRoleFromJSON(clusterID, string(cr.UID), "ClusterRole", "", cr.Name, cr.ResourceVersion, raw)
		roles = append(roles, rr)
	}

	rbList, err := svc.KubeClient.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return rbac.RBACSnapshot{}, nil, fmt.Errorf("list rolebindings: %w", err)
	}
	for _, rb := range rbList.Items {
		raw, _ := json.Marshal(rb)
		br := rbac.ParseBindingFromJSON(clusterID, string(rb.UID), "RoleBinding", rb.Namespace, rb.Name, rb.ResourceVersion, raw)
		bindings = append(bindings, br)
		rvs[fmt.Sprintf("RoleBinding/%s/%s", rb.Namespace, rb.Name)] = rb.ResourceVersion
	}

	crbList, err := svc.KubeClient.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		return rbac.RBACSnapshot{}, nil, fmt.Errorf("list clusterrolebindings: %w", err)
	}
	for _, crb := range crbList.Items {
		raw, _ := json.Marshal(crb)
		br := rbac.ParseBindingFromJSON(clusterID, string(crb.UID), "ClusterRoleBinding", "", crb.Name, crb.ResourceVersion, raw)
		bindings = append(bindings, br)
	}

	return rbac.NewRBACSnapshot(clusterID, roles, bindings), rvs, nil
}

// ValidateRBAC executes full 4-stage RBAC validation, offline effective permission diff, and optional
// live baseline SubjectAccessReview, persisting the result into argus_gov.policy_validations.
func (svc *Service) ValidateRBAC(ctx context.Context, req ValidateRBACRequest) (*ValidationRecord, *rbac.RBACValidationReport, *SARBatchReport, error) {
	cid := req.ClusterID
	if cid == "" {
		cid = svc.ClusterID
	}
	snap, _, err := svc.LoadLiveRBACSnapshot(ctx, cid)
	if err != nil {
		return nil, nil, nil, err
	}

	var disc map[string]rbac.DiscoveryResourceInfo
	var saExistsPtr *bool
	var dryClient kubernetes.Interface
	if svc.KubeClient != nil {
		disc, _ = rbac.DiscoverAPIResources(svc.KubeClient)
		_, saErr := svc.KubeClient.CoreV1().ServiceAccounts(req.Namespace).Get(ctx, req.ServiceAccountName, metav1.GetOptions{})
		ex := saErr == nil
		saExistsPtr = &ex
		if req.RunServerDryRun {
			dryClient = svc.KubeClient
		}
	}

	// If ProposedYAML is empty and RecommendationID is given, load it from argus_ai.recommendations
	proposedYAML := req.ProposedYAML
	if strings.TrimSpace(proposedYAML) == "" && req.RecommendationID != "" && svc.Store != nil {
		_ = svc.Store.Pool().QueryRow(ctx, `SELECT COALESCE(proposed_policy_yaml, '') FROM argus_ai.recommendations WHERE recommendation_id = $1`, req.RecommendationID).Scan(&proposedYAML)
	}

	report := rbac.ValidateRBACBundle(ctx, rbac.RBACValidationInput{
		ClusterID:            cid,
		TargetNamespace:      req.Namespace,
		TargetSAName:         req.ServiceAccountName,
		AllowedNamespaces:    svc.AllowedNamespaces,
		ProposedYAML:         proposedYAML,
		ExtraDeleteActions:   req.ExtraDeleteActions,
		Snapshot:             snap,
		ObservedAllowed:      req.ObservedAllowed,
		ObservedDenied:       req.ObservedDenied,
		RequiredQueries:      req.RequiredQueries,
		DiscoveredResources:  disc,
		ServiceAccountExists: saExistsPtr,
		ServerDryRunClient:   dryClient,
	})

	// Optional live baseline SubjectAccessReview comparing offline Before model vs live K8s authorization
	var sarRep *SARBatchReport
	if req.RunBaselineSAR && svc.SAR != nil && report.EffectiveDiff != nil {
		checks := make([]SARCheckInput, 0, len(report.EffectiveDiff.ComparisonTable))
		for _, row := range report.EffectiveDiff.ComparisonTable {
			b := row.BeforeAllowed
			checks = append(checks, SARCheckInput{Query: row.Query, ModeledAllowed: &b})
		}
		if len(checks) > 0 {
			sarRep = svc.SAR.ReviewBatch(ctx, newID("authz"), cid, req.Namespace, req.ServiceAccountName, "baseline", checks)
			if svc.Store != nil {
				_ = svc.Store.SaveAuthzRun(ctx, sarRep, nil, nil, nil)
			}
		}
	}

	valID := newID("rval")
	principalID := fmt.Sprintf("%s:%s:%s", cid, req.Namespace, req.ServiceAccountName)
	rec := &ValidationRecord{
		ValidationID:            valID,
		RecommendationID:        req.RecommendationID,
		SecurityDomain:          "rbac",
		ClusterID:               cid,
		TargetNamespace:         req.Namespace,
		PrincipalID:             principalID,
		TargetName:              req.ServiceAccountName,
		ManifestBundleHash:      report.ManifestBundleHash,
		ConfigurationSnapshotID: report.ConfigurationSnapID,
		ValidationStatus:        report.ValidationStatus,
		ProposedYAML:            proposedYAML,
		ProposedManifestsJSON:   marshalOrDefault(report.ParsedManifestsJSON, "[]"),
		ChecksJSON:              marshalOrDefault(report.Checks, "[]"),
		Warnings:                marshalOrDefault(report.Warnings, "[]"),
		BlockingErrors:          marshalOrDefault(report.BlockingErrors, "[]"),
		UnsupportedSemantics:    marshalOrDefault(report.UnsupportedSemantics, "[]"),
		AuthorizationBaseline:   marshalOrDefault(sarRep, "{}"),
		ValidatedAt:             time.Now().UTC(),
	}
	if report.EffectiveDiff != nil {
		d := report.EffectiveDiff
		rec.AffectedSubjects = marshalOrDefault(d.AffectedSubjects, "[]")
		rec.PermissionsBefore = marshalOrDefault(d.PermissionsBefore, "[]")
		rec.PermissionsAfter = marshalOrDefault(d.PermissionsAfter, "[]")
		rec.NewlyGranted = marshalOrDefault(d.NewlyGranted, "[]")
		rec.RemovedPermissions = marshalOrDefault(d.RemovedPermissions, "[]")
		rec.RemainingExcessivePerms = marshalOrDefault(d.RemainingExcessivePermissions, "[]")
		rec.RequiredPermissionsAtRisk = marshalOrDefault(d.RequiredPermissionsAtRisk, "[]")
		rec.OrderedChangePlan = marshalOrDefault(d.OrderedChangePlan, "[]")
		rec.EvaluatedUniverse = marshalOrDefault(d.EvaluatedUniverse, "{}")
	}

	if svc.Store != nil {
		if err := svc.Store.SaveRBACValidation(ctx, *rec); err != nil {
			return nil, report, sarRep, fmt.Errorf("persist rbac validation: %w", err)
		}
		svc.Store.RecordAudit(ctx, cid, req.Namespace, "argus-governance", "validate_rbac", "validation", valID,
			"success", fmt.Sprintf("RBAC validation %s for %s (%s)", report.ValidationStatus, principalID, report.ManifestBundleHash),
			map[string]any{"recommendation_id": req.RecommendationID, "blocking_errors": len(report.BlockingErrors), "warnings": len(report.Warnings)})
	}
	return rec, report, sarRep, nil
}

// DecideApproval records an explicit human approval/rejection bound to exact manifest bundle hash & resourceVersions.
func (svc *Service) DecideApproval(ctx context.Context, req ApprovalRequest) (*ApprovalRecord, error) {
	if req.DecidedBy == "" {
		return nil, errors.New("decided_by (human operator identity) is required")
	}
	switch req.Decision {
	case "approved", "rejected", "needs_investigation":
	default:
		return nil, fmt.Errorf("invalid decision %q (expected approved, rejected, or needs_investigation)", req.Decision)
	}

	val, err := svc.Store.GetValidation(ctx, req.ValidationID)
	if err != nil {
		return nil, err
	}
	if req.Decision == "approved" && val.ValidationStatus == "invalid" {
		return nil, fmt.Errorf("%w: cannot approve an invalid validation (%s)", ErrInvalidApproval, val.ValidationID)
	}

	// Capture live resourceVersions for target namespace RBAC objects at approval time for stale-approval detection!
	_, liveRVs, err := svc.LoadLiveRBACSnapshot(ctx, val.ClusterID)
	if err != nil {
		return nil, err
	}
	nsRVs := make(map[string]string)
	for k, rv := range liveRVs {
		if strings.Contains(k, "/"+val.TargetNamespace+"/") {
			nsRVs[k] = rv
		}
	}

	app := &ApprovalRecord{
		ApprovalID:              newID("rapp"),
		RecommendationID:        val.RecommendationID,
		ValidationID:            val.ValidationID,
		SecurityDomain:          val.SecurityDomain,
		ClusterID:               val.ClusterID,
		TargetNamespace:         val.TargetNamespace,
		PrincipalID:             val.PrincipalID,
		ManifestBundleHash:      val.ManifestBundleHash,
		ConfigurationSnapshotID: val.ConfigurationSnapshotID,
		ResourceVersions:        nsRVs,
		Decision:                req.Decision,
		DecidedBy:               req.DecidedBy,
		DecisionNote:            req.DecisionNote,
		DecidedAt:               time.Now().UTC(),
	}
	if err := svc.Store.SaveApproval(ctx, *app); err != nil {
		return nil, err
	}
	svc.Store.RecordAudit(ctx, val.ClusterID, val.TargetNamespace, req.DecidedBy, "approval_"+req.Decision,
		"approval", app.ApprovalID, "success",
		fmt.Sprintf("Human operator %s recorded %s for %s (hash=%s)", req.DecidedBy, req.Decision, val.PrincipalID, val.ManifestBundleHash),
		map[string]any{"validation_id": val.ValidationID, "note": req.DecisionNote})
	return app, nil
}

// EnforceRBAC executes controlled GitOps enforcement for a validated, explicitly human-approved RBAC bundle:
// 1. Rechecks approval status, manifest bundle hash, namespace allowlist, and live resourceVersions (rejects stale approvals!).
// 2. Records baseline SubjectAccessReview.
// 3. Commits approved Role/RoleBinding YAML bundle to argus-gitops.
// 4. Triggers explicit revision-pinned Argo CD sync on argus-rbac-test-rbac.
// 5. Verifies live K8s Roles/RoleBindings, repeats SubjectAccessReview, and checks real application operations.
func (svc *Service) EnforceRBAC(ctx context.Context, req EnforceRBACRequest) (*EnforcementRecord, *SARBatchReport, *AppVerificationReport, error) {
	if req.RequestedBy == "" {
		return nil, nil, nil, errors.New("requested_by is required")
	}
	app, err := svc.Store.GetApproval(ctx, req.ApprovalID)
	if err != nil {
		return nil, nil, nil, err
	}
	if app.Decision != "approved" {
		return nil, nil, nil, fmt.Errorf("%w: approval %s has decision %q", ErrInvalidApproval, app.ApprovalID, app.Decision)
	}
	val, err := svc.Store.GetValidation(ctx, app.ValidationID)
	if err != nil {
		return nil, nil, nil, err
	}
	if val.ManifestBundleHash != app.ManifestBundleHash {
		return nil, nil, nil, fmt.Errorf("%w: validation hash mismatch", ErrInvalidApproval)
	}
	if !svc.isNamespaceAllowed(val.TargetNamespace) {
		return nil, nil, nil, fmt.Errorf("namespace %q is outside the authorized RBAC enforcement allowlist", val.TargetNamespace)
	}

	// Pre-enforcement stale-approval recheck against LIVE cluster RBAC resourceVersions (Scenario G!)
	liveSnap, liveRVs, err := svc.LoadLiveRBACSnapshot(ctx, val.ClusterID)
	if err != nil {
		return nil, nil, nil, err
	}
	for k, approvedRV := range app.ResourceVersions {
		curRV, exists := liveRVs[k]
		if !exists || curRV != approvedRV {
			reason := fmt.Sprintf("Live RBAC resource %s changed since approval (approved rv=%s, live rv=%s)", k, approvedRV, curRV)
			_ = svc.Store.InvalidateApproval(ctx, app.ApprovalID, reason)
			svc.Store.RecordAudit(ctx, val.ClusterID, val.TargetNamespace, req.RequestedBy, "enforce_blocked_stale",
				"approval", app.ApprovalID, "denied", reason, nil)
			return nil, nil, nil, fmt.Errorf("%w: %s", ErrStaleApproval, reason)
		}
	}

	// Re-run deterministic validation against current live snapshot immediately before commit
	recheck := rbac.ValidateRBACBundle(ctx, rbac.RBACValidationInput{
		ClusterID:          val.ClusterID,
		TargetNamespace:    val.TargetNamespace,
		TargetSAName:       val.TargetName,
		AllowedNamespaces:  svc.AllowedNamespaces,
		ProposedYAML:       val.ProposedYAML,
		ExtraDeleteActions: req.ExtraDeleteActions,
		Snapshot:           liveSnap,
	})
	if !recheck.Valid || recheck.ManifestBundleHash != app.ManifestBundleHash {
		return nil, nil, nil, fmt.Errorf("pre-enforcement validation failed: %v", recheck.BlockingErrors)
	}

	// Build GitOps bundle files from validated Role & RoleBinding manifests
	bundleFiles, err := buildGitOpsFilesFromValidation(recheck, req.ExtraDeleteActions)
	if err != nil {
		return nil, nil, nil, err
	}

	enfID := newID("renf")
	changeID := newID("rchg")
	now := time.Now().UTC()
	enf := EnforcementRecord{
		EnforcementID:      enfID,
		RecommendationID:   val.RecommendationID,
		ValidationID:       val.ValidationID,
		ApprovalID:         app.ApprovalID,
		ChangeID:           changeID,
		SecurityDomain:     "rbac",
		ClusterID:          val.ClusterID,
		Namespace:          val.TargetNamespace,
		PrincipalID:        val.PrincipalID,
		TargetName:         val.TargetName,
		ManifestBundleHash: val.ManifestBundleHash,
		SnapshotID:         liveSnap.SnapshotID,
		Status:             "applying",
		EnforcementMode:    "argocd_gitops",
		GitRepoURL:         repoURLSafe(svc.Repo),
		ArgoCDAppName:      argoAppSafe(svc.ArgoSync),
		RequestedBy:        req.RequestedBy,
		StartedAt:          now,
	}

	if err := svc.Store.BeginEnforcementAtomically(ctx, enf, val.ProposedYAML, nil); err != nil {
		return nil, nil, nil, err
	}

	// Baseline SAR before enforcement
	var baseChecks []SARCheckInput
	if len(req.ExpectedChecks) > 0 {
		baseChecks = req.ExpectedChecks
	} else if recheck.EffectiveDiff != nil {
		for _, row := range recheck.EffectiveDiff.ComparisonTable {
			m := row.BeforeAllowed
			baseChecks = append(baseChecks, SARCheckInput{Query: row.Query, ModeledAllowed: &m})
		}
	}
	if svc.SAR != nil && len(baseChecks) > 0 {
		baseSAR := svc.SAR.ReviewBatch(ctx, newID("authz"), val.ClusterID, val.TargetNamespace, val.TargetName, "baseline", baseChecks)
		_ = svc.Store.SaveAuthzRun(ctx, baseSAR, nil, &enfID, nil)
		enf.BaselineAuthzRunID = baseSAR.AuthzRunID
	}

	// Commit RBAC bundle to cluster-internal GitOps repository
	if svc.Repo == nil || svc.ArgoSync == nil {
		return svc.failEnforcement(ctx, &enf, "GitOps repository or Argo CD synchronizer not configured")
	}
	commitRes, err := svc.Repo.CommitRBACBundle(ctx, gitops.RBACBundleCommitRequest{
		ClusterID:        val.ClusterID,
		Namespace:        val.TargetNamespace,
		PrincipalID:      val.PrincipalID,
		RecommendationID: val.RecommendationID,
		ValidationID:     val.ValidationID,
		ApprovalID:       app.ApprovalID,
		ApprovedBy:       app.DecidedBy,
		BundleHash:       val.ManifestBundleHash,
		Files:            bundleFiles,
	})
	if err != nil {
		return svc.failEnforcement(ctx, &enf, fmt.Sprintf("GitOps commit failed: %v", err))
	}
	enf.PreviousGitCommit = commitRes.PreviousCommitSHA
	enf.GitCommitSHA = commitRes.CommitSHA
	filesJSON, _ := json.Marshal(commitRes.FileChanges)
	enf.BundleFilesJSON = filesJSON
	affectedNames := make([]string, 0, len(commitRes.FileChanges))
	for _, fc := range commitRes.FileChanges {
		affectedNames = append(affectedNames, fmt.Sprintf("%s:%s/%s (%s)", fc.Kind, val.TargetNamespace, fc.Name, fc.Operation))
	}
	enf.AffectedResources = marshalOrDefault(affectedNames, "[]")

	// Trigger explicit revision-pinned Argo CD manual sync (prune only if deletions requested)
	hasDeletes := len(req.ExtraDeleteActions) > 0
	syncRes, err := svc.ArgoSync.SyncRevision(ctx, commitRes.CommitSHA, hasDeletes)
	if err != nil {
		return svc.failEnforcement(ctx, &enf, fmt.Sprintf("Argo CD sync failed: %v", err))
	}
	enf.ArgoCDSyncStatus = syncRes.SyncStatus
	enf.ArgoCDHealthStatus = syncRes.HealthStatus
	enf.Status = "verifying"
	_ = svc.Store.UpdateEnforcement(ctx, enf, filesJSON)

	// Wait briefly for worker poll cycle if app verification is active
	verifyStart := time.Now().UTC()
	if !req.SkipAppWait && svc.AppVerifyWait > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(svc.AppVerifyWait):
		}
	}

	// Post-enforcement live SubjectAccessReview comparing modeled After permissions vs live cluster
	var postChecks []SARCheckInput
	if len(req.ExpectedChecks) > 0 {
		postChecks = req.ExpectedChecks
	} else if recheck.EffectiveDiff != nil {
		for _, row := range recheck.EffectiveDiff.ComparisonTable {
			m := row.AfterAllowed
			postChecks = append(postChecks, SARCheckInput{Query: row.Query, ModeledAllowed: &m, ExpectedAllowed: &m})
		}
	}

	var postSAR *SARBatchReport
	var appRep *AppVerificationReport
	if svc.AppVerifier != nil {
		appRep = svc.AppVerifier.VerifyServiceAccountOperations(ctx, val.ClusterID, val.TargetNamespace, val.TargetName, verifyStart)
		enf.AppTestSummary = marshalOrDefault(appRep, "{}")
	}
	if svc.SAR != nil && len(postChecks) > 0 {
		postSAR = svc.SAR.ReviewBatch(ctx, newID("authz"), val.ClusterID, val.TargetNamespace, val.TargetName, "post_enforcement", postChecks)
		_ = svc.Store.SaveAuthzRun(ctx, postSAR, appRep, &enfID, nil)
		enf.PostAuthzRunID = postSAR.AuthzRunID
	}

	doneAt := time.Now().UTC()
	enf.CompletedAt = &doneAt
	// Never classify enforcement as verified solely because Kubernetes accepted manifests!
	if syncRes.SyncStatus != "Synced" {
		enf.Status = "failed"
		enf.ErrorMessage = fmt.Sprintf("Argo CD sync status=%s (%s)", syncRes.SyncStatus, syncRes.OperationMessage)
	} else if postSAR != nil && postSAR.Status == "failed" {
		enf.Status = "failed"
		enf.ErrorMessage = fmt.Sprintf("Post-enforcement SubjectAccessReview verification failed (mismatches=%d)", postSAR.ModelMismatchCount)
	} else if appRep != nil && appRep.Status == "failed" {
		enf.Status = "failed"
		enf.ErrorMessage = fmt.Sprintf("Post-enforcement application verification detected failures (failed=%d, denied=%d)", appRep.FailedOperations, appRep.DeniedOperations)
	} else {
		enf.Status = "verified"
	}

	_ = svc.Store.UpdateEnforcement(ctx, enf, filesJSON)
	svc.Store.RecordAudit(ctx, val.ClusterID, val.TargetNamespace, req.RequestedBy, "enforce_rbac_"+enf.Status,
		"enforcement", enfID, enf.Status,
		fmt.Sprintf("RBAC enforcement %s for %s (git=%s, argo=%s)", enf.Status, val.PrincipalID, shortSHA(enf.GitCommitSHA), enf.ArgoCDSyncStatus),
		map[string]any{"approval_id": app.ApprovalID, "post_authz_run_id": enf.PostAuthzRunID})

	return &enf, postSAR, appRep, nil
}

func (svc *Service) failEnforcement(ctx context.Context, enf *EnforcementRecord, msg string) (*EnforcementRecord, *SARBatchReport, *AppVerificationReport, error) {
	now := time.Now().UTC()
	enf.Status = "failed"
	enf.ErrorMessage = msg
	enf.CompletedAt = &now
	_ = svc.Store.UpdateEnforcement(ctx, *enf, enf.BundleFilesJSON)
	svc.Store.RecordAudit(ctx, enf.ClusterID, enf.Namespace, enf.RequestedBy, "enforce_rbac_failed",
		"enforcement", enf.EnforcementID, "failed", msg, nil)
	return enf, nil, nil, errors.New(msg)
}

// RollbackRBAC performs a safe, non-destructive Git revert commit restoring exact prior RBAC manifests
// (or deleting created manifests), triggers Argo CD sync with controlled prune, and verifies recovery.
func (svc *Service) RollbackRBAC(ctx context.Context, req RollbackRBACRequest) (*RollbackRecord, *SARBatchReport, *AppVerificationReport, error) {
	if req.RequestedBy == "" || req.Reason == "" {
		return nil, nil, nil, errors.New("requested_by and reason are required for rollback")
	}
	enf, err := svc.Store.GetEnforcement(ctx, req.EnforcementID)
	if err != nil {
		return nil, nil, nil, err
	}
	var fileChanges []gitops.RBACFileChangeRecord
	if err := json.Unmarshal(enf.BundleFilesJSON, &fileChanges); err != nil || len(fileChanges) == 0 {
		return nil, nil, nil, errors.New("no recorded GitOps RBAC file changes found for this enforcement")
	}

	rbID := newID("rrb")
	now := time.Now().UTC()
	rec := RollbackRecord{
		RollbackID:     rbID,
		EnforcementID:  enf.EnforcementID,
		SecurityDomain: "rbac",
		ClusterID:      enf.ClusterID,
		Namespace:      enf.Namespace,
		PrincipalID:    enf.PrincipalID,
		Reason:         req.Reason,
		RequestedBy:    req.RequestedBy,
		Status:         "running",
		StartedAt:      now,
	}
	_ = svc.Store.SaveRollback(ctx, rec)

	rbRes, err := svc.Repo.RollbackRBACBundle(ctx, gitops.RBACBundleRollbackRequest{
		ClusterID:     enf.ClusterID,
		Namespace:     enf.Namespace,
		PrincipalID:   enf.PrincipalID,
		EnforcementID: enf.EnforcementID,
		RollbackID:    rbID,
		Reason:        req.Reason,
		RequestedBy:   req.RequestedBy,
		FileChanges:   fileChanges,
	})
	if err != nil {
		done := time.Now().UTC()
		rec.CompletedAt = &done
		rec.ErrorMessage = err.Error()
		if errors.Is(err, gitops.ErrConcurrentGitModification) {
			rec.Status = "halted_conflict"
		} else {
			rec.Status = "failed"
		}
		_ = svc.Store.SaveRollback(ctx, rec)
		svc.Store.RecordAudit(ctx, enf.ClusterID, enf.Namespace, req.RequestedBy, "rollback_rbac_"+rec.Status,
			"rollback", rbID, rec.Status, err.Error(), nil)
		return &rec, nil, nil, err
	}

	rec.RevertGitCommitSHA = rbRes.CommitSHA
	rec.RestoredResources = marshalOrDefault(rbRes.RestoredFiles, "[]")

	syncRes, err := svc.ArgoSync.SyncRevision(ctx, rbRes.CommitSHA, true)
	if err != nil {
		done := time.Now().UTC()
		rec.Status = "failed"
		rec.ErrorMessage = fmt.Sprintf("Argo CD rollback sync failed: %v", err)
		rec.CompletedAt = &done
		_ = svc.Store.SaveRollback(ctx, rec)
		return &rec, nil, nil, err
	}
	rec.ArgoCDSyncStatus = syncRes.SyncStatus
	rec.ArgoCDHealthStatus = syncRes.HealthStatus

	verifyStart := time.Now().UTC()
	if !req.SkipAppWait && svc.AppVerifyWait > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(svc.AppVerifyWait):
		}
	}

	var recSAR *SARBatchReport
	var appRep *AppVerificationReport
	if svc.AppVerifier != nil {
		appRep = svc.AppVerifier.VerifyServiceAccountOperations(ctx, enf.ClusterID, enf.Namespace, enf.TargetName, verifyStart)
	}
	if svc.SAR != nil && len(req.ExpectedChecks) > 0 {
		recSAR = svc.SAR.ReviewBatch(ctx, newID("authz"), enf.ClusterID, enf.Namespace, enf.TargetName, "post_rollback", req.ExpectedChecks)
		_ = svc.Store.SaveAuthzRun(ctx, recSAR, appRep, &enf.EnforcementID, &rbID)
		rec.RecoveryAuthzRunID = recSAR.AuthzRunID
	}

	done := time.Now().UTC()
	rec.CompletedAt = &done
	if syncRes.SyncStatus == "Synced" && (recSAR == nil || recSAR.Status != "failed") {
		rec.Status = "completed"
		enf.Status = "rolled_back"
		_ = svc.Store.UpdateEnforcement(ctx, *enf, nil)
	} else {
		rec.Status = "failed"
		rec.ErrorMessage = "Post-rollback verification did not confirm full recovery"
	}
	_ = svc.Store.SaveRollback(ctx, rec)
	svc.Store.RecordAudit(ctx, enf.ClusterID, enf.Namespace, req.RequestedBy, "rollback_rbac_"+rec.Status,
		"rollback", rbID, rec.Status,
		fmt.Sprintf("RBAC rollback %s for %s (revert_git=%s)", rec.Status, enf.PrincipalID, shortSHA(rec.RevertGitCommitSHA)),
		map[string]any{"enforcement_id": enf.EnforcementID, "reason": req.Reason})

	return &rec, recSAR, appRep, nil
}

func (svc *Service) isNamespaceAllowed(ns string) bool {
	for _, a := range svc.AllowedNamespaces {
		if strings.TrimSpace(a) == ns {
			return true
		}
	}
	return false
}

func buildGitOpsFilesFromValidation(rep *rbac.RBACValidationReport, extraDeletes []rbac.RBACChangeAction) ([]gitops.RBACManifestFile, error) {
	files := make([]gitops.RBACManifestFile, 0, len(rep.ParsedManifestsJSON)+len(extraDeletes))
	for i, rawJSON := range rep.ParsedManifestsJSON {
		if i >= len(rep.ParsedChanges) {
			break
		}
		ch := rep.ParsedChanges[i]
		yamlBytes, err := sigsyaml.JSONToYAML(rawJSON)
		if err != nil {
			return nil, fmt.Errorf("convert %s/%s to YAML: %w", ch.Kind, ch.Name, err)
		}
		files = append(files, gitops.RBACManifestFile{
			Operation:   ch.Operation,
			Kind:        ch.Kind,
			Namespace:   ch.Namespace,
			Name:        ch.Name,
			YAMLContent: string(yamlBytes),
		})
	}
	for _, del := range extraDeletes {
		if del.Operation == "delete" && (del.Kind == "Role" || del.Kind == "RoleBinding") {
			files = append(files, gitops.RBACManifestFile{
				Operation: "delete",
				Kind:      del.Kind,
				Namespace: del.Namespace,
				Name:      del.Name,
			})
		}
	}
	return files, nil
}

func repoURLSafe(r *gitops.RepoClient) string {
	if r == nil {
		return ""
	}
	return r.RepoURL
}

func argoAppSafe(a *gitops.ArgoCDSynchronizer) string {
	if a == nil {
		return ""
	}
	return a.ApplicationName
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
