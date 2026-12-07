package rbacgov

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kube-hardening/collector/internal/gitops"
	"github.com/kube-hardening/collector/internal/rbac"
)

func TestSARReviewerParsesDecisionsAndTreatsEvaluationErrorAsInconclusive(t *testing.T) {
	fakeClient := k8sfake.NewSimpleClientset()
	fakeClient.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		sar := action.(k8stesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview)
		out := sar.DeepCopy()
		switch sar.Spec.ResourceAttributes.Verb {
		case "get":
			out.Status = authzv1.SubjectAccessReviewStatus{Allowed: true, Reason: "RBAC: allowed by RoleBinding"}
		case "delete":
			out.Status = authzv1.SubjectAccessReviewStatus{Allowed: false, Denied: true, Reason: "RBAC: denied"}
		case "patch":
			out.Status = authzv1.SubjectAccessReviewStatus{Allowed: false, EvaluationError: "webhook timeout"}
		}
		return true, out, nil
	})

	rev := &SubjectAccessReviewer{Client: fakeClient}
	boolT, boolF := true, false
	rep := rev.ReviewBatch(context.Background(), "authz_test", "security-lab", "argus-rbac-test", "pod-observer", "post_enforcement", []SARCheckInput{
		{Query: rbac.PermissionQuery{Resource: "pods", Verb: "get", TargetNamespace: "argus-rbac-test"}, ModeledAllowed: &boolT, ExpectedAllowed: &boolT},
		{Query: rbac.PermissionQuery{Resource: "pods", Verb: "delete", TargetNamespace: "argus-rbac-test"}, ModeledAllowed: &boolF, ExpectedAllowed: &boolF},
		{Query: rbac.PermissionQuery{Resource: "pods", Verb: "patch", TargetNamespace: "argus-rbac-test"}, ModeledAllowed: &boolF, ExpectedAllowed: &boolF},
	})

	if rep.AllowedCount != 1 || rep.DeniedCount != 1 || rep.InconclusiveCount != 1 {
		t.Fatalf("expected 1 allowed, 1 denied, 1 inconclusive, got %+v", rep)
	}
	if rep.Results[0].Classification != "TP" || rep.Results[1].Classification != "TN" || rep.Results[2].Classification != "INCONCLUSIVE" {
		t.Fatalf("unexpected classifications: %+v", rep.Results)
	}
	if rep.Status != "inconclusive" {
		t.Fatalf("evaluation error must mark batch inconclusive, got %s", rep.Status)
	}
}

func TestOperatorAuthRejectsUnauthenticatedClients(t *testing.T) {
	srv := NewServer(&Service{ClusterID: "security-lab"}, "secret-op-token")

	// Missing token -> 401
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gov/rbac/enforce", bytes.NewBufferString(`{"approval_id":"x"}`))
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without operator token, got %d", rr.Code)
	}

	// Wrong token -> 401
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/gov/rbac/rollback", bytes.NewBufferString(`{"enforcement_id":"x"}`))
	req2.Header.Set("X-Argus-Operator-Token", "wrong-token")
	rr2 := httptest.NewRecorder()
	srv.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized with wrong token, got %d", rr2.Code)
	}
}

func TestGitOpsRBACBundleCommitRollbackAndConflictHalt(t *testing.T) {
	bareDir := t.TempDir()
	workDir := t.TempDir()

	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@local",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	run(bareDir, "init", "--bare", "-b", "main")
	run(workDir, "clone", bareDir, ".")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "README.md")
	run(workDir, "commit", "-m", "initial")
	run(workDir, "push", "origin", "main")

	rc := gitops.NewRepoClient(bareDir, "main", "")
	ctx := context.Background()

	// 1. Commit RBAC bundle (Role + RoleBinding)
	res, err := rc.CommitRBACBundle(ctx, gitops.RBACBundleCommitRequest{
		ClusterID:        "security-lab",
		Namespace:        "argus-rbac-test",
		PrincipalID:      "security-lab:argus-rbac-test:inventory-reader",
		RecommendationID: "rec_1",
		ValidationID:     "rval_1",
		ApprovalID:       "rapp_1",
		ApprovedBy:       "operator",
		BundleHash:       "sha256:abc",
		Files: []gitops.RBACManifestFile{
			{Operation: "create", Kind: "Role", Namespace: "argus-rbac-test", Name: "test-role", YAMLContent: "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"},
			{Operation: "create", Kind: "RoleBinding", Namespace: "argus-rbac-test", Name: "test-rb", YAMLContent: "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"},
		},
	})
	if err != nil {
		t.Fatalf("CommitRBACBundle failed: %v", err)
	}
	if len(res.FileChanges) != 2 || res.CommitSHA == res.PreviousCommitSHA {
		t.Fatalf("unexpected commit result: %+v", res)
	}

	// 2. Rollback cleanly removes both newly created files
	rbRes, err := rc.RollbackRBACBundle(ctx, gitops.RBACBundleRollbackRequest{
		ClusterID:     "security-lab",
		Namespace:     "argus-rbac-test",
		PrincipalID:   "security-lab:argus-rbac-test:inventory-reader",
		EnforcementID: "renf_1",
		RollbackID:    "rrb_1",
		Reason:        "test rollback",
		RequestedBy:   "operator",
		FileChanges:   res.FileChanges,
	})
	if err != nil {
		t.Fatalf("RollbackRBACBundle failed: %v", err)
	}
	if len(rbRes.RestoredFiles) != 2 {
		t.Fatalf("expected 2 restored files, got %v", rbRes.RestoredFiles)
	}

	// 3. Attempting rollback again after files are gone must halt with ErrConcurrentGitModification!
	_, err = rc.RollbackRBACBundle(ctx, gitops.RBACBundleRollbackRequest{
		ClusterID:     "security-lab",
		Namespace:     "argus-rbac-test",
		PrincipalID:   "security-lab:argus-rbac-test:inventory-reader",
		EnforcementID: "renf_1",
		RollbackID:    "rrb_2",
		Reason:        "conflict test",
		RequestedBy:   "operator",
		FileChanges:   res.FileChanges,
	})
	if !errors.Is(err, gitops.ErrConcurrentGitModification) {
		t.Fatalf("expected ErrConcurrentGitModification, got %v", err)
	}
}
