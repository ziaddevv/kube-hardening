package gitops

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initTempBareRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bare := filepath.Join(dir, "argus-policies.git")
	work := filepath.Join(dir, "init-work")

	run := func(cwd string, args ...string) {
		cmd := exec.Command("git", args...)
		if cwd != "" {
			cmd.Dir = cwd
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	run("", "init", "--bare", "--initial-branch=main", bare)
	run("", "clone", bare, work)
	run(work, "config", "user.name", "Test")
	run(work, "config", "user.email", "test@local")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(work, "add", ".")
	run(work, "commit", "-m", "init")
	run(work, "branch", "-M", "main")
	run(work, "push", "-u", "origin", "main")
	return bare
}

func TestRepoClient_CommitAndSafeRollbackWithConflictDetection(t *testing.T) {
	bare := initTempBareRepo(t)
	client := NewRepoClient(bare, "main", "")
	ctx := context.Background()

	policyYAML := `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-allow-web
  namespace: argus-policy-test
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: web
`

	// 1. Commit approved policy
	commitRes, err := client.CommitApprovedPolicy(ctx, PolicyCommitRequest{
		ClusterID:          "security-lab",
		Namespace:          "argus-policy-test",
		PolicyKind:         "NetworkPolicy",
		PolicyName:         "api-allow-web",
		WorkloadName:       "api",
		RecommendationID:   "rec_001",
		ValidationID:       "val_001",
		ApprovalID:         "app_001",
		ApprovedBy:         "operator",
		ManifestHash:       "abc123",
		ProposedPolicyYAML: policyYAML,
	})
	if err != nil {
		t.Fatalf("CommitApprovedPolicy failed: %v", err)
	}
	if len(commitRes.CommitSHA) < 40 || commitRes.Operation != "create" {
		t.Fatalf("unexpected commit result: %+v", commitRes)
	}
	if !strings.Contains(commitRes.CommittedYAML, "argus.security/recommendation-id: rec_001") {
		t.Fatalf("expected governance annotations stamped in committed YAML")
	}

	// 2. Concurrent modification detection: wrong ExpectedCurrentHash must halt rollback!
	_, err = client.CommitRollback(ctx, RollbackCommitRequest{
		FilePath:            commitRes.FilePath,
		PolicyName:          "api-allow-web",
		Namespace:           "argus-policy-test",
		EnforcementID:       "enf_001",
		RollbackID:          "rb_001",
		Reason:              "test conflict",
		RequestedBy:         "operator",
		ExpectedCurrentHash: "mismatched-hash",
		PreviousPolicyYAML:  "",
	})
	if !errors.Is(err, ErrConcurrentModification) {
		t.Fatalf("expected ErrConcurrentModification, got: %v", err)
	}

	// 3. Valid non-destructive rollback commit removes newly created policy file
	rbRes, err := client.CommitRollback(ctx, RollbackCommitRequest{
		FilePath:            commitRes.FilePath,
		PolicyName:          "api-allow-web",
		Namespace:           "argus-policy-test",
		EnforcementID:       "enf_001",
		RollbackID:          "rb_002",
		Reason:              "connectivity regression",
		RequestedBy:         "operator",
		ExpectedCurrentHash: commitRes.CommittedYAMLHash,
		PreviousPolicyYAML:  "",
	})
	if err != nil {
		t.Fatalf("CommitRollback failed: %v", err)
	}
	if rbRes.CommitSHA == commitRes.CommitSHA || len(rbRes.CommitSHA) < 40 {
		t.Fatalf("expected new non-destructive rollback commit SHA, got %s", rbRes.CommitSHA)
	}
}
