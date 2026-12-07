package gitops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/yaml"
)

var (
	// ErrConcurrentModification is returned during rollback if the policy file in Git was modified
	// independently after enforcement, preventing unsafe blind overwrites.
	ErrConcurrentModification = errors.New("concurrent modification detected in gitops policy file; operator intervention required")
	safeSegmentRe             = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
)

// RepoClient manages approved policy commits against the configured GitOps repository.
type RepoClient struct {
	RepoURL    string
	Branch     string
	PushToken  string
	AuthorName string
	AuthorMail string
	Timeout    time.Duration
	mu         sync.Mutex
}

// PolicyCommitRequest contains all validated & approved inputs for a GitOps policy commit.
type PolicyCommitRequest struct {
	ClusterID          string
	Namespace          string
	PolicyKind         string
	PolicyName         string
	WorkloadName       string
	RecommendationID   string
	ValidationID       string
	ApprovalID         string
	ApprovedBy         string
	ManifestHash       string
	ProposedPolicyYAML string
}

// PolicyCommitResult captures the resulting Git revision and normalized committed manifest.
type PolicyCommitResult struct {
	FilePath          string `json:"file_path"`
	CommitSHA         string `json:"commit_sha"`
	CommitMessage     string `json:"commit_message"`
	CommittedYAML     string `json:"committed_yaml"`
	CommittedYAMLHash string `json:"committed_yaml_hash"`
	PreviousYAML      string `json:"previous_yaml"`
	PreviousYAMLHash  string `json:"previous_yaml_hash"`
	Operation         string `json:"operation"` // create | update
}

// RollbackCommitRequest captures the exact state needed for safe non-destructive rollback.
type RollbackCommitRequest struct {
	FilePath             string
	PolicyName           string
	Namespace            string
	EnforcementID        string
	RollbackID           string
	Reason               string
	RequestedBy          string
	ExpectedCurrentHash  string // hash of committed_yaml written during enforcement
	PreviousPolicyYAML   string // empty if policy was newly created (triggers git rm)
}

// RollbackCommitResult records the new non-destructive revert commit.
type RollbackCommitResult struct {
	CommitSHA     string `json:"commit_sha"`
	CommitMessage string `json:"commit_message"`
	RestoredYAML  string `json:"restored_yaml"`
}

func NewRepoClient(repoURL, branch, pushToken string) *RepoClient {
	if branch == "" {
		branch = "main"
	}
	return &RepoClient{
		RepoURL:    strings.TrimSpace(repoURL),
		Branch:     branch,
		PushToken:  strings.TrimSpace(pushToken),
		AuthorName: "Argus Governance",
		AuthorMail: "argus-governance@kube-hardening.local",
		Timeout:    30 * time.Second,
	}
}

// PolicyFilePath returns the deterministic, traversal-safe GitOps path for a policy.
func PolicyFilePath(clusterID, namespace, policyName string) (string, error) {
	for _, seg := range []string{clusterID, namespace, policyName} {
		if !safeSegmentRe.MatchString(seg) {
			return "", fmt.Errorf("invalid path segment %q", seg)
		}
	}
	return filepath.ToSlash(filepath.Join(
		"clusters", clusterID, "namespaces", namespace, "network-policies", policyName+".yaml",
	)), nil
}

// StampGovernanceMetadata injects auditable governance labels/annotations into the approved YAML
// without altering any spec rule.
func StampGovernanceMetadata(req PolicyCommitRequest) (string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(req.ProposedPolicyYAML), &doc); err != nil {
		return "", fmt.Errorf("parse approved policy YAML: %w", err)
	}
	meta, ok := doc["metadata"].(map[string]any)
	if !ok {
		meta = map[string]any{}
		doc["metadata"] = meta
	}
	lbls, ok := meta["labels"].(map[string]any)
	if !ok {
		lbls = map[string]any{}
		meta["labels"] = lbls
	}
	lbls["app.kubernetes.io/managed-by"] = "argus-gitops"
	lbls["argus.security/enforced"] = "true"

	annos, ok := meta["annotations"].(map[string]any)
	if !ok {
		annos = map[string]any{}
		meta["annotations"] = annos
	}
	annos["argus.security/recommendation-id"] = req.RecommendationID
	annos["argus.security/validation-id"] = req.ValidationID
	annos["argus.security/approval-id"] = req.ApprovalID
	annos["argus.security/approved-by"] = req.ApprovedBy
	annos["argus.security/approved-manifest-hash"] = req.ManifestHash
	annos["argus.security/committed-at"] = time.Now().UTC().Format(time.RFC3339)

	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal stamped policy YAML: %w", err)
	}
	return string(out), nil
}

func hashContent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (c *RepoClient) authRepoURL() string {
	if c.PushToken == "" {
		return c.RepoURL
	}
	u, err := url.Parse(c.RepoURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return c.RepoURL
	}
	u.User = url.UserPassword("argus-governance", c.PushToken)
	return u.String()
}

// CommitApprovedPolicy clones the GitOps repo, writes the approved manifest, commits with full audit metadata,
// pushes to origin, and returns the exact commit SHA.
func (c *RepoClient) CommitApprovedPolicy(ctx context.Context, req PolicyCommitRequest) (*PolicyCommitResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	relPath, err := PolicyFilePath(req.ClusterID, req.Namespace, req.PolicyName)
	if err != nil {
		return nil, err
	}
	stampedYAML, err := StampGovernanceMetadata(req)
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "argus-gitops-commit-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	remoteURL := c.authRepoURL()
	if _, err := c.runGit(ctx, "", "clone", "--branch", c.Branch, "--single-branch", remoteURL, tmpDir); err != nil {
		return nil, fmt.Errorf("git clone gitops repo: %w", err)
	}
	_, _ = c.runGit(ctx, tmpDir, "config", "user.name", c.AuthorName)
	_, _ = c.runGit(ctx, tmpDir, "config", "user.email", c.AuthorMail)

	absPath := filepath.Join(tmpDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return nil, err
	}

	var prevYAML, prevHash string
	op := "create"
	if existingBytes, err := os.ReadFile(absPath); err == nil {
		prevYAML = string(existingBytes)
		prevHash = hashContent(prevYAML)
		op = "update"
	}

	if err := os.WriteFile(absPath, []byte(stampedYAML), 0o644); err != nil {
		return nil, err
	}

	if _, err := c.runGit(ctx, tmpDir, "add", relPath); err != nil {
		return nil, fmt.Errorf("git add: %w", err)
	}

	targetDesc := req.WorkloadName
	if targetDesc == "" {
		targetDesc = req.PolicyName
	}
	commitMsg := fmt.Sprintf(
		"policy(%s): enforce %s for %s\n\nRecommendation-ID: %s\nValidation-ID: %s\nApproval-ID: %s\nApproved-By: %s\nCluster: %s\nApproved-Manifest-Hash: %s\n",
		req.Namespace, req.PolicyName, targetDesc,
		req.RecommendationID, req.ValidationID, req.ApprovalID, req.ApprovedBy, req.ClusterID, req.ManifestHash,
	)

	if _, err := c.runGit(ctx, tmpDir, "commit", "-m", commitMsg); err != nil {
		return nil, fmt.Errorf("git commit: %w", err)
	}
	shaOut, err := c.runGit(ctx, tmpDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	if _, err := c.runGit(ctx, tmpDir, "push", "origin", c.Branch); err != nil {
		return nil, fmt.Errorf("git push: %w", err)
	}

	return &PolicyCommitResult{
		FilePath:          relPath,
		CommitSHA:         strings.TrimSpace(shaOut),
		CommitMessage:     strings.SplitN(commitMsg, "\n", 2)[0],
		CommittedYAML:     stampedYAML,
		CommittedYAMLHash: hashContent(stampedYAML),
		PreviousYAML:      prevYAML,
		PreviousYAMLHash:  prevHash,
		Operation:         op,
	}, nil
}

// CommitRollback creates a NEW non-destructive revert/restore commit restoring ONLY the policy file
// changed by the enforcement run. If the file was modified independently since enforcement, returns ErrConcurrentModification.
func (c *RepoClient) CommitRollback(ctx context.Context, req RollbackCommitRequest) (*RollbackCommitResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if strings.Contains(req.FilePath, "..") || filepath.IsAbs(req.FilePath) {
		return nil, fmt.Errorf("unsafe rollback file path %q", req.FilePath)
	}

	tmpDir, err := os.MkdirTemp("", "argus-gitops-rollback-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	remoteURL := c.authRepoURL()
	if _, err := c.runGit(ctx, "", "clone", "--branch", c.Branch, "--single-branch", remoteURL, tmpDir); err != nil {
		return nil, fmt.Errorf("git clone for rollback: %w", err)
	}
	_, _ = c.runGit(ctx, tmpDir, "config", "user.name", c.AuthorName)
	_, _ = c.runGit(ctx, tmpDir, "config", "user.email", c.AuthorMail)

	absPath := filepath.Join(tmpDir, filepath.FromSlash(req.FilePath))
	currentBytes, readErr := os.ReadFile(absPath)
	if readErr != nil {
		return nil, fmt.Errorf("%w: file %s no longer exists in Git", ErrConcurrentModification, req.FilePath)
	}
	if req.ExpectedCurrentHash != "" && hashContent(string(currentBytes)) != req.ExpectedCurrentHash {
		return nil, fmt.Errorf("%w: file %s hash changed since enforcement", ErrConcurrentModification, req.FilePath)
	}

	if strings.TrimSpace(req.PreviousPolicyYAML) == "" {
		// Policy was newly created by enforcement -> remove ONLY this file
		if _, err := c.runGit(ctx, tmpDir, "rm", req.FilePath); err != nil {
			return nil, fmt.Errorf("git rm %s: %w", req.FilePath, err)
		}
	} else {
		// Restore exact previous policy manifest
		if err := os.WriteFile(absPath, []byte(req.PreviousPolicyYAML), 0o644); err != nil {
			return nil, err
		}
		if _, err := c.runGit(ctx, tmpDir, "add", req.FilePath); err != nil {
			return nil, fmt.Errorf("git add restored file: %w", err)
		}
	}

	commitMsg := fmt.Sprintf(
		"revert(policy/%s): rollback %s (%s)\n\nEnforcement-ID: %s\nRollback-ID: %s\nRequested-By: %s\nReason: %s\n",
		req.Namespace, req.PolicyName, req.EnforcementID,
		req.EnforcementID, req.RollbackID, req.RequestedBy, req.Reason,
	)
	if _, err := c.runGit(ctx, tmpDir, "commit", "-m", commitMsg); err != nil {
		return nil, fmt.Errorf("git commit rollback: %w", err)
	}
	shaOut, err := c.runGit(ctx, tmpDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	if _, err := c.runGit(ctx, tmpDir, "push", "origin", c.Branch); err != nil {
		return nil, fmt.Errorf("git push rollback: %w", err)
	}

	return &RollbackCommitResult{
		CommitSHA:     strings.TrimSpace(shaOut),
		CommitMessage: strings.SplitN(commitMsg, "\n", 2)[0],
		RestoredYAML:  req.PreviousPolicyYAML,
	}, nil
}

func (c *RepoClient) runGit(ctx context.Context, dir string, args ...string) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	// Never prompt interactively and never let proxy variables interfere with cluster-internal gitops server
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "NO_PROXY=*")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Sanitize push token from any error output
		msg := string(out)
		if c.PushToken != "" {
			msg = strings.ReplaceAll(msg, c.PushToken, "[REDACTED]")
		}
		return "", fmt.Errorf("git %s failed: %w (%s)", args[0], err, strings.TrimSpace(msg))
	}
	return string(out), nil
}
