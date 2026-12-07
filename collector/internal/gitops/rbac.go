package gitops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RBACManifestFile describes a single Role or RoleBinding YAML file in a GitOps RBAC bundle.
type RBACManifestFile struct {
	Operation   string `json:"operation"` // create | update | delete
	Kind        string `json:"kind"`      // Role | RoleBinding
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	YAMLContent string `json:"yaml_content,omitempty"`
}

// RBACFileChangeRecord records exact before/after file state for safe, conflict-checked rollback.
type RBACFileChangeRecord struct {
	FilePath         string `json:"file_path"`
	Kind             string `json:"kind"`
	Name             string `json:"name"`
	Operation        string `json:"operation"` // create | update | delete
	PreviousYAML     string `json:"previous_yaml,omitempty"`
	PreviousYAMLHash string `json:"previous_yaml_hash,omitempty"`
	CommittedYAML    string `json:"committed_yaml,omitempty"`
	CommittedHash    string `json:"committed_hash,omitempty"`
}

// RBACBundleCommitRequest holds all approved inputs for committing a namespaced RBAC bundle to Git.
type RBACBundleCommitRequest struct {
	ClusterID        string
	Namespace        string
	PrincipalID      string
	RecommendationID string
	ValidationID     string
	ApprovalID       string
	ApprovedBy       string
	BundleHash       string
	Files            []RBACManifestFile
}

// RBACBundleCommitResult captures the resulting Git revision and per-file change snapshots.
type RBACBundleCommitResult struct {
	PreviousCommitSHA string                 `json:"previous_commit_sha"`
	CommitSHA         string                 `json:"commit_sha"`
	CommitMessage     string                 `json:"commit_message"`
	FileChanges       []RBACFileChangeRecord `json:"file_changes"`
}

// RBACBundleRollbackRequest captures the exact file records needed for non-destructive RBAC rollback.
type RBACBundleRollbackRequest struct {
	ClusterID     string
	Namespace     string
	PrincipalID   string
	EnforcementID string
	RollbackID    string
	Reason        string
	RequestedBy   string
	FileChanges   []RBACFileChangeRecord
}

// RBACBundleRollbackResult records the new Git revert commit.
type RBACBundleRollbackResult struct {
	CommitSHA     string   `json:"commit_sha"`
	CommitMessage string   `json:"commit_message"`
	RestoredFiles []string `json:"restored_files"`
}

// BuildRBACRelativePath returns a traversal-safe path inside the Argo CD RBAC watched directory.
func BuildRBACRelativePath(clusterID, namespace, kind, name string) (string, error) {
	if !safeSegmentRe.MatchString(clusterID) || !safeSegmentRe.MatchString(namespace) || !safeSegmentRe.MatchString(name) {
		return "", fmt.Errorf("unsafe GitOps RBAC path segment (cluster=%q ns=%q name=%q)", clusterID, namespace, name)
	}
	var subdir string
	switch kind {
	case "Role":
		subdir = "roles"
	case "RoleBinding":
		subdir = "rolebindings"
	default:
		return "", fmt.Errorf("unsupported RBAC kind %q for GitOps enforcement (only Role and RoleBinding allowed)", kind)
	}
	return filepath.ToSlash(filepath.Join("clusters", clusterID, "namespaces", namespace, "rbac", subdir, name+".yaml")), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ErrConcurrentGitModification aliases ErrConcurrentModification for RBAC rollback conflict checks.
var ErrConcurrentGitModification = ErrConcurrentModification

func (r *RepoClient) cloneAndConfig(ctx context.Context, tmpDir string) error {
	remoteURL := r.authRepoURL()
	if _, err := r.runGit(ctx, "", "clone", "--branch", r.Branch, "--single-branch", remoteURL, tmpDir); err != nil {
		return fmt.Errorf("git clone gitops repo: %w", err)
	}
	_, _ = r.runGit(ctx, tmpDir, "config", "user.name", r.AuthorName)
	_, _ = r.runGit(ctx, tmpDir, "config", "user.email", r.AuthorMail)
	return nil
}

// CommitRBACBundle clones the GitOps repo, applies all approved Role/RoleBinding files into the
// allowlisted namespace's rbac/ directory, commits with full governance traceability, and pushes.
func (r *RepoClient) CommitRBACBundle(ctx context.Context, req RBACBundleCommitRequest) (*RBACBundleCommitResult, error) {
	if len(req.Files) == 0 {
		return nil, errors.New("RBAC bundle contains no files to commit")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	tmpDir, err := os.MkdirTemp("", "argus-gitops-rbac-*")
	if err != nil {
		return nil, fmt.Errorf("create temp git dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := r.cloneAndConfig(ctx, tmpDir); err != nil {
		return nil, err
	}
	prevSHAOut, err := r.runGit(ctx, tmpDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("read HEAD sha: %w", err)
	}
	prevSHA := strings.TrimSpace(prevSHAOut)

	changes := make([]RBACFileChangeRecord, 0, len(req.Files))
	changedAny := false

	for _, f := range req.Files {
		relPath, err := BuildRBACRelativePath(req.ClusterID, f.Namespace, f.Kind, f.Name)
		if err != nil {
			return nil, err
		}
		absPath := filepath.Join(tmpDir, filepath.FromSlash(relPath))

		var prevYAML, prevHash string
		if existingBytes, readErr := os.ReadFile(absPath); readErr == nil {
			prevYAML = string(existingBytes)
			prevHash = sha256Hex(prevYAML)
		}

		rec := RBACFileChangeRecord{
			FilePath:         relPath,
			Kind:             f.Kind,
			Name:             f.Name,
			Operation:        f.Operation,
			PreviousYAML:     prevYAML,
			PreviousYAMLHash: prevHash,
		}

		if f.Operation == "delete" {
			if prevYAML != "" {
				if _, err := r.runGit(ctx, tmpDir, "rm", "--", relPath); err != nil {
					return nil, fmt.Errorf("git rm %s: %w", relPath, err)
				}
				changedAny = true
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
				return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(absPath), err)
			}
			header := fmt.Sprintf("# Managed by Argus RBAC Governance (Phase 7C)\n# recommendation_id: %s\n# validation_id: %s\n# approval_id: %s\n# bundle_hash: %s\n",
				req.RecommendationID, req.ValidationID, req.ApprovalID, req.BundleHash)
			content := header + strings.TrimSpace(f.YAMLContent) + "\n"
			if err := os.WriteFile(absPath, []byte(content), 0o644); err != nil {
				return nil, fmt.Errorf("write %s: %w", relPath, err)
			}
			if _, err := r.runGit(ctx, tmpDir, "add", "--", relPath); err != nil {
				return nil, fmt.Errorf("git add %s: %w", relPath, err)
			}
			rec.CommittedYAML = content
			rec.CommittedHash = sha256Hex(content)
			if prevYAML != "" {
				rec.Operation = "update"
			} else {
				rec.Operation = "create"
			}
			if rec.CommittedHash != prevHash {
				changedAny = true
			}
		}
		changes = append(changes, rec)
	}

	commitMsg := fmt.Sprintf("argus(rbac): enforce %s in %s/%s\n\nRecommendation-ID: %s\nValidation-ID: %s\nApproval-ID: %s\nApproved-By: %s\nBundle-Hash: %s",
		req.PrincipalID, req.ClusterID, req.Namespace,
		req.RecommendationID, req.ValidationID, req.ApprovalID, req.ApprovedBy, req.BundleHash)

	commitSHA := prevSHA
	if changedAny {
		if _, err := r.runGit(ctx, tmpDir, "commit", "-m", commitMsg); err != nil {
			return nil, fmt.Errorf("git commit rbac bundle: %w", err)
		}
		shaOut, err := r.runGit(ctx, tmpDir, "rev-parse", "HEAD")
		if err != nil {
			return nil, fmt.Errorf("read new HEAD sha: %w", err)
		}
		commitSHA = strings.TrimSpace(shaOut)
		if _, err := r.runGit(ctx, tmpDir, "push", "origin", r.Branch); err != nil {
			return nil, fmt.Errorf("git push rbac bundle: %w", err)
		}
	}

	return &RBACBundleCommitResult{
		PreviousCommitSHA: prevSHA,
		CommitSHA:         commitSHA,
		CommitMessage:     commitMsg,
		FileChanges:       changes,
	}, nil
}

// RollbackRBACBundle verifies no external concurrent modifications occurred on any enforced RBAC file,
// then commits a non-destructive Git revert restoring exact previous contents or removing created files.
func (r *RepoClient) RollbackRBACBundle(ctx context.Context, req RBACBundleRollbackRequest) (*RBACBundleRollbackResult, error) {
	if len(req.FileChanges) == 0 {
		return nil, errors.New("no RBAC file changes recorded for rollback")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	tmpDir, err := os.MkdirTemp("", "argus-gitops-rbac-rb-*")
	if err != nil {
		return nil, fmt.Errorf("create temp rollback dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := r.cloneAndConfig(ctx, tmpDir); err != nil {
		return nil, err
	}

	// Conflict check pass: ensure no file was modified out-of-band since enforcement!
	for _, fc := range req.FileChanges {
		absPath := filepath.Join(tmpDir, filepath.FromSlash(fc.FilePath))
		curBytes, readErr := os.ReadFile(absPath)
		if fc.Operation == "delete" {
			if readErr == nil {
				return nil, fmt.Errorf("%w: file %s was recreated out-of-band after enforcement", ErrConcurrentGitModification, fc.FilePath)
			}
		} else {
			if readErr != nil {
				return nil, fmt.Errorf("%w: enforced file %s was removed out-of-band", ErrConcurrentGitModification, fc.FilePath)
			}
			curHash := sha256Hex(string(curBytes))
			if fc.CommittedHash != "" && curHash != fc.CommittedHash {
				return nil, fmt.Errorf("%w: file %s hash changed (%s != %s)", ErrConcurrentGitModification, fc.FilePath, curHash, fc.CommittedHash)
			}
		}
	}

	restored := make([]string, 0, len(req.FileChanges))
	for _, fc := range req.FileChanges {
		absPath := filepath.Join(tmpDir, filepath.FromSlash(fc.FilePath))
		if fc.PreviousYAML == "" {
			// File was newly created by enforcement -> git rm
			if _, err := r.runGit(ctx, tmpDir, "rm", "--", fc.FilePath); err != nil {
				return nil, fmt.Errorf("git rm %s during rollback: %w", fc.FilePath, err)
			}
			restored = append(restored, "removed:"+fc.FilePath)
		} else {
			if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
				return nil, fmt.Errorf("mkdir %s: %w", filepath.Dir(absPath), err)
			}
			if err := os.WriteFile(absPath, []byte(fc.PreviousYAML), 0o644); err != nil {
				return nil, fmt.Errorf("restore %s: %w", fc.FilePath, err)
			}
			if _, err := r.runGit(ctx, tmpDir, "add", "--", fc.FilePath); err != nil {
				return nil, fmt.Errorf("git add %s: %w", fc.FilePath, err)
			}
			restored = append(restored, "restored:"+fc.FilePath)
		}
	}

	commitMsg := fmt.Sprintf("argus(rbac-rollback): revert enforcement %s in %s\n\nRollback-ID: %s\nEnforcement-ID: %s\nRequested-By: %s\nReason: %s",
		req.EnforcementID, req.Namespace, req.RollbackID, req.EnforcementID, req.RequestedBy, req.Reason)

	if _, err := r.runGit(ctx, tmpDir, "commit", "-m", commitMsg); err != nil {
		return nil, fmt.Errorf("git commit rbac rollback: %w", err)
	}
	shaOut, err := r.runGit(ctx, tmpDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("read rollback HEAD sha: %w", err)
	}
	if _, err := r.runGit(ctx, tmpDir, "push", "origin", r.Branch); err != nil {
		return nil, fmt.Errorf("git push rbac rollback: %w", err)
	}

	return &RBACBundleRollbackResult{
		CommitSHA:     strings.TrimSpace(shaOut),
		CommitMessage: commitMsg,
		RestoredFiles: restored,
	}, nil
}
