# Argus GitOps Enforcement & Rollback Guide (Phase 7C)

Argus never uses direct `kubectl apply` or unversioned imperative API writes to enforce approved security policies. All controlled enforcement and rollback mutations flow through the cluster-internal GitOps repository and restricted Argo CD Applications.

## 1. GitOps Repository Structure (`argus-gitops-0`)

Repository URL (cluster-internal): `http://argus-gitops.kube-hardening.svc.cluster.local:8085/argus-policies.git`

```text
clusters/
  security-lab/
    namespaces/
      argus-policy-test/
        network-policies/
          <policy-name>.yaml
      argus-rbac-test/
        rbac/
          .gitkeep
          roles/
            <role-name>.yaml
          rolebindings/
            <rolebinding-name>.yaml
```

Every RBAC file written by `collector/internal/gitops/rbac.go` includes governance traceability headers (`recommendation_id`, `validation_id`, `approval_id`, `bundle_hash`) and commit trailers (`Recommendation-ID`, `Validation-ID`, `Approval-ID`, `Approved-By`, `Bundle-Hash`).

## 2. Restricted Argo CD RBAC Application (`deployments/gitops/argocd-rbac-app.yaml`)

- **AppProject**: `argus-rbac-test`
  - `destinations`: `namespace: argus-rbac-test` on `https://kubernetes.default.svc` **only**.
  - `clusterResourceWhitelist: []` (zero cluster-scoped resources permitted).
  - `namespaceResourceWhitelist`: strictly `rbac.authorization.k8s.io/Role` and `rbac.authorization.k8s.io/RoleBinding`.
- **Application**: `argus-rbac-test-rbac`
  - Watches `clusters/security-lab/namespaces/argus-rbac-test/rbac` (`recurse: true`).
  - **Manual sync only**: `syncPolicy.automated` is intentionally omitted. `argus-governance` triggers revision-pinned manual syncs only after explicit human approval.
  - `prune` is enabled selectively only during explicit rollback of newly created manifests.

## 3. Non-Destructive Conflict-Checked Rollback

Rollback (`RepoClient.RollbackRBACBundle`) never rewrites Git history (`git push --force` is never used):

1. Clones `main` and verifies the SHA-256 hash of every enforced RBAC file matches `committed_hash` recorded during enforcement.
2. If any file was modified or removed out-of-band, returns `ErrConcurrentGitModification` (`HTTP 409`) and halts for operator intervention rather than blindly overwriting external changes.
3. Restores exact `previous_yaml` (for updated manifests) or runs `git rm` (for newly created manifests), creates a new `argus(rbac-rollback): ...` commit, pushes to `main`, triggers a revision-pinned Argo CD sync with `prune=true`, and runs post-rollback `SubjectAccessReview` + application verification.

## 4. Network Isolation

`NetworkPolicy/argus-gitops-allow-gov-and-argocd` in `kube-hardening` restricts ingress on port `8085` strictly to pods labeled `app.kubernetes.io/name: governance` in `kube-hardening` and pods in namespace `argocd`. Neither `hardening-engine` nor `frontend` can reach the GitOps server.
