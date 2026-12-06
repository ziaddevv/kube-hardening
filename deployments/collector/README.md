# Collector Kubernetes Deployment (`kube-hardening` Namespace)

Declarative manifests for running the Phase 2 Go collector inside the `security-lab` Kubernetes cluster using least-privilege read-only RBAC and Hubble Relay's in-cluster Service (`hubble-relay.kube-system.svc.cluster.local:80`).

## Included Manifests

- `namespace.yaml` — creates the `kube-hardening` namespace.
- `serviceaccount.yaml` — dedicated `collector` ServiceAccount.
- `rbac.yaml` — least-privilege read-only `ClusterRole` (`get`, `list`, `watch` on selected core, workload, networking, and Cilium CRD resources; no `secrets`, no `configmaps`, no mutating verbs, no `pods/exec`).
- `configmap.yaml` — non-sensitive collector configuration (`EXECUTION_MODE=in-cluster`, `HUBBLE_ADDRESS=hubble-relay.kube-system.svc.cluster.local:80`, bounded `OUTPUT_MAX_FILE_BYTES`).
- `deployment.yaml` — hardened non-root (`65532:65532`) Deployment with `readOnlyRootFilesystem: true`, dropped Linux capabilities, and bounded `emptyDir` volume (`64Mi`).

## Local `kind` Build, Load, and Deploy

Do not push the image to a remote registry during local development. Build and load directly into `security-lab`:

```bash
docker build -t kube-hardening/collector:v0.1.0 ./collector
# Preferred on kind >= v0.33 (falls back to ctr import on kind v0.32 with containerd config v4):
make collector-docker
kubectl --context kind-security-lab apply -f deployments/collector/namespace.yaml
kubectl --context kind-security-lab apply -f deployments/collector/
kubectl --context kind-security-lab -n kube-hardening rollout status deployment/collector
```

Inspect logs:

```bash
kubectl --context kind-security-lab -n kube-hardening logs -f deployment/collector
```

Remove the in-cluster collector when not needed:

```bash
kubectl --context kind-security-lab delete -f deployments/collector/ --ignore-not-found
```

## Future GitOps Integration with Argo CD

Argo CD (`argocd` namespace) is already operational from Phase 1. We intentionally do **not** create an Argo CD `Application` pointing to this local repository yet because no remote Git repository has been configured. Once the repository is hosted remotely and images are published to a container registry, add an Argo CD `Application` targeting `deployments/collector` with a pinned Git revision and immutable image digest.
