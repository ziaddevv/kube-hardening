# Read-Only REST API Deployment (`kube-hardening` Namespace)

Declarative Kubernetes manifests for running the Phase 4 read-only REST API inside `kind-security-lab`.

## Security Boundaries

- **Read-only PostgreSQL role**: Connects via `Secret/postgres-api-credentials` (`kube_hardening_ro`, strictly `SELECT`-only — zero write permissions, zero DDL privileges).
- **No Kubernetes API access**: `automountServiceAccountToken: false`; the API never contacts the Kubernetes API server or runs informers.
- **Hardened container**: Non-root `distroless/static-debian12:nonroot` (`65532:65532`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `RuntimeDefault` seccomp.
- **Internal exposure only**: `ClusterIP` Service (`api.kube-hardening.svc.cluster.local:8081`) accessed locally via `kubectl port-forward`. Do **not** expose an unauthenticated API containing Kubernetes configurations to public networks; authentication and RBAC authorization must be added before shared or production deployment.
- **PostgreSQL NetworkPolicy**: `NetworkPolicy/postgres-allow-kube-hardening` already permits TCP `5432` from pods within `kube-hardening` (the `collector` and `api` pods) while blocking all other namespaces.

## Build, Load, and Deploy in `kind`

```bash
make api-docker
make api-deploy
make port-forward-api
```

Then test locally on <http://localhost:8081>:

```bash
curl -s http://localhost:8081/healthz
curl -s "http://localhost:8081/api/v1/status?cluster_id=security-lab" | jq .
```
