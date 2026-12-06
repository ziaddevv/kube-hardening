# PostgreSQL Persistent Storage Deployment (`kube-hardening` Namespace)

Declarative single-instance PostgreSQL `17.4-alpine` deployment used by the Phase 3 collector, normalizer, workload identity resolver, communication aggregator, and security context engine.

## Security & Persistence Design

- **Pinned image**: `postgres:17.4-alpine` (non-root UID/GID `70`, dropped Linux capabilities, `RuntimeDefault` seccomp).
- **Persistent storage**: `StatefulSet` `volumeClaimTemplates` requesting `2Gi` from `kind`'s `standard` (`rancher.io/local-path`) `StorageClass`, storing data under `/var/lib/postgresql/data/pgdata`.
- **Dedicated non-superuser application user**: `01-init-app-user.sh` creates `kube_hardening_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION`) owning the `kube_hardening` database.
- **No committed credentials**: Kubernetes Secret `kube-hardening/postgres-credentials` is generated locally by `scripts/deploy-postgres.sh` if it does not already exist and is never committed to Git.
- **Restricted exposure**: Internal `ClusterIP` Service (`postgres.kube-hardening.svc.cluster.local:5432`) guarded by `NetworkPolicy/postgres-allow-kube-hardening` (allowing ingress on TCP `5432` only from pods in `kube-hardening`).

## Deployment

```bash
./scripts/deploy-postgres.sh
# or: make postgres-deploy
```

## Local Port-Forwarding

```bash
kubectl --context kind-security-lab -n kube-hardening port-forward svc/postgres 5432:5432
# or: make port-forward-postgres
```

Retrieve the local application DSN dynamically (never commit credentials):

```bash
make postgres-dsn
```
