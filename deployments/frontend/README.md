# In-Cluster Frontend Dashboard Deployment (`kube-hardening` Namespace)

Deploys the Phase 5 React + TypeScript + Cytoscape.js security dashboard inside `kube-hardening` as a non-root unprivileged Nginx container (`kube-hardening/frontend:v0.1.0`, UID `101`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`).

## Same-Origin API Proxy & Security Boundaries

- Static SPA routes (`/`, `/graph`, `/workloads`, `/flows`, `/policies`, `/health`) are served directly by Nginx with SPA fallback to `/index.html`.
- `/api/*`, `/healthz`, and `/readyz` are reverse-proxied same-origin to the internal read-only REST API (`http://api.kube-hardening.svc.cluster.local:8081`).
- **Neither PostgreSQL nor Hubble Relay is exposed to the browser.**
- Exposed strictly as an internal `ClusterIP` Service (`service/frontend:3000`) — no `LoadBalancer` or public `Ingress`. Because user authentication is deferred to future phases, access is restricted to local `kubectl port-forward`.

## Build, Load, Deploy & Access

```bash
# 1. Build multi-stage Docker image and load into kind nodes
make frontend-docker

# 2. Deploy into kube-hardening namespace
make frontend-deploy

# 3. Port-forward locally to http://localhost:3000
make port-forward-frontend
```

To remove the deployment:

```bash
make frontend-undeploy
```
