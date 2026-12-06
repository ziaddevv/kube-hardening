# In-Cluster Argus Hardening Engine Deployment (`kube-hardening` Namespace)

Deploys the Phase 6 Python 3.12 + FastAPI + LangGraph AI Hardening Engine (`kube-hardening/hardening-engine:v0.1.0`) as a strictly least-privilege, advisory-only service inside `kube-hardening`:

- **Zero Kubernetes API access**: `automountServiceAccountToken: false` and zero RBAC bindings.
- **Isolated PostgreSQL access**: connects via `Secret/postgres-ai-credentials` (`kube_hardening_ai` owning `argus_ai`, with zero access to `public.*` collector tables).
- **Cluster data via Go REST API only**: consumes `http://api.kube-hardening.svc.cluster.local:8081`.
- **Optional LLM Secret**: mounts `Secret/argus-llm-credentials` (`optional: true`). The pod starts cleanly without an API key and reports `provider_configured: false` until credentials are supplied.
- **Internal exposure only**: `ClusterIP` on port `8082`, reverse-proxied same-origin by `service/frontend` at `/api/v1/ai/*`.

## Supplying the Cloud LLM API Key (Never Commit to Git)

```bash
kubectl --context kind-security-lab -n kube-hardening create secret generic argus-llm-credentials \
  --from-literal="OPENAI_API_KEY=${OPENAI_API_KEY}" \
  --dry-run=client -o yaml | kubectl --context kind-security-lab apply -f -

kubectl --context kind-security-lab -n kube-hardening rollout restart deployment/hardening-engine
```

## Build, Load & Deploy

```bash
make ai-docker
make ai-deploy
make port-forward-ai   # optional direct local access at http://localhost:8082
```
