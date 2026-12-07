# Controlled RBAC Test Application Reference

The controlled RBAC test application lives in [`applications/rbac-test/`](../../../applications/rbac-test/) and deploys into the isolated namespace `argus-rbac-test` via `./scripts/deploy-rbac-test.sh`.

- Uses the official Kubernetes Go client (`k8s.io/client-go v0.35.10`) in a non-root distroless container (`kube-hardening/rbac-test-worker:v0.1.0`).
- Strictly isolated to `argus-rbac-test` (zero `Secret` access, zero `ClusterRoleBinding`, zero destructive mutations outside disposable `ConfigMap/argus-test-target`).
- Drift Scenarios G & H are triggered and reset reproducibly via `./scripts/run-rbac-scenarios.sh`.
