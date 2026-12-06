# Google Online Boutique (Test Workload)

This directory documents the deployment of [Google Online Boutique (`microservices-demo`)](https://github.com/GoogleCloudPlatform/microservices-demo) into the `boutique` namespace of the `security-lab` kind cluster.

## Deployment Details

- **Upstream Repository**: `https://github.com/GoogleCloudPlatform/microservices-demo.git`
- **Pinned Revision**: `v0.10.7`
- **Chart Path**: `helm-chart`
- **Managed By**: Argo CD (`infrastructure/argocd/application.yaml`)
- **Target Namespace**: `boutique`

## Local Kind Adaptations

Only minimal configuration overrides are applied via Helm values in [application.yaml](../../infrastructure/argocd/application.yaml) without modifying upstream source code:

| Value | Setting | Reason |
| --- | --- | --- |
| `frontend.externalService` | `false` | Local `kind` has no cloud LoadBalancer controller; disabling `frontend-external` prevents a permanently `Pending` Service and keeps Argo CD status `Healthy`. Access uses `svc/frontend` via `kubectl port-forward`. |
| `frontend.platform` | `local` | Indicates a local development environment in the frontend UI. |
| `loadGenerator.create` | `true` | Keeps the built-in Locust load generator active to produce continuous microservice network traffic for Hubble. |
| `networkPolicies.create` | `false` | Leaves workloads unconstrained initially so our future hardening engine can discover actual runtime communication and recommend policies. |

## Expected Workloads (12 Deployments)

1. `adservice`
2. `cartservice`
3. `checkoutservice`
4. `currencyservice`
5. `emailservice`
6. `frontend`
7. `loadgenerator`
8. `paymentservice`
9. `productcatalogservice`
10. `recommendationservice`
11. `redis-cart`
12. `shippingservice`

## Local Access

```bash
kubectl --context kind-security-lab -n boutique port-forward svc/frontend 8080:80
```

Then open <http://localhost:8080>.
