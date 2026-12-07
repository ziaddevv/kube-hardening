# Argus GitOps Policy Repository (`policy-configs/`)

This directory documents the canonical GitOps repository structure watched by Argo CD for human-approved Argus least-privilege network policies.

```text
policy-configs/
├── clusters/
│   └── security-lab/
│       └── namespaces/
│           └── argus-policy-test/
│               └── network-policies/
└── README.md
```

## Governance & Isolation Rules

1. **Approved Policies Only**: Pending Phase 6 AI recommendations live strictly in PostgreSQL (`argus_ai.recommendations`) and never enter the GitOps tree until validated (Stages A–D + NP-Guard effective connectivity diff) and explicitly approved by an operator.
2. **In-Cluster Private Git Server**: Because this local graduation project repository has no public Git remote, Phase 7 deploys a cluster-internal private Git Smart-HTTP repository (`service/argus-gitops.kube-hardening.svc.cluster.local:8085/argus-policies.git`) initialized with this exact directory structure.
3. **Restricted Argo CD Scope**: `AppProject/argus-policy-test` restricts Argo CD exclusively to `argus-policy-test`, `NetworkPolicy` / `CiliumNetworkPolicy` kinds, and manual revision-pinned synchronization.
4. **Non-Destructive Rollbacks**: Rollbacks always create a new Git commit restoring only the affected policy file(s); destructive `git reset` / force-push operations are never used.
