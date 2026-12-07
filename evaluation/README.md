# Argus Evaluation Workspace

This directory organizes reproducible benchmark scenarios, independently documented ground-truth matrices, sanitized fixtures, and preliminary evaluation results across both Argus security domains:

- `evaluation/network/` — NetworkPolicy / CiliumNetworkPolicy evaluation assets (Online Boutique & Phase 6/8 benchmarks).
- `evaluation/rbac/` — Phase 7B RBAC evaluation assets for the controlled `argus-rbac-test` application (Scenarios A–H) and Phase 8 comparative research benchmarks.

## Research Methodology Distinction

| Layer | Grounding |
| --- | --- |
| **KubeGuard Reproduced Methodology (`arXiv:2509.04191`)** | Metadata-level Kubernetes API audit logs, Aggregated Audit Logs (AALs) with raw-vs-aggregated size/token reduction, Role Creation & Role Refinement prompt chains, permission precision/recall/F1 metrics. |
| **Argus Phase 7B Extensions** | Bounded read-only tool-calling agent (11 RBAC tools), shared-ServiceAccount ambiguity preservation, shared-Role & overlapping-RoleBinding provenance, deterministic runtime + configuration RBAC drift detection, interactive Cytoscape Identity Graph. |
| **Deferred to Phase 7C / Phase 8** | Authoritative SubjectAccessReview / effective cluster RBAC simulation, human-approved RBAC GitOps sync/rollback (Phase 7C); large-scale multi-model / multi-application comparative research benchmarking (Phase 8). |
