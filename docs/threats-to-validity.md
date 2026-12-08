# Threats to Validity & Limitations (Phase 8)

## 1. Internal Validity
- **Model Nondeterminism**: Cloud reasoning models (`gpt-6.2-sol`) are stochastic across invocations. The Phase 8C pilot uses 1 repetition per scenario to validate methodology within a bounded budget; multi-repetition variance ($\ge 3$ repetitions) is reserved for the authorized Phase 8D full benchmark.
- **Controlled Snapshot Modifications**: While base evidence is captured directly from live `kind-security-lab`, edge-case scenarios (`N3_incomplete_obs`, `N4_unauthorized_traffic`, `R3_wildcard_role`, `R4_rare_worker`) apply deterministic, auditable transformations to the frozen snapshot to guarantee controlled ground truth without contaminating live workloads.
- **Prompt Framing Effects**: `M2_kubeguard_chain` uses Argus's conservative safety system instructions (requiring verified peer labels and Service `targetPort` mappings). Without dynamic tools, `M2` may appropriately abstain (`insufficient_evidence`) where a less conservative prompt would guess labels. Including `M2_matched_evidence` in Phase 8D isolates evidence availability from agentic orchestration.

## 2. Construct Validity
- **Finite Permission Universe**: Semantic Precision, Recall, F1, and Excessive Permission Reduction are computed over finite, independently documented ground-truth universes rather than all theoretically possible Kubernetes API objects or CIDR ranges.
- **SAR vs. Full Application Behavior**: Passing Kubernetes `SubjectAccessReview` confirms RBAC authorization only — it does not prove admission webhook acceptance, PodSecurity compliance, or absence of application-level runtime errors. Argus mitigates this via read-only pod-log and audit-event verification (`AppVerifier`), which itself is bounded to the observation window.
- **L3/L4 Telemetry Without L7/DNS Proxies**: Hubble runs at L3/L4 in `security-lab` without injected DNS/L7 proxies; consequently, external egress evaluation uses IP/CIDR rules rather than FQDN-based `CiliumNetworkPolicy` `toFQDNs` rules.

## 3. External Validity
- **Application Diversity**: The pilot evaluates two application suites (`Google Online Boutique v0.10.7` and `argus-rbac-test v0.1.0`). Deploying Microsoft AKS Store Demo or additional third-party operators was deferred due to host memory constraints (`~2.3 GiB` free RAM on a 15 GiB laptop running a 3-node `kind` cluster).
- **Single Verified Cloud Model in Pilot**: Live `GET /v1/models` on the available temporary provider key returned 1 enabled model (`gpt-6.2-sol`). Cross-model cloud comparisons (e.g., GPT vs. Claude vs. Gemini) and live local 7B–8B comparisons require additional provider credentials and an external $\ge 8\text{ GiB}$ VRAM inference host.
- **Cloud Provider Stability & Pricing Drift**: Proprietary cloud models may change behavior, rate limits, HTTP 403/429 policies, or per-token pricing over time. All pricing assumptions are dated (`2026-12-08`) in [models.yaml](file:///home/ziad/projects/kube-hardening/evaluation/configs/models.yaml).

## 4. Conclusion Validity
- **Pilot Sample Size**: With $n = 6$ paired scenarios (3 Network + 3 RBAC) and 1 repetition per LLM approach in Phase 8C, formal statistical significance ($p$-values) is **not claimed**. Phase 8C reports exact counts, macro/micro accuracy, paired differences, and full failure/abstention rates transparently.
- **Aggregate Rollback Count Misinterpretation**: As verified in `argus_gov`, the 17 recorded Phase 7C rollbacks were intentional scenario cleanup and fault-injection verification rollbacks, not production failures. Operational failure rates are never derived from raw rollback counts.
