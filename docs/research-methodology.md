# Argus Research Methodology (Phase 8)

## 1. Research Foundation & Attribution

Argus draws primary inspiration from **KubeGuard: LLM-Assisted Kubernetes Hardening via Configuration Files and Runtime Logs Analysis** (<https://arxiv.org/abs/2509.04191>), which demonstrated Aggregated Network Logs (ANL), Aggregated Audit Logs (AAL), and fixed LLM prompt chaining for NetworkPolicy and RBAC Creation/Refinement.

We explicitly distinguish:
- **Original KubeGuard Methodology**: ANL/AAL log compression, fixed multi-step prompt chains for NetworkPolicy/RBAC creation and refinement, and precision/recall/F1 evaluation on Online Boutique.
- **KubeGuard-Inspired Adapted Baseline (`M2_kubeguard_chain`)**: Because original KubeGuard prompt templates, exact telemetry representations, and cluster environments are not replicated verbatim, `M2` is evaluated honestly as a *KubeGuard-inspired fixed 2-step prompt chain* receiving predetermined target workload configuration + aggregated runtime logs (`ANL`/`AAL`) with zero dynamic tool calls.
- **Argus Contributions (`M3_argus_agent` + Continuous Governance)**: Bounded read-only tool-calling agent (19 Network + 11 RBAC read-only Argus REST API tools), explicit abstention on insufficient evidence, dual-domain Network + RBAC deterministic effective-permission validation, shared-Role & overlapping-binding safety analysis, live `SubjectAccessReview` + pod-log verification, operator-authenticated GitOps enforcement & conflict-checked rollback, and cloud vs. local OpenAI-compatible provider evaluation.

## 2. Research Questions & Pre-Registered Hypotheses

Hypotheses were frozen prior to running the Phase 8C pilot and Phase 8D benchmark and are never altered post-hoc to match outcomes:

| RQ | Question | Pre-Registered Hypothesis |
| --- | --- | --- |
| **RQ1 — Policy Correctness** | How accurately can different approaches generate and refine least-privilege NetworkPolicies and RBAC configurations? | **H1**: All three approaches achieve high accuracy (F1 $\ge 0.90$) when runtime observations are complete and clean, while LLM approaches (`M2`, `M3`) outperform deterministic synthesis (`M1`) on refinement and security-context tasks requiring configuration correlation. |
| **RQ2 — Agentic Investigation** | Does tool-assisted LLM investigation (`M3`) improve policy recommendations compared with deterministic generation (`M1`) and fixed prompt chains (`M2`)? | **H2**: `M3` improves valid recommendation rate and F1 over `M2` on multi-service NetworkPolicy tasks (where peer labels and Service `targetPort` mappings require dynamic lookups) and over `M1` on scenarios with incomplete or noisy observations, at higher token and latency cost. |
| **RQ3 — Incomplete Runtime Observations** | How do different approaches behave when legitimate permissions are absent from the learning window? | **H3**: Deterministic runtime-only generation (`M1`) suffers severe recall drops (`rare_preservation = 0.0`) on unobserved dependencies (`N3`, `R4`), whereas configuration-aware tool-calling (`M3`) recovers unobserved dependencies documented in Deployment manifests (`rare_preservation > 0.5`). |
| **RQ4 — Cloud vs. Local Models** | Can self-hosted local LLMs achieve competitive security policy generation accuracy at acceptable computational cost? | **H4**: Quantized 7B–8B local models (`Q4_K_M`) require $\ge 6.2\text{–}6.5\text{ GiB}$ VRAM (exceeding 4 GiB laptop GPUs running Kubernetes) and achieve lower native tool-calling reliability than frontier cloud reasoning models, making them viable primarily for fixed prompt-chain workflows (`M2`) on dedicated $\ge 8\text{ GiB}$ GPU hosts. |
| **RQ5 — Operational Security** | Can generated recommendations reduce excessive permissions while preserving application functionality when validated and enforced in an isolated Kubernetes environment? | **H5**: Combining LLM recommendations with Argus's 4-stage deterministic validator, live `SubjectAccessReview`, and GitOps rollback reduces excessive permissions while detecting and recovering from missing required permissions (FN) without degrading live workloads. |
| **RQ6 — Efficiency** | What are the latency, token consumption, monetary cost, tool-call overhead, and hardware requirements of each approach? | **H6**: `M1` executes in $<10\text{ ms}$ at \$0 API cost; `M2` uses moderate tokens/latency (2 fixed LLM calls); `M3` incurs the highest latency and token spend due to iterative tool calls, creating an explicit accuracy-vs-efficiency trade-off. |

## 3. Experimental Approaches

1. **`M1_deterministic`** ([m1_deterministic.py](file:///home/ziad/projects/kube-hardening/evaluation/approaches/m1_deterministic.py)): Strong deterministic runtime-only generator for NetworkPolicy (FORWARDED ANL edges, `k8s-app: kube-dns` mapping, `/32` IP blocks, refinement replacement) and RBAC (ALLOWED AAL ops only, strict exclusion of denied probes, `resourceNames` scoping on single-object verbs).
   - *External Baseline Note (`audit2rbac`)*: `github.com/liggitt/audit2rbac` ingests raw full-body JSON Kubernetes audit streams and emits broad Roles/ClusterRoles without `resourceNames` narrowing or Role refinement removal. To ensure a strictly fair comparison on identical frozen Metadata-level AAL snapshots, `M1` operates directly on Argus's frozen AAL inputs.
2. **`M2_kubeguard_chain`** ([m2_prompt_chain.py](file:///home/ziad/projects/kube-hardening/evaluation/approaches/m2_prompt_chain.py)): Fixed 2-step KubeGuard-inspired prompt chain (Step 1: Evidence & Security Analysis → Step 2: Structured Policy Synthesis) using predetermined target workload config + ANL/AAL, with zero dynamic tool calls. Also supports `M2_matched_evidence` (supplying the exact evidence retrieved by `M3` to separate evidence availability from agent orchestration).
3. **`M3_argus_agent`** ([m3_agent.py](file:///home/ziad/projects/kube-hardening/evaluation/approaches/m3_agent.py)): Production LangGraph agent (`hardening-engine/app/agents/graph.py`) running against `SnapshotArgusClient`, plus controlled ablation variants `A1_logs_only`, `A5_no_history_tools`, and `A6_no_raw_events`.

## 4. Independent Ground Truth & Semantic Evaluation

- **Ground-Truth Isolation**: Independent permission universes ([network_ground_truth.json](file:///home/ziad/projects/kube-hardening/evaluation/ground-truth/network_ground_truth.json), [rbac_ground_truth.json](file:///home/ziad/projects/kube-hardening/evaluation/ground-truth/rbac_ground_truth.json)) are authored from application manifests/source code (`Online Boutique v0.10.7`, `argus-rbac-test v0.1.0`), frozen prior to execution, and strictly inaccessible to `SnapshotArgusClient` and all generators.
- **Semantic Permission Evaluation** ([scorer.py](file:///home/ziad/projects/kube-hardening/evaluation/metrics/scorer.py)): Policies are evaluated semantically over the frozen permission universe (accounting for Kubernetes additive NetworkPolicy union, CIDR containment, RBAC wildcards, `resourceNames`, and subresources), NOT textual YAML similarity:
  - $\text{Precision} = \frac{TP}{TP + FP}$, $\text{Recall} = \text{Required Preservation} = \frac{TP}{TP + FN}$, $F_1 = \frac{2 \cdot P \cdot R}{P + R}$
  - $\text{Unnecessary Permission Blocking Rate} = \frac{TN}{TN + FP}$
  - $\text{Excessive Permission Reduction} = \frac{\text{Excessive}_{\text{before}} - \text{Excessive}_{\text{after}}}{\text{Excessive}_{\text{before}}}$
  - Undefined zero-denominator ratios serialize as `null` (JSON) / `N/A` (CSV). Abstentions (`insufficient_evidence`, `no_changes_recommended`) and failed runs are reported separately and NEVER counted as successful restrictions.

## 5. Statistical Analysis Protocol

[stats.py](file:///home/ziad/projects/kube-hardening/evaluation/analysis/stats.py) reports micro- and macro-averaged metrics, mean, median, standard deviation, 95% confidence intervals (where $n \ge 2$), paired differences (`M3 - M1`, `M3 - M2`, `M2 - M1`), and Cohen's $d$ effect sizes on identical frozen snapshots. Formal statistical significance is withheld when pilot sample sizes ($n < 10$) are insufficient.
