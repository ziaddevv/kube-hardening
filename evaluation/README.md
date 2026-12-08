# Argus Evaluation Workspace (Phase 8 Multi-Model Comparative Framework)

This directory organizes the reproducible scientific evaluation suite for **Argus** across both **NetworkPolicy** and **RBAC** least-privilege hardening.

## Directory Layout

| Path | Purpose |
| --- | --- |
| `evaluation/snapshots/` | `capture_snapshots.py` (captures read-only cluster snapshots from Argus REST API), `replay_adapter.py` (`SnapshotArgusClient` with SHA-256 verification + Secret/cross-cluster blocking), and `frozen/` (12 frozen SHA-256 JSON snapshots: `snap_n1..n8`, `snap_r1..r7`). |
| `evaluation/ground-truth/` | Isolated ground-truth permission universes (`network_ground_truth.json`, `rbac_ground_truth.json`) derived strictly from application source & manifests — never visible to models or tools. |
| `evaluation/scenarios/catalog.yaml` | 12 structured evaluation scenarios (`N1, N2, N3, N4, N5, N8` and `R1, R2, R3, R4, R6, R7`) with pilot flags, task types, and default observation windows. |
| `evaluation/configs/` | Model registry (`models.yaml`), bounded pilot plan (`pilot_plan.yaml`), and proposed Phase 8D matrix (`full_benchmark_plan.yaml`). |
| `evaluation/approaches/` | Fair method implementations on identical frozen snapshots: `m1_deterministic.py`, `m2_prompt_chain.py` (KubeGuard-inspired 2-step chain), `m3_agent.py` (production LangGraph agent + ablations `A1_logs_only`, `A5_no_history_tools`, `A6_no_raw_events`). |
| `evaluation/metrics/scorer.py` | Semantic effective-permission evaluator (`TP/FP/FN/TN`, Precision, Recall, F1, Unnecessary Blocking Rate, Rare Preservation, Excessive Reduction, additive NetworkPolicy union, RBAC wildcards/`resourceNames`/subresources). |
| `evaluation/providers/` | Host hardware profiler (`hardware.py`) and 8-check model capability verification suite (`capability_check.py`). |
| `evaluation/runners/` | Budget-enforced, resumable benchmark runner (`benchmark_runner.py`) and S1–S5 security robustness suite (`security_robustness.py`). |
| `evaluation/analysis/` | Reproducible statistical aggregation (`stats.py`) and 300 DPI PNG + vector SVG figure generator (`figures.py`). |
| `evaluation/results/` | Measured JSONL/JSON/CSV outputs, hardware profile, capability reports, S1–S5 security results, live verification, and pilot statistical summaries. |
| `evaluation/figures/` | 7 publication-ready PNG + SVG figures (`fig1`–`fig7`) generated strictly from measured pilot JSON. |
| `evaluation/tests/` | Automated Pytest verification suite (`test_phase8_eval.py`). |

## Quick Commands

```bash
make eval-check           # Run automated Phase 8 unit & security tests (no paid LLM calls)
make eval-list-scenarios  # List all 12 catalog scenarios
make eval-hardware-check  # Profile local CPU/RAM/GPU/Ollama readiness
make eval-plan            # Dry-run pilot matrix & cloud cost estimate (zero spend)
make eval-analyze         # Recompute pilot statistics & Markdown table
make eval-report          # Regenerate all 7 PNG + SVG figures from measured results
```

## Research Documentation

- [docs/research-methodology.md](../docs/research-methodology.md)
- [docs/experimental-setup.md](../docs/experimental-setup.md)
- [docs/research-results.md](../docs/research-results.md)
- [docs/threats-to-validity.md](../docs/threats-to-validity.md)
