#!/usr/bin/env python3
"""
Phase 8 Reproducible Statistical Analysis Script (Task 20).

Computes per-approach, per-domain, per-scenario, and paired comparison statistics
strictly from consolidated JSON results. Never drops failed or abstained runs from
sample counts or denominators.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent


def _num_stats(vals: list[float]) -> dict[str, Any]:
    clean = [float(v) for v in vals if v is not None]
    n = len(clean)
    if n == 0:
        return {"n": 0, "mean": None, "median": None, "std": None, "ci95_halfwidth": None, "min": None, "max": None}
    mean = statistics.mean(clean)
    med = statistics.median(clean)
    std = statistics.stdev(clean) if n >= 2 else 0.0
    # Conservative t-multiplier for small samples (df = n-1)
    t_crit = {1: None, 2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262, 11: 2.228}
    mult = t_crit.get(n - 1, 1.96) if n >= 2 else None
    ci95 = round(mult * std / math.sqrt(n), 4) if (mult is not None and n >= 2) else None
    return {
        "n": n,
        "mean": round(mean, 4),
        "median": round(med, 4),
        "std": round(std, 4),
        "ci95_halfwidth": ci95,
        "min": round(min(clean), 4),
        "max": round(max(clean), 4),
    }


def _micro_prf(rows: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(int(r["tp"]) for r in rows if r.get("tp") is not None)
    fp = sum(int(r["fp"]) for r in rows if r.get("fp") is not None)
    fn = sum(int(r["fn"]) for r in rows if r.get("fn") is not None)
    tn = sum(int(r["tn"]) for r in rows if r.get("tn") is not None)
    p = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    rec = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    f1 = round(2 * p * rec / (p + rec), 4) if (p is not None and rec is not None and (p + rec) > 0) else None
    ubr = round(tn / (tn + fp), 4) if (tn + fp) > 0 else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "micro_precision": p, "micro_recall": rec, "micro_f1": f1, "micro_unnecessary_blocking_rate": ubr}


def summarize_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    failed = sum(1 for r in rows if r.get("failed"))
    abstained = sum(1 for r in rows if r.get("abstained"))
    generated = [r for r in rows if not r.get("failed") and not r.get("abstained")]
    valid_recs = [r for r in generated if r.get("valid_manifest")]
    invalid_recs = [r for r in generated if not r.get("valid_manifest")]

    return {
        "total_runs": total,
        "generated_count": len(generated),
        "valid_recommendation_count": len(valid_recs),
        "invalid_recommendation_count": len(invalid_recs),
        "abstained_count": abstained,
        "failed_count": failed,
        "overall_success_rate": round(len(valid_recs) / total, 4) if total else None,
        "invalid_rate": round(len(invalid_recs) / total, 4) if total else None,
        "abstention_rate": round(abstained / total, 4) if total else None,
        "failure_rate": round(failed / total, 4) if total else None,
        "macro_precision": _num_stats([r["precision"] for r in generated if r.get("precision") is not None]),
        "macro_recall": _num_stats([r["recall"] for r in generated if r.get("recall") is not None]),
        "macro_f1": _num_stats([r["f1"] for r in generated if r.get("f1") is not None]),
        "unnecessary_blocking_rate": _num_stats([r["unnecessary_blocking_rate"] for r in generated if r.get("unnecessary_blocking_rate") is not None]),
        "rare_preservation": _num_stats([r["rare_preservation"] for r in generated if r.get("rare_preservation") is not None]),
        "excessive_reduction": _num_stats([r["excessive_reduction"] for r in generated if r.get("excessive_reduction") is not None]),
        "micro": _micro_prf(generated),
        "latency_ms": _num_stats([r["latency_ms"] for r in rows]),
        "input_tokens": _num_stats([r["input_tokens"] for r in rows]),
        "output_tokens": _num_stats([r["output_tokens"] for r in rows]),
        "tool_calls": _num_stats([r["tool_call_count"] for r in rows]),
        "total_cost_usd": round(sum(float(r.get("estimated_cost_usd") or 0.0) for r in rows), 6),
    }


def paired_comparison(rows: list[dict[str, Any]], app_a: str, app_b: str, metric: str = "f1") -> dict[str, Any]:
    """Computes paired differences (app_b - app_a) on identical (scenario_id, window) pairs."""
    by_key_a: dict[tuple[str, str], list[float]] = defaultdict(list)
    by_key_b: dict[tuple[str, str], list[float]] = defaultdict(list)
    for r in rows:
        val = r.get(metric)
        if val is None or r.get("failed") or r.get("abstained"):
            continue
        k = (str(r["scenario_id"]), str(r.get("window", "default")))
        if r["approach"] == app_a:
            by_key_a[k].append(float(val))
        elif r["approach"] == app_b:
            by_key_b[k].append(float(val))

    common = sorted(set(by_key_a.keys()) & set(by_key_b.keys()))
    diffs: list[float] = []
    pairs: list[dict[str, Any]] = []
    for k in common:
        va = statistics.mean(by_key_a[k])
        vb = statistics.mean(by_key_b[k])
        d = vb - va
        diffs.append(d)
        pairs.append({"scenario_id": k[0], "window": k[1], app_a: round(va, 4), app_b: round(vb, 4), "diff": round(d, 4)})

    n = len(diffs)
    cohens_d = None
    if n >= 2:
        sd = statistics.stdev(diffs)
        if sd > 1e-12:
            cohens_d = round(statistics.mean(diffs) / sd, 4)

    return {
        "approach_a": app_a,
        "approach_b": app_b,
        "metric": metric,
        "paired_n": n,
        "mean_diff_b_minus_a": round(statistics.mean(diffs), 4) if n else None,
        "cohens_d": cohens_d,
        "statistical_significance_note": (
            "Pilot sample size (n<10); report descriptive paired differences & effect sizes only — do not claim formal p-value significance."
            if n < 10
            else "Sufficient sample size for paired nonparametric testing."
        ),
        "pairs": pairs,
    }


def analyze_consolidated(input_json: Path, out_json: Path, out_md: Path) -> dict[str, Any]:
    doc = json.loads(input_json.read_text(encoding="utf-8"))
    all_rows = doc.get("records") or []

    # Primary comparison set: standard window per domain (15m network, 24h rbac) on pilot scenarios where M1/M2/M3 overlap
    pilot_sids = {r["scenario_id"] for r in all_rows if r["approach"] != "M1_deterministic"}
    paired_rows = [
        r for r in all_rows
        if r["scenario_id"] in pilot_sids
        and ((r["domain"] == "network" and r.get("window") == "15m") or (r["domain"] == "rbac" and r.get("window") == "24h"))
    ]

    by_approach: dict[str, Any] = {}
    for app in sorted({r["approach"] for r in paired_rows}):
        by_approach[app] = summarize_group([r for r in paired_rows if r["approach"] == app])

    by_domain_approach: dict[str, Any] = {}
    for dom in ("network", "rbac"):
        by_domain_approach[dom] = {}
        for app in sorted({r["approach"] for r in paired_rows if r["domain"] == dom}):
            by_domain_approach[dom][app] = summarize_group([r for r in paired_rows if r["domain"] == dom and r["approach"] == app])

    m1_all_catalog = summarize_group([
        r for r in all_rows
        if r["approach"] == "M1_deterministic"
        and ((r["domain"] == "network" and r.get("window") == "15m") or (r["domain"] == "rbac" and r.get("window") == "24h"))
    ])

    window_sweep = [
        {
            "window": r.get("window"),
            "precision": r.get("precision"),
            "recall": r.get("recall"),
            "f1": r.get("f1"),
            "fp": r.get("fp"),
            "fn": r.get("fn"),
            "excessive_reduction": r.get("excessive_reduction"),
        }
        for r in all_rows
        if r["scenario_id"] == "N1_boutique_frontend" and r["approach"] == "M1_deterministic"
    ]

    summary = {
        "schema_version": "v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(input_json),
        "total_records_analyzed": len(all_rows),
        "paired_pilot_scenarios": sorted(pilot_sids),
        "by_approach_paired_pilot": by_approach,
        "by_domain_and_approach_paired_pilot": by_domain_approach,
        "m1_all_catalog_12_scenarios": m1_all_catalog,
        "observation_window_sweep_n1_m1": window_sweep,
        "paired_comparisons": {
            "M2_vs_M1_f1": paired_comparison(paired_rows, "M1_deterministic", "M2_kubeguard_chain", "f1"),
            "M3_vs_M1_f1": paired_comparison(paired_rows, "M1_deterministic", "M3_argus_agent", "f1"),
            "M3_vs_M2_f1": paired_comparison(paired_rows, "M2_kubeguard_chain", "M3_argus_agent", "f1"),
            "M3_vs_M1_recall": paired_comparison(paired_rows, "M1_deterministic", "M3_argus_agent", "recall"),
            "M3_vs_M1_precision": paired_comparison(paired_rows, "M1_deterministic", "M3_argus_agent", "precision"),
        },
    }

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Render clean Markdown summary table
    lines = [
        "# Phase 8C Pilot Statistical Summary",
        "",
        f"Paired pilot scenarios (`n={len(pilot_sids)}`): {', '.join(sorted(pilot_sids))}",
        "",
        "## Approach Comparison (Paired Pilot Scenarios)",
        "",
        "| Approach | Runs | Valid | Failed | Abstained | Macro Precision | Macro Recall | Macro F1 | Micro F1 | Rare Pres. | Mean Latency (s) | Total Cost (USD) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    fmt = lambda v: "N/A" if v is None else f"{v:.4f}"
    for app, st in by_approach.items():
        lat_s = None if st["latency_ms"]["mean"] is None else st["latency_ms"]["mean"] / 1000.0
        lines.append(
            f"| `{app}` | {st['total_runs']} | {st['valid_recommendation_count']} | {st['failed_count']} | {st['abstained_count']} "
            f"| {fmt(st['macro_precision']['mean'])} | {fmt(st['macro_recall']['mean'])} | {fmt(st['macro_f1']['mean'])} "
            f"| {fmt(st['micro']['micro_f1'])} | {fmt(st['rare_preservation']['mean'])} "
            f"| {('N/A' if lat_s is None else f'{lat_s:.2f}s')} | \\${st['total_cost_usd']:.4f} |"
        )
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[stats] wrote {out_json} and {out_md}")
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(ROOT / "evaluation/results/phase8c_pilot_v1_consolidated.json"))
    ap.add_argument("--out-json", default=str(ROOT / "evaluation/results/pilot_statistical_summary.json"))
    ap.add_argument("--out-md", default=str(ROOT / "evaluation/results/pilot_summary_table.md"))
    args = ap.parse_args()
    analyze_consolidated(Path(args.input), Path(args.out_json), Path(args.out_md))
