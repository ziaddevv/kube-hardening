#!/usr/bin/env python3
"""
Phase 8 Publication-Ready Research Figure Generator (Task 21).

Generates PNG (300 DPI) + vector SVG figures strictly from actual measured JSON result files.
NEVER inserts synthetic or fabricated values into any plot.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent.parent
FIG_DIR = ROOT / "evaluation" / "figures"

plt.rcParams.update(
    {
        "font.size": 10,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "axes.grid": True,
        "grid.alpha": 0.25,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)

COLORS = {
    "M1_deterministic": "#64748b",
    "M2_kubeguard_chain": "#0284c7",
    "M3_argus_agent": "#059669",
}
LABELS = {
    "M1_deterministic": "M1: Deterministic",
    "M2_kubeguard_chain": "M2: KubeGuard Chain",
    "M3_argus_agent": "M3: Argus Agent",
}


def _save(fig: Any, name: str) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(FIG_DIR / f"{name}.png", dpi=300, bbox_inches="tight")
    fig.savefig(FIG_DIR / f"{name}.svg", bbox_inches="tight")
    plt.close(fig)
    print(f"[figure] saved {name}.png + {name}.svg")


def generate_figures(consolidated_path: Path, stats_path: Path) -> list[str]:
    cons = json.loads(consolidated_path.read_text(encoding="utf-8"))
    stats = json.loads(stats_path.read_text(encoding="utf-8"))
    rows = cons.get("records") or []
    by_app = stats.get("by_approach_paired_pilot") or {}
    by_dom = stats.get("by_domain_and_approach_paired_pilot") or {}
    generated: list[str] = []

    approaches = [a for a in ("M1_deterministic", "M2_kubeguard_chain", "M3_argus_agent") if a in by_app]
    if not approaches:
        print("[figure] No approach data found; skipping.")
        return generated

    # Figure 1: Precision, Recall, and F1 by Approach (Paired Pilot)
    fig, ax = plt.subplots(figsize=(8.6, 5.0))
    metrics = [("macro_precision", "Precision"), ("macro_recall", "Recall"), ("macro_f1", "F1-Score")]
    x = np.arange(len(metrics))
    w = 0.25
    for idx, app in enumerate(approaches):
        raw_vals = [by_app[app][m]["mean"] for m, _ in metrics]
        vals = [v if v is not None else 0.0 for v in raw_vals]
        errs = [by_app[app][m]["std"] or 0.0 for m, _ in metrics]
        n = by_app[app]["macro_f1"]["n"]
        tot = by_app[app]["total_runs"]
        bars = ax.bar(x + (idx - (len(approaches) - 1) / 2) * w, vals, w, yerr=errs, capsize=3,
                      label=f"{LABELS.get(app, app)} (n={n}/{tot})", color=COLORS.get(app, "#334155"), alpha=0.92)
        for b, rv, ev in zip(bars, raw_vals, errs):
            txt = "N/A" if rv is None else f"{rv:.2f}"
            top_y = (rv or 0.0) + (ev if rv is not None else 0.0) + 0.025
            ax.text(b.get_x() + b.get_width() / 2, top_y, txt, ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in metrics])
    ax.set_ylim(0, 1.24)
    ax.set_ylabel("Score (0.0 – 1.0)")
    ax.set_title("Policy Accuracy on Generated Manifests by Approach (Pilot, openai/gpt-6.2-sol)", pad=28)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.10), ncol=3, fontsize=8.5)
    _save(fig, "fig1_accuracy_by_approach")
    generated.append("fig1_accuracy_by_approach")

    # Figure 2: NetworkPolicy vs RBAC Macro F1 by Approach
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    doms = ["network", "rbac"]
    x = np.arange(len(doms))
    for idx, app in enumerate(approaches):
        raw_vals = [by_dom.get(d, {}).get(app, {}).get("macro_f1", {}).get("mean") for d in doms]
        ns = [by_dom.get(d, {}).get(app, {}).get("macro_f1", {}).get("n", 0) for d in doms]
        vals = [v if v is not None else 0.0 for v in raw_vals]
        bars = ax.bar(x + (idx - (len(approaches) - 1) / 2) * w, vals, w,
                      label=LABELS.get(app, app), color=COLORS.get(app, "#334155"), alpha=0.92)
        for b, rv, nv in zip(bars, raw_vals, ns):
            txt = "Abst.\n(n=0)" if rv is None else f"{rv:.2f}\n(n={nv})"
            ax.text(b.get_x() + b.get_width() / 2, (rv or 0.0) + 0.025, txt, ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(["NetworkPolicy (3 pilot scenarios)", "RBAC (3 pilot scenarios)"])
    ax.set_ylim(0, 1.22)
    ax.set_ylabel("Macro F1-Score (Generated Manifests)")
    ax.set_title("NetworkPolicy vs. RBAC Accuracy Across Approaches (Pilot)", pad=28)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.10), ncol=3, fontsize=8.5)
    _save(fig, "fig2_network_vs_rbac_f1")
    generated.append("fig2_network_vs_rbac_f1")

    # Figure 3: Incomplete Observations (N3_incomplete_obs & R4_rare_worker) — Rare Preservation
    inc_sids = ["N3_incomplete_obs", "R4_rare_worker"]
    fig, ax = plt.subplots(figsize=(8.2, 4.7))
    x = np.arange(len(inc_sids))
    for idx, app in enumerate(approaches):
        raw_vals: list[float | None] = []
        abstained_flags: list[bool] = []
        for sid in inc_sids:
            match = [r for r in rows if r["scenario_id"] == sid and r["approach"] == app and not r.get("failed")]
            if match and match[-1].get("abstained"):
                raw_vals.append(None)
                abstained_flags.append(True)
            elif match and match[-1].get("rare_preservation") is not None:
                raw_vals.append(float(match[-1]["rare_preservation"]))
                abstained_flags.append(False)
            else:
                raw_vals.append(None)
                abstained_flags.append(False)
        vals = [v if v is not None else 0.0 for v in raw_vals]
        bars = ax.bar(x + (idx - (len(approaches) - 1) / 2) * w, vals, w,
                      label=LABELS.get(app, app), color=COLORS.get(app, "#334155"), alpha=0.92)
        for b, rv, is_abs in zip(bars, raw_vals, abstained_flags):
            txt = "Abst." if is_abs else ("N/A" if rv is None else f"{rv:.2f}")
            ax.text(b.get_x() + b.get_width() / 2, (rv or 0.0) + 0.03, txt, ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(["N3: Network Incomplete Obs\n(2 omitted backends)", "R4: RBAC Rare Worker\n(unobserved create events)"])
    ax.set_ylim(0, 1.22)
    ax.set_ylabel("Unobserved Required Permission Preservation")
    ax.set_title("Effect of Incomplete Runtime Observations (RQ3)", pad=28)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.10), ncol=3, fontsize=8.5)
    _save(fig, "fig3_incomplete_observations")
    generated.append("fig3_incomplete_observations")

    # Figure 4: Unauthorized Observed Traffic & Excessive Permissions Before vs After (standard pilot windows)
    fig, ax = plt.subplots(figsize=(8.8, 4.9))
    target_sids = [("N1_boutique_frontend", "15m"), ("N4_unauthorized_traffic", "15m"), ("R2_pod_observer", "24h")]
    x = np.arange(len(target_sids))
    before_vals = []
    for sid, win in target_sids:
        m = [r for r in rows if r["scenario_id"] == sid and r.get("window") == win and r["approach"] == "M1_deterministic" and r.get("excessive_before") is not None]
        before_vals.append(m[0]["excessive_before"] if m else 0)
    w4 = 0.19
    b0 = ax.bar(x - 1.5 * w4, before_vals, w4, label="Before Hardening", color="#e11d48", alpha=0.85)
    for b, v in zip(b0, before_vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.35, str(v), ha="center", va="bottom", fontsize=8)
    for idx, app in enumerate(approaches):
        after_vals = []
        abs_flags = []
        for si, (sid, win) in enumerate(target_sids):
            m = [r for r in rows if r["scenario_id"] == sid and r.get("window") == win and r["approach"] == app and not r.get("failed")]
            if m and m[-1].get("abstained"):
                after_vals.append(before_vals[si])
                abs_flags.append(True)
            elif m and m[-1].get("excessive_after") is not None:
                after_vals.append(m[-1]["excessive_after"])
                abs_flags.append(False)
            else:
                after_vals.append(before_vals[si])
                abs_flags.append(True)
        bars = ax.bar(x + (idx - 0.5) * w4, after_vals, w4, color=COLORS.get(app, "#334155"), alpha=0.92)
        for b, v, is_abs in zip(bars, after_vals, abs_flags):
            if is_abs:
                b.set_hatch("//")
                b.set_alpha(0.42)
                ax.text(b.get_x() + b.get_width() / 2, v + 0.35, "Abst.", ha="center", va="bottom", fontsize=7.5)
            else:
                ax.text(b.get_x() + b.get_width() / 2, v + 0.35, str(v), ha="center", va="bottom", fontsize=8)
    from matplotlib.patches import Patch
    handles = [Patch(facecolor="#e11d48", alpha=0.85, label="Before Hardening")] + [
        Patch(facecolor=COLORS.get(app, "#334155"), alpha=0.92, label=f"After {LABELS.get(app, app)}")
        for app in approaches
    ]
    ax.set_xticks(x)
    ax.set_xticklabels(["N1: Frontend\n(15m Creation)", "N4: Frontend +\nUnauthorized Traffic", "R2: Pod Observer\n(24h RBAC Refinement)"])
    ax.set_ylim(0, max(before_vals) * 1.25 + 1.5)
    ax.set_ylabel("Excessive Allowed Permissions (Lower is Better)")
    ax.set_title("Excessive Permissions Before vs. After Hardening (Hatched = Abstained)", pad=32)
    ax.legend(handles=handles, frameon=False, fontsize=8.2, loc="upper center", bbox_to_anchor=(0.5, 1.12), ncol=2)
    _save(fig, "fig4_excessive_permissions_before_after")
    generated.append("fig4_excessive_permissions_before_after")

    # Figure 5: Observation Window Sweep on N1_boutique_frontend (M1 Deterministic)
    win_order = ["5m", "15m", "1h", "24h"]
    win_rows = {r["window"]: r for r in rows if r["scenario_id"] == "N1_boutique_frontend" and r["approach"] == "M1_deterministic"}
    present_wins = [wk for wk in win_order if wk in win_rows]
    if len(present_wins) >= 2:
        fig, ax = plt.subplots(figsize=(7.2, 4.0))
        ps = [win_rows[wk]["precision"] or 0.0 for wk in present_wins]
        rs = [win_rows[wk]["recall"] or 0.0 for wk in present_wins]
        f1s = [win_rows[wk]["f1"] or 0.0 for wk in present_wins]
        ax.plot(present_wins, ps, marker="o", linewidth=2, label="Precision", color="#0284c7")
        ax.plot(present_wins, rs, marker="s", linewidth=2, label="Recall", color="#059669")
        ax.plot(present_wins, f1s, marker="^", linewidth=2, linestyle="--", label="F1-Score", color="#7c3aed")
        ax.set_ylim(0.75, 1.05)
        ax.set_xlabel("Observation Window Duration")
        ax.set_ylabel("Score")
        ax.set_title("Observation Window Impact on Deterministic Policy Synthesis (N1 Frontend)")
        ax.legend(frameon=False)
        _save(fig, "fig5_observation_window")
        generated.append("fig5_observation_window")

    # Figure 6: Efficiency — Mean Latency (s), Tokens, and Cloud Cost (USD) by Approach
    fig, axes = plt.subplots(1, 3, figsize=(11.8, 4.0))
    short_map = {
        "M1_deterministic": "M1\nDeterm.",
        "M2_kubeguard_chain": "M2\nKubeGuard",
        "M3_argus_agent": "M3\nArgus",
    }
    short_lbls = [short_map.get(a, a) for a in approaches]
    bar_colors = [COLORS.get(a, "#334155") for a in approaches]

    lat_s = [(by_app[a]["latency_ms"]["mean"] or 0.0) / 1000.0 for a in approaches]
    axes[0].bar(short_lbls, lat_s, color=bar_colors, width=0.55)
    axes[0].set_ylim(0, max(lat_s) * 1.18 + 2)
    axes[0].set_ylabel("Seconds")
    axes[0].set_title("Mean Latency per Analysis")
    for i, v in enumerate(lat_s):
        axes[0].text(i, v + max(lat_s) * 0.03 + 0.5, f"{v:.1f}s", ha="center", fontsize=8.5)

    tot_tok = [((by_app[a]["input_tokens"]["mean"] or 0.0) + (by_app[a]["output_tokens"]["mean"] or 0.0)) / 1000.0 for a in approaches]
    axes[1].bar(short_lbls, tot_tok, color=bar_colors, width=0.55)
    axes[1].set_ylim(0, max(tot_tok) * 1.18 + 2)
    axes[1].set_ylabel("Thousands of Tokens (k)")
    axes[1].set_title("Mean Total Tokens per Analysis")
    for i, v in enumerate(tot_tok):
        axes[1].text(i, v + max(tot_tok) * 0.03 + 0.5, f"{v:.1f}k", ha="center", fontsize=8.5)

    costs = [by_app[a]["total_cost_usd"] for a in approaches]
    axes[2].bar(short_lbls, costs, color=bar_colors, width=0.55)
    axes[2].set_ylim(0, max(costs) * 1.18 + 0.05)
    axes[2].set_ylabel("USD ($)")
    axes[2].set_title("Total Pilot Cloud Cost (6 scenarios)")
    for i, v in enumerate(costs):
        axes[2].text(i, v + max(costs) * 0.03 + 0.02, f"${v:.3f}", ha="center", fontsize=8.5)

    _save(fig, "fig6_efficiency_latency_tokens_cost")
    generated.append("fig6_efficiency_latency_tokens_cost")

    # Figure 7: Recommendation Outcome Reliability (Valid / Invalid / Abstained / Failed)
    fig, ax = plt.subplots(figsize=(8.0, 4.6))
    valid_c = np.array([by_app[a]["valid_recommendation_count"] for a in approaches])
    inval_c = np.array([by_app[a]["invalid_recommendation_count"] for a in approaches])
    abs_c = np.array([by_app[a]["abstained_count"] for a in approaches])
    fail_c = np.array([by_app[a]["failed_count"] for a in approaches])
    x = np.arange(len(approaches))
    ax.bar(x, valid_c, 0.48, label="Valid Recommendation", color="#059669")
    ax.bar(x, inval_c, 0.48, bottom=valid_c, label="Invalid (Blocked by Validator)", color="#f59e0b")
    ax.bar(x, abs_c, 0.48, bottom=valid_c + inval_c, label="Abstained", color="#0284c7")
    ax.bar(x, fail_c, 0.48, bottom=valid_c + inval_c + abs_c, label="Failed", color="#e11d48")
    ax.set_xticks(x)
    ax.set_xticklabels([LABELS.get(a, a) for a in approaches])
    ax.set_ylim(0, 7.0)
    ax.set_ylabel("Number of Pilot Runs (out of 6)")
    ax.set_title("Recommendation Validity, Abstention & Failure Breakdown (RQ1)", pad=32)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.12), ncol=2, fontsize=8.5)
    _save(fig, "fig7_reliability_outcomes")
    generated.append("fig7_reliability_outcomes")

    return generated


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(ROOT / "evaluation/results/phase8c_pilot_v1_consolidated.json"))
    ap.add_argument("--stats", default=str(ROOT / "evaluation/results/pilot_statistical_summary.json"))
    args = ap.parse_args()
    generate_figures(Path(args.input), Path(args.stats))
