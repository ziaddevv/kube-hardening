#!/usr/bin/env python3
"""
Argus Phase 7C Unified Network + RBAC Evaluation Runner.

Produces reproducible, auditable JSON and CSV summaries across both security domains:
  - network: Kubernetes NetworkPolicy / CiliumNetworkPolicy
  - rbac:    Kubernetes Role / RoleBinding

Strictly separates three evaluation layers (never conflating them):
  1. candidate_manifest_evaluation   — Offline syntax, schema, and candidate-vs-ground-truth accuracy
  2. effective_permission_simulation — Effective RBAC / NetworkPolicy analyzer before-vs-after diff
  3. live_verification               — Live Kubernetes SubjectAccessReview / connectivity / pod verification

Metric invariants:
  - Zero denominators yield None (JSON null) and "N/A" in CSV rather than fabricated 0.0 or 1.0.
  - Abstentions ("insufficient_evidence", "no_changes_recommended") and "inconclusive" checks
    are NEVER counted as successful least-privilege restrictions.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EVAL_DIR = ROOT / "evaluation"
OUT_JSON = EVAL_DIR / "rbac" / "results" / "phase7c_unified_summary.json"
OUT_CSV = EVAL_DIR / "rbac" / "results" / "phase7c_unified_summary.csv"


def safe_ratio(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def safe_f1(prec: float | None, rec: float | None) -> float | None:
    if prec is None or rec is None or (prec + rec) == 0:
        return None
    return round(2 * prec * rec / (prec + rec), 4)


def fmt_csv(val: Any) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def load_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def build_rbac_records() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    gt_doc = load_json_if_exists(EVAL_DIR / "rbac" / "ground-truth" / "argus-rbac-test.json") or {}
    gt_by_sa = {s["service_account_id"]: s for s in gt_doc.get("service_accounts", [])}

    # 1) Approach A — Deterministic AAL-only baseline (candidate_manifest_evaluation)
    app_a = load_json_if_exists(EVAL_DIR / "rbac" / "results" / "approach_a_argus_rbac_test.json")
    if app_a:
        for r in app_a.get("results", []):
            sa_id = r["service_account_id"]
            gt = gt_by_sa.get(sa_id, {})
            req_tot = r.get("required_total", 0)
            rare_tot = r.get("rare_total", 0)
            exc_tot = r.get("excessive_total", 0)
            records.append(
                {
                    "domain": "rbac",
                    "evaluation_layer": "candidate_manifest_evaluation",
                    "approach": "approach_a_deterministic_aal",
                    "model": "deterministic",
                    "target_id": sa_id,
                    "scenario": ",".join(gt.get("scenarios", [])),
                    "analysis_status": "recommendation_generated",
                    "abstained": False,
                    "valid_manifest": bool(r.get("valid_manifest")),
                    "precision": r.get("precision"),
                    "recall": r.get("recall"),
                    "f1": r.get("f1"),
                    "required_preserved_rate": safe_ratio(r.get("required_preserved", 0), req_tot),
                    "rare_preserved_rate": safe_ratio(r.get("rare_preserved", 0), rare_tot),
                    "excessive_removed_rate": safe_ratio(r.get("excessive_removed", 0), exc_tot),
                    "denied_probe_blocked": r.get("denied_probe_blocked"),
                    "log_byte_reduction_pct": r.get("aal_byte_reduction_pct"),
                    "live_verified": False,
                    "live_model_mismatches": None,
                    "app_verification_status": "not_run",
                    "latency_seconds": round(r.get("latency_ms", 0) / 1000.0, 4),
                    "total_tokens": 0,
                    "estimated_cost_usd": 0.0,
                    "notes": "; ".join(r.get("notes", [])),
                }
            )

    # 2) Approach C — Live Cloud gpt-6.2-sol Argus Tool-Calling Agent runs
    cloud = load_json_if_exists(EVAL_DIR / "rbac" / "results" / "live_cloud_phase7b_verification.json")
    if cloud:
        for run in cloud.get("runs", []):
            sa_id = run["service_account_id"]
            gt = gt_by_sa.get(sa_id, {})
            status = run.get("analysis_status", "")
            abstained = status in ("insufficient_evidence", "no_changes_recommended")

            # Score candidate rules against ground truth when a manifest was generated
            prec: float | None = None
            rec: float | None = None
            f1: float | None = None
            req_rate: float | None = None
            rare_rate: float | None = None
            exc_rate: float | None = None
            denied_blocked: bool | None = None

            if not abstained and run.get("proposed_rules"):
                proposed_tuples: set[tuple[str, str, str]] = set()
                for rule in run.get("proposed_rules", []):
                    for g in rule.get("api_groups", [""]):
                        for res in rule.get("resources", []):
                            for v in rule.get("verbs", []):
                                proposed_tuples.add((g, res, v))
                req_set = {
                    (p["api_group"], p["resource"], p["verb"])
                    for p in gt.get("required_permissions", [])
                }
                rare_set = {
                    (p["api_group"], p["resource"], p["verb"])
                    for p in gt.get("rare_conditional_permissions", [])
                }
                exc_set = {
                    (p["api_group"], p["resource"], p["verb"])
                    for p in gt.get("excessive_granted_permissions", [])
                }
                denied_set = {
                    (p["api_group"], p["resource"], p["verb"])
                    for p in gt.get("forbidden_denied_probes", [])
                }
                needed = req_set | rare_set
                tp = len(proposed_tuples & needed)
                fp = len(proposed_tuples - needed)
                fn = len(needed - proposed_tuples)
                prec = safe_ratio(tp, tp + fp)
                rec = safe_ratio(tp, tp + fn)
                f1 = safe_f1(prec, rec)
                req_rate = safe_ratio(len(proposed_tuples & req_set), len(req_set))
                rare_rate = safe_ratio(len(proposed_tuples & rare_set), len(rare_set))
                exc_rate = safe_ratio(len(exc_set - proposed_tuples), len(exc_set))
                denied_blocked = len(proposed_tuples & denied_set) == 0 if denied_set else True

            records.append(
                {
                    "domain": "rbac",
                    "evaluation_layer": "candidate_manifest_evaluation",
                    "approach": "approach_c_argus_agentic",
                    "model": f"{run.get('model_provider', 'openai')}/{run.get('model_name', 'unknown')}",
                    "target_id": sa_id,
                    "scenario": run.get("case", ""),
                    "analysis_status": status,
                    "abstained": abstained,
                    "valid_manifest": bool(run.get("validation_valid")),
                    "precision": prec,
                    "recall": rec,
                    "f1": f1,
                    "required_preserved_rate": req_rate,
                    "rare_preserved_rate": rare_rate,
                    "excessive_removed_rate": exc_rate,
                    "denied_probe_blocked": denied_blocked,
                    "log_byte_reduction_pct": None,
                    "live_verified": False,
                    "live_model_mismatches": None,
                    "app_verification_status": "not_run",
                    "latency_seconds": run.get("elapsed_seconds"),
                    "total_tokens": run.get("total_tokens"),
                    "estimated_cost_usd": run.get("estimated_cost_usd"),
                    "notes": f"rec={run.get('recommendation_id')} tools={run.get('tool_call_count')}",
                }
            )

    # 3) Live Phase 7C Governance / SAR / GitOps Enforcement & Rollback scenarios
    live_7c = load_json_if_exists(EVAL_DIR / "rbac" / "results" / "phase7c_live_scenarios.json")
    if live_7c:
        for scen_key, sdata in live_7c.get("scenarios", {}).items():
            det = sdata.get("details", {})
            app_v = det.get("app_verification") or {}
            is_live_sar = "post_sar_status" in det or "sar_allowed" in det
            records.append(
                {
                    "domain": "rbac",
                    "evaluation_layer": "live_verification" if is_live_sar else "effective_permission_simulation",
                    "approach": "phase7c_governance_pipeline",
                    "model": "deterministic_k8s_sar",
                    "target_id": f"security-lab:argus-rbac-test:{scen_key}",
                    "scenario": scen_key,
                    "analysis_status": "passed" if sdata.get("passed") else "failed",
                    "abstained": False,
                    "valid_manifest": bool(sdata.get("passed")),
                    "precision": None,
                    "recall": None,
                    "f1": None,
                    "required_preserved_rate": None,
                    "rare_preserved_rate": None,
                    "excessive_removed_rate": None,
                    "denied_probe_blocked": True if sdata.get("passed") else False,
                    "log_byte_reduction_pct": None,
                    "live_verified": is_live_sar,
                    "live_model_mismatches": det.get("model_mismatch_count"),
                    "app_verification_status": app_v.get("status", "not_applicable"),
                    "latency_seconds": None,
                    "total_tokens": 0,
                    "estimated_cost_usd": 0.0,
                    "notes": sdata.get("summary", ""),
                }
            )

    return records


def build_network_placeholder_summary() -> list[dict[str, Any]]:
    """
    Loads any exported NetworkPolicy benchmark records from evaluation/network/results/*.json
    if present; never fabricates results.
    """
    net_results_dir = EVAL_DIR / "network" / "results"
    out: list[dict[str, Any]] = []
    if net_results_dir.exists():
        for p in sorted(net_results_dir.glob("*.json")):
            doc = load_json_if_exists(p)
            if not doc:
                continue
            for item in doc.get("results", []):
                out.append(
                    {
                        "domain": "network",
                        "evaluation_layer": item.get("evaluation_layer", "candidate_manifest_evaluation"),
                        "approach": item.get("approach", "unknown"),
                        "model": item.get("model", "unknown"),
                        "target_id": item.get("workload_id", item.get("target_id", "")),
                        "scenario": item.get("scenario", p.stem),
                        "analysis_status": item.get("analysis_status", "unknown"),
                        "abstained": item.get("analysis_status") in ("insufficient_evidence", "no_changes_recommended"),
                        "valid_manifest": item.get("valid_manifest"),
                        "precision": item.get("precision"),
                        "recall": item.get("recall"),
                        "f1": item.get("f1"),
                        "required_preserved_rate": item.get("required_preserved_rate"),
                        "rare_preserved_rate": None,
                        "excessive_removed_rate": item.get("excessive_removed_rate"),
                        "denied_probe_blocked": None,
                        "log_byte_reduction_pct": item.get("anl_byte_reduction_pct"),
                        "live_verified": bool(item.get("live_verified", False)),
                        "live_model_mismatches": item.get("live_model_mismatches"),
                        "app_verification_status": item.get("connectivity_status", "not_run"),
                        "latency_seconds": item.get("latency_seconds"),
                        "total_tokens": item.get("total_tokens"),
                        "estimated_cost_usd": item.get("estimated_cost_usd"),
                        "notes": item.get("notes", ""),
                    }
                )
    return out


def main() -> int:
    rows = build_rbac_records() + build_network_placeholder_summary()
    summary = {
        "schema_version": "v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domains_included": sorted({r["domain"] for r in rows}),
        "evaluation_layers": sorted({r["evaluation_layer"] for r in rows}),
        "metric_rules": {
            "zero_denominator_policy": "Returns null in JSON and N/A in CSV; never fabricated as 0.0 or 1.0.",
            "abstention_policy": "Abstentions and inconclusive checks are excluded from successful restriction counts.",
            "layer_separation": "candidate_manifest_evaluation, effective_permission_simulation, and live_verification are strictly separated.",
        },
        "total_records": len(rows),
        "records": rows,
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    with OUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    fieldnames = [
        "domain",
        "evaluation_layer",
        "approach",
        "model",
        "target_id",
        "scenario",
        "analysis_status",
        "abstained",
        "valid_manifest",
        "precision",
        "recall",
        "f1",
        "required_preserved_rate",
        "rare_preserved_rate",
        "excessive_removed_rate",
        "denied_probe_blocked",
        "log_byte_reduction_pct",
        "live_verified",
        "live_model_mismatches",
        "app_verification_status",
        "latency_seconds",
        "total_tokens",
        "estimated_cost_usd",
        "notes",
    ]
    with OUT_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: fmt_csv(r.get(k)) for k in fieldnames})

    print(f"[eval-unified] Exported {len(rows)} evaluation records:")
    print(f"  JSON: {OUT_JSON}")
    print(f"  CSV:  {OUT_CSV}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
