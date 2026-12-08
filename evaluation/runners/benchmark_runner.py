#!/usr/bin/env python3
"""
Phase 8 Configurable Multi-Model Benchmark Runner (Tasks 17, 18, 19).

Supports:
  - Offline policy generation & deterministic semantic evaluation across M1, M2, M2_matched_evidence,
    M3 (full Argus agent), and ablations (A1, A5, A6) over identical frozen SHA-256 snapshots.
  - Strict budget guardrails (max_cloud_usd, max_paid_requests, max_total_benchmark_seconds).
  - Automatic resume (skips completed runs with identical experiment/scenario/snapshot/approach/model/rep key).
  - Consolidated machine-readable JSON & CSV export with null/N/A for undefined zero-denominator metrics,
    preserving all failures and abstentions (never silently dropping failed runs).
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
ENGINE_DIR = str(ROOT / "hardening-engine")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from app.config import Settings  # noqa: E402
from app.providers.base import LLMProvider  # noqa: E402
from app.providers.local import LocalOpenAICompatibleProvider  # noqa: E402
from app.providers.openai import OpenAIResponsesProvider  # noqa: E402
from evaluation.approaches.m1_deterministic import run_m1_network, run_m1_rbac  # noqa: E402
from evaluation.approaches.m2_prompt_chain import run_m2_network, run_m2_rbac  # noqa: E402
from evaluation.approaches.m3_agent import run_m3_agent  # noqa: E402
from evaluation.metrics.scorer import score_network_policy, score_rbac_manifests  # noqa: E402
from evaluation.snapshots.replay_adapter import SnapshotArgusClient  # noqa: E402


CSV_FIELDS = [
    "experiment_id",
    "scenario_id",
    "domain",
    "task_type",
    "snapshot_id",
    "snapshot_sha256",
    "ground_truth_version",
    "window",
    "approach",
    "provider",
    "model",
    "prompt_version",
    "repetition",
    "analysis_status",
    "abstained",
    "failed",
    "error_code",
    "valid_manifest",
    "tp",
    "fp",
    "fn",
    "tn",
    "precision",
    "recall",
    "f1",
    "unnecessary_blocking_rate",
    "required_preservation",
    "rare_preserved",
    "rare_total",
    "rare_preservation",
    "excessive_before",
    "excessive_after",
    "excessive_reduction",
    "new_unnecessary_introduced",
    "denied_probe_blocked",
    "latency_ms",
    "input_tokens",
    "output_tokens",
    "model_invocations",
    "tool_call_count",
    "tool_failures",
    "estimated_cost_usd",
    "executed_at",
]


def _fmt_csv(v: Any) -> str:
    if v is None:
        return "N/A"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _run_key(rec: dict[str, Any]) -> tuple[Any, ...]:
    return (
        rec.get("experiment_id"),
        rec.get("scenario_id"),
        rec.get("snapshot_sha256"),
        rec.get("window"),
        rec.get("approach"),
        rec.get("provider"),
        rec.get("model"),
        int(rec.get("repetition", 1)),
    )


def load_catalog() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load((ROOT / "evaluation/scenarios/catalog.yaml").read_text(encoding="utf-8"))
    return {s["scenario_id"]: s for s in doc["scenarios"]}


def load_ground_truth() -> tuple[dict[str, Any], dict[str, Any]]:
    net = json.loads((ROOT / "evaluation/ground-truth/network_ground_truth.json").read_text(encoding="utf-8"))
    rbac = json.loads((ROOT / "evaluation/ground-truth/rbac_ground_truth.json").read_text(encoding="utf-8"))
    return net, rbac


def load_model_registry() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load((ROOT / "evaluation/configs/models.yaml").read_text(encoding="utf-8"))
    return {m["model_id"]: m for m in doc["models"]}


def build_provider(provider_kind: str, model_id: str, budget: dict[str, Any]) -> LLMProvider:
    max_out = int(budget.get("max_output_tokens", 16000))
    timeout_s = float(budget.get("max_analysis_seconds", 180))
    if provider_kind in ("ollama", "local"):
        settings = Settings(
            LLM_PROVIDER=provider_kind,  # type: ignore[arg-type]
            LLM_MODEL=model_id,
            LLM_BASE_URL=os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434/v1"),
            LLM_MAX_OUTPUT_TOKENS=min(max_out, 8192),
            LLM_TIMEOUT_SECONDS=timeout_s,
        )
        return LocalOpenAICompatibleProvider(settings)
    settings = Settings(
        LLM_PROVIDER="openai",
        LLM_MODEL=model_id,
        OPENAI_API_KEY=os.environ.get("OPENAI_API_KEY"),
        OPENAI_BASE_URL=os.environ.get("OPENAI_BASE_URL", "https://agentrouter.org/v1"),
        LLM_REASONING_EFFORT=os.environ.get("LLM_REASONING_EFFORT", "high"),  # type: ignore[arg-type]
        LLM_MAX_OUTPUT_TOKENS=max_out,
        LLM_TIMEOUT_SECONDS=timeout_s,
    )
    return OpenAIResponsesProvider(settings)


def build_plan_summary(plan: dict[str, Any]) -> dict[str, Any]:
    catalog = load_catalog()
    reg = load_model_registry()
    scenarios = plan.get("scenarios") or []
    approaches = plan.get("approaches") or []
    models = plan.get("models") or []
    reps = int(plan.get("repetitions", 1))
    llm_approaches = [a for a in approaches if a != "M1_deterministic"]

    paid_runs = 0
    local_runs = 0
    est_usd = 0.0
    for m in models:
        m_meta = reg.get(m["model"], {})
        is_cloud = m_meta.get("deployment", "cloud") == "cloud"
        n_runs = len(scenarios) * len(llm_approaches) * reps
        if is_cloud:
            paid_runs += n_runs
            for a in llm_approaches:
                per_run = float(m.get("estimated_cost_per_m3_run_usd", 0.20) if "M3" in a or a.startswith("A") else m.get("estimated_cost_per_m2_run_usd", 0.14))
                est_usd += len(scenarios) * reps * per_run
        else:
            local_runs += n_runs

    m1_runs = len(catalog) if plan.get("m1_all_catalog_scenarios") else len(scenarios)
    return {
        "experiment_id": plan["experiment_id"],
        "scenarios_selected": scenarios,
        "approaches": approaches,
        "models": [f"{m['provider']}/{m['model']}" for m in models],
        "repetitions": reps,
        "deterministic_m1_runs": m1_runs,
        "paid_cloud_runs": paid_runs,
        "local_inference_runs": local_runs,
        "estimated_cloud_cost_usd": round(est_usd, 2),
        "budget_limits": plan.get("budget") or {},
    }


def export_consolidated(records: list[dict[str, Any]], exp_id: str, results_dir: Path) -> tuple[Path, Path]:
    results_dir.mkdir(parents=True, exist_ok=True)
    out_json = results_dir / f"{exp_id}_consolidated.json"
    out_csv = results_dir / f"{exp_id}_consolidated.csv"
    payload = {
        "schema_version": "v1",
        "experiment_id": exp_id,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "total_records": len(records),
        "records": records,
    }
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    with out_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for r in records:
            writer.writerow({k: _fmt_csv(r.get(k)) for k in CSV_FIELDS})
    return out_json, out_csv


async def execute_plan(
    plan: dict[str, Any],
    *,
    results_dir: Path | None = None,
    provider_override: LLMProvider | None = None,
    only_domain: str | None = None,
    m1_only: bool = False,
) -> list[dict[str, Any]]:
    res_dir = results_dir or (ROOT / "evaluation/results")
    res_dir.mkdir(parents=True, exist_ok=True)
    exp_id = plan["experiment_id"]
    jsonl_path = res_dir / f"{exp_id}_records.jsonl"

    existing: list[dict[str, Any]] = []
    done_keys: set[tuple[Any, ...]] = set()
    if plan.get("resume", True) and jsonl_path.exists():
        for line in jsonl_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            existing.append(row)
            if row.get("analysis_status") != "interrupted":
                done_keys.add(_run_key(row))

    catalog = load_catalog()
    net_gt_doc, rbac_gt_doc = load_ground_truth()
    reg = load_model_registry()
    budget = plan.get("budget") or {}
    max_cloud_usd = float(budget.get("max_cloud_usd", 3.50))
    max_paid_reqs = int(budget.get("max_paid_requests", 14))
    max_total_s = float(budget.get("max_total_benchmark_seconds", 1200))
    max_tools = int(budget.get("max_tool_calls", 10))
    max_out = int(budget.get("max_output_tokens", 16000))

    spent_usd = sum(float(r.get("estimated_cost_usd") or 0.0) for r in existing)
    paid_count = sum(1 for r in existing if r.get("provider") not in ("deterministic", "ollama", "local", "mock") and r.get("approach") != "M1_deterministic")
    bench_t0 = time.monotonic()

    # Build work queue
    tasks: list[dict[str, Any]] = []
    # 1) Deterministic M1 across all catalog scenarios (or selected scenarios)
    m1_sids = list(catalog.keys()) if plan.get("m1_all_catalog_scenarios") else list(plan.get("scenarios") or [])
    for sid in m1_sids:
        sc = catalog[sid]
        if only_domain and sc["domain"] != only_domain:
            continue
        default_win = "15m" if sc["domain"] == "network" else "24h"
        tasks.append(
            {
                "scenario_id": sid,
                "approach": "M1_deterministic",
                "provider": "deterministic",
                "model": "deterministic",
                "prompt_version": "m1-deterministic-v1",
                "repetition": 1,
                "window": default_win,
            }
        )

    # Optional M1 observation-window sweep on N1_boutique_frontend (zero cloud cost!)
    if not only_domain or only_domain == "network":
        for win in ("5m", "1h", "24h"):
            tasks.append(
                {
                    "scenario_id": "N1_boutique_frontend",
                    "approach": "M1_deterministic",
                    "provider": "deterministic",
                    "model": "deterministic",
                    "prompt_version": "m1-deterministic-v1",
                    "repetition": 1,
                    "window": win,
                }
            )

    # 2) LLM tasks (M2, M3, ablations)
    if not m1_only:
        reps = int(plan.get("repetitions", 1))
        for m in plan.get("models") or []:
            for rep in range(1, reps + 1):
                for sid in plan.get("scenarios") or []:
                    sc = catalog[sid]
                    if only_domain and sc["domain"] != only_domain:
                        continue
                    default_win = "15m" if sc["domain"] == "network" else "24h"
                    for app in plan.get("approaches") or []:
                        if app == "M1_deterministic":
                            continue
                        tasks.append(
                            {
                                "scenario_id": sid,
                                "approach": app,
                                "provider": m["provider"],
                                "model": m["model"],
                                "prompt_version": m.get("prompt_version", "v1.0.0"),
                                "repetition": rep,
                                "window": default_win,
                            }
                        )

    if plan.get("randomize_order", False):
        rng = random.Random(plan.get("seed", 42))
        llm_part = [t for t in tasks if t["approach"] != "M1_deterministic"]
        det_part = [t for t in tasks if t["approach"] == "M1_deterministic"]
        rng.shuffle(llm_part)
        tasks = det_part + llm_part

    provider_cache: dict[tuple[str, str], LLMProvider] = {}

    for t in tasks:
        if (time.monotonic() - bench_t0) > max_total_s:
            print(f"[budget] Reached max_total_benchmark_seconds={max_total_s}; stopping cleanly.", flush=True)
            break

        sc = catalog[t["scenario_id"]]
        snap_client = SnapshotArgusClient(ROOT / sc["snapshot_file"])
        snap = snap_client.snapshot
        gt_ver = net_gt_doc["ground_truth_version"] if sc["domain"] == "network" else rbac_gt_doc["ground_truth_version"]
        gt_sc = net_gt_doc["scenarios"][t["scenario_id"]] if sc["domain"] == "network" else rbac_gt_doc["scenarios"][t["scenario_id"]]

        key = (
            exp_id,
            t["scenario_id"],
            snap_client.snapshot_sha256,
            t["window"],
            t["approach"],
            t["provider"],
            t["model"],
            int(t["repetition"]),
        )
        if key in done_keys:
            continue

        is_paid = t["provider"] not in ("deterministic", "ollama", "local", "mock") and t["approach"] != "M1_deterministic"
        if is_paid:
            if paid_count >= max_paid_reqs:
                print(f"[budget] Reached max_paid_requests={max_paid_reqs}; skipping remaining paid tasks.", flush=True)
                continue
            if spent_usd >= max_cloud_usd:
                print(f"[budget] Reached max_cloud_usd=${max_cloud_usd:.2f} (spent=${spent_usd:.2f}); stopping paid tasks.", flush=True)
                continue

        print(f"[run] {t['scenario_id']} | {t['approach']} | {t['provider']}/{t['model']} | win={t['window']} | rep={t['repetition']}", flush=True)

        if t["approach"] == "M1_deterministic":
            if sc["domain"] == "network":
                res = run_m1_network(snap, window=t["window"])
            else:
                res = run_m1_rbac(snap, window=t["window"])
        else:
            if provider_override is not None:
                prov = provider_override
            else:
                pkey = (t["provider"], t["model"])
                if pkey not in provider_cache:
                    provider_cache[pkey] = build_provider(t["provider"], t["model"], budget)
                prov = provider_cache[pkey]

            pricing = (reg.get(t["model"]) or {}).get("pricing_usd_per_1m") or {"input": 2.50, "output": 10.00}
            in_rate = float(pricing.get("input", 2.50))
            out_rate = float(pricing.get("output", 10.00))

            if t["approach"] in ("M2_kubeguard_chain", "M2_matched_evidence"):
                if sc["domain"] == "network":
                    res = await run_m2_network(
                        snapshot=snap,
                        provider=prov,
                        task_type=sc["task_type"],
                        window=t["window"],
                        input_cost_per_1m=in_rate,
                        output_cost_per_1m=out_rate,
                    )
                else:
                    res = await run_m2_rbac(
                        snapshot=snap,
                        provider=prov,
                        task_type=sc["task_type"],
                        window=t["window"],
                        input_cost_per_1m=in_rate,
                        output_cost_per_1m=out_rate,
                    )
            else:
                res = await run_m3_agent(
                    snapshot_client=snap_client,
                    provider=prov,
                    task_type=sc["task_type"],
                    window=t["window"],
                    variant=t["approach"],
                    max_tool_calls=max_tools,
                    max_output_tokens=max_out,
                    input_cost_per_1m=in_rate,
                    output_cost_per_1m=out_rate,
                )
            if is_paid:
                paid_count += 1
                spent_usd += float(res.get("estimated_cost_usd") or 0.0)

        status = str(res.get("analysis_status") or "failed")
        abstained = status in ("insufficient_evidence", "no_changes_recommended")
        failed = status == "failed"

        # Score ONLY when a recommendation manifest was generated (never count abstentions/failures as restrictions!)
        score_dict: dict[str, Any] = {
            "tp": None,
            "fp": None,
            "fn": None,
            "tn": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "unnecessary_blocking_rate": None,
            "required_preservation": None,
            "rare_preserved": None,
            "rare_total": None,
            "rare_preservation": None,
            "excessive_before": None,
            "excessive_after": None,
            "excessive_reduction": None,
            "new_unnecessary_introduced": None,
            "denied_probe_blocked": None,
        }
        if not abstained and not failed and res.get("proposed_policy_yaml"):
            if sc["domain"] == "network":
                sc_obj = score_network_policy(
                    proposed_yaml=res["proposed_policy_yaml"],
                    existing_policies=(snap.get("policies") or {}).get("policies") or [],
                    ground_truth_scenario=gt_sc,
                )
            else:
                sc_obj = score_rbac_manifests(
                    proposed_yaml=res["proposed_policy_yaml"],
                    existing_roles=(snap.get("roles") or {}).get("roles") or [],
                    existing_bindings=(snap.get("bindings") or {}).get("bindings") or [],
                    ground_truth_scenario=gt_sc,
                    evaluate_candidate_only=True,
                )
            score_dict = sc_obj.to_dict()

        record: dict[str, Any] = {
            "experiment_id": exp_id,
            "scenario_id": t["scenario_id"],
            "domain": sc["domain"],
            "task_type": sc["task_type"],
            "snapshot_id": snap_client.snapshot_id,
            "snapshot_sha256": snap_client.snapshot_sha256,
            "ground_truth_version": gt_ver,
            "window": t["window"],
            "approach": t["approach"],
            "provider": t["provider"],
            "model": t["model"],
            "prompt_version": res.get("prompt_version") or t["prompt_version"],
            "repetition": int(t["repetition"]),
            "analysis_status": status,
            "abstained": abstained,
            "failed": failed,
            "error_code": res.get("error_code"),
            "error_message": res.get("error_message"),
            "valid_manifest": bool(res.get("valid_manifest")),
            **score_dict,
            "latency_ms": int(res.get("latency_ms") or 0),
            "input_tokens": int(res.get("input_tokens") or 0),
            "output_tokens": int(res.get("output_tokens") or 0),
            "model_invocations": int(res.get("model_invocations") or 0),
            "tool_call_count": int(res.get("tool_call_count") or 0),
            "tool_calls": res.get("tool_calls") or [],
            "tool_failures": int(res.get("tool_failures") or 0),
            "estimated_cost_usd": float(res.get("estimated_cost_usd") or 0.0),
            "validation_errors": res.get("validation_errors") or [],
            "validation_warnings": res.get("validation_warnings") or [],
            "proposed_policy_yaml": res.get("proposed_policy_yaml") or "",
            "executed_at": datetime.now(timezone.utc).isoformat(),
        }

        with jsonl_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        existing.append(record)
        done_keys.add(key)

        print(
            f"  -> status={status} valid={record['valid_manifest']} F1={record['f1']} "
            f"P={record['precision']} R={record['recall']} rare={record['rare_preservation']} "
            f"tok={record['input_tokens']}+{record['output_tokens']} cost=${record['estimated_cost_usd']:.4f} "
            f"lat={record['latency_ms']}ms",
            flush=True,
        )

    out_json, out_csv = export_consolidated(existing, exp_id, res_dir)
    print(f"[export] {len(existing)} total records -> {out_json.name}, {out_csv.name} (total cloud spend=${spent_usd:.4f})", flush=True)
    return existing


def main() -> int:
    ap = argparse.ArgumentParser(description="Argus Phase 8 Multi-Model Evaluation Runner")
    ap.add_argument("--plan", default=str(ROOT / "evaluation/configs/pilot_plan.yaml"))
    ap.add_argument("--mode", choices=["plan", "run", "resume", "list-scenarios"], default="plan")
    ap.add_argument("--domain", choices=["network", "rbac"], default=None)
    ap.add_argument("--m1-only", action="store_true")
    args = ap.parse_args()

    if args.mode == "list-scenarios":
        for sid, sc in load_catalog().items():
            tag = "[PILOT]" if sc.get("pilot") else "[FULL] "
            print(f"{tag} {sid:26s} ({sc['domain']:7s} / {sc['task_type']:17s}) - {sc['description']}")
        return 0

    plan = yaml.safe_load(Path(args.plan).read_text(encoding="utf-8"))
    if args.mode == "plan":
        print(json.dumps(build_plan_summary(plan), indent=2))
        return 0

    plan["resume"] = args.mode == "resume" or bool(plan.get("resume", True))
    asyncio.run(execute_plan(plan, only_domain=args.domain, m1_only=args.m1_only))
    return 0


if __name__ == "__main__":
    sys.exit(main())
