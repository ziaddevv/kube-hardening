"""
Approach M3 — Argus Tool-Calling Agent & Controlled Ablations (A1-A6).

Reuses the real production LangGraph workflow (`hardening-engine/app/agents/graph.py`) directly
against `SnapshotArgusClient` so M3 executes identical tool definitions, validation, and guardrails
on the exact same frozen SHA-256 snapshot used by M1 and M2.

Supported ablation variants (Task 15):
  - M3_argus_agent (A4): Full Argus tool-calling agent (all domain tools enabled).
  - A1_logs_only:        Runtime logs only (strips workload config & disables config/history tools).
  - A5_no_history_tools: Full agent minus resource history tools.
  - A6_no_raw_events:    Full agent minus individual raw flow/audit event inspection tools.
"""

from __future__ import annotations

import copy
import sys
import time
from pathlib import Path
from typing import Any

_ENGINE_DIR = str(Path(__file__).resolve().parent.parent.parent / "hardening-engine")
if _ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ENGINE_DIR)

from app.agents.graph import build_hardening_graph  # noqa: E402
from app.config import Settings  # noqa: E402
from app.providers.base import LLMProvider  # noqa: E402
from app.validation.rbac_validator import build_rbac_manifests  # noqa: E402
from evaluation.snapshots.replay_adapter import SnapshotArgusClient  # noqa: E402


class AblationSnapshotClient:
    """Thin proxy over SnapshotArgusClient that enforces clean tool/evidence ablation masks."""

    def __init__(self, inner: SnapshotArgusClient, variant: str) -> None:
        self._inner = inner
        self._variant = variant

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def get_workload_security_context(self, workload_id: str, window: Any = None) -> dict[str, Any]:
        sec = await self._inner.get_workload_security_context(workload_id, window)
        if self._variant == "A1_logs_only":
            sec = copy.deepcopy(sec)
            sec["workload_configuration"] = {}
            sec["candidate_services"] = []
        return sec

    async def get_workload_configuration(self, workload_id: str) -> dict[str, Any]:
        if self._variant == "A1_logs_only":
            return {"error": "ablation_a1_config_disabled", "workload_id": workload_id}
        return await self._inner.get_workload_configuration(workload_id)

    async def get_resource_history(self, resource_id: str, limit: int = 15) -> dict[str, Any]:
        if self._variant in ("A1_logs_only", "A5_no_history_tools"):
            return {"resource_id": resource_id, "history": [], "note": f"disabled_by_{self._variant}"}
        return await self._inner.get_resource_history(resource_id, limit=limit)

    async def get_workload_flows(self, workload_id: str, **kwargs: Any) -> dict[str, Any]:
        if self._variant == "A6_no_raw_events":
            return {"flows": [], "note": "disabled_by_A6_no_raw_events"}
        return await self._inner.get_workload_flows(workload_id, **kwargs)

    async def list_audit_events(self, cluster_id: str, **kwargs: Any) -> dict[str, Any]:
        if self._variant == "A6_no_raw_events":
            return {"events": [], "note": "disabled_by_A6_no_raw_events"}
        return await self._inner.list_audit_events(cluster_id, **kwargs)


async def run_m3_agent(
    *,
    snapshot_client: SnapshotArgusClient,
    provider: LLMProvider,
    task_type: str,
    window: str = "15m",
    variant: str = "M3_argus_agent",
    max_tool_calls: int = 10,
    max_output_tokens: int = 16000,
    input_cost_per_1m: float = 2.50,
    output_cost_per_1m: float = 10.00,
) -> dict[str, Any]:
    t0 = time.monotonic()
    snap = snapshot_client.snapshot
    domain = snap.get("domain", "network")

    eff_max_tools = 0 if variant == "A1_logs_only" else max_tool_calls
    settings = Settings(
        LLM_PROVIDER="openai",
        LLM_MODEL=provider.model_name,
        LLM_MAX_TOOL_CALLS=max(eff_max_tools, 1) if eff_max_tools > 0 else 1,
        LLM_MAX_OUTPUT_TOKENS=max_output_tokens,
        LLM_INPUT_COST_PER_1M_USD=input_cost_per_1m,
        LLM_OUTPUT_COST_PER_1M_USD=output_cost_per_1m,
    )
    if variant == "A1_logs_only":
        # Override to 0 tool calls cleanly after init
        settings.llm_max_tool_calls = 0

    proxied_client = AblationSnapshotClient(snapshot_client, variant) if variant != "M3_argus_agent" else snapshot_client
    graph = build_hardening_graph(
        settings=settings,
        provider=provider,
        argus_client=proxied_client,  # type: ignore[arg-type]
    )

    init_state: dict[str, Any] = {
        "analysis_id": f"eval_{snap.get('scenario_id', 'sc')}_{variant}",
        "workflow": task_type,
        "cluster_id": snap.get("cluster_id", "security-lab"),
        "observation_window": {"window": window},
        "iteration_count": 0,
        "total_tool_calls": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "tool_calls_audit": [],
        "retrieved_evidence_ids": set(),
        "input_items": [],
        "pending_tool_calls": [],
    }
    if domain == "network":
        init_state["workload_id"] = snap["target_workload_id"]
        if snap.get("target_policy_id"):
            init_state["target_policy_id"] = snap["target_policy_id"]
    else:
        init_state["service_account_id"] = snap["target_service_account_id"]
        init_state["workload_id"] = ""

    final_state = await graph.ainvoke(init_state)  # type: ignore[arg-type]
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    in_tok = int(final_state.get("input_tokens") or 0)
    out_tok = int(final_state.get("output_tokens") or 0)
    cost = round((in_tok / 1_000_000.0) * input_cost_per_1m + (out_tok / 1_000_000.0) * output_cost_per_1m, 6)
    audit_calls = final_state.get("tool_calls_audit") or []
    tool_names = [getattr(c, "tool_name", "") for c in audit_calls]
    tool_failures = sum(1 for c in audit_calls if getattr(c, "status", "ok") != "ok")

    if final_state.get("final_status") == "failed":
        return {
            "approach": variant,
            "prompt_version": settings.prompt_version,
            "analysis_status": "failed",
            "valid_manifest": False,
            "raw_structured_output": None,
            "proposed_policy_yaml": "",
            "validation_errors": [str(final_state.get("error_message") or "failed")],
            "validation_warnings": [],
            "latency_ms": elapsed_ms,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "model_invocations": int(final_state.get("iteration_count") or 1),
            "estimated_cost_usd": cost,
            "tool_call_count": len(audit_calls),
            "tool_calls": tool_names,
            "tool_failures": tool_failures,
            "error_code": final_state.get("error_code"),
            "error_message": final_state.get("error_message"),
        }

    val = final_state.get("validation_result")
    val_valid = bool(getattr(val, "valid", False)) if val is not None else False
    val_errors = list(getattr(val, "errors", []) or []) if val is not None else []
    val_warnings = list(getattr(val, "warnings", []) or []) if val is not None else []

    proposed_yaml = str(final_state.get("proposed_policy_yaml") or "")
    raw_out: dict[str, Any] | None = None
    analysis_status = "recommendation_generated"

    if domain == "rbac" and final_state.get("rbac_llm_output") is not None:
        rbac_out = final_state["rbac_llm_output"]
        raw_out = rbac_out.model_dump(mode="json")
        analysis_status = rbac_out.analysis_status
        if not proposed_yaml and rbac_out.proposed_rules:
            _, proposed_yaml = build_rbac_manifests(
                rbac_out,
                namespace=snap.get("target_namespace", "argus-rbac-test"),
                service_account_name=snap.get("target_service_account_name", "sa"),
            )
    elif final_state.get("llm_output") is not None:
        net_out = final_state["llm_output"]
        raw_out = net_out.model_dump(mode="json")
        analysis_status = net_out.analysis_status

    return {
        "approach": variant,
        "prompt_version": settings.prompt_version,
        "analysis_status": analysis_status,
        "valid_manifest": val_valid,
        "raw_structured_output": raw_out,
        "proposed_policy_yaml": proposed_yaml,
        "validation_errors": val_errors,
        "validation_warnings": val_warnings,
        "latency_ms": elapsed_ms,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "model_invocations": int(final_state.get("iteration_count") or 1),
        "estimated_cost_usd": cost,
        "tool_call_count": len(audit_calls),
        "tool_calls": tool_names,
        "tool_failures": tool_failures,
        "error_code": None,
        "error_message": None,
    }
