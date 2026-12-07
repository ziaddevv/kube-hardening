from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import yaml
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError

from app.agents.state import HardeningAgentState
from app.config import Settings
from app.prompts.templates import build_system_instructions
from app.providers.base import LLMProvider, LLMProviderError
from app.schemas.models import (
    StructuredLLMOutput,
    ToolCallAuditRecord,
    ValidationResult,
)
from app.services.argus_client import ArgusAPIClient, ArgusAPIError
from app.services.sanitizer import wrap_untrusted_evidence
from app.tools.registry import ArgusToolRegistry
from app.validation.policy_validator import (
    build_policy_manifest,
    compute_policy_diff,
    validate_recommendation,
)

ProgressCallback = Callable[[str, str], Awaitable[None]]


def build_hardening_graph(
    *,
    settings: Settings,
    argus_client: ArgusAPIClient,
    provider: LLMProvider,
    on_progress: ProgressCallback | None = None,
):
    """Construct the single LangGraph StateGraph supporting Policy Creation, Policy Refinement,
    and Drift Investigation with bounded tool calling and deterministic validation."""

    async def report(stage: str, detail: str) -> None:
        if on_progress is not None:
            await on_progress(stage, detail)

    async def validate_request_node(state: HardeningAgentState) -> HardeningAgentState:
        await report("validating_request", "Validating workflow scope and LLM provider readiness")
        if not provider.is_configured:
            return {
                "final_status": "failed",
                "error_code": "llm_provider_not_configured",
                "error_message": "LLM provider credentials are not configured.",
            }
        if state["workflow"] == "drift_investigation" and not state.get("drift_event"):
            return {
                "final_status": "failed",
                "error_code": "missing_drift_event",
                "error_message": "drift_investigation workflow requires an existing drift_event.",
            }
        return {
            "iteration_count": 0,
            "total_tool_calls": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "tool_calls_audit": [],
            "retrieved_evidence_ids": set(),
            "observed_dns_names": set(),
            "observed_dns_egress": False,
            "collection_degraded": False,
        }

    async def retrieve_initial_context_node(state: HardeningAgentState) -> HardeningAgentState:
        if state.get("final_status") == "failed":
            return {}

        await report("retrieving_context", "Retrieving workload configuration, ANL, policies, and health from Argus API")
        wid = state["workload_id"]
        cid = state["cluster_id"]
        window = state["observation_window"]

        try:
            sec_ctx = await argus_client.get_workload_security_context(wid, window)
            status_data = await argus_client.get_status(cid)
        except ArgusAPIError as exc:
            return {
                "final_status": "failed",
                "error_code": f"argus_api_{exc.status_code}",
                "error_message": str(exc),
            }

        wl = sec_ctx.get("workload") or {}
        wl_ns = str(wl.get("namespace") or "")
        wl_name = str(wl.get("name") or "")
        wl_labels: dict[str, str] = dict(wl.get("labels") or {})

        # Collect grounded evidence IDs from initial retrieval (both prefixed and bare UIDs/RVs)
        evidence_ids: set[str] = {wid, f"cluster:{cid}", f"health:{cid}"}
        if wl.get("controller_uid"):
            cuid = str(wl["controller_uid"])
            evidence_ids.update({cuid, f"{cid}:{cuid}"})
        for pod in sec_ctx.get("associated_pods") or []:
            if pod.get("uid"):
                puid = str(pod["uid"])
                evidence_ids.update({f"pod:{puid}", puid, f"{cid}:{puid}"})
        for svc in sec_ctx.get("candidate_services") or []:
            if svc.get("uid"):
                suid = str(svc["uid"])
                evidence_ids.update({f"svc:{suid}", suid, f"{cid}:{suid}"})
        for pol in sec_ctx.get("candidate_policies") or []:
            if pol.get("uid"):
                pol_uid = str(pol["uid"])
                evidence_ids.update({f"policy:{pol_uid}", pol_uid, f"{cid}:{pol_uid}"})
        for hist in sec_ctx.get("configuration_history") or []:
            if hist.get("resource_version"):
                rv = str(hist["resource_version"])
                evidence_ids.update({f"rv:{rv}", rv})

        anl = sec_ctx.get("aggregated_network_logs") or {}
        observed_dns: set[str] = set()
        observed_dns_egress = False
        for bucket_name in (
            "inbound",
            "outbound",
            "external_destinations",
            "infrastructure",
            "dropped_attempts",
            "unresolved_relationships",
        ):
            for entry in anl.get(bucket_name) or []:
                if not isinstance(entry, dict):
                    continue
                if entry.get("endpoint_key"):
                    evidence_ids.add(str(entry["endpoint_key"]))
                for dn in entry.get("observed_dns_names") or []:
                    if dn:
                        observed_dns.add(str(dn))
                if entry.get("destination_port") == 53:
                    observed_dns_egress = True

        # Check collection degradation
        col_status = (status_data.get("collection") or {}).get("status", "unknown")
        counters = status_data.get("health_counters_24h") or {}
        degraded = (
            col_status != "active"
            or int(counters.get("hubble_stream_interruptions") or 0) > 0
            or int(counters.get("hubble_lost_events") or 0) > 0
            or int(counters.get("collector_dropped_events") or 0) > 0
            or int(counters.get("retention_gaps") or 0) > 0
        )

        # Fetch original policy for policy_refinement (if provided or first candidate policy)
        original_policy: dict[str, Any] | None = None
        original_policy_yaml: str | None = None
        target_policy_id = state.get("target_policy_id")
        if not target_policy_id and state["workflow"] == "policy_refinement":
            cand = sec_ctx.get("candidate_policies") or []
            if cand and cand[0].get("uid"):
                target_policy_id = f"{cid}:{cand[0]['uid']}"

        if target_policy_id:
            try:
                pol_detail = await argus_client.get_network_policy(target_policy_id)
                original_policy = pol_detail.get("configuration") or pol_detail
                if original_policy:
                    original_policy_yaml = yaml.safe_dump(original_policy, sort_keys=False, width=120)
                evidence_ids.add(target_policy_id)
                if pol_detail.get("uid"):
                    evidence_ids.add(str(pol_detail["uid"]))
            except ArgusAPIError:
                original_policy = None

        # Add drift event evidence if present
        drift_ev = state.get("drift_event")
        if drift_ev:
            if drift_ev.get("drift_event_id"):
                evidence_ids.add(str(drift_ev["drift_event_id"]))
            if drift_ev.get("src_endpoint_key"):
                evidence_ids.add(str(drift_ev["src_endpoint_key"]))
            if drift_ev.get("dst_endpoint_key"):
                evidence_ids.add(str(drift_ev["dst_endpoint_key"]))

        # Assemble sanitized initial context prompt within configured char budget
        bundle: dict[str, Any] = {
            "target": {
                "cluster_id": cid,
                "workload_id": wid,
                "namespace": wl_ns,
                "name": wl_name,
                "kind": wl.get("kind"),
                "labels": wl_labels,
            },
            "observation_window": window,
            "workload_security_context": sec_ctx,
            "collection_status": {
                "collection": status_data.get("collection"),
                "inventory": status_data.get("inventory"),
                "processing": status_data.get("processing"),
                "historical_coverage": status_data.get("historical_coverage"),
                "health_counters_24h": counters,
            },
        }
        if original_policy is not None:
            bundle["target_existing_policy"] = {
                "policy_id": target_policy_id,
                "configuration": original_policy,
            }
        if drift_ev is not None:
            bundle["drift_event"] = drift_ev

        initial_text = wrap_untrusted_evidence(
            "initial_argus_context",
            bundle,
            max_chars=settings.llm_max_prompt_chars,
        )

        user_prompt = (
            f"Analyze workload `{wl_ns}/{wl_name}` (`{wid}`) in cluster `{cid}` for workflow `{state['workflow']}`.\n"
            f"Valid retrieved evidence IDs so far include: {sorted(evidence_ids)[:40]}.\n"
            "Call read-only Argus tools ONLY if you need additional evidence (such as peer workload labels, "
            "resource history, edge flow details, or other policies). Otherwise return the final StructuredLLMOutput JSON.\n\n"
            f"{initial_text}"
        )

        return {
            "workload_namespace": wl_ns,
            "workload_name": wl_name,
            "workload_labels": wl_labels,
            "original_policy": original_policy,
            "original_policy_yaml": original_policy_yaml,
            "retrieved_evidence_ids": evidence_ids,
            "observed_dns_names": observed_dns,
            "observed_dns_egress": observed_dns_egress,
            "collection_degraded": degraded,
            "initial_context_text": initial_text,
            "input_items": [{"role": "user", "content": user_prompt}],
        }

    async def llm_analysis_node(state: HardeningAgentState) -> HardeningAgentState:
        if state.get("final_status") == "failed":
            return {}

        iteration = int(state.get("iteration_count", 0))
        total_calls = int(state.get("total_tool_calls", 0))
        allow_tools = total_calls < settings.llm_max_tool_calls

        stage = "analyzing_context" if iteration == 0 else "generating_recommendation"
        detail = (
            "Analyzing workload configuration and Aggregated Network Logs with LLM"
            if iteration == 0
            else f"Synthesizing evidence after {total_calls} tool call(s)"
        )
        await report(stage, detail)

        registry = ArgusToolRegistry(
            argus_client,
            cluster_id=state["cluster_id"],
            default_window=state["observation_window"],
            max_result_chars=settings.llm_max_tool_result_chars,
        )
        instructions = build_system_instructions(state["workflow"])
        schema = StructuredLLMOutput.model_json_schema()

        try:
            resp = await provider.generate(
                instructions=instructions,
                input_items=list(state.get("input_items") or []),
                tools=registry.openai_tool_definitions() if allow_tools else None,
                json_schema=schema,
                schema_name="argus_structured_recommendation",
            )
        except LLMProviderError as exc:
            return {
                "final_status": "failed",
                "error_code": exc.code,
                "error_message": str(exc),
            }

        new_in_tok = int(state.get("input_tokens", 0)) + resp.input_tokens
        new_out_tok = int(state.get("output_tokens", 0)) + resp.output_tokens

        # If model requested tool calls and we still have budget, pass them to execute_tools
        if resp.tool_calls and allow_tools:
            remaining = settings.llm_max_tool_calls - total_calls
            bounded_calls = resp.tool_calls[:remaining]
            updated_items = list(state.get("input_items") or []) + list(resp.raw_output_items[:remaining])
            return {
                "input_items": updated_items,
                "pending_tool_calls": [
                    {"call_id": tc.call_id, "name": tc.name, "arguments": tc.arguments}
                    for tc in bounded_calls
                ],
                "iteration_count": iteration + 1,
                "input_tokens": new_in_tok,
                "output_tokens": new_out_tok,
            }

        # Otherwise parse the structured recommendation JSON
        if resp.parsed_json is None:
            return {
                "input_tokens": new_in_tok,
                "output_tokens": new_out_tok,
                "pending_tool_calls": [],
                "final_status": "failed",
                "error_code": "invalid_model_output",
                "error_message": "LLM did not return a valid JSON object matching StructuredLLMOutput.",
            }

        try:
            parsed = StructuredLLMOutput.model_validate(resp.parsed_json)
        except ValidationError as exc:
            return {
                "input_tokens": new_in_tok,
                "output_tokens": new_out_tok,
                "pending_tool_calls": [],
                "final_status": "failed",
                "error_code": "schema_validation_failed",
                "error_message": f"LLM JSON output violated StructuredLLMOutput schema: {exc.errors()[0]['msg']}",
            }

        return {
            "llm_output": parsed,
            "pending_tool_calls": [],
            "iteration_count": iteration + 1,
            "input_tokens": new_in_tok,
            "output_tokens": new_out_tok,
        }

    async def execute_tools_node(state: HardeningAgentState) -> HardeningAgentState:
        pending = list(state.get("pending_tool_calls") or [])
        if not pending:
            return {}

        names = ", ".join(tc["name"] for tc in pending)
        await report("investigating_tools", f"Executing read-only Argus tools: {names}")

        registry = ArgusToolRegistry(
            argus_client,
            cluster_id=state["cluster_id"],
            default_window=state["observation_window"],
            max_result_chars=settings.llm_max_tool_result_chars,
        )

        audit = list(state.get("tool_calls_audit") or [])
        evidence_ids = set(state.get("retrieved_evidence_ids") or set())
        items = list(state.get("input_items") or [])
        total_calls = int(state.get("total_tool_calls", 0))

        for tc in pending:
            res = await registry.execute(tc["name"], tc.get("arguments") or {})
            total_calls += 1
            evidence_ids.update(res.evidence_ids)
            audit.append(
                ToolCallAuditRecord(
                    sequence_no=total_calls,
                    tool_name=res.tool_name,
                    sanitized_args=res.sanitized_args,
                    status=res.status,  # type: ignore[arg-type]
                    evidence_references=res.evidence_ids[:25],
                    result_summary=res.summary,
                    duration_ms=res.duration_ms,
                    error_message=res.error_message,
                    created_at=datetime.now(timezone.utc),
                )
            )
            items.append(
                {
                    "type": "function_call_output",
                    "call_id": tc["call_id"],
                    "output": res.output_text,
                }
            )

        return {
            "input_items": items,
            "pending_tool_calls": [],
            "tool_calls_audit": audit,
            "total_tool_calls": total_calls,
            "retrieved_evidence_ids": evidence_ids,
        }

    async def validate_output_node(state: HardeningAgentState) -> HardeningAgentState:
        if state.get("final_status") == "failed":
            return {}

        llm_out = state.get("llm_output")
        if llm_out is None:
            return {
                "final_status": "failed",
                "error_code": "missing_llm_output",
                "error_message": "Agent concluded without producing a structured recommendation.",
            }

        await report("validating_recommendation", "Constructing deterministic manifest and running preliminary validation")
        manifest, manifest_yaml = build_policy_manifest(
            llm_out,
            namespace=state.get("workload_namespace") or "default",
            workload_name=state.get("workload_name") or "workload",
        )
        diff_text = compute_policy_diff(state.get("original_policy_yaml"), manifest_yaml)

        val_result: ValidationResult = validate_recommendation(
            output=llm_out,
            manifest=manifest,
            manifest_yaml=manifest_yaml,
            target_namespace=state.get("workload_namespace") or "default",
            target_workload_labels=state.get("workload_labels") or {},
            retrieved_evidence_ids=state.get("retrieved_evidence_ids") or set(),
            observed_dns_names=state.get("observed_dns_names") or set(),
            observed_dns_egress=bool(state.get("observed_dns_egress", False)),
            collection_degraded=bool(state.get("collection_degraded", False)),
        )

        if llm_out.analysis_status == "insufficient_evidence":
            final_status = "insufficient_evidence"
        elif not val_result.valid:
            final_status = "completed"  # Analysis completed; recommendation carries analysis_status=validation_failed
        else:
            final_status = "completed"

        return {
            "proposed_policy": manifest,
            "proposed_policy_yaml": manifest_yaml,
            "policy_diff": diff_text,
            "validation_result": val_result,
            "final_status": final_status,
        }

    def route_after_validate(state: HardeningAgentState) -> str:
        return END if state.get("final_status") == "failed" else "retrieve_initial_context"

    def route_after_context(state: HardeningAgentState) -> str:
        return END if state.get("final_status") == "failed" else "llm_analysis"

    def route_after_llm(state: HardeningAgentState) -> str:
        if state.get("final_status") == "failed":
            return END
        if state.get("pending_tool_calls"):
            return "execute_tools"
        return "validate_output"

    builder = StateGraph(HardeningAgentState)
    builder.add_node("validate_request", validate_request_node)
    builder.add_node("retrieve_initial_context", retrieve_initial_context_node)
    builder.add_node("llm_analysis", llm_analysis_node)
    builder.add_node("execute_tools", execute_tools_node)
    builder.add_node("validate_output", validate_output_node)

    builder.add_edge(START, "validate_request")
    builder.add_conditional_edges("validate_request", route_after_validate, {END: END, "retrieve_initial_context": "retrieve_initial_context"})
    builder.add_conditional_edges("retrieve_initial_context", route_after_context, {END: END, "llm_analysis": "llm_analysis"})
    builder.add_conditional_edges("llm_analysis", route_after_llm, {END: END, "execute_tools": "execute_tools", "validate_output": "validate_output"})
    builder.add_edge("execute_tools", "llm_analysis")
    builder.add_edge("validate_output", END)

    return builder.compile()
