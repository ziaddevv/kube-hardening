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
    RBAC_WORKFLOWS,
    StructuredLLMOutput,
    StructuredRBACLLMOutput,
    ToolCallAuditRecord,
    ValidationResult,
    workflow_domain,
)
from app.services.argus_client import ArgusAPIClient, ArgusAPIError
from app.services.sanitizer import wrap_untrusted_evidence
from app.tools.registry import ArgusToolRegistry
from app.validation.policy_validator import (
    build_policy_manifest,
    compute_policy_diff,
    validate_recommendation,
)
from app.validation.rbac_validator import (
    build_rbac_manifests,
    compute_rbac_manifest_diff,
    compute_rbac_permission_diff,
    validate_rbac_recommendation,
)

ProgressCallback = Callable[[str, str], Awaitable[None]]


def build_hardening_graph(
    *,
    settings: Settings,
    argus_client: ArgusAPIClient,
    provider: LLMProvider,
    on_progress: ProgressCallback | None = None,
):
    """Construct the unified LangGraph StateGraph supporting both NetworkPolicy workflows
    (policy_creation, policy_refinement, drift_investigation) and RBAC workflows
    (role_creation, role_refinement, rbac_drift_investigation) with bounded read-only
    tool calling and deterministic preliminary validation."""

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
        wf = state["workflow"]
        domain = workflow_domain(wf)
        if wf in ("drift_investigation", "rbac_drift_investigation") and not state.get("drift_event"):
            return {
                "final_status": "failed",
                "error_code": "missing_drift_event",
                "error_message": f"{wf} workflow requires an existing drift_event.",
            }
        return {
            "security_domain": domain,
            "iteration_count": 0,
            "total_tool_calls": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "tool_calls_audit": [],
            "retrieved_evidence_ids": set(),
            "observed_dns_names": set(),
            "observed_dns_egress": False,
            "collection_degraded": False,
            "granted_permissions": [],
            "observed_operations": [],
            "shared_role_names": set(),
            "system_role_names": set(),
            "affected_subjects": [],
        }

    async def _retrieve_rbac_context(state: HardeningAgentState) -> HardeningAgentState:
        await report("retrieving_context", "Retrieving ServiceAccount RBAC inventory, AAL, findings, and audit health from Argus API")
        cid = state["cluster_id"]
        window = state["observation_window"]
        sa_id = state.get("service_account_id")
        wid = state.get("workload_id")

        try:
            if sa_id:
                sec_ctx = await argus_client.get_service_account_security_context(sa_id, window)
            elif wid:
                wl_rbac = await argus_client.get_workload_rbac(wid, window)
                sec_ctx = wl_rbac.get("security_context") or {}
            else:
                return {
                    "final_status": "failed",
                    "error_code": "missing_service_account",
                    "error_message": "RBAC workflow requires service_account_id or workload_id.",
                }
            status_data = await argus_client.get_status(cid)
        except ArgusAPIError as exc:
            return {
                "final_status": "failed",
                "error_code": f"argus_api_{exc.status_code}",
                "error_message": str(exc),
            }

        identity = sec_ctx.get("identity") or {}
        resolved_sa_id = str(identity.get("id") or sa_id or "")
        sa_ns = str(identity.get("namespace") or "")
        sa_name = str(identity.get("name") or "")

        inv = sec_ctx.get("permission_inventory") or {}
        granted_perms = list(inv.get("granted_permissions") or [])
        roles = list(inv.get("roles") or [])
        bindings = list(inv.get("bindings") or [])
        aal = sec_ctx.get("aggregated_audit_logs") or {}
        observed_ops = list(aal.get("operations") or [])
        for bucket, default_dec in (
            ("authorized_operations", "allowed"),
            ("denied_operations", "denied"),
            ("other_operations", "unknown"),
        ):
            for op in aal.get(bucket) or []:
                if isinstance(op, dict):
                    merged = dict(op)
                    merged.setdefault("authorization_decision", default_dec)
                    observed_ops.append(merged)
        findings = list(sec_ctx.get("security_findings") or [])

        evidence_ids: set[str] = {
            f"cluster:{cid}",
            f"audit-health:{cid}",
        }
        if resolved_sa_id:
            evidence_ids.update({resolved_sa_id, f"sa:{resolved_sa_id}"})
        if wid:
            evidence_ids.add(wid)

        associated_workloads = list(identity.get("associated_workloads") or [])
        affected_subjects: list[str] = [f"ServiceAccount:{sa_ns}/{sa_name}"] if sa_name else []
        wl_name_first = ""
        for aw in associated_workloads:
            if isinstance(aw, dict):
                if aw.get("workload_id"):
                    evidence_ids.add(str(aw["workload_id"]))
                aw_name = aw.get("workload_name") or aw.get("name")
                aw_kind = aw.get("workload_kind") or aw.get("kind") or "Workload"
                if aw_name:
                    if not wl_name_first:
                        wl_name_first = str(aw_name)
                    affected_subjects.append(f"{aw_kind}:{sa_ns}/{aw_name}")

        shared_role_names: set[str] = set()
        system_role_names: set[str] = set()
        original_manifests: list[dict[str, Any]] = []
        original_yaml_parts: list[str] = []

        for gp in granted_perms:
            if isinstance(gp, dict):
                for src in gp.get("sources") or []:
                    if isinstance(src, dict):
                        if src.get("is_shared_role") and src.get("role_name"):
                            shared_role_names.add(str(src["role_name"]))
                        if src.get("is_system_role") and src.get("role_name"):
                            system_role_names.add(str(src["role_name"]))

        for r in roles:
            if not isinstance(r, dict):
                continue
            rid = str(r.get("id") or "")
            ruid = str(r.get("uid") or "")
            rname = str(r.get("name") or "")
            if rid:
                evidence_ids.update({rid, f"role:{rid}"})
            if ruid:
                evidence_ids.update({ruid, f"role:{ruid}", f"{cid}:{ruid}"})
            if r.get("shared_by_multiple_subjects") or int(r.get("bound_subjects_count") or 0) > 1:
                shared_role_names.add(rname)
            if r.get("is_system_managed") or rname.startswith("system:"):
                system_role_names.add(rname)
            raw_cfg = r.get("configuration") or r.get("raw_configuration")
            if raw_cfg and not r.get("is_system_managed"):
                original_manifests.append(raw_cfg)
                original_yaml_parts.append(yaml.safe_dump(raw_cfg, sort_keys=False, width=120).strip())

        for b in bindings:
            if not isinstance(b, dict):
                continue
            bid = str(b.get("id") or "")
            buid = str(b.get("uid") or "")
            if bid:
                evidence_ids.update({bid, f"binding:{bid}"})
            if buid:
                evidence_ids.update({buid, f"binding:{buid}", f"{cid}:{buid}"})

        # If target_role_id was explicitly provided, fetch its full manifest
        target_role_id = state.get("target_role_id")
        if target_role_id:
            try:
                role_detail = await argus_client.get_rbac_role(target_role_id)
                role_obj = role_detail.get("role") or {}
                raw_cfg = role_obj.get("configuration") or role_obj.get("raw_configuration")
                if raw_cfg:
                    original_manifests = [raw_cfg]
                    original_yaml_parts = [yaml.safe_dump(raw_cfg, sort_keys=False, width=120).strip()]
                if role_obj.get("uid"):
                    evidence_ids.update({str(role_obj["uid"]), target_role_id})
            except ArgusAPIError:
                pass

        for op in observed_ops:
            if isinstance(op, dict) and op.get("resource") and op.get("verb"):
                res = str(op["resource"])
                sub = str(op.get("subresource") or "")
                full_res = f"{res}/{sub}" if sub and "/" not in res else res
                evidence_ids.add(f"op:{op['verb']}:{full_res}")

        for f in findings:
            if isinstance(f, dict) and f.get("id"):
                evidence_ids.update({str(f["id"]), f"finding:{f['id']}"})

        drift_ev = state.get("drift_event")
        if drift_ev and drift_ev.get("drift_event_id"):
            deid = str(drift_ev["drift_event_id"])
            evidence_ids.update({deid, f"rbac-drift:{deid}"})

        audit_health = status_data.get("audit") or sec_ctx.get("collection_quality") or sec_ctx.get("audit_collection_health") or {}
        audit_degraded = (
            str(audit_health.get("status") or "unknown") not in ("active", "ok")
            or int(audit_health.get("audit_dropped_24h") or 0) > 0
        )

        bundle: dict[str, Any] = {
            "target": {
                "cluster_id": cid,
                "service_account_id": resolved_sa_id,
                "namespace": sa_ns,
                "name": sa_name,
                "shared_workload_ambiguity": bool(identity.get("shared_workload_ambiguity")),
                "associated_workloads": associated_workloads,
            },
            "observation_window": window,
            "rbac_security_context": sec_ctx,
            "audit_status": audit_health,
            "shared_roles": sorted(shared_role_names),
        }
        if drift_ev is not None:
            bundle["rbac_drift_event"] = drift_ev

        initial_text = wrap_untrusted_evidence(
            "initial_argus_rbac_context",
            bundle,
            max_chars=settings.llm_max_prompt_chars,
        )

        user_prompt = (
            f"Analyze Kubernetes ServiceAccount `{sa_ns}/{sa_name}` (`{resolved_sa_id}`) in cluster `{cid}` "
            f"for RBAC workflow `{state['workflow']}`.\n"
            f"Valid retrieved evidence IDs so far include: {sorted(evidence_ids)[:45]}.\n"
            "Call read-only Argus RBAC/workload tools ONLY if you need additional evidence (such as workload env vars "
            "via get_workload_configuration, RBAC resource history, or individual denied audit events). "
            "Otherwise return the final StructuredRBACLLMOutput JSON.\n\n"
            f"{initial_text}"
        )

        return {
            "service_account_id": resolved_sa_id,
            "service_account_namespace": sa_ns,
            "service_account_name": sa_name,
            "workload_namespace": sa_ns,
            "workload_name": wl_name_first or sa_name,
            "original_manifests": original_manifests or None,
            "original_policy_yaml": ("\n---\n".join(original_yaml_parts) + "\n") if original_yaml_parts else None,
            "granted_permissions": granted_perms,
            "observed_operations": observed_ops,
            "shared_role_names": shared_role_names,
            "system_role_names": system_role_names,
            "affected_subjects": affected_subjects,
            "retrieved_evidence_ids": evidence_ids,
            "collection_degraded": audit_degraded,
            "initial_context_text": initial_text,
            "input_items": [{"role": "user", "content": user_prompt}],
        }

    async def retrieve_initial_context_node(state: HardeningAgentState) -> HardeningAgentState:
        if state.get("final_status") == "failed":
            return {}
        if state["workflow"] in RBAC_WORKFLOWS:
            return await _retrieve_rbac_context(state)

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

        col_status = (status_data.get("collection") or {}).get("status", "unknown")
        counters = status_data.get("health_counters_24h") or {}
        degraded = (
            col_status != "active"
            or int(counters.get("hubble_stream_interruptions") or 0) > 0
            or int(counters.get("hubble_lost_events") or 0) > 0
            or int(counters.get("collector_dropped_events") or 0) > 0
            or int(counters.get("retention_gaps") or 0) > 0
        )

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

        drift_ev = state.get("drift_event")
        if drift_ev:
            if drift_ev.get("drift_event_id"):
                evidence_ids.add(str(drift_ev["drift_event_id"]))
            if drift_ev.get("src_endpoint_key"):
                evidence_ids.add(str(drift_ev["src_endpoint_key"]))
            if drift_ev.get("dst_endpoint_key"):
                evidence_ids.add(str(drift_ev["dst_endpoint_key"]))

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

        wf = state["workflow"]
        is_rbac = wf in RBAC_WORKFLOWS
        domain = "rbac" if is_rbac else "network"
        iteration = int(state.get("iteration_count", 0))
        total_calls = int(state.get("total_tool_calls", 0))
        allow_tools = total_calls < settings.llm_max_tool_calls

        stage = "analyzing_context" if iteration == 0 else "generating_recommendation"
        detail = (
            "Analyzing RBAC permissions and Aggregated Audit Logs with LLM"
            if (is_rbac and iteration == 0)
            else (
                "Analyzing workload configuration and Aggregated Network Logs with LLM"
                if iteration == 0
                else f"Synthesizing evidence after {total_calls} tool call(s)"
            )
        )
        await report(stage, detail)

        registry = ArgusToolRegistry(
            argus_client,
            cluster_id=state["cluster_id"],
            default_window=state["observation_window"],
            max_result_chars=settings.llm_max_tool_result_chars,
        )
        instructions = build_system_instructions(wf)
        schema = StructuredRBACLLMOutput.model_json_schema() if is_rbac else StructuredLLMOutput.model_json_schema()
        schema_name = "argus_structured_rbac_recommendation" if is_rbac else "argus_structured_recommendation"

        call_input_items = list(state.get("input_items") or [])
        if not allow_tools:
            call_input_items.append(
                {
                    "role": "user",
                    "content": (
                        f"Tool call budget ({settings.llm_max_tool_calls}) reached; no further tool calls are available. "
                        f"Synthesize all already-retrieved evidence now and return ONLY a single complete, concise JSON object "
                        f"matching {schema_name}."
                    ),
                }
            )

        try:
            resp = await provider.generate(
                instructions=instructions,
                input_items=call_input_items,
                tools=registry.openai_tool_definitions(domain=domain) if allow_tools else None,
                json_schema=schema,
                schema_name=schema_name,
            )
        except LLMProviderError as exc:
            return {
                "final_status": "failed",
                "error_code": exc.code,
                "error_message": str(exc),
            }

        new_in_tok = int(state.get("input_tokens", 0)) + resp.input_tokens
        new_out_tok = int(state.get("output_tokens", 0)) + resp.output_tokens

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

        if resp.parsed_json is None:
            if resp.incomplete_reason == "max_output_tokens":
                return {
                    "input_tokens": new_in_tok,
                    "output_tokens": new_out_tok,
                    "pending_tool_calls": [],
                    "final_status": "failed",
                    "error_code": "llm_output_truncated",
                    "error_message": (
                        f"LLM output was truncated at max_output_tokens ({settings.llm_max_output_tokens}) "
                        f"before completing valid JSON for {schema_name}."
                    ),
                }
            reason_suffix = f" (status=incomplete, reason={resp.incomplete_reason})" if resp.incomplete_reason else ""
            return {
                "input_tokens": new_in_tok,
                "output_tokens": new_out_tok,
                "pending_tool_calls": [],
                "final_status": "failed",
                "error_code": "invalid_model_output",
                "error_message": f"LLM did not return a valid JSON object matching {schema_name}.{reason_suffix}",
            }

        if is_rbac:
            try:
                parsed_rbac = StructuredRBACLLMOutput.model_validate(resp.parsed_json)
            except ValidationError as exc:
                return {
                    "input_tokens": new_in_tok,
                    "output_tokens": new_out_tok,
                    "pending_tool_calls": [],
                    "final_status": "failed",
                    "error_code": "schema_validation_failed",
                    "error_message": f"LLM JSON output violated StructuredRBACLLMOutput schema: {exc.errors()[0]['msg']}",
                }
            return {
                "rbac_llm_output": parsed_rbac,
                "pending_tool_calls": [],
                "iteration_count": iteration + 1,
                "input_tokens": new_in_tok,
                "output_tokens": new_out_tok,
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

        if state["workflow"] in RBAC_WORKFLOWS:
            rbac_out = state.get("rbac_llm_output")
            if rbac_out is None:
                return {
                    "final_status": "failed",
                    "error_code": "missing_llm_output",
                    "error_message": "Agent concluded without producing a structured RBAC recommendation.",
                }

            await report("validating_recommendation", "Constructing deterministic RBAC manifests and running preliminary validation")
            sa_ns = state.get("service_account_namespace") or "default"
            sa_name = state.get("service_account_name") or "default"
            manifests, manifest_yaml = build_rbac_manifests(
                rbac_out,
                namespace=sa_ns,
                service_account_name=sa_name,
                include_role_binding=True,
            )
            diff_text = compute_rbac_manifest_diff(state.get("original_policy_yaml"), manifest_yaml)
            perm_diff = compute_rbac_permission_diff(
                granted_permissions=list(state.get("granted_permissions") or []),
                observed_operations=list(state.get("observed_operations") or []),
                proposed_rules=rbac_out.proposed_rules,
                namespace=sa_ns,
            )
            val_result = validate_rbac_recommendation(
                output=rbac_out,
                manifests=manifests,
                manifest_yaml=manifest_yaml,
                workflow=state["workflow"],
                target_namespace=sa_ns,
                target_sa_name=sa_name,
                retrieved_evidence_ids=state.get("retrieved_evidence_ids") or set(),
                granted_permissions=list(state.get("granted_permissions") or []),
                observed_operations=list(state.get("observed_operations") or []),
                shared_role_names=state.get("shared_role_names") or set(),
                system_role_names=state.get("system_role_names") or set(),
                audit_degraded=bool(state.get("collection_degraded", False)),
            )
            final_status = "insufficient_evidence" if rbac_out.analysis_status == "insufficient_evidence" else "completed"
            affected = rbac_out.affected_subjects or list(state.get("affected_subjects") or [])

            return {
                "proposed_manifests": manifests,
                "proposed_policy": manifests[0] if manifests else None,
                "proposed_policy_yaml": manifest_yaml,
                "policy_diff": diff_text,
                "proposed_permissions": [r.model_dump() for r in rbac_out.proposed_rules],
                "permission_diff": perm_diff,
                "affected_subjects": affected,
                "validation_result": val_result,
                "final_status": final_status,
            }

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

        final_status = "insufficient_evidence" if llm_out.analysis_status == "insufficient_evidence" else "completed"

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
