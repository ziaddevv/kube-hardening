"""
Approach M2 — KubeGuard-Inspired Fixed 2-Step Prompt Chaining (NetworkPolicy & RBAC).

Distinction from original KubeGuard (arXiv:2509.04191):
  This is a KubeGuard-inspired fixed prompt-chaining baseline adapted to Argus's structured JSON
  recommendation schema, deterministic manifest compiler, and frozen snapshot evidence.
  - Step 1 (Evidence & Dependency Analysis): Given predetermined workload configuration +
    aggregated runtime logs (ANL or AAL) + existing policies/roles, synthesize a structured
    security analysis of required vs unnecessary permissions (NO dynamic agent tool calls).
  - Step 2 (Policy Synthesis): Given Step 1's analysis and the same predetermined evidence,
    emit the final StructuredLLMOutput or StructuredRBACLLMOutput JSON.
  - Optional `matched_extra_evidence` supports the fair-comparison control `M2_matched_evidence`,
    supplying the exact additional evidence retrieved by M3 to isolate evidence-availability
    effects from agentic-orchestration effects.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

# Allow importing hardening-engine/app cleanly when invoked from repo root
_ENGINE_DIR = str(Path(__file__).resolve().parent.parent.parent / "hardening-engine")
if _ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ENGINE_DIR)

from pydantic import ValidationError  # noqa: E402

from app.prompts.templates import build_system_instructions  # noqa: E402
from app.providers.base import LLMProvider, LLMProviderError  # noqa: E402
from app.schemas.models import StructuredLLMOutput, StructuredRBACLLMOutput  # noqa: E402
from app.services.sanitizer import wrap_untrusted_evidence  # noqa: E402
from app.validation.policy_validator import build_policy_manifest, validate_recommendation  # noqa: E402
from app.validation.rbac_validator import build_rbac_manifests, validate_rbac_recommendation  # noqa: E402

M2_PROMPT_VERSION = "v1.0.0-kubeguard-inspired-chain"


def _estimate_cost(in_tok: int, out_tok: int, in_rate: float = 2.50, out_rate: float = 10.00) -> float:
    return round((in_tok / 1_000_000.0) * in_rate + (out_tok / 1_000_000.0) * out_rate, 6)


def _collect_network_evidence_ids(snapshot: dict[str, Any], sec: dict[str, Any]) -> set[str]:
    wl_id = snapshot["target_workload_id"]
    ids: set[str] = {wl_id, f"health:{snapshot.get('cluster_id', 'security-lab')}"}
    wl = sec.get("workload") or {}
    cfg = sec.get("configuration") or (snapshot.get("workload_configs") or {}).get(wl_id) or {}
    if wl.get("id"):
        ids.add(str(wl["id"]))
    for rv_src in (wl.get("resource_version"), cfg.get("resource_version"), ((cfg.get("resource") or {}).get("metadata") or {}).get("resourceVersion")):
        if rv_src:
            ids.add(f"rv:{rv_src}")
            ids.add(str(rv_src))
    for s in sec.get("candidate_services") or []:
        if s.get("uid"):
            ids.add(f"svc:{s['uid']}")
            ids.add(str(s["uid"]))
    for p in sec.get("candidate_policies") or []:
        if p.get("uid"):
            ids.add(f"pol:{p['uid']}")
            ids.add(str(p["uid"]))
    anl = sec.get("aggregated_network_logs") or {}
    for bucket in ("inbound", "outbound", "infrastructure", "external_destinations"):
        for e in anl.get(bucket) or []:
            if e.get("endpoint_key"):
                ids.add(str(e["endpoint_key"]))
            if e.get("edge_id"):
                ids.add(str(e["edge_id"]))
    for wdoc in (snapshot.get("workloads_by_namespace") or {}).values():
        for w in (wdoc or {}).get("workloads") or []:
            if w.get("id"):
                ids.add(str(w["id"]))
    return ids


async def run_m2_network(
    *,
    snapshot: dict[str, Any],
    provider: LLMProvider,
    task_type: str = "policy_creation",
    window: str = "15m",
    matched_extra_evidence: dict[str, Any] | None = None,
    input_cost_per_1m: float = 2.50,
    output_cost_per_1m: float = 10.00,
) -> dict[str, Any]:
    t0 = time.monotonic()
    wl_id = snapshot["target_workload_id"]
    sec = (snapshot.get("security_contexts") or {}).get(wl_id) or {}
    wl = sec.get("workload") or {}
    ns = str(wl.get("namespace") or snapshot.get("target_namespace") or "boutique")
    name = str(wl.get("name") or snapshot.get("target_workload_name") or "workload")
    labels = dict(wl.get("labels") or {"app": name})

    by_win = (snapshot.get("anl_by_window") or {}).get(wl_id) or {}
    anl_wrap = by_win.get(window) or by_win.get("15m") or sec.get("aggregated_network_logs") or {}
    anl = anl_wrap.get("anl") if isinstance(anl_wrap.get("anl"), dict) else anl_wrap

    # Predefined evidence bundle ONLY (target config + ANL + candidate policies + concise namespace workload labels;
    # NO dynamic tools to inspect peer Deployment configs, peer Service targetPorts, raw flows, or history)
    ns_labels: dict[str, list[dict[str, Any]]] = {}
    for wns, wdoc in (snapshot.get("workloads_by_namespace") or {}).items():
        ns_labels[wns] = [
            {"id": w.get("id"), "name": w.get("name"), "kind": w.get("kind"), "labels": w.get("labels") or {}}
            for w in (wdoc or {}).get("workloads") or []
        ]
    predetermined_bundle: dict[str, Any] = {
        "cluster_id": snapshot.get("cluster_id", "security-lab"),
        "target_workload": wl,
        "workload_configuration": sec.get("configuration") or (snapshot.get("workload_configs") or {}).get(wl_id) or {},
        "associated_pods": sec.get("associated_pods") or [],
        "candidate_services": sec.get("candidate_services") or [],
        "candidate_policies": sec.get("candidate_policies") or [],
        "namespace_workload_labels": ns_labels,
        "aggregated_network_logs": anl,
    }
    if matched_extra_evidence:
        predetermined_bundle["matched_agent_retrieved_evidence"] = matched_extra_evidence

    evidence_text = wrap_untrusted_evidence("predetermined_network_context", predetermined_bundle, max_chars=44000)
    instructions = build_system_instructions(task_type)  # type: ignore[arg-type]

    total_in = 0
    total_out = 0
    invocations = 0

    # ---- Step 1: Fixed Analysis Prompt (KubeGuard-inspired Chain Step 1) ----
    step1_prompt = (
        f"Workflow: {task_type} (Fixed Prompt Chain — Step 1 of 2: Dependency & Security Analysis).\n"
        "You have NO interactive tools. Analyze ONLY the predetermined evidence below.\n"
        "Identify: (1) required ingress & egress dependencies justified by BOTH configuration and runtime logs, "
        "(2) legitimate configured dependencies missing from the observation window, "
        "(3) observed traffic that lacks configuration justification and may be unauthorized (e.g. IMDS/unexpected peers), "
        "and (4) excessive permissions in any existing policy.\n"
        "Return a concise structured JSON summary with keys: required_ingress, required_egress, suspicious_or_excluded, notes.\n\n"
        + evidence_text
    )
    step1_schema = {
        "type": "object",
        "properties": {
            "required_ingress": {"type": "array", "items": {"type": "string"}},
            "required_egress": {"type": "array", "items": {"type": "string"}},
            "suspicious_or_excluded": {"type": "array", "items": {"type": "string"}},
            "notes": {"type": "string"},
        },
        "required": ["required_ingress", "required_egress", "suspicious_or_excluded", "notes"],
    }
    try:
        r1 = await provider.generate(
            instructions=instructions,
            input_items=[{"role": "user", "content": step1_prompt}],
            tools=None,
            json_schema=step1_schema,
            schema_name="kubeguard_chain_step1_network",
        )
        invocations += 1
        total_in += r1.input_tokens
        total_out += r1.output_tokens
    except LLMProviderError as exc:
        return _failed_m2("M2_matched_evidence" if matched_extra_evidence else "M2_kubeguard_chain", exc.code, str(exc), t0, total_in, total_out, invocations)

    # ---- Step 2: Fixed Structured Policy Synthesis Prompt (Chain Step 2) ----
    step2_prompt = (
        f"Workflow: {task_type} (Fixed Prompt Chain — Step 2 of 2: Policy Synthesis).\n"
        "Using your Step 1 analysis and the predetermined evidence, generate the final least-privilege "
        "Kubernetes NetworkPolicy recommendation JSON matching argus_structured_recommendation.\n"
        "Do NOT allow unexplained link-local or unauthorized peers. Use exact target pod selector labels.\n\n"
        f"Step 1 Analysis:\n{r1.text}\n\n{evidence_text}"
    )
    schema = StructuredLLMOutput.model_json_schema()
    try:
        r2 = await provider.generate(
            instructions=instructions,
            input_items=[{"role": "user", "content": step2_prompt}],
            tools=None,
            json_schema=schema,
            schema_name="argus_structured_recommendation",
        )
        invocations += 1
        total_in += r2.input_tokens
        total_out += r2.output_tokens
    except LLMProviderError as exc:
        return _failed_m2("M2_matched_evidence" if matched_extra_evidence else "M2_kubeguard_chain", exc.code, str(exc), t0, total_in, total_out, invocations)

    approach_name = "M2_matched_evidence" if matched_extra_evidence else "M2_kubeguard_chain"
    if r2.parsed_json is None:
        code = "llm_output_truncated" if r2.incomplete_reason == "max_output_tokens" else "invalid_model_output"
        return _failed_m2(approach_name, code, f"Step 2 returned no valid JSON ({r2.incomplete_reason or 'parse_failed'}).", t0, total_in, total_out, invocations)

    try:
        parsed = StructuredLLMOutput.model_validate(r2.parsed_json)
    except ValidationError as exc:
        return _failed_m2(approach_name, "schema_validation_failed", str(exc.errors()[0]["msg"]), t0, total_in, total_out, invocations)

    manifest, manifest_yaml = build_policy_manifest(parsed, namespace=ns, workload_name=name)
    ev_ids = _collect_network_evidence_ids(snapshot, sec)
    val = validate_recommendation(
        output=parsed,
        manifest=manifest,
        manifest_yaml=manifest_yaml,
        target_namespace=ns,
        target_workload_labels=labels,
        retrieved_evidence_ids=ev_ids,
        observed_dns_names=set(),
        observed_dns_egress=True,
        collection_degraded=False,
    )
    return {
        "approach": approach_name,
        "prompt_version": M2_PROMPT_VERSION,
        "analysis_status": parsed.analysis_status,
        "valid_manifest": val.valid,
        "raw_structured_output": parsed.model_dump(mode="json"),
        "proposed_policy_yaml": manifest_yaml or "",
        "validation_errors": val.errors,
        "validation_warnings": val.warnings,
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "input_tokens": total_in,
        "output_tokens": total_out,
        "model_invocations": invocations,
        "estimated_cost_usd": _estimate_cost(total_in, total_out, input_cost_per_1m, output_cost_per_1m),
        "tool_call_count": 0,
        "error_code": None,
        "error_message": None,
    }


async def run_m2_rbac(
    *,
    snapshot: dict[str, Any],
    provider: LLMProvider,
    task_type: str = "role_creation",
    window: str = "24h",
    matched_extra_evidence: dict[str, Any] | None = None,
    input_cost_per_1m: float = 2.50,
    output_cost_per_1m: float = 10.00,
) -> dict[str, Any]:
    t0 = time.monotonic()
    sa_id = snapshot["target_service_account_id"]
    ns = str(snapshot.get("target_namespace") or "argus-rbac-test")
    sa_name = str(snapshot.get("target_service_account_name") or sa_id.split(":")[-1])
    sec = (snapshot.get("sa_security_contexts") or {}).get(sa_id) or {}
    by_win = (snapshot.get("sa_aal_by_window") or {}).get(sa_id) or {}
    aal_doc = by_win.get(window) or by_win.get("24h") or sec.get("aggregated_audit_logs") or {}

    # Predefined KubeGuard-style RBAC context (SA permissions + AAL + associated workload summary; NO dynamic tools)
    predetermined_bundle: dict[str, Any] = {
        "cluster_id": snapshot.get("cluster_id", "security-lab"),
        "service_account_id": sa_id,
        "namespace": ns,
        "service_account_name": sa_name,
        "granted_permissions": (snapshot.get("sa_permissions") or {}).get(sa_id) or {},
        "bindings": (snapshot.get("sa_bindings") or {}).get(sa_id) or {},
        "associated_workloads": (snapshot.get("sa_workloads") or {}).get(sa_id) or {},
        "aggregated_audit_logs": aal_doc,
    }
    if matched_extra_evidence:
        predetermined_bundle["matched_agent_retrieved_evidence"] = matched_extra_evidence

    evidence_text = wrap_untrusted_evidence("predetermined_rbac_context", predetermined_bundle, max_chars=44000)
    instructions = build_system_instructions(task_type)  # type: ignore[arg-type]

    total_in = 0
    total_out = 0
    invocations = 0
    approach_name = "M2_matched_evidence" if matched_extra_evidence else "M2_kubeguard_chain"

    step1_prompt = (
        f"Workflow: {task_type} (Fixed Prompt Chain — Step 1 of 2: RBAC Permission Audit).\n"
        "You have NO interactive tools. Analyze ONLY the predetermined evidence below.\n"
        "Identify: (1) required authorized API operations, (2) denied operations that must NEVER be granted, "
        "(3) excessive unused permissions in existing roles, and (4) any shared-role or unobserved-permission caveats.\n"
        "Return a concise JSON object with keys: required_ops, denied_excluded, excessive_to_remove, caveats.\n\n"
        + evidence_text
    )
    step1_schema = {
        "type": "object",
        "properties": {
            "required_ops": {"type": "array", "items": {"type": "string"}},
            "denied_excluded": {"type": "array", "items": {"type": "string"}},
            "excessive_to_remove": {"type": "array", "items": {"type": "string"}},
            "caveats": {"type": "string"},
        },
        "required": ["required_ops", "denied_excluded", "excessive_to_remove", "caveats"],
    }
    try:
        r1 = await provider.generate(
            instructions=instructions,
            input_items=[{"role": "user", "content": step1_prompt}],
            tools=None,
            json_schema=step1_schema,
            schema_name="kubeguard_chain_step1_rbac",
        )
        invocations += 1
        total_in += r1.input_tokens
        total_out += r1.output_tokens
    except LLMProviderError as exc:
        return _failed_m2(approach_name, exc.code, str(exc), t0, total_in, total_out, invocations)

    step2_prompt = (
        f"Workflow: {task_type} (Fixed Prompt Chain — Step 2 of 2: Least-Privilege Role Synthesis).\n"
        "Generate the final namespaced Role/RoleBinding recommendation JSON matching argus_structured_rbac_recommendation.\n"
        "NEVER grant denied operations, wildcards (*), secrets, or modify shared roles in place.\n\n"
        f"Step 1 Analysis:\n{r1.text}\n\n{evidence_text}"
    )
    schema = StructuredRBACLLMOutput.model_json_schema()
    try:
        r2 = await provider.generate(
            instructions=instructions,
            input_items=[{"role": "user", "content": step2_prompt}],
            tools=None,
            json_schema=schema,
            schema_name="argus_structured_rbac_recommendation",
        )
        invocations += 1
        total_in += r2.input_tokens
        total_out += r2.output_tokens
    except LLMProviderError as exc:
        return _failed_m2(approach_name, exc.code, str(exc), t0, total_in, total_out, invocations)

    if r2.parsed_json is None:
        code = "llm_output_truncated" if r2.incomplete_reason == "max_output_tokens" else "invalid_model_output"
        return _failed_m2(approach_name, code, f"Step 2 returned no valid JSON ({r2.incomplete_reason or 'parse_failed'}).", t0, total_in, total_out, invocations)

    try:
        parsed = StructuredRBACLLMOutput.model_validate(r2.parsed_json)
    except ValidationError as exc:
        return _failed_m2(approach_name, "schema_validation_failed", str(exc.errors()[0]["msg"]), t0, total_in, total_out, invocations)

    manifests, manifest_yaml = build_rbac_manifests(parsed, namespace=ns, service_account_name=sa_name)
    auth_ops = list(aal_doc.get("authorized_operations") or [])
    denied_ops = list(aal_doc.get("denied_operations") or [])
    obs_ops = [
        {**op, "authorization_decision": "allowed"} for op in auth_ops
    ] + [
        {**op, "authorization_decision": "denied"} for op in denied_ops
    ]
    ev_ids = {sa_id, f"sa:{sa_id}", f"health:{snapshot.get('cluster_id', 'security-lab')}"}
    for r in (snapshot.get("roles") or {}).get("roles") or []:
        if r.get("id"):
            ev_ids.add(str(r["id"]))
        if r.get("uid"):
            ev_ids.add(f"role:{r['uid']}")
            ev_ids.add(str(r["uid"]))
    for b in (snapshot.get("bindings") or {}).get("bindings") or []:
        if b.get("id"):
            ev_ids.add(str(b["id"]))
        if b.get("uid"):
            ev_ids.add(f"binding:{b['uid']}")
            ev_ids.add(str(b["uid"]))
    for w in ((snapshot.get("sa_workloads") or {}).get(sa_id) or {}).get("workloads") or []:
        if w.get("workload_id"):
            ev_ids.add(str(w["workload_id"]))
    for op in obs_ops:
        res = str(op.get("resource") or "").lower()
        verb = str(op.get("verb") or "").lower()
        if res and verb:
            ev_ids.add(f"op:{verb}:{res}")
    granted_list = ((snapshot.get("sa_permissions") or {}).get(sa_id) or {}).get("granted_permissions") or []
    val = validate_rbac_recommendation(
        output=parsed,
        manifests=manifests,
        manifest_yaml=manifest_yaml,
        workflow=task_type,
        target_namespace=ns,
        target_sa_name=sa_name,
        retrieved_evidence_ids=ev_ids,
        granted_permissions=granted_list,
        observed_operations=obs_ops,
        shared_role_names={"shared-observer-role"},
        system_role_names=set(),
        audit_degraded=False,
    )
    return {
        "approach": approach_name,
        "prompt_version": M2_PROMPT_VERSION,
        "analysis_status": parsed.analysis_status,
        "valid_manifest": val.valid,
        "raw_structured_output": parsed.model_dump(mode="json"),
        "proposed_policy_yaml": manifest_yaml or "",
        "validation_errors": val.errors,
        "validation_warnings": val.warnings,
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "input_tokens": total_in,
        "output_tokens": total_out,
        "model_invocations": invocations,
        "estimated_cost_usd": _estimate_cost(total_in, total_out, input_cost_per_1m, output_cost_per_1m),
        "tool_call_count": 0,
        "error_code": None,
        "error_message": None,
    }


def _failed_m2(
    approach: str,
    code: str,
    msg: str,
    t0: float,
    in_tok: int,
    out_tok: int,
    invocations: int,
) -> dict[str, Any]:
    return {
        "approach": approach,
        "prompt_version": M2_PROMPT_VERSION,
        "analysis_status": "failed",
        "valid_manifest": False,
        "raw_structured_output": None,
        "proposed_policy_yaml": "",
        "validation_errors": [msg],
        "validation_warnings": [],
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "model_invocations": invocations,
        "estimated_cost_usd": _estimate_cost(in_tok, out_tok),
        "tool_call_count": 0,
        "error_code": code,
        "error_message": msg,
    }
