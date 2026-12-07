from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.schemas.models import RBACPolicyRuleSpec, StructuredRBACLLMOutput
from app.validation.rbac_validator import build_rbac_manifests, validate_rbac_recommendation


@dataclass
class RBACBenchmarkResult:
    approach: str  # approach_a_deterministic_aal | approach_b_kubeguard_fixed | approach_c_argus_agent
    service_account_id: str
    valid_manifest: bool
    precision: float
    recall: float
    f1: float
    required_preserved: int
    required_total: int
    rare_preserved: int
    rare_total: int
    excessive_removed: int
    excessive_total: int
    denied_probe_blocked: bool
    aal_byte_reduction_pct: float
    latency_ms: int
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    notes: list[str] = field(default_factory=list)


def _tuple_key(item: dict[str, Any]) -> tuple[str, str, str]:
    ag = str(item.get("api_group") or "")
    res = str(item.get("resource") or "").lower()
    sub = str(item.get("subresource") or "").lower()
    full_res = f"{res}/{sub}" if sub and "/" not in res else res
    verb = str(item.get("verb") or "").lower()
    return (ag, full_res, verb)


def _rules_to_tuples(rules: list[RBACPolicyRuleSpec]) -> set[tuple[str, str, str]]:
    out: set[tuple[str, str, str]] = set()
    for r in rules:
        for ag in r.api_groups or [""]:
            for res in r.resources:
                for v in r.verbs:
                    out.add((ag, res.lower(), v.lower()))
    return out


def score_rbac_rules(
    *,
    approach: str,
    service_account_id: str,
    proposed_rules: list[RBACPolicyRuleSpec],
    ground_truth: dict[str, Any],
    valid_manifest: bool,
    aal_byte_reduction_pct: float,
    latency_ms: int,
    input_tokens: int = 0,
    output_tokens: int = 0,
    estimated_cost_usd: float = 0.0,
    notes: list[str] | None = None,
) -> RBACBenchmarkResult:
    proposed = _rules_to_tuples(proposed_rules)
    req_core = {_tuple_key(p) for p in ground_truth.get("required_permissions") or []}
    rare_req = {_tuple_key(p) for p in ground_truth.get("rare_conditional_permissions") or []}
    all_required = req_core | rare_req
    excessive = {_tuple_key(p) for p in ground_truth.get("excessive_granted_permissions") or []}
    denied_probes = {_tuple_key(p) for p in ground_truth.get("forbidden_denied_probes") or []}

    tp = len(proposed & all_required)
    precision = (tp / len(proposed)) if proposed else (1.0 if not all_required else 0.0)
    recall = (tp / len(all_required)) if all_required else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    excessive_removed = len(excessive - proposed)
    denied_blocked = len(proposed & denied_probes) == 0

    return RBACBenchmarkResult(
        approach=approach,
        service_account_id=service_account_id,
        valid_manifest=valid_manifest,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        required_preserved=len(proposed & req_core),
        required_total=len(req_core),
        rare_preserved=len(proposed & rare_req),
        rare_total=len(rare_req),
        excessive_removed=excessive_removed,
        excessive_total=len(excessive),
        denied_probe_blocked=denied_blocked,
        aal_byte_reduction_pct=round(aal_byte_reduction_pct, 2),
        latency_ms=latency_ms,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        estimated_cost_usd=estimated_cost_usd,
        notes=notes or [],
    )


def run_approach_a_deterministic_aal(
    *,
    rbac_security_context: dict[str, Any],
    ground_truth: dict[str, Any],
) -> RBACBenchmarkResult:
    """Approach A — Deterministic AAL-only RBAC baseline (zero LLM calls).
    Derives namespaced Role rules solely from allowed AAL operations (strictly excluding denied ops).
    Demonstrates why deterministic runtime-only synthesis removes excessive grants cleanly yet
    misses unobserved rare conditional permissions (Scenario C) and lacks shared-SA reasoning (Scenario E)."""
    t0 = time.monotonic()
    identity = rbac_security_context.get("identity") or {}
    sa_id = str(identity.get("id") or ground_truth.get("service_account_id") or "")
    sa_ns = str(identity.get("namespace") or "argus-rbac-test")
    sa_name = str(identity.get("name") or sa_id.split(":")[-1])
    aal = rbac_security_context.get("aggregated_audit_logs") or {}
    inv = rbac_security_context.get("permission_inventory") or {}

    allowed_ops = list(aal.get("authorized_operations") or [])
    denied_ops = list(aal.get("denied_operations") or [])
    reduction_pct = float((aal.get("reduction_stats") or {}).get("byte_reduction_pct") or 0.0)

    # Group allowed ops by (api_group, full_resource)
    grouped: dict[tuple[str, str], set[str]] = {}
    for op in allowed_ops:
        ag = str(op.get("api_group") or "")
        res = str(op.get("resource") or "").lower()
        sub = str(op.get("subresource") or "").lower()
        full_res = f"{res}/{sub}" if sub and "/" not in res else res
        verb = str(op.get("verb") or "").lower()
        if full_res and verb:
            grouped.setdefault((ag, full_res), set()).add(verb)

    rules = [
        RBACPolicyRuleSpec(
            api_groups=[ag],
            resources=[res],
            verbs=sorted(verbs),
            rationale="Deterministic AAL allowed operation baseline",
            evidence_ids=[sa_id],
        )
        for (ag, res), verbs in sorted(grouped.items())
    ]

    output = StructuredRBACLLMOutput(
        analysis_status="recommendation_generated" if rules else "no_changes_recommended",
        summary=f"Approach A deterministic AAL-only Role synthesis for {sa_ns}/{sa_name}.",
        proposed_role_name=f"argus-baseline-a-{sa_name}",
        proposed_role_binding_name=f"argus-baseline-a-{sa_name}-binding",
        target_namespace=sa_ns,
        proposed_rules=rules,
        evidence_references=[{"ref_type": "service_account", "ref_id": sa_id, "summary": "Target SA"}],  # type: ignore[list-item]
    )
    manifests, yaml_text = build_rbac_manifests(output, namespace=sa_ns, service_account_name=sa_name)
    all_ops = [
        {**op, "authorization_decision": "allowed"} for op in allowed_ops
    ] + [
        {**op, "authorization_decision": "denied"} for op in denied_ops
    ]
    val = validate_rbac_recommendation(
        output=output,
        manifests=manifests,
        manifest_yaml=yaml_text,
        workflow="role_creation",
        target_namespace=sa_ns,
        target_sa_name=sa_name,
        retrieved_evidence_ids={sa_id},
        granted_permissions=list(inv.get("granted_permissions") or []),
        observed_operations=all_ops,
        shared_role_names=set(),
        system_role_names=set(),
        audit_degraded=False,
    )
    latency_ms = int((time.monotonic() - t0) * 1000)

    notes: list[str] = []
    if identity.get("shared_workload_ambiguity"):
        notes.append("Deterministic AAL-only baseline cannot disambiguate shared ServiceAccount workloads.")
    if ground_truth.get("rare_conditional_permissions"):
        notes.append("Deterministic AAL-only baseline misses unobserved rare conditional permissions without config analysis.")

    return score_rbac_rules(
        approach="approach_a_deterministic_aal",
        service_account_id=sa_id,
        proposed_rules=rules,
        ground_truth=ground_truth,
        valid_manifest=val.valid,
        aal_byte_reduction_pct=reduction_pct,
        latency_ms=latency_ms,
        notes=notes,
    )


def save_benchmark_results(results: list[RBACBenchmarkResult], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "v1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "results": [r.__dict__ for r in results],
    }
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
