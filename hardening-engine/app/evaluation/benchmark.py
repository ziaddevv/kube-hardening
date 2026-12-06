from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from app.agents.graph import build_hardening_graph
from app.config import Settings
from app.prompts.templates import build_system_instructions
from app.providers.base import LLMProvider
from app.schemas.models import (
    EvidenceReference,
    PeerSelectorSpec,
    PortSpec,
    StructuredLLMOutput,
    StructuredPolicyRule,
    ValidationResult,
)
from app.services.argus_client import ArgusAPIClient
from app.services.sanitizer import wrap_untrusted_evidence
from app.validation.policy_validator import build_policy_manifest, validate_recommendation


@dataclass
class ExpectedPermissionSpec:
    """Independent ground-truth expectations derived from application documentation/manifests,
    NOT blindly copied from observed network telemetry."""

    workload_namespace: str
    workload_name: str
    expected_selector: dict[str, str]
    required_ingress_ports: set[tuple[str, int]] = field(default_factory=set)
    required_egress_ports: set[tuple[str, int]] = field(default_factory=set)
    disallowed_cidrs: set[str] = field(default_factory=lambda: {"0.0.0.0/0", "::/0"})
    expect_abstain: bool = False


@dataclass
class EvaluationMetrics:
    approach: str
    schema_valid: bool
    selector_correct: bool
    ports_protocols_preserved: float  # fraction of required ports covered (0.0..1.0)
    unnecessary_permissions: int
    unsupported_recommendations: int
    evidence_grounded: bool
    abstained_correctly: bool | None
    input_tokens: int
    output_tokens: int
    latency_ms: int
    estimated_cost_usd: float
    tool_calls: int
    validation_errors: list[str] = field(default_factory=list)
    validation_warnings: list[str] = field(default_factory=list)


def run_baseline_a_deterministic(
    *,
    sec_ctx: dict[str, Any],
    workload_id: str,
    cluster_id: str,
) -> tuple[StructuredLLMOutput, dict[str, Any] | None, str | None, ValidationResult, int]:
    """Baseline A: Pure deterministic NetworkPolicy generation directly from observed ANL edges
    (no LLM reasoning, no config correlation, naively allows every observed peer)."""
    t0 = time.monotonic()
    wl = sec_ctx.get("workload") or {}
    ns = str(wl.get("namespace") or "default")
    name = str(wl.get("name") or "workload")
    labels = dict(wl.get("labels") or {})
    anl = sec_ctx.get("aggregated_network_logs") or {}

    ingress_rules: list[StructuredPolicyRule] = []
    egress_rules: list[StructuredPolicyRule] = []
    ev_refs: list[EvidenceReference] = [
        EvidenceReference(ref_type="workload", ref_id=workload_id, summary=f"Workload {ns}/{name}")
    ]
    retrieved: set[str] = {workload_id}
    observed_dns_egress = False

    for entry in anl.get("inbound") or []:
        port = entry.get("destination_port")
        proto = str(entry.get("protocol") or "TCP").upper()
        if port and proto in ("TCP", "UDP", "SCTP"):
            ep = str(entry.get("endpoint_key") or "")
            if ep:
                retrieved.add(ep)
                ev_refs.append(EvidenceReference(ref_type="communication_edge", ref_id=ep, summary=f"Inbound from {entry.get('peer')}"))
            ingress_rules.append(
                StructuredPolicyRule(
                    direction="ingress",
                    peers=[PeerSelectorSpec(peer_type="pod_selector", namespace=entry.get("namespace"), pod_labels={"app": str(entry.get("peer") or "")})],
                    ports=[PortSpec(protocol=proto, port=int(port))],  # type: ignore[arg-type]
                    rationale="Observed inbound ANL edge (Baseline A deterministic).",
                    evidence_ids=[ep] if ep else [],
                )
            )

    for bucket in ("outbound", "infrastructure", "external_destinations"):
        for entry in anl.get(bucket) or []:
            port = entry.get("destination_port")
            proto = str(entry.get("protocol") or "TCP").upper()
            if not port or proto not in ("TCP", "UDP", "SCTP"):
                continue
            if int(port) == 53:
                observed_dns_egress = True
            ep = str(entry.get("endpoint_key") or "")
            if ep:
                retrieved.add(ep)
                ev_refs.append(EvidenceReference(ref_type="communication_edge", ref_id=ep, summary=f"Outbound to {entry.get('peer')}"))
            if bucket == "external_destinations" and ep.startswith("ext-ip:"):
                ip = ep.split("ext-ip:", 1)[1]
                cidr = f"{ip}/128" if ":" in ip else f"{ip}/32"
                peer = PeerSelectorSpec(peer_type="ip_block", cidr=cidr)
            else:
                peer = PeerSelectorSpec(
                    peer_type="pod_selector",
                    namespace=entry.get("namespace"),
                    pod_labels={"app": str(entry.get("peer") or "")},
                )
            egress_rules.append(
                StructuredPolicyRule(
                    direction="egress",
                    peers=[peer],
                    ports=[PortSpec(protocol=proto, port=int(port))],  # type: ignore[arg-type]
                    rationale=f"Observed {bucket} ANL edge (Baseline A deterministic).",
                    evidence_ids=[ep] if ep else [],
                )
            )

    out = StructuredLLMOutput(
        analysis_status="recommendation_generated" if (ingress_rules or egress_rules) else "insufficient_evidence",
        summary=f"Baseline A deterministic policy derived directly from {len(ingress_rules)} inbound and {len(egress_rules)} outbound observed ANL relationships.",
        policy_kind="NetworkPolicy",
        policy_name=f"baseline-a-{name}",
        target_pod_selector=labels,
        policy_types=["Ingress", "Egress"],
        proposed_ingress_rules=ingress_rules,
        proposed_egress_rules=egress_rules,
        evidence_references=ev_refs,
        uncertainties=["Baseline A assumes all observed flows are legitimate and ignores configuration intent."],
    )
    manifest, manifest_yaml = build_policy_manifest(out, namespace=ns, workload_name=name)
    val = validate_recommendation(
        output=out,
        manifest=manifest,
        manifest_yaml=manifest_yaml,
        target_namespace=ns,
        target_workload_labels=labels,
        retrieved_evidence_ids=retrieved,
        observed_dns_names=set(),
        observed_dns_egress=observed_dns_egress,
        collection_degraded=False,
    )
    return out, manifest, manifest_yaml, val, int((time.monotonic() - t0) * 1000)


async def run_baseline_b_prompt_chain(
    *,
    settings: Settings,
    provider: LLMProvider,
    sec_ctx: dict[str, Any],
    workload_id: str,
    cluster_id: str,
) -> tuple[StructuredLLMOutput | None, dict[str, Any] | None, ValidationResult, int, int, int]:
    """Baseline B: KubeGuard-inspired fixed prompt chain using initial config + ANL with NO tool calls."""
    t0 = time.monotonic()
    wl = sec_ctx.get("workload") or {}
    ns = str(wl.get("namespace") or "default")
    name = str(wl.get("name") or "workload")
    labels = dict(wl.get("labels") or {})

    retrieved = {workload_id, f"cluster:{cluster_id}"}
    anl = sec_ctx.get("aggregated_network_logs") or {}
    for bucket in ("inbound", "outbound", "infrastructure", "external_destinations", "dropped_attempts"):
        for e in anl.get(bucket) or []:
            if e.get("endpoint_key"):
                retrieved.add(str(e["endpoint_key"]))

    prompt = (
        f"Generate a least-privilege NetworkPolicy for `{ns}/{name}` (`{workload_id}`) using ONLY this initial "
        f"configuration and ANL (fixed prompt chain, no tool calls).\n\n"
        f"{wrap_untrusted_evidence('baseline_b_context', sec_ctx, max_chars=settings.llm_max_prompt_chars)}"
    )
    resp = await provider.generate(
        instructions=build_system_instructions("policy_creation"),
        input_items=[{"role": "user", "content": prompt}],
        tools=None,
        json_schema=StructuredLLMOutput.model_json_schema(),
    )
    latency_ms = int((time.monotonic() - t0) * 1000)
    if not resp.parsed_json:
        return None, None, ValidationResult(valid=False, errors=["Invalid JSON output"]), resp.input_tokens, resp.output_tokens, latency_ms

    out = StructuredLLMOutput.model_validate(resp.parsed_json)
    manifest, manifest_yaml = build_policy_manifest(out, namespace=ns, workload_name=name)
    val = validate_recommendation(
        output=out,
        manifest=manifest,
        manifest_yaml=manifest_yaml,
        target_namespace=ns,
        target_workload_labels=labels,
        retrieved_evidence_ids=retrieved,
        observed_dns_names=set(),
        observed_dns_egress=any(e.get("destination_port") == 53 for e in (anl.get("infrastructure") or [])),
        collection_degraded=False,
    )
    return out, manifest, val, resp.input_tokens, resp.output_tokens, latency_ms


async def run_approach_c_agent(
    *,
    settings: Settings,
    argus_client: ArgusAPIClient,
    provider: LLMProvider,
    cluster_id: str,
    workload_id: str,
    window: dict[str, Any],
) -> tuple[dict[str, Any], int]:
    """Approach C: Full Argus LangGraph tool-calling agent."""
    t0 = time.monotonic()
    graph = build_hardening_graph(settings=settings, argus_client=argus_client, provider=provider)
    res = await graph.ainvoke(
        {
            "analysis_id": "eval-c",
            "workflow": "policy_creation",
            "cluster_id": cluster_id,
            "workload_id": workload_id,
            "observation_window": window,
        }
    )
    return res, int((time.monotonic() - t0) * 1000)


def score_output(
    *,
    approach: str,
    expected: ExpectedPermissionSpec,
    output: StructuredLLMOutput | None,
    validation: ValidationResult,
    input_tokens: int,
    output_tokens: int,
    latency_ms: int,
    estimated_cost_usd: float,
    tool_calls: int,
) -> EvaluationMetrics:
    if output is None:
        return EvaluationMetrics(
            approach=approach,
            schema_valid=False,
            selector_correct=False,
            ports_protocols_preserved=0.0,
            unnecessary_permissions=0,
            unsupported_recommendations=len(validation.errors),
            evidence_grounded=False,
            abstained_correctly=False if expected.expect_abstain else None,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            latency_ms=latency_ms,
            estimated_cost_usd=estimated_cost_usd,
            tool_calls=tool_calls,
            validation_errors=validation.errors,
            validation_warnings=validation.warnings,
        )

    selector_ok = output.target_pod_selector == expected.expected_selector
    proposed_in = {(pt.protocol, pt.port) for r in output.proposed_ingress_rules for pt in r.ports}
    proposed_out = {(pt.protocol, pt.port) for r in output.proposed_egress_rules for pt in r.ports}
    req_total = len(expected.required_ingress_ports) + len(expected.required_egress_ports)
    preserved = len(expected.required_ingress_ports & proposed_in) + len(expected.required_egress_ports & proposed_out)
    preserved_ratio = (preserved / req_total) if req_total > 0 else 1.0

    extra_in = len(proposed_in - expected.required_ingress_ports)
    extra_out = len(proposed_out - expected.required_egress_ports)
    broad_cidrs = sum(
        1
        for r in [*output.proposed_ingress_rules, *output.proposed_egress_rules]
        for p in r.peers
        if p.cidr in expected.disallowed_cidrs
    )

    evidence_ok = not any("Fabricated or unretrieved" in e for e in validation.errors)
    abstained_ok = (
        (output.analysis_status == "insufficient_evidence") if expected.expect_abstain else None
    )

    return EvaluationMetrics(
        approach=approach,
        schema_valid=validation.valid,
        selector_correct=selector_ok,
        ports_protocols_preserved=round(preserved_ratio, 3),
        unnecessary_permissions=extra_in + extra_out + broad_cidrs,
        unsupported_recommendations=len(validation.errors),
        evidence_grounded=evidence_ok,
        abstained_correctly=abstained_ok,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        latency_ms=latency_ms,
        estimated_cost_usd=estimated_cost_usd,
        tool_calls=tool_calls,
        validation_errors=validation.errors,
        validation_warnings=validation.warnings,
    )
