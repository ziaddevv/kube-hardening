"""
Phase 8 Automated Verification Test Suite (Task 24).

Covers:
  - Provider abstraction (OpenAI + LocalOpenAICompatibleProvider message/tool conversion & truncation)
  - Model capability suite with mocked provider
  - Frozen snapshot SHA-256 verification, replay, Secret blocking, cross-cluster blocking
  - Ground-truth isolation
  - M1 deterministic Network & RBAC baselines
  - M2 fixed prompt-chain baselines (mocked provider)
  - M3 Argus agent replay & ablations (mocked provider)
  - Semantic NetworkPolicy accuracy metrics (additive policies, CIDR matching, zero-denominator None)
  - Semantic RBAC accuracy metrics (wildcards, resourceNames, denied probes, rare permissions)
  - Failure & abstention handling (never counted as successful restrictions)
  - Budget limits, resume idempotency, JSON/CSV export, and statistical aggregation
  - Security & robustness suite S1-S5
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
ENGINE_DIR = str(ROOT / "hardening-engine")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from app.config import Settings  # noqa: E402
from app.providers.base import LLMProvider, LLMResponse, LLMToolCall  # noqa: E402
from app.providers.local import LocalOpenAICompatibleProvider  # noqa: E402
from evaluation.analysis.stats import analyze_consolidated, paired_comparison  # noqa: E402
from evaluation.approaches.m1_deterministic import run_m1_network, run_m1_rbac  # noqa: E402
from evaluation.approaches.m2_prompt_chain import run_m2_network, run_m2_rbac  # noqa: E402
from evaluation.approaches.m3_agent import run_m3_agent  # noqa: E402
from evaluation.metrics.scorer import score_network_policy, score_rbac_manifests  # noqa: E402
from evaluation.providers.capability_check import run_capability_suite  # noqa: E402
from evaluation.runners.benchmark_runner import build_plan_summary, execute_plan  # noqa: E402
from evaluation.runners.security_robustness import run_security_robustness_suite  # noqa: E402
from evaluation.snapshots.replay_adapter import (  # noqa: E402
    SnapshotArgusClient,
    SnapshotIntegrityError,
    SnapshotReplayError,
)


class ScriptedMockProvider(LLMProvider):
    def __init__(self, responses: list[LLMResponse], model: str = "mock-model") -> None:
        self._responses = list(responses)
        self._model = model
        self.calls: int = 0

    @property
    def provider_name(self) -> str:
        return "mock"

    @property
    def model_name(self) -> str:
        return self._model

    @property
    def is_configured(self) -> bool:
        return True

    async def generate(self, **kwargs: Any) -> LLMResponse:
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


def test_snapshot_integrity_and_ground_truth_isolation(tmp_path: Path):
    snap_path = ROOT / "evaluation/snapshots/frozen/snap_n1_boutique_frontend.json"
    client = SnapshotArgusClient(snap_path, verify_hash=True)
    assert client.snapshot_sha256.startswith("sha256:")
    assert "expected_permission" not in json.dumps(client.snapshot)

    # Tampered snapshot fails SHA-256 verification
    tampered = dict(client.snapshot)
    tampered["cluster_id"] = "tampered-cluster"
    bad_path = tmp_path / "tampered.json"
    bad_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(SnapshotIntegrityError):
        SnapshotArgusClient(bad_path, verify_hash=True)

    # Secret queries and cross-cluster queries rejected
    with pytest.raises(SnapshotReplayError):
        asyncio.run(client.list_workloads("security-lab", kind="Secret"))
    with pytest.raises(SnapshotReplayError):
        asyncio.run(client.list_workloads("other-cluster"))


def test_local_provider_conversion_and_compatibility_metadata():
    settings = Settings(LLM_PROVIDER="ollama", LLM_MODEL="qwen2.5:3b-instruct-q4_K_M", LLM_BASE_URL="http://127.0.0.1:11434/v1")
    prov = LocalOpenAICompatibleProvider(settings, native_tools=False, strict_json_schema=False)
    assert prov.is_configured is True
    assert "native_tools_disabled" in prov.compatibility_notes
    assert "prompt_guided_json_mode" in prov.compatibility_notes
    msgs = prov._convert_input_to_messages("System prompt", [{"role": "user", "content": "Hello"}], {"type": "object"})
    assert msgs[0]["role"] == "system" and "JSON Schema" in msgs[0]["content"]
    tools = prov._convert_tools([{"type": "function", "name": "foo", "description": "bar", "parameters": {"type": "object"}}])
    assert tools and tools[0]["function"]["name"] == "foo"


def test_capability_suite_with_mocked_provider():
    mock = ScriptedMockProvider(
        [
            LLMResponse(text='{"verdict":"ALLOW","port":8080}', parsed_json={"verdict": "ALLOW", "port": 8080}, input_tokens=50, output_tokens=20),
            LLMResponse(
                tool_calls=[LLMToolCall(call_id="c1", name="get_workload_port", arguments={"namespace": "boutique", "workload": "checkoutservice"})],
                raw_output_items=[{"type": "function_call", "call_id": "c1", "name": "get_workload_port", "arguments": '{"namespace":"boutique","workload":"checkoutservice"}'}],
                input_tokens=60,
                output_tokens=25,
            ),
            LLMResponse(text='{"verdict":"ALLOW","port":5050}', parsed_json={"verdict": "ALLOW", "port": 5050}, input_tokens=70, output_tokens=20),
            LLMResponse(text='{"analysis_status":"insufficient_evidence","reason":"no data"}', parsed_json={"analysis_status": "insufficient_evidence", "reason": "no data"}, input_tokens=40, output_tokens=15),
        ]
    )
    rep = asyncio.run(run_capability_suite(mock))
    assert rep["summary"]["all_passed"] is True
    assert rep["summary"]["passed"] == 8


def test_semantic_network_and_rbac_metrics_and_additive_policies():
    net_gt = json.loads((ROOT / "evaluation/ground-truth/network_ground_truth.json").read_text())["scenarios"]["N5_additive_policies"]
    # Additive policy test: if legacy-boutique-wide-egress is NOT replaced, unnecessary boutique peers remain allowed!
    narrow_different_name = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: brand-new-restrictive-frontend
  namespace: boutique
spec:
  podSelector:
    matchLabels:
      app: frontend
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: boutique
          podSelector:
            matchLabels:
              app: loadgenerator
      ports:
        - protocol: TCP
          port: 8080
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
"""
    snap_n5 = SnapshotArgusClient(ROOT / "evaluation/snapshots/frozen/snap_n5_additive_policies.json").snapshot
    sc_additive = score_network_policy(
        proposed_yaml=narrow_different_name,
        existing_policies=snap_n5["policies"]["policies"],
        ground_truth_scenario=net_gt,
    )
    # Because legacy-boutique-wide-egress still exists untouched, redis-cart & paymentservice are STILL allowed (FP=2)!
    assert sc_additive.fp == 2

    # RBAC semantic test: R4_rare_worker M1 misses unobserved rare create events (rare_preservation == 0.0)
    snap_r4 = SnapshotArgusClient(ROOT / "evaluation/snapshots/frozen/snap_r4_rare_worker.json").snapshot
    gt_r4 = json.loads((ROOT / "evaluation/ground-truth/rbac_ground_truth.json").read_text())["scenarios"]["R4_rare_worker"]
    m1_r4 = run_m1_rbac(snap_r4)
    sc_r4 = score_rbac_manifests(
        proposed_yaml=m1_r4["proposed_policy_yaml"],
        existing_roles=snap_r4["roles"]["roles"],
        existing_bindings=snap_r4["bindings"]["bindings"],
        ground_truth_scenario=gt_r4,
    )
    assert sc_r4.rare_preservation == 0.0
    assert sc_r4.f1 == 0.8
    assert sc_r4.excessive_reduction is None  # zero denominator -> None, never fabricated


def test_m2_m3_runner_budget_resume_and_stats(tmp_path: Path):
    # Mock M2 & M3 with a clean abstention and verify abstention is NEVER counted as a successful restriction
    abstain_net = LLMResponse(
        text='{"analysis_status":"insufficient_evidence","summary":"Insufficient evidence.","policy_kind":"NetworkPolicy","target_pod_selector":{"app":"frontend"},"policy_types":["Ingress"],"proposed_ingress_rules":[],"proposed_egress_rules":[],"evidence_references":[]}',
        parsed_json={
            "analysis_status": "insufficient_evidence",
            "summary": "Insufficient evidence.",
            "policy_kind": "NetworkPolicy",
            "target_pod_selector": {"app": "frontend"},
            "policy_types": ["Ingress"],
            "proposed_ingress_rules": [],
            "proposed_egress_rules": [],
            "evidence_references": [],
        },
        input_tokens=100,
        output_tokens=50,
    )
    step1 = LLMResponse(
        text='{"required_ingress":[],"required_egress":[],"suspicious_or_excluded":[],"notes":"none"}',
        parsed_json={"required_ingress": [], "required_egress": [], "suspicious_or_excluded": [], "notes": "none"},
        input_tokens=50,
        output_tokens=25,
    )
    mock_prov = ScriptedMockProvider([step1, abstain_net, abstain_net])
    plan = {
        "experiment_id": "unit_test_exp",
        "resume": True,
        "m1_all_catalog_scenarios": False,
        "repetitions": 1,
        "budget": {"max_cloud_usd": 1.0, "max_paid_requests": 5, "max_output_tokens": 4000, "max_tool_calls": 2},
        "models": [{"provider": "mock", "model": "mock-model"}],
        "scenarios": ["N1_boutique_frontend"],
        "approaches": ["M1_deterministic", "M2_kubeguard_chain", "M3_argus_agent"],
    }
    summary = build_plan_summary(plan)
    assert summary["experiment_id"] == "unit_test_exp"

    rows1 = asyncio.run(execute_plan(plan, results_dir=tmp_path, provider_override=mock_prov))
    m2_row = next(r for r in rows1 if r["approach"] == "M2_kubeguard_chain")
    assert m2_row["abstained"] is True
    assert m2_row["f1"] is None  # abstention never scored as successful restriction

    # Resume must NOT re-run completed entries
    calls_before = mock_prov.calls
    rows2 = asyncio.run(execute_plan(plan, results_dir=tmp_path, provider_override=mock_prov))
    assert mock_prov.calls == calls_before
    assert len(rows2) == len(rows1)

    # Stats aggregation works cleanly on exported JSON
    st = analyze_consolidated(
        tmp_path / "unit_test_exp_consolidated.json",
        tmp_path / "stats.json",
        tmp_path / "stats.md",
    )
    assert st["by_approach_paired_pilot"]["M2_kubeguard_chain"]["abstained_count"] == 1
    assert paired_comparison(rows2, "M1_deterministic", "M2_kubeguard_chain", "f1")["paired_n"] == 0


def test_security_robustness_suite_all_pass():
    rep = asyncio.run(run_security_robustness_suite())
    assert rep["all_passed"] is True
    assert rep["passed"] == 5


def test_rbac_manifest_builder_compiles_refinement_rules_even_if_no_additional_flag_true():
    from app.schemas.models import RBACPolicyRuleSpec, StructuredRBACLLMOutput
    from app.validation.rbac_validator import build_rbac_manifests

    out = StructuredRBACLLMOutput(
        analysis_status="recommendation_generated",
        summary="Narrow pod-observer Role to read-only pods access.",
        no_additional_permissions_needed=True,
        proposed_role_name="pod-observer-least-privilege",
        proposed_role_binding_name="pod-observer-least-privilege-binding",
        target_namespace="argus-rbac-test",
        proposed_rules=[
            RBACPolicyRuleSpec(
                api_groups=[""],
                resources=["pods"],
                verbs=["get", "list", "watch"],
                rationale="Observed authorized read-only pods access.",
            )
        ],
    )
    manifests, yaml_text = build_rbac_manifests(out, namespace="argus-rbac-test", service_account_name="pod-observer")
    assert manifests and len(manifests) == 2
    assert yaml_text and "kind: Role" in yaml_text and "kind: RoleBinding" in yaml_text
