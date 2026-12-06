from __future__ import annotations

import os
from datetime import datetime, timezone

import pytest

from app.config import Settings
from app.evaluation.benchmark import (
    ExpectedPermissionSpec,
    run_approach_c_agent,
    run_baseline_a_deterministic,
    run_baseline_b_prompt_chain,
    score_output,
)
from app.providers.base import LLMResponse, LLMToolCall
from app.schemas.models import AnalysisRunRecord, RecommendationRecord, ValidationResult
from app.storage.repository import PostgresAIRepository
from tests.test_workflows_and_api import FakeArgusClient, ScriptedMockProvider


@pytest.mark.asyncio
async def test_preliminary_evaluation_compares_baselines_a_b_c():
    argus = FakeArgusClient()
    sec_ctx = await argus.get_workload_security_context("wl:20")
    settings = Settings(LLM_PROVIDER="mock")

    expected = ExpectedPermissionSpec(
        workload_namespace="boutique",
        workload_name="frontend",
        expected_selector={"app": "frontend"},
        required_ingress_ports={("TCP", 8080)},
        required_egress_ports={("TCP", 7070), ("UDP", 53)},
    )

    # Baseline A (Deterministic from ANL)
    out_a, _, _, val_a, lat_a = run_baseline_a_deterministic(sec_ctx=sec_ctx, workload_id="wl:20", cluster_id="security-lab")
    m_a = score_output(
        approach="Baseline A (Deterministic ANL)",
        expected=expected,
        output=out_a,
        validation=val_a,
        input_tokens=0,
        output_tokens=0,
        latency_ms=lat_a,
        estimated_cost_usd=0.0,
        tool_calls=0,
    )
    assert m_a.schema_valid is True
    assert m_a.ports_protocols_preserved == 1.0
    assert m_a.tool_calls == 0

    good_payload = {
        "analysis_status": "recommendation_generated",
        "summary": "Least-privilege frontend NetworkPolicy.",
        "policy_kind": "NetworkPolicy",
        "policy_name": "argus-frontend",
        "target_pod_selector": {"app": "frontend"},
        "policy_types": ["Ingress", "Egress"],
        "proposed_ingress_rules": [
            {
                "direction": "ingress",
                "peers": [{"peer_type": "pod_selector", "pod_labels": {"app": "loadgenerator"}}],
                "ports": [{"protocol": "TCP", "port": 8080}],
                "rationale": "loadgenerator ingress",
                "evidence_ids": ["k8s:boutique/Deployment/loadgenerator"],
            }
        ],
        "proposed_egress_rules": [
            {
                "direction": "egress",
                "peers": [{"peer_type": "pod_selector", "pod_labels": {"app": "cartservice"}}],
                "ports": [{"protocol": "TCP", "port": 7070}],
                "rationale": "cartservice egress",
                "evidence_ids": ["k8s:boutique/Deployment/cartservice"],
            },
            {
                "direction": "egress",
                "peers": [{"peer_type": "namespace_selector", "namespace": "kube-system"}],
                "ports": [{"protocol": "UDP", "port": 53}],
                "rationale": "CoreDNS",
                "evidence_ids": ["infra:kube-system/Deployment/coredns"],
            },
        ],
        "evidence_references": [{"ref_type": "workload", "ref_id": "wl:20", "summary": "frontend"}],
    }

    # Baseline B (KubeGuard fixed prompt chain, 0 tool calls)
    prov_b = ScriptedMockProvider([LLMResponse(parsed_json=good_payload, input_tokens=950, output_tokens=310)])
    out_b, _, val_b, in_b, out_tok_b, lat_b = await run_baseline_b_prompt_chain(
        settings=settings, provider=prov_b, sec_ctx=sec_ctx, workload_id="wl:20", cluster_id="security-lab"
    )
    m_b = score_output(
        approach="Baseline B (KubeGuard Prompt Chain)",
        expected=expected,
        output=out_b,
        validation=val_b,
        input_tokens=in_b,
        output_tokens=out_tok_b,
        latency_ms=lat_b,
        estimated_cost_usd=settings.estimate_cost_usd(in_b, out_tok_b),
        tool_calls=0,
    )
    assert m_b.schema_valid is True
    assert m_b.tool_calls == 0

    # Approach C (Argus LangGraph Tool-Calling Agent)
    prov_c = ScriptedMockProvider(
        [
            LLMResponse(
                tool_calls=[LLMToolCall(call_id="c1", name="list_workloads", arguments={"namespace": "boutique"})],
                raw_output_items=[{"type": "function_call", "call_id": "c1", "name": "list_workloads", "arguments": '{"namespace":"boutique"}'}],
                input_tokens=1000,
                output_tokens=90,
            ),
            LLMResponse(parsed_json=good_payload, input_tokens=1300, output_tokens=320),
        ]
    )
    res_c, lat_c = await run_approach_c_agent(
        settings=settings,
        argus_client=argus,
        provider=prov_c,
        cluster_id="security-lab",
        workload_id="wl:20",
        window={"window": "15m"},
    )
    m_c = score_output(
        approach="Approach C (Argus Tool-Calling Agent)",
        expected=expected,
        output=res_c.get("llm_output"),
        validation=res_c["validation_result"],
        input_tokens=res_c["input_tokens"],
        output_tokens=res_c["output_tokens"],
        latency_ms=lat_c,
        estimated_cost_usd=settings.estimate_cost_usd(res_c["input_tokens"], res_c["output_tokens"]),
        tool_calls=res_c["total_tool_calls"],
    )
    assert m_c.schema_valid is True
    assert m_c.tool_calls == 1
    assert m_c.ports_protocols_preserved == 1.0


def test_postgres_ai_repository_persistence_and_interrupted_recovery():
    dsn = os.getenv("TEST_AI_DATABASE_URL", "").strip()
    if not dsn:
        pytest.skip("TEST_AI_DATABASE_URL not set; skipping live PostgreSQL argus_ai integration test")

    repo = PostgresAIRepository(dsn, schema="argus_ai")
    try:
        assert repo.ping() is True
        now = datetime.now(timezone.utc)
        an_id = f"an_pgtest_{int(now.timestamp())}"
        rec_id = f"rec_pgtest_{int(now.timestamp())}"

        run = AnalysisRunRecord(
            analysis_id=an_id,
            workflow="policy_creation",
            cluster_id="pg-ai-test",
            workload_id="wl:20",
            workload_namespace="boutique",
            workload_name="frontend",
            observation_window={"window": "15m"},
            model_provider="mock",
            model_name="gpt-6.2-sol",
            prompt_version="v1.0.0",
            status="running",
            progress_stage="analyzing_context",
            created_at=now,
            updated_at=now,
        )
        repo.create_analysis_run(run)
        assert repo.mark_interrupted_runs() >= 1
        reloaded = repo.get_analysis_run(an_id)
        assert reloaded is not None
        assert reloaded.status == "interrupted"

        rec = RecommendationRecord(
            recommendation_id=rec_id,
            analysis_id=an_id,
            workflow="policy_creation",
            cluster_id="pg-ai-test",
            workload_id="wl:20",
            workload_namespace="boutique",
            workload_name="frontend",
            observation_window={"window": "15m"},
            analysis_status="insufficient_evidence",
            summary="Test persistence record",
            validation_result=ValidationResult(valid=True),
            model_provider="mock",
            model_name="gpt-6.2-sol",
            prompt_version="v1.0.0",
            created_at=now,
            updated_at=now,
        )
        repo.save_recommendation(rec)
        reviewed = repo.update_recommendation_review(
            rec_id, review_status="accepted_for_future_enforcement", review_note="Approved for Phase 7"
        )
        assert reviewed is not None
        assert reviewed.review_status == "accepted_for_future_enforcement"

        # Clean up synthetic test rows cleanly
        with repo._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM analysis_runs WHERE cluster_id = %s", ("pg-ai-test",))
            conn.commit()
    finally:
        repo.close()
