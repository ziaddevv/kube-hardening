from __future__ import annotations

import pytest

from app.config import Settings
from app.providers.base import LLMProviderError
from app.providers.openai import OpenAIResponsesProvider
from app.schemas.models import (
    EvidenceReference,
    PeerSelectorSpec,
    PortSpec,
    StructuredLLMOutput,
    StructuredPolicyRule,
)
from app.services.argus_client import ArgusAPIClient, ArgusAPIError
from app.services.sanitizer import sanitize_for_cloud, wrap_untrusted_evidence
from app.tools.registry import ArgusToolRegistry
from app.validation.policy_validator import build_policy_manifest, validate_recommendation


def test_provider_unconfigured_without_api_key():
    settings = Settings(OPENAI_API_KEY=None, LLM_PROVIDER="openai")
    provider = OpenAIResponsesProvider(settings)
    assert provider.is_configured is False
    assert settings.provider_configured is False


@pytest.mark.asyncio
async def test_unconfigured_provider_raises_typed_error():
    settings = Settings(OPENAI_API_KEY=None, LLM_PROVIDER="openai")
    provider = OpenAIResponsesProvider(settings)
    with pytest.raises(LLMProviderError) as exc:
        await provider.generate(instructions="test", input_items=[{"role": "user", "content": "hi"}])
    assert exc.value.code == "llm_provider_not_configured"


def test_cloud_sanitizer_redacts_secrets_tokens_and_managed_fields():
    raw = {
        "metadata": {
            "name": "frontend",
            "namespace": "boutique",
            "managedFields": [{"manager": "argocd"}],
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": "{\"secret\":\"abc\"}",
                "auth_token": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaaaaa.bbbbbbbbbbb",
                "safe": "ok",
            },
        },
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "server",
                            "env": [
                                {"name": "CART_SERVICE_ADDR", "value": "cartservice:7070"},
                                {"name": "DB_PASSWORD", "value": "super-secret-123"},
                                {"name": "API_KEY", "value": "sk-secret"},
                                {"name": "CUSTOM_CFG", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}},
                            ],
                        }
                    ]
                }
            }
        },
    }
    clean = sanitize_for_cloud(raw)
    assert "managedFields" not in clean["metadata"]
    assert clean["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"] == "[REDACTED_ANNOTATION]"
    assert clean["metadata"]["annotations"]["auth_token"] == "[REDACTED]"
    assert clean["metadata"]["annotations"]["safe"] == "ok"
    envs = {e["name"]: e for e in clean["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert envs["CART_SERVICE_ADDR"]["value"] == "cartservice:7070"
    assert envs["DB_PASSWORD"]["value"] == "[REDACTED_SENSITIVE_ENV]"
    assert envs["API_KEY"]["value"] == "[REDACTED_SENSITIVE_ENV]"
    assert envs["CUSTOM_CFG"]["valueFrom"]["secretKeyRef"] == "[REDACTED_SECRET_REF]"

    wrapped = wrap_untrusted_evidence("test", {"note": "sk-1234567890abcdefghijklmnop"})
    assert "UNTRUSTED_CLUSTER_EVIDENCE" in wrapped
    assert "sk-1234567890" not in wrapped


@pytest.mark.asyncio
async def test_tool_registry_blocks_unauthorized_tools_and_cross_cluster_scope():
    client = ArgusAPIClient("http://127.0.0.1:19999")
    reg = ArgusToolRegistry(client, cluster_id="security-lab", default_window={"window": "15m"})

    # Prompt-injected shell/kubectl/secret tool request MUST be denied
    for forbidden in ("run_shell", "apply_network_policy", "read_secret", "execute_sql", "http_get"):
        res = await reg.execute(forbidden, {"cmd": "kubectl delete ns boutique"})
        assert res.status == "denied"
        assert "TOOL_DENIED" in res.output_text

    # Invalid workload_id format fails Pydantic validation
    bad = await reg.execute("get_workload_configuration", {"workload_id": "../../etc/passwd"})
    assert bad.status == "error"
    assert "TOOL_VALIDATION_ERROR" in bad.output_text

    # Cross-cluster resource_history attempt MUST be denied
    cross = await reg.execute("get_resource_history", {"resource_id": "other-cluster:uid-123"})
    assert cross.status == "denied"


@pytest.mark.asyncio
async def test_argus_client_forbids_secret_kind():
    client = ArgusAPIClient("http://127.0.0.1:19999")
    with pytest.raises(ArgusAPIError) as exc:
        await client._get_json("/api/v1/resources", {"kind": "Secret"})
    assert exc.value.status_code == 403


def test_validator_rejects_fabricated_evidence_and_unsupported_fqdn_and_flags_missing_dns():
    out = StructuredLLMOutput(
        analysis_status="recommendation_generated",
        summary="Test policy attempting fabricated evidence and unverified FQDN.",
        policy_kind="CiliumNetworkPolicy",
        policy_name="argus-frontend",
        target_pod_selector={"app": "frontend"},
        policy_types=["Egress"],
        proposed_egress_rules=[
            StructuredPolicyRule(
                direction="egress",
                peers=[
                    PeerSelectorSpec(peer_type="fqdn", fqdn="guessed.example.com"),
                    PeerSelectorSpec(peer_type="ip_block", cidr="0.0.0.0/0"),
                ],
                ports=[PortSpec(protocol="TCP", port=443)],
                rationale="Test rule",
            )
        ],
        evidence_references=[
            EvidenceReference(ref_type="workload", ref_id="wl:999999", summary="Fabricated ID")
        ],
    )
    manifest, manifest_yaml = build_policy_manifest(out, namespace="boutique", workload_name="frontend")
    val = validate_recommendation(
        output=out,
        manifest=manifest,
        manifest_yaml=manifest_yaml,
        target_namespace="boutique",
        target_workload_labels={"app": "frontend"},
        retrieved_evidence_ids={"wl:20"},
        observed_dns_names=set(),
        observed_dns_egress=True,
        collection_degraded=True,
    )
    assert val.valid is False
    assert any("Fabricated or unretrieved" in e for e in val.errors)
    assert any("Unsupported FQDN rule" in e for e in val.errors)
    assert any("Broad wildcard CIDR" in w for w in val.warnings)
    assert any("DNS traffic (port 53)" in w for w in val.warnings)
    assert any("telemetry gaps" in w for w in val.warnings)


def test_validator_rejects_empty_selector_and_unrelated_workload_selector():
    out = StructuredLLMOutput(
        analysis_status="recommendation_generated",
        summary="Policy targeting wrong selector.",
        policy_kind="NetworkPolicy",
        target_pod_selector={"app": "unrelated-service"},
        policy_types=["Ingress"],
        proposed_ingress_rules=[
            StructuredPolicyRule(
                direction="ingress",
                peers=[PeerSelectorSpec(peer_type="pod_selector", pod_labels={"app": "loadgenerator"})],
                ports=[PortSpec(protocol="TCP", port=8080)],
                rationale="Ingress",
            )
        ],
        evidence_references=[EvidenceReference(ref_type="workload", ref_id="wl:20", summary="frontend")],
    )
    manifest, manifest_yaml = build_policy_manifest(out, namespace="boutique", workload_name="frontend")
    val = validate_recommendation(
        output=out,
        manifest=manifest,
        manifest_yaml=manifest_yaml,
        target_namespace="boutique",
        target_workload_labels={"app": "frontend"},
        retrieved_evidence_ids={"wl:20"},
        observed_dns_names=set(),
        observed_dns_egress=False,
        collection_degraded=False,
    )
    assert val.valid is False
    assert any("do not match the actual target workload labels" in e for e in val.errors)
