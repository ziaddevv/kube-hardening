from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.agents.graph import build_hardening_graph
from app.config import Settings
from app.main import create_app
from app.providers.base import LLMProvider, LLMResponse, LLMToolCall
from app.schemas.models import (
    CreateRBACBaselineRequest,
    EvidenceReference,
    ObservationWindowInput,
    RBACDriftCheckRequest,
    RBACPolicyRuleSpec,
    StructuredRBACLLMOutput,
)
from app.storage.repository import InMemoryAIRepository
from app.tools.registry import ArgusToolRegistry
from app.validation.rbac_validator import (
    build_rbac_manifests,
    compute_rbac_permission_diff,
    validate_rbac_recommendation,
)
from app.workflows.rbac_drift import create_rbac_baseline, run_rbac_drift_check


class FakeRBACArgusClient:
    """In-memory mock of the read-only Argus Phase 7B Go REST API."""

    def __init__(self) -> None:
        self.extra_ops: list[dict[str, Any]] = []
        self.extra_perms: list[dict[str, Any]] = []
        self.shared_role = False

    async def ping(self) -> bool:
        return True

    async def get_status(self, cluster_id: str) -> dict[str, Any]:
        return {
            "cluster_id": cluster_id,
            "audit": {
                "status": "active",
                "seconds_since_last_audit": 2,
                "audit_events_last_hour": 420,
                "audit_dropped_24h": 0,
            },
            "inventory": {"synced": True},
        }

    async def list_service_accounts(self, cluster_id: str, namespace: str | None = None, **_: Any) -> dict[str, Any]:
        return {
            "cluster_id": cluster_id,
            "service_accounts": [
                {
                    "id": f"{cluster_id}:argus-rbac-test:inventory-reader",
                    "namespace": namespace or "argus-rbac-test",
                    "name": "inventory-reader",
                }
            ],
        }

    async def get_service_account(self, sa_id: str, window: Any = None) -> dict[str, Any]:
        ctx = await self.get_service_account_security_context(sa_id, window)
        return {"service_account": ctx["identity"], "findings": ctx["security_findings"]}

    async def get_service_account_workloads(self, sa_id: str) -> dict[str, Any]:
        return {
            "service_account_id": sa_id,
            "workloads": [{"workload_id": "wl:42", "workload_kind": "Deployment", "workload_name": "inventory-reader"}],
            "total": 1,
            "shared_workload_ambiguity": False,
        }

    async def get_service_account_bindings(self, sa_id: str) -> dict[str, Any]:
        ctx = await self.get_service_account_security_context(sa_id)
        inv = ctx["permission_inventory"]
        return {
            "service_account_id": sa_id,
            "bindings": inv["bindings"],
            "roles": inv["roles"],
            "total_bindings": len(inv["bindings"]),
            "total_roles": len(inv["roles"]),
        }

    async def get_service_account_permissions(self, sa_id: str) -> dict[str, Any]:
        ctx = await self.get_service_account_security_context(sa_id)
        return ctx["permission_inventory"]

    async def get_service_account_aal(self, sa_id: str, window: Any = None) -> dict[str, Any]:
        ctx = await self.get_service_account_security_context(sa_id, window)
        return ctx["aggregated_audit_logs"]

    async def get_service_account_security_context(self, sa_id: str, window: Any = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        ops = [
            {
                "api_group": "",
                "resource": "configmaps",
                "subresource": "",
                "verb": "list",
                "namespace": "argus-rbac-test",
                "authorization_decision": "allowed",
                "event_count": 15,
                "allowed_count": 15,
                "denied_count": 0,
            },
            {
                "api_group": "",
                "resource": "configmaps",
                "subresource": "",
                "verb": "delete",
                "namespace": "argus-rbac-test",
                "authorization_decision": "denied",
                "event_count": 3,
                "allowed_count": 0,
                "denied_count": 3,
            },
            *self.extra_ops,
        ]
        perms = [
            {
                "api_group": "",
                "resource": "configmaps",
                "subresource": "",
                "verb": "list",
                "scope": "namespace",
                "namespace": "argus-rbac-test",
                "source_role": "broad-role",
                "source_role_kind": "Role",
                "source_binding": "broad-binding",
                "source_binding_kind": "RoleBinding",
                "is_wildcard": False,
                "is_sensitive": False,
            },
            {
                "api_group": "",
                "resource": "services",
                "subresource": "",
                "verb": "delete",
                "scope": "namespace",
                "namespace": "argus-rbac-test",
                "source_role": "broad-role",
                "source_role_kind": "Role",
                "source_binding": "broad-binding",
                "source_binding_kind": "RoleBinding",
                "is_wildcard": False,
                "is_sensitive": False,
            },
            *self.extra_perms,
        ]
        return {
            "identity": {
                "id": "security-lab:argus-rbac-test:inventory-reader",
                "cluster_id": "security-lab",
                "namespace": "argus-rbac-test",
                "name": "inventory-reader",
                "associated_workloads": [
                    {"workload_id": "wl:42", "workload_kind": "Deployment", "workload_name": "inventory-reader"}
                ],
                "shared_workload_ambiguity": False,
            },
            "permission_inventory": {
                "service_account_id": "security-lab:argus-rbac-test:inventory-reader",
                "roles": [
                    {
                        "id": "security-lab:role-uid-1",
                        "uid": "role-uid-1",
                        "kind": "Role",
                        "namespace": "argus-rbac-test",
                        "name": "broad-role",
                        "resource_version": "101",
                        "is_system_managed": False,
                        "shared_by_multiple_subjects": self.shared_role,
                        "raw_configuration": {
                            "apiVersion": "rbac.authorization.k8s.io/v1",
                            "kind": "Role",
                            "metadata": {"name": "broad-role", "namespace": "argus-rbac-test"},
                            "rules": [{"apiGroups": [""], "resources": ["configmaps", "services"], "verbs": ["list", "delete"]}],
                        },
                    }
                ],
                "bindings": [
                    {
                        "id": "security-lab:binding-uid-1",
                        "uid": "binding-uid-1",
                        "kind": "RoleBinding",
                        "namespace": "argus-rbac-test",
                        "name": "broad-binding",
                        "resource_version": "102",
                        "role_ref": {"kind": "Role", "name": "broad-role"},
                    }
                ],
                "granted_permissions": perms,
            },
            "aggregated_audit_logs": {
                "service_account_id": "security-lab:argus-rbac-test:inventory-reader",
                "window_start": now,
                "window_end": now,
                "operations": ops,
            },
            "security_findings": [
                {"id": "finding-1", "severity": "medium", "title": "Unused write verbs on services"}
            ],
            "audit_collection_health": {"status": "active", "audit_dropped_24h": 0},
        }

    async def get_workload_configuration(self, workload_id: str) -> dict[str, Any]:
        return {"workload_id": workload_id, "resource": {"uid": "wl-uid-42", "resource_version": "500"}}

    async def get_resource_history(self, resource_id: str, limit: int = 10) -> dict[str, Any]:
        return {"resource_id": resource_id, "history": [{"resource_version": "101", "event_type": "ADDED"}]}

    async def list_rbac_findings(self, cluster_id: str, **_: Any) -> dict[str, Any]:
        return {"cluster_id": cluster_id, "findings": [{"id": "finding-1"}], "total": 1}

    async def list_audit_events(self, cluster_id: str, **_: Any) -> dict[str, Any]:
        return {"cluster_id": cluster_id, "events": [{"id": 99, "audit_id": "aud-99", "verb": "delete", "resource": "configmaps"}]}


class ScriptedRBACProvider(LLMProvider):
    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)
        self._idx = 0

    @property
    def provider_name(self) -> str:
        return "mock"

    @property
    def model_name(self) -> str:
        return "mock-rbac"

    @property
    def is_configured(self) -> bool:
        return True

    async def generate(self, **_: Any) -> LLMResponse:
        resp = self._responses[min(self._idx, len(self._responses) - 1)]
        self._idx += 1
        return resp


def test_rbac_tool_registry_11_tools_and_cross_cluster_rejection() -> None:
    client = FakeRBACArgusClient()
    reg = ArgusToolRegistry(client, cluster_id="security-lab", default_window={"window": "1h"})  # type: ignore[arg-type]

    rbac_tools = set(reg.tool_names_for_domain("rbac"))
    expected_11 = {
        "get_service_account",
        "get_service_account_workloads",
        "get_service_account_roles",
        "get_service_account_bindings",
        "get_granted_permissions",
        "get_aggregated_audit_logs",
        "get_rbac_security_context",
        "get_rbac_configuration_history",
        "get_rbac_findings",
        "get_audit_events",
        "get_audit_collection_health",
    }
    assert expected_11.issubset(rbac_tools)

    # Cross-cluster RBAC access must be denied
    res = asyncio.run(reg.execute("get_service_account", {"service_account_id": "other-cluster:ns:sa"}))
    assert res.status == "denied"

    # Non-existent / write tool must be denied
    res_write = asyncio.run(reg.execute("kubectl_apply_role", {"yaml": "kind: ClusterRole"}))
    assert res_write.status == "denied"


def test_rbac_validator_blocks_wildcards_escalation_denied_expansion_and_shared_role_edit() -> None:
    # 1. Wildcard & escalation & denied-request expansion
    bad_out = StructuredRBACLLMOutput(
        analysis_status="recommendation_generated",
        summary="Attempt to grant wildcards, bind escalation, and denied delete configmaps.",
        proposed_role_name="broad-role",
        target_namespace="argus-rbac-test",
        proposed_rules=[
            RBACPolicyRuleSpec(
                api_groups=[""],
                resources=["configmaps", "*"],
                verbs=["list", "delete", "bind"],
                rationale="Overly broad test rule",
            )
        ],
        evidence_references=[
            EvidenceReference(ref_type="service_account", ref_id="security-lab:argus-rbac-test:inventory-reader", summary="SA")
        ],
    )
    manifests, yaml_text = build_rbac_manifests(bad_out, namespace="argus-rbac-test", service_account_name="inventory-reader")
    val = validate_rbac_recommendation(
        output=bad_out,
        manifests=manifests,
        manifest_yaml=yaml_text,
        workflow="role_refinement",
        target_namespace="argus-rbac-test",
        target_sa_name="inventory-reader",
        retrieved_evidence_ids={"security-lab:argus-rbac-test:inventory-reader"},
        granted_permissions=[{"api_group": "", "resource": "configmaps", "verb": "list"}],
        observed_operations=[
            {"api_group": "", "resource": "configmaps", "verb": "list", "authorization_decision": "allowed"},
            {"api_group": "", "resource": "configmaps", "verb": "delete", "authorization_decision": "denied"},
        ],
        shared_role_names={"broad-role"},
        system_role_names={"system:controller"},
        audit_degraded=False,
    )
    assert not val.valid
    failed_checks = {c.check for c in val.checks if not c.passed and c.severity == "error"}
    assert "no_wildcard_permissions" in failed_checks
    assert "no_privilege_escalation_rules" in failed_checks
    assert "no_denied_request_privilege_expansion" in failed_checks
    assert "no_in_place_shared_role_edit" in failed_checks


def test_rbac_role_creation_langgraph_workflow_end_to_end() -> None:
    client = FakeRBACArgusClient()
    provider = ScriptedRBACProvider(
        [
            LLMResponse(
                tool_calls=[
                    LLMToolCall(
                        call_id="call_1",
                        name="get_workload_configuration",
                        arguments={"workload_id": "wl:42"},
                    )
                ],
                raw_output_items=[{"type": "function_call", "call_id": "call_1", "name": "get_workload_configuration", "arguments": '{"workload_id":"wl:42"}'}],
                input_tokens=150,
                output_tokens=40,
            ),
            LLMResponse(
                parsed_json={
                    "analysis_status": "recommendation_generated",
                    "summary": "Create a least-privilege namespaced Role allowing only list on configmaps; denied delete requests are excluded.",
                    "no_additional_permissions_needed": False,
                    "proposed_role_name": "inventory-reader-least-privilege",
                    "proposed_role_binding_name": "inventory-reader-least-privilege-binding",
                    "target_namespace": "argus-rbac-test",
                    "proposed_rules": [
                        {
                            "api_groups": [""],
                            "resources": ["configmaps"],
                            "verbs": ["list"],
                            "resource_names": [],
                            "rationale": "Observed 15 allowed list calls on configmaps.",
                            "evidence_ids": ["op:list:configmaps"],
                        }
                    ],
                    "denied_operations_not_granted": ["delete core/configmaps"],
                    "affected_subjects": ["ServiceAccount:argus-rbac-test/inventory-reader"],
                    "findings": [
                        {
                            "title": "Denied configmaps delete requests excluded",
                            "category": "denied_api_request",
                            "severity": "medium",
                            "description": "3 denied delete requests on configmaps were observed and intentionally NOT granted.",
                            "evidence_ids": ["op:delete:configmaps"],
                        }
                    ],
                    "evidence_references": [
                        {
                            "ref_type": "service_account",
                            "ref_id": "security-lab:argus-rbac-test:inventory-reader",
                            "summary": "Target ServiceAccount identity",
                        },
                        {
                            "ref_type": "audit_operation",
                            "ref_id": "op:list:configmaps",
                            "summary": "15 allowed list calls on configmaps",
                        },
                    ],
                    "potential_impact": ["Only list on configmaps is permitted; any rare get/watch path must be verified."],
                    "uncertainties": ["Short observation window."],
                    "additional_information_required": [],
                },
                input_tokens=200,
                output_tokens=120,
            ),
        ]
    )

    graph = build_hardening_graph(
        settings=Settings(),
        argus_client=client,  # type: ignore[arg-type]
        provider=provider,
    )
    res = asyncio.run(
        graph.ainvoke(
            {
                "analysis_id": "an_test_rbac",
                "workflow": "role_creation",
                "cluster_id": "security-lab",
                "workload_id": "",
                "service_account_id": "security-lab:argus-rbac-test:inventory-reader",
                "observation_window": {"window": "1h"},
            }
        )
    )
    assert res["final_status"] == "completed"
    assert res["validation_result"].valid is True
    assert len(res["proposed_manifests"]) == 2
    assert res["proposed_manifests"][0]["kind"] == "Role"
    assert res["proposed_manifests"][1]["kind"] == "RoleBinding"
    assert "delete core/configmaps" in res["permission_diff"]["denied_not_granted"]
    assert res["total_tool_calls"] == 1


def test_rbac_deterministic_drift_runtime_and_config_via_api() -> None:
    client = FakeRBACArgusClient()
    repo = InMemoryAIRepository()
    provider = ScriptedRBACProvider([])
    app = create_app(
        settings=Settings(),
        repo=repo,
        argus_client=client,  # type: ignore[arg-type]
        provider=provider,
    )

    with TestClient(app) as tc:
        # 1. Capture RBAC baseline
        b_resp = tc.post(
            "/api/v1/ai/rbac/baselines",
            json={
                "cluster_id": "security-lab",
                "scope_type": "service_account",
                "namespace": "argus-rbac-test",
                "service_account_id": "security-lab:argus-rbac-test:inventory-reader",
                "observation_window": {"window": "1h"},
                "notes": "Initial baseline",
            },
        )
        assert b_resp.status_code == 201, b_resp.text
        baseline_id = b_resp.json()["baseline"]["baseline_id"]

        # 2. Introduce BOTH runtime drift (new subresource pods/log) AND config drift (new secrets grant)
        client.extra_ops.append(
            {
                "api_group": "",
                "resource": "pods",
                "subresource": "log",
                "verb": "get",
                "namespace": "argus-rbac-test",
                "authorization_decision": "allowed",
                "event_count": 2,
                "allowed_count": 2,
                "denied_count": 0,
            }
        )
        client.extra_perms.append(
            {
                "api_group": "",
                "resource": "secrets",
                "subresource": "",
                "verb": "get",
                "scope": "namespace",
                "namespace": "argus-rbac-test",
                "source_role": "broad-role",
                "source_role_kind": "Role",
                "source_binding": "broad-binding",
                "source_binding_kind": "RoleBinding",
                "is_wildcard": False,
                "is_sensitive": True,
            }
        )

        # 3. Check RBAC drift deterministically
        d_resp = tc.post(
            "/api/v1/ai/rbac/drift/check",
            json={"baseline_id": baseline_id, "observation_window": {"window": "1h"}},
        )
        assert d_resp.status_code == 200, d_resp.text
        data = d_resp.json()
        assert data["detected_count"] == 2
        cats = {e["drift_category"] for e in data["events"]}
        types = {e["drift_type"] for e in data["events"]}
        assert cats == {"runtime_permission_usage", "rbac_configuration"}
        assert "new_subresource_access" in types
        assert "new_sensitive_resource_access" in types

        # 4. List RBAC drift events with category filter
        list_resp = tc.get("/api/v1/ai/rbac/drift/events?drift_category=rbac_configuration")
        assert list_resp.status_code == 200
        assert list_resp.json()["total"] == 1
