from __future__ import annotations

from typing import Any, TypedDict

from app.schemas.models import (
    SecurityDomain,
    StructuredLLMOutput,
    StructuredRBACLLMOutput,
    ToolCallAuditRecord,
    ValidationResult,
    WorkflowType,
)


class HardeningAgentState(TypedDict, total=False):
    # Input request metadata
    analysis_id: str
    security_domain: SecurityDomain
    workflow: WorkflowType
    cluster_id: str
    workload_id: str
    service_account_id: str | None
    observation_window: dict[str, Any]
    target_policy_id: str | None
    target_role_id: str | None
    drift_event_id: str | None
    rbac_drift_event_id: str | None
    drift_event: dict[str, Any] | None

    # Retrieved initial context (sanitized)
    workload_namespace: str
    workload_name: str
    workload_labels: dict[str, str]
    service_account_namespace: str
    service_account_name: str
    initial_context_text: str
    original_policy: dict[str, Any] | None
    original_policy_yaml: str | None
    retrieved_evidence_ids: set[str]
    observed_dns_names: set[str]
    observed_dns_egress: bool
    collection_degraded: bool

    # RBAC-specific retrieved context
    granted_permissions: list[dict[str, Any]]
    observed_operations: list[dict[str, Any]]
    original_manifests: list[dict[str, Any]] | None
    shared_role_names: set[str]
    system_role_names: set[str]
    affected_subjects: list[str]

    # Multi-turn Responses API conversation items (stateless store=False)
    input_items: list[dict[str, Any]]
    pending_tool_calls: list[dict[str, Any]]
    tool_calls_audit: list[ToolCallAuditRecord]
    iteration_count: int
    total_tool_calls: int

    # Token usage & budget tracking
    input_tokens: int
    output_tokens: int

    # Outputs
    llm_output: StructuredLLMOutput | None
    rbac_llm_output: StructuredRBACLLMOutput | None
    proposed_policy: dict[str, Any] | None
    proposed_policy_yaml: str | None
    policy_diff: str | None
    proposed_manifests: list[dict[str, Any]] | None
    proposed_permissions: list[dict[str, Any]] | None
    permission_diff: dict[str, Any] | None
    validation_result: ValidationResult | None
    final_status: str
    error_code: str | None
    error_message: str | None
