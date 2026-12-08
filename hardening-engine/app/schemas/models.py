from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

SecurityDomain = Literal["network", "rbac"]

NetworkWorkflowType = Literal["policy_creation", "policy_refinement", "drift_investigation"]
RBACWorkflowType = Literal["role_creation", "role_refinement", "rbac_drift_investigation"]
WorkflowType = Literal[
    "policy_creation",
    "policy_refinement",
    "drift_investigation",
    "role_creation",
    "role_refinement",
    "rbac_drift_investigation",
]

RBAC_WORKFLOWS: frozenset[str] = frozenset({"role_creation", "role_refinement", "rbac_drift_investigation"})


def workflow_domain(workflow: str) -> SecurityDomain:
    return "rbac" if workflow in RBAC_WORKFLOWS else "network"


AnalysisRunStatus = Literal[
    "queued",
    "running",
    "completed",
    "insufficient_evidence",
    "failed",
    "cancelled",
    "interrupted",
]

RecommendationAnalysisStatus = Literal[
    "recommendation_generated",
    "no_changes_recommended",
    "insufficient_evidence",
    "analysis_failed",
    "validation_failed",
]

ReviewStatus = Literal[
    "pending_review",
    "reviewed",
    "accepted_for_future_enforcement",
    "rejected",
    "requires_additional_investigation",
]

DriftActionDisposition = Literal[
    "consider_allowing",
    "consider_restricting",
    "maintain_existing",
    "monitor_relationship",
    "request_human_investigation",
    "insufficient_evidence",
]


class ObservationWindowInput(BaseModel):
    window: str | None = Field(default="15m", description="Relative lookback window such as 5m, 15m, 1h, 24h")
    start: str | None = Field(default=None, description="Explicit UTC RFC3339 start timestamp")
    end: str | None = Field(default=None, description="Explicit UTC RFC3339 end timestamp")


class EvidenceReference(BaseModel):
    ref_type: Literal[
        "workload",
        "resource_version",
        "communication_edge",
        "flow_observation",
        "policy",
        "service",
        "collection_window",
        "drift_event",
        "service_account",
        "rbac_role",
        "rbac_binding",
        "audit_operation",
        "audit_event",
        "rbac_finding",
        "rbac_drift_event",
    ]
    ref_id: str = Field(min_length=1, max_length=256)
    summary: str = Field(min_length=1, max_length=500)


class SecurityFinding(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    category: Literal[
        "missing_isolation",
        "excessive_permission",
        "external_communication",
        "dropped_traffic",
        "configuration_mismatch",
        "communication_drift",
        "telemetry_limitation",
        "uncertain_dependency",
        "overprivileged_rbac",
        "wildcard_permission",
        "sensitive_resource_access",
        "shared_service_account",
        "shared_role",
        "overlapping_bindings",
        "denied_api_request",
        "rbac_drift",
        "audit_limitation",
    ]
    severity: Literal["info", "low", "medium", "high"]
    description: str = Field(min_length=1, max_length=1200)
    evidence_ids: list[str] = Field(default_factory=list)


class PortSpec(BaseModel):
    protocol: Literal["TCP", "UDP", "SCTP"] = "TCP"
    port: int = Field(ge=1, le=65535)


class PeerSelectorSpec(BaseModel):
    peer_type: Literal["pod_selector", "namespace_selector", "ip_block", "fqdn"]
    namespace: str | None = None
    namespace_labels: dict[str, str] | None = None
    pod_labels: dict[str, str] | None = None
    cidr: str | None = None
    except_cidrs: list[str] | None = None
    fqdn: str | None = None
    description: str = ""


class StructuredPolicyRule(BaseModel):
    direction: Literal["ingress", "egress"]
    peers: list[PeerSelectorSpec] = Field(default_factory=list)
    ports: list[PortSpec] = Field(default_factory=list)
    rationale: str = Field(min_length=1, max_length=600)
    evidence_ids: list[str] = Field(default_factory=list)


class StructuredLLMOutput(BaseModel):
    """Strict structured JSON contract returned by the LLM for NetworkPolicy workflows."""

    analysis_status: Literal[
        "recommendation_generated",
        "no_changes_recommended",
        "insufficient_evidence",
    ]
    summary: str = Field(min_length=10, max_length=2000)
    drift_disposition: DriftActionDisposition | None = None
    policy_kind: Literal["NetworkPolicy", "CiliumNetworkPolicy"] = "NetworkPolicy"
    policy_name: str | None = None
    target_pod_selector: dict[str, str] = Field(default_factory=dict)
    policy_types: list[Literal["Ingress", "Egress"]] = Field(default_factory=list)
    proposed_ingress_rules: list[StructuredPolicyRule] = Field(default_factory=list)
    proposed_egress_rules: list[StructuredPolicyRule] = Field(default_factory=list)
    findings: list[SecurityFinding] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    potential_impact: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    additional_information_required: list[str] = Field(default_factory=list)


# ---- Phase 7B: Structured RBAC LLM Output Models ----


class RBACPolicyRuleSpec(BaseModel):
    api_groups: list[str] = Field(default_factory=lambda: [""])
    resources: list[str] = Field(min_length=1)
    verbs: list[str] = Field(min_length=1)
    resource_names: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1, max_length=600)
    evidence_ids: list[str] = Field(default_factory=list)


class StructuredRBACLLMOutput(BaseModel):
    """Strict structured JSON contract returned by the LLM for RBAC hardening workflows.
    Never generates ClusterRole/ClusterRoleBinding or raw unvalidated YAML."""

    analysis_status: Literal[
        "recommendation_generated",
        "no_changes_recommended",
        "insufficient_evidence",
    ]
    summary: str = Field(min_length=10, max_length=2000)
    drift_disposition: DriftActionDisposition | None = None
    no_additional_permissions_needed: bool = Field(
        default=False,
        description=(
            "Set true ONLY when the ServiceAccount needs zero Kubernetes API permissions "
            "(and proposed_rules is empty with analysis_status='no_changes_recommended'). "
            "Set false whenever proposed_rules contains least-privilege rules to create or refine."
        ),
    )
    proposed_role_name: str | None = None
    proposed_role_binding_name: str | None = None
    target_namespace: str | None = None
    proposed_rules: list[RBACPolicyRuleSpec] = Field(default_factory=list)
    preserved_unobserved_permissions: list[str] = Field(default_factory=list)
    denied_operations_not_granted: list[str] = Field(default_factory=list)
    shared_role_warning: str | None = None
    overlapping_bindings_note: str | None = None
    affected_subjects: list[str] = Field(default_factory=list)
    findings: list[SecurityFinding] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    potential_impact: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    additional_information_required: list[str] = Field(default_factory=list)


class ValidationCheckItem(BaseModel):
    check: str
    passed: bool
    severity: Literal["info", "warning", "error"]
    message: str


class ValidationResult(BaseModel):
    valid: bool
    preliminary_notice: str = (
        "Preliminary deterministic syntax, selector, CIDR, and evidence-reference validation only. "
        "Does not prove authoritative effective Kubernetes/Cilium policy semantics or application safety."
    )
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    checks: list[ValidationCheckItem] = Field(default_factory=list)


class RecommendationRecord(BaseModel):
    schema_version: str = "v1"
    security_domain: SecurityDomain = "network"
    recommendation_id: str
    analysis_id: str
    workflow: WorkflowType
    cluster_id: str
    workload_id: str = ""
    workload_namespace: str = ""
    workload_name: str = ""
    service_account_id: str | None = None
    service_account_namespace: str = ""
    service_account_name: str = ""
    observation_window: dict[str, Any]
    analysis_status: RecommendationAnalysisStatus
    summary: str
    findings: list[SecurityFinding] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    proposed_ingress_rules: list[StructuredPolicyRule] = Field(default_factory=list)
    proposed_egress_rules: list[StructuredPolicyRule] = Field(default_factory=list)
    original_policy: dict[str, Any] | None = None
    proposed_policy: dict[str, Any] | None = None
    original_policy_yaml: str | None = None
    proposed_policy_yaml: str | None = None
    policy_diff: str | None = None
    # Phase 7B RBAC structured outputs (null for network recommendations)
    current_permissions: list[dict[str, Any]] | None = None
    observed_operations: list[dict[str, Any]] | None = None
    proposed_permissions: list[dict[str, Any]] | None = None
    original_manifests: list[dict[str, Any]] | None = None
    proposed_manifests: list[dict[str, Any]] | None = None
    permission_diff: dict[str, Any] | None = None
    affected_subjects: list[str] | None = None
    potential_impact: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    additional_information_required: list[str] = Field(default_factory=list)
    validation_result: ValidationResult
    review_status: ReviewStatus = "pending_review"
    review_note: str = ""
    reviewed_at: datetime | None = None
    enforcement_notice: str = (
        "Recommendation NOT enforced. Advisory only; Kubernetes cluster writes and automated RBAC enforcement are disabled."
    )
    model_provider: str
    model_name: str
    prompt_version: str
    created_at: datetime
    updated_at: datetime


class ToolCallAuditRecord(BaseModel):
    sequence_no: int
    tool_name: str
    sanitized_args: dict[str, Any] = Field(default_factory=dict)
    status: Literal["ok", "error", "denied"]
    evidence_references: list[str] = Field(default_factory=list)
    result_summary: str = ""
    duration_ms: int = 0
    error_message: str | None = None
    created_at: datetime


class AnalysisRunRecord(BaseModel):
    analysis_id: str
    security_domain: SecurityDomain = "network"
    workflow: WorkflowType
    cluster_id: str
    workload_id: str = ""
    workload_namespace: str = ""
    workload_name: str = ""
    service_account_id: str | None = None
    service_account_namespace: str = ""
    service_account_name: str = ""
    observation_window: dict[str, Any]
    target_policy_id: str | None = None
    target_role_id: str | None = None
    drift_event_id: str | None = None
    rbac_drift_event_id: str | None = None
    model_provider: str
    model_name: str
    prompt_version: str
    status: AnalysisRunStatus
    progress_stage: str
    progress_detail: str = ""
    started_at: datetime | None = None
    completed_at: datetime | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    tool_call_count: int = 0
    error_code: str | None = None
    error_message: str | None = None
    recommendation_id: str | None = None
    tool_calls: list[ToolCallAuditRecord] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class CreateAnalysisRequest(BaseModel):
    workflow: WorkflowType
    cluster_id: str = Field(default="security-lab", min_length=1, max_length=128)
    workload_id: str | None = Field(default=None, min_length=3, max_length=64, pattern=r"^wl:\d+$")
    service_account_id: str | None = Field(default=None, min_length=3, max_length=256)
    observation_window: ObservationWindowInput = Field(default_factory=ObservationWindowInput)
    target_policy_id: str | None = Field(default=None, max_length=256)
    target_role_id: str | None = Field(default=None, max_length=256)
    drift_event_id: str | None = Field(default=None, max_length=128)
    rbac_drift_event_id: str | None = Field(default=None, max_length=128)
    confirm_cloud_submission: bool = Field(
        default=True,
        description="Explicit user confirmation that sanitized context may be sent to the configured cloud LLM.",
    )

    @model_validator(mode="after")
    def _validate_domain_target(self) -> CreateAnalysisRequest:
        if self.workflow in RBAC_WORKFLOWS:
            if not self.service_account_id and not self.workload_id:
                raise ValueError(f"workflow '{self.workflow}' requires service_account_id (or workload_id).")
        else:
            if not self.workload_id:
                raise ValueError(f"workflow '{self.workflow}' requires workload_id (e.g. wl:12).")
        return self


class UpdateReviewRequest(BaseModel):
    review_status: ReviewStatus
    review_note: str = Field(default="", max_length=1000)


class CreateBaselineRequest(BaseModel):
    cluster_id: str = Field(default="security-lab", min_length=1, max_length=128)
    scope_type: Literal["workload", "namespace"] = "namespace"
    namespace: str = Field(min_length=1, max_length=128)
    workload_id: str | None = Field(default=None, pattern=r"^wl:\d+$")
    observation_window: ObservationWindowInput = Field(default_factory=ObservationWindowInput)
    notes: str = Field(default="", max_length=500)


class BaselineRecord(BaseModel):
    baseline_id: str
    cluster_id: str
    scope_type: Literal["workload", "namespace"]
    namespace: str
    workload_id: str | None = None
    workload_name: str | None = None
    observation_start: datetime
    observation_end: datetime
    window_resolution: str
    relationships: list[dict[str, Any]] = Field(default_factory=list)
    config_versions: dict[str, str] = Field(default_factory=dict)
    collection_coverage: dict[str, Any] = Field(default_factory=dict)
    notes: str = ""
    caveat: str = (
        "A communication baseline represents previously observed runtime behavior, not an automatically authorized allowlist."
    )
    created_at: datetime


class DriftCheckRequest(BaseModel):
    baseline_id: str = Field(min_length=1, max_length=128)
    observation_window: ObservationWindowInput = Field(default_factory=ObservationWindowInput)


class DriftEventRecord(BaseModel):
    drift_event_id: str
    baseline_id: str
    cluster_id: str
    namespace: str
    workload_id: str | None = None
    workload_name: str | None = None
    comparison_start: datetime
    comparison_end: datetime
    drift_type: str
    src_endpoint_key: str
    dst_endpoint_key: str
    protocol: str
    destination_port: int | None = None
    verdict_summary: dict[str, Any] = Field(default_factory=dict)
    baseline_observation: dict[str, Any] | None = None
    current_observation: dict[str, Any] = Field(default_factory=dict)
    misleading_flags: list[str] = Field(default_factory=list)
    investigation_status: str
    latest_analysis_id: str | None = None
    latest_recommendation_id: str | None = None
    detected_at: datetime
    updated_at: datetime


# ---- Phase 7B: RBAC Baselines & RBAC Drift Events ----


class CreateRBACBaselineRequest(BaseModel):
    cluster_id: str = Field(default="security-lab", min_length=1, max_length=128)
    scope_type: Literal["service_account", "namespace"] = "namespace"
    namespace: str = Field(min_length=1, max_length=128)
    service_account_id: str | None = Field(default=None, min_length=3, max_length=256)
    observation_window: ObservationWindowInput = Field(default_factory=lambda: ObservationWindowInput(window="1h"))
    notes: str = Field(default="", max_length=500)


class RBACBaselineRecord(BaseModel):
    baseline_id: str
    cluster_id: str
    scope_type: Literal["service_account", "namespace"]
    namespace: str
    service_account_id: str | None = None
    service_account_name: str | None = None
    observation_start: datetime
    observation_end: datetime
    observed_operations: list[dict[str, Any]] = Field(default_factory=list)
    granted_permissions: list[dict[str, Any]] = Field(default_factory=list)
    role_binding_versions: dict[str, str] = Field(default_factory=dict)
    audit_coverage: dict[str, Any] = Field(default_factory=dict)
    notes: str = ""
    created_at: datetime


class RBACDriftCheckRequest(BaseModel):
    baseline_id: str = Field(min_length=1, max_length=128)
    observation_window: ObservationWindowInput = Field(default_factory=lambda: ObservationWindowInput(window="1h"))


class RBACDriftEventRecord(BaseModel):
    drift_event_id: str
    baseline_id: str
    cluster_id: str
    namespace: str
    service_account_id: str
    service_account_name: str = ""
    comparison_start: datetime
    comparison_end: datetime
    drift_category: Literal["runtime_permission_usage", "rbac_configuration"]
    drift_type: str
    api_group: str = ""
    resource: str = ""
    subresource: str = ""
    verb: str = ""
    target_namespace: str = ""
    authorization_decision: str = ""
    baseline_state: dict[str, Any] | None = None
    current_state: dict[str, Any] = Field(default_factory=dict)
    misleading_flags: list[str] = Field(default_factory=list)
    investigation_status: str = "uninvestigated"
    latest_analysis_id: str | None = None
    latest_recommendation_id: str | None = None
    detected_at: datetime
    updated_at: datetime


class SetCredentialsRequest(BaseModel):
    api_key: str = Field(min_length=8, max_length=512, description="Provider API key held strictly in process memory.")


class AIStatusResponse(BaseModel):
    checked_at: datetime
    service_available: bool
    database_connected: bool
    argus_api_reachable: bool
    provider: str
    model: str
    base_url: str
    provider_configured: bool
    key_source: Literal["none", "env_secret", "runtime_ui"] = "none"
    allow_runtime_ui_api_key: bool = True
    operational: bool
    store_responses_disabled: bool
    prompt_version: str
    active_analyses: int
    max_concurrent_analyses: int
    cloud_privacy_notice: str
    message: str
