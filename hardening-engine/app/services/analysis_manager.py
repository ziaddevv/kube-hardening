from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from app.agents.graph import build_hardening_graph
from app.config import Settings
from app.providers.base import LLMProvider
from app.schemas.models import (
    RBAC_WORKFLOWS,
    AnalysisRunRecord,
    CreateAnalysisRequest,
    RecommendationRecord,
    ValidationResult,
    workflow_domain,
)
from app.services.argus_client import ArgusAPIClient
from app.storage.repository import AIRepository

logger = logging.getLogger(__name__)


class DuplicateAnalysisError(RuntimeError):
    def __init__(self, existing_analysis_id: str) -> None:
        super().__init__(f"An active analysis ({existing_analysis_id}) is already running for this target.")
        self.existing_analysis_id = existing_analysis_id


class AnalysisManager:
    """Bounded async execution worker for LangGraph hardening analyses backed by PostgreSQL state."""

    def __init__(
        self,
        *,
        settings: Settings,
        repo: AIRepository,
        argus_client: ArgusAPIClient,
        provider: LLMProvider,
    ) -> None:
        self._settings = settings
        self._repo = repo
        self._argus_client = argus_client
        self._provider = provider
        self._semaphore = asyncio.Semaphore(settings.llm_max_concurrent_analyses)
        self._tasks: dict[str, asyncio.Task[None]] = {}

    @property
    def active_count(self) -> int:
        return sum(1 for t in self._tasks.values() if not t.done())

    def recover_interrupted(self) -> int:
        return self._repo.mark_interrupted_runs()

    async def submit(self, req: CreateAnalysisRequest, *, wait: bool = False) -> AnalysisRunRecord:
        if not self._provider.is_configured:
            raise RuntimeError("llm_provider_not_configured")

        domain = workflow_domain(req.workflow)
        wid = req.workload_id or ""
        sa_id = req.service_account_id

        dup = self._repo.has_active_duplicate(
            workflow=req.workflow,
            cluster_id=req.cluster_id,
            workload_id=wid,
            service_account_id=sa_id,
            target_policy_id=req.target_policy_id,
            target_role_id=req.target_role_id,
            drift_event_id=req.drift_event_id,
            rbac_drift_event_id=req.rbac_drift_event_id,
        )
        if dup:
            raise DuplicateAnalysisError(dup)

        drift_event_dict: dict[str, Any] | None = None
        if req.workflow == "drift_investigation":
            if not req.drift_event_id:
                raise ValueError("drift_event_id is required for drift_investigation workflow")
            ev = self._repo.get_drift_event(req.drift_event_id)
            if ev is None:
                raise LookupError(f"Drift event '{req.drift_event_id}' not found")
            drift_event_dict = ev.model_dump(mode="json")
        elif req.workflow == "rbac_drift_investigation":
            rbac_de_id = req.rbac_drift_event_id or req.drift_event_id
            if not rbac_de_id:
                raise ValueError("rbac_drift_event_id is required for rbac_drift_investigation workflow")
            ev = self._repo.get_rbac_drift_event(rbac_de_id)
            if ev is None:
                raise LookupError(f"RBAC drift event '{rbac_de_id}' not found")
            drift_event_dict = ev.model_dump(mode="json")
            if not sa_id:
                sa_id = ev.service_account_id

        now = datetime.now(timezone.utc)
        analysis_id = f"an_{uuid.uuid4().hex[:12]}"
        window_dict = req.observation_window.model_dump(exclude_none=True)

        run = AnalysisRunRecord(
            analysis_id=analysis_id,
            security_domain=domain,
            workflow=req.workflow,
            cluster_id=req.cluster_id,
            workload_id=wid,
            service_account_id=sa_id,
            observation_window=window_dict,
            target_policy_id=req.target_policy_id,
            target_role_id=req.target_role_id,
            drift_event_id=req.drift_event_id if domain == "network" else None,
            rbac_drift_event_id=(req.rbac_drift_event_id or req.drift_event_id) if domain == "rbac" else None,
            model_provider=self._provider.provider_name,
            model_name=self._provider.model_name,
            prompt_version=self._settings.prompt_version,
            status="queued",
            progress_stage="queued",
            progress_detail="Queued for bounded AI analysis worker",
            created_at=now,
            updated_at=now,
        )
        self._repo.create_analysis_run(run)

        if run.drift_event_id:
            self._repo.update_drift_investigation(
                run.drift_event_id,
                investigation_status="investigating",
                analysis_id=analysis_id,
            )
        if run.rbac_drift_event_id:
            self._repo.update_rbac_drift_investigation(
                run.rbac_drift_event_id,
                investigation_status="investigating",
                analysis_id=analysis_id,
            )

        task = asyncio.create_task(self._execute_run(run, drift_event_dict))
        self._tasks[analysis_id] = task
        task.add_done_callback(lambda _: self._tasks.pop(analysis_id, None))

        if wait:
            await task
            return self._repo.get_analysis_run(analysis_id) or run

        return run

    async def _execute_run(self, run: AnalysisRunRecord, drift_event_dict: dict[str, Any] | None) -> None:
        async with self._semaphore:
            started_at = datetime.now(timezone.utc)
            self._repo.update_analysis_progress(
                run.analysis_id,
                status="running",
                progress_stage="starting",
                progress_detail="Starting LangGraph investigation workflow",
                started_at=started_at,
            )

            async def on_progress(stage: str, detail: str) -> None:
                self._repo.update_analysis_progress(
                    run.analysis_id,
                    progress_stage=stage,
                    progress_detail=detail,
                )

            try:
                graph = build_hardening_graph(
                    settings=self._settings,
                    argus_client=self._argus_client,
                    provider=self._provider,
                    on_progress=on_progress,
                )
                result = await graph.ainvoke(
                    {
                        "analysis_id": run.analysis_id,
                        "security_domain": run.security_domain,
                        "workflow": run.workflow,
                        "cluster_id": run.cluster_id,
                        "workload_id": run.workload_id,
                        "service_account_id": run.service_account_id,
                        "observation_window": run.observation_window,
                        "target_policy_id": run.target_policy_id,
                        "target_role_id": run.target_role_id,
                        "drift_event_id": run.drift_event_id,
                        "rbac_drift_event_id": run.rbac_drift_event_id,
                        "drift_event": drift_event_dict,
                    }
                )
            except asyncio.CancelledError:
                self._repo.update_analysis_progress(
                    run.analysis_id,
                    status="cancelled",
                    progress_stage="cancelled",
                    progress_detail="Analysis cancelled",
                    completed_at=datetime.now(timezone.utc),
                )
                raise
            except Exception as exc:
                logger.exception("Unhandled error in analysis %s", run.analysis_id)
                self._repo.update_analysis_progress(
                    run.analysis_id,
                    status="failed",
                    progress_stage="failed",
                    progress_detail="Unhandled worker exception",
                    error_code="worker_exception",
                    error_message=f"{type(exc).__name__}: {exc}",
                    completed_at=datetime.now(timezone.utc),
                )
                return

            in_tok = int(result.get("input_tokens") or 0)
            out_tok = int(result.get("output_tokens") or 0)
            est_cost = self._settings.estimate_cost_usd(in_tok, out_tok)
            audit_calls = list(result.get("tool_calls_audit") or [])
            self._repo.save_tool_calls(run.analysis_id, audit_calls)

            completed_at = datetime.now(timezone.utc)
            final_status = str(result.get("final_status") or "failed")
            wl_ns = str(result.get("workload_namespace") or "")
            wl_name = str(result.get("workload_name") or "")
            sa_id = result.get("service_account_id") or run.service_account_id
            sa_ns = str(result.get("service_account_namespace") or "")
            sa_name = str(result.get("service_account_name") or "")

            is_rbac = run.workflow in RBAC_WORKFLOWS
            raw_out = result.get("rbac_llm_output") if is_rbac else result.get("llm_output")

            if final_status == "failed" or raw_out is None:
                self._repo.update_analysis_progress(
                    run.analysis_id,
                    status="failed",
                    progress_stage="failed",
                    progress_detail=str(result.get("error_message") or "Analysis failed"),
                    workload_namespace=wl_ns,
                    workload_name=wl_name,
                    service_account_id=sa_id,
                    service_account_namespace=sa_ns,
                    service_account_name=sa_name,
                    completed_at=completed_at,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    estimated_cost_usd=est_cost,
                    tool_call_count=len(audit_calls),
                    error_code=str(result.get("error_code") or "analysis_failed"),
                    error_message=str(result.get("error_message") or "Analysis failed"),
                )
                return

            val_res: ValidationResult = result.get("validation_result") or ValidationResult(
                valid=False, errors=["Validation did not execute"]
            )
            rec_status = raw_out.analysis_status
            if rec_status == "recommendation_generated" and not val_res.valid:
                rec_status = "validation_failed"

            rec_id = f"rec_{uuid.uuid4().hex[:12]}"
            if is_rbac:
                rec = RecommendationRecord(
                    security_domain="rbac",
                    recommendation_id=rec_id,
                    analysis_id=run.analysis_id,
                    workflow=run.workflow,
                    cluster_id=run.cluster_id,
                    workload_id=run.workload_id,
                    workload_namespace=wl_ns or sa_ns,
                    workload_name=wl_name or sa_name,
                    service_account_id=sa_id,
                    service_account_namespace=sa_ns,
                    service_account_name=sa_name,
                    observation_window=run.observation_window,
                    analysis_status=rec_status,
                    summary=raw_out.summary,
                    findings=raw_out.findings,
                    evidence_references=raw_out.evidence_references,
                    original_policy=result.get("original_manifests")[0] if result.get("original_manifests") else None,
                    proposed_policy=result.get("proposed_policy"),
                    original_policy_yaml=result.get("original_policy_yaml"),
                    proposed_policy_yaml=result.get("proposed_policy_yaml"),
                    policy_diff=result.get("policy_diff"),
                    current_permissions=result.get("granted_permissions"),
                    observed_operations=result.get("observed_operations"),
                    proposed_permissions=result.get("proposed_permissions"),
                    original_manifests=result.get("original_manifests"),
                    proposed_manifests=result.get("proposed_manifests"),
                    permission_diff=result.get("permission_diff"),
                    affected_subjects=result.get("affected_subjects"),
                    potential_impact=raw_out.potential_impact,
                    uncertainties=raw_out.uncertainties,
                    additional_information_required=raw_out.additional_information_required,
                    validation_result=val_res,
                    review_status="pending_review",
                    model_provider=self._provider.provider_name,
                    model_name=self._provider.model_name,
                    prompt_version=self._settings.prompt_version,
                    created_at=completed_at,
                    updated_at=completed_at,
                )
            else:
                rec = RecommendationRecord(
                    security_domain="network",
                    recommendation_id=rec_id,
                    analysis_id=run.analysis_id,
                    workflow=run.workflow,
                    cluster_id=run.cluster_id,
                    workload_id=run.workload_id,
                    workload_namespace=wl_ns,
                    workload_name=wl_name,
                    observation_window=run.observation_window,
                    analysis_status=rec_status,
                    summary=raw_out.summary,
                    findings=raw_out.findings,
                    evidence_references=raw_out.evidence_references,
                    proposed_ingress_rules=raw_out.proposed_ingress_rules,
                    proposed_egress_rules=raw_out.proposed_egress_rules,
                    original_policy=result.get("original_policy"),
                    proposed_policy=result.get("proposed_policy"),
                    original_policy_yaml=result.get("original_policy_yaml"),
                    proposed_policy_yaml=result.get("proposed_policy_yaml"),
                    policy_diff=result.get("policy_diff"),
                    potential_impact=raw_out.potential_impact,
                    uncertainties=raw_out.uncertainties,
                    additional_information_required=raw_out.additional_information_required,
                    validation_result=val_res,
                    review_status="pending_review",
                    model_provider=self._provider.provider_name,
                    model_name=self._provider.model_name,
                    prompt_version=self._settings.prompt_version,
                    created_at=completed_at,
                    updated_at=completed_at,
                )
            self._repo.save_recommendation(rec)

            run_status = "insufficient_evidence" if rec_status == "insufficient_evidence" else "completed"
            self._repo.update_analysis_progress(
                run.analysis_id,
                status=run_status,  # type: ignore[arg-type]
                progress_stage=run_status,
                progress_detail="Recommendation stored (advisory only; not enforced)",
                workload_namespace=wl_ns,
                workload_name=wl_name,
                service_account_id=sa_id,
                service_account_namespace=sa_ns,
                service_account_name=sa_name,
                completed_at=completed_at,
                input_tokens=in_tok,
                output_tokens=out_tok,
                estimated_cost_usd=est_cost,
                tool_call_count=len(audit_calls),
            )

            if run.drift_event_id:
                self._repo.update_drift_investigation(
                    run.drift_event_id,
                    investigation_status=(
                        "insufficient_evidence" if rec_status == "insufficient_evidence" else "recommendation_available"
                    ),
                    analysis_id=run.analysis_id,
                    recommendation_id=rec_id,
                )
            if run.rbac_drift_event_id:
                self._repo.update_rbac_drift_investigation(
                    run.rbac_drift_event_id,
                    investigation_status=(
                        "insufficient_evidence" if rec_status == "insufficient_evidence" else "recommendation_available"
                    ),
                    analysis_id=run.analysis_id,
                    recommendation_id=rec_id,
                )
