from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from app.schemas.models import (
    AnalysisRunRecord,
    AnalysisRunStatus,
    BaselineRecord,
    DriftEventRecord,
    RBACBaselineRecord,
    RBACDriftEventRecord,
    RecommendationRecord,
    ReviewStatus,
    ToolCallAuditRecord,
)

logger = logging.getLogger(__name__)
MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"


class AIRepository(ABC):
    """Persistence contract for analysis runs, tool call audits, recommendations,
    network baselines/drift, and RBAC baselines/drift."""

    @abstractmethod
    def ping(self) -> bool: ...

    @abstractmethod
    def close(self) -> None: ...

    @abstractmethod
    def mark_interrupted_runs(self) -> int: ...

    @abstractmethod
    def has_active_duplicate(
        self,
        *,
        workflow: str,
        cluster_id: str,
        workload_id: str,
        service_account_id: str | None = None,
        target_policy_id: str | None = None,
        target_role_id: str | None = None,
        drift_event_id: str | None = None,
        rbac_drift_event_id: str | None = None,
    ) -> str | None: ...

    @abstractmethod
    def create_analysis_run(self, run: AnalysisRunRecord) -> None: ...

    @abstractmethod
    def update_analysis_progress(
        self,
        analysis_id: str,
        *,
        status: AnalysisRunStatus | None = None,
        progress_stage: str | None = None,
        progress_detail: str | None = None,
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        estimated_cost_usd: float | None = None,
        tool_call_count: int | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        workload_namespace: str | None = None,
        workload_name: str | None = None,
        service_account_id: str | None = None,
        service_account_namespace: str | None = None,
        service_account_name: str | None = None,
    ) -> None: ...

    @abstractmethod
    def save_tool_calls(self, analysis_id: str, calls: list[ToolCallAuditRecord]) -> None: ...

    @abstractmethod
    def get_analysis_run(self, analysis_id: str) -> AnalysisRunRecord | None: ...

    @abstractmethod
    def list_analysis_runs(
        self,
        *,
        cluster_id: str | None = None,
        security_domain: str | None = None,
        workload_id: str | None = None,
        service_account_id: str | None = None,
        workflow: str | None = None,
        limit: int = 50,
    ) -> list[AnalysisRunRecord]: ...

    @abstractmethod
    def save_recommendation(self, rec: RecommendationRecord) -> None: ...

    @abstractmethod
    def get_recommendation(self, recommendation_id: str) -> RecommendationRecord | None: ...

    @abstractmethod
    def list_recommendations(
        self,
        *,
        cluster_id: str | None = None,
        security_domain: str | None = None,
        workload_id: str | None = None,
        service_account_id: str | None = None,
        workflow: str | None = None,
        review_status: str | None = None,
        limit: int = 50,
    ) -> list[RecommendationRecord]: ...

    @abstractmethod
    def update_recommendation_review(
        self, recommendation_id: str, *, review_status: ReviewStatus, review_note: str
    ) -> RecommendationRecord | None: ...

    @abstractmethod
    def save_baseline(self, baseline: BaselineRecord) -> None: ...

    @abstractmethod
    def get_baseline(self, baseline_id: str) -> BaselineRecord | None: ...

    @abstractmethod
    def list_baselines(
        self, *, cluster_id: str | None = None, namespace: str | None = None, limit: int = 50
    ) -> list[BaselineRecord]: ...

    @abstractmethod
    def save_drift_events(self, events: list[DriftEventRecord]) -> None: ...

    @abstractmethod
    def get_drift_event(self, drift_event_id: str) -> DriftEventRecord | None: ...

    @abstractmethod
    def list_drift_events(
        self,
        *,
        cluster_id: str | None = None,
        namespace: str | None = None,
        baseline_id: str | None = None,
        limit: int = 100,
    ) -> list[DriftEventRecord]: ...

    @abstractmethod
    def update_drift_investigation(
        self,
        drift_event_id: str,
        *,
        investigation_status: str,
        analysis_id: str | None = None,
        recommendation_id: str | None = None,
    ) -> None: ...

    # ---- Phase 7B: RBAC Baselines & RBAC Drift ----

    @abstractmethod
    def save_rbac_baseline(self, baseline: RBACBaselineRecord) -> None: ...

    @abstractmethod
    def get_rbac_baseline(self, baseline_id: str) -> RBACBaselineRecord | None: ...

    @abstractmethod
    def list_rbac_baselines(
        self, *, cluster_id: str | None = None, namespace: str | None = None, limit: int = 50
    ) -> list[RBACBaselineRecord]: ...

    @abstractmethod
    def save_rbac_drift_events(self, events: list[RBACDriftEventRecord]) -> None: ...

    @abstractmethod
    def get_rbac_drift_event(self, drift_event_id: str) -> RBACDriftEventRecord | None: ...

    @abstractmethod
    def list_rbac_drift_events(
        self,
        *,
        cluster_id: str | None = None,
        namespace: str | None = None,
        baseline_id: str | None = None,
        drift_category: str | None = None,
        limit: int = 100,
    ) -> list[RBACDriftEventRecord]: ...

    @abstractmethod
    def update_rbac_drift_investigation(
        self,
        drift_event_id: str,
        *,
        investigation_status: str,
        analysis_id: str | None = None,
        recommendation_id: str | None = None,
    ) -> None: ...


class PostgresAIRepository(AIRepository):
    """PostgreSQL repository operating strictly inside the isolated `argus_ai` schema."""

    def __init__(self, dsn: str, schema: str = "argus_ai") -> None:
        self._schema = schema
        self._pool = ConnectionPool(
            conninfo=dsn,
            min_size=1,
            max_size=6,
            timeout=10.0,
            open=True,
            kwargs={"row_factory": dict_row, "options": f"-c search_path={schema}"},
        )
        self._run_migrations()

    def _run_migrations(self) -> None:
        sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ai_schema_migrations (
                        version TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
            conn.commit()

            for path in sql_files:
                version = path.name.split("_", 1)[0]
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM ai_schema_migrations WHERE version = %s", (version,))
                    if cur.fetchone():
                        continue
                    cur.execute(path.read_text(encoding="utf-8"))
                    cur.execute(
                        "INSERT INTO ai_schema_migrations (version, name) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (version, path.name),
                    )
                conn.commit()
                logger.info("Applied AI schema migration %s", path.name)

    def ping(self) -> bool:
        try:
            with self._pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
            return True
        except Exception:
            return False

    def close(self) -> None:
        self._pool.close()

    def mark_interrupted_runs(self) -> int:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE analysis_runs
                    SET status = 'interrupted',
                        progress_stage = 'interrupted',
                        progress_detail = 'Service restarted before analysis completed',
                        error_code = COALESCE(error_code, 'service_interrupted'),
                        error_message = COALESCE(error_message, 'Analysis was interrupted by a service restart.'),
                        completed_at = COALESCE(completed_at, NOW()),
                        updated_at = NOW()
                    WHERE status IN ('queued', 'running')
                    """
                )
                count = cur.rowcount or 0
            conn.commit()
        return count

    def has_active_duplicate(
        self,
        *,
        workflow: str,
        cluster_id: str,
        workload_id: str,
        service_account_id: str | None = None,
        target_policy_id: str | None = None,
        target_role_id: str | None = None,
        drift_event_id: str | None = None,
        rbac_drift_event_id: str | None = None,
    ) -> str | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT analysis_id FROM analysis_runs
                    WHERE status IN ('queued', 'running')
                      AND workflow = %s
                      AND cluster_id = %s
                      AND workload_id = %s
                      AND COALESCE(service_account_id, '') = COALESCE(%s, '')
                      AND COALESCE(target_policy_id, '') = COALESCE(%s, '')
                      AND COALESCE(target_role_id, '') = COALESCE(%s, '')
                      AND COALESCE(drift_event_id, '') = COALESCE(%s, '')
                      AND COALESCE(rbac_drift_event_id, '') = COALESCE(%s, '')
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (
                        workflow,
                        cluster_id,
                        workload_id,
                        service_account_id,
                        target_policy_id,
                        target_role_id,
                        drift_event_id,
                        rbac_drift_event_id,
                    ),
                )
                row = cur.fetchone()
                return str(row["analysis_id"]) if row else None

    def create_analysis_run(self, run: AnalysisRunRecord) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO analysis_runs (
                        analysis_id, security_domain, workflow, cluster_id, workload_id, workload_namespace, workload_name,
                        service_account_id, service_account_namespace, service_account_name,
                        observation_window, target_policy_id, target_role_id, drift_event_id, rbac_drift_event_id,
                        model_provider, model_name, prompt_version, status, progress_stage, progress_detail,
                        started_at, completed_at, input_tokens, output_tokens, total_tokens,
                        estimated_cost_usd, tool_call_count, error_code, error_message, created_at, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        run.analysis_id,
                        run.security_domain,
                        run.workflow,
                        run.cluster_id,
                        run.workload_id,
                        run.workload_namespace,
                        run.workload_name,
                        run.service_account_id,
                        run.service_account_namespace,
                        run.service_account_name,
                        Jsonb(run.observation_window),
                        run.target_policy_id,
                        run.target_role_id,
                        run.drift_event_id,
                        run.rbac_drift_event_id,
                        run.model_provider,
                        run.model_name,
                        run.prompt_version,
                        run.status,
                        run.progress_stage,
                        run.progress_detail,
                        run.started_at,
                        run.completed_at,
                        run.input_tokens,
                        run.output_tokens,
                        run.total_tokens,
                        run.estimated_cost_usd,
                        run.tool_call_count,
                        run.error_code,
                        run.error_message,
                        run.created_at,
                        run.updated_at,
                    ),
                )
            conn.commit()

    def update_analysis_progress(
        self,
        analysis_id: str,
        *,
        status: AnalysisRunStatus | None = None,
        progress_stage: str | None = None,
        progress_detail: str | None = None,
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        estimated_cost_usd: float | None = None,
        tool_call_count: int | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        workload_namespace: str | None = None,
        workload_name: str | None = None,
        service_account_id: str | None = None,
        service_account_namespace: str | None = None,
        service_account_name: str | None = None,
    ) -> None:
        sets: list[str] = ["updated_at = NOW()"]
        vals: list[Any] = []
        mapping = {
            "status": status,
            "progress_stage": progress_stage,
            "progress_detail": progress_detail,
            "started_at": started_at,
            "completed_at": completed_at,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "estimated_cost_usd": estimated_cost_usd,
            "tool_call_count": tool_call_count,
            "error_code": error_code,
            "error_message": error_message,
            "workload_namespace": workload_namespace,
            "workload_name": workload_name,
            "service_account_id": service_account_id,
            "service_account_namespace": service_account_namespace,
            "service_account_name": service_account_name,
        }
        for col, val in mapping.items():
            if val is not None:
                sets.append(f"{col} = %s")
                vals.append(val)
        if input_tokens is not None and output_tokens is not None:
            sets.append("total_tokens = %s")
            vals.append(input_tokens + output_tokens)
        vals.append(analysis_id)
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(f"UPDATE analysis_runs SET {', '.join(sets)} WHERE analysis_id = %s", vals)
            conn.commit()

    def save_tool_calls(self, analysis_id: str, calls: list[ToolCallAuditRecord]) -> None:
        if not calls:
            return
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                for c in calls:
                    cur.execute(
                        """
                        INSERT INTO analysis_tool_calls (
                            analysis_id, sequence_no, tool_name, sanitized_args, status,
                            evidence_references, result_summary, duration_ms, error_message, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            analysis_id,
                            c.sequence_no,
                            c.tool_name,
                            Jsonb(c.sanitized_args),
                            c.status,
                            Jsonb(c.evidence_references),
                            c.result_summary,
                            c.duration_ms,
                            c.error_message,
                            c.created_at,
                        ),
                    )
            conn.commit()

    def _row_to_run(
        self, row: dict[str, Any], calls: list[ToolCallAuditRecord] | None = None, rec_id: str | None = None
    ) -> AnalysisRunRecord:
        return AnalysisRunRecord(
            analysis_id=row["analysis_id"],
            security_domain=row.get("security_domain") or "network",
            workflow=row["workflow"],
            cluster_id=row["cluster_id"],
            workload_id=row["workload_id"] or "",
            workload_namespace=row["workload_namespace"],
            workload_name=row["workload_name"],
            service_account_id=row.get("service_account_id"),
            service_account_namespace=row.get("service_account_namespace") or "",
            service_account_name=row.get("service_account_name") or "",
            observation_window=row["observation_window"] or {},
            target_policy_id=row["target_policy_id"],
            target_role_id=row.get("target_role_id"),
            drift_event_id=row["drift_event_id"],
            rbac_drift_event_id=row.get("rbac_drift_event_id"),
            model_provider=row["model_provider"],
            model_name=row["model_name"],
            prompt_version=row["prompt_version"],
            status=row["status"],
            progress_stage=row["progress_stage"],
            progress_detail=row["progress_detail"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            input_tokens=row["input_tokens"],
            output_tokens=row["output_tokens"],
            total_tokens=row["total_tokens"],
            estimated_cost_usd=row["estimated_cost_usd"],
            tool_call_count=row["tool_call_count"],
            error_code=row["error_code"],
            error_message=row["error_message"],
            recommendation_id=rec_id,
            tool_calls=calls or [],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def get_analysis_run(self, analysis_id: str) -> AnalysisRunRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.*, r.recommendation_id
                    FROM analysis_runs a
                    LEFT JOIN recommendations r ON r.analysis_id = a.analysis_id
                    WHERE a.analysis_id = %s
                    """,
                    (analysis_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                cur.execute(
                    "SELECT * FROM analysis_tool_calls WHERE analysis_id = %s ORDER BY sequence_no ASC",
                    (analysis_id,),
                )
                tc_rows = cur.fetchall()
        calls = [
            ToolCallAuditRecord(
                sequence_no=t["sequence_no"],
                tool_name=t["tool_name"],
                sanitized_args=t["sanitized_args"] or {},
                status=t["status"],
                evidence_references=t["evidence_references"] or [],
                result_summary=t["result_summary"],
                duration_ms=t["duration_ms"],
                error_message=t["error_message"],
                created_at=t["created_at"],
            )
            for t in tc_rows
        ]
        return self._row_to_run(row, calls=calls, rec_id=row.get("recommendation_id"))

    def list_analysis_runs(
        self,
        *,
        cluster_id: str | None = None,
        security_domain: str | None = None,
        workload_id: str | None = None,
        service_account_id: str | None = None,
        workflow: str | None = None,
        limit: int = 50,
    ) -> list[AnalysisRunRecord]:
        clauses: list[str] = []
        vals: list[Any] = []
        if cluster_id:
            clauses.append("a.cluster_id = %s")
            vals.append(cluster_id)
        if security_domain:
            clauses.append("a.security_domain = %s")
            vals.append(security_domain)
        if workload_id:
            clauses.append("a.workload_id = %s")
            vals.append(workload_id)
        if service_account_id:
            clauses.append("a.service_account_id = %s")
            vals.append(service_account_id)
        if workflow:
            clauses.append("a.workflow = %s")
            vals.append(workflow)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        vals.append(min(max(limit, 1), 100))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT a.*, r.recommendation_id
                    FROM analysis_runs a
                    LEFT JOIN recommendations r ON r.analysis_id = a.analysis_id
                    {where}
                    ORDER BY a.created_at DESC
                    LIMIT %s
                    """,
                    vals,
                )
                rows = cur.fetchall()
        return [self._row_to_run(r, rec_id=r.get("recommendation_id")) for r in rows]

    def save_recommendation(self, rec: RecommendationRecord) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO recommendations (
                        recommendation_id, analysis_id, security_domain, workflow, cluster_id, workload_id,
                        workload_namespace, workload_name, service_account_id, service_account_namespace,
                        service_account_name, observation_window, analysis_status,
                        summary, findings, evidence_references, proposed_ingress_rules,
                        proposed_egress_rules, original_policy, proposed_policy,
                        original_policy_yaml, proposed_policy_yaml, policy_diff,
                        current_permissions, observed_operations, proposed_permissions,
                        original_manifests, proposed_manifests, permission_diff, affected_subjects,
                        potential_impact, uncertainties, additional_information_required,
                        validation_result, review_status, review_note, reviewed_at,
                        model_provider, model_name, prompt_version, created_at, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        rec.recommendation_id,
                        rec.analysis_id,
                        rec.security_domain,
                        rec.workflow,
                        rec.cluster_id,
                        rec.workload_id,
                        rec.workload_namespace,
                        rec.workload_name,
                        rec.service_account_id,
                        rec.service_account_namespace,
                        rec.service_account_name,
                        Jsonb(rec.observation_window),
                        rec.analysis_status,
                        rec.summary,
                        Jsonb([f.model_dump() for f in rec.findings]),
                        Jsonb([e.model_dump() for e in rec.evidence_references]),
                        Jsonb([r.model_dump() for r in rec.proposed_ingress_rules]),
                        Jsonb([r.model_dump() for r in rec.proposed_egress_rules]),
                        Jsonb(rec.original_policy) if rec.original_policy is not None else None,
                        Jsonb(rec.proposed_policy) if rec.proposed_policy is not None else None,
                        rec.original_policy_yaml,
                        rec.proposed_policy_yaml,
                        rec.policy_diff,
                        Jsonb(rec.current_permissions) if rec.current_permissions is not None else None,
                        Jsonb(rec.observed_operations) if rec.observed_operations is not None else None,
                        Jsonb(rec.proposed_permissions) if rec.proposed_permissions is not None else None,
                        Jsonb(rec.original_manifests) if rec.original_manifests is not None else None,
                        Jsonb(rec.proposed_manifests) if rec.proposed_manifests is not None else None,
                        Jsonb(rec.permission_diff) if rec.permission_diff is not None else None,
                        Jsonb(rec.affected_subjects) if rec.affected_subjects is not None else None,
                        Jsonb(rec.potential_impact),
                        Jsonb(rec.uncertainties),
                        Jsonb(rec.additional_information_required),
                        Jsonb(rec.validation_result.model_dump()),
                        rec.review_status,
                        rec.review_note,
                        rec.reviewed_at,
                        rec.model_provider,
                        rec.model_name,
                        rec.prompt_version,
                        rec.created_at,
                        rec.updated_at,
                    ),
                )
            conn.commit()

    def _row_to_rec(self, row: dict[str, Any]) -> RecommendationRecord:
        return RecommendationRecord.model_validate(
            {
                "security_domain": row.get("security_domain") or "network",
                "recommendation_id": row["recommendation_id"],
                "analysis_id": row["analysis_id"],
                "workflow": row["workflow"],
                "cluster_id": row["cluster_id"],
                "workload_id": row["workload_id"] or "",
                "workload_namespace": row["workload_namespace"],
                "workload_name": row["workload_name"],
                "service_account_id": row.get("service_account_id"),
                "service_account_namespace": row.get("service_account_namespace") or "",
                "service_account_name": row.get("service_account_name") or "",
                "observation_window": row["observation_window"] or {},
                "analysis_status": row["analysis_status"],
                "summary": row["summary"],
                "findings": row["findings"] or [],
                "evidence_references": row["evidence_references"] or [],
                "proposed_ingress_rules": row["proposed_ingress_rules"] or [],
                "proposed_egress_rules": row["proposed_egress_rules"] or [],
                "original_policy": row["original_policy"],
                "proposed_policy": row["proposed_policy"],
                "original_policy_yaml": row["original_policy_yaml"],
                "proposed_policy_yaml": row["proposed_policy_yaml"],
                "policy_diff": row["policy_diff"],
                "current_permissions": row.get("current_permissions"),
                "observed_operations": row.get("observed_operations"),
                "proposed_permissions": row.get("proposed_permissions"),
                "original_manifests": row.get("original_manifests"),
                "proposed_manifests": row.get("proposed_manifests"),
                "permission_diff": row.get("permission_diff"),
                "affected_subjects": row.get("affected_subjects"),
                "potential_impact": row["potential_impact"] or [],
                "uncertainties": row["uncertainties"] or [],
                "additional_information_required": row["additional_information_required"] or [],
                "validation_result": row["validation_result"] or {"valid": False},
                "review_status": row["review_status"],
                "review_note": row["review_note"],
                "reviewed_at": row["reviewed_at"],
                "model_provider": row["model_provider"],
                "model_name": row["model_name"],
                "prompt_version": row["prompt_version"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )

    def get_recommendation(self, recommendation_id: str) -> RecommendationRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM recommendations WHERE recommendation_id = %s", (recommendation_id,))
                row = cur.fetchone()
        return self._row_to_rec(row) if row else None

    def list_recommendations(
        self,
        *,
        cluster_id: str | None = None,
        security_domain: str | None = None,
        workload_id: str | None = None,
        service_account_id: str | None = None,
        workflow: str | None = None,
        review_status: str | None = None,
        limit: int = 50,
    ) -> list[RecommendationRecord]:
        clauses: list[str] = []
        vals: list[Any] = []
        if cluster_id:
            clauses.append("cluster_id = %s")
            vals.append(cluster_id)
        if security_domain:
            clauses.append("security_domain = %s")
            vals.append(security_domain)
        if workload_id:
            clauses.append("workload_id = %s")
            vals.append(workload_id)
        if service_account_id:
            clauses.append("service_account_id = %s")
            vals.append(service_account_id)
        if workflow:
            clauses.append("workflow = %s")
            vals.append(workflow)
        if review_status:
            clauses.append("review_status = %s")
            vals.append(review_status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        vals.append(min(max(limit, 1), 100))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM recommendations {where} ORDER BY created_at DESC LIMIT %s",
                    vals,
                )
                rows = cur.fetchall()
        return [self._row_to_rec(r) for r in rows]

    def update_recommendation_review(
        self, recommendation_id: str, *, review_status: ReviewStatus, review_note: str
    ) -> RecommendationRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE recommendations
                    SET review_status = %s, review_note = %s, reviewed_at = NOW(), updated_at = NOW()
                    WHERE recommendation_id = %s
                    RETURNING *
                    """,
                    (review_status, review_note, recommendation_id),
                )
                row = cur.fetchone()
            conn.commit()
        return self._row_to_rec(row) if row else None

    def save_baseline(self, baseline: BaselineRecord) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO communication_baselines (
                        baseline_id, cluster_id, scope_type, namespace, workload_id, workload_name,
                        observation_start, observation_end, window_resolution, relationships,
                        config_versions, collection_coverage, notes, created_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        baseline.baseline_id,
                        baseline.cluster_id,
                        baseline.scope_type,
                        baseline.namespace,
                        baseline.workload_id,
                        baseline.workload_name,
                        baseline.observation_start,
                        baseline.observation_end,
                        baseline.window_resolution,
                        Jsonb(baseline.relationships),
                        Jsonb(baseline.config_versions),
                        Jsonb(baseline.collection_coverage),
                        baseline.notes,
                        baseline.created_at,
                    ),
                )
            conn.commit()

    def _row_to_baseline(self, row: dict[str, Any]) -> BaselineRecord:
        return BaselineRecord(
            baseline_id=row["baseline_id"],
            cluster_id=row["cluster_id"],
            scope_type=row["scope_type"],
            namespace=row["namespace"],
            workload_id=row["workload_id"],
            workload_name=row["workload_name"],
            observation_start=row["observation_start"],
            observation_end=row["observation_end"],
            window_resolution=row["window_resolution"],
            relationships=row["relationships"] or [],
            config_versions=row["config_versions"] or {},
            collection_coverage=row["collection_coverage"] or {},
            notes=row["notes"],
            created_at=row["created_at"],
        )

    def get_baseline(self, baseline_id: str) -> BaselineRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM communication_baselines WHERE baseline_id = %s", (baseline_id,))
                row = cur.fetchone()
        return self._row_to_baseline(row) if row else None

    def list_baselines(
        self, *, cluster_id: str | None = None, namespace: str | None = None, limit: int = 50
    ) -> list[BaselineRecord]:
        clauses: list[str] = []
        vals: list[Any] = []
        if cluster_id:
            clauses.append("cluster_id = %s")
            vals.append(cluster_id)
        if namespace:
            clauses.append("namespace = %s")
            vals.append(namespace)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        vals.append(min(max(limit, 1), 100))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM communication_baselines {where} ORDER BY created_at DESC LIMIT %s",
                    vals,
                )
                rows = cur.fetchall()
        return [self._row_to_baseline(r) for r in rows]

    def save_drift_events(self, events: list[DriftEventRecord]) -> None:
        if not events:
            return
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                for ev in events:
                    cur.execute(
                        """
                        INSERT INTO drift_events (
                            drift_event_id, baseline_id, cluster_id, namespace, workload_id, workload_name,
                            comparison_start, comparison_end, drift_type, src_endpoint_key, dst_endpoint_key,
                            protocol, destination_port, verdict_summary, baseline_observation,
                            current_observation, misleading_flags, investigation_status,
                            latest_analysis_id, latest_recommendation_id, detected_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s
                        )
                        """,
                        (
                            ev.drift_event_id,
                            ev.baseline_id,
                            ev.cluster_id,
                            ev.namespace,
                            ev.workload_id,
                            ev.workload_name,
                            ev.comparison_start,
                            ev.comparison_end,
                            ev.drift_type,
                            ev.src_endpoint_key,
                            ev.dst_endpoint_key,
                            ev.protocol,
                            ev.destination_port,
                            Jsonb(ev.verdict_summary),
                            Jsonb(ev.baseline_observation) if ev.baseline_observation is not None else None,
                            Jsonb(ev.current_observation),
                            Jsonb(ev.misleading_flags),
                            ev.investigation_status,
                            ev.latest_analysis_id,
                            ev.latest_recommendation_id,
                            ev.detected_at,
                            ev.updated_at,
                        ),
                    )
            conn.commit()

    def _row_to_drift(self, row: dict[str, Any]) -> DriftEventRecord:
        return DriftEventRecord(
            drift_event_id=row["drift_event_id"],
            baseline_id=row["baseline_id"],
            cluster_id=row["cluster_id"],
            namespace=row["namespace"],
            workload_id=row["workload_id"],
            workload_name=row["workload_name"],
            comparison_start=row["comparison_start"],
            comparison_end=row["comparison_end"],
            drift_type=row["drift_type"],
            src_endpoint_key=row["src_endpoint_key"],
            dst_endpoint_key=row["dst_endpoint_key"],
            protocol=row["protocol"],
            destination_port=row["destination_port"],
            verdict_summary=row["verdict_summary"] or {},
            baseline_observation=row["baseline_observation"],
            current_observation=row["current_observation"] or {},
            misleading_flags=row["misleading_flags"] or [],
            investigation_status=row["investigation_status"],
            latest_analysis_id=row["latest_analysis_id"],
            latest_recommendation_id=row["latest_recommendation_id"],
            detected_at=row["detected_at"],
            updated_at=row["updated_at"],
        )

    def get_drift_event(self, drift_event_id: str) -> DriftEventRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM drift_events WHERE drift_event_id = %s", (drift_event_id,))
                row = cur.fetchone()
        return self._row_to_drift(row) if row else None

    def list_drift_events(
        self,
        *,
        cluster_id: str | None = None,
        namespace: str | None = None,
        baseline_id: str | None = None,
        limit: int = 100,
    ) -> list[DriftEventRecord]:
        clauses: list[str] = []
        vals: list[Any] = []
        if cluster_id:
            clauses.append("cluster_id = %s")
            vals.append(cluster_id)
        if namespace:
            clauses.append("namespace = %s")
            vals.append(namespace)
        if baseline_id:
            clauses.append("baseline_id = %s")
            vals.append(baseline_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        vals.append(min(max(limit, 1), 200))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM drift_events {where} ORDER BY detected_at DESC LIMIT %s",
                    vals,
                )
                rows = cur.fetchall()
        return [self._row_to_drift(r) for r in rows]

    def update_drift_investigation(
        self,
        drift_event_id: str,
        *,
        investigation_status: str,
        analysis_id: str | None = None,
        recommendation_id: str | None = None,
    ) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE drift_events
                    SET investigation_status = %s,
                        latest_analysis_id = COALESCE(%s, latest_analysis_id),
                        latest_recommendation_id = COALESCE(%s, latest_recommendation_id),
                        updated_at = NOW()
                    WHERE drift_event_id = %s
                    """,
                    (investigation_status, analysis_id, recommendation_id, drift_event_id),
                )
            conn.commit()

    # ---- Phase 7B: RBAC Baselines & RBAC Drift ----

    def save_rbac_baseline(self, baseline: RBACBaselineRecord) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO rbac_baselines (
                        baseline_id, cluster_id, scope_type, namespace, service_account_id, service_account_name,
                        observation_start, observation_end, observed_operations, granted_permissions,
                        role_binding_versions, audit_coverage, notes, created_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        baseline.baseline_id,
                        baseline.cluster_id,
                        baseline.scope_type,
                        baseline.namespace,
                        baseline.service_account_id,
                        baseline.service_account_name,
                        baseline.observation_start,
                        baseline.observation_end,
                        Jsonb(baseline.observed_operations),
                        Jsonb(baseline.granted_permissions),
                        Jsonb(baseline.role_binding_versions),
                        Jsonb(baseline.audit_coverage),
                        baseline.notes,
                        baseline.created_at,
                    ),
                )
            conn.commit()

    def _row_to_rbac_baseline(self, row: dict[str, Any]) -> RBACBaselineRecord:
        return RBACBaselineRecord(
            baseline_id=row["baseline_id"],
            cluster_id=row["cluster_id"],
            scope_type=row["scope_type"],
            namespace=row["namespace"],
            service_account_id=row["service_account_id"],
            service_account_name=row["service_account_name"],
            observation_start=row["observation_start"],
            observation_end=row["observation_end"],
            observed_operations=row["observed_operations"] or [],
            granted_permissions=row["granted_permissions"] or [],
            role_binding_versions=row["role_binding_versions"] or {},
            audit_coverage=row["audit_coverage"] or {},
            notes=row["notes"],
            created_at=row["created_at"],
        )

    def get_rbac_baseline(self, baseline_id: str) -> RBACBaselineRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM rbac_baselines WHERE baseline_id = %s", (baseline_id,))
                row = cur.fetchone()
        return self._row_to_rbac_baseline(row) if row else None

    def list_rbac_baselines(
        self, *, cluster_id: str | None = None, namespace: str | None = None, limit: int = 50
    ) -> list[RBACBaselineRecord]:
        clauses: list[str] = []
        vals: list[Any] = []
        if cluster_id:
            clauses.append("cluster_id = %s")
            vals.append(cluster_id)
        if namespace:
            clauses.append("namespace = %s")
            vals.append(namespace)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        vals.append(min(max(limit, 1), 100))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM rbac_baselines {where} ORDER BY created_at DESC LIMIT %s",
                    vals,
                )
                rows = cur.fetchall()
        return [self._row_to_rbac_baseline(r) for r in rows]

    def save_rbac_drift_events(self, events: list[RBACDriftEventRecord]) -> None:
        if not events:
            return
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                for ev in events:
                    cur.execute(
                        """
                        INSERT INTO rbac_drift_events (
                            drift_event_id, baseline_id, cluster_id, namespace, service_account_id, service_account_name,
                            comparison_start, comparison_end, drift_category, drift_type,
                            api_group, resource, subresource, verb, target_namespace, authorization_decision,
                            baseline_state, current_state, misleading_flags, investigation_status,
                            latest_analysis_id, latest_recommendation_id, detected_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s
                        )
                        """,
                        (
                            ev.drift_event_id,
                            ev.baseline_id,
                            ev.cluster_id,
                            ev.namespace,
                            ev.service_account_id,
                            ev.service_account_name,
                            ev.comparison_start,
                            ev.comparison_end,
                            ev.drift_category,
                            ev.drift_type,
                            ev.api_group,
                            ev.resource,
                            ev.subresource,
                            ev.verb,
                            ev.target_namespace,
                            ev.authorization_decision,
                            Jsonb(ev.baseline_state) if ev.baseline_state is not None else None,
                            Jsonb(ev.current_state),
                            Jsonb(ev.misleading_flags),
                            ev.investigation_status,
                            ev.latest_analysis_id,
                            ev.latest_recommendation_id,
                            ev.detected_at,
                            ev.updated_at,
                        ),
                    )
            conn.commit()

    def _row_to_rbac_drift(self, row: dict[str, Any]) -> RBACDriftEventRecord:
        return RBACDriftEventRecord(
            drift_event_id=row["drift_event_id"],
            baseline_id=row["baseline_id"],
            cluster_id=row["cluster_id"],
            namespace=row["namespace"],
            service_account_id=row["service_account_id"],
            service_account_name=row["service_account_name"],
            comparison_start=row["comparison_start"],
            comparison_end=row["comparison_end"],
            drift_category=row["drift_category"],
            drift_type=row["drift_type"],
            api_group=row["api_group"],
            resource=row["resource"],
            subresource=row["subresource"],
            verb=row["verb"],
            target_namespace=row["target_namespace"],
            authorization_decision=row["authorization_decision"],
            baseline_state=row["baseline_state"],
            current_state=row["current_state"] or {},
            misleading_flags=row["misleading_flags"] or [],
            investigation_status=row["investigation_status"],
            latest_analysis_id=row["latest_analysis_id"],
            latest_recommendation_id=row["latest_recommendation_id"],
            detected_at=row["detected_at"],
            updated_at=row["updated_at"],
        )

    def get_rbac_drift_event(self, drift_event_id: str) -> RBACDriftEventRecord | None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM rbac_drift_events WHERE drift_event_id = %s", (drift_event_id,))
                row = cur.fetchone()
        return self._row_to_rbac_drift(row) if row else None

    def list_rbac_drift_events(
        self,
        *,
        cluster_id: str | None = None,
        namespace: str | None = None,
        baseline_id: str | None = None,
        drift_category: str | None = None,
        limit: int = 100,
    ) -> list[RBACDriftEventRecord]:
        clauses: list[str] = []
        vals: list[Any] = []
        if cluster_id:
            clauses.append("cluster_id = %s")
            vals.append(cluster_id)
        if namespace:
            clauses.append("namespace = %s")
            vals.append(namespace)
        if baseline_id:
            clauses.append("baseline_id = %s")
            vals.append(baseline_id)
        if drift_category:
            clauses.append("drift_category = %s")
            vals.append(drift_category)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        vals.append(min(max(limit, 1), 200))
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT * FROM rbac_drift_events {where} ORDER BY detected_at DESC LIMIT %s",
                    vals,
                )
                rows = cur.fetchall()
        return [self._row_to_rbac_drift(r) for r in rows]

    def update_rbac_drift_investigation(
        self,
        drift_event_id: str,
        *,
        investigation_status: str,
        analysis_id: str | None = None,
        recommendation_id: str | None = None,
    ) -> None:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE rbac_drift_events
                    SET investigation_status = %s,
                        latest_analysis_id = COALESCE(%s, latest_analysis_id),
                        latest_recommendation_id = COALESCE(%s, latest_recommendation_id),
                        updated_at = NOW()
                    WHERE drift_event_id = %s
                    """,
                    (investigation_status, analysis_id, recommendation_id, drift_event_id),
                )
            conn.commit()


class InMemoryAIRepository(AIRepository):
    """Lightweight in-memory repository used exclusively for isolated unit tests."""

    def __init__(self) -> None:
        self._runs: dict[str, AnalysisRunRecord] = {}
        self._recs: dict[str, RecommendationRecord] = {}
        self._tool_calls: dict[str, list[ToolCallAuditRecord]] = {}
        self._baselines: dict[str, BaselineRecord] = {}
        self._drifts: dict[str, DriftEventRecord] = {}
        self._rbac_baselines: dict[str, RBACBaselineRecord] = {}
        self._rbac_drifts: dict[str, RBACDriftEventRecord] = {}

    def ping(self) -> bool:
        return True

    def close(self) -> None:
        return None

    def mark_interrupted_runs(self) -> int:
        cnt = 0
        now = datetime.now(timezone.utc)
        for run in self._runs.values():
            if run.status in ("queued", "running"):
                run.status = "interrupted"
                run.progress_stage = "interrupted"
                run.progress_detail = "Service restarted before analysis completed"
                run.error_code = run.error_code or "service_interrupted"
                run.completed_at = now
                run.updated_at = now
                cnt += 1
        return cnt

    def has_active_duplicate(
        self,
        *,
        workflow: str,
        cluster_id: str,
        workload_id: str,
        service_account_id: str | None = None,
        target_policy_id: str | None = None,
        target_role_id: str | None = None,
        drift_event_id: str | None = None,
        rbac_drift_event_id: str | None = None,
    ) -> str | None:
        for run in self._runs.values():
            if (
                run.status in ("queued", "running")
                and run.workflow == workflow
                and run.cluster_id == cluster_id
                and run.workload_id == workload_id
                and (run.service_account_id or "") == (service_account_id or "")
                and (run.target_policy_id or "") == (target_policy_id or "")
                and (run.target_role_id or "") == (target_role_id or "")
                and (run.drift_event_id or "") == (drift_event_id or "")
                and (run.rbac_drift_event_id or "") == (rbac_drift_event_id or "")
            ):
                return run.analysis_id
        return None

    def create_analysis_run(self, run: AnalysisRunRecord) -> None:
        self._runs[run.analysis_id] = run.model_copy(deep=True)

    def update_analysis_progress(self, analysis_id: str, **kwargs: Any) -> None:
        run = self._runs.get(analysis_id)
        if not run:
            return
        for k, v in kwargs.items():
            if v is not None and hasattr(run, k):
                setattr(run, k, v)
        if kwargs.get("input_tokens") is not None and kwargs.get("output_tokens") is not None:
            run.total_tokens = int(kwargs["input_tokens"]) + int(kwargs["output_tokens"])
        run.updated_at = datetime.now(timezone.utc)

    def save_tool_calls(self, analysis_id: str, calls: list[ToolCallAuditRecord]) -> None:
        self._tool_calls[analysis_id] = [c.model_copy(deep=True) for c in calls]

    def get_analysis_run(self, analysis_id: str) -> AnalysisRunRecord | None:
        run = self._runs.get(analysis_id)
        if not run:
            return None
        copy = run.model_copy(deep=True)
        copy.tool_calls = list(self._tool_calls.get(analysis_id, []))
        for rec in self._recs.values():
            if rec.analysis_id == analysis_id:
                copy.recommendation_id = rec.recommendation_id
                break
        return copy

    def list_analysis_runs(
        self,
        *,
        cluster_id: str | None = None,
        security_domain: str | None = None,
        workload_id: str | None = None,
        service_account_id: str | None = None,
        workflow: str | None = None,
        limit: int = 50,
    ) -> list[AnalysisRunRecord]:
        items = [self.get_analysis_run(rid) for rid in self._runs]
        filtered = [
            r
            for r in items
            if r is not None
            and (not cluster_id or r.cluster_id == cluster_id)
            and (not security_domain or r.security_domain == security_domain)
            and (not workload_id or r.workload_id == workload_id)
            and (not service_account_id or r.service_account_id == service_account_id)
            and (not workflow or r.workflow == workflow)
        ]
        filtered.sort(key=lambda r: r.created_at, reverse=True)
        return filtered[:limit]

    def save_recommendation(self, rec: RecommendationRecord) -> None:
        self._recs[rec.recommendation_id] = rec.model_copy(deep=True)

    def get_recommendation(self, recommendation_id: str) -> RecommendationRecord | None:
        r = self._recs.get(recommendation_id)
        return r.model_copy(deep=True) if r else None

    def list_recommendations(
        self,
        *,
        cluster_id: str | None = None,
        security_domain: str | None = None,
        workload_id: str | None = None,
        service_account_id: str | None = None,
        workflow: str | None = None,
        review_status: str | None = None,
        limit: int = 50,
    ) -> list[RecommendationRecord]:
        items = [
            r.model_copy(deep=True)
            for r in self._recs.values()
            if (not cluster_id or r.cluster_id == cluster_id)
            and (not security_domain or r.security_domain == security_domain)
            and (not workload_id or r.workload_id == workload_id)
            and (not service_account_id or r.service_account_id == service_account_id)
            and (not workflow or r.workflow == workflow)
            and (not review_status or r.review_status == review_status)
        ]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items[:limit]

    def update_recommendation_review(
        self, recommendation_id: str, *, review_status: ReviewStatus, review_note: str
    ) -> RecommendationRecord | None:
        rec = self._recs.get(recommendation_id)
        if not rec:
            return None
        rec.review_status = review_status
        rec.review_note = review_note
        rec.reviewed_at = datetime.now(timezone.utc)
        rec.updated_at = rec.reviewed_at
        return rec.model_copy(deep=True)

    def save_baseline(self, baseline: BaselineRecord) -> None:
        self._baselines[baseline.baseline_id] = baseline.model_copy(deep=True)

    def get_baseline(self, baseline_id: str) -> BaselineRecord | None:
        b = self._baselines.get(baseline_id)
        return b.model_copy(deep=True) if b else None

    def list_baselines(
        self, *, cluster_id: str | None = None, namespace: str | None = None, limit: int = 50
    ) -> list[BaselineRecord]:
        items = [
            b.model_copy(deep=True)
            for b in self._baselines.values()
            if (not cluster_id or b.cluster_id == cluster_id) and (not namespace or b.namespace == namespace)
        ]
        items.sort(key=lambda b: b.created_at, reverse=True)
        return items[:limit]

    def save_drift_events(self, events: list[DriftEventRecord]) -> None:
        for ev in events:
            self._drifts[ev.drift_event_id] = ev.model_copy(deep=True)

    def get_drift_event(self, drift_event_id: str) -> DriftEventRecord | None:
        d = self._drifts.get(drift_event_id)
        return d.model_copy(deep=True) if d else None

    def list_drift_events(
        self,
        *,
        cluster_id: str | None = None,
        namespace: str | None = None,
        baseline_id: str | None = None,
        limit: int = 100,
    ) -> list[DriftEventRecord]:
        items = [
            d.model_copy(deep=True)
            for d in self._drifts.values()
            if (not cluster_id or d.cluster_id == cluster_id)
            and (not namespace or d.namespace == namespace)
            and (not baseline_id or d.baseline_id == baseline_id)
        ]
        items.sort(key=lambda d: d.detected_at, reverse=True)
        return items[:limit]

    def update_drift_investigation(
        self,
        drift_event_id: str,
        *,
        investigation_status: str,
        analysis_id: str | None = None,
        recommendation_id: str | None = None,
    ) -> None:
        ev = self._drifts.get(drift_event_id)
        if not ev:
            return
        ev.investigation_status = investigation_status
        if analysis_id:
            ev.latest_analysis_id = analysis_id
        if recommendation_id:
            ev.latest_recommendation_id = recommendation_id
        ev.updated_at = datetime.now(timezone.utc)

    # ---- Phase 7B: In-memory RBAC Baselines & RBAC Drift ----

    def save_rbac_baseline(self, baseline: RBACBaselineRecord) -> None:
        self._rbac_baselines[baseline.baseline_id] = baseline.model_copy(deep=True)

    def get_rbac_baseline(self, baseline_id: str) -> RBACBaselineRecord | None:
        b = self._rbac_baselines.get(baseline_id)
        return b.model_copy(deep=True) if b else None

    def list_rbac_baselines(
        self, *, cluster_id: str | None = None, namespace: str | None = None, limit: int = 50
    ) -> list[RBACBaselineRecord]:
        items = [
            b.model_copy(deep=True)
            for b in self._rbac_baselines.values()
            if (not cluster_id or b.cluster_id == cluster_id) and (not namespace or b.namespace == namespace)
        ]
        items.sort(key=lambda b: b.created_at, reverse=True)
        return items[:limit]

    def save_rbac_drift_events(self, events: list[RBACDriftEventRecord]) -> None:
        for ev in events:
            self._rbac_drifts[ev.drift_event_id] = ev.model_copy(deep=True)

    def get_rbac_drift_event(self, drift_event_id: str) -> RBACDriftEventRecord | None:
        d = self._rbac_drifts.get(drift_event_id)
        return d.model_copy(deep=True) if d else None

    def list_rbac_drift_events(
        self,
        *,
        cluster_id: str | None = None,
        namespace: str | None = None,
        baseline_id: str | None = None,
        drift_category: str | None = None,
        limit: int = 100,
    ) -> list[RBACDriftEventRecord]:
        items = [
            d.model_copy(deep=True)
            for d in self._rbac_drifts.values()
            if (not cluster_id or d.cluster_id == cluster_id)
            and (not namespace or d.namespace == namespace)
            and (not baseline_id or d.baseline_id == baseline_id)
            and (not drift_category or d.drift_category == drift_category)
        ]
        items.sort(key=lambda d: d.detected_at, reverse=True)
        return items[:limit]

    def update_rbac_drift_investigation(
        self,
        drift_event_id: str,
        *,
        investigation_status: str,
        analysis_id: str | None = None,
        recommendation_id: str | None = None,
    ) -> None:
        ev = self._rbac_drifts.get(drift_event_id)
        if not ev:
            return
        ev.investigation_status = investigation_status
        if analysis_id:
            ev.latest_analysis_id = analysis_id
        if recommendation_id:
            ev.latest_recommendation_id = recommendation_id
        ev.updated_at = datetime.now(timezone.utc)
