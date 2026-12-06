from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.schemas.models import (
    AIStatusResponse,
    CreateAnalysisRequest,
    CreateBaselineRequest,
    DriftCheckRequest,
    UpdateReviewRequest,
)
from app.services.analysis_manager import DuplicateAnalysisError
from app.services.argus_client import ArgusAPIError
from app.workflows.drift import create_communication_baseline, run_drift_check

router = APIRouter()


def _deps(request: Request):
    return (
        request.app.state.settings,
        request.app.state.repo,
        request.app.state.argus_client,
        request.app.state.provider,
        request.app.state.analysis_manager,
    )


@router.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {"status": "ok", "time": datetime.now(timezone.utc).isoformat()}


@router.get("/readyz")
async def readyz(request: Request) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    if not repo.ping():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "database_unavailable", "message": "AI PostgreSQL schema is unreachable."},
        )
    return {"status": "ready", "database": "connected", "time": datetime.now(timezone.utc).isoformat()}


@router.get("/api/v1/ai/status", response_model=AIStatusResponse)
async def ai_status(request: Request) -> AIStatusResponse:
    settings, repo, argus_client, provider, manager = _deps(request)
    db_ok = repo.ping()
    argus_ok = await argus_client.ping()
    configured = provider.is_configured
    operational = db_ok and argus_ok and configured

    if not configured:
        msg = "LLM provider API key is not configured. Analysis requests will be rejected until OPENAI_API_KEY is supplied."
    elif not db_ok:
        msg = "AI PostgreSQL database is disconnected."
    elif not argus_ok:
        msg = "Argus read-only Go REST API is unreachable."
    else:
        msg = "Argus Hardening Engine is ready for user-triggered advisory analyses (enforcement disabled)."

    return AIStatusResponse(
        checked_at=datetime.now(timezone.utc),
        service_available=True,
        database_connected=db_ok,
        argus_api_reachable=argus_ok,
        provider=provider.provider_name,
        model=provider.model_name,
        base_url=settings.openai_base_url,
        provider_configured=configured,
        operational=operational,
        store_responses_disabled=not settings.llm_store_responses,
        prompt_version=settings.prompt_version,
        active_analyses=manager.active_count,
        max_concurrent_analyses=settings.llm_max_concurrent_analyses,
        cloud_privacy_notice=(
            "Sanitized workload configurations and Aggregated Network Logs are sent to the configured cloud LLM "
            "only on explicit user action (store=false requested; zero provider retention is not guaranteed)."
        ),
        message=msg,
    )


@router.post("/api/v1/ai/analyses", status_code=status.HTTP_202_ACCEPTED)
async def create_analysis(req: CreateAnalysisRequest, request: Request) -> dict[str, Any]:
    _, _, _, provider, manager = _deps(request)
    if not req.confirm_cloud_submission:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "cloud_submission_not_confirmed",
                "message": "Explicit user confirmation is required before submitting sanitized context to the cloud LLM.",
            },
        )
    if not provider.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "llm_provider_not_configured",
                "message": "LLM provider is not configured (OPENAI_API_KEY missing). Configure credentials before triggering analysis.",
            },
        )
    try:
        run = await manager.submit(req)
    except DuplicateAnalysisError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "duplicate_analysis_running", "message": str(exc), "existing_analysis_id": exc.existing_analysis_id},
        ) from exc
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail={"code": "not_found", "message": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={"code": "invalid_request", "message": str(exc)}) from exc

    return {"analysis": run.model_dump(mode="json")}


@router.get("/api/v1/ai/analyses")
async def list_analyses(
    request: Request,
    cluster_id: str | None = Query(default=None),
    workload_id: str | None = Query(default=None),
    workflow: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    runs = repo.list_analysis_runs(cluster_id=cluster_id, workload_id=workload_id, workflow=workflow, limit=limit)
    return {"analyses": [r.model_dump(mode="json") for r in runs], "total": len(runs)}


@router.get("/api/v1/ai/analyses/{analysis_id}")
async def get_analysis(analysis_id: str, request: Request) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    run = repo.get_analysis_run(analysis_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail={"code": "analysis_not_found", "message": f"Analysis '{analysis_id}' not found"})
    return {"analysis": run.model_dump(mode="json")}


@router.get("/api/v1/ai/recommendations")
async def list_recommendations(
    request: Request,
    cluster_id: str | None = Query(default=None),
    workload_id: str | None = Query(default=None),
    workflow: str | None = Query(default=None),
    review_status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    recs = repo.list_recommendations(
        cluster_id=cluster_id,
        workload_id=workload_id,
        workflow=workflow,
        review_status=review_status,
        limit=limit,
    )
    return {
        "recommendations": [r.model_dump(mode="json") for r in recs],
        "total": len(recs),
        "enforcement_notice": "All recommendations are advisory only and have NOT been applied to Kubernetes.",
    }


@router.get("/api/v1/ai/recommendations/{recommendation_id}")
async def get_recommendation(recommendation_id: str, request: Request) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    rec = repo.get_recommendation(recommendation_id)
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "recommendation_not_found", "message": f"Recommendation '{recommendation_id}' not found"},
        )
    return {"recommendation": rec.model_dump(mode="json")}


@router.patch("/api/v1/ai/recommendations/{recommendation_id}/review")
async def update_recommendation_review(
    recommendation_id: str, body: UpdateReviewRequest, request: Request
) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    updated = repo.update_recommendation_review(
        recommendation_id,
        review_status=body.review_status,
        review_note=body.review_note,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "recommendation_not_found", "message": f"Recommendation '{recommendation_id}' not found"},
        )
    return {
        "recommendation": updated.model_dump(mode="json"),
        "enforcement_notice": "Review status recorded in database only. No Kubernetes policy was created, modified, or enforced.",
    }


@router.post("/api/v1/ai/baselines", status_code=status.HTTP_201_CREATED)
async def create_baseline(req: CreateBaselineRequest, request: Request) -> dict[str, Any]:
    _, repo, argus_client, _, _ = _deps(request)
    try:
        baseline = await create_communication_baseline(req=req, argus_client=argus_client, repo=repo)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={"code": "invalid_request", "message": str(exc)}) from exc
    except ArgusAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail={"code": "argus_api_error", "message": str(exc)}) from exc
    return {"baseline": baseline.model_dump(mode="json")}


@router.get("/api/v1/ai/baselines")
async def list_baselines(
    request: Request,
    cluster_id: str | None = Query(default=None),
    namespace: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    items = repo.list_baselines(cluster_id=cluster_id, namespace=namespace, limit=limit)
    return {"baselines": [b.model_dump(mode="json") for b in items], "total": len(items)}


@router.post("/api/v1/ai/drift/check")
async def check_drift(req: DriftCheckRequest, request: Request) -> dict[str, Any]:
    _, repo, argus_client, _, _ = _deps(request)
    try:
        events = await run_drift_check(req=req, argus_client=argus_client, repo=repo)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail={"code": "baseline_not_found", "message": str(exc)}) from exc
    except ArgusAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail={"code": "argus_api_error", "message": str(exc)}) from exc
    return {
        "baseline_id": req.baseline_id,
        "detected_count": len(events),
        "events": [e.model_dump(mode="json") for e in events],
        "notice": "Drift events are detected deterministically by comparing observed relationships against the baseline. New traffic is neither automatically trusted nor automatically malicious.",
    }


@router.get("/api/v1/ai/drift/events")
async def list_drift_events(
    request: Request,
    cluster_id: str | None = Query(default=None),
    namespace: str | None = Query(default=None),
    baseline_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    _, repo, _, _, _ = _deps(request)
    events = repo.list_drift_events(
        cluster_id=cluster_id,
        namespace=namespace,
        baseline_id=baseline_id,
        limit=limit,
    )
    return {"events": [e.model_dump(mode="json") for e in events], "total": len(events)}
