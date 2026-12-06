from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import Settings, get_settings
from app.providers.base import LLMProvider
from app.providers.openai import OpenAIResponsesProvider
from app.services.analysis_manager import AnalysisManager
from app.services.argus_client import ArgusAPIClient
from app.storage.repository import AIRepository, InMemoryAIRepository, PostgresAIRepository

logger = logging.getLogger("argus.hardening_engine")


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def create_app(
    *,
    settings: Settings | None = None,
    repo: AIRepository | None = None,
    argus_client: ArgusAPIClient | None = None,
    provider: LLMProvider | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    _configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        active_repo = repo
        if active_repo is None:
            dsn = cfg.ai_database_url.get_secret_value().strip() if cfg.ai_database_url else ""
            if dsn:
                active_repo = PostgresAIRepository(dsn, schema=cfg.ai_db_schema)
            else:
                logger.warning("AI_DATABASE_URL not set; starting with volatile in-memory storage (development only)")
                active_repo = InMemoryAIRepository()

        active_client = argus_client or ArgusAPIClient(
            cfg.argus_api_base_url, timeout_seconds=cfg.argus_api_timeout_seconds
        )
        active_provider = provider or OpenAIResponsesProvider(cfg)
        manager = AnalysisManager(
            settings=cfg,
            repo=active_repo,
            argus_client=active_client,
            provider=active_provider,
        )
        interrupted = manager.recover_interrupted()
        if interrupted:
            logger.warning("Marked %d in-flight analysis run(s) as interrupted after restart", interrupted)

        app.state.settings = cfg
        app.state.repo = active_repo
        app.state.argus_client = active_client
        app.state.provider = active_provider
        app.state.analysis_manager = manager

        logger.info(
            "Argus Hardening Engine started (provider=%s model=%s configured=%s argus_api=%s)",
            active_provider.provider_name,
            active_provider.model_name,
            active_provider.is_configured,
            cfg.argus_api_base_url,
        )
        try:
            yield
        finally:
            if repo is None:
                active_repo.close()

    app = FastAPI(
        title="Argus Hardening Engine — Phase 6 Agentic AI API",
        version="0.1.0",
        description=(
            "Advisory-only agentic Kubernetes security hardening engine using LangGraph, "
            "read-only Argus API tools, and OpenAI Responses API. Never mutates Kubernetes."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Accept", "Content-Type"],
    )

    app.include_router(router)
    return app


app = create_app()
