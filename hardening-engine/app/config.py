from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the Argus Phase 6 Hardening Engine."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # LLM provider configuration
    llm_provider: Literal["openai", "ollama", "local", "mock"] = Field(default="openai", alias="LLM_PROVIDER")
    llm_model: str = Field(default="gpt-6.2-sol", alias="LLM_MODEL")
    openai_api_key: SecretStr | None = Field(default=None, alias="OPENAI_API_KEY")
    openai_base_url: str = Field(default="https://agentrouter.org/v1", alias="OPENAI_BASE_URL")
    local_llm_base_url: str = Field(default="http://127.0.0.1:11434/v1", alias="LLM_BASE_URL")
    llm_temperature: float | None = Field(default=None, alias="LLM_TEMPERATURE")
    llm_reasoning_effort: Literal["low", "medium", "high"] = Field(
        default="high", alias="LLM_REASONING_EFFORT"
    )
    llm_user_agent: str | None = Field(default="codex_cli_rs/0.77.0", alias="LLM_USER_AGENT")
    llm_originator: str | None = Field(default="codex_cli_rs", alias="LLM_ORIGINATOR")
    llm_store_responses: bool = Field(default=False, alias="LLM_STORE_RESPONSES")
    allow_runtime_ui_api_key: bool = Field(default=True, alias="ALLOW_RUNTIME_UI_API_KEY")

    # Execution & budget guardrails
    llm_max_tool_calls: int = Field(default=10, ge=1, le=25, alias="LLM_MAX_TOOL_CALLS")
    llm_max_output_tokens: int = Field(default=16000, ge=500, le=32000, alias="LLM_MAX_OUTPUT_TOKENS")
    llm_timeout_seconds: float = Field(default=180.0, ge=5.0, le=600.0, alias="LLM_TIMEOUT_SECONDS")
    llm_max_concurrent_analyses: int = Field(default=1, ge=1, le=4, alias="LLM_MAX_CONCURRENT_ANALYSES")
    llm_max_retries: int = Field(default=2, ge=0, le=5, alias="LLM_MAX_RETRIES")
    llm_max_prompt_chars: int = Field(default=48000, ge=4000, le=200000, alias="LLM_MAX_PROMPT_CHARS")
    llm_max_tool_result_chars: int = Field(default=12000, ge=1000, le=60000, alias="LLM_MAX_TOOL_RESULT_CHARS")
    llm_input_cost_per_1m_usd: float = Field(default=2.50, ge=0.0, alias="LLM_INPUT_COST_PER_1M_USD")
    llm_output_cost_per_1m_usd: float = Field(default=10.00, ge=0.0, alias="LLM_OUTPUT_COST_PER_1M_USD")

    # Argus read-only Go API client
    argus_api_base_url: str = Field(default="http://127.0.0.1:8081", alias="ARGUS_API_BASE_URL")
    argus_api_timeout_seconds: float = Field(default=20.0, ge=2.0, le=120.0, alias="ARGUS_API_TIMEOUT_SECONDS")
    default_cluster_id: str = Field(default="security-lab", alias="DEFAULT_CLUSTER_ID")

    # Isolated AI PostgreSQL role (argus_ai schema)
    ai_database_url: SecretStr | None = Field(default=None, alias="AI_DATABASE_URL")
    ai_db_schema: str = Field(default="argus_ai", alias="AI_DB_SCHEMA")

    # HTTP server
    ai_listen_host: str = Field(default="0.0.0.0", alias="AI_LISTEN_HOST")
    ai_listen_port: int = Field(default=8082, alias="AI_LISTEN_PORT")
    ai_cors_origins: str = Field(
        default="http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173",
        alias="AI_CORS_ORIGINS",
    )
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    prompt_version: str = Field(default="v1.0.0-kubeguard-argus", alias="PROMPT_VERSION")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.ai_cors_origins.split(",") if o.strip()]

    @property
    def provider_configured(self) -> bool:
        if self.llm_provider == "mock":
            return True
        if self.openai_api_key is None:
            return False
        return bool(self.openai_api_key.get_secret_value().strip())

    def estimate_cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        return round(
            (input_tokens / 1_000_000.0) * self.llm_input_cost_per_1m_usd
            + (output_tokens / 1_000_000.0) * self.llm_output_cost_per_1m_usd,
            6,
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
