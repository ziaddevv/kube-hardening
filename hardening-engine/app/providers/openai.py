from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import openai
from openai import AsyncOpenAI

from app.config import Settings
from app.providers.base import LLMProvider, LLMProviderError, LLMResponse, LLMToolCall

logger = logging.getLogger(__name__)


class OpenAIResponsesProvider(LLMProvider):
    """OpenAI-compatible Responses API provider (configured for AgentRouter / gpt-6.2-sol).

    Uses `/v1/responses` with `store=False`, configurable `reasoning={"effort": ...}`,
    strict function calling, and JSON Schema structured outputs. Never exposes or logs API keys.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._env_api_key = settings.openai_api_key.get_secret_value().strip() if settings.openai_api_key else ""
        self._runtime_api_key: str | None = None
        self._client: AsyncOpenAI | None = None
        self._rebuild_client()

    def _rebuild_client(self) -> None:
        active_key = self._runtime_api_key if self._runtime_api_key else self._env_api_key
        if not active_key:
            self._client = None
            return
        default_headers: dict[str, str] = {}
        if self._settings.llm_user_agent:
            default_headers["User-Agent"] = self._settings.llm_user_agent
        if self._settings.llm_originator:
            default_headers["originator"] = self._settings.llm_originator

        self._client = AsyncOpenAI(
            api_key=active_key,
            base_url=self._settings.openai_base_url,
            timeout=self._settings.llm_timeout_seconds,
            max_retries=0,  # handled explicitly below with typed error mapping
            default_headers=default_headers or None,
        )

    @property
    def provider_name(self) -> str:
        return "openai"

    @property
    def model_name(self) -> str:
        return self._settings.llm_model

    @property
    def is_configured(self) -> bool:
        return self._client is not None

    @property
    def key_source(self) -> str:
        if self._runtime_api_key:
            return "runtime_ui"
        if self._env_api_key:
            return "env_secret"
        return "none"

    def set_runtime_api_key(self, api_key: str) -> None:
        cleaned = api_key.strip()
        if not cleaned:
            raise ValueError("API key must not be empty.")
        # Stored in process memory only; never logged, persisted to DB, or echoed via API.
        self._runtime_api_key = cleaned
        self._rebuild_client()

    def clear_runtime_api_key(self) -> None:
        self._runtime_api_key = None
        self._rebuild_client()

    async def generate(
        self,
        *,
        instructions: str,
        input_items: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_schema: dict[str, Any] | None = None,
        schema_name: str = "argus_recommendation",
    ) -> LLMResponse:
        if self._client is None:
            raise LLMProviderError(
                "llm_provider_not_configured",
                "OPENAI_API_KEY is not configured. Provide a valid API key before running AI analyses.",
                retryable=False,
            )

        kwargs: dict[str, Any] = {
            "model": self._settings.llm_model,
            "instructions": instructions,
            "input": input_items,
            "store": self._settings.llm_store_responses,
            "max_output_tokens": self._settings.llm_max_output_tokens,
            "reasoning": {"effort": self._settings.llm_reasoning_effort},
        }
        if tools:
            kwargs["tools"] = tools
        if json_schema is not None:
            kwargs["text"] = {
                "format": {
                    "type": "json_schema",
                    "name": schema_name,
                    "schema": json_schema,
                    "strict": False,
                }
            }

        last_err: LLMProviderError | None = None
        for attempt in range(self._settings.llm_max_retries + 1):
            try:
                raw = await self._client.responses.create(**kwargs)
                return self._parse_response(raw)
            except openai.AuthenticationError as exc:
                raise LLMProviderError(
                    "llm_invalid_credentials",
                    "LLM provider rejected the API key (HTTP 401/403).",
                    retryable=False,
                ) from exc
            except openai.RateLimitError as exc:
                last_err = LLMProviderError(
                    "llm_rate_limited",
                    "LLM provider rate limit reached; retry later.",
                    retryable=True,
                )
            except openai.APITimeoutError as exc:
                last_err = LLMProviderError(
                    "llm_timeout",
                    f"LLM provider request timed out after {self._settings.llm_timeout_seconds}s.",
                    retryable=True,
                )
            except openai.BadRequestError as exc:
                # Some OpenAI-compatible gateways do not accept reasoning or text.format on certain calls;
                # surface a clear non-retryable error without leaking secrets.
                raise LLMProviderError(
                    "llm_bad_request",
                    f"LLM provider rejected request parameters: {exc.message}",
                    retryable=False,
                ) from exc
            except openai.APIStatusError as exc:
                retryable = exc.status_code >= 500
                last_err = LLMProviderError(
                    f"llm_http_{exc.status_code}",
                    f"LLM provider error (HTTP {exc.status_code}).",
                    retryable=retryable,
                )
                if not retryable:
                    raise last_err from exc
            except Exception as exc:
                last_err = LLMProviderError(
                    "llm_provider_failure",
                    f"Unexpected LLM provider failure: {type(exc).__name__}",
                    retryable=False,
                )
                raise last_err from exc

            if attempt < self._settings.llm_max_retries and last_err.retryable:
                await asyncio.sleep(min(2.0 * (attempt + 1), 6.0))

        assert last_err is not None
        raise last_err

    def _parse_response(self, raw: Any) -> LLMResponse:
        tool_calls: list[LLMToolCall] = []
        raw_items: list[dict[str, Any]] = []
        text_chunks: list[str] = []

        for item in getattr(raw, "output", None) or []:
            item_type = getattr(item, "type", None)
            if item_type == "function_call":
                call_id = getattr(item, "call_id", "") or getattr(item, "id", "")
                name = getattr(item, "name", "")
                raw_args = getattr(item, "arguments", "{}") or "{}"
                try:
                    parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                except json.JSONDecodeError:
                    parsed_args = {"_raw_invalid_json": str(raw_args)}
                tool_calls.append(LLMToolCall(call_id=call_id, name=name, arguments=parsed_args))
                raw_items.append(
                    {
                        "type": "function_call",
                        "call_id": call_id,
                        "name": name,
                        "arguments": raw_args if isinstance(raw_args, str) else json.dumps(parsed_args),
                    }
                )
            elif item_type == "message":
                for content in getattr(item, "content", None) or []:
                    c_text = getattr(content, "text", None)
                    if c_text:
                        text_chunks.append(c_text)

        output_text = getattr(raw, "output_text", None) or "\n".join(text_chunks)
        parsed_json: dict[str, Any] | None = None
        if output_text and not tool_calls:
            parsed_json = _extract_json_object(output_text)

        usage = getattr(raw, "usage", None)
        input_tokens = int(getattr(usage, "input_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "output_tokens", 0) or 0)

        status = getattr(raw, "status", None)
        incomplete_reason: str | None = None
        if status == "incomplete":
            details = getattr(raw, "incomplete_details", None)
            if isinstance(details, dict):
                incomplete_reason = str(details.get("reason") or "incomplete")
            elif details is not None:
                incomplete_reason = str(getattr(details, "reason", None) or "incomplete")
            else:
                incomplete_reason = "incomplete"

        if parsed_json is None and not tool_calls:
            logger.warning(
                "LLM returned no valid JSON object (status=%s incomplete_reason=%s output_tokens=%d text_chars=%d)",
                status,
                incomplete_reason,
                output_tokens,
                len(output_text or ""),
            )

        return LLMResponse(
            text=output_text or "",
            parsed_json=parsed_json,
            tool_calls=tool_calls,
            raw_output_items=raw_items,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            model=getattr(raw, "model", None) or self._settings.llm_model,
            incomplete_reason=incomplete_reason,
        )


def _extract_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    try:
        loaded = json.loads(stripped)
        return loaded if isinstance(loaded, dict) else None
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start != -1 and end > start:
            try:
                loaded = json.loads(stripped[start : end + 1])
                return loaded if isinstance(loaded, dict) else None
            except json.JSONDecodeError:
                return None
        return None
