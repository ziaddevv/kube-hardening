from __future__ import annotations

import json
import logging
import time
from typing import Any

import openai
from openai import AsyncOpenAI

from app.config import Settings
from app.providers.base import LLMProvider, LLMProviderError, LLMResponse, LLMToolCall
from app.providers.openai import _extract_json_object

logger = logging.getLogger(__name__)


class LocalOpenAICompatibleProvider(LLMProvider):
    """OpenAI-compatible local inference provider (Ollama, vLLM, llama.cpp server).

    Uses `/v1/chat/completions` against a configurable local or remote GPU endpoint.
    Explicitly records whether a compatibility adapter (prompt-guided JSON without strict
    `json_schema` response_format, or disabled native tool-calling) was required so research
    results never conflate native capability with adapter-assisted output.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        native_tools: bool = True,
        strict_json_schema: bool = False,
        temperature: float | None = 0.0,
    ) -> None:
        self._settings = settings
        self._base_url = (base_url or settings.local_llm_base_url).rstrip("/")
        self._model = model or settings.llm_model
        self._api_key = (api_key or "ollama").strip() or "ollama"
        self._native_tools = native_tools
        self._strict_json_schema = strict_json_schema
        self._temperature = temperature
        self._warm = False
        self.compatibility_notes: list[str] = []
        if not native_tools:
            self.compatibility_notes.append("native_tools_disabled")
        if not strict_json_schema:
            self.compatibility_notes.append("prompt_guided_json_mode")

        self._client = AsyncOpenAI(
            api_key=self._api_key,
            base_url=self._base_url,
            timeout=settings.llm_timeout_seconds,
            max_retries=0,
        )

    @property
    def provider_name(self) -> str:
        return self._settings.llm_provider

    @property
    def model_name(self) -> str:
        return self._model

    @property
    def is_configured(self) -> bool:
        return bool(self._base_url and self._model)

    @property
    def key_source(self) -> str:
        return "local_endpoint"

    @property
    def is_warm(self) -> bool:
        return self._warm

    @staticmethod
    def _convert_input_to_messages(
        instructions: str, input_items: list[dict[str, Any]], json_schema: dict[str, Any] | None
    ) -> list[dict[str, Any]]:
        sys_text = instructions
        if json_schema is not None:
            sys_text += (
                "\n\nReturn ONLY a valid JSON object adhering to this JSON Schema "
                "(no markdown prose outside JSON):\n"
                + json.dumps(json_schema, separators=(",", ":"))
            )
        messages: list[dict[str, Any]] = [{"role": "system", "content": sys_text}]
        pending_assistant_tool_calls: list[dict[str, Any]] = []

        def flush_tool_calls() -> None:
            nonlocal pending_assistant_tool_calls
            if pending_assistant_tool_calls:
                messages.append(
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": pending_assistant_tool_calls,
                    }
                )
                pending_assistant_tool_calls = []

        for item in input_items:
            itype = item.get("type")
            if itype == "function_call":
                pending_assistant_tool_calls.append(
                    {
                        "id": item.get("call_id", "call_0"),
                        "type": "function",
                        "function": {
                            "name": item.get("name", ""),
                            "arguments": item.get("arguments", "{}"),
                        },
                    }
                )
            elif itype == "function_call_output":
                flush_tool_calls()
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": item.get("call_id", "call_0"),
                        "content": str(item.get("output", "")),
                    }
                )
            else:
                flush_tool_calls()
                role = item.get("role", "user")
                messages.append({"role": role, "content": str(item.get("content", ""))})
        flush_tool_calls()
        return messages

    @staticmethod
    def _convert_tools(tools: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        if not tools:
            return None
        converted: list[dict[str, Any]] = []
        for t in tools:
            if t.get("type") == "function" and "function" not in t:
                converted.append(
                    {
                        "type": "function",
                        "function": {
                            "name": t["name"],
                            "description": t.get("description", ""),
                            "parameters": t.get("parameters", {"type": "object", "properties": {}}),
                        },
                    }
                )
            else:
                converted.append(t)
        return converted

    async def generate(
        self,
        *,
        instructions: str,
        input_items: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_schema: dict[str, Any] | None = None,
        schema_name: str = "argus_recommendation",
    ) -> LLMResponse:
        messages = self._convert_input_to_messages(
            instructions, input_items, None if self._strict_json_schema else json_schema
        )
        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "max_tokens": self._settings.llm_max_output_tokens,
        }
        if self._temperature is not None:
            kwargs["temperature"] = self._temperature
        if tools and self._native_tools:
            kwargs["tools"] = self._convert_tools(tools)
        if json_schema is not None:
            if self._strict_json_schema:
                kwargs["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {"name": schema_name, "schema": json_schema, "strict": False},
                }
            else:
                kwargs["response_format"] = {"type": "json_object"}

        t0 = time.monotonic()
        try:
            raw = await self._client.chat.completions.create(**kwargs)
        except openai.APITimeoutError as exc:
            raise LLMProviderError(
                "llm_timeout",
                f"Local inference timed out after {self._settings.llm_timeout_seconds}s.",
                retryable=True,
            ) from exc
        except openai.APIConnectionError as exc:
            raise LLMProviderError(
                "local_endpoint_unreachable",
                f"Local inference endpoint unreachable at {self._base_url}: {exc}",
                retryable=False,
            ) from exc
        except openai.APIStatusError as exc:
            raise LLMProviderError(
                f"llm_http_{exc.status_code}",
                f"Local inference server returned HTTP {exc.status_code}: {exc.message}",
                retryable=exc.status_code >= 500,
            ) from exc
        except Exception as exc:
            raise LLMProviderError(
                "llm_provider_failure",
                f"Local inference error: {type(exc).__name__}: {exc}",
                retryable=False,
            ) from exc

        elapsed_s = max(time.monotonic() - t0, 1e-6)
        self._warm = True

        choice = raw.choices[0] if getattr(raw, "choices", None) else None
        msg = getattr(choice, "message", None)
        finish_reason = getattr(choice, "finish_reason", None)
        output_text = getattr(msg, "content", None) or ""

        tool_calls: list[LLMToolCall] = []
        raw_items: list[dict[str, Any]] = []
        for tc in getattr(msg, "tool_calls", None) or []:
            fn = getattr(tc, "function", None)
            name = getattr(fn, "name", "") if fn else ""
            raw_args = getattr(fn, "arguments", "{}") if fn else "{}"
            call_id = getattr(tc, "id", "") or f"local_call_{len(tool_calls)}"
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

        parsed_json: dict[str, Any] | None = None
        if output_text and not tool_calls:
            parsed_json = _extract_json_object(output_text)

        usage = getattr(raw, "usage", None)
        in_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
        out_tok = int(getattr(usage, "completion_tokens", 0) or 0)
        incomplete = "max_output_tokens" if finish_reason == "length" else None

        logger.info(
            "Local LLM call finished model=%s finish=%s in_tok=%d out_tok=%d tok_per_s=%.1f",
            self._model,
            finish_reason,
            in_tok,
            out_tok,
            out_tok / elapsed_s,
        )
        return LLMResponse(
            text=output_text,
            parsed_json=parsed_json,
            tool_calls=tool_calls,
            raw_output_items=raw_items,
            input_tokens=in_tok,
            output_tokens=out_tok,
            model=getattr(raw, "model", None) or self._model,
            incomplete_reason=incomplete,
        )
