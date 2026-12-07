from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class LLMProviderError(RuntimeError):
    """Typed provider failure separating unconfigured, auth, rate limit, timeout, and response errors."""

    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


@dataclass
class LLMToolCall:
    call_id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    text: str = ""
    parsed_json: dict[str, Any] | None = None
    tool_calls: list[LLMToolCall] = field(default_factory=list)
    raw_output_items: list[dict[str, Any]] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""
    incomplete_reason: str | None = None


class LLMProvider(ABC):
    """Provider abstraction allowing OpenAI Responses API today and Ollama/local models later."""

    @property
    @abstractmethod
    def provider_name(self) -> str: ...

    @property
    @abstractmethod
    def model_name(self) -> str: ...

    @property
    @abstractmethod
    def is_configured(self) -> bool: ...

    @property
    def key_source(self) -> str:
        return "env_secret" if self.is_configured else "none"

    def set_runtime_api_key(self, api_key: str) -> None:
        raise NotImplementedError("Runtime API key updates are not supported by this provider.")

    def clear_runtime_api_key(self) -> None:
        raise NotImplementedError("Runtime API key clearing is not supported by this provider.")

    @abstractmethod
    async def generate(
        self,
        *,
        instructions: str,
        input_items: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_schema: dict[str, Any] | None = None,
        schema_name: str = "argus_recommendation",
    ) -> LLMResponse: ...
