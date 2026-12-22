"""Google Gemini client wrapper using the official google-genai SDK."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from app.config.logging import get_logger, log_event
from app.config.settings import Settings, get_settings
from app.models.domain import FailureClass

logger = get_logger(__name__)


@dataclass
class LLMResponse:
    text: str
    model_name: str
    duration_ms: float = 0.0
    retry_count: int = 0
    token_usage: dict[str, int] = field(default_factory=dict)
    success: bool = True
    error_message: str | None = None
    failure_class: FailureClass | None = None


class GeminiClient:
    """Thin, resilient wrapper over ``google.genai.Client`` with retries and token tracking."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client: Any | None = None

    @property
    def available(self) -> bool:
        return self.settings.gemini_configured

    @property
    def model_name(self) -> str:
        return self.settings.gemini_model

    def _get_client(self) -> Any:
        if self._client is None:
            from google import genai  # official Google Gen AI SDK

            api_key = self.settings.gemini_api_key.get_secret_value().strip()
            if not api_key:
                raise RuntimeError("GEMINI_API_KEY is not configured.")
            self._client = genai.Client(api_key=api_key)
        return self._client

    def generate_text(
        self,
        prompt: str,
        *,
        system_instruction: str | None = None,
        temperature: float = 0.1,
        json_mode: bool = False,
        audit_id: str = "",
        agent_name: str = "llm",
    ) -> LLMResponse:
        """Call Gemini with bounded retries and return structured metadata."""
        if not self.available:
            return LLMResponse(
                text="",
                model_name=self.model_name,
                success=False,
                error_message="GEMINI_API_KEY is not configured.",
                failure_class=FailureClass.LLM_FAILURE,
            )

        start = time.perf_counter()
        last_error: str | None = None
        retries = self.settings.gemini_max_retries

        for attempt in range(retries + 1):
            try:
                from google.genai import types

                config_kwargs: dict[str, Any] = {
                    "temperature": temperature,
                }
                if system_instruction:
                    config_kwargs["system_instruction"] = system_instruction
                if json_mode:
                    config_kwargs["response_mime_type"] = "application/json"

                client = self._get_client()
                response = client.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(**config_kwargs),
                )
                duration_ms = round((time.perf_counter() - start) * 1000, 2)
                usage = _extract_usage(response)
                text = (getattr(response, "text", None) or "").strip()

                log_event(
                    logger,
                    20,
                    "Gemini call succeeded",
                    audit_id=audit_id,
                    agent_name=agent_name,
                    model_name=self.model_name,
                    duration_ms=duration_ms,
                    retry_count=attempt,
                    token_usage=usage,
                )
                return LLMResponse(
                    text=text,
                    model_name=self.model_name,
                    duration_ms=duration_ms,
                    retry_count=attempt,
                    token_usage=usage,
                    success=True,
                )
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < retries:
                    time.sleep(min(2**attempt, 4))
                    continue

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        log_event(
            logger,
            30,
            "Gemini call failed",
            audit_id=audit_id,
            agent_name=agent_name,
            model_name=self.model_name,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=last_error,
            failure_class=FailureClass.LLM_FAILURE.value,
        )
        return LLMResponse(
            text="",
            model_name=self.model_name,
            duration_ms=duration_ms,
            retry_count=retries,
            success=False,
            error_message=last_error,
            failure_class=FailureClass.LLM_FAILURE,
        )

    def generate_json(
        self,
        prompt: str,
        *,
        system_instruction: str | None = None,
        temperature: float = 0.1,
        audit_id: str = "",
        agent_name: str = "llm",
    ) -> tuple[dict[str, Any] | list[Any] | None, LLMResponse]:
        resp = self.generate_text(
            prompt,
            system_instruction=system_instruction,
            temperature=temperature,
            json_mode=True,
            audit_id=audit_id,
            agent_name=agent_name,
        )
        if not resp.success or not resp.text:
            return None, resp
        try:
            return json.loads(resp.text), resp
        except json.JSONDecodeError:
            # Handle occasional markdown fenced JSON replies.
            cleaned = resp.text.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.strip("`")
                if cleaned.lower().startswith("json"):
                    cleaned = cleaned[4:].strip()
            try:
                return json.loads(cleaned), resp
            except json.JSONDecodeError as exc:
                resp.success = False
                resp.error_message = f"Invalid JSON from LLM: {exc}"
                resp.failure_class = FailureClass.LLM_FAILURE
                return None, resp


def _extract_usage(response: Any) -> dict[str, int]:
    meta = getattr(response, "usage_metadata", None)
    if meta is None:
        return {}
    result: dict[str, int] = {}
    for key, attr in (
        ("prompt_tokens", "prompt_token_count"),
        ("completion_tokens", "candidates_token_count"),
        ("total_tokens", "total_token_count"),
    ):
        val = getattr(meta, attr, None)
        if isinstance(val, int):
            result[key] = val
    return result
