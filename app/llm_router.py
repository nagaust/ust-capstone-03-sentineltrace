"""LLM router: Claude (Anthropic) is primary, local Ollama is the fallback.

Every LLM call in the project must go through ``LLMRouter.chat``.
Only exception classes and provider names are logged, never prompt or response text.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import httpx
from anthropic import Anthropic
from dotenv import load_dotenv

log = logging.getLogger(__name__)

PRIMARY_MODEL_DEFAULT = "claude-sonnet-5-gama"
OLLAMA_URL_DEFAULT = "http://localhost:11434"
OLLAMA_MODEL_DEFAULT = "llama3.1:8b"
DEFAULT_TIMEOUT_S = 30.0


class LLMRouterError(RuntimeError):
    """Raised when both the primary and the fallback provider fail."""


@dataclass(frozen=True)
class ChatResult:
    text: str
    provider: str  # "claude" or "ollama"
    model: str
    fallback_used: bool
    fallback_reason: str | None = None  # exception class name only


class LLMRouter:
    def __init__(
        self,
        *,
        anthropic_client: Any | None = None,
        http_client: httpx.Client | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        load_dotenv()
        env = os.environ if env is None else env

        self.claude_model = env.get("ANTHROPIC_MODEL") or PRIMARY_MODEL_DEFAULT
        self.ollama_url = (env.get("OLLAMA_BASE_URL") or OLLAMA_URL_DEFAULT).rstrip("/")
        self.ollama_model = env.get("OLLAMA_MODEL") or OLLAMA_MODEL_DEFAULT

        # Host only (e.g. https://llmproxy.example.com); the SDK appends /v1/messages.
        self.claude_base_url = (env.get("ANTHROPIC_BASE_URL") or "").rstrip("/") or None

        api_key = env.get("ANTHROPIC_API_KEY")
        if anthropic_client is not None:
            self._anthropic = anthropic_client
        elif api_key:
            self._anthropic = Anthropic(
                api_key=api_key,
                base_url=self.claude_base_url,
                timeout=timeout,
                max_retries=1,
            )
        else:
            self._anthropic = None  # no key: Claude is unavailable, so fall back

        self._http = http_client or httpx.Client(timeout=timeout)

    def chat(
        self,
        messages: Sequence[Mapping[str, str]],
        system: str | None = None,
        max_tokens: int = 1024,
    ) -> ChatResult:
        """Send messages to Claude; on any API, network or timeout error use Ollama."""
        try:
            text = self._call_claude(messages, system, max_tokens)
            return ChatResult(text, "claude", self.claude_model, fallback_used=False)
        except Exception as exc:  # any provider failure triggers the fallback
            reason = type(exc).__name__
            log.warning("Primary provider failed (%s); falling back to Ollama", reason)

        try:
            text = self._call_ollama(messages, system)
        except Exception as exc:
            raise LLMRouterError(
                f"Both providers failed (claude: {reason}, ollama: {type(exc).__name__})"
            ) from exc
        return ChatResult(
            text, "ollama", self.ollama_model, fallback_used=True, fallback_reason=reason
        )

    def _call_claude(
        self,
        messages: Sequence[Mapping[str, str]],
        system: str | None,
        max_tokens: int,
    ) -> str:
        if self._anthropic is None:
            raise LLMRouterError("ANTHROPIC_API_KEY is not set")
        kwargs: dict[str, Any] = {
            "model": self.claude_model,
            "max_tokens": max_tokens,
            "messages": list(messages),
        }
        if system:
            kwargs["system"] = system
        resp = self._anthropic.messages.create(**kwargs)
        return "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")

    def _call_ollama(self, messages: Sequence[Mapping[str, str]], system: str | None) -> str:
        chat_messages: list[dict[str, str]] = []
        if system:
            chat_messages.append({"role": "system", "content": system})
        chat_messages.extend(dict(m) for m in messages)
        payload = {"model": self.ollama_model, "messages": chat_messages, "stream": False}
        resp = self._http.post(f"{self.ollama_url}/api/chat", json=payload)
        resp.raise_for_status()
        return resp.json()["message"]["content"]
