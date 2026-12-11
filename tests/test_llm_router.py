from types import SimpleNamespace

import httpx
import pytest

from app.llm_router import LLMRouter, LLMRouterError


class _FakeClaude:
    def __init__(self, error: Exception | None = None, text: str = "cloud answer"):
        self.error, self.text = error, text
        self.messages = self

    def create(self, **kwargs):
        if self.error:
            raise self.error
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=self.text)])


def _ollama(status: int = 200, text: str = "local answer") -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if status != 200:
            return httpx.Response(status, json={"error": "down"})
        return httpx.Response(200, json={"message": {"role": "assistant", "content": text}})

    return httpx.Client(transport=httpx.MockTransport(handler))


MSGS = [{"role": "user", "content": "hi"}]
ENV = {"OLLAMA_BASE_URL": "http://localhost:11434", "OLLAMA_MODEL": "llama3.1:8b"}


def test_claude_answers_when_healthy():
    router = LLMRouter(anthropic_client=_FakeClaude(), http_client=_ollama(), env=ENV)
    result = router.chat(MSGS)
    assert result.provider == "claude" and result.fallback_used is False
    assert result.text == "cloud answer"


def test_falls_back_to_ollama_on_timeout():
    router = LLMRouter(
        anthropic_client=_FakeClaude(error=TimeoutError("slow")), http_client=_ollama(), env=ENV
    )
    result = router.chat(MSGS, system="be brief")
    assert result.provider == "ollama" and result.fallback_used is True
    assert result.fallback_reason == "TimeoutError"
    assert result.text == "local answer"


def test_falls_back_when_api_key_missing():
    router = LLMRouter(http_client=_ollama(), env=ENV)
    assert router.chat(MSGS).provider == "ollama"


def test_claude_client_uses_configured_proxy_base_url():
    env = {**ENV, "ANTHROPIC_API_KEY": "test-key", "ANTHROPIC_BASE_URL": "https://proxy.test/"}
    router = LLMRouter(env=env, http_client=_ollama())
    assert router.claude_model == "claude-sonnet-5-gama"
    assert str(router._anthropic.base_url).rstrip("/") == "https://proxy.test"


def test_raises_when_both_providers_fail():
    router = LLMRouter(
        anthropic_client=_FakeClaude(error=ConnectionError("net")),
        http_client=_ollama(status=500),
        env=ENV,
    )
    with pytest.raises(LLMRouterError):
        router.chat(MSGS)
