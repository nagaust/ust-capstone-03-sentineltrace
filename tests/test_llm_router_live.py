"""Live connectivity check for the Claude proxy. Opt-in: run with ``pytest -m live``.

Skipped when ANTHROPIC_API_KEY is not set. Uses a fixed, non-sensitive prompt.
Asserts that Claude itself answered, not the Ollama fallback.
"""

import os

import pytest
from dotenv import load_dotenv

from app.llm_router import LLMRouter

load_dotenv()

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not os.getenv("ANTHROPIC_API_KEY"), reason="ANTHROPIC_API_KEY not set"),
]


def test_live_claude_proxy_answers_without_fallback():
    router = LLMRouter()
    result = router.chat(
        [{"role": "user", "content": "Reply with the single word: pong"}], max_tokens=20
    )
    assert result.provider == "claude", f"fell back to {result.provider}: {result.fallback_reason}"
    assert result.fallback_used is False
    assert "pong" in result.text.lower()
