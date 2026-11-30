"""Regression tests for defensive AI provider response handling."""
import pytest
from core.ai_engine import AIEngine, _extract_ai_content
from utils.config import NemesisConfig

@pytest.mark.parametrize("payload", [None, [], {}, {"choices": []}, {"choices": [{}]}, {"choices": [{"message": {"content": None}}]}, {"choices": [{"message": {"content": "   "}}]}, {"choices": [{"message": {"content": "x" * 100001}}]}])
def test_reject_malformed_provider_output(payload):
    with pytest.raises(ValueError):
        _extract_ai_content(payload)

def test_accept_text_provider_output():
    assert _extract_ai_content({"choices": [{"message": {"content": "  hello  "}}]}) == "hello"

@pytest.mark.asyncio
async def test_provider_exception_does_not_leak_secrets(monkeypatch):
    config = NemesisConfig()
    config.ai.provider = "openai_compatible"
    config.ai.base_url = "http://localhost:11434/v1"
    engine = AIEngine(config)
    class BadClient:
        async def post(self, *args, **kwargs):
            raise RuntimeError("secret-token-from-provider")
    async def initialized():
        engine.client = BadClient()
    monkeypatch.setattr(engine, "_ensure_initialized", initialized)
    result = await engine._generate("test")
    assert result.startswith("AI generation failed:")
    assert "secret-token-from-provider" not in result

@pytest.mark.asyncio
async def test_client_can_reinitialize_after_close():
    config = NemesisConfig()
    config.ai.provider = "openai_compatible"
    config.ai.base_url = "http://localhost:11434/v1"
    engine = AIEngine(config)
    await engine._ensure_initialized()
    first = engine.client
    await engine.aclose()
    assert first.is_closed
    await engine._ensure_initialized()
    assert engine.client is not first
    await engine.aclose()
