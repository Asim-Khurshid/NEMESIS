"""Tests for the provider-agnostic AI engine."""

import httpx
import pytest
import respx

from core.ai_engine import AIEngine, generate_report_summary
from utils.config import NemesisConfig


@pytest.mark.asyncio
async def test_cerebras_provider_requires_api_key(monkeypatch):
    monkeypatch.delenv("NEMESIS_AI_API_KEY", raising=False)
    monkeypatch.delenv("CEREBRAS_API_KEY", raising=False)
    config = NemesisConfig()
    engine = AIEngine(config)
    with pytest.raises(ValueError, match="API key not configured"):
        await engine._ensure_initialized()


@pytest.mark.asyncio
async def test_openai_compatible_requires_base_url():
    config = NemesisConfig()
    config.ai.provider = "openai_compatible"
    engine = AIEngine(config)
    with pytest.raises(ValueError, match="base_url is required"):
        await engine._ensure_initialized()


@pytest.mark.asyncio
async def test_openai_compatible_works_without_api_key(monkeypatch):
    # Local servers like Ollama/LM Studio commonly need no API key at all -
    # this must not raise, unlike the cerebras path.
    monkeypatch.delenv("NEMESIS_AI_API_KEY", raising=False)
    monkeypatch.delenv("CEREBRAS_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    config = NemesisConfig()
    config.ai.provider = "openai_compatible"
    config.ai.base_url = "http://localhost:11434/v1"
    config.ai.model = "llama3.1"
    engine = AIEngine(config)
    await engine._ensure_initialized()
    assert engine.client is not None
    await engine.aclose()


@pytest.mark.asyncio
@respx.mock
async def test_openai_compatible_ask_returns_model_content():
    respx.post("http://localhost:11434/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": "Use `nmap -sV` for service detection."}}]},
        )
    )

    config = NemesisConfig()
    config.ai.provider = "openai_compatible"
    config.ai.base_url = "http://localhost:11434/v1"
    config.ai.model = "llama3.1"
    engine = AIEngine(config)

    answer = await engine.ask("How do I detect service versions?")
    assert "nmap -sV" in answer
    await engine.aclose()


@pytest.mark.asyncio
async def test_report_summary_uses_only_defensive_finding_details(monkeypatch):
    engine = AIEngine(NemesisConfig())
    prompts = []

    async def skip_initialization():
        return None

    async def capture_prompt(prompt):
        prompts.append(prompt)
        return "Defensive summary."

    monkeypatch.setattr(engine, "_ensure_initialized", skip_initialization)
    monkeypatch.setattr(engine, "_generate", capture_prompt)

    result = await engine.summarize_findings(
        [
            {
                "title": "Missing HSTS",
                "severity": "high",
                "description": "A security header is missing.",
                "remediation": "Enable Strict-Transport-Security.",
                "affected_asset": "https://sensitive.example",
                "evidence": "private evidence",
            }
        ]
    )

    assert result == "Defensive summary."
    assert len(prompts) == 1
    assert "Missing HSTS" in prompts[0]
    assert "Enable Strict-Transport-Security" in prompts[0]
    assert "sensitive.example" not in prompts[0]
    assert "private evidence" not in prompts[0]
    assert "Do not include exploit instructions" in prompts[0]


@pytest.mark.asyncio
async def test_report_summary_is_skipped_without_cerebras_key(monkeypatch):
    monkeypatch.delenv("NEMESIS_AI_API_KEY", raising=False)
    monkeypatch.delenv("CEREBRAS_API_KEY", raising=False)

    summary = await generate_report_summary(
        NemesisConfig(),
        [{"title": "Missing HSTS", "severity": "high", "description": "Header missing.", "remediation": ""}],
    )

    assert summary is None
