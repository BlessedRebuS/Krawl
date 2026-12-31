#!/usr/bin/env python3

"""
TrustedRouter as an AI provider: its own key, model and endpoint, and nothing
meant for OpenRouter sent to it (or the other way round).
"""

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import config  # noqa: E402
import generative_ai  # noqa: E402

ENV_VARS = (
    "OPENROUTER_API_KEY",
    "OPENROUTER_MODEL",
    "OPENROUTER_SITE_URL",
    "OPENROUTER_APP_NAME",
    "OPENAI_SITE_URL",
    "OPENAI_APP_NAME",
    "TRUSTEDROUTER_API_KEY",
    "TRUSTEDROUTER_MODEL",
)


class _Response:
    status = 200

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def json(self):
        return {"choices": [{"message": {"content": "<html>ok</html>"}}]}


class _Session:
    def __init__(self):
        self.calls = []

    def post(self, url, json, headers, timeout):
        self.calls.append(SimpleNamespace(url=url, json=json, headers=headers))
        return _Response()


@pytest.fixture
def generate(monkeypatch):
    """Generate one page with the given settings; return the request sent."""
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(generative_ai, "get_generated_page_from_db", lambda path: None)
    monkeypatch.setattr(
        generative_ai, "save_generated_page_to_db", lambda path, html: True
    )

    def run(**settings):
        session = _Session()

        async def fake_session():
            return session

        monkeypatch.setattr(generative_ai, "_get_aiohttp_session", fake_session)
        # Some tests replace aiohttp with a stub whose ClientTimeout takes no args.
        monkeypatch.setattr(
            generative_ai.aiohttp, "ClientTimeout", lambda total: total, raising=False
        )
        monkeypatch.setattr(
            config,
            "_config_instance",
            config.Config(ai_enabled=True, ai_prompt="Page for {path}", **settings),
        )
        html, _, status, _ = asyncio.run(
            generative_ai.generate_html_for_path("/admin/login")
        )
        assert (html, status) == ("<html>ok</html>", 200) or not session.calls
        return session.calls[0] if session.calls else None

    return run


def test_trustedrouter_request(generate, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "openrouter-key")
    monkeypatch.setenv("OPENROUTER_MODEL", "openrouter/model")
    monkeypatch.setenv("OPENROUTER_SITE_URL", "https://example.com")
    monkeypatch.setenv("OPENROUTER_APP_NAME", "My app")
    monkeypatch.setenv("TRUSTEDROUTER_API_KEY", "trustedrouter-key")

    call = generate(ai_provider="trustedrouter", ai_model="z-ai/glm-5.2")

    assert call.url == "https://api.trustedrouter.com/v1/chat/completions"
    assert call.headers == {
        "Authorization": "Bearer trustedrouter-key",
        "Content-Type": "application/json",
        "X-Title": "Krawl Honeypot",
    }
    assert call.json["model"] == "z-ai/glm-5.2"
    assert call.json["reasoning"] == {"enabled": True}
    assert set(call.json) == {"model", "messages", "reasoning"}


def test_openrouter_key_is_never_sent_to_trustedrouter(generate, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "openrouter-key")
    assert generate(ai_provider="trustedrouter") is None


def test_openrouter_free_default_is_replaced(generate, monkeypatch):
    for unset in (config.Config.ai_model, "", None):
        call = generate(
            ai_provider="trustedrouter", ai_api_key="config-key", ai_model=unset
        )
        assert call.json["model"] == "deepseek/deepseek-v4-flash"
        assert call.headers["Authorization"] == "Bearer config-key"

    monkeypatch.setenv("TRUSTEDROUTER_MODEL", "anthropic/claude-haiku-5.5")
    call = generate(ai_provider="trustedrouter", ai_api_key="config-key")
    assert call.json["model"] == "anthropic/claude-haiku-5.5"


def test_openrouter_is_unchanged(generate, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "openrouter-key")
    monkeypatch.setenv("OPENROUTER_SITE_URL", "https://example.com")
    monkeypatch.setenv("TRUSTEDROUTER_API_KEY", "trustedrouter-key")
    monkeypatch.setenv("TRUSTEDROUTER_MODEL", "trustedrouter/auto")

    call = generate(ai_provider="openrouter")

    assert call.url == "https://openrouter.ai/api/v1/chat/completions"
    assert call.headers["Authorization"] == "Bearer openrouter-key"
    assert call.headers["HTTP-Referer"] == "https://example.com"
    assert call.json["model"] == config.Config.ai_model
