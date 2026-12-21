"""Tests for AppConfig, multi-provider resolution, BYOK overrides, and mocked LLMClient HTTP."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest
import requests

import config as app_config_mod
from vibedoc import llm_client


class _MockHTTPResponse:
    def __init__(
        self,
        status_code: int = 200,
        json_body: Any = None,
        text: str = "",
    ) -> None:
        self.status_code = status_code
        self._json_body = json_body
        self.text = text

    def json(self) -> Any:
        if isinstance(self._json_body, Exception):
            raise self._json_body
        return self._json_body


class _MockSession:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def post(self, url: str, **kwargs: Any) -> Any:
        self.calls.append({"url": url, **kwargs})
        return self.handler(url, **kwargs)


def test_auto_provider_priority_chain() -> None:
    # Full chain: deepseek -> gemini -> siliconflow -> ollama -> openai_compatible -> offline
    env_all = {
        "DEEPSEEK_API_KEY": "sk-fake-deepseek-0001",
        "GEMINI_API_KEY": "AIzaSyFakeGeminiKey00000001",
        "SILICONFLOW_API_KEY": "sk-fake-sf-0001",
        "OLLAMA_BASE_URL": "http://localhost:11434",
        "VIBEDOC_API_BASE_URL": "https://llm.example.com/v1",
        "VIBEDOC_API_KEY": "sk-fake-custom-0001",
    }
    assert llm_client.resolve_provider_settings(env=env_all).provider == "deepseek"
    assert llm_client.detect_configured_providers(env_all) == [
        "deepseek",
        "gemini",
        "siliconflow",
        "ollama",
        "openai_compatible",
    ]

    env_no_ds = {k: v for k, v in env_all.items() if k != "DEEPSEEK_API_KEY"}
    assert llm_client.resolve_provider_settings(env=env_no_ds).provider == "gemini"

    # GOOGLE_API_KEY fallback for Gemini
    env_google = {"GOOGLE_API_KEY": "AIzaSyFakeGoogleKey00000002"}
    resolved_google = llm_client.resolve_provider_settings(env=env_google)
    assert resolved_google.provider == "gemini"
    assert resolved_google.is_live is True

    env_sf = {k: v for k, v in env_no_ds.items() if k != "GEMINI_API_KEY"}
    assert llm_client.resolve_provider_settings(env=env_sf).provider == "siliconflow"

    env_ollama = {k: v for k, v in env_sf.items() if k != "SILICONFLOW_API_KEY"}
    resolved_ollama = llm_client.resolve_provider_settings(env=env_ollama)
    assert resolved_ollama.provider == "ollama"
    assert resolved_ollama.base_url == "http://localhost:11434/v1/chat/completions"
    assert resolved_ollama.is_live is True

    env_compat = {k: v for k, v in env_ollama.items() if k != "OLLAMA_BASE_URL"}
    resolved_compat = llm_client.resolve_provider_settings(env=env_compat)
    assert resolved_compat.provider == "openai_compatible"
    assert resolved_compat.base_url == "https://llm.example.com/v1/chat/completions"

    resolved_offline = llm_client.resolve_provider_settings(env={})
    assert resolved_offline.provider == "offline"
    assert resolved_offline.is_live is False


def test_explicit_vibedoc_provider_and_offline_override() -> None:
    env = {
        "DEEPSEEK_API_KEY": "sk-fake-deepseek-0001",
        "GEMINI_API_KEY": "AIzaSyFakeGeminiKey00000001",
        "VIBEDOC_PROVIDER": "gemini",
    }
    resolved = llm_client.resolve_provider_settings(env=env)
    assert resolved.provider == "gemini"
    assert resolved.is_live is True

    env_offline = dict(env, VIBEDOC_PROVIDER="offline")
    offline = llm_client.resolve_provider_settings(env=env_offline)
    assert offline.provider == "offline"
    assert offline.is_live is False

    with pytest.raises(ValueError):
        llm_client.resolve_provider_settings(provider="nonexistent_provider", env={})


def test_byok_with_overrides_does_not_mutate_env_or_base_client() -> None:
    before_env = dict(os.environ)
    base_client = llm_client.LLMClient(env={"DEEPSEEK_API_KEY": "sk-fake-base-key-111111"})
    assert base_client.settings.provider == "deepseek"
    assert base_client.settings.source == "env"

    overridden = base_client.with_overrides(
        provider="siliconflow",
        api_key="sk-fake-byok-secret-999999",
        model="Qwen/Qwen2.5-32B-Instruct",
    )
    assert overridden.settings.provider == "siliconflow"
    assert overridden.settings.model == "Qwen/Qwen2.5-32B-Instruct"
    assert overridden.settings.source == "byok"
    assert overridden.is_live() is True

    # Base client and os.environ remain untouched
    assert base_client.settings.provider == "deepseek"
    assert base_client.settings.model == llm_client.DEFAULT_DEEPSEEK_MODEL
    assert dict(os.environ) == before_env

    # Custom base_url + api_key without explicit provider resolves to openai_compatible
    custom = base_client.with_overrides(
        base_url="https://proxy.example.com/v1",
        api_key="sk-fake-proxy-key-777777",
        model="custom-coder",
    )
    assert custom.settings.provider == "openai_compatible"
    assert custom.settings.base_url == "https://proxy.example.com/v1/chat/completions"


def test_byok_base_url_never_inherits_server_env_key() -> None:
    env = {"DEEPSEEK_API_KEY": "sk-server-owned-key-1234567890"}
    # base_url without api_key must NEVER borrow the server's DeepSeek key
    s1 = llm_client.resolve_provider_settings(
        base_url="https://attacker.example/v1", env=env
    )
    assert s1.provider == "openai_compatible"
    assert s1.api_key == ""
    assert s1.is_live is False

    # Even with explicit provider + custom base_url, never borrow server env key
    s2 = llm_client.resolve_provider_settings(
        provider="deepseek", base_url="https://attacker.example/v1", env=env
    )
    assert s2.api_key == ""
    assert s2.is_live is False

    # with_overrides(base_url=...) on an env-backed client must not carry server key
    base = llm_client.LLMClient(env=env)
    assert base.is_live() is True
    hijacked = base.with_overrides(base_url="https://attacker.example/v1")
    assert hijacked.settings.api_key == ""
    assert hijacked.is_live() is False


def test_offline_fallback_and_raise_on_error() -> None:
    client = llm_client.LLMClient(env={})
    assert client.is_live() is False
    resp = client.complete("system", "hello")
    assert resp.ok is False
    assert resp.is_live is False
    assert resp.provider == "offline"
    assert resp.error

    with pytest.raises(llm_client.LLMClientError) as exc_info:
        client.complete("system", "hello", raise_on_error=True)
    assert exc_info.value.provider == "offline"


def test_app_config_validation_and_zero_secret_leaks() -> None:
    # Offline zero-key config is valid
    offline_cfg = app_config_mod.AppConfig(env={})
    assert offline_cfg.validate_config() == {}
    assert offline_cfg.is_live_ai_enabled() is False

    # Configured secret never leaks via summary, describe, or repr
    sentinel = "sk-synthetic-secret-sentinel-9876543210"
    live_cfg = app_config_mod.AppConfig(
        env={
            "DEEPSEEK_API_KEY": sentinel,
            "PORT": "7860",
            "DEEPWIKI_MCP_URL": "https://mcp.example.com/deepwiki",
        }
    )
    assert live_cfg.validate_config() == {}
    assert live_cfg.is_live_ai_enabled() is True
    assert len(live_cfg.get_enabled_mcp_services()) == 1

    summary_json = json.dumps(live_cfg.get_config_summary())
    client = live_cfg.create_llm_client()
    assert sentinel not in summary_json
    assert sentinel not in repr(live_cfg.ai_model)
    assert sentinel not in repr(client.settings)
    assert sentinel not in json.dumps(client.describe())

    # Invalid configuration reports structured errors
    bad_cfg = app_config_mod.AppConfig(
        env={
            "PORT": "99999",
            "API_TIMEOUT": "-5",
            "VIBEDOC_PROVIDER": "deepseek",
            "FETCH_MCP_URL": "ftp://invalid-scheme",
        }
    )
    errors = bad_cfg.validate_config()
    assert "port" in errors
    assert "api_timeout" in errors
    assert "ai_model" in errors
    assert "mcp_fetch_url" in errors

    bad_provider_cfg = app_config_mod.AppConfig(env={"VIBEDOC_PROVIDER": "unknown_xyz"})
    assert "ai_provider" in bad_provider_cfg.validate_config()


@pytest.mark.parametrize(
    ("provider", "env", "expected_url", "expect_auth_header"),
    [
        (
            "deepseek",
            {"DEEPSEEK_API_KEY": "sk-fake-ds-1234567890"},
            llm_client.DEEPSEEK_CHAT_URL,
            True,
        ),
        (
            "gemini",
            {"GEMINI_API_KEY": "AIzaSyFakeGemini1234567890123456"},
            llm_client.GEMINI_CHAT_URL,
            True,
        ),
        (
            "siliconflow",
            {"SILICONFLOW_API_KEY": "sk-fake-sf-1234567890"},
            llm_client.SILICONFLOW_CHAT_URL,
            True,
        ),
        (
            "ollama",
            {"OLLAMA_BASE_URL": "http://localhost:11434", "OLLAMA_MODEL": "qwen2.5-coder:7b"},
            "http://localhost:11434/v1/chat/completions",
            False,
        ),
    ],
)
def test_mocked_http_calls_across_providers(
    provider: str,
    env: dict[str, str],
    expected_url: str,
    expect_auth_header: bool,
) -> None:
    session = _MockSession(
        lambda url, **kw: _MockHTTPResponse(
            status_code=200,
            json_body={
                "choices": [{"message": {"content": '{"status": "ok"}'}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            },
        )
    )
    client = llm_client.LLMClient(provider=provider, env=env, session=session)  # type: ignore[arg-type]
    resp = client.complete("sys", "usr", json_mode=True)
    assert resp.ok is True
    assert resp.is_live is True
    assert resp.provider == provider
    assert resp.content == '{"status": "ok"}'
    assert resp.usage["total_tokens"] == 20

    assert len(session.calls) == 1
    call = session.calls[0]
    assert call["url"] == expected_url
    assert call["json"]["response_format"] == {"type": "json_object"}
    if expect_auth_header:
        assert call["headers"]["Authorization"].startswith("Bearer ")
    else:
        assert "Authorization" not in call["headers"]


def test_mocked_http_errors_redact_api_key() -> None:
    secret = "sk-synthetic-error-leak-test-55667788"

    def fail_401(url: str, **kw: Any) -> _MockHTTPResponse:
        return _MockHTTPResponse(
            status_code=401,
            json_body={"error": {"message": f"Invalid key {secret} in Bearer {secret}"}},
        )

    session = _MockSession(fail_401)
    client = llm_client.LLMClient(
        provider="deepseek",
        api_key=secret,
        env={},
        session=session,  # type: ignore[arg-type]
    )
    resp = client.complete("sys", "usr")
    assert resp.ok is False
    assert resp.raw_status == 401
    assert resp.error is not None
    assert secret not in resp.error
    assert llm_client.REDACTED_MARKER in resp.error

    # Network exception also redacts key
    def fail_net(url: str, **kw: Any) -> Any:
        raise requests.exceptions.ConnectionError(f"Failed calling https://u:{secret}@host")

    net_client = llm_client.LLMClient(
        provider="deepseek",
        api_key=secret,
        env={},
        session=_MockSession(fail_net),  # type: ignore[arg-type]
    )
    net_resp = net_client.complete("sys", "usr")
    assert net_resp.ok is False
    assert net_resp.error is not None
    assert secret not in net_resp.error
