"""VibeDoc 多供应商 LLM HTTP 客户端。

基于 requests 提供统一的 OpenAI 兼容 Chat Completions 调用能力，
支持 DeepSeek、Gemini、SiliconFlow、Ollama、自定义 OpenAI 兼容端点以及零密钥离线模式。
模块保持完全自包含，不依赖 vibedoc.models，避免循环导入。
"""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

# 支持的供应商标识常量
PROVIDER_DEEPSEEK = "deepseek"
PROVIDER_GEMINI = "gemini"
PROVIDER_SILICONFLOW = "siliconflow"
PROVIDER_OLLAMA = "ollama"
PROVIDER_OPENAI_COMPATIBLE = "openai_compatible"
PROVIDER_OFFLINE = "offline"
PROVIDER_AUTO = "auto"

# 自动探测时的供应商优先级（严禁默认按量付费 OpenAI 平台）
AUTO_PROVIDER_PRIORITY: Tuple[str, ...] = (
    PROVIDER_DEEPSEEK,
    PROVIDER_GEMINI,
    PROVIDER_SILICONFLOW,
    PROVIDER_OLLAMA,
    PROVIDER_OPENAI_COMPATIBLE,
)

SUPPORTED_PROVIDERS: Tuple[str, ...] = (
    PROVIDER_DEEPSEEK,
    PROVIDER_GEMINI,
    PROVIDER_SILICONFLOW,
    PROVIDER_OLLAMA,
    PROVIDER_OPENAI_COMPATIBLE,
    PROVIDER_OFFLINE,
)

# 环境变量名常量
ENV_VIBEDOC_PROVIDER = "VIBEDOC_PROVIDER"
ENV_VIBEDOC_MODEL = "VIBEDOC_MODEL"
ENV_DEEPSEEK_API_KEY = "DEEPSEEK_API_KEY"
ENV_GEMINI_API_KEY = "GEMINI_API_KEY"
ENV_GOOGLE_API_KEY = "GOOGLE_API_KEY"
ENV_SILICONFLOW_API_KEY = "SILICONFLOW_API_KEY"
ENV_OLLAMA_BASE_URL = "OLLAMA_BASE_URL"
ENV_OLLAMA_MODEL = "OLLAMA_MODEL"
ENV_VIBEDOC_API_BASE_URL = "VIBEDOC_API_BASE_URL"
ENV_VIBEDOC_API_KEY = "VIBEDOC_API_KEY"
ENV_API_TIMEOUT = "API_TIMEOUT"

# 各供应商默认端点与默认模型常量
DEEPSEEK_CHAT_URL = "https://api.deepseek.com/chat/completions"
GEMINI_CHAT_URL = (
    "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
)
SILICONFLOW_CHAT_URL = "https://api.siliconflow.cn/v1/chat/completions"
DEFAULT_OLLAMA_CHAT_URL = "http://localhost:11434/v1/chat/completions"

DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_SILICONFLOW_MODEL = "Qwen/Qwen2.5-72B-Instruct"
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:7b"
DEFAULT_CUSTOM_MODEL = "custom-model"
DEFAULT_OFFLINE_MODEL = "deterministic-offline"

# 请求与脱敏默认常量
DEFAULT_MAX_TOKENS = 4096
DEFAULT_TEMPERATURE = 0.3
DEFAULT_TIMEOUT_SECONDS = 90
MIN_REDACT_SECRET_LEN = 6
MAX_ERROR_SNIPPET_LEN = 300
REDACTED_MARKER = "[REDACTED]"
CHAT_COMPLETIONS_SUFFIX = "/chat/completions"
V1_CHAT_COMPLETIONS_SUFFIX = "/v1/chat/completions"
HTTP_OK = 200

SOURCE_BYOK = "byok"
SOURCE_ENV = "env"
SOURCE_OFFLINE = "offline"

# 常见密钥/令牌正则模式，用于在错误输出前脱敏
_SECRET_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE), r"\1" + REDACTED_MARKER),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"), REDACTED_MARKER),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{16,}\b"), REDACTED_MARKER),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"), REDACTED_MARKER),
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        REDACTED_MARKER,
    ),
    (
        re.compile(r"((?:api[_-]?key|token|secret|password)\s*[=:]\s*)([^\s&,\"']+)", re.IGNORECASE),
        r"\1" + REDACTED_MARKER,
    ),
    (re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1" + REDACTED_MARKER + r"\3"),
)


@dataclass(frozen=True)
class ProviderSpec:
    """单个模型供应商的静态元信息。"""

    name: str
    display_name: str
    default_model: str
    default_url: str
    requires_api_key: bool
    env_key_names: Tuple[str, ...] = ()
    env_url_name: Optional[str] = None
    env_model_name: Optional[str] = None


PROVIDER_SPECS: Dict[str, ProviderSpec] = {
    PROVIDER_DEEPSEEK: ProviderSpec(
        name=PROVIDER_DEEPSEEK,
        display_name="DeepSeek",
        default_model=DEFAULT_DEEPSEEK_MODEL,
        default_url=DEEPSEEK_CHAT_URL,
        requires_api_key=True,
        env_key_names=(ENV_DEEPSEEK_API_KEY,),
    ),
    PROVIDER_GEMINI: ProviderSpec(
        name=PROVIDER_GEMINI,
        display_name="Google Gemini",
        default_model=DEFAULT_GEMINI_MODEL,
        default_url=GEMINI_CHAT_URL,
        requires_api_key=True,
        env_key_names=(ENV_GEMINI_API_KEY, ENV_GOOGLE_API_KEY),
    ),
    PROVIDER_SILICONFLOW: ProviderSpec(
        name=PROVIDER_SILICONFLOW,
        display_name="SiliconFlow",
        default_model=DEFAULT_SILICONFLOW_MODEL,
        default_url=SILICONFLOW_CHAT_URL,
        requires_api_key=True,
        env_key_names=(ENV_SILICONFLOW_API_KEY,),
    ),
    PROVIDER_OLLAMA: ProviderSpec(
        name=PROVIDER_OLLAMA,
        display_name="Ollama (Local)",
        default_model=DEFAULT_OLLAMA_MODEL,
        default_url=DEFAULT_OLLAMA_CHAT_URL,
        requires_api_key=False,
        env_key_names=(),
        env_url_name=ENV_OLLAMA_BASE_URL,
        env_model_name=ENV_OLLAMA_MODEL,
    ),
    PROVIDER_OPENAI_COMPATIBLE: ProviderSpec(
        name=PROVIDER_OPENAI_COMPATIBLE,
        display_name="OpenAI-Compatible",
        default_model=DEFAULT_CUSTOM_MODEL,
        default_url="",
        requires_api_key=True,
        env_key_names=(ENV_VIBEDOC_API_KEY,),
        env_url_name=ENV_VIBEDOC_API_BASE_URL,
    ),
    PROVIDER_OFFLINE: ProviderSpec(
        name=PROVIDER_OFFLINE,
        display_name="Offline Deterministic",
        default_model=DEFAULT_OFFLINE_MODEL,
        default_url="",
        requires_api_key=False,
    ),
}


@dataclass(frozen=True)
class ProviderSettings:
    """已解析的运行时供应商配置（api_key 不进入 repr 与公开摘要）。"""

    provider: str
    model: str
    base_url: str
    api_key: str = field(default="", repr=False)
    timeout: int = DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    temperature: float = DEFAULT_TEMPERATURE
    is_live: bool = False
    source: str = SOURCE_OFFLINE

    def to_public_dict(self) -> Dict[str, Any]:
        """返回可安全展示给前端和日志的公开元信息。"""
        spec = PROVIDER_SPECS.get(self.provider)
        parsed = urlparse(self.base_url) if self.base_url else None
        return {
            "provider": self.provider,
            "display_name": spec.display_name if spec else self.provider,
            "model": self.model,
            "endpoint_host": parsed.netloc if parsed else "",
            "configured": self.is_live,
            "is_live": self.is_live,
            "source": self.source,
            "timeout": self.timeout,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }


@dataclass(frozen=True)
class LLMResponse:
    """统一的 LLM 调用返回结构。"""

    ok: bool
    content: str
    provider: str
    model: str
    latency_ms: int
    is_live: bool
    usage: Dict[str, int] = field(default_factory=dict)
    error: Optional[str] = None
    raw_status: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """转换为可 JSON 序列化的字典。"""
        return {
            "ok": self.ok,
            "content": self.content,
            "provider": self.provider,
            "model": self.model,
            "latency_ms": self.latency_ms,
            "is_live": self.is_live,
            "usage": dict(self.usage),
            "error": self.error,
            "raw_status": self.raw_status,
        }


class LLMClientError(RuntimeError):
    """脱敏后的 LLM 调用异常。"""

    def __init__(
        self,
        message: str,
        *,
        provider: str = PROVIDER_OFFLINE,
        status_code: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.status_code = status_code


def redact_sensitive_text(
    text: str,
    extra_secrets: Tuple[str, ...] = (),
) -> str:
    """对错误消息或日志文本执行密钥脱敏。"""
    if not text:
        return ""
    sanitized = text
    # 优先精确遮蔽当前请求携带的密钥值
    for secret in extra_secrets:
        if secret and len(secret) >= MIN_REDACT_SECRET_LEN:
            sanitized = sanitized.replace(secret, REDACTED_MARKER)
    for pattern, replacement in _SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def normalize_chat_completions_url(raw_url: str, default_v1: bool = True) -> str:
    """将基础地址规范化为 OpenAI 兼容的 /chat/completions 端点。"""
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith(CHAT_COMPLETIONS_SUFFIX):
        return cleaned
    if cleaned.endswith("/v1") or cleaned.endswith("/openai"):
        return f"{cleaned}{CHAT_COMPLETIONS_SUFFIX}"
    suffix = V1_CHAT_COMPLETIONS_SUFFIX if default_v1 else CHAT_COMPLETIONS_SUFFIX
    return f"{cleaned}{suffix}"


def _read_first_env(
    env: Mapping[str, str],
    names: Tuple[str, ...],
) -> str:
    """按顺序读取第一个非空环境变量值。"""
    for name in names:
        value = env.get(name, "").strip()
        if value:
            return value
    return ""


def _parse_positive_int(raw_value: Optional[str], default_value: int) -> int:
    """安全解析正整数环境变量，非法值回退默认值。"""
    if not raw_value:
        return default_value
    try:
        parsed = int(raw_value.strip())
    except ValueError:
        return default_value
    return parsed if parsed > 0 else default_value


def detect_configured_providers(
    env: Optional[Mapping[str, str]] = None,
) -> List[str]:
    """检测当前环境变量中已具备启动条件的供应商列表（不暴露密钥值）。"""
    source_env = os.environ if env is None else env
    configured: List[str] = []
    for name in AUTO_PROVIDER_PRIORITY:
        if _is_provider_configured_in_env(name, source_env):
            configured.append(name)
    return configured


def _is_provider_configured_in_env(
    provider_name: str,
    env: Mapping[str, str],
) -> bool:
    """判断单个供应商在环境变量中是否已配置完整。"""
    spec = PROVIDER_SPECS[provider_name]
    if provider_name == PROVIDER_OLLAMA:
        return bool(env.get(ENV_OLLAMA_BASE_URL, "").strip())
    if provider_name == PROVIDER_OPENAI_COMPATIBLE:
        has_url = bool(env.get(ENV_VIBEDOC_API_BASE_URL, "").strip())
        has_key = bool(env.get(ENV_VIBEDOC_API_KEY, "").strip())
        return has_url and has_key
    return bool(_read_first_env(env, spec.env_key_names))


def _resolve_target_provider(
    provider: Optional[str],
    api_key: Optional[str],
    base_url: Optional[str],
    env: Mapping[str, str],
) -> Tuple[str, bool]:
    """决定最终供应商名称以及是否由调用方/环境变量显式指定。"""
    explicit_arg = (provider or "").strip().lower()
    if explicit_arg and explicit_arg != PROVIDER_AUTO:
        return explicit_arg, True

    # 若调用方显式指定了自定义 base_url，强制归入 openai_compatible，绝不回退到服务端默认供应商
    if (base_url or "").strip():
        return PROVIDER_OPENAI_COMPATIBLE, True

    env_provider = env.get(ENV_VIBEDOC_PROVIDER, "").strip().lower()
    if env_provider and env_provider != PROVIDER_AUTO:
        return env_provider, True

    configured = detect_configured_providers(env)
    if configured:
        return configured[0], False
    return PROVIDER_OFFLINE, False


def _resolve_provider_url(
    spec: ProviderSpec,
    base_url: Optional[str],
    env: Mapping[str, str],
) -> str:
    """按请求覆盖 -> 环境变量 -> 默认地址顺序解析并规范化端点。"""
    explicit_url = (base_url or "").strip()
    if explicit_url:
        return normalize_chat_completions_url(explicit_url)
    if spec.env_url_name:
        env_url = env.get(spec.env_url_name, "").strip()
        if env_url:
            return normalize_chat_completions_url(env_url)
    return spec.default_url


def _resolve_provider_model(
    spec: ProviderSpec,
    model: Optional[str],
    env: Mapping[str, str],
) -> str:
    """按请求覆盖 -> VIBEDOC_MODEL -> 供应商专属模型变量 -> 默认模型解析。"""
    if model and model.strip():
        return model.strip()
    global_model = env.get(ENV_VIBEDOC_MODEL, "").strip()
    if global_model:
        return global_model
    if spec.env_model_name:
        provider_model = env.get(spec.env_model_name, "").strip()
        if provider_model:
            return provider_model
    return spec.default_model


def resolve_provider_settings(
    provider: Optional[str] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: Optional[int] = None,
    max_tokens: Optional[int] = None,
    temperature: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> ProviderSettings:
    """解析最终生效的供应商配置，支持单次请求 BYOK 覆盖且不污染进程环境。"""
    source_env = os.environ if env is None else env
    resolved_timeout = (
        timeout
        if timeout is not None
        else _parse_positive_int(source_env.get(ENV_API_TIMEOUT), DEFAULT_TIMEOUT_SECONDS)
    )
    resolved_max_tokens = DEFAULT_MAX_TOKENS if max_tokens is None else max_tokens
    resolved_temp = DEFAULT_TEMPERATURE if temperature is None else temperature

    target_provider, _ = _resolve_target_provider(provider, api_key, base_url, source_env)
    if target_provider not in PROVIDER_SPECS:
        supported = ", ".join(SUPPORTED_PROVIDERS)
        raise ValueError(f"不支持的模型供应商 '{target_provider}'，可选值: {supported}")

    if target_provider == PROVIDER_OFFLINE:
        return ProviderSettings(
            provider=PROVIDER_OFFLINE,
            model=DEFAULT_OFFLINE_MODEL,
            base_url="",
            api_key="",
            timeout=resolved_timeout,
            max_tokens=resolved_max_tokens,
            temperature=resolved_temp,
            is_live=False,
            source=SOURCE_OFFLINE,
        )

    spec = PROVIDER_SPECS[target_provider]
    explicit_key = (api_key or "").strip()
    explicit_url = (base_url or "").strip()
    has_byok = bool(explicit_key or explicit_url)
    # 安全边界：调用方自定义 base_url 时绝不继承服务端环境变量中的 API Key，防止密钥外泄
    if explicit_url:
        resolved_key = explicit_key
    else:
        resolved_key = explicit_key or _read_first_env(source_env, spec.env_key_names)
    resolved_url = _resolve_provider_url(spec, explicit_url or None, source_env)
    resolved_model = _resolve_provider_model(spec, model, source_env)

    # 判断当前配置是否具备真实在线调用条件
    key_ready = (not spec.requires_api_key) or bool(resolved_key)
    is_live = bool(resolved_url) and key_ready
    source = SOURCE_BYOK if has_byok else (SOURCE_ENV if is_live else SOURCE_OFFLINE)

    return ProviderSettings(
        provider=target_provider,
        model=resolved_model,
        base_url=resolved_url,
        api_key=resolved_key,
        timeout=resolved_timeout,
        max_tokens=resolved_max_tokens,
        temperature=resolved_temp,
        is_live=is_live,
        source=source,
    )


def _extract_choice_content(payload: Any) -> str:
    """从 OpenAI 兼容响应体中提取文本内容。"""
    if not isinstance(payload, dict):
        return ""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    first = choices[0]
    if not isinstance(first, dict):
        return ""
    message = first.get("message")
    if not isinstance(message, dict):
        return ""
    content = message.get("content", "")
    return content if isinstance(content, str) else str(content)


def _extract_usage(payload: Any) -> Dict[str, int]:
    """提取 token 用量字段（若服务端返回）。"""
    if not isinstance(payload, dict):
        return {}
    raw_usage = payload.get("usage")
    if not isinstance(raw_usage, dict):
        return {}
    usage: Dict[str, int] = {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        val = raw_usage.get(key)
        if isinstance(val, int):
            usage[key] = val
    return usage


def _extract_http_error_message(
    response: requests.Response,
    secrets_to_mask: Tuple[str, ...],
) -> str:
    """解析非 200 HTTP 响应体并执行脱敏。"""
    raw_detail = ""
    try:
        body = response.json()
        if isinstance(body, dict):
            err_obj = body.get("error")
            if isinstance(err_obj, dict):
                raw_detail = str(err_obj.get("message") or err_obj)
            else:
                raw_detail = str(body.get("message") or err_obj or body)
    except ValueError:
        raw_detail = (response.text or "")[:MAX_ERROR_SNIPPET_LEN]

    snippet = raw_detail.strip()[:MAX_ERROR_SNIPPET_LEN]
    clean_detail = redact_sensitive_text(snippet, secrets_to_mask)
    return f"HTTP {response.status_code}: {clean_detail or '上游模型服务返回错误'}"


class LLMClient:
    """多供应商 OpenAI 兼容同步客户端（支持会话级 BYOK 覆盖与安全离线回退）。"""

    def __init__(
        self,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: Optional[int] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        env: Optional[Mapping[str, str]] = None,
        session: Optional[requests.Session] = None,
    ) -> None:
        self._env = env
        self._session = session
        self.settings = resolve_provider_settings(
            provider=provider,
            api_key=api_key,
            model=model,
            base_url=base_url,
            timeout=timeout,
            max_tokens=max_tokens,
            temperature=temperature,
            env=env,
        )

    def with_overrides(
        self,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: Optional[int] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> "LLMClient":
        """基于当前客户端创建一次性 BYOK 覆盖副本，不修改原实例与进程环境。"""
        clean_base_url = (base_url or "").strip()
        has_custom_url = bool(clean_base_url)
        # 若调用方传入自定义 base_url 且未指定供应商，则交由解析器归类为 openai_compatible
        if provider is not None:
            effective_provider: Optional[str] = provider
        elif has_custom_url:
            effective_provider = None
        else:
            effective_provider = self.settings.provider

        same_provider = (
            effective_provider == self.settings.provider
            and self.settings.provider != PROVIDER_OFFLINE
        )
        # 安全边界：覆盖 base_url 时绝不复用已有密钥（包括 env 或旧 BYOK 密钥），防止密钥外泄
        reuse_byok = (
            not has_custom_url
            and same_provider
            and self.settings.source == SOURCE_BYOK
        )
        effective_key = (
            api_key
            if api_key is not None
            else (self.settings.api_key if reuse_byok else None)
        )
        effective_url = (
            clean_base_url
            if has_custom_url
            else (self.settings.base_url if reuse_byok else None)
        )
        return LLMClient(
            provider=effective_provider,
            api_key=effective_key,
            model=model if model is not None else (self.settings.model if same_provider else None),
            base_url=effective_url,
            timeout=timeout if timeout is not None else self.settings.timeout,
            max_tokens=max_tokens if max_tokens is not None else self.settings.max_tokens,
            temperature=temperature if temperature is not None else self.settings.temperature,
            env=self._env,
            session=self._session,
        )

    def is_live(self) -> bool:
        """返回当前客户端是否可发起在线模型调用。"""
        return self.settings.is_live

    def describe(self) -> Dict[str, Any]:
        """返回不含任何密钥的公开描述字典。"""
        return self.settings.to_public_dict()

    def _build_headers(self) -> Dict[str, str]:
        """构建请求头，仅在存在密钥时附加 Authorization。"""
        headers = {"Content-Type": "application/json"}
        if self.settings.api_key:
            headers["Authorization"] = f"Bearer {self.settings.api_key}"
        return headers

    def _build_payload(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        max_tokens: int,
        temperature: float,
        json_mode: bool,
    ) -> Dict[str, Any]:
        """构建 OpenAI 兼容 Chat Completions 请求载荷。"""
        messages: List[Dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})
        payload: Dict[str, Any] = {
            "model": self.settings.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def _fail_response(
        self,
        message: str,
        *,
        latency_ms: int,
        status_code: Optional[int] = None,
        raise_on_error: bool = False,
    ) -> LLMResponse:
        """统一生成脱敏后的失败响应或抛出 LLMClientError。"""
        safe_msg = redact_sensitive_text(message, (self.settings.api_key,))
        if raise_on_error:
            raise LLMClientError(
                safe_msg,
                provider=self.settings.provider,
                status_code=status_code,
            )
        return LLMResponse(
            ok=False,
            content="",
            provider=self.settings.provider,
            model=self.settings.model,
            latency_ms=latency_ms,
            is_live=self.settings.is_live,
            error=safe_msg,
            raw_status=status_code,
        )

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        timeout: Optional[int] = None,
        json_mode: bool = False,
        raise_on_error: bool = False,
    ) -> LLMResponse:
        """执行一次同步 Chat Completions 调用，离线或失败时返回结构化结果。"""
        if not self.is_live():
            return self._fail_response(
                "当前处于离线模式或未配置有效 API 密钥，已跳过在线模型调用。",
                latency_ms=0,
                raise_on_error=raise_on_error,
            )

        effective_max_tokens = (
            self.settings.max_tokens if max_tokens is None else max_tokens
        )
        effective_temp = (
            self.settings.temperature if temperature is None else temperature
        )
        effective_timeout = self.settings.timeout if timeout is None else timeout
        payload = self._build_payload(
            system_prompt,
            user_prompt,
            max_tokens=effective_max_tokens,
            temperature=effective_temp,
            json_mode=json_mode,
        )

        started = time.monotonic()
        poster = self._session.post if self._session is not None else requests.post
        try:
            response = poster(
                self.settings.base_url,
                headers=self._build_headers(),
                json=payload,
                timeout=effective_timeout,
            )
        except requests.exceptions.Timeout:
            elapsed = int((time.monotonic() - started) * 1000)
            return self._fail_response(
                f"模型请求超时（>{effective_timeout}s）",
                latency_ms=elapsed,
                raise_on_error=raise_on_error,
            )
        except requests.exceptions.RequestException as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            return self._fail_response(
                f"模型网络连接失败: {exc}",
                latency_ms=elapsed,
                raise_on_error=raise_on_error,
            )

        elapsed = int((time.monotonic() - started) * 1000)
        logger.info(
            "LLM call provider=%s model=%s status=%s latency_ms=%d",
            self.settings.provider,
            self.settings.model,
            response.status_code,
            elapsed,
        )
        return self._parse_http_response(
            response,
            elapsed=elapsed,
            raise_on_error=raise_on_error,
        )

    def _parse_http_response(
        self,
        response: requests.Response,
        *,
        elapsed: int,
        raise_on_error: bool,
    ) -> LLMResponse:
        """解析 HTTP 响应并处理非 200 与空内容边界情况。"""
        if response.status_code != HTTP_OK:
            err_msg = _extract_http_error_message(response, (self.settings.api_key,))
            return self._fail_response(
                err_msg,
                latency_ms=elapsed,
                status_code=response.status_code,
                raise_on_error=raise_on_error,
            )

        try:
            body = response.json()
        except ValueError:
            return self._fail_response(
                "上游模型服务返回了非 JSON 响应",
                latency_ms=elapsed,
                status_code=response.status_code,
                raise_on_error=raise_on_error,
            )

        content = _extract_choice_content(body).strip()
        if not content:
            return self._fail_response(
                "上游模型服务返回空内容",
                latency_ms=elapsed,
                status_code=response.status_code,
                raise_on_error=raise_on_error,
            )

        return LLMResponse(
            ok=True,
            content=content,
            provider=self.settings.provider,
            model=self.settings.model,
            latency_ms=elapsed,
            is_live=True,
            usage=_extract_usage(body),
            raw_status=response.status_code,
        )
