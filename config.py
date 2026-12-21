"""VibeDoc v2.0 应用配置模块。

支持多环境、多模型供应商自动探测（DeepSeek / Gemini / SiliconFlow / Ollama /
OpenAI 兼容端点 / 零密钥离线模式）以及按需启用的外部 MCP 服务配置。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

from vibedoc.llm_client import (
    DEFAULT_MAX_TOKENS,
    DEFAULT_TEMPERATURE,
    DEFAULT_TIMEOUT_SECONDS,
    ENV_API_TIMEOUT,
    ENV_VIBEDOC_PROVIDER,
    PROVIDER_AUTO,
    PROVIDER_OFFLINE,
    PROVIDER_SPECS,
    SUPPORTED_PROVIDERS,
    LLMClient,
    detect_configured_providers,
    resolve_provider_settings,
)

# 应用基础默认常量
DEFAULT_ENVIRONMENT = "development"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 7860
DEFAULT_LOG_LEVEL = "INFO"
DEFAULT_LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
DEFAULT_MCP_TIMEOUT = 30
MIN_PORT = 1
MAX_PORT = 65535
ALLOWED_HTTP_SCHEMES = ("http", "https")

# 环境变量名常量
ENV_ENVIRONMENT = "ENVIRONMENT"
ENV_DEBUG = "DEBUG"
ENV_HOST = "HOST"
ENV_PORT = "PORT"
ENV_LOG_LEVEL = "LOG_LEVEL"
ENV_MCP_TIMEOUT = "MCP_TIMEOUT"
ENV_DEEPWIKI_MCP_URL = "DEEPWIKI_MCP_URL"
ENV_FETCH_MCP_URL = "FETCH_MCP_URL"

# 仅在进程启动时补充加载 .env，不覆盖已显式设置的环境变量
load_dotenv(override=False)


@dataclass
class MCPServiceConfig:
    """外部 MCP 服务配置（默认仅在配置环境变量时启用）。"""

    name: str
    url: Optional[str] = None
    api_key: Optional[str] = field(default=None, repr=False)
    timeout: int = DEFAULT_MCP_TIMEOUT
    enabled: bool = False
    health_check_path: str = "/health"


@dataclass
class AIModelConfig:
    """AI 模型运行时配置（隐藏 api_key 的 repr 输出以防泄漏）。"""

    provider: str = PROVIDER_OFFLINE
    model_name: str = "deterministic-offline"
    api_key: str = field(default="", repr=False)
    api_url: str = ""
    max_tokens: int = DEFAULT_MAX_TOKENS
    temperature: float = DEFAULT_TEMPERATURE
    timeout: int = DEFAULT_TIMEOUT_SECONDS
    is_live: bool = False
    source: str = "offline"


def _parse_int_strict(raw_value: Optional[str], default_value: int) -> tuple[int, Optional[str]]:
    """严格解析整型配置，失败时返回默认值与错误描述。"""
    if raw_value is None or not raw_value.strip():
        return default_value, None
    try:
        return int(raw_value.strip()), None
    except ValueError:
        return default_value, f"无效整数值 '{raw_value.strip()}'"


def _is_valid_http_url(url: str) -> bool:
    """检查 URL 是否为合法的 http/https 地址。"""
    parsed = urlparse(url)
    return parsed.scheme in ALLOWED_HTTP_SCHEMES and bool(parsed.netloc)


class AppConfig:
    """VibeDoc 应用总配置类，支持依赖注入 env 映射与运行时刷新。"""

    def __init__(self, env: Optional[Mapping[str, str]] = None) -> None:
        self._env_override = env
        self._parse_errors: Dict[str, str] = {}
        self.environment: str = DEFAULT_ENVIRONMENT
        self.debug: bool = False
        self.host: str = DEFAULT_HOST
        self.port: int = DEFAULT_PORT
        self.provider_requested: str = PROVIDER_AUTO
        self.ai_model: AIModelConfig = AIModelConfig()
        self.mcp_services: Dict[str, MCPServiceConfig] = {}
        self.features: Dict[str, bool] = {}
        self.log_level: str = DEFAULT_LOG_LEVEL
        self.log_format: str = DEFAULT_LOG_FORMAT
        self.refresh(env=env)

    def _active_env(self, env: Optional[Mapping[str, str]] = None) -> Mapping[str, str]:
        """获取当前配置加载所使用的环境变量来源。"""
        if env is not None:
            return env
        if self._env_override is not None:
            return self._env_override
        return os.environ

    def refresh(self, env: Optional[Mapping[str, str]] = None) -> "AppConfig":
        """从实时环境变量重新加载配置，避免测试或热切时凭据被永久冻结。"""
        source_env = self._active_env(env)
        self._parse_errors = {}

        self.environment = source_env.get(ENV_ENVIRONMENT, DEFAULT_ENVIRONMENT).strip() or DEFAULT_ENVIRONMENT
        self.debug = source_env.get(ENV_DEBUG, "false").strip().lower() == "true"
        self.host = source_env.get(ENV_HOST, DEFAULT_HOST).strip() or DEFAULT_HOST

        port_val, port_err = _parse_int_strict(source_env.get(ENV_PORT), DEFAULT_PORT)
        self.port = port_val
        if port_err:
            self._parse_errors["port"] = f"PORT 配置错误: {port_err}"

        timeout_val, timeout_err = _parse_int_strict(
            source_env.get(ENV_API_TIMEOUT),
            DEFAULT_TIMEOUT_SECONDS,
        )
        if timeout_err:
            self._parse_errors["api_timeout"] = f"API_TIMEOUT 配置错误: {timeout_err}"

        mcp_timeout_val, mcp_err = _parse_int_strict(
            source_env.get(ENV_MCP_TIMEOUT),
            DEFAULT_MCP_TIMEOUT,
        )
        if mcp_err:
            self._parse_errors["mcp_timeout"] = f"MCP_TIMEOUT 配置错误: {mcp_err}"

        self._load_ai_model(source_env, timeout_val)
        self._load_mcp_services(source_env, mcp_timeout_val)

        enabled_mcp_count = len(self.get_enabled_mcp_services())
        self.features = {
            "bidirectional_studio": True,
            "offline_code_audit": True,
            "live_ai_generation": self.ai_model.is_live,
            "external_knowledge": enabled_mcp_count > 0,
            "multi_mcp_fusion": enabled_mcp_count > 1,
        }
        self.log_level = source_env.get(ENV_LOG_LEVEL, DEFAULT_LOG_LEVEL).strip().upper() or DEFAULT_LOG_LEVEL
        self.log_format = DEFAULT_LOG_FORMAT
        return self

    def _load_ai_model(self, source_env: Mapping[str, str], timeout_val: int) -> None:
        """解析多供应商模型配置并在供应商名非法时记录校验错误。"""
        raw_provider = source_env.get(ENV_VIBEDOC_PROVIDER, "").strip().lower()
        self.provider_requested = raw_provider or PROVIDER_AUTO
        try:
            settings = resolve_provider_settings(timeout=timeout_val, env=source_env)
        except ValueError as exc:
            self._parse_errors["ai_provider"] = str(exc)
            self.ai_model = AIModelConfig(
                provider=raw_provider or PROVIDER_OFFLINE,
                timeout=timeout_val,
                is_live=False,
            )
            return

        self.ai_model = AIModelConfig(
            provider=settings.provider,
            model_name=settings.model,
            api_key=settings.api_key,
            api_url=settings.base_url,
            max_tokens=settings.max_tokens,
            temperature=settings.temperature,
            timeout=settings.timeout,
            is_live=settings.is_live,
            source=settings.source,
        )

    def _load_mcp_services(self, source_env: Mapping[str, str], mcp_timeout: int) -> None:
        """按环境变量按需加载外部 MCP 服务，不内置任何个人临时端点。"""
        deepwiki_url = source_env.get(ENV_DEEPWIKI_MCP_URL, "").strip() or None
        fetch_url = source_env.get(ENV_FETCH_MCP_URL, "").strip() or None
        self.mcp_services = {
            "deepwiki": MCPServiceConfig(
                name="DeepWiki MCP",
                url=deepwiki_url,
                timeout=mcp_timeout,
                enabled=bool(deepwiki_url),
            ),
            "fetch": MCPServiceConfig(
                name="Fetch MCP",
                url=fetch_url,
                timeout=mcp_timeout,
                enabled=bool(fetch_url),
            ),
        }

    def create_llm_client(
        self,
        *,
        provider: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> LLMClient:
        """基于当前环境与可选单次 BYOK 覆盖创建 LLMClient 实例。"""
        return LLMClient(
            provider=provider,
            api_key=api_key,
            model=model,
            base_url=base_url,
            timeout=timeout if timeout is not None else self.ai_model.timeout,
            env=self._active_env(),
        )

    def get_enabled_mcp_services(self) -> List[MCPServiceConfig]:
        """获取已启用的外部 MCP 服务列表。"""
        return [service for service in self.mcp_services.values() if service.enabled]

    def get_mcp_service(self, service_key: str) -> Optional[MCPServiceConfig]:
        """获取指定的外部 MCP 服务配置。"""
        return self.mcp_services.get(service_key)

    def get_configured_providers(self) -> List[str]:
        """返回当前环境中已配置好的在线供应商列表（不含任何密钥）。"""
        return detect_configured_providers(self._active_env())

    def is_production(self) -> bool:
        """判断是否为生产环境。"""
        return self.environment == "production"

    def is_live_ai_enabled(self) -> bool:
        """判断当前默认配置是否支持在线 AI 调用。"""
        return self.ai_model.is_live

    def validate_config(self) -> Dict[str, str]:
        """验证配置合法性与完整性；离线零密钥模式返回空错误字典。"""
        errors: Dict[str, str] = dict(self._parse_errors)

        if not (MIN_PORT <= self.port <= MAX_PORT):
            errors["port"] = f"PORT 必须在 {MIN_PORT}-{MAX_PORT} 之间，当前为 {self.port}"
        if self.ai_model.timeout <= 0:
            errors["api_timeout"] = f"API_TIMEOUT 必须大于 0，当前为 {self.ai_model.timeout}"

        self._validate_ai_model(errors)
        self._validate_mcp_services(errors)
        return errors

    def _validate_ai_model(self, errors: Dict[str, str]) -> None:
        """校验显式指定供应商时的必填凭据与端点地址。"""
        if "ai_provider" in errors:
            return
        if self.ai_model.provider == PROVIDER_OFFLINE:
            return
        spec = PROVIDER_SPECS.get(self.ai_model.provider)
        if spec is None:
            errors["ai_provider"] = f"未知供应商: {self.ai_model.provider}"
            return
        # 显式指定在线供应商但缺少必填密钥或地址时报告配置错误
        if spec.requires_api_key and not self.ai_model.api_key:
            keys_hint = " 或 ".join(spec.env_key_names)
            errors["ai_model"] = f"已选择 {spec.display_name}，但未配置 {keys_hint}"
        if not self.ai_model.api_url or not _is_valid_http_url(self.ai_model.api_url):
            errors["ai_url"] = f"供应商 {spec.display_name} 的端点 URL 无效"

    def _validate_mcp_services(self, errors: Dict[str, str]) -> None:
        """校验按需启用的外部 MCP 服务地址与超时配置。"""
        for key, service in self.mcp_services.items():
            if service.timeout <= 0:
                errors[f"mcp_{key}_timeout"] = f"{service.name} 超时必须大于 0"
            if service.enabled and (not service.url or not _is_valid_http_url(service.url)):
                errors[f"mcp_{key}_url"] = f"{service.name} URL 必须为合法的 http/https 地址"

    def get_config_summary(self) -> Dict[str, Any]:
        """获取可安全记录和展示的配置摘要（严禁包含任何密钥值）。"""
        enabled_services = self.get_enabled_mcp_services()
        parsed_url = urlparse(self.ai_model.api_url) if self.ai_model.api_url else None
        return {
            "environment": self.environment,
            "debug": self.debug,
            "host": self.host,
            "port": self.port,
            "ai_model": {
                "provider": self.ai_model.provider,
                "model": self.ai_model.model_name,
                "endpoint_host": parsed_url.netloc if parsed_url else "",
                "configured": self.ai_model.is_live,
                "is_live": self.ai_model.is_live,
                "source": self.ai_model.source,
                "available_providers": self.get_configured_providers(),
                "supported_providers": list(SUPPORTED_PROVIDERS),
            },
            "mcp_services": {
                "total": len(self.mcp_services),
                "enabled": len(enabled_services),
                "services": [service.name for service in enabled_services],
            },
            "features": dict(self.features),
        }


def load_config(env: Optional[Mapping[str, str]] = None) -> AppConfig:
    """工厂函数：按需构建一份读取实时环境变量的新 AppConfig 实例。"""
    return AppConfig(env=env)


# 向后兼容的模块级全局配置实例
config = AppConfig()

# 保留示例配置常量以兼容既有引用
EXAMPLE_CONFIGURATIONS = {
    "web_applications": {
        "description": "Web Application Development Examples",
        "examples": [
            {
                "idea": "Multi-tenant SaaS billing and webhook gateway with FastAPI, PostgreSQL, and idempotent Stripe retries",
                "reference_url": "",
                "category": "web",
            },
            {
                "idea": "Team knowledge base with RBAC, full-text search, and real-time markdown collaboration",
                "reference_url": "",
                "category": "web",
            },
        ],
    },
    "backend_audits": {
        "description": "Backend Architecture & Gap Audit Examples",
        "examples": [
            {
                "idea": "Audit FastAPI order & auth microservice for unprotected routes, raw JSON bodies, and SQL injection",
                "reference_url": "",
                "category": "audit",
            },
            {
                "idea": "Audit Express + Prisma REST API for missing JWT middleware, CORS wildcards, and unhandled async errors",
                "reference_url": "",
                "category": "audit",
            },
        ],
    },
}
