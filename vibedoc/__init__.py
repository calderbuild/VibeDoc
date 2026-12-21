"""
VibeDoc v2.0 核心包

双向 AI 架构工作台：将产品想法编译为面向 AI 编程 Agent 的规格包，
同时将后端源码逆向映射为架构图与确定性安全/健壮性缺口报告。
"""

from vibedoc.models import (
    CATEGORY_ARCHITECTURE,
    CATEGORY_AUTH,
    CATEGORY_ERROR_HANDLING,
    CATEGORY_RELIABILITY,
    CATEGORY_SECURITY,
    CATEGORY_VALIDATION,
    MODE_AI_ENHANCED,
    MODE_DETERMINISTIC,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_ORDER,
    SOURCE_LLM,
    SOURCE_STATIC,
    ArchitectureReport,
    AuditFinding,
    AuthMechanism,
    DataModelInfo,
    ExternalIntegration,
    LLMResult,
    RouteInfo,
    SliceCard,
    SourceFile,
    SpecPack,
    detect_language,
    serialize_dataclass,
)
from vibedoc.security import (
    SecurityError,
    escape_html,
    extract_safe_zip,
    is_safe_link,
    redact_secrets,
    safe_fetch_text,
    sanitize_safe_url,
    validate_public_url,
)

__version__ = "2.0.0"
__author__ = "Calder (Lin Luo)"
__license__ = "MIT"
__email__ = "johnrobertdestiny@gmail.com"
__repository__ = "https://github.com/calderbuild/VibeDoc"

__all__ = [
    "__version__",
    "__author__",
    "__license__",
    "__email__",
    "__repository__",
    "CATEGORY_ARCHITECTURE",
    "CATEGORY_AUTH",
    "CATEGORY_ERROR_HANDLING",
    "CATEGORY_RELIABILITY",
    "CATEGORY_SECURITY",
    "CATEGORY_VALIDATION",
    "MODE_AI_ENHANCED",
    "MODE_DETERMINISTIC",
    "SEVERITY_CRITICAL",
    "SEVERITY_HIGH",
    "SEVERITY_INFO",
    "SEVERITY_LOW",
    "SEVERITY_MEDIUM",
    "SEVERITY_ORDER",
    "SOURCE_LLM",
    "SOURCE_STATIC",
    "ArchitectureReport",
    "AuditFinding",
    "AuthMechanism",
    "DataModelInfo",
    "ExternalIntegration",
    "LLMResult",
    "RouteInfo",
    "SliceCard",
    "SourceFile",
    "SpecPack",
    "detect_language",
    "serialize_dataclass",
    "SecurityError",
    "escape_html",
    "extract_safe_zip",
    "is_safe_link",
    "redact_secrets",
    "safe_fetch_text",
    "sanitize_safe_url",
    "validate_public_url",
]
