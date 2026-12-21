"""
VibeDoc 核心数据模型与常量契约

定义代码逆向分析、架构缺口审计、Agent 规格包与 LLM 响应的不可变数据结构，
供分析器、审计器、规格生成器、导出器、CLI、MCP 与 Web 服务共享。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from typing import Any, Iterable, Optional

# 严重级别常量与排序权重
SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_INFO = "info"

SEVERITY_ORDER: dict[str, int] = {
    SEVERITY_CRITICAL: 4,
    SEVERITY_HIGH: 3,
    SEVERITY_MEDIUM: 2,
    SEVERITY_LOW: 1,
    SEVERITY_INFO: 0,
}

VALID_SEVERITIES: tuple[str, ...] = (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    SEVERITY_INFO,
)

# 审计问题分类常量
CATEGORY_AUTH = "auth"
CATEGORY_VALIDATION = "validation"
CATEGORY_ERROR_HANDLING = "error_handling"
CATEGORY_SECURITY = "security"
CATEGORY_RELIABILITY = "reliability"
CATEGORY_ARCHITECTURE = "architecture"

VALID_CATEGORIES: tuple[str, ...] = (
    CATEGORY_AUTH,
    CATEGORY_VALIDATION,
    CATEGORY_ERROR_HANDLING,
    CATEGORY_SECURITY,
    CATEGORY_RELIABILITY,
    CATEGORY_ARCHITECTURE,
)

# 运行模式与发现来源常量
MODE_DETERMINISTIC = "deterministic"
MODE_AI_ENHANCED = "ai_enhanced"
SOURCE_STATIC = "static"
SOURCE_LLM = "llm"

# 数据模型类型常量
MODEL_KIND_ORM = "orm_model"
MODEL_KIND_PYDANTIC = "pydantic_schema"
MODEL_KIND_SQL = "sql_table"
MODEL_KIND_TS_INTERFACE = "ts_interface"
MODEL_KIND_ZOD = "zod_schema"

# 外部依赖类型常量
EXTERNAL_HTTP = "http_client"
EXTERNAL_DB = "db"
EXTERNAL_CACHE = "cache"
EXTERNAL_QUEUE = "queue"
EXTERNAL_LLM = "llm"
EXTERNAL_OTHER = "other"

# 编程语言识别常量
LANG_PYTHON = "python"
LANG_TYPESCRIPT = "typescript"
LANG_JAVASCRIPT = "javascript"
LANG_SQL = "sql"
LANG_UNKNOWN = "unknown"

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": LANG_PYTHON,
    ".ts": LANG_TYPESCRIPT,
    ".tsx": LANG_TYPESCRIPT,
    ".js": LANG_JAVASCRIPT,
    ".jsx": LANG_JAVASCRIPT,
    ".mjs": LANG_JAVASCRIPT,
    ".cjs": LANG_JAVASCRIPT,
    ".sql": LANG_SQL,
    ".prisma": LANG_SQL,
}

# 健康分边界常量
MIN_HEALTH_SCORE = 0
MAX_HEALTH_SCORE = 100
DEFAULT_PROVIDER_NAME = "offline"
DEFAULT_MODEL_NAME = "deterministic"


def detect_language(file_path: str) -> str:
    """根据文件路径后缀推断源码语言。"""
    normalized = file_path.replace("\\", "/")
    suffix = PurePosixPath(normalized).suffix.lower()
    return EXTENSION_LANGUAGE_MAP.get(suffix, LANG_UNKNOWN)


def _freeze_tuple(values: Iterable[Any]) -> tuple[Any, ...]:
    """将任意可迭代对象规整为不可变 tuple，兼容列表入参。"""
    if isinstance(values, tuple):
        return values
    return tuple(values)


def _to_json_compatible(value: Any) -> Any:
    """递归将 tuple 转为 list，确保序列化结果可直接用于 JSON 响应。"""
    if isinstance(value, tuple):
        return [_to_json_compatible(item) for item in value]
    if isinstance(value, list):
        return [_to_json_compatible(item) for item in value]
    if isinstance(value, dict):
        return {k: _to_json_compatible(v) for k, v in value.items()}
    return value


def serialize_dataclass(instance: Any) -> dict[str, Any]:
    """将 dataclass 实例转为纯 JSON 兼容字典。"""
    return _to_json_compatible(asdict(instance))


@dataclass(frozen=True)
class SourceFile:
    """待分析的单个源码文件。"""

    path: str
    content: str
    language: str = LANG_UNKNOWN
    size_bytes: int = 0

    def __post_init__(self) -> None:
        # 自动补全语言类型与字节数，减轻调用方样板代码
        if self.language == LANG_UNKNOWN and self.path:
            object.__setattr__(self, "language", detect_language(self.path))
        if self.size_bytes == 0 and self.content:
            byte_len = len(self.content.encode("utf-8"))
            object.__setattr__(self, "size_bytes", byte_len)

    @property
    def line_count(self) -> int:
        """返回文件行数。"""
        if not self.content:
            return 0
        return self.content.count("\n") + 1

    def to_dict(self, include_content: bool = False) -> dict[str, Any]:
        """导出源码元信息，默认省略大段正文以免膨胀 API 响应。"""
        data: dict[str, Any] = {
            "path": self.path,
            "language": self.language,
            "size_bytes": self.size_bytes,
            "line_count": self.line_count,
        }
        if include_content:
            data["content"] = self.content
        return data


@dataclass(frozen=True)
class RouteInfo:
    """后端接口路由结构化信息。"""

    method: str
    path: str
    handler_name: str
    file_path: str
    line: int
    framework: str = LANG_UNKNOWN
    auth_guards: tuple[str, ...] = field(default_factory=tuple)
    validators: tuple[str, ...] = field(default_factory=tuple)
    db_ops: tuple[str, ...] = field(default_factory=tuple)
    external_calls: tuple[str, ...] = field(default_factory=tuple)
    has_error_handling: bool = False
    summary: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", self.method.upper())
        object.__setattr__(self, "auth_guards", _freeze_tuple(self.auth_guards))
        object.__setattr__(self, "validators", _freeze_tuple(self.validators))
        object.__setattr__(self, "db_ops", _freeze_tuple(self.db_ops))
        object.__setattr__(self, "external_calls", _freeze_tuple(self.external_calls))

    @property
    def endpoint_label(self) -> str:
        """返回标准接口标签，例如 POST /api/orders。"""
        return f"{self.method} {self.path}"

    @property
    def is_protected(self) -> bool:
        """判断路由是否检测到鉴权守卫。"""
        return bool(self.auth_guards)

    def to_dict(self) -> dict[str, Any]:
        """导出路由字典，包含派生字段。"""
        data = serialize_dataclass(self)
        data["endpoint_label"] = self.endpoint_label
        data["is_protected"] = self.is_protected
        return data


@dataclass(frozen=True)
class DataModelInfo:
    """数据表、ORM 模型或校验 Schema 元信息。"""

    name: str
    file_path: str
    line: int
    kind: str = MODEL_KIND_ORM
    fields: tuple[str, ...] = field(default_factory=tuple)
    relationships: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "fields", _freeze_tuple(self.fields))
        object.__setattr__(self, "relationships", _freeze_tuple(self.relationships))

    def to_dict(self) -> dict[str, Any]:
        """导出数据模型字典。"""
        return serialize_dataclass(self)


@dataclass(frozen=True)
class AuthMechanism:
    """识别到的认证或鉴权机制。"""

    kind: str
    name: str
    file_path: str
    line: int
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        """导出认证机制字典。"""
        return serialize_dataclass(self)


@dataclass(frozen=True)
class ExternalIntegration:
    """外部服务、数据库、缓存或 HTTP 出站调用信息。"""

    service: str
    kind: str = EXTERNAL_HTTP
    file_path: str = ""
    line: int = 0
    has_timeout: bool = False
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        """导出外部集成字典。"""
        return serialize_dataclass(self)


@dataclass(frozen=True)
class AuditFinding:
    """单条架构或安全缺口审计发现。"""

    rule_id: str
    severity: str
    category: str
    title: str
    file_path: str
    line: int
    endpoint: Optional[str] = None
    evidence: str = ""
    fix_hint: str = ""
    source: str = SOURCE_STATIC

    def __post_init__(self) -> None:
        normalized_severity = self.severity.lower()
        # 未知级别回退为 info，避免排序或阈值比较报错
        if normalized_severity not in SEVERITY_ORDER:
            normalized_severity = SEVERITY_INFO
        object.__setattr__(self, "severity", normalized_severity)

    @property
    def severity_rank(self) -> int:
        """返回严重级别数值权重，便于排序与门禁判断。"""
        return SEVERITY_ORDER.get(self.severity, 0)

    def to_dict(self) -> dict[str, Any]:
        """导出审计发现字典。"""
        return serialize_dataclass(self)


@dataclass(frozen=True)
class ArchitectureReport:
    """模式 2 完整输出：后端架构地图与缺口审计报告。"""

    project_name: str
    detected_frameworks: tuple[str, ...] = field(default_factory=tuple)
    files_scanned: int = 0
    routes: tuple[RouteInfo, ...] = field(default_factory=tuple)
    models: tuple[DataModelInfo, ...] = field(default_factory=tuple)
    auth_mechanisms: tuple[AuthMechanism, ...] = field(default_factory=tuple)
    externals: tuple[ExternalIntegration, ...] = field(default_factory=tuple)
    findings: tuple[AuditFinding, ...] = field(default_factory=tuple)
    mermaid_architecture: str = ""
    mermaid_request_flow: str = ""
    summary_markdown: str = ""
    remediation_prompt: str = ""
    mode: str = MODE_DETERMINISTIC
    provider_used: str = DEFAULT_PROVIDER_NAME
    score: int = MAX_HEALTH_SCORE

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "detected_frameworks", _freeze_tuple(self.detected_frameworks)
        )
        object.__setattr__(self, "routes", _freeze_tuple(self.routes))
        object.__setattr__(self, "models", _freeze_tuple(self.models))
        object.__setattr__(
            self, "auth_mechanisms", _freeze_tuple(self.auth_mechanisms)
        )
        object.__setattr__(self, "externals", _freeze_tuple(self.externals))
        object.__setattr__(self, "findings", _freeze_tuple(self.findings))
        clamped = max(MIN_HEALTH_SCORE, min(MAX_HEALTH_SCORE, int(self.score)))
        object.__setattr__(self, "score", clamped)

    @property
    def severity_counts(self) -> dict[str, int]:
        """统计各严重级别问题数量。"""
        counts = {level: 0 for level in VALID_SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def has_findings_at_or_above(self, threshold: str) -> bool:
        """判断是否存在达到或高于指定阈值的审计问题，供 CLI CI 门禁使用。"""
        min_rank = SEVERITY_ORDER.get(threshold.lower(), SEVERITY_ORDER[SEVERITY_HIGH])
        return any(finding.severity_rank >= min_rank for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """导出完整架构审计报告字典。"""
        data = serialize_dataclass(self)
        data["severity_counts"] = self.severity_counts
        return data


@dataclass(frozen=True)
class SliceCard:
    """垂直切片任务卡，供现代 AI 编程 Agent 分步执行与自测。"""

    id: str
    title: str
    goal: str
    files_to_touch: tuple[str, ...] = field(default_factory=tuple)
    acceptance_criteria: tuple[str, ...] = field(default_factory=tuple)
    verification_cmd: str = ""
    agent_prompt: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "files_to_touch", _freeze_tuple(self.files_to_touch))
        object.__setattr__(
            self, "acceptance_criteria", _freeze_tuple(self.acceptance_criteria)
        )

    def to_dict(self) -> dict[str, Any]:
        """导出垂直切片任务卡字典。"""
        return serialize_dataclass(self)


@dataclass(frozen=True)
class SpecPack:
    """模式 1 完整输出：面向 AI 编程 Agent 的规格包。"""

    project_name: str
    idea: str
    stack: str = "auto"
    language: str = "en"
    spec_md: str = ""
    agents_md: str = ""
    tasks_md: str = ""
    architecture_mermaid: str = ""
    sequence_mermaid: str = ""
    slices: tuple[SliceCard, ...] = field(default_factory=tuple)
    mode: str = MODE_DETERMINISTIC
    provider_used: str = DEFAULT_PROVIDER_NAME
    legacy_plan_md: str = ""
    reference_summary: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "slices", _freeze_tuple(self.slices))

    def to_dict(self) -> dict[str, Any]:
        """导出 Agent 规格包字典。"""
        return serialize_dataclass(self)


@dataclass(frozen=True)
class LLMResult:
    """统一的 LLM 调用结果契约。"""

    content: str
    provider: str = DEFAULT_PROVIDER_NAME
    model: str = DEFAULT_MODEL_NAME
    is_live: bool = False
    latency_ms: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        """导出 LLM 调用结果字典。"""
        return serialize_dataclass(self)
