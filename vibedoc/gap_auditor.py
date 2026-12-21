"""
VibeDoc 后端缺口审计与架构图生成引擎

执行 7 条确定性规则（AUTH-001、VAL-001、ERR-001、SEC-001、SEC-002、SEC-003、REL-001），
生成语法安全的 Mermaid v11 架构图/时序图、0-100 健康分、Agent 修复提示词，
并在用户显式开启且存在可用模型时追加带标签的 AI 语义复核。
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from vibedoc.code_analyzer import (
    analyze_sources,
    load_sources_from_path,
    parse_pasted_sources,
)
from vibedoc.models import (
    ArchitectureReport,
    AuditFinding,
    AuthMechanism,
    CATEGORY_ARCHITECTURE,
    CATEGORY_AUTH,
    CATEGORY_ERROR_HANDLING,
    CATEGORY_RELIABILITY,
    CATEGORY_SECURITY,
    CATEGORY_VALIDATION,
    DataModelInfo,
    EXTERNAL_DB,
    EXTERNAL_HTTP,
    ExternalIntegration,
    LANG_JAVASCRIPT,
    LANG_PYTHON,
    LANG_TYPESCRIPT,
    MAX_HEALTH_SCORE,
    MIN_HEALTH_SCORE,
    MODE_AI_ENHANCED,
    MODE_DETERMINISTIC,
    RouteInfo,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_ORDER,
    SOURCE_LLM,
    SOURCE_STATIC,
    SourceFile,
    VALID_CATEGORIES,
    VALID_SEVERITIES,
)
from vibedoc.security import REDACTED_PLACEHOLDER, redact_secrets

# 7 条确定性规则 ID 常量
RULE_AUTH_UNPROTECTED = "AUTH-001"
RULE_VAL_RAW_BODY = "VAL-001"
RULE_ERR_HANDLING = "ERR-001"
RULE_SEC_HARDCODED_SECRET = "SEC-001"
RULE_SEC_SQL_INJECTION = "SEC-002"
RULE_SEC_CORS_OR_DEBUG = "SEC-003"
RULE_REL_MISSING_TIMEOUT = "REL-001"
RULE_AI_SEMANTIC = "AI-REVIEW"

# 健康分扣分权重
SEVERITY_PENALTY: dict[str, int] = {
    SEVERITY_CRITICAL: 20,
    SEVERITY_HIGH: 12,
    SEVERITY_MEDIUM: 6,
    SEVERITY_LOW: 2,
}

MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
PUBLIC_ROUTE_SEGMENTS: frozenset[str] = frozenset(
    {
        "health",
        "healthz",
        "ready",
        "readyz",
        "ping",
        "metrics",
        "login",
        "signin",
        "sign-in",
        "logout",
        "register",
        "signup",
        "sign-up",
        "token",
        "oauth",
        "callback",
        "webhook",
        "webhooks",
    }
)

# 静态规则检测正则与关键词常量
SECRET_VAR_KEYWORDS: tuple[str, ...] = (
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "jwt_secret",
    "access_token",
    "auth_token",
    "db_password",
    "password",
)
PLACEHOLDER_SECRET_VALUES: frozenset[str] = frozenset(
    {
        "",
        "changeme",
        "your_key_here",
        "placeholder",
        "example",
        "test",
        "none",
        "null",
    }
)
MIN_SECRET_LITERAL_LEN = 8
MAX_EVIDENCE_LEN = 140
MAX_MERMAID_LABEL_LEN = 56
MAX_MERMAID_NODES = 16
MAX_AI_FINDINGS = 4
MAX_AI_ROUTES_DIGEST = 25
MAX_AI_MODELS_DIGEST = 20
MAX_AI_STATIC_DIGEST = 20

RAW_BODY_PY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\brequest\.json\s*\("),
    re.compile(r"\brequest\.get_json\s*\("),
    re.compile(r"\brequest\.form\b"),
    re.compile(r"\brequest\.body\s*\("),
)
RAW_BODY_JS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\breq\.body\b"),
    re.compile(r"\brequest\.json\s*\("),
    re.compile(r"\breq\.json\s*\("),
)
JS_HARDCODED_SECRET_PATTERN = re.compile(
    r"""(?i)\b(?:const|let|var)\s+(\w*(?:secret|api_?key|jwt_?secret|private_?key|password|token)\w*)\s*=\s*(['"`])([^'"`\n]{8,})\2"""
)
INLINE_SECRET_LITERAL_PATTERN = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{14,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)
JS_SQL_INTERP_PATTERN = re.compile(
    r"\.(?:query|execute|\$queryRawUnsafe)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|['\"][^'\"]*['\"]\s*\+)"
)
JS_WILDCARD_CORS_PATTERN = re.compile(
    r"cors\s*\(\s*\{[^}]*origin\s*:\s*['\"]\*['\"][^}]*credentials\s*:\s*true",
    re.IGNORECASE | re.DOTALL,
)
JS_EMPTY_CATCH_PATTERN = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
SQL_KEYWORDS_PATTERN = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|FROM|WHERE)\b", re.IGNORECASE
)

AI_REVIEW_SYSTEM_PROMPT = (
    "You are a senior backend security and architecture reviewer. "
    "Given a structured summary of an analyzed backend and already-detected static findings, "
    "return ONLY a JSON array (max 4 items) of ADDITIONAL high-value architectural or "
    "business-logic risks (e.g., IDOR, missing rate limiting, privilege escalation, "
    "transaction/idempotency gaps) NOT duplicated by the static findings. "
    "Each item must be a JSON object with keys: "
    "severity (critical|high|medium|low), category (auth|validation|error_handling|security|reliability|architecture), "
    "title, file_path, line (integer), endpoint (string or null), evidence, fix_hint."
)


def _is_public_exempt_route(route_path: str) -> bool:
    """判断路由路径是否属于健康检查、登录注册或 Webhook 豁免路径。"""
    segments = [seg.lower() for seg in route_path.strip("/").split("/") if seg]
    return any(seg in PUBLIC_ROUTE_SEGMENTS for seg in segments)


def _get_source_line(
    source: SourceFile, line_no: int, secret_literal: str = ""
) -> str:
    """安全提取源码指定行文本并强制脱敏，确保绝不回显硬编码密钥原文。"""
    lines = source.content.splitlines()
    if not (1 <= line_no <= len(lines)):
        return ""
    raw_line = lines[line_no - 1].strip()
    if secret_literal:
        raw_line = raw_line.replace(secret_literal, REDACTED_PLACEHOLDER)
    return redact_secrets(raw_line)[:MAX_EVIDENCE_LEN]


def _extract_handler_snippet(
    source: SourceFile, start_line: int, max_lines: int = 35
) -> str:
    """提取路由处理函数起始行后的代码切片，供规则二次核验。"""
    lines = source.content.splitlines()
    begin = max(0, start_line - 1)
    return "\n".join(lines[begin : begin + max_lines])


# ==========================
# 7 条确定性缺口审计规则
# ==========================


def _check_route_auth_gap(route: RouteInfo) -> Optional[AuditFinding]:
    """规则 AUTH-001：检查状态变更接口是否缺少鉴权守卫。"""
    if route.method not in MUTATING_METHODS:
        return None
    if route.is_protected or _is_public_exempt_route(route.path):
        return None
    severity = SEVERITY_CRITICAL if route.method == "DELETE" else SEVERITY_HIGH
    hint = (
        "Add Depends(get_current_user) to the route or APIRouter dependencies."
        if route.framework == "fastapi"
        else "Attach authentication middleware (e.g. requireAuth / JWT guard) before this handler."
    )
    return AuditFinding(
        rule_id=RULE_AUTH_UNPROTECTED,
        severity=severity,
        category=CATEGORY_AUTH,
        title=f"Unprotected state-changing endpoint: {route.endpoint_label}",
        file_path=route.file_path,
        line=route.line,
        endpoint=route.endpoint_label,
        evidence=f"{route.endpoint_label} ({route.handler_name}) has no detected auth guard",
        fix_hint=hint,
        source=SOURCE_STATIC,
    )


def _check_route_validation_gap(
    route: RouteInfo, src: Optional[SourceFile]
) -> Optional[AuditFinding]:
    """规则 VAL-001：检查写接口是否直接读取裸请求体而缺少 Schema 校验。"""
    if route.method not in MUTATING_METHODS or route.validators or src is None:
        return None
    snippet = _extract_handler_snippet(src, route.line)
    patterns = (
        RAW_BODY_PY_PATTERNS
        if src.language == LANG_PYTHON
        else RAW_BODY_JS_PATTERNS
    )
    if not any(pat.search(snippet) for pat in patterns):
        return None
    return AuditFinding(
        rule_id=RULE_VAL_RAW_BODY,
        severity=SEVERITY_HIGH,
        category=CATEGORY_VALIDATION,
        title=f"Unvalidated raw request body in {route.endpoint_label}",
        file_path=route.file_path,
        line=route.line,
        endpoint=route.endpoint_label,
        evidence=f"Raw body access detected in {route.handler_name} without Pydantic/Zod/Joi schema",
        fix_hint="Validate request payload with a typed Pydantic BaseModel or Zod schema before persistence.",
        source=SOURCE_STATIC,
    )


def _check_route_error_gap(route: RouteInfo) -> Optional[AuditFinding]:
    """规则 ERR-001（路由级）：检查包含 DB/外部 I/O 的接口是否缺少异常保护。"""
    if not (route.db_ops or route.external_calls) or route.has_error_handling:
        return None
    return AuditFinding(
        rule_id=RULE_ERR_HANDLING,
        severity=SEVERITY_MEDIUM,
        category=CATEGORY_ERROR_HANDLING,
        title=f"Missing error handling around I/O in {route.endpoint_label}",
        file_path=route.file_path,
        line=route.line,
        endpoint=route.endpoint_label,
        evidence=f"Handler {route.handler_name} performs DB/HTTP I/O without try/except or try/catch",
        fix_hint="Wrap DB and external HTTP calls in structured try/except (or try/catch) returning mapped 4xx/5xx responses.",
        source=SOURCE_STATIC,
    )


def _audit_auth_and_error_rules(
    routes: Sequence[RouteInfo],
    source_map: dict[str, SourceFile],
) -> list[AuditFinding]:
    """执行路由级 AUTH-001、VAL-001 与 ERR-001 检查。"""
    findings: list[AuditFinding] = []
    for route in routes:
        auth_hit = _check_route_auth_gap(route)
        if auth_hit is not None:
            findings.append(auth_hit)
        val_hit = _check_route_validation_gap(route, source_map.get(route.file_path))
        if val_hit is not None:
            findings.append(val_hit)
        err_hit = _check_route_error_gap(route)
        if err_hit is not None:
            findings.append(err_hit)
    return findings


def _is_dynamic_sql_arg(arg: ast.AST) -> bool:
    """判断 SQL 执行函数的首个参数是否存在字符串拼接或 f-string 注入风险。"""
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
        return arg.func.attr == "format"
    return False


def _inspect_python_ast_node(node: ast.AST, source: SourceFile) -> list[AuditFinding]:
    """分发单个 Python AST 节点到对应的安全与异常处理规则。"""
    if isinstance(node, ast.Assign):
        return _check_python_secret_and_debug(node, source)
    if isinstance(node, ast.Call):
        return _check_python_call_security(node, source)
    if isinstance(node, ast.ExceptHandler):
        return _check_python_except_handler(node, source)
    return []


def _audit_python_ast_rules(source: SourceFile) -> list[AuditFinding]:
    """基于 Python AST 检测 SEC-001/SEC-002/SEC-003 与裸 except（ERR-001）。"""
    try:
        tree = ast.parse(source.content)
    except SyntaxError:
        return []

    findings: list[AuditFinding] = []
    for node in ast.walk(tree):
        findings.extend(_inspect_python_ast_node(node, source))
    return findings


def _check_secret_target_assign(
    target_id: str, value_node: ast.AST, line_no: int, source: SourceFile
) -> Optional[AuditFinding]:
    """检查单个变量赋值是否属于硬编码密钥或 DEBUG=True。"""
    name_lower = target_id.lower()
    if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
        val = value_node.value.strip()
        is_secret_var = any(kw in name_lower for kw in SECRET_VAR_KEYWORDS)
        is_real_secret = (
            is_secret_var
            and len(val) >= MIN_SECRET_LITERAL_LEN
            and val.lower() not in PLACEHOLDER_SECRET_VALUES
        )
        if is_real_secret:
            return AuditFinding(
                rule_id=RULE_SEC_HARDCODED_SECRET,
                severity=SEVERITY_CRITICAL,
                category=CATEGORY_SECURITY,
                title=f"Hardcoded secret assigned to '{target_id}'",
                file_path=source.path,
                line=line_no,
                evidence=_get_source_line(source, line_no, secret_literal=val),
                fix_hint=f"Load '{target_id}' from environment variables (e.g. os.getenv) or a secret manager.",
                source=SOURCE_STATIC,
            )

    if name_lower == "debug" and isinstance(value_node, ast.Constant) and value_node.value is True:
        return AuditFinding(
            rule_id=RULE_SEC_CORS_OR_DEBUG,
            severity=SEVERITY_HIGH,
            category=CATEGORY_SECURITY,
            title="Debug mode hardcoded to True",
            file_path=source.path,
            line=line_no,
            evidence=_get_source_line(source, line_no),
            fix_hint="Default DEBUG to False and gate it via environment configuration.",
            source=SOURCE_STATIC,
        )
    return None


def _check_python_secret_and_debug(
    node: ast.Assign, source: SourceFile
) -> list[AuditFinding]:
    """检查 Python 赋值语句中的硬编码密钥与 DEBUG=True 标记。"""
    found: list[AuditFinding] = []
    for target in node.targets:
        if not isinstance(target, ast.Name):
            continue
        hit = _check_secret_target_assign(target.id, node.value, node.lineno, source)
        if hit is not None:
            found.append(hit)
    return found


def _check_cors_middleware_call(
    node: ast.Call, source: SourceFile
) -> Optional[AuditFinding]:
    """检查 FastAPI CORSMiddleware 是否配置了通配符 allow_origins=['*']。"""
    if not node.args:
        return None
    first_arg = ast.unparse(node.args[0]) if hasattr(ast, "unparse") else ""
    if "CORSMiddleware" not in first_arg:
        return None
    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
    origins_src = ast.unparse(kw_map["allow_origins"]) if "allow_origins" in kw_map else ""
    if '"*"' not in origins_src and "'*'" not in origins_src:
        return None
    creds_node = kw_map.get("allow_credentials")
    allow_creds = isinstance(creds_node, ast.Constant) and creds_node.value is True
    title = (
        "Wildcard CORS with allow_credentials=True"
        if allow_creds
        else "Overly permissive wildcard CORS allow_origins=['*']"
    )
    return AuditFinding(
        rule_id=RULE_SEC_CORS_OR_DEBUG,
        severity=SEVERITY_HIGH,
        category=CATEGORY_SECURITY,
        title=title,
        file_path=source.path,
        line=node.lineno,
        evidence=_get_source_line(source, node.lineno),
        fix_hint="Restrict allow_origins to explicit trusted frontend domains loaded from config.",
        source=SOURCE_STATIC,
    )


def _check_python_call_security(
    node: ast.Call, source: SourceFile
) -> list[AuditFinding]:
    """检查 Python 函数调用中的 SQL 拼接注入、通配符 CORS 与 debug=True。"""
    found: list[AuditFinding] = []
    func_attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    func_name = node.func.id if isinstance(node.func, ast.Name) else func_attr

    # SEC-002: SQL 动态插值
    if func_attr in ("execute", "executemany", "raw") and node.args:
        if _is_dynamic_sql_arg(node.args[0]):
            found.append(
                AuditFinding(
                    rule_id=RULE_SEC_SQL_INJECTION,
                    severity=SEVERITY_CRITICAL,
                    category=CATEGORY_SECURITY,
                    title="Potential SQL injection via dynamic string interpolation",
                    file_path=source.path,
                    line=node.lineno,
                    evidence=_get_source_line(source, node.lineno),
                    fix_hint="Use parameterized queries (e.g. text('... WHERE id = :id'), {'id': value}) instead of string interpolation.",
                    source=SOURCE_STATIC,
                )
            )

    # SEC-003: FastAPI CORSMiddleware 通配符
    if func_name == "add_middleware":
        cors_hit = _check_cors_middleware_call(node, source)
        if cors_hit is not None:
            found.append(cors_hit)

    # SEC-003: app.run(debug=True)
    if func_attr == "run":
        has_debug = any(
            kw.arg == "debug"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        )
        if has_debug:
            found.append(
                AuditFinding(
                    rule_id=RULE_SEC_CORS_OR_DEBUG,
                    severity=SEVERITY_HIGH,
                    category=CATEGORY_SECURITY,
                    title="Application server launched with debug=True",
                    file_path=source.path,
                    line=node.lineno,
                    evidence=_get_source_line(source, node.lineno),
                    fix_hint="Disable debug mode in production and read DEBUG from environment variables.",
                    source=SOURCE_STATIC,
                )
            )

    return found


def _check_python_except_handler(
    node: ast.ExceptHandler, source: SourceFile
) -> list[AuditFinding]:
    """检查 Python 裸 except 或静默吞异常（except Exception: pass）。"""
    only_pass = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
    if node.type is None or only_pass:
        label = (
            "Bare except clause swallows all signals"
            if node.type is None
            else "Silent except block (pass)"
        )
        return [
            AuditFinding(
                rule_id=RULE_ERR_HANDLING,
                severity=SEVERITY_MEDIUM,
                category=CATEGORY_ERROR_HANDLING,
                title=label,
                file_path=source.path,
                line=node.lineno,
                evidence=_get_source_line(source, node.lineno),
                fix_hint="Catch specific exception classes and log or return structured error responses.",
                source=SOURCE_STATIC,
            )
        ]
    return []


def _audit_js_ts_rules(source: SourceFile) -> list[AuditFinding]:
    """检测 JS/TS 文件中的硬编码密钥、SQL 插值、通配符 CORS 与空 catch。"""
    findings: list[AuditFinding] = []
    content = source.content

    for match in JS_HARDCODED_SECRET_PATTERN.finditer(content):
        raw_secret = match.group(3)
        if raw_secret.lower() in PLACEHOLDER_SECRET_VALUES:
            continue
        line_no = content.count("\n", 0, match.start()) + 1
        findings.append(
            AuditFinding(
                rule_id=RULE_SEC_HARDCODED_SECRET,
                severity=SEVERITY_CRITICAL,
                category=CATEGORY_SECURITY,
                title=f"Hardcoded secret assigned to '{match.group(1)}'",
                file_path=source.path,
                line=line_no,
                evidence=_get_source_line(source, line_no, secret_literal=raw_secret),
                fix_hint=f"Read '{match.group(1)}' from process.env and fail fast when unset.",
                source=SOURCE_STATIC,
            )
        )

    for match in JS_SQL_INTERP_PATTERN.finditer(content):
        if not SQL_KEYWORDS_PATTERN.search(match.group(0)):
            continue
        line_no = content.count("\n", 0, match.start()) + 1
        findings.append(
            AuditFinding(
                rule_id=RULE_SEC_SQL_INJECTION,
                severity=SEVERITY_CRITICAL,
                category=CATEGORY_SECURITY,
                title="Potential SQL injection via template/string interpolation",
                file_path=source.path,
                line=line_no,
                evidence=_get_source_line(source, line_no),
                fix_hint="Use parameterized placeholders ($1, ?) or Prisma safe query builders.",
                source=SOURCE_STATIC,
            )
        )

    for match in JS_WILDCARD_CORS_PATTERN.finditer(content):
        line_no = content.count("\n", 0, match.start()) + 1
        findings.append(
            AuditFinding(
                rule_id=RULE_SEC_CORS_OR_DEBUG,
                severity=SEVERITY_HIGH,
                category=CATEGORY_SECURITY,
                title="Wildcard CORS origin '*' enabled with credentials",
                file_path=source.path,
                line=line_no,
                evidence=_get_source_line(source, line_no),
                fix_hint="Specify explicit trusted origins in cors({ origin: [...] }) instead of '*'.",
                source=SOURCE_STATIC,
            )
        )

    for match in JS_EMPTY_CATCH_PATTERN.finditer(content):
        line_no = content.count("\n", 0, match.start()) + 1
        findings.append(
            AuditFinding(
                rule_id=RULE_ERR_HANDLING,
                severity=SEVERITY_MEDIUM,
                category=CATEGORY_ERROR_HANDLING,
                title="Empty catch block silently drops runtime error",
                file_path=source.path,
                line=line_no,
                evidence=_get_source_line(source, line_no),
                fix_hint="Log the error with context and propagate or return a structured error response.",
                source=SOURCE_STATIC,
            )
        )

    return findings


def _audit_inline_token_literals(
    source: SourceFile, existing_secret_lines: set[tuple[str, int]]
) -> list[AuditFinding]:
    """兜底扫描任意源码行中直接出现的云厂商密钥字面量。"""
    findings: list[AuditFinding] = []
    for line_no, raw_line in enumerate(source.content.splitlines(), start=1):
        if (source.path, line_no) in existing_secret_lines:
            continue
        match = INLINE_SECRET_LITERAL_PATTERN.search(raw_line)
        if match is not None:
            findings.append(
                AuditFinding(
                    rule_id=RULE_SEC_HARDCODED_SECRET,
                    severity=SEVERITY_CRITICAL,
                    category=CATEGORY_SECURITY,
                    title="Hardcoded API key or credential token literal detected",
                    file_path=source.path,
                    line=line_no,
                    evidence=_get_source_line(
                        source, line_no, secret_literal=match.group(0)
                    ),
                    fix_hint="Remove the literal token, rotate the exposed credential, and load via environment variables.",
                    source=SOURCE_STATIC,
                )
            )
    return findings


def _audit_reliability_rules(
    externals: Sequence[ExternalIntegration],
) -> list[AuditFinding]:
    """执行 REL-001：检测缺少显式超时设置的出站 HTTP 调用。"""
    findings: list[AuditFinding] = []
    for ext in externals:
        if ext.kind == EXTERNAL_HTTP and not ext.has_timeout:
            evidence = re.sub(r"\s+", " ", redact_secrets(ext.details or ext.service)).strip()
            findings.append(
                AuditFinding(
                    rule_id=RULE_REL_MISSING_TIMEOUT,
                    severity=SEVERITY_MEDIUM,
                    category=CATEGORY_RELIABILITY,
                    title=f"Outbound HTTP call '{ext.service}' missing explicit timeout",
                    file_path=ext.file_path,
                    line=ext.line,
                    evidence=evidence[:MAX_EVIDENCE_LEN],
                    fix_hint="Pass an explicit timeout (e.g. timeout=5.0 in Python or AbortSignal.timeout(5000) in JS/TS).",
                    source=SOURCE_STATIC,
                )
            )
    return findings


def _dedupe_and_sort_findings(findings: Sequence[AuditFinding]) -> list[AuditFinding]:
    """去重并按严重级别降序、文件与行号升序排列审计问题。"""
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[AuditFinding] = []
    for item in findings:
        key = (item.rule_id, item.file_path, item.line, item.title)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return sorted(
        unique,
        key=lambda f: (-f.severity_rank, f.file_path, f.line, f.rule_id),
    )


def _compute_health_score(findings: Sequence[AuditFinding]) -> int:
    """根据静态审计发现计算确定性 0-100 健康分。"""
    penalty = sum(
        SEVERITY_PENALTY.get(f.severity, 0)
        for f in findings
        if f.source == SOURCE_STATIC
    )
    return max(MIN_HEALTH_SCORE, min(MAX_HEALTH_SCORE, MAX_HEALTH_SCORE - penalty))


# ==========================
# 语法安全 Mermaid 图生成器
# ==========================


def _clean_mermaid_label(raw_text: str) -> str:
    """清洗 Mermaid 节点文本，避免斜杠、引号、括号和换行破坏 Mermaid v11 解析。"""
    cleaned = re.sub(r"[\r\n\t]+", " ", raw_text or "")
    cleaned = cleaned.replace('"', "'")
    cleaned = re.sub(r"[<>{}|#;`]", "", cleaned)
    cleaned = cleaned.replace("[", "(").replace("]", ")")
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if len(cleaned) > MAX_MERMAID_LABEL_LEN:
        cleaned = cleaned[: MAX_MERMAID_LABEL_LEN - 3] + "..."
    return cleaned or "Node"


def _append_route_mermaid_nodes(
    lines: list[str],
    routes: Sequence[RouteInfo],
    risky_endpoints: set[str],
) -> tuple[list[tuple[str, RouteInfo]], list[str], list[str]]:
    """向 flowchart 添加路由节点、入边以及安全/风险样式分类。"""
    route_ids: list[tuple[str, RouteInfo]] = []
    risk_ids: list[str] = []
    safe_ids: list[str] = []

    for idx, route in enumerate(routes[:MAX_MERMAID_NODES]):
        node_id = f"R{idx}"
        route_ids.append((node_id, route))
        lines.append(f'    {node_id}["{_clean_mermaid_label(route.endpoint_label)}"]')
        is_unprotected_mut = (
            route.method in MUTATING_METHODS
            and not route.is_protected
            and not _is_public_exempt_route(route.path)
        )
        if route.is_protected:
            lines.append(f"    AUTH_GUARD --> {node_id}")
            safe_ids.append(node_id)
        if is_unprotected_mut:
            lines.append(f"    NO_AUTH --> {node_id}")
            risk_ids.append(node_id)
        if not route.is_protected and not is_unprotected_mut:
            lines.append(f"    CLIENT --> {node_id}")
        if route.endpoint_label in risky_endpoints and node_id not in risk_ids:
            risk_ids.append(node_id)

    return route_ids, risk_ids, safe_ids


def _build_architecture_mermaid(
    project_name: str,
    routes: Sequence[RouteInfo],
    models: Sequence[DataModelInfo],
    auths: Sequence[AuthMechanism],
    externals: Sequence[ExternalIntegration],
    findings: Sequence[AuditFinding],
) -> str:
    """生成语法安全的 Mermaid flowchart LR 后端架构与鉴权风险图。"""
    risky_endpoints = {
        f.endpoint
        for f in findings
        if f.endpoint and f.severity in (SEVERITY_CRITICAL, SEVERITY_HIGH)
    }
    auth_label = ", ".join(a.name for a in auths[:3]) if auths else "Auth Layer"
    lines: list[str] = [
        "flowchart LR",
        f'    CLIENT["Client / Caller ({_clean_mermaid_label(project_name)})"]',
    ]

    has_protected = any(r.is_protected for r in routes)
    has_unprotected_mut = any(
        r.method in MUTATING_METHODS
        and not r.is_protected
        and not _is_public_exempt_route(r.path)
        for r in routes
    )
    if has_protected or auths:
        lines.append(f'    AUTH_GUARD["Auth: {_clean_mermaid_label(auth_label)}"]')
        lines.append("    CLIENT --> AUTH_GUARD")
    if has_unprotected_mut:
        lines.append('    NO_AUTH["GAP: Unprotected Mutating Route"]')
        lines.append('    CLIENT -. "No Auth" .-> NO_AUTH')

    route_ids, risk_node_ids, safe_node_ids = _append_route_mermaid_nodes(
        lines, routes, risky_endpoints
    )

    db_nodes: list[str] = []
    for idx, model in enumerate(models[:MAX_MERMAID_NODES]):
        mid = f"M{idx}"
        lines.append(f'    {mid}[("{_clean_mermaid_label(model.name)}")]')
        db_nodes.append(mid)

    http_exts = [e for e in externals if e.kind == EXTERNAL_HTTP][:MAX_MERMAID_NODES]
    ext_nodes: list[str] = []
    for idx, ext in enumerate(http_exts):
        eid = f"E{idx}"
        suffix = " (No Timeout)" if not ext.has_timeout else ""
        lines.append(f'    {eid}["{_clean_mermaid_label(ext.service + suffix)}"]')
        ext_nodes.append(eid)
        if not ext.has_timeout:
            risk_node_ids.append(eid)

    if not db_nodes and any(e.kind == EXTERNAL_DB for e in externals):
        lines.append('    DB0[("Database")]')
        db_nodes.append("DB0")

    for node_id, route in route_ids:
        if route.db_ops and db_nodes:
            lines.append(f"    {node_id} --> {db_nodes[0]}")
        if route.external_calls and ext_nodes:
            lines.append(f"    {node_id} --> {ext_nodes[0]}")

    lines.append("    classDef risk fill:#fee2e2,stroke:#dc2626,color:#7f1d1d;")
    lines.append("    classDef safe fill:#dcfce7,stroke:#16a34a,color:#14532d;")
    if has_unprotected_mut:
        risk_node_ids.append("NO_AUTH")
    if risk_node_ids:
        lines.append(f"    class {','.join(dict.fromkeys(risk_node_ids))} risk;")
    if safe_node_ids:
        lines.append(f"    class {','.join(dict.fromkeys(safe_node_ids))} safe;")

    return "\n".join(lines)


def _build_request_flow_mermaid(
    routes: Sequence[RouteInfo],
    auths: Sequence[AuthMechanism],
    externals: Sequence[ExternalIntegration],
) -> str:
    """生成语法安全的 Mermaid sequenceDiagram 认证与关键请求链路图。"""
    lines: list[str] = [
        "sequenceDiagram",
        "    participant Client",
        "    participant API",
    ]
    has_auth = bool(auths) or any(r.is_protected for r in routes)
    has_db = any(r.db_ops for r in routes) or any(
        e.kind == EXTERNAL_DB for e in externals
    )
    has_ext = any(r.external_calls for r in routes) or any(
        e.kind == EXTERNAL_HTTP for e in externals
    )

    if has_auth:
        lines.append("    participant Auth")
    if has_db:
        lines.append("    participant DB")
    if has_ext:
        lines.append("    participant External")

    protected = next((r for r in routes if r.is_protected), None)
    unprotected_mut = next(
        (
            r
            for r in routes
            if r.method in MUTATING_METHODS
            and not r.is_protected
            and not _is_public_exempt_route(r.path)
        ),
        None,
    )

    if protected is not None:
        lines.append(
            f"    Client->>API: {_clean_mermaid_label(protected.endpoint_label)}"
        )
        lines.append("    API->>Auth: Verify token / guard")
        lines.append("    Auth-->>API: Principal verified")
        if protected.db_ops and has_db:
            lines.append("    API->>DB: Query / persist records")
            lines.append("    DB-->>API: Rows")
        lines.append("    API-->>Client: 200 OK")

    if unprotected_mut is not None:
        lines.append(
            f"    Client->>API: {_clean_mermaid_label(unprotected_mut.endpoint_label)}"
        )
        lines.append(
            "    Note over Client,API: GAP AUTH-001 Missing auth guard on mutating route"
        )
        if unprotected_mut.db_ops and has_db:
            lines.append("    API->>DB: Direct write without auth")
        if unprotected_mut.external_calls and has_ext:
            lines.append("    API->>External: Outbound HTTP request")
        lines.append("    API-->>Client: Response")

    if protected is None and unprotected_mut is None:
        sample_route = routes[0].endpoint_label if routes else "GET /health"
        lines.append(f"    Client->>API: {_clean_mermaid_label(sample_route)}")
        lines.append("    API-->>Client: 200 OK")

    return "\n".join(lines)


# ==========================
# 摘要、修复提示词与可选 AI 复核
# ==========================


def _build_summary_markdown(
    project_name: str,
    frameworks: Sequence[str],
    files_scanned: int,
    routes: Sequence[RouteInfo],
    models: Sequence[DataModelInfo],
    findings: Sequence[AuditFinding],
    score: int,
    mode: str,
) -> str:
    """生成简洁的架构审计 Markdown 摘要。"""
    fw_text = ", ".join(frameworks) if frameworks else "generic"
    lines = [
        f"# Backend Architecture & Gap Audit: {project_name}",
        "",
        f"- **Mode**: `{mode}`",
        f"- **Health Score**: **{score} / 100**",
        f"- **Detected Stack**: {fw_text}",
        f"- **Inventory**: {files_scanned} files, {len(routes)} routes, {len(models)} models, {len(findings)} findings",
        "",
    ]

    if not findings:
        lines.append("No deterministic architecture or security gaps detected.")
        return "\n".join(lines)

    lines.append("## Findings")
    for item in findings:
        tag = "[AI Review]" if item.source == SOURCE_LLM else "[Static]"
        lines.append(
            f"- **{item.severity.upper()}** `{item.rule_id}` {tag} "
            f"`{item.file_path}:{item.line}`: {item.title} "
            f"Fix: {item.fix_hint}"
        )
    return "\n".join(lines)


def _build_remediation_prompt(
    project_name: str, findings: Sequence[AuditFinding]
) -> str:
    """生成可直接粘贴给 Claude Code / Cursor / Codex 的按严重度分组修复提示词。"""
    if not findings:
        return (
            f"No static security or reliability gaps were found in `{project_name}`. "
            "Maintain existing auth guards, schema validation, parameterized queries, "
            "and outbound HTTP timeouts as new endpoints are added."
        )

    lines = [
        f"You are hardening the `{project_name}` backend.",
        "Fix every cited gap below without breaking existing valid routes or API contracts:",
        "",
    ]
    for level in (SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW):
        bucket = [f for f in findings if f.severity == level]
        if not bucket:
            continue
        lines.append(f"### {level.upper()} Priority")
        for idx, item in enumerate(bucket, start=1):
            endpoint_note = f" ({item.endpoint})" if item.endpoint else ""
            lines.append(
                f"{idx}. [{item.rule_id}] `{item.file_path}:{item.line}`{endpoint_note}: "
                f"{item.title}. Evidence: `{item.evidence}`. Required fix: {item.fix_hint}"
            )
        lines.append("")

    lines.extend(
        [
            "### Verification Gate",
            "1. Add or update unit/API tests proving unauthorized calls return 401/403 and invalid payloads return 400/422.",
            "2. Re-run `python -m vibedoc audit . --fail-on high` and verify zero CRITICAL or HIGH findings remain.",
        ]
    )
    return "\n".join(lines)


def _coerce_ai_finding(item: Any) -> Optional[AuditFinding]:
    """将单条 LLM 返回对象转换为受约束的 AuditFinding。"""
    if not isinstance(item, dict) or not item.get("title"):
        return None
    severity = str(item.get("severity", SEVERITY_MEDIUM)).lower()
    if severity not in VALID_SEVERITIES:
        severity = SEVERITY_MEDIUM
    category = str(item.get("category", CATEGORY_ARCHITECTURE)).lower()
    if category not in VALID_CATEGORIES:
        category = CATEGORY_ARCHITECTURE
    try:
        line_no = max(1, int(item.get("line", 1)))
    except (TypeError, ValueError):
        line_no = 1
    return AuditFinding(
        rule_id=RULE_AI_SEMANTIC,
        severity=severity,
        category=category,
        title=str(item["title"])[:MAX_EVIDENCE_LEN],
        file_path=str(item.get("file_path", "backend")),
        line=line_no,
        endpoint=str(item["endpoint"]) if item.get("endpoint") else None,
        evidence=redact_secrets(str(item.get("evidence", "")))[:180],
        fix_hint=str(item.get("fix_hint", ""))[:240],
        source=SOURCE_LLM,
    )


def _parse_ai_findings_payload(raw_content: str) -> list[AuditFinding]:
    """安全解析 LLM 返回的 JSON 语义复核条目，丢弃畸形字段而不抛异常。"""
    cleaned = raw_content.strip()
    match = re.search(r"\[.*\]", cleaned, re.DOTALL)
    if not match:
        return []
    try:
        parsed = json.loads(match.group(0))
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []

    results: list[AuditFinding] = []
    for item in parsed[:MAX_AI_FINDINGS]:
        coerced = _coerce_ai_finding(item)
        if coerced is not None:
            results.append(coerced)
    return results


def _run_optional_ai_review(
    project_name: str,
    frameworks: Sequence[str],
    routes: Sequence[RouteInfo],
    models: Sequence[DataModelInfo],
    static_findings: Sequence[AuditFinding],
    llm_client: Any,
) -> tuple[list[AuditFinding], Optional[str]]:
    """在 llm_client 可用时执行可选语义复核，任何网络或解析异常均安全降级。"""
    if llm_client is None or not callable(getattr(llm_client, "is_live", None)):
        return [], None
    if not llm_client.is_live():
        return [], None

    digest = {
        "project": project_name,
        "frameworks": list(frameworks),
        "routes": [
            {
                "endpoint": r.endpoint_label,
                "file": f"{r.file_path}:{r.line}",
                "protected": r.is_protected,
                "validators": list(r.validators),
                "db_ops": list(r.db_ops)[:4],
                "externals": list(r.external_calls)[:4],
            }
            for r in routes[:MAX_AI_ROUTES_DIGEST]
        ],
        "models": [m.name for m in models[:MAX_AI_MODELS_DIGEST]],
        "already_reported": [
            {"rule": f.rule_id, "file": f"{f.file_path}:{f.line}", "title": f.title}
            for f in static_findings[:MAX_AI_STATIC_DIGEST]
        ],
    }
    user_prompt = json.dumps(digest, ensure_ascii=False)

    try:
        response = llm_client.complete(
            AI_REVIEW_SYSTEM_PROMPT, user_prompt, json_mode=True
        )
    except Exception:
        return [], None

    content = getattr(response, "content", "") or ""
    ok = getattr(response, "ok", bool(content))
    if not ok or not content:
        return [], None

    provider = getattr(response, "provider", "ai")
    model = getattr(response, "model", "unknown")
    ai_findings = _parse_ai_findings_payload(content)
    return ai_findings, f"{provider}/{model}"


# ==========================
# 对外公开审计入口
# ==========================


def _audit_source_level_rules(sources: Sequence[SourceFile]) -> list[AuditFinding]:
    """对全部源码执行文件级安全规则与兜底密钥字面量扫描。"""
    findings: list[AuditFinding] = []
    for src in sources:
        if src.language == LANG_PYTHON:
            findings.extend(_audit_python_ast_rules(src))
        if src.language in (LANG_TYPESCRIPT, LANG_JAVASCRIPT):
            findings.extend(_audit_js_ts_rules(src))

    existing_secret_lines = {
        (f.file_path, f.line)
        for f in findings
        if f.rule_id == RULE_SEC_HARDCODED_SECRET
    }
    for src in sources:
        findings.extend(_audit_inline_token_literals(src, existing_secret_lines))
    return findings


def audit_sources(
    sources: Sequence[SourceFile],
    project_name: str = "backend",
    llm_client: Any = None,
    enable_ai: bool = False,
) -> ArchitectureReport:
    """对源码集合执行静态架构映射与 7 规则缺口审计，可选叠加 AI 语义复核。"""
    frameworks, routes, models, auths, externals = analyze_sources(
        sources, project_name=project_name
    )
    source_map = {src.path: src for src in sources}

    raw_findings: list[AuditFinding] = []
    raw_findings.extend(_audit_auth_and_error_rules(routes, source_map))
    raw_findings.extend(_audit_reliability_rules(externals))
    raw_findings.extend(_audit_source_level_rules(sources))

    static_findings = _dedupe_and_sort_findings(raw_findings)
    mode = MODE_DETERMINISTIC
    provider_used = "offline"
    all_findings = list(static_findings)

    if enable_ai:
        ai_findings, live_label = _run_optional_ai_review(
            project_name, frameworks, routes, models, static_findings, llm_client
        )
        if live_label is not None:
            mode = MODE_AI_ENHANCED
            provider_used = live_label
            all_findings = _dedupe_and_sort_findings(all_findings + ai_findings)

    score = _compute_health_score(all_findings)
    arch_mermaid = _build_architecture_mermaid(
        project_name, routes, models, auths, externals, all_findings
    )
    flow_mermaid = _build_request_flow_mermaid(routes, auths, externals)
    summary_md = _build_summary_markdown(
        project_name,
        frameworks,
        len(sources),
        routes,
        models,
        all_findings,
        score,
        mode,
    )
    remediation = _build_remediation_prompt(project_name, all_findings)

    return ArchitectureReport(
        project_name=project_name,
        detected_frameworks=frameworks,
        files_scanned=len(sources),
        routes=routes,
        models=models,
        auth_mechanisms=auths,
        externals=externals,
        findings=all_findings,
        mermaid_architecture=arch_mermaid,
        mermaid_request_flow=flow_mermaid,
        summary_markdown=summary_md,
        remediation_prompt=remediation,
        mode=mode,
        provider_used=provider_used,
        score=score,
    )


def audit_pasted_code(
    raw_code: str,
    project_name: str = "backend",
    llm_client: Any = None,
    enable_ai: bool = False,
) -> ArchitectureReport:
    """直接审计用户粘贴的单文件或多文件后端源码。"""
    sources = parse_pasted_sources(raw_code)
    return audit_sources(
        sources,
        project_name=project_name,
        llm_client=llm_client,
        enable_ai=enable_ai,
    )


def audit_path(
    path: Union[str, Path],
    project_name: Optional[str] = None,
    llm_client: Any = None,
    enable_ai: bool = False,
) -> ArchitectureReport:
    """审计本地单文件、代码目录或 .zip 压缩包。"""
    resolved = Path(path).expanduser().resolve()
    effective_name = project_name or resolved.stem or "backend"
    sources = load_sources_from_path(resolved)
    return audit_sources(
        sources,
        project_name=effective_name,
        llm_client=llm_client,
        enable_ai=enable_ai,
    )


__all__ = [
    "RULE_AUTH_UNPROTECTED",
    "RULE_VAL_RAW_BODY",
    "RULE_ERR_HANDLING",
    "RULE_SEC_HARDCODED_SECRET",
    "RULE_SEC_SQL_INJECTION",
    "RULE_SEC_CORS_OR_DEBUG",
    "RULE_REL_MISSING_TIMEOUT",
    "RULE_AI_SEMANTIC",
    "SEVERITY_ORDER",
    "audit_sources",
    "audit_pasted_code",
    "audit_path",
]
