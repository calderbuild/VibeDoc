"""
VibeDoc 后端源码静态分析引擎

基于 Python 标准库 ast 与纯 Python JS/TS 结构化提取器，
零 API Key、零外部运行时依赖地识别路由、鉴权守卫、数据校验、数据模型、
数据库操作与外部 HTTP 集成。
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Iterable, Optional, Sequence, Union

from vibedoc.models import (
    AuthMechanism,
    DataModelInfo,
    EXTERNAL_CACHE,
    EXTERNAL_DB,
    EXTERNAL_HTTP,
    ExternalIntegration,
    LANG_JAVASCRIPT,
    LANG_PYTHON,
    LANG_SQL,
    LANG_TYPESCRIPT,
    MODEL_KIND_ORM,
    MODEL_KIND_PYDANTIC,
    MODEL_KIND_SQL,
    MODEL_KIND_TS_INTERFACE,
    MODEL_KIND_ZOD,
    RouteInfo,
    SourceFile,
    detect_language,
)
from vibedoc.security import (
    DEFAULT_ZIP_MAX_FILES,
    DEFAULT_ZIP_MAX_SINGLE_FILE_BYTES,
    DEFAULT_ZIP_MAX_TOTAL_BYTES,
    IGNORED_PATH_SEGMENTS,
    SUPPORTED_SOURCE_EXTENSIONS,
    extract_safe_zip,
)

# 源码切分与语言识别常量
DEFAULT_PASTE_FILENAME = "app.py"
DEFAULT_JS_FILENAME = "app.js"
DEFAULT_TS_FILENAME = "app.ts"
FILE_MARKER_PATTERN = re.compile(
    r"^\s*(?:#|//|--)\s*file\s*:\s*(.+?)\s*$", re.IGNORECASE
)

JS_HINT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bimport\s+.*\s+from\s+['\"]"),
    re.compile(r"\bconst\s+\w+\s*=\s*require\("),
    re.compile(
        r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"
    ),
    re.compile(r"\b(?:app|router|fastify)\.(?:get|post|put|patch|delete|use)\s*\("),
    re.compile(r"=>\s*\{"),
)
TS_HINT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\binterface\s+\w+\s*\{"),
    re.compile(r"\b(?:req|res)\s*:\s*(?:Request|Response|NextRequest)\b"),
    re.compile(r"\bz\.object\s*\("),
    re.compile(r":\s*(?:string|number|boolean|Promise<)"),
)
PY_HINT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\(", re.MULTILINE),
    re.compile(r"^\s*from\s+[\w.]+\s+import\s+", re.MULTILINE),
    re.compile(r"^\s*@(?:app|router|bp)\.", re.MULTILINE),
)

# 框架与路由识别常量
FRAMEWORK_FASTAPI = "fastapi"
FRAMEWORK_FLASK = "flask"
FRAMEWORK_DJANGO = "django"
FRAMEWORK_EXPRESS = "express"
FRAMEWORK_FASTIFY = "fastify"
FRAMEWORK_HONO = "hono"
FRAMEWORK_NEXTJS = "nextjs"

HTTP_ROUTE_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "patch", "delete", "options", "head"}
)
AUTH_KEYWORDS: tuple[str, ...] = (
    "auth",
    "current_user",
    "verify_token",
    "require_auth",
    "authenticate",
    "login_required",
    "jwt",
    "oauth",
    "permission",
    "role",
    "admin",
    "session_user",
    "api_key",
    "guard",
    "passport",
)
DB_DEPENDENCY_KEYWORDS: tuple[str, ...] = (
    "get_db",
    "db_session",
    "get_session",
    "database",
)
PYDANTIC_BASE_NAMES: frozenset[str] = frozenset({"BaseModel", "SQLModel"})
ORM_BASE_NAMES: frozenset[str] = frozenset(
    {"Base", "Model", "DeclarativeBase", "Document"}
)
SCHEMA_NAME_SUFFIXES: tuple[str, ...] = (
    "Request",
    "Schema",
    "Payload",
    "Input",
    "Body",
    "Create",
    "Update",
    "DTO",
    "Params",
)
RAW_TYPE_NAMES: frozenset[str] = frozenset(
    {
        "dict",
        "Dict",
        "Any",
        "Request",
        "object",
        "list",
        "List",
        "str",
        "int",
        "float",
        "bool",
    }
)
PYTHON_DB_CALL_NAMES: frozenset[str] = frozenset(
    {
        "query",
        "execute",
        "executemany",
        "scalars",
        "scalar",
        "add",
        "commit",
        "delete",
        "filter",
        "fetchall",
        "fetchone",
    }
)
PYTHON_HTTP_MODULES: frozenset[str] = frozenset({"requests", "httpx", "aiohttp"})
PYTHON_HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "patch", "delete", "request", "head"}
)
PYTHON_AUTH_DECORATOR_HINTS: tuple[str, ...] = (
    "login_required",
    "jwt_required",
    "auth_required",
    "requires_auth",
    "permission_required",
    "require_auth",
    "authenticated",
)
PYTHON_AUTH_CONSTRUCTORS: frozenset[str] = frozenset(
    {
        "OAuth2PasswordBearer",
        "HTTPBearer",
        "APIKeyHeader",
        "APIKeyQuery",
        "APIKeyCookie",
        "LoginManager",
        "JWTManager",
    }
)
MAX_DETAILS_SNIPPET_LEN = 100

# JS/TS 正则提取常量
JS_HTTP_CLIENT_RECEIVERS: frozenset[str] = frozenset(
    {
        "axios",
        "http",
        "https",
        "got",
        "ky",
        "superagent",
        "client",
        "apiclient",
        "httpclient",
        "request",
        "fetch",
    }
)
JS_ROUTE_PATTERN = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete)\s*\(\s*(['\"`])([^'\"`]+)\3\s*,",
    re.IGNORECASE,
)
JS_USE_MIDDLEWARE_PATTERN = re.compile(r"\b([A-Za-z_$][\w$]*)\.use\s*\(")
NEXTJS_HANDLER_PATTERN = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\("
)
JS_ZOD_SCHEMA_PATTERN = re.compile(
    r"\b(?:const|let|export\s+const)\s+(\w+)\s*=\s*z\.object\s*\(\s*\{"
)
JS_INTERFACE_PATTERN = re.compile(r"\b(?:export\s+)?interface\s+(\w+)\s*\{")
JS_MONGOOSE_MODEL_PATTERN = re.compile(
    r"\bmongoose\.model\s*\(\s*['\"](\w+)['\"]"
)
JS_AUTH_FN_PATTERN = re.compile(
    r"\b(?:export\s+)?(?:async\s+)?function\s+(\w*(?:Auth|Token|Jwt|Session|Guard)\w*)\s*\(",
    re.IGNORECASE,
)
JS_HTTP_CALL_PATTERN = re.compile(
    r"\b(fetch|axios\.(?:get|post|put|patch|delete|request))\s*\("
)
JS_DB_OP_PATTERN = re.compile(
    r"\b(prisma\.\w+\.\w+|db\.query|pool\.query|knex\.\w+|mongoose\.\w+|\w+\.(?:findMany|findUnique|findOne|create|update|delete))\s*\("
)
JS_VALIDATOR_PATTERN = re.compile(
    r"(\w+\.(?:safeParse|parse)|Joi\.\w+|validationResult\s*\(|validateBody|validateRequest)"
)
JS_TIMEOUT_HINTS: tuple[str, ...] = (
    "AbortSignal.timeout",
    "signal:",
    "timeout:",
    "AbortController",
)
JS_MIDDLEWARE_VALIDATOR_HINTS: tuple[str, ...] = (
    "validate",
    "zod",
    "joi",
    "schema",
    "yup",
    "body(",
)

PRISMA_MODEL_PATTERN = re.compile(r"^\s*model\s+(\w+)\s*\{", re.MULTILINE)
SQL_CREATE_TABLE_PATTERN = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?(\w+)[`\"']?",
    re.IGNORECASE,
)

AnalysisTuple = tuple[
    set[str],
    list[RouteInfo],
    list[DataModelInfo],
    list[AuthMechanism],
    list[ExternalIntegration],
]


def _infer_snippet_filename(raw_text: str, default_filename: str) -> str:
    """在未提供 # file: 标记时，自动区分 Python / TypeScript / JavaScript。"""
    if default_filename != DEFAULT_PASTE_FILENAME:
        return default_filename
    js_score = sum(1 for pat in JS_HINT_PATTERNS if pat.search(raw_text))
    py_score = sum(1 for pat in PY_HINT_PATTERNS if pat.search(raw_text))
    if js_score <= py_score:
        return default_filename
    ts_score = sum(1 for pat in TS_HINT_PATTERNS if pat.search(raw_text))
    return DEFAULT_TS_FILENAME if ts_score > 0 else DEFAULT_JS_FILENAME


def _finalize_pasted_file(path: str, lines: list[str]) -> Optional[SourceFile]:
    """将收集到的单文件文本块构造为 SourceFile。"""
    content = "\n".join(lines).strip("\n")
    if not content.strip():
        return None
    normalized_path = path.strip().lstrip("./").replace("\\", "/")
    return SourceFile(
        path=normalized_path or DEFAULT_PASTE_FILENAME,
        content=content,
        language=detect_language(normalized_path),
    )


def parse_pasted_sources(
    raw_text: str, default_filename: str = DEFAULT_PASTE_FILENAME
) -> list[SourceFile]:
    """解析用户粘贴的单文件或多文件（# file: / // file:）代码片段。"""
    if not raw_text or not raw_text.strip():
        return []

    lines = raw_text.replace("\r\n", "\n").split("\n")
    has_marker = any(FILE_MARKER_PATTERN.match(line) for line in lines)
    if not has_marker:
        filename = _infer_snippet_filename(raw_text, default_filename)
        return [
            SourceFile(
                path=filename,
                content=raw_text.replace("\r\n", "\n"),
                language=detect_language(filename),
            )
        ]

    sources: list[SourceFile] = []
    current_path = default_filename
    buffer: list[str] = []

    for line in lines:
        match = FILE_MARKER_PATTERN.match(line)
        if match:
            built = _finalize_pasted_file(current_path, buffer)
            if built is not None:
                sources.append(built)
            current_path = match.group(1)
            buffer = []
            continue
        buffer.append(line)

    tail = _finalize_pasted_file(current_path, buffer)
    if tail is not None:
        sources.append(tail)
    return sources


def _read_single_local_file(file_path: Path, rel_path: str) -> Optional[SourceFile]:
    """按单文件体积上限读取本地源码文件。"""
    if file_path.is_symlink() or not file_path.is_file():
        return None
    size = file_path.stat().st_size
    if size > DEFAULT_ZIP_MAX_SINGLE_FILE_BYTES:
        return None
    content = file_path.read_text(encoding="utf-8", errors="replace")
    return SourceFile(
        path=rel_path.replace("\\", "/"),
        content=content,
        language=detect_language(rel_path),
        size_bytes=size,
    )


def load_sources_from_path(
    target_path: Union[str, Path],
    max_files: int = DEFAULT_ZIP_MAX_FILES,
    max_total_bytes: int = DEFAULT_ZIP_MAX_TOTAL_BYTES,
) -> list[SourceFile]:
    """从本地单文件、目录树或 .zip 压缩包安全加载后端源码文件。"""
    path = Path(target_path).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Target path not found: {target_path}")

    if path.is_file() and path.suffix.lower() == ".zip":
        return extract_safe_zip(
            path, max_files=max_files, max_total_bytes=max_total_bytes
        )

    if path.is_file():
        single = _read_single_local_file(path, path.name)
        return [single] if single is not None else []

    sources: list[SourceFile] = []
    total_bytes = 0

    for root, dirs, files in os.walk(path):
        # 就地剪枝忽略目录，避免遍历 .git 与 node_modules
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_PATH_SEGMENTS)
        for filename in sorted(files):
            if len(sources) >= max_files or total_bytes >= max_total_bytes:
                return sources
            full_path = Path(root) / filename
            if full_path.suffix.lower() not in SUPPORTED_SOURCE_EXTENSIONS:
                continue
            rel = str(full_path.relative_to(path))
            sf = _read_single_local_file(full_path, rel)
            if sf is None or total_bytes + sf.size_bytes > max_total_bytes:
                continue
            sources.append(sf)
            total_bytes += sf.size_bytes

    return sources


# ==========================
# Python AST 分析辅助函数
# ==========================


def _get_dotted_name(node: ast.AST) -> str:
    """将 AST Name/Attribute 节点转为点分名称，例如 app.post 或 requests.get。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _get_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _get_dotted_name(node.func)
    return ""


def _get_str_constant(node: Optional[ast.AST]) -> Optional[str]:
    """提取 AST 字符串常量值。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_auth_identifier(name: str) -> bool:
    """判断函数、依赖或中间件名称是否表示鉴权守卫（兼容 snake_case 与 camelCase，排除 DB 依赖）。"""
    compact = name.lower().replace("_", "")
    if any(db_kw.replace("_", "") in compact for db_kw in DB_DEPENDENCY_KEYWORDS):
        return False
    return any(kw.replace("_", "") in compact for kw in AUTH_KEYWORDS)


def _extract_depends_names(node: ast.AST) -> list[str]:
    """从表达式中提取 Depends(...) 或 Security(...) 包装的依赖名。"""
    names: list[str] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func_name = _get_dotted_name(child.func).split(".")[-1]
        if func_name in ("Depends", "Security") and child.args:
            dep_name = _get_dotted_name(child.args[0])
            if dep_name:
                names.append(dep_name)
    return names


def _join_route_paths(prefix: str, route_path: str) -> str:
    """规范拼接路由器前缀与接口路径，避免双斜杠。"""
    if not prefix:
        return route_path or "/"
    clean_prefix = "/" + prefix.strip("/")
    clean_path = route_path.strip("/")
    if not clean_path:
        return clean_prefix
    return f"{clean_prefix}/{clean_path}"


def _extract_pydantic_classes_in_file(src: SourceFile) -> set[str]:
    """提取单个 Python 文件中的 Pydantic/SQLModel 校验类名称。"""
    try:
        tree = ast.parse(src.content)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        bases = {_get_dotted_name(b).split(".")[-1] for b in node.bases}
        if bases & PYDANTIC_BASE_NAMES:
            names.add(node.name)
    return names


def _collect_python_schema_names(sources: Sequence[SourceFile]) -> set[str]:
    """预扫描全部 Python 文件收集 Pydantic/SQLModel 校验类名称，支持跨文件识别。"""
    schema_names: set[str] = set()
    for src in sources:
        if src.language == LANG_PYTHON:
            schema_names.update(_extract_pydantic_classes_in_file(src))
    return schema_names


def _extract_import_roots(node: ast.AST) -> list[str]:
    """提取单条 import 节点的根包名列表。"""
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0].lower() for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        return [node.module.split(".")[0].lower()]
    return []


def _detect_python_frameworks(tree: ast.Module) -> set[str]:
    """从 Python import 语句检测 Web 框架类型。"""
    frameworks: set[str] = set()
    for node in ast.walk(tree):
        names = _extract_import_roots(node)
        if not names:
            continue
        if FRAMEWORK_FASTAPI in names:
            frameworks.add(FRAMEWORK_FASTAPI)
        if FRAMEWORK_FLASK in names:
            frameworks.add(FRAMEWORK_FLASK)
        if FRAMEWORK_DJANGO in names or "rest_framework" in names:
            frameworks.add(FRAMEWORK_DJANGO)
    return frameworks


def _parse_router_call(call: ast.Call) -> Optional[tuple[str, list[str]]]:
    """解析 FastAPI/APIRouter/Blueprint 初始化调用，提取 prefix 与全局鉴权 dependencies。"""
    callee = _get_dotted_name(call.func).split(".")[-1]
    if callee not in ("FastAPI", "APIRouter", "Blueprint"):
        return None
    prefix = ""
    auth_deps: list[str] = []
    for kw in call.keywords:
        if kw.arg in ("prefix", "url_prefix"):
            prefix = _get_str_constant(kw.value) or ""
        if kw.arg == "dependencies":
            auth_deps.extend(
                d for d in _extract_depends_names(kw.value) if _is_auth_identifier(d)
            )
    return prefix, auth_deps


def _parse_include_router_call(
    call: ast.Call,
) -> Optional[tuple[str, str, str, list[str]]]:
    """解析 app.include_router(router, prefix=..., dependencies=[...]) 调用。"""
    dotted = _get_dotted_name(call.func)
    if "." not in dotted:
        return None
    owner, attr = dotted.rsplit(".", 1)
    if attr != "include_router" or not call.args:
        return None
    child_name = _get_dotted_name(call.args[0]).split(".")[-1]
    if not child_name:
        return None
    inc_prefix = ""
    inc_auth: list[str] = []
    for kw in call.keywords:
        if kw.arg == "prefix":
            inc_prefix = _get_str_constant(kw.value) or ""
        if kw.arg == "dependencies":
            inc_auth.extend(
                d for d in _extract_depends_names(kw.value) if _is_auth_identifier(d)
            )
    return owner, child_name, inc_prefix, inc_auth


def _merge_include_router_bindings(
    tree: ast.Module, routers: dict[str, tuple[str, list[str]]]
) -> None:
    """将 app.include_router 的前缀、应用级与挂载级鉴权依赖合并到目标子路由。"""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        parsed = _parse_include_router_call(node)
        if parsed is None:
            continue
        owner, child_name, inc_prefix, inc_auth = parsed
        owner_prefix, owner_auth = routers.get(owner, ("", []))
        child_prefix, child_auth = routers.get(child_name, ("", []))
        combined_prefix = _join_route_paths(
            _join_route_paths(owner_prefix, inc_prefix), child_prefix
        ).rstrip("/")
        merged_auth = list(dict.fromkeys(owner_auth + inc_auth + child_auth))
        routers[child_name] = (combined_prefix, merged_auth)


def _extract_python_routers(tree: ast.Module) -> dict[str, tuple[str, list[str]]]:
    """提取 FastAPI/APIRouter/Blueprint 前缀与全局/路由级默认鉴权依赖。"""
    routers: dict[str, tuple[str, list[str]]] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        parsed = _parse_router_call(node.value)
        if parsed is None:
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                routers[target.id] = parsed
    _merge_include_router_bindings(tree, routers)
    return routers


def _collect_cross_file_router_auth(
    sources: Sequence[SourceFile],
) -> dict[str, list[str]]:
    """跨文件收集 app.include_router(sub_router, dependencies=[...]) 绑定的鉴权依赖。"""
    mounted_auth: dict[str, list[str]] = {}
    for src in sources:
        if src.language != LANG_PYTHON:
            continue
        try:
            tree = ast.parse(src.content)
        except SyntaxError:
            continue
        file_routers = _extract_python_routers(tree)
        for router_name, (_, auth_deps) in file_routers.items():
            if not auth_deps:
                continue
            existing = mounted_auth.get(router_name, [])
            mounted_auth[router_name] = list(dict.fromkeys(existing + auth_deps))
    return mounted_auth


def _extract_stmt_field_names(stmt: ast.stmt) -> list[str]:
    """从类体单条语句中提取公开字段名。"""
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return [stmt.target.id]
    if not isinstance(stmt, ast.Assign):
        return []
    return [
        t.id
        for t in stmt.targets
        if isinstance(t, ast.Name) and not t.id.startswith("_")
    ]


def _extract_class_fields(class_node: ast.ClassDef) -> list[str]:
    """提取 ORM 或 Pydantic 类的字段名列表。"""
    fields: list[str] = []
    for stmt in class_node.body:
        fields.extend(_extract_stmt_field_names(stmt))
    return fields


def _classify_class_model(
    node: ast.ClassDef, file_path: str
) -> Optional[DataModelInfo]:
    """识别单个类定义是否为 Pydantic Schema 或 ORM 模型。"""
    bases = {_get_dotted_name(b).split(".")[-1] for b in node.bases}
    if bases & PYDANTIC_BASE_NAMES:
        return DataModelInfo(
            name=node.name,
            file_path=file_path,
            line=node.lineno,
            kind=MODEL_KIND_PYDANTIC,
            fields=_extract_class_fields(node),
        )
    if bases & ORM_BASE_NAMES:
        return DataModelInfo(
            name=node.name,
            file_path=file_path,
            line=node.lineno,
            kind=MODEL_KIND_ORM,
            fields=_extract_class_fields(node),
        )
    return None


def _classify_auth_node(node: ast.stmt, file_path: str) -> Optional[AuthMechanism]:
    """识别顶层鉴权函数或框架安全方案构造器。"""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if _is_auth_identifier(node.name):
            return AuthMechanism(
                kind="dependency",
                name=node.name,
                file_path=file_path,
                line=node.lineno,
                details="Auth guard function",
            )
    if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
        callee = _get_dotted_name(node.value.func).split(".")[-1]
        if callee in PYTHON_AUTH_CONSTRUCTORS:
            return AuthMechanism(
                kind="scheme",
                name=callee,
                file_path=file_path,
                line=node.lineno,
                details="Framework security scheme",
            )
    return None


def _extract_python_models_and_auth(
    tree: ast.Module, file_path: str
) -> tuple[list[DataModelInfo], list[AuthMechanism]]:
    """提取 Python 文件中的 ORM/Pydantic 模型与认证机制定义。"""
    models: list[DataModelInfo] = []
    auths: list[AuthMechanism] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            model = _classify_class_model(node, file_path)
            if model is not None:
                models.append(model)
            continue
        auth = _classify_auth_node(node, file_path)
        if auth is not None:
            auths.append(auth)
    return models, auths


def _parse_decorator_keywords(
    keywords: Sequence[ast.keyword], default_methods: list[str]
) -> tuple[list[str], list[str]]:
    """从路由装饰器关键字参数提取 HTTP 方法列表与鉴权依赖。"""
    methods = list(default_methods)
    dec_auth: list[str] = []
    for kw in keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
            parsed = [_get_str_constant(el) for el in kw.value.elts]
            methods = [m.upper() for m in parsed if m] or methods
        if kw.arg == "dependencies":
            dec_auth.extend(
                d for d in _extract_depends_names(kw.value) if _is_auth_identifier(d)
            )
    return methods, dec_auth


def _parse_route_decorator(
    dec: ast.AST,
    routers: dict[str, tuple[str, list[str]]],
    frameworks: set[str],
) -> Optional[tuple[list[str], str, str, list[str]]]:
    """解析单个路由装饰器，返回 (methods, full_path, framework, decorator_auth_deps)。"""
    if not isinstance(dec, ast.Call):
        return None
    dotted = _get_dotted_name(dec.func)
    if "." not in dotted:
        return None
    owner, attr = dotted.rsplit(".", 1)
    attr_lower = attr.lower()
    if attr_lower not in HTTP_ROUTE_METHODS and attr_lower != "route":
        return None

    raw_path = _get_str_constant(dec.args[0]) if dec.args else "/"
    default_methods = [attr_lower.upper()] if attr_lower in HTTP_ROUTE_METHODS else ["GET"]
    methods, dec_auth = _parse_decorator_keywords(dec.keywords, default_methods)

    prefix, router_auth = routers.get(owner, ("", []))
    full_path = _join_route_paths(prefix, raw_path or "/")
    is_flask = (
        attr_lower == "route" or FRAMEWORK_FLASK in frameworks
    ) and FRAMEWORK_FASTAPI not in frameworks
    framework = FRAMEWORK_FLASK if is_flask else FRAMEWORK_FASTAPI
    return methods, full_path, framework, router_auth + dec_auth


def _collect_depends_from_defaults(
    defaults: Sequence[ast.AST],
) -> tuple[list[str], list[str]]:
    """从参数默认值中分离鉴权依赖与数据库会话依赖。"""
    auth_guards: list[str] = []
    db_ops: list[str] = []
    for default_node in defaults:
        for dep in _extract_depends_names(default_node):
            if _is_auth_identifier(dep):
                auth_guards.append(dep)
            if any(db_kw in dep.lower() for db_kw in DB_DEPENDENCY_KEYWORDS):
                db_ops.append(dep)
    return auth_guards, db_ops


def _inspect_python_handler_params(
    func: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    known_schemas: set[str],
) -> tuple[list[str], list[str], list[str]]:
    """分析路由函数参数，分离鉴权依赖、Schema 校验器与 DB 依赖。"""
    validators: list[str] = []
    all_args = list(func.args.args) + list(func.args.kwonlyargs)
    for arg in all_args:
        if arg.annotation is None:
            continue
        type_name = _get_dotted_name(arg.annotation).split(".")[-1]
        is_schema_type = type_name in known_schemas or (
            type_name not in RAW_TYPE_NAMES
            and any(type_name.endswith(sfx) for sfx in SCHEMA_NAME_SUFFIXES)
        )
        if is_schema_type:
            validators.append(type_name)

    defaults = list(func.args.defaults) + [
        d for d in func.args.kw_defaults if d is not None
    ]
    auth_guards, db_ops = _collect_depends_from_defaults(defaults)
    return auth_guards, validators, db_ops


def _has_non_silent_handler(try_node: ast.Try) -> bool:
    """检查 try 语句至少包含一个具体异常且非静默 pass 的 except 分支。"""
    for handler in try_node.handlers:
        if handler.type is None:
            continue
        only_pass = len(handler.body) == 1 and isinstance(handler.body[0], ast.Pass)
        if not only_pass:
            return True
    return False


def _has_real_error_handling(
    func: Union[ast.FunctionDef, ast.AsyncFunctionDef],
) -> bool:
    """判断函数体内是否存在有效的 try/except 异常处理。"""
    for stmt in func.body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Try) and _has_non_silent_handler(node):
                return True
    return False


def _classify_handler_call(
    node: ast.Call, file_path: str
) -> tuple[Optional[str], Optional[str], Optional[ExternalIntegration]]:
    """识别函数体内单次调用属于校验器、DB 操作或出站 HTTP 调用。"""
    dotted = _get_dotted_name(node.func)
    if not dotted:
        return None, None, None
    parts = dotted.split(".")
    root_name, method_name = parts[0], parts[-1]

    if method_name in ("model_validate", "parse_obj", "is_valid"):
        return dotted, None, None
    if method_name in PYTHON_DB_CALL_NAMES:
        return None, dotted, None
    if root_name in PYTHON_HTTP_MODULES and method_name in PYTHON_HTTP_METHODS:
        has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
        target_url = _get_str_constant(node.args[0]) if node.args else ""
        details = f"{dotted}({target_url})" if target_url else dotted
        ext = ExternalIntegration(
            service=dotted,
            kind=EXTERNAL_HTTP,
            file_path=file_path,
            line=node.lineno,
            has_timeout=has_timeout,
            details=details,
        )
        return None, None, ext
    return None, None, None


def _inspect_python_handler_body(
    func: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    file_path: str,
) -> tuple[list[str], list[str], list[str], list[ExternalIntegration]]:
    """仅扫描路由函数体（排除装饰器）内的校验、DB 与外部 HTTP 调用。"""
    validators: list[str] = []
    db_ops: list[str] = []
    ext_names: list[str] = []
    externals: list[ExternalIntegration] = []

    body_calls = [
        node
        for stmt in func.body
        for node in ast.walk(stmt)
        if isinstance(node, ast.Call)
    ]
    for call in body_calls:
        val_hit, db_hit, ext_hit = _classify_handler_call(call, file_path)
        if val_hit:
            validators.append(val_hit)
        if db_hit:
            db_ops.append(db_hit)
        if ext_hit is not None:
            ext_names.append(ext_hit.service)
            externals.append(ext_hit)

    return validators, db_ops, ext_names, externals


def _extract_decorator_auth_guards(
    func: Union[ast.FunctionDef, ast.AsyncFunctionDef],
) -> list[str]:
    """提取 Flask/Django 风格的鉴权装饰器名称。"""
    guards: list[str] = []
    for dec in func.decorator_list:
        name = _get_dotted_name(dec)
        if any(hint in name.lower() for hint in PYTHON_AUTH_DECORATOR_HINTS):
            guards.append(name)
    return guards


def _extract_django_urlpatterns(
    tree: ast.Module, file_path: str
) -> list[RouteInfo]:
    """轻量提取 Django urls.py 中 path(...) 注册的路由。"""
    routes: list[RouteInfo] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or len(node.args) < 2:
            continue
        if _get_dotted_name(node.func).split(".")[-1] not in ("path", "re_path"):
            continue
        route_str = _get_str_constant(node.args[0])
        if route_str is None:
            continue
        handler = _get_dotted_name(node.args[1]) or "django_view"
        routes.append(
            RouteInfo(
                method="GET",
                path="/" + route_str.lstrip("/"),
                handler_name=handler,
                file_path=file_path,
                line=node.lineno,
                framework=FRAMEWORK_DJANGO,
            )
        )
    return routes


def _build_routes_for_python_func(
    func: Union[ast.FunctionDef, ast.AsyncFunctionDef],
    file_path: str,
    routers: dict[str, tuple[str, list[str]]],
    frameworks: set[str],
    known_schemas: set[str],
) -> tuple[list[RouteInfo], list[ExternalIntegration]]:
    """为单个 Python 函数提取其全部路由记录与出站外部依赖。"""
    dec_auth = _extract_decorator_auth_guards(func)
    param_auth, param_val, param_db = _inspect_python_handler_params(
        func, known_schemas
    )
    body_val, body_db, body_ext_names, body_externals = _inspect_python_handler_body(
        func, file_path
    )
    has_err = _has_real_error_handling(func)
    routes: list[RouteInfo] = []

    for dec in func.decorator_list:
        parsed = _parse_route_decorator(dec, routers, frameworks)
        if parsed is None:
            continue
        methods, full_path, fw, route_auth = parsed
        all_auth = list(dict.fromkeys(route_auth + dec_auth + param_auth))
        all_val = list(dict.fromkeys(param_val + body_val))
        all_db = list(dict.fromkeys(param_db + body_db))
        for method in methods:
            routes.append(
                RouteInfo(
                    method=method,
                    path=full_path,
                    handler_name=func.name,
                    file_path=file_path,
                    line=func.lineno,
                    framework=fw,
                    auth_guards=all_auth,
                    validators=all_val,
                    db_ops=all_db,
                    external_calls=list(dict.fromkeys(body_ext_names)),
                    has_error_handling=has_err,
                )
            )
    return routes, body_externals


def _apply_mounted_router_auth(
    routers: dict[str, tuple[str, list[str]]],
    mounted_router_auth: dict[str, list[str]],
) -> None:
    """将其他文件中 include_router 传入的鉴权依赖补充到本文件同名子路由。"""
    for router_name, (prefix, auth_deps) in list(routers.items()):
        extra = mounted_router_auth.get(router_name, [])
        if extra:
            routers[router_name] = (prefix, list(dict.fromkeys(auth_deps + extra)))


def _analyze_python_file(
    source: SourceFile,
    known_schemas: set[str],
    mounted_router_auth: Optional[dict[str, list[str]]] = None,
) -> AnalysisTuple:
    """使用 Python AST 分析单个 .py 文件的路由、模型、认证与外部依赖。"""
    try:
        tree = ast.parse(source.content)
    except SyntaxError:
        return set(), [], [], [], []

    frameworks = _detect_python_frameworks(tree)
    routers = _extract_python_routers(tree)
    if mounted_router_auth:
        _apply_mounted_router_auth(routers, mounted_router_auth)
    models, auths = _extract_python_models_and_auth(tree, source.path)
    routes: list[RouteInfo] = []
    externals: list[ExternalIntegration] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_routes, fn_exts = _build_routes_for_python_func(
            node, source.path, routers, frameworks, known_schemas
        )
        routes.extend(fn_routes)
        externals.extend(fn_exts)

    if FRAMEWORK_DJANGO in frameworks:
        routes.extend(_extract_django_urlpatterns(tree, source.path))

    # 检测模块级 DB / Redis 客户端集成，补全架构图节点
    content_lower = source.content.lower()
    if any(tok in content_lower for tok in ("sqlalchemy", "sqlite3", "psycopg")):
        externals.append(
            ExternalIntegration(
                service="SQL Database",
                kind=EXTERNAL_DB,
                file_path=source.path,
                line=1,
                has_timeout=True,
            )
        )
    if "redis" in content_lower:
        externals.append(
            ExternalIntegration(
                service="Redis",
                kind=EXTERNAL_CACHE,
                file_path=source.path,
                line=1,
                has_timeout=True,
            )
        )

    return frameworks, routes, models, auths, externals


# ==========================
# JS / TS 与 Schema 提取函数
# ==========================


def _line_number_at(content: str, offset: int) -> int:
    """将字符偏移量转换为 1-based 行号。"""
    return content.count("\n", 0, offset) + 1


def _advance_quote_state(
    content: str, idx: int, in_quote: str
) -> tuple[int, Optional[str]]:
    """在引号字符串内部推进索引，正确跳过转义字符。"""
    ch = content[idx]
    if ch == "\\" and idx + 1 < len(content):
        return idx + 2, in_quote
    if ch == in_quote:
        return idx + 1, None
    return idx + 1, in_quote


def _extract_balanced_block(
    content: str, open_pos: int, open_char: str, close_char: str
) -> str:
    """从指定开括号位置提取配对代码块，跳过引号字符串。"""
    depth = 0
    in_quote: Optional[str] = None
    idx = open_pos
    length = len(content)

    while idx < length:
        if in_quote is not None:
            idx, in_quote = _advance_quote_state(content, idx, in_quote)
            continue
        ch = content[idx]
        if ch in ("'", '"', "`"):
            in_quote = ch
        if ch == open_char:
            depth += 1
        if ch == close_char:
            depth -= 1
            if depth == 0:
                return content[open_pos : idx + 1]
        idx += 1
    return content[open_pos:]


def _infer_nextjs_route_path(file_path: str) -> str:
    """根据 Next.js App Router 文件路径推断 API URL 路径。"""
    normalized = file_path.replace("\\", "/")
    match = re.search(r"(?:^|/)app(/.+)/route\.[jt]sx?$", normalized)
    if match:
        return match.group(1)
    return "/api/route"


def _detect_js_frameworks(content: str, file_path: str) -> set[str]:
    """检测 JS/TS 文件使用的后端框架。"""
    frameworks: set[str] = set()
    if re.search(r"['\"]express['\"]|express\(\)", content):
        frameworks.add(FRAMEWORK_EXPRESS)
    if re.search(r"['\"]fastify['\"]", content):
        frameworks.add(FRAMEWORK_FASTIFY)
    if re.search(r"['\"]hono['\"]", content):
        frameworks.add(FRAMEWORK_HONO)
    if NEXTJS_HANDLER_PATTERN.search(content) or "/route." in file_path.replace("\\", "/"):
        frameworks.add(FRAMEWORK_NEXTJS)
    return frameworks


def _analyze_js_handler_body(
    block: str,
    file_path: str,
    base_offset: int,
    full_content: str,
) -> tuple[list[str], list[str], list[str], bool, list[ExternalIntegration]]:
    """分析单个 JS/TS 路由处理函数体内的校验、DB、外部 HTTP 与错误处理。"""
    validators = list(dict.fromkeys(JS_VALIDATOR_PATTERN.findall(block)))
    db_ops = list(dict.fromkeys(JS_DB_OP_PATTERN.findall(block)))
    ext_names: list[str] = []
    externals: list[ExternalIntegration] = []

    for match in JS_HTTP_CALL_PATTERN.finditer(block):
        call_name = match.group(1)
        paren_pos = match.end() - 1
        call_args = _extract_balanced_block(block, paren_pos, "(", ")")
        has_timeout = any(hint in call_args for hint in JS_TIMEOUT_HINTS)
        line_no = _line_number_at(full_content, base_offset + match.start())
        compact_details = re.sub(r"\s+", " ", f"{call_name}{call_args}").strip()
        ext_names.append(call_name)
        externals.append(
            ExternalIntegration(
                service=call_name,
                kind=EXTERNAL_HTTP,
                file_path=file_path,
                line=line_no,
                has_timeout=has_timeout,
                details=compact_details[:MAX_DETAILS_SNIPPET_LEN],
            )
        )

    # 检测包含非空 catch 块的 try/catch
    has_try = bool(re.search(r"\btry\s*\{", block))
    empty_catch = bool(re.search(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}", block))
    has_err = has_try and not empty_catch
    return validators, db_ops, list(dict.fromkeys(ext_names)), has_err, externals


def _extract_js_middleware_signals(header_args: str) -> tuple[list[str], list[str]]:
    """从 Express/Hono 路由参数头部分离中间件鉴权与校验函数。"""
    auth_guards: list[str] = []
    validators: list[str] = []
    tokens = re.findall(r"[A-Za-z_$][\w$.]*", header_args)
    for token in tokens:
        if _is_auth_identifier(token):
            auth_guards.append(token)
        if any(hint in token.lower() for hint in JS_MIDDLEWARE_VALIDATOR_HINTS):
            validators.append(token)
    return list(dict.fromkeys(auth_guards)), list(dict.fromkeys(validators))


def _collect_js_use_auth_guards(
    content: str,
) -> dict[str, list[tuple[int, str, list[str]]]]:
    """收集 <owner>.use(...) 中注册的全局/路径级鉴权中间件（含挂载子路由传播）。"""
    guards_by_owner: dict[str, list[tuple[int, str, list[str]]]] = {}
    for match in JS_USE_MIDDLEWARE_PATTERN.finditer(content):
        owner = match.group(1)
        if owner.lower() in JS_HTTP_CLIENT_RECEIVERS:
            continue
        open_paren = match.end() - 1
        args_block = _extract_balanced_block(content, open_paren, "(", ")")[1:-1]
        prefix_match = re.match(r"\s*(['\"`])(/[^'\"`]*)\1\s*,", args_block)
        path_prefix = prefix_match.group(2) if prefix_match else ""
        mw_part = args_block[prefix_match.end() :] if prefix_match else args_block
        auth_guards, _ = _extract_js_middleware_signals(mw_part)
        if not auth_guards:
            continue
        entry = (match.start(), path_prefix, auth_guards)
        guards_by_owner.setdefault(owner, []).append(entry)
        # 若形式为 app.use("/api", requireAuth, subRouter)，同步将鉴权挂到子路由名
        tail_tokens = [
            tok.strip()
            for tok in mw_part.split(",")
            if re.fullmatch(r"[A-Za-z_$][\w$]*", tok.strip())
        ]
        if tail_tokens and not _is_auth_identifier(tail_tokens[-1]):
            guards_by_owner.setdefault(tail_tokens[-1], []).append((0, "", auth_guards))
    return guards_by_owner


def _resolve_js_inherited_auth(
    owner: str,
    route_path: str,
    route_offset: int,
    use_guards: dict[str, list[tuple[int, str, list[str]]]],
) -> list[str]:
    """按注册顺序与路径前缀匹配该路由继承的 .use(...) 鉴权中间件。"""
    inherited: list[str] = []
    for use_offset, path_prefix, guards in use_guards.get(owner, []):
        if use_offset > route_offset:
            continue
        if path_prefix and not route_path.startswith(path_prefix):
            continue
        inherited.extend(guards)
    return list(dict.fromkeys(inherited))


def _extract_js_express_routes(
    source: SourceFile, framework: str
) -> tuple[list[RouteInfo], list[ExternalIntegration]]:
    """提取 Express / Fastify / Hono 路由定义，排除出站 HTTP 客户端调用。"""
    routes: list[RouteInfo] = []
    externals: list[ExternalIntegration] = []
    content = source.content
    use_guards = _collect_js_use_auth_guards(content)

    for match in JS_ROUTE_PATTERN.finditer(content):
        receiver = match.group(1)
        method = match.group(2).upper()
        route_path = match.group(4)
        # 排除 axios.post("https://...") 等出站 HTTP 客户端与非路径参数
        if receiver.lower() in JS_HTTP_CLIENT_RECEIVERS or not route_path.startswith("/"):
            continue
        open_paren = content.rfind("(", match.start(), match.end())
        call_block = _extract_balanced_block(content, open_paren, "(", ")")
        # 仅解析路径逗号之后到函数体花括号之前的中间件参数，避免路径字符串本身误触发
        after_path_offset = max(0, match.end() - open_paren)
        header_end = call_block.find("{", after_path_offset)
        middleware_part = (
            call_block[after_path_offset:header_end]
            if header_end != -1
            else call_block[after_path_offset:]
        )
        mw_auth, mw_val = _extract_js_middleware_signals(middleware_part)
        inherited_auth = _resolve_js_inherited_auth(
            receiver, route_path, match.start(), use_guards
        )
        all_auth = list(dict.fromkeys(inherited_auth + mw_auth))
        body_val, db_ops, ext_names, has_err, body_ext = _analyze_js_handler_body(
            call_block, source.path, open_paren, content
        )
        externals.extend(body_ext)
        routes.append(
            RouteInfo(
                method=method,
                path=route_path,
                handler_name=f"{receiver}.{match.group(2)}",
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                framework=framework,
                auth_guards=all_auth,
                validators=list(dict.fromkeys(mw_val + body_val)),
                db_ops=db_ops,
                external_calls=ext_names,
                has_error_handling=has_err,
            )
        )
    return routes, externals


def _extract_nextjs_routes(
    source: SourceFile,
) -> tuple[list[RouteInfo], list[ExternalIntegration]]:
    """提取 Next.js App Router API 路由处理函数。"""
    routes: list[RouteInfo] = []
    externals: list[ExternalIntegration] = []
    content = source.content
    route_path = _infer_nextjs_route_path(source.path)

    for match in NEXTJS_HANDLER_PATTERN.finditer(content):
        method = match.group(1).upper()
        brace_pos = content.find("{", match.end())
        if brace_pos == -1:
            continue
        block = _extract_balanced_block(content, brace_pos, "{", "}")
        auth_hits = [
            tok
            for tok in re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", block)
            if _is_auth_identifier(tok)
        ]
        body_val, db_ops, ext_names, has_err, body_ext = _analyze_js_handler_body(
            block, source.path, brace_pos, content
        )
        externals.extend(body_ext)
        routes.append(
            RouteInfo(
                method=method,
                path=route_path,
                handler_name=method,
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                framework=FRAMEWORK_NEXTJS,
                auth_guards=list(dict.fromkeys(auth_hits)),
                validators=body_val,
                db_ops=db_ops,
                external_calls=ext_names,
                has_error_handling=has_err,
            )
        )
    return routes, externals


def _analyze_js_ts_file(source: SourceFile) -> AnalysisTuple:
    """结构化分析单个 JS/TS 文件。"""
    content = source.content
    frameworks = _detect_js_frameworks(content, source.path)
    primary_fw = (
        FRAMEWORK_HONO
        if FRAMEWORK_HONO in frameworks
        else FRAMEWORK_FASTIFY
        if FRAMEWORK_FASTIFY in frameworks
        else FRAMEWORK_EXPRESS
    )

    models: list[DataModelInfo] = []
    auths: list[AuthMechanism] = []
    externals: list[ExternalIntegration] = []

    for match in JS_ZOD_SCHEMA_PATTERN.finditer(content):
        models.append(
            DataModelInfo(
                name=match.group(1),
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                kind=MODEL_KIND_ZOD,
            )
        )
    for match in JS_INTERFACE_PATTERN.finditer(content):
        models.append(
            DataModelInfo(
                name=match.group(1),
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                kind=MODEL_KIND_TS_INTERFACE,
            )
        )
    for match in JS_MONGOOSE_MODEL_PATTERN.finditer(content):
        models.append(
            DataModelInfo(
                name=match.group(1),
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                kind=MODEL_KIND_ORM,
            )
        )
    for match in JS_AUTH_FN_PATTERN.finditer(content):
        auths.append(
            AuthMechanism(
                kind="middleware",
                name=match.group(1),
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                details="JS/TS auth middleware",
            )
        )

    express_routes, exp_ext = _extract_js_express_routes(source, primary_fw)
    next_routes, next_ext = _extract_nextjs_routes(source)
    routes = express_routes + next_routes
    externals.extend(exp_ext + next_ext)

    if "PrismaClient" in content or "prisma." in content:
        externals.append(
            ExternalIntegration(
                service="Prisma DB",
                kind=EXTERNAL_DB,
                file_path=source.path,
                line=1,
                has_timeout=True,
            )
        )
    if "mongoose" in content:
        externals.append(
            ExternalIntegration(
                service="MongoDB",
                kind=EXTERNAL_DB,
                file_path=source.path,
                line=1,
                has_timeout=True,
            )
        )

    return frameworks, routes, models, auths, externals


def _analyze_schema_file(
    source: SourceFile,
) -> tuple[list[DataModelInfo], list[ExternalIntegration]]:
    """提取 Prisma Schema 或 SQL DDL 中的表模型定义。"""
    models: list[DataModelInfo] = []
    externals: list[ExternalIntegration] = []
    content = source.content

    for match in PRISMA_MODEL_PATTERN.finditer(content):
        brace_pos = match.end() - 1
        block = _extract_balanced_block(content, brace_pos, "{", "}")
        fields = [
            line.strip().split()[0]
            for line in block.splitlines()[1:-1]
            if line.strip() and not line.strip().startswith(("//", "@@"))
        ]
        models.append(
            DataModelInfo(
                name=match.group(1),
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                kind=MODEL_KIND_ORM,
                fields=fields,
            )
        )

    for match in SQL_CREATE_TABLE_PATTERN.finditer(content):
        models.append(
            DataModelInfo(
                name=match.group(1),
                file_path=source.path,
                line=_line_number_at(content, match.start()),
                kind=MODEL_KIND_SQL,
            )
        )

    if models:
        externals.append(
            ExternalIntegration(
                service="Primary Database",
                kind=EXTERNAL_DB,
                file_path=source.path,
                line=1,
                has_timeout=True,
            )
        )
    return models, externals


def _analyze_single_source(
    src: SourceFile,
    known_py_schemas: set[str],
    mounted_router_auth: dict[str, list[str]],
) -> AnalysisTuple:
    """按文件语言分发到对应静态分析器。"""
    if src.language == LANG_PYTHON:
        return _analyze_python_file(src, known_py_schemas, mounted_router_auth)
    if src.language in (LANG_TYPESCRIPT, LANG_JAVASCRIPT):
        return _analyze_js_ts_file(src)
    if src.language == LANG_SQL:
        models, externals = _analyze_schema_file(src)
        return set(), [], models, [], externals
    return set(), [], [], [], []


def _dedupe_externals(
    externals: Iterable[ExternalIntegration],
) -> list[ExternalIntegration]:
    """按 (service, kind, file_path, line) 去重外部集成列表。"""
    seen: set[tuple[str, str, str, int]] = set()
    unique: list[ExternalIntegration] = []
    for item in externals:
        key = (item.service, item.kind, item.file_path, item.line)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def analyze_sources(
    sources: Sequence[SourceFile], project_name: str = "backend"
) -> tuple[
    list[str],
    list[RouteInfo],
    list[DataModelInfo],
    list[AuthMechanism],
    list[ExternalIntegration],
]:
    """对多语言后端源码集合执行静态架构提取，返回框架、路由、模型、认证与外部集成。"""
    del project_name  # 保留参数签名兼容上层调用
    frameworks: set[str] = set()
    routes: list[RouteInfo] = []
    models: list[DataModelInfo] = []
    auths: list[AuthMechanism] = []
    externals: list[ExternalIntegration] = []

    known_py_schemas = _collect_python_schema_names(sources)
    mounted_router_auth = _collect_cross_file_router_auth(sources)

    for src in sources:
        fws, rts, mds, aths, exts = _analyze_single_source(
            src, known_py_schemas, mounted_router_auth
        )
        frameworks.update(fws)
        routes.extend(rts)
        models.extend(mds)
        auths.extend(aths)
        externals.extend(exts)

    return sorted(frameworks), routes, models, auths, _dedupe_externals(externals)
