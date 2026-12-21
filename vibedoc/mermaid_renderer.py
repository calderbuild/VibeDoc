"""
VibeDoc Mermaid v11 语法净化、校验与架构图构建器

修复旧版全局正则破坏正文与双重引号标签的缺陷：
仅在 Mermaid 围栏块内做结构化清洗，严格校验图类型、块闭合与标签转义，
并从结构化后端元数据生成可稳定渲染的流程图与时序图。
"""

from __future__ import annotations

import re
from typing import Sequence

from vibedoc.models import (
    AuthMechanism,
    DataModelInfo,
    ExternalIntegration,
    RouteInfo,
)

# Mermaid 图类型与保留字常量
VALID_DIAGRAM_PREFIXES: tuple[str, ...] = (
    "flowchart ",
    "flowchart\n",
    "graph ",
    "graph\n",
    "sequenceDiagram",
    "classDiagram",
    "stateDiagram",
    "stateDiagram-v2",
    "erDiagram",
    "gantt",
    "pie",
    "mindmap",
    "timeline",
    "gitGraph",
    "journey",
    "quadrantChart",
    "xychart-beta",
)

FLOWCHART_PREFIXES: tuple[str, ...] = ("flowchart", "graph")
SEQUENCE_HEADER = "sequenceDiagram"
DEFAULT_FLOWCHART_HEADER = "flowchart TD"
DEFAULT_ARCH_FLOWCHART_HEADER = "flowchart LR"

MERMAID_RESERVED_IDS: frozenset[str] = frozenset(
    {
        "end",
        "subgraph",
        "graph",
        "flowchart",
        "style",
        "classdef",
        "class",
        "click",
        "default",
        "direction",
        "linkstyle",
        "call",
        "href",
    }
)

SEQUENCE_BLOCK_OPENERS: tuple[str, ...] = (
    "loop ",
    "alt ",
    "opt ",
    "par ",
    "critical ",
    "break ",
    "rect ",
)
SEQUENCE_NON_MESSAGE_PREFIXES: tuple[str, ...] = (
    "participant ",
    "actor ",
    "note ",
    "loop ",
    "alt ",
    "else",
    "opt ",
    "par ",
    "and ",
    "critical ",
    "option ",
    "break ",
    "rect ",
    "end",
    "autonumber",
    "activate ",
    "deactivate ",
    "box ",
    "create ",
    "destroy ",
)
FLOWCHART_PASSTHROUGH_PREFIXES: tuple[str, ...] = (
    "%%",
    "style ",
    "classdef ",
    "class ",
    "click ",
    "linkstyle ",
    "direction ",
    "end",
)

# 图表规模与文本截断常量
MAX_LABEL_LENGTH = 72
MAX_NODE_ID_LENGTH = 48
MAX_DIAGRAM_ROUTES = 14
MAX_DIAGRAM_MODELS = 10
MAX_DIAGRAM_EXTERNALS = 8
MAX_DIAGRAM_AUTH = 6
MAX_SEQUENCE_ROUTES = 3
MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Mermaid 块与语法正则常量
MERMAID_FENCE_PATTERN = re.compile(
    r"(```[ \t]*mermaid[ \t]*\r?\n)(.*?)(\r?\n[ \t]*```)",
    re.IGNORECASE | re.DOTALL,
)
LEADING_FENCE_PATTERN = re.compile(r"^\s*```[ \t]*mermaid[ \t]*\r?\n?", re.IGNORECASE)
TRAILING_FENCE_PATTERN = re.compile(r"\r?\n?[ \t]*```\s*$")
SAFE_ID_CHARS_PATTERN = re.compile(r"[^A-Za-z0-9_]+")
MULTI_UNDERSCORE_PATTERN = re.compile(r"_+")
WHITESPACE_COLLAPSE_PATTERN = re.compile(r"\s+")
DOUBLE_QUOTED_LABEL_PATTERN = re.compile(r'(\[|\(|\{)\s*"".*?""\s*(\]|\)|\})')
SCRIPT_TAG_PATTERN = re.compile(r"<\s*/?\s*script\b", re.IGNORECASE)
SPECIAL_LABEL_CHARS_PATTERN = re.compile(r"[^A-Za-z0-9_ ]")

# 节点形状匹配（按多字符定界符优先，防止 [()] 被单字符 [] 截断）
NODE_SHAPE_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\[\(([^\]\n]+)\)\]"), "[(", ")]"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(\[([^\]\n]+)\]\)"), "([", "])"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(\(([^\)\n]+)\)\)"), "((", "))"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\{\{([^\}\n]+)\}\}"), "{{", "}}"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\[\[([^\]\n]+)\]\]"), "[[", "]]"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\[([^\]\n]+)\]"), "[", "]"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\(([^\)\n]+)\)"), "(", ")"),
    (re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\{([^\}\n]+)\}"), "{", "}"),
)
EDGE_PIPE_LABEL_PATTERN = re.compile(r"\|([^|\n]+)\|")
SUBGRAPH_HEADER_PATTERN = re.compile(r"^(\s*subgraph\s+)(.+)$", re.IGNORECASE)
SUBGRAPH_ID_LABEL_PATTERN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\[(.+)\]$")
SEQUENCE_PARTICIPANT_PATTERN = re.compile(
    r"^(\s*(?:participant|actor)\s+)([^\s]+)(?:\s+as\s+(.+))?$",
    re.IGNORECASE,
)
SEQUENCE_MESSAGE_PATTERN = re.compile(
    r"^(\s*)([^:\n]+?)(-->>|->>|-->|->|--x|-x|--\)|-\))([^:\n]+?)\s*:\s*(.*)$"
)
FLOWCHART_ARROW_FIXES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"--\s+>"), "-->"),
    (re.compile(r"==\s+>"), "==>"),
    (re.compile(r"-\.\s*>"), "-.->"),
)


def sanitize_node_id(raw_id: str, prefix: str = "node") -> str:
    """将任意文本规整为 Mermaid v11 合法节点 ID，并避开保留关键字。"""
    cleaned = SAFE_ID_CHARS_PATTERN.sub("_", (raw_id or "").strip())
    cleaned = MULTI_UNDERSCORE_PATTERN.sub("_", cleaned).strip("_")
    safe_prefix = SAFE_ID_CHARS_PATTERN.sub("", prefix) or "node"
    if not cleaned:
        cleaned = safe_prefix
    if not cleaned[0].isalpha():
        cleaned = f"{safe_prefix}_{cleaned}"
    if cleaned.lower() in MERMAID_RESERVED_IDS:
        cleaned = f"{safe_prefix}_{cleaned}"
    return cleaned[:MAX_NODE_ID_LENGTH]


def _strip_outer_quotes(text: str) -> str:
    """剥离重复或成对的外层双引号，防止已加引号的标签被再次套壳。"""
    stripped = text.strip()
    while len(stripped) >= 2 and stripped.startswith('"') and stripped.endswith('"'):
        stripped = stripped[1:-1].strip()
    return stripped


def sanitize_label(raw_label: str, max_length: int = MAX_LABEL_LENGTH) -> str:
    """净化节点或边标签文本，移除破坏 Mermaid 解析的引号与控制符。"""
    text = _strip_outer_quotes(raw_label or "")
    text = SCRIPT_TAG_PATTERN.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ")
    text = text.replace('"', "'").replace("`", "'").replace(";", ",")
    text = text.replace("<", "(").replace(">", ")").replace("|", "/")
    text = WHITESPACE_COLLAPSE_PATTERN.sub(" ", text).strip()
    if not text:
        return "Item"
    if len(text) > max_length:
        return f"{text[: max_length - 3].rstrip()}..."
    return text


def _format_quoted_label(raw_label: str) -> str:
    """对含特殊字符、中文或空格的标签统一加单层双引号。"""
    cleaned = sanitize_label(raw_label)
    if SPECIAL_LABEL_CHARS_PATTERN.search(cleaned) or " " in cleaned:
        return f'"{cleaned}"'
    return cleaned


def _sanitize_node_shapes_in_line(line: str) -> str:
    """净化单行中的流程图节点标签，避免破坏箭头与其他语法。"""
    updated = line
    for pattern, opener, closer in NODE_SHAPE_PATTERNS:
        updated = _replace_shape_matches(updated, pattern, opener, closer)
    return updated


def _replace_shape_matches(
    line: str,
    pattern: re.Pattern[str],
    opener: str,
    closer: str,
) -> str:
    """替换单种节点形状，仅包装标签内容且保证幂等。"""

    def _replacer(match: re.Match[str]) -> str:
        node_id = sanitize_node_id(match.group(1))
        inner = match.group(2)
        # 跳过已被外层双符号形状处理过的片段，防止二次命中
        if inner.startswith(("(", "[", "{")) and opener in ("[", "(", "{"):
            return match.group(0)
        label = _format_quoted_label(inner)
        return f"{node_id}{opener}{label}{closer}"

    return pattern.sub(_replacer, line)


def _sanitize_edge_labels(line: str) -> str:
    """净化流程图边标签 |...|，保留语义并避免括号或引号导致语法错误。"""

    def _replacer(match: re.Match[str]) -> str:
        cleaned = sanitize_label(match.group(1))
        return f'|"{cleaned}"|'

    return EDGE_PIPE_LABEL_PATTERN.sub(_replacer, line)


def _sanitize_subgraph_line(line: str) -> str:
    """规范化 subgraph 标题，支持 ID["标题"] 与纯标题两种写法。"""
    match = SUBGRAPH_HEADER_PATTERN.match(line)
    if not match:
        return line
    prefix, rest = match.group(1), match.group(2).strip()
    id_match = SUBGRAPH_ID_LABEL_PATTERN.match(rest)
    if id_match:
        sub_id = sanitize_node_id(id_match.group(1), prefix="sg")
        title = sanitize_label(id_match.group(2))
        return f'{prefix}{sub_id}["{title}"]'
    sub_id = sanitize_node_id(rest, prefix="sg")
    title = sanitize_label(rest)
    return f'{prefix}{sub_id}["{title}"]'


def _sanitize_flowchart_line(line: str) -> str:
    """逐行净化 flowchart/graph 内容，跳过样式、注释与控制关键字。"""
    stripped = line.strip()
    if not stripped:
        return ""
    lowered = stripped.lower()
    if lowered.startswith(FLOWCHART_PASSTHROUGH_PREFIXES):
        return line.rstrip()
    if lowered.startswith("subgraph "):
        return _sanitize_subgraph_line(line)

    updated = line.rstrip()
    for arrow_pattern, replacement in FLOWCHART_ARROW_FIXES:
        updated = arrow_pattern.sub(replacement, updated)
    updated = _sanitize_edge_labels(updated)
    updated = _sanitize_node_shapes_in_line(updated)
    return updated


def _sanitize_sequence_line(line: str) -> str:
    """逐行净化 sequenceDiagram 参与者声明与消息行。"""
    stripped = line.strip()
    if not stripped or stripped.startswith("%%"):
        return stripped
    part_match = SEQUENCE_PARTICIPANT_PATTERN.match(line)
    if part_match:
        prefix = part_match.group(1)
        actor_id = sanitize_node_id(part_match.group(2), prefix="actor")
        alias = part_match.group(3)
        if alias:
            return f"{prefix}{actor_id} as {sanitize_label(alias)}"
        return f"{prefix}{actor_id}"

    msg_match = SEQUENCE_MESSAGE_PATTERN.match(line)
    if msg_match:
        indent, sender, arrow, receiver, message = msg_match.groups()
        safe_sender = sanitize_node_id(sender, prefix="actor")
        safe_receiver = sanitize_node_id(receiver, prefix="actor")
        safe_msg = sanitize_label(message)
        return f"{indent}{safe_sender}{arrow}{safe_receiver}: {safe_msg}"

    return line.rstrip()


def _detect_diagram_kind(lines: Sequence[str]) -> str:
    """识别首条有效声明行对应的图类型。"""
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("%%"):
            continue
        lowered = stripped.lower()
        if lowered.startswith(FLOWCHART_PREFIXES):
            return "flowchart"
        if stripped.startswith(SEQUENCE_HEADER):
            return "sequence"
        return "other"
    return "empty"


def _strip_mermaid_fences(code: str) -> str:
    """剥离可能意外混入的 ```mermaid 围栏标记并统一为 LF 换行。"""
    normalized = (code or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    normalized = LEADING_FENCE_PATTERN.sub("", normalized)
    normalized = TRAILING_FENCE_PATTERN.sub("", normalized)
    return normalized.strip()


def sanitize_mermaid_code(code: str) -> str:
    """净化单段 Mermaid v11 代码，修复引号、节点 ID 与特殊字符问题且保持幂等。"""
    cleaned = _strip_mermaid_fences(code)
    if not cleaned:
        return ""

    lines = cleaned.split("\n")
    kind = _detect_diagram_kind(lines)
    if kind == "empty":
        return ""

    sanitized_lines: list[str] = []
    header_seen = False
    for line in lines:
        stripped = line.strip()
        if not header_seen and stripped and not stripped.startswith("%%"):
            header_seen = True
            sanitized_lines.append(stripped)
            continue
        if kind == "flowchart":
            sanitized_lines.append(_sanitize_flowchart_line(line))
        elif kind == "sequence":
            sanitized_lines.append(_sanitize_sequence_line(line))
        else:
            sanitized_lines.append(line.rstrip())

    return "\n".join(sanitized_lines).strip()


def _check_balanced_quotes_and_brackets(line: str, line_no: int) -> list[str]:
    """检查流程图单行的双引号与括号是否成对闭合。"""
    errors: list[str] = []
    if DOUBLE_QUOTED_LABEL_PATTERN.search(line):
        errors.append(f"Line {line_no}: duplicate double-quoted label detected")
    if line.count('"') % 2 != 0:
        errors.append(f"Line {line_no}: unbalanced double quotes")
    if line.count("[") != line.count("]"):
        errors.append(f"Line {line_no}: unbalanced square brackets")
    return errors


def _validate_flowchart_lines(lines: Sequence[str]) -> list[str]:
    """校验流程图 subgraph 闭合、节点定义与至少包含一条有效元素。"""
    errors: list[str] = []
    open_subgraphs = 0
    content_lines = 0

    for idx, raw in enumerate(lines[1:], start=2):
        stripped = raw.strip()
        if not stripped or stripped.startswith("%%"):
            continue
        lowered = stripped.lower()
        if lowered.startswith("subgraph "):
            open_subgraphs += 1
            continue
        if lowered == "end":
            open_subgraphs -= 1
            if open_subgraphs < 0:
                errors.append(f"Line {idx}: unexpected 'end' without matching subgraph")
            continue
        content_lines += 1
        errors.extend(_check_balanced_quotes_and_brackets(stripped, idx))

    if open_subgraphs > 0:
        errors.append(f"Unclosed subgraph block(s): {open_subgraphs} remaining")
    if content_lines == 0:
        errors.append("Flowchart diagram contains no nodes or edges")
    return errors


def _validate_sequence_lines(lines: Sequence[str]) -> list[str]:
    """校验时序图控制块闭合与消息箭头语法。"""
    errors: list[str] = []
    open_blocks = 0
    content_lines = 0

    for idx, raw in enumerate(lines[1:], start=2):
        stripped = raw.strip()
        if not stripped or stripped.startswith("%%"):
            continue
        lowered = stripped.lower()
        if lowered.startswith(SEQUENCE_BLOCK_OPENERS):
            open_blocks += 1
            continue
        if lowered == "end":
            open_blocks -= 1
            if open_blocks < 0:
                errors.append(f"Line {idx}: unexpected 'end' in sequenceDiagram")
            continue
        content_lines += 1
        if not lowered.startswith(SEQUENCE_NON_MESSAGE_PREFIXES):
            if not SEQUENCE_MESSAGE_PATTERN.match(stripped):
                errors.append(f"Line {idx}: invalid sequence message syntax")

    if open_blocks > 0:
        errors.append(f"Unclosed sequence block(s): {open_blocks} remaining")
    if content_lines == 0:
        errors.append("Sequence diagram contains no participants or messages")
    return errors


def validate_mermaid_syntax(code: str) -> tuple[bool, list[str]]:
    """执行轻量级 Mermaid v11 静态语法校验，返回 (是否通过, 错误列表)。"""
    cleaned = _strip_mermaid_fences(code)
    if not cleaned:
        return False, ["Mermaid diagram is empty"]

    errors: list[str] = []
    if SCRIPT_TAG_PATTERN.search(cleaned):
        errors.append("Illegal <script> tag detected inside Mermaid diagram")

    non_comment = [
        ln.strip()
        for ln in cleaned.split("\n")
        if ln.strip() and not ln.strip().startswith("%%")
    ]
    if not non_comment:
        return False, ["Mermaid diagram has no non-comment statements"]

    header = non_comment[0]
    if not any(header.startswith(prefix) for prefix in VALID_DIAGRAM_PREFIXES):
        errors.append(f"Unsupported or missing Mermaid diagram header: '{header}'")
        return False, errors

    # 按图类型执行结构校验
    lowered_header = header.lower()
    if lowered_header.startswith(FLOWCHART_PREFIXES):
        errors.extend(_validate_flowchart_lines(non_comment))
    elif header.startswith(SEQUENCE_HEADER):
        errors.extend(_validate_sequence_lines(non_comment))

    return len(errors) == 0, errors


def extract_mermaid_blocks(markdown_text: str) -> list[str]:
    """仅从 Markdown 围栏块中提取所有 Mermaid 源码，不改动块外正文。"""
    if not markdown_text:
        return []
    blocks: list[str] = []
    for match in MERMAID_FENCE_PATTERN.finditer(markdown_text):
        body = match.group(2).strip()
        if body:
            blocks.append(body)
    return blocks


def sanitize_markdown_mermaid_blocks(markdown_text: str) -> str:
    """只净化 Markdown 中的 ```mermaid 代码块，严禁触碰块外任何正文。"""
    if not markdown_text:
        return ""

    def _replacer(match: re.Match[str]) -> str:
        sanitized = sanitize_mermaid_code(match.group(2))
        return f"```mermaid\n{sanitized}\n```"

    return MERMAID_FENCE_PATTERN.sub(_replacer, markdown_text)


def _append_auth_subgraph(
    lines: list[str],
    auth_mechanisms: Sequence[AuthMechanism],
) -> list[str]:
    """向架构流程图追加鉴权层节点并返回其 ID 列表。"""
    auth_ids: list[str] = []
    if not auth_mechanisms:
        return auth_ids

    lines.append('    subgraph sg_auth["Auth & Guard Layer"]')
    for idx, auth in enumerate(auth_mechanisms[:MAX_DIAGRAM_AUTH], start=1):
        node_id = sanitize_node_id(f"auth_{idx}_{auth.name}", prefix="auth")
        label = sanitize_label(f"{auth.kind}: {auth.name}")
        lines.append(f'        {node_id}["{label}"]')
        auth_ids.append(node_id)
    lines.append("    end")
    return auth_ids


def _append_routes_subgraph(
    lines: list[str],
    routes: Sequence[RouteInfo],
) -> list[tuple[str, RouteInfo]]:
    """向架构流程图追加 API 路由层节点并返回 (节点ID, RouteInfo) 列表。"""
    route_nodes: list[tuple[str, RouteInfo]] = []
    lines.append('    subgraph sg_routes["API Routes"]')
    if not routes:
        lines.append('        route_none["No HTTP routes detected"]')
        lines.append("    end")
        return route_nodes

    for idx, route in enumerate(routes[:MAX_DIAGRAM_ROUTES], start=1):
        node_id = sanitize_node_id(f"rt_{idx}_{route.handler_name}", prefix="rt")
        guard_tag = "" if route.is_protected else " (open)"
        label = sanitize_label(f"{route.method} {route.path}{guard_tag}")
        lines.append(f'        {node_id}["{label}"]')
        route_nodes.append((node_id, route))

    if len(routes) > MAX_DIAGRAM_ROUTES:
        extra = len(routes) - MAX_DIAGRAM_ROUTES
        lines.append(f'        rt_more["+{extra} more routes"]')
    lines.append("    end")
    return route_nodes


def _append_models_subgraph(
    lines: list[str],
    models: Sequence[DataModelInfo],
) -> list[tuple[str, DataModelInfo]]:
    """向架构流程图追加数据模型与存储节点。"""
    model_nodes: list[tuple[str, DataModelInfo]] = []
    if not models:
        return model_nodes

    lines.append('    subgraph sg_data["Data Models & Storage"]')
    for idx, model in enumerate(models[:MAX_DIAGRAM_MODELS], start=1):
        node_id = sanitize_node_id(f"mdl_{idx}_{model.name}", prefix="mdl")
        label = sanitize_label(f"{model.name} ({model.kind})")
        lines.append(f'        {node_id}[("{label}")]')
        model_nodes.append((node_id, model))
    lines.append("    end")
    return model_nodes


def _append_externals_subgraph(
    lines: list[str],
    externals: Sequence[ExternalIntegration],
) -> list[tuple[str, ExternalIntegration]]:
    """向架构流程图追加外部集成服务节点。"""
    ext_nodes: list[tuple[str, ExternalIntegration]] = []
    if not externals:
        return ext_nodes

    lines.append('    subgraph sg_ext["External Integrations"]')
    for idx, ext in enumerate(externals[:MAX_DIAGRAM_EXTERNALS], start=1):
        node_id = sanitize_node_id(f"ext_{idx}_{ext.service}", prefix="ext")
        timeout_tag = "" if ext.has_timeout else " (no timeout)"
        label = sanitize_label(f"{ext.service}{timeout_tag}")
        lines.append(f'        {node_id}(["{label}"])')
        ext_nodes.append((node_id, ext))
    lines.append("    end")
    return ext_nodes


def _append_route_downstream_edges(
    lines: list[str],
    route_id: str,
    route: RouteInfo,
    model_nodes: Sequence[tuple[str, DataModelInfo]],
    ext_nodes: Sequence[tuple[str, ExternalIntegration]],
) -> None:
    """连接单个路由到其关联的数据模型或外部服务。"""
    if model_nodes and route.db_ops:
        target_model_id = _match_model_node(route, model_nodes)
        lines.append(f'    {route_id} -->|"DB ops"| {target_model_id}')
    if ext_nodes and route.external_calls:
        target_ext_id = _match_external_node(route, ext_nodes)
        lines.append(f'    {route_id} -->|"Outbound"| {target_ext_id}')


def _match_model_node(
    route: RouteInfo,
    model_nodes: Sequence[tuple[str, DataModelInfo]],
) -> str:
    """优先按路由名/操作文本匹配数据模型节点，未命中时连向首个主模型。"""
    haystack = " ".join((route.path, route.handler_name, *route.db_ops)).lower()
    for node_id, model in model_nodes:
        if model.name.lower() in haystack:
            return node_id
    return model_nodes[0][0]


def _match_external_node(
    route: RouteInfo,
    ext_nodes: Sequence[tuple[str, ExternalIntegration]],
) -> str:
    """优先按外呼服务名匹配外部依赖节点，未命中时连向首个外部服务。"""
    haystack = " ".join(route.external_calls).lower()
    for node_id, ext in ext_nodes:
        if ext.service.lower() in haystack:
            return node_id
    return ext_nodes[0][0]


def build_architecture_flowchart(
    routes: Sequence[RouteInfo],
    models: Sequence[DataModelInfo],
    auth_mechanisms: Sequence[AuthMechanism],
    externals: Sequence[ExternalIntegration],
    project_name: str = "backend",
) -> str:
    """从后端分析元数据生成语法严格合法的 Mermaid v11 架构流程图。"""
    safe_project = sanitize_label(project_name or "backend")
    lines: list[str] = [
        DEFAULT_ARCH_FLOWCHART_HEADER,
        f'    client(["Client / {safe_project}"])',
    ]

    auth_ids = _append_auth_subgraph(lines, auth_mechanisms)
    has_open_mutation = any(
        (not r.is_protected) and r.method in MUTATING_HTTP_METHODS for r in routes
    )
    # 存在无鉴权写接口时显式展示绕过路径，便于一眼发现安全缺口
    if has_open_mutation:
        lines.append('    no_auth{{"No Auth Guard"}}')
        lines.append('    client -->|"Bypass"| no_auth')

    route_nodes = _append_routes_subgraph(lines, routes)
    model_nodes = _append_models_subgraph(lines, models)
    ext_nodes = _append_externals_subgraph(lines, externals)

    if auth_ids:
        lines.append(f'    client -->|"Auth"| {auth_ids[0]}')

    if not route_nodes:
        lines.append("    client --> route_none")
    for route_id, route in route_nodes:
        if route.is_protected and auth_ids:
            lines.append(f"    {auth_ids[0]} --> {route_id}")
        elif has_open_mutation and route.method in MUTATING_HTTP_METHODS:
            lines.append(f"    no_auth --> {route_id}")
        else:
            lines.append(f"    client --> {route_id}")
        _append_route_downstream_edges(lines, route_id, route, model_nodes, ext_nodes)

    return sanitize_mermaid_code("\n".join(lines))


def _select_representative_routes(routes: Sequence[RouteInfo]) -> list[RouteInfo]:
    """优先挑选写操作或含外呼的路由作为时序图代表路径。"""
    prioritized = sorted(
        routes,
        key=lambda r: (
            r.method in MUTATING_HTTP_METHODS,
            bool(r.external_calls),
            bool(r.db_ops),
        ),
        reverse=True,
    )
    return prioritized[:MAX_SEQUENCE_ROUTES]


def _append_route_sequence(
    lines: list[str],
    route: RouteInfo,
    has_auth: bool,
    has_db: bool,
    has_ext: bool,
) -> None:
    """为单条路由追加客户端到后端及下游的交互时序。"""
    endpoint = sanitize_label(f"{route.method} {route.path}")
    lines.append(f"    Client->>API: {endpoint}")

    if route.is_protected and has_auth:
        guard = sanitize_label(route.auth_guards[0])
        lines.append(f"    API->>Auth: Verify {guard}")
        lines.append("    Auth-->>API: Authorized")
    elif route.method in MUTATING_HTTP_METHODS:
        lines.append("    Note over API: Warning - no auth guard detected")

    if route.validators:
        validator = sanitize_label(route.validators[0])
        lines.append(f"    Note over API: Validate payload via {validator}")
    elif route.method in MUTATING_HTTP_METHODS:
        lines.append("    Note over API: Unvalidated request payload")

    if has_db and route.db_ops:
        lines.append("    API->>DB: Execute persistence query")
        lines.append("    DB-->>API: Rows / Result")
    if has_ext and route.external_calls:
        target = sanitize_label(route.external_calls[0])
        lines.append(f"    API->>Ext: Outbound call ({target})")
        lines.append("    Ext-->>API: Upstream response")

    lines.append("    API-->>Client: JSON response")


def build_request_sequence_diagram(
    routes: Sequence[RouteInfo],
    auth_mechanisms: Sequence[AuthMechanism],
    models: Sequence[DataModelInfo],
    externals: Sequence[ExternalIntegration],
) -> str:
    """从后端路由、鉴权与下游依赖生成 Mermaid v11 请求时序图。"""
    has_auth = bool(auth_mechanisms) or any(r.is_protected for r in routes)
    has_db = bool(models) or any(r.db_ops for r in routes)
    has_ext = bool(externals) or any(r.external_calls for r in routes)

    lines: list[str] = [
        SEQUENCE_HEADER,
        "    participant Client as Client",
    ]
    if has_auth:
        lines.append("    participant Auth as Auth Guard")
    lines.append("    participant API as Backend API")
    if has_db:
        lines.append("    participant DB as Data Store")
    if has_ext:
        lines.append("    participant Ext as External Service")

    selected = _select_representative_routes(routes)
    if not selected:
        # 空路由兜底，确保总能渲染合法的请求生命周期图
        lines.append("    Client->>API: HTTP Request")
        if has_db:
            lines.append("    API->>DB: Query Data")
            lines.append("    DB-->>API: Result")
        lines.append("    API-->>Client: HTTP 200 JSON")
        return sanitize_mermaid_code("\n".join(lines))

    for route in selected:
        _append_route_sequence(lines, route, has_auth, has_db, has_ext)

    return sanitize_mermaid_code("\n".join(lines))
