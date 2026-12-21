"""VibeDoc 零外部依赖 stdio JSON-RPC 2.0 MCP 服务器。

面向 Claude Code、Cursor、Codex 与 Antigravity 等 AI 编程 Agent，
通过标准输入/输出（换行分隔 JSON-RPC 2.0）暴露架构逆向映射、后端缺口审计
以及 Agent 规格包生成三项核心工具。日志严格仅输出到 stderr，绝不污染 stdout。
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from config import load_config
from vibedoc import __version__
from vibedoc.models import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    ArchitectureReport,
)
from vibedoc.security import SecurityError, redact_secrets

# JSON-RPC 2.0 与 MCP 协议常量
JSONRPC_VERSION = "2.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "vibedoc"

ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603

# MCP 方法名常量
METHOD_INITIALIZE = "initialize"
METHOD_NOTIFICATIONS_INITIALIZED = "notifications/initialized"
METHOD_PING = "ping"
METHOD_TOOLS_LIST = "tools/list"
METHOD_TOOLS_CALL = "tools/call"

# 暴露的 MCP 工具名常量
TOOL_ANALYZE_ARCH = "analyze_backend_architecture"
TOOL_AUDIT_GAPS = "audit_backend_gaps"
TOOL_GENERATE_SPEC = "generate_agent_spec_pack"

DEFAULT_PROJECT_NAME = "backend"
DEFAULT_STACK = "auto"
DEFAULT_LANGUAGE = "en"

VALID_FAIL_ON: Tuple[str, ...] = (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
)
VALID_STACKS: Tuple[str, ...] = (
    "auto",
    "fastapi_nextjs",
    "nextjs_fullstack",
    "python_cli_mcp",
    "go_react",
)
VALID_LANGUAGES: Tuple[str, ...] = ("en", "zh", "bilingual")

# MCP 工具 JSON Schema 清单
MCP_TOOLS: Tuple[Dict[str, Any], ...] = (
    {
        "name": TOOL_ANALYZE_ARCH,
        "description": (
            "Analyze backend source code (raw pasted code or local file/directory/zip path) "
            "to extract frameworks, routes, data models, auth guards, external calls, and "
            "Mermaid v11 architecture + request-flow diagrams. Works offline with zero API keys."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Raw backend source code (supports '# file: ...' or '// file: ...' multi-file blocks).",
                },
                "path": {
                    "type": "string",
                    "description": "Local file, repository directory, or .zip archive path to scan.",
                },
                "project_name": {
                    "type": "string",
                    "description": "Optional project name for report headings.",
                    "default": DEFAULT_PROJECT_NAME,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": TOOL_AUDIT_GAPS,
        "description": (
            "Audit backend code or repository path for deterministic security, validation, "
            "auth, error-handling, and reliability gaps (AUTH-001, VAL-001, ERR-001, "
            "SEC-001/002/003, REL-001). Returns 0-100 health score, findings, remediation "
            "prompt, and CI gate pass/fail status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Raw backend source code to audit.",
                },
                "path": {
                    "type": "string",
                    "description": "Local file, repository directory, or .zip archive path to audit.",
                },
                "project_name": {
                    "type": "string",
                    "description": "Optional project name.",
                    "default": DEFAULT_PROJECT_NAME,
                },
                "enable_ai": {
                    "type": "boolean",
                    "description": "Enable optional live LLM semantic review if an API key is configured.",
                    "default": False,
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(VALID_FAIL_ON),
                    "description": "Optional severity threshold for passed_gate evaluation.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": TOOL_GENERATE_SPEC,
        "description": (
            "Compile a product idea into an AI-agent-ready Spec Pack containing SPEC.md, "
            "AGENTS.md, TASKS.md vertical slice cards, and Mermaid architecture/sequence diagrams."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "idea": {
                    "type": "string",
                    "description": "Product idea or feature brief (8 to 8000 characters).",
                },
                "stack": {
                    "type": "string",
                    "enum": list(VALID_STACKS),
                    "description": "Target architecture stack preset.",
                    "default": DEFAULT_STACK,
                },
                "language": {
                    "type": "string",
                    "enum": list(VALID_LANGUAGES),
                    "description": "Output language for generated docs.",
                    "default": DEFAULT_LANGUAGE,
                },
                "reference_url": {
                    "type": "string",
                    "description": "Optional public http/https documentation URL (SSRF-guarded).",
                    "default": "",
                },
                "enable_ai": {
                    "type": "boolean",
                    "description": "Use configured live LLM provider when True; deterministic offline mode when False.",
                    "default": False,
                },
            },
            "required": ["idea"],
            "additionalProperties": False,
        },
    },
)


def _get_stderr_logger() -> logging.Logger:
    """配置仅写入 stderr 的独立日志器，确保 stdout 严格保留给 JSON-RPC 帧。"""
    mcp_logger = logging.getLogger("vibedoc.mcp_server")
    if not mcp_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        )
        mcp_logger.addHandler(handler)
        mcp_logger.propagate = False
        mcp_logger.setLevel(logging.INFO)
    return mcp_logger


logger = _get_stderr_logger()


def _jsonrpc_result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    """构建标准 JSON-RPC 2.0 成功响应帧。"""
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "result": result,
    }


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Optional[Any] = None,
) -> Dict[str, Any]:
    """构建标准 JSON-RPC 2.0 错误响应帧并自动脱敏。"""
    error_obj: Dict[str, Any] = {
        "code": code,
        "message": redact_secrets(message),
    }
    if data is not None:
        error_obj["data"] = data
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": req_id,
        "error": error_obj,
    }


def _tool_result(payload: Dict[str, Any], *, is_error: bool = False) -> Dict[str, Any]:
    """封装 MCP tools/call 标准文本与结构化返回体。"""
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    return {
        "content": [{"type": "text", "text": serialized}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _run_backend_audit(
    arguments: Dict[str, Any],
    *,
    enable_ai: bool,
) -> ArchitectureReport:
    """按 code 或 path 入参路由调用核心后端审计引擎。"""
    from vibedoc.gap_auditor import audit_pasted_code, audit_path

    raw_code = arguments.get("code")
    raw_path = arguments.get("path")
    project_name = str(arguments.get("project_name") or "").strip()

    has_code = isinstance(raw_code, str) and bool(raw_code.strip())
    has_path = isinstance(raw_path, str) and bool(raw_path.strip())
    if not has_code and not has_path:
        raise ValueError("必须提供非空的 'code' 或 'path' 参数。")

    llm_client = load_config().create_llm_client() if enable_ai else None
    if has_code:
        return audit_pasted_code(
            raw_code,
            project_name=project_name or DEFAULT_PROJECT_NAME,
            llm_client=llm_client,
            enable_ai=enable_ai,
        )
    return audit_path(
        raw_path.strip(),
        project_name=project_name or None,
        llm_client=llm_client,
        enable_ai=enable_ai,
    )


def _handle_analyze_architecture(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """执行 analyze_backend_architecture 工具并返回架构地图与组件清单。"""
    report = _run_backend_audit(arguments, enable_ai=False)
    payload = {
        "project_name": report.project_name,
        "files_scanned": report.files_scanned,
        "detected_frameworks": list(report.detected_frameworks),
        "summary_markdown": report.summary_markdown,
        "routes": [route.to_dict() for route in report.routes],
        "models": [model.to_dict() for model in report.models],
        "auth_mechanisms": [auth.to_dict() for auth in report.auth_mechanisms],
        "externals": [ext.to_dict() for ext in report.externals],
        "diagrams": {
            "architecture": report.mermaid_architecture,
            "request_flow": report.mermaid_request_flow,
        },
    }
    return _tool_result(payload)


def _handle_audit_gaps(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """执行 audit_backend_gaps 工具并返回健康分、发现项、修复提示词与门禁状态。"""
    enable_ai = bool(arguments.get("enable_ai", False))
    fail_on_raw = arguments.get("fail_on")
    fail_on: Optional[str] = None
    if fail_on_raw is not None and str(fail_on_raw).strip():
        fail_on = str(fail_on_raw).strip().lower()
        if fail_on not in VALID_FAIL_ON:
            raise ValueError(f"无效的 fail_on 阈值 '{fail_on}'，可选值: {', '.join(VALID_FAIL_ON)}")

    report = _run_backend_audit(arguments, enable_ai=enable_ai)
    # 若显式提供 fail_on，则检查是否存在达到或高于该阈值的缺口
    passed_gate = (
        not report.has_findings_at_or_above(fail_on)
        if fail_on is not None
        else True
    )
    payload = {
        "project_name": report.project_name,
        "mode": report.mode,
        "provider_used": report.provider_used,
        "score": report.score,
        "severity_counts": report.severity_counts,
        "fail_on": fail_on,
        "passed_gate": passed_gate,
        "findings": [finding.to_dict() for finding in report.findings],
        "remediation_prompt": report.remediation_prompt,
    }
    return _tool_result(payload)


def _handle_generate_spec(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """执行 generate_agent_spec_pack 工具并返回面向 Agent 的完整规格包。"""
    from vibedoc.spec_generator import generate_spec_pack

    idea = arguments.get("idea")
    if not isinstance(idea, str) or not idea.strip():
        raise ValueError("必须提供非空的 'idea' 字符串参数。")

    stack = str(arguments.get("stack") or DEFAULT_STACK).strip()
    language = str(arguments.get("language") or DEFAULT_LANGUAGE).strip()
    reference_url = str(arguments.get("reference_url") or "").strip()
    enable_ai = bool(arguments.get("enable_ai", False))

    if stack not in VALID_STACKS:
        raise ValueError(f"不支持的 stack '{stack}'，可选值: {', '.join(VALID_STACKS)}")
    if language not in VALID_LANGUAGES:
        raise ValueError(f"不支持的 language '{language}'，可选值: {', '.join(VALID_LANGUAGES)}")

    llm_client = load_config().create_llm_client() if enable_ai else None
    pack = generate_spec_pack(
        idea=idea,
        stack=stack,
        language=language,
        reference_url=reference_url,
        llm_client=llm_client,
        enable_ai=enable_ai,
    )
    payload = {
        "project_name": pack.project_name,
        "mode": pack.mode,
        "provider_used": pack.provider_used,
        "stack": pack.stack,
        "language": pack.language,
        "SPEC.md": pack.spec_md,
        "AGENTS.md": pack.agents_md,
        "TASKS.md": pack.tasks_md,
        "architecture_mermaid": pack.architecture_mermaid,
        "sequence_mermaid": pack.sequence_mermaid,
        "slices": [card.to_dict() for card in pack.slices],
    }
    return _tool_result(payload)


_TOOL_DISPATCH: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    TOOL_ANALYZE_ARCH: _handle_analyze_architecture,
    TOOL_AUDIT_GAPS: _handle_audit_gaps,
    TOOL_GENERATE_SPEC: _handle_generate_spec,
}


def _handle_initialize(req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
    """响应 MCP initialize 握手，回显客户端协议版本与服务端能力。"""
    client_version = params.get("protocolVersion")
    protocol_version = (
        client_version
        if isinstance(client_version, str) and client_version.strip()
        else DEFAULT_PROTOCOL_VERSION
    )
    return _jsonrpc_result(
        req_id,
        {
            "protocolVersion": protocol_version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": __version__},
        },
    )


def _handle_tools_call(req_id: Any, params: Dict[str, Any]) -> Dict[str, Any]:
    """分派 MCP tools/call 请求，区分协议级参数错误与工具执行错误。"""
    tool_name = params.get("name")
    arguments = params.get("arguments", {})
    if not isinstance(tool_name, str) or not tool_name:
        return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Missing required tool 'name'")
    if not isinstance(arguments, dict):
        return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Tool 'arguments' must be an object")

    handler = _TOOL_DISPATCH.get(tool_name)
    if handler is None:
        return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, f"Unknown tool: {tool_name}")

    try:
        return _jsonrpc_result(req_id, handler(arguments))
    except (ValueError, FileNotFoundError, SecurityError, OSError) as exc:
        safe_msg = redact_secrets(str(exc))
        return _jsonrpc_result(req_id, _tool_result({"error": safe_msg}, is_error=True))
    except Exception as exc:  # pragma: no cover - 兜底保护，防止单个工具崩溃终止 MCP 进程
        safe_msg = redact_secrets(str(exc))
        logger.error("Unexpected MCP tool error (%s): %s", tool_name, safe_msg)
        return _jsonrpc_result(
            req_id,
            _tool_result({"error": f"工具执行失败: {safe_msg}"}, is_error=True),
        )


def handle_jsonrpc_message(message: Any) -> Optional[Dict[str, Any]]:
    """纯函数：处理单条 JSON-RPC 2.0 消息；通知类消息返回 None。"""
    if not isinstance(message, dict):
        return _jsonrpc_error(None, ERR_INVALID_REQUEST, "Request must be a JSON object")

    req_id = message.get("id")
    method = message.get("method")
    is_notification = "id" not in message

    if not isinstance(method, str) or not method:
        if is_notification:
            return None
        return _jsonrpc_error(req_id, ERR_INVALID_REQUEST, "Missing valid 'method'")

    raw_params = message.get("params")
    params: Dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    # 通知类消息按 JSON-RPC 2.0 规范静默消费，不返回响应帧
    if method == METHOD_NOTIFICATIONS_INITIALIZED or (
        is_notification and method.startswith("notifications/")
    ):
        return None
    if method == METHOD_INITIALIZE:
        return _handle_initialize(req_id, params)
    if method == METHOD_PING:
        return _jsonrpc_result(req_id, {})
    if method == METHOD_TOOLS_LIST:
        return _jsonrpc_result(req_id, {"tools": list(MCP_TOOLS)})
    if method == METHOD_TOOLS_CALL:
        return _handle_tools_call(req_id, params)

    if is_notification:
        return None
    return _jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}")


def _write_jsonrpc_line(out_stream: TextIO, payload: Dict[str, Any]) -> None:
    """将单条 JSON-RPC 响应以单行 JSON 写入输出流并立即刷新。"""
    out_stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
    out_stream.flush()


def run_stdio_server(
    in_stream: Optional[TextIO] = None,
    out_stream: Optional[TextIO] = None,
) -> int:
    """启动换行分隔 JSON-RPC 2.0 stdio MCP 服务循环。"""
    reader = sys.stdin if in_stream is None else in_stream
    writer = sys.stdout if out_stream is None else out_stream
    logger.info("VibeDoc stdio MCP server v%s started", __version__)

    for raw_line in reader:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            _write_jsonrpc_line(
                writer,
                _jsonrpc_error(None, ERR_PARSE, f"Invalid JSON payload: {exc.msg}"),
            )
            continue

        response = handle_jsonrpc_message(message)
        if response is not None:
            _write_jsonrpc_line(writer, response)

    return 0


def list_tool_names() -> List[str]:
    """返回当前 MCP 服务器注册的工具名称列表。"""
    return [tool["name"] for tool in MCP_TOOLS]
