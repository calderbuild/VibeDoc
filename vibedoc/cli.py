"""VibeDoc v2.0 命令行入口（`python -m vibedoc`）。

提供四条核心子命令：
- `audit`: 逆向分析与确定性后端缺口审计（支持 `--fail-on` 作为 CI 门禁，返回码 2）。
- `spec`: 将产品创意编译为面向 AI 编程 Agent 的规格包（SPEC.md / AGENTS.md / TASKS.md）。
- `mcp`: 启动零依赖 stdio JSON-RPC 2.0 MCP 服务器。
- `serve`: 启动 FastAPI 双向架构工作台服务。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence, Tuple

from config import load_config
from vibedoc import __version__
from vibedoc.llm_client import PROVIDER_OFFLINE
from vibedoc.models import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    ArchitectureReport,
    SpecPack,
)
from vibedoc.security import SecurityError, redact_secrets

# 退出码常量（门禁失败统一返回 2，便于 CI 脚本区分执行异常与审计未过）
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_GATE_FAILED = 2

# CLI 参数可选值常量
AUDIT_FORMATS: Tuple[str, ...] = ("md", "json", "mermaid")
SAMPLE_CHOICES: Tuple[str, ...] = ("fastapi", "express", "hardened")
FAIL_ON_CHOICES: Tuple[str, ...] = (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
)
STACK_CHOICES: Tuple[str, ...] = (
    "auto",
    "fastapi_nextjs",
    "nextjs_fullstack",
    "python_cli_mcp",
    "go_react",
)
LANG_CHOICES: Tuple[str, ...] = ("en", "zh", "bilingual")

STDIN_MARKER = "-"
DEFAULT_AUDIT_PROJECT = "backend"

# 内置示例别名映射到 vibedoc.samples 常见键名
SAMPLE_KEY_CANDIDATES: dict[str, Tuple[str, ...]] = {
    "fastapi": ("fastapi", "fastapi_saas", "saas_fastapi"),
    "express": ("express", "express_prisma", "prisma_express"),
    "hardened": ("hardened", "hardened_fastapi", "fastapi_hardened"),
}


def build_parser() -> argparse.ArgumentParser:
    """构建 VibeDoc CLI 的 argparse 参数解析器。"""
    parser = argparse.ArgumentParser(
        prog="vibedoc",
        description="VibeDoc v2.0 — Bidirectional AI Architecture Studio CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"vibedoc {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    _register_audit_subparser(subparsers)
    _register_spec_subparser(subparsers)
    _register_mcp_subparser(subparsers)
    _register_serve_subparser(subparsers)
    return parser


def _register_audit_subparser(subparsers: argparse._SubParsersAction[Any]) -> None:
    """注册 `vibedoc audit` 子命令。"""
    audit_cmd = subparsers.add_parser(
        "audit",
        help="Audit backend file, directory, zip, stdin ('-'), or built-in sample.",
    )
    audit_cmd.add_argument(
        "target",
        nargs="?",
        help="Local file, directory, .zip archive, or '-' to read code from stdin.",
    )
    audit_cmd.add_argument(
        "--sample",
        choices=SAMPLE_CHOICES,
        default=None,
        help="Run a built-in demo backend instead of a filesystem target.",
    )
    audit_cmd.add_argument(
        "--project-name",
        default=None,
        help="Project display name in generated architecture map and reports.",
    )
    audit_cmd.add_argument(
        "--format",
        dest="output_format",
        choices=AUDIT_FORMATS,
        default="md",
        help="Stdout output format (md, json, mermaid).",
    )
    audit_cmd.add_argument(
        "--out-dir",
        default=None,
        help="Directory to write ARCHITECTURE_MAP.md, GAP_AUDIT.md, REMEDIATION_PROMPT.md, diagrams, audit.json.",
    )
    audit_cmd.add_argument(
        "--zip",
        dest="zip_path",
        default=None,
        help="Write complete audit bundle to a .zip archive.",
    )
    audit_cmd.add_argument(
        "--ai",
        action="store_true",
        help="Enable optional live LLM semantic review when a provider is configured.",
    )
    audit_cmd.add_argument("--provider", default=None, help="Optional LLM provider override.")
    audit_cmd.add_argument("--model", default=None, help="Optional LLM model override.")
    audit_cmd.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity.",
    )


def _register_spec_subparser(subparsers: argparse._SubParsersAction[Any]) -> None:
    """注册 `vibedoc spec` 子命令。"""
    spec_cmd = subparsers.add_parser(
        "spec",
        help="Generate an AI-agent-ready Spec Pack (SPEC.md, AGENTS.md, TASKS.md, diagrams).",
    )
    spec_cmd.add_argument(
        "idea",
        help="Product idea text, or '-' to read the idea from stdin.",
    )
    spec_cmd.add_argument(
        "--stack",
        choices=STACK_CHOICES,
        default="auto",
        help="Target stack preset.",
    )
    spec_cmd.add_argument(
        "--lang",
        choices=LANG_CHOICES,
        default="en",
        help="Output language.",
    )
    spec_cmd.add_argument(
        "--reference-url",
        default="",
        help="Optional public documentation URL (SSRF-guarded).",
    )
    spec_cmd.add_argument(
        "--out-dir",
        default=None,
        help="Directory to write SPEC.md, AGENTS.md, TASKS.md, PLAN.md, diagrams, spec.json.",
    )
    spec_cmd.add_argument(
        "--zip",
        dest="zip_path",
        default=None,
        help="Write complete Spec Pack bundle to a .zip archive.",
    )
    spec_cmd.add_argument(
        "--offline",
        action="store_true",
        help="Force deterministic zero-key offline generation.",
    )
    spec_cmd.add_argument("--provider", default=None, help="Optional LLM provider override.")
    spec_cmd.add_argument("--model", default=None, help="Optional LLM model override.")


def _register_mcp_subparser(subparsers: argparse._SubParsersAction[Any]) -> None:
    """注册 `vibedoc mcp` 子命令。"""
    subparsers.add_parser(
        "mcp",
        help="Launch the zero-dependency stdio JSON-RPC 2.0 MCP server.",
    )


def _register_serve_subparser(subparsers: argparse._SubParsersAction[Any]) -> None:
    """注册 `vibedoc serve` 子命令。"""
    serve_cmd = subparsers.add_parser(
        "serve",
        help="Launch the VibeDoc FastAPI Web Studio server.",
    )
    serve_cmd.add_argument("--host", default=None, help="Bind host (defaults to HOST or 0.0.0.0).")
    serve_cmd.add_argument("--port", type=int, default=None, help="Bind port (defaults to PORT or 7860).")
    serve_cmd.add_argument("--reload", action="store_true", help="Enable Uvicorn auto-reload.")


def _resolve_sample_code(sample_alias: str) -> Tuple[str, str]:
    """从 vibedoc.samples 解析内置示例名称与源码文本。"""
    from vibedoc import samples as sample_mod

    candidates = SAMPLE_KEY_CANDIDATES.get(sample_alias, (sample_alias,))
    for key in candidates:
        sample_obj = sample_mod.get_sample(key)
        if sample_obj is not None:
            return _extract_sample_fields(sample_obj, key)

    # 兼容字典遍历按前缀模糊查找
    for key, item in getattr(sample_mod, "SAMPLES", {}).items():
        if sample_alias in key.lower():
            return _extract_sample_fields(item, key)

    raise ValueError(f"未找到内置示例 '{sample_alias}'")


def _extract_sample_fields(sample_obj: Any, fallback_name: str) -> Tuple[str, str]:
    """兼容字典或 dataclass 结构的示例对象，提取 (project_name, code)。"""
    if isinstance(sample_obj, dict):
        code = str(sample_obj.get("code") or "")
        name = str(sample_obj.get("project_name") or sample_obj.get("name") or fallback_name)
        return name, code
    if isinstance(sample_obj, str):
        return fallback_name, sample_obj
    code = str(getattr(sample_obj, "code", ""))
    name = str(getattr(sample_obj, "project_name", None) or getattr(sample_obj, "name", fallback_name))
    return name, code


def _write_text_lf(file_path: Path, content: str) -> None:
    """统一以 UTF-8 与 LF 换行符落盘文本工件。"""
    file_path.parent.mkdir(parents=True, exist_ok=True)
    normalized = content.replace("\r\n", "\n")
    file_path.write_text(normalized, encoding="utf-8")


def _build_gap_audit_markdown(report: ArchitectureReport) -> str:
    """生成独立的 GAP_AUDIT.md 文本内容。"""
    counts = report.severity_counts
    lines = [
        f"# Gap Audit — {report.project_name}",
        "",
        f"- Health Score: **{report.score}/100**",
        f"- Mode: `{report.mode}` (`{report.provider_used}`)",
        (
            f"- Findings: critical={counts[SEVERITY_CRITICAL]}, "
            f"high={counts[SEVERITY_HIGH]}, medium={counts[SEVERITY_MEDIUM]}, "
            f"low={counts[SEVERITY_LOW]}"
        ),
        "",
    ]
    if not report.findings:
        lines.append("No deterministic gaps detected.")
        return "\n".join(lines) + "\n"

    for item in report.findings:
        endpoint = f" ({item.endpoint})" if item.endpoint else ""
        lines.append(
            f"## [{item.severity.upper()}] {item.rule_id} — {item.title}{endpoint}"
        )
        lines.append(f"- Location: `{item.file_path}:{item.line}` (`{item.source}`)")
        if item.evidence:
            lines.append(f"- Evidence: `{item.evidence}`")
        if item.fix_hint:
            lines.append(f"- Fix: {item.fix_hint}")
        lines.append("")
    return "\n".join(lines)


def _write_audit_out_dir(report: ArchitectureReport, out_dir: Path) -> None:
    """将完整后端审计报告落盘为多文件目录结构。"""
    from vibedoc.bundle_exporter import export_audit_markdown

    _write_text_lf(out_dir / "ARCHITECTURE_MAP.md", export_audit_markdown(report))
    _write_text_lf(out_dir / "GAP_AUDIT.md", _build_gap_audit_markdown(report))
    _write_text_lf(out_dir / "REMEDIATION_PROMPT.md", report.remediation_prompt or "")
    _write_text_lf(out_dir / "diagrams" / "architecture.mmd", report.mermaid_architecture or "")
    _write_text_lf(out_dir / "diagrams" / "request_flow.mmd", report.mermaid_request_flow or "")
    _write_text_lf(
        out_dir / "audit.json",
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
    )


def _write_spec_out_dir(pack: SpecPack, out_dir: Path) -> None:
    """将 Agent 规格包落盘为可直接提交到仓库的多文件结构。"""
    _write_text_lf(out_dir / "SPEC.md", pack.spec_md)
    _write_text_lf(out_dir / "AGENTS.md", pack.agents_md)
    _write_text_lf(out_dir / "TASKS.md", pack.tasks_md)
    _write_text_lf(out_dir / "PLAN.md", pack.legacy_plan_md or pack.spec_md)
    _write_text_lf(out_dir / "diagrams" / "architecture.mmd", pack.architecture_mermaid)
    _write_text_lf(out_dir / "diagrams" / "sequence.mmd", pack.sequence_mermaid)
    _write_text_lf(
        out_dir / "spec.json",
        json.dumps(pack.to_dict(), ensure_ascii=False, indent=2) + "\n",
    )


def _format_audit_stdout(report: ArchitectureReport, output_format: str) -> str:
    """按指定格式序列化审计报告用于 stdout 输出。"""
    if output_format == "json":
        return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
    if output_format == "mermaid":
        sections = [
            "%% Architecture Map",
            report.mermaid_architecture.strip(),
            "",
            "%% Request & Auth Flow",
            report.mermaid_request_flow.strip(),
        ]
        return "\n".join(sections).strip()

    from vibedoc.bundle_exporter import export_audit_markdown

    return export_audit_markdown(report)


def _handle_audit_command(args: argparse.Namespace) -> int:
    """执行 `vibedoc audit` 子命令并按 `--fail-on` 返回退出码。"""
    from vibedoc.bundle_exporter import export_audit_report_zip
    from vibedoc.gap_auditor import audit_pasted_code, audit_path

    if not args.sample and not args.target:
        raise ValueError("请提供待审计的路径/`-`，或使用 `--sample fastapi|express|hardened`。")

    llm_client = (
        load_config().create_llm_client(provider=args.provider, model=args.model)
        if args.ai
        else None
    )

    # 按来源分派：内置示例 -> 标准输入 -> 本地路径/目录/ZIP
    if args.sample:
        sample_name, sample_code = _resolve_sample_code(args.sample)
        report = audit_pasted_code(
            sample_code,
            project_name=args.project_name or sample_name,
            llm_client=llm_client,
            enable_ai=bool(args.ai),
        )
    elif args.target == STDIN_MARKER:
        pasted = sys.stdin.read()
        if not pasted.strip():
            raise ValueError("标准输入为空，无法执行审计。")
        report = audit_pasted_code(
            pasted,
            project_name=args.project_name or DEFAULT_AUDIT_PROJECT,
            llm_client=llm_client,
            enable_ai=bool(args.ai),
        )
    else:
        report = audit_path(
            args.target,
            project_name=args.project_name,
            llm_client=llm_client,
            enable_ai=bool(args.ai),
        )

    if args.out_dir:
        _write_audit_out_dir(report, Path(args.out_dir))
    if args.zip_path:
        zip_target = Path(args.zip_path)
        zip_target.parent.mkdir(parents=True, exist_ok=True)
        zip_target.write_bytes(export_audit_report_zip(report))

    print(_format_audit_stdout(report, args.output_format))

    if args.fail_on and report.has_findings_at_or_above(args.fail_on):
        print(
            f"[VibeDoc Gate] Failed: findings at or above '{args.fail_on}' "
            f"(score={report.score}/100).",
            file=sys.stderr,
        )
        return EXIT_GATE_FAILED
    return EXIT_OK


def _handle_spec_command(args: argparse.Namespace) -> int:
    """执行 `vibedoc spec` 子命令并输出结果或落盘规格包。"""
    from vibedoc.bundle_exporter import export_spec_pack_zip
    from vibedoc.spec_generator import generate_spec_pack

    raw_idea = sys.stdin.read() if args.idea == STDIN_MARKER else args.idea
    if not raw_idea.strip():
        raise ValueError("产品创意不能为空。")

    enable_ai = not bool(args.offline)
    effective_provider = PROVIDER_OFFLINE if args.offline else args.provider
    llm_client = load_config().create_llm_client(
        provider=effective_provider,
        model=args.model,
    )

    pack = generate_spec_pack(
        idea=raw_idea,
        stack=args.stack,
        language=args.lang,
        reference_url=args.reference_url,
        llm_client=llm_client,
        enable_ai=enable_ai,
    )

    if args.out_dir:
        _write_spec_out_dir(pack, Path(args.out_dir))
    if args.zip_path:
        zip_target = Path(args.zip_path)
        zip_target.parent.mkdir(parents=True, exist_ok=True)
        zip_target.write_bytes(export_spec_pack_zip(pack))

    if args.out_dir or args.zip_path:
        summary = {
            "project_name": pack.project_name,
            "mode": pack.mode,
            "provider_used": pack.provider_used,
            "slices": len(pack.slices),
            "out_dir": args.out_dir,
            "zip": args.zip_path,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"{pack.spec_md}\n\n---\n\n{pack.agents_md}\n\n---\n\n{pack.tasks_md}")
    return EXIT_OK


def _handle_serve_command(args: argparse.Namespace) -> int:
    """执行 `vibedoc serve` 启动 FastAPI Web Studio。"""
    import uvicorn

    app_cfg = load_config()
    host = args.host or app_cfg.host
    port = args.port if args.port is not None else app_cfg.port
    uvicorn.run(
        "vibedoc.web:create_app",
        host=host,
        port=port,
        factory=True,
        reload=bool(args.reload),
    )
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI 主入口函数，返回标准 POSIX 退出码。"""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "audit":
            return _handle_audit_command(args)
        if args.command == "spec":
            return _handle_spec_command(args)
        if args.command == "mcp":
            from vibedoc.mcp_server import run_stdio_server

            return run_stdio_server()
        if args.command == "serve":
            return _handle_serve_command(args)
    except (ValueError, FileNotFoundError, SecurityError, OSError) as exc:
        print(f"Error: {redact_secrets(str(exc))}", file=sys.stderr)
        return EXIT_ERROR

    parser.print_help()
    return EXIT_ERROR
