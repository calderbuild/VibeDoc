"""
VibeDoc v2.0 规格包与架构审计报告导出器

负责将 SpecPack 与 ArchitectureReport 导出为结构化 .zip 压缩包、
单文件 Markdown 以及防 XSS 的自包含 Mermaid v11 HTML 报告。
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from datetime import datetime, timezone
from typing import Sequence

import markdown

from vibedoc.mermaid_renderer import (
    build_architecture_flowchart,
    build_request_sequence_diagram,
    sanitize_mermaid_code,
)
from vibedoc.models import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    ArchitectureReport,
    AuditFinding,
    SpecPack,
)
from vibedoc.security import escape_html, is_safe_link, redact_secrets

# Mermaid v11 与导出常量
MERMAID_CDN_URL = "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js"
MERMAID_SECURITY_LEVEL = "strict"
VIBEDOC_GENERATOR_LABEL = "VibeDoc v2.0"

# ZIP 内标准文件名常量
SPEC_ZIP_FILES = {
    "spec": "SPEC.md",
    "agents": "AGENTS.md",
    "tasks": "TASKS.md",
    "plan": "PLAN.md",
    "arch_mmd": "diagrams/architecture.mmd",
    "seq_mmd": "diagrams/sequence.mmd",
    "json": "spec.json",
}
AUDIT_ZIP_FILES = {
    "arch_map": "ARCHITECTURE_MAP.md",
    "gap_audit": "GAP_AUDIT.md",
    "remediation": "REMEDIATION_PROMPT.md",
    "arch_mmd": "diagrams/architecture.mmd",
    "flow_mmd": "diagrams/request_flow.mmd",
    "json": "audit.json",
}

# 安全 Markdown -> HTML 解析正则常量
FENCED_CODE_PATTERN = re.compile(
    r"```([A-Za-z0-9_+-]*)[ \t]*\n(.*?)\n?[ \t]*```",
    re.DOTALL,
)
INLINE_CODE_PATTERN = re.compile(r"`([^`\n]+)`")
BLOCKQUOTE_PREFIX_PATTERN = re.compile(r"^([ \t]*(?:>[ \t]?)+)(.*)$")
HTML_ATTR_URL_PATTERN = re.compile(
    r'(\b(?:href|src)\s*=\s*")([^"]*)(")',
    re.IGNORECASE,
)
SAFE_LANG_PATTERN = re.compile(r"[^A-Za-z0-9_-]")
FENCE_TOKEN_PREFIX = "VIBEDOCFENCE"
INLINE_TOKEN_PREFIX = "VIBEDOCINLINE"
TOKEN_SUFFIX = "ENDTOKEN"

SEVERITY_DISPLAY_ORDER: tuple[str, ...] = (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
    SEVERITY_INFO,
)

# 统一技术蓝图风 HTML 样式（无渐变、无表情、支持数字等宽对齐）
BASE_HTML_STYLES = """
:root {
  --canvas: #f7f6f2;
  --surface: #ffffff;
  --border: #dfe3ea;
  --ink: #12161f;
  --muted: #5b6475;
  --accent: #1d4ed8;
  --critical: #dc2626;
  --high: #ea580c;
  --medium: #ca8a04;
  --low: #2563eb;
  --healthy: #059669;
  --code-bg: #111827;
  --code-fg: #e5e7eb;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
    "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  background: var(--canvas);
  color: var(--ink);
  line-height: 1.65;
  padding: 24px 16px;
}
.container {
  max-width: 980px;
  margin: 0 auto;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 32px;
}
.doc-header {
  border-bottom: 2px solid var(--accent);
  padding-bottom: 18px;
  margin-bottom: 28px;
}
.doc-header h1 {
  font-size: 1.85rem;
  font-weight: 700;
  color: var(--ink);
  margin-bottom: 10px;
}
.meta-row {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  font-size: 0.88rem;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.meta-pill {
  background: var(--canvas);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 3px 10px;
}
.metrics-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 12px;
  margin: 18px 0 26px;
}
.metric-card {
  background: var(--canvas);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
}
.metric-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }
.metric-value {
  font-size: 1.45rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  margin-top: 2px;
}
.section { margin-top: 28px; }
.section h2, .markdown-body h2 {
  font-size: 1.3rem;
  border-bottom: 1px solid var(--border);
  padding-bottom: 6px;
  margin: 22px 0 12px;
}
.markdown-body h1 { font-size: 1.55rem; margin: 20px 0 12px; }
.markdown-body h3 { font-size: 1.08rem; margin: 16px 0 8px; }
.markdown-body p { margin-bottom: 12px; }
.markdown-body ul, .markdown-body ol { margin: 0 0 12px 22px; }
.markdown-body li { margin-bottom: 5px; }
.markdown-body blockquote {
  border-left: 3px solid var(--accent);
  padding-left: 12px;
  color: var(--muted);
  margin: 12px 0;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.88em;
  background: #f1f5f9;
  padding: 2px 5px;
  border-radius: 4px;
}
pre {
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 14px 16px;
  border-radius: 8px;
  overflow-x: auto;
  margin: 12px 0;
}
pre code { background: transparent; color: inherit; padding: 0; }
table {
  width: 100%;
  border-collapse: collapse;
  margin: 12px 0 18px;
  font-size: 0.92rem;
}
th, td {
  border: 1px solid var(--border);
  padding: 8px 10px;
  text-align: left;
  vertical-align: top;
}
th { background: var(--canvas); font-weight: 600; }
.mermaid-card {
  background: #fcfcfd;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px;
  margin: 14px 0;
  overflow-x: auto;
}
.mermaid { text-align: center; }
.badge {
  display: inline-block;
  font-size: 0.76rem;
  font-weight: 700;
  text-transform: uppercase;
  padding: 2px 8px;
  border-radius: 4px;
  color: #ffffff;
}
.badge-critical { background: var(--critical); }
.badge-high { background: var(--high); }
.badge-medium { background: var(--medium); }
.badge-low { background: var(--low); }
.badge-info { background: var(--muted); }
.badge-healthy { background: var(--healthy); }
.doc-footer {
  margin-top: 32px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  font-size: 0.84rem;
  color: var(--muted);
  text-align: center;
}
@media print { body { background: #ffffff; padding: 0; } .container { border: none; } }
"""


def _utc_timestamp() -> str:
    """返回标准 UTC ISO-8601 时间戳（精确到秒）。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _escape_non_blockquote_angles(text: str) -> str:
    """转义正文中的所有 HTML 尖括号，同时保留 Markdown 引用行首的 > 语法。"""
    escaped_lines: list[str] = []
    for line in text.split("\n"):
        bq_match = BLOCKQUOTE_PREFIX_PATTERN.match(line)
        if bq_match:
            prefix, rest = bq_match.group(1), bq_match.group(2)
            safe_rest = rest.replace("<", "&lt;").replace(">", "&gt;")
            escaped_lines.append(f"{prefix}{safe_rest}")
        else:
            escaped_lines.append(line.replace("<", "&lt;").replace(">", "&gt;"))
    return "\n".join(escaped_lines)


def _sanitize_html_link_attributes(html_fragment: str) -> str:
    """过滤 Markdown 生成的危险链接协议，仅放行站内锚点与 http/https。"""

    def _replacer(match: re.Match[str]) -> str:
        prefix, url, suffix = match.groups()
        cleaned = url.strip()
        if cleaned.startswith("#") or is_safe_link(cleaned):
            return f"{prefix}{escape_html(cleaned)}{suffix}"
        return f"{prefix}#{suffix}"

    return HTML_ATTR_URL_PATTERN.sub(_replacer, html_fragment)


def _restore_code_tokens(
    html_fragment: str,
    fenced_blocks: Sequence[tuple[str, str]],
    inline_spans: Sequence[str],
) -> str:
    """回填已转义的代码块与 Mermaid 图表容器，阻断任意 HTML/JS 注入。"""
    restored = html_fragment
    for idx, code in enumerate(inline_spans):
        token = f"{INLINE_TOKEN_PREFIX}{idx}{TOKEN_SUFFIX}"
        restored = restored.replace(token, f"<code>{escape_html(code)}</code>")

    for idx, (lang, body) in enumerate(fenced_blocks):
        token = f"{FENCE_TOKEN_PREFIX}{idx}{TOKEN_SUFFIX}"
        if lang == "mermaid":
            sanitized = sanitize_mermaid_code(body)
            block_html = f'<div class="mermaid">{escape_html(sanitized)}</div>'
        else:
            safe_lang = SAFE_LANG_PATTERN.sub("", lang) or "text"
            block_html = (
                f'<pre><code class="language-{safe_lang}">'
                f"{escape_html(body)}</code></pre>"
            )
        restored = restored.replace(f"<p>{token}</p>", block_html)
        restored = restored.replace(token, block_html)
    return restored


def render_markdown_to_safe_html(markdown_text: str) -> str:
    """将 Markdown 安全转换为 HTML：转义原始标签、净化危险链接并将 Mermaid 转为渲染容器。"""
    normalized = (markdown_text or "").replace("\r\n", "\n").replace("\r", "\n")
    fenced_blocks: list[tuple[str, str]] = []
    inline_spans: list[str] = []

    def _stash_fence(match: re.Match[str]) -> str:
        lang = (match.group(1) or "").strip().lower()
        body = match.group(2)
        idx = len(fenced_blocks)
        fenced_blocks.append((lang, body))
        return f"\n\n{FENCE_TOKEN_PREFIX}{idx}{TOKEN_SUFFIX}\n\n"

    def _stash_inline(match: re.Match[str]) -> str:
        idx = len(inline_spans)
        inline_spans.append(match.group(1))
        return f"{INLINE_TOKEN_PREFIX}{idx}{TOKEN_SUFFIX}"

    # 先提取围栏块和行内代码，再转义正文原始 HTML，避免代码片段被双重转义
    with_fence_tokens = FENCED_CODE_PATTERN.sub(_stash_fence, normalized)
    with_all_tokens = INLINE_CODE_PATTERN.sub(_stash_inline, with_fence_tokens)
    safe_markdown = _escape_non_blockquote_angles(with_all_tokens)

    converter = markdown.Markdown(
        extensions=[
            "markdown.extensions.tables",
            "markdown.extensions.sane_lists",
            "markdown.extensions.toc",
        ]
    )
    rendered = converter.convert(safe_markdown)
    rendered = _sanitize_html_link_attributes(rendered)
    return _restore_code_tokens(rendered, fenced_blocks, inline_spans)


def _mermaid_init_script() -> str:
    """生成 Mermaid v11 严格安全模式初始化脚本片段。"""
    return (
        f'<script src="{MERMAID_CDN_URL}"></script>\n'
        "    <script>\n"
        "        document.addEventListener('DOMContentLoaded', function() {\n"
        "            if (typeof mermaid !== 'undefined') {\n"
        "                mermaid.initialize({\n"
        "                    startOnLoad: true,\n"
        "                    theme: 'neutral',\n"
        f"                    securityLevel: '{MERMAID_SECURITY_LEVEL}',\n"
        "                    flowchart: { useMaxWidth: true }\n"
        "                });\n"
        "            }\n"
        "        });\n"
        "    </script>"
    )


def _ensure_report_diagrams(report: ArchitectureReport) -> tuple[str, str]:
    """确保审计报告包含语法合法的架构图与请求时序图。"""
    arch = sanitize_mermaid_code(report.mermaid_architecture)
    if not arch:
        arch = build_architecture_flowchart(
            report.routes,
            report.models,
            report.auth_mechanisms,
            report.externals,
            report.project_name,
        )
    flow = sanitize_mermaid_code(report.mermaid_request_flow)
    if not flow:
        flow = build_request_sequence_diagram(
            report.routes,
            report.auth_mechanisms,
            report.models,
            report.externals,
        )
    return arch, flow


def _format_routes_table_md(report: ArchitectureReport) -> str:
    """将检测到的路由列表格式化为 Markdown 表格。"""
    if not report.routes:
        return "_No HTTP routes detected._"
    rows = [
        "| Method | Path | Handler | Auth Guard | Validators | Location |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for route in report.routes:
        auth = ", ".join(route.auth_guards) if route.auth_guards else "None"
        vals = ", ".join(route.validators) if route.validators else "None"
        rows.append(
            f"| `{route.method}` | `{route.path}` | `{route.handler_name}` "
            f"| {auth} | {vals} | `{route.file_path}:{route.line}` |"
        )
    return "\n".join(rows)


def _format_components_md(report: ArchitectureReport) -> str:
    """将模型、鉴权机制与外部依赖格式化为 Markdown 章节。"""
    sections: list[str] = []

    if report.models:
        model_lines = [
            "### Data Models",
            "| Name | Kind | Fields | Location |",
            "| --- | --- | --- | --- |",
        ]
        for model in report.models:
            fields = ", ".join(model.fields[:8]) or "-"
            model_lines.append(
                f"| `{model.name}` | `{model.kind}` | {fields} "
                f"| `{model.file_path}:{model.line}` |"
            )
        sections.append("\n".join(model_lines))

    if report.auth_mechanisms:
        auth_lines = ["### Auth Mechanisms"]
        for auth in report.auth_mechanisms:
            detail = f" ({auth.details})" if auth.details else ""
            auth_lines.append(
                f"- `{auth.kind}` `{auth.name}` at `{auth.file_path}:{auth.line}`{detail}"
            )
        sections.append("\n".join(auth_lines))

    if report.externals:
        ext_lines = ["### External Integrations"]
        for ext in report.externals:
            timeout_note = "timeout configured" if ext.has_timeout else "NO TIMEOUT"
            ext_lines.append(
                f"- `{ext.service}` ({ext.kind}, {timeout_note}) at `{ext.file_path}:{ext.line}`"
            )
        sections.append("\n".join(ext_lines))

    return "\n\n".join(sections) if sections else "_No models, auth guards, or external calls detected._"


def export_architecture_map_markdown(report: ArchitectureReport) -> str:
    """生成 ARCHITECTURE_MAP.md，涵盖系统概览、Mermaid 架构图与接口/组件清册。"""
    arch_mmd, flow_mmd = _ensure_report_diagrams(report)
    frameworks = ", ".join(report.detected_frameworks) or "Unknown"
    return f"""# {report.project_name} — Architecture Map

- **Health Score**: {report.score}/100
- **Detected Frameworks**: {frameworks}
- **Files Scanned**: {report.files_scanned}
- **Routes / Models / Auth / Externals**: {len(report.routes)} / {len(report.models)} / {len(report.auth_mechanisms)} / {len(report.externals)}
- **Analysis Mode**: `{report.mode}` (`{report.provider_used}`)

## System Architecture

```mermaid
{arch_mmd}
```

## Request & Auth Flow

```mermaid
{flow_mmd}
```

## API Routes

{_format_routes_table_md(report)}

## Components & Dependencies

{_format_components_md(report)}
""".strip()


def _sorted_findings(findings: Sequence[AuditFinding]) -> list[AuditFinding]:
    """按严重级别降序、文件路径与行号升序排列审计发现。"""
    return sorted(
        findings,
        key=lambda f: (-f.severity_rank, f.file_path, f.line, f.rule_id),
    )


def export_gap_audit_markdown(report: ArchitectureReport) -> str:
    """生成 GAP_AUDIT.md，按严重级别汇总安全与可靠性缺口及修复建议。"""
    counts = report.severity_counts
    ordered = _sorted_findings(report.findings)

    lines: list[str] = [
        f"# {report.project_name} — Gap Audit Report",
        "",
        f"- **Health Score**: {report.score}/100",
        (
            f"- **Findings**: Critical {counts.get(SEVERITY_CRITICAL, 0)} | "
            f"High {counts.get(SEVERITY_HIGH, 0)} | "
            f"Medium {counts.get(SEVERITY_MEDIUM, 0)} | "
            f"Low {counts.get(SEVERITY_LOW, 0)} | "
            f"Info {counts.get(SEVERITY_INFO, 0)}"
        ),
        "",
    ]

    if not ordered:
        lines.append("No architectural or security gaps detected across scanned sources.")
        return "\n".join(lines)

    for finding in ordered:
        endpoint_part = f" (`{finding.endpoint}`)" if finding.endpoint else ""
        safe_evidence = redact_secrets(finding.evidence)
        lines.extend(
            [
                f"## [{finding.severity.upper()}] {finding.rule_id}: {finding.title}",
                "",
                f"- **Location**: `{finding.file_path}:{finding.line}`{endpoint_part}",
                f"- **Category / Source**: `{finding.category}` / `{finding.source}`",
                f"- **Evidence**: `{safe_evidence or 'N/A'}`",
                f"- **Fix Hint**: {finding.fix_hint or 'Review and harden this boundary.'}",
                "",
            ]
        )
    return "\n".join(lines).strip()


def _resolve_remediation_prompt(report: ArchitectureReport) -> str:
    """返回报告内置修复提示词，若为空则基于发现列表动态合成。"""
    if report.remediation_prompt.strip():
        return redact_secrets(report.remediation_prompt.strip())

    ordered = _sorted_findings(report.findings)
    if not ordered:
        return (
            f"# Remediation Prompt — {report.project_name}\n\n"
            "No blocking gaps detected. Maintain current auth guards, schema validation, "
            "explicit outbound timeouts, and regression tests."
        )

    items = [
        f"- [{f.severity.upper()}] `{f.rule_id}` at `{f.file_path}:{f.line}`: "
        f"{f.title}. Fix: {f.fix_hint}"
        for f in ordered
    ]
    return "\n".join(
        [
            f"# Remediation Prompt — {report.project_name}",
            "",
            "Fix the following verified backend gaps in strict severity order without breaking existing API contracts:",
            "",
            *items,
            "",
            "After fixing, add regression tests covering each finding and re-run VibeDoc audit.",
        ]
    )


def export_audit_markdown(report: ArchitectureReport) -> str:
    """导出包含架构地图、缺口审计与修复提示词的完整单文件 Markdown 报告。"""
    arch_map = export_architecture_map_markdown(report)
    gap_audit = export_gap_audit_markdown(report)
    remediation = _resolve_remediation_prompt(report)
    return f"""{arch_map}

---

{gap_audit}

---

## Agent Remediation Prompt

{remediation}
""".strip()


def _resolve_spec_plan_md(spec: SpecPack) -> str:
    """获取 SpecPack 的汇总 PLAN.md，若未填充则自动拼接各部件。"""
    if spec.legacy_plan_md.strip():
        return spec.legacy_plan_md.strip()
    arch = sanitize_mermaid_code(spec.architecture_mermaid)
    seq = sanitize_mermaid_code(spec.sequence_mermaid)
    return f"""# {spec.project_name} — Unified Plan

{spec.spec_md}

## Architecture Diagram

```mermaid
{arch}
```

## Sequence Diagram

```mermaid
{seq}
```

{spec.tasks_md}

{spec.agents_md}
""".strip()


def export_spec_pack_zip(spec: SpecPack) -> bytes:
    """将 SpecPack 打包为内存 .zip 文件（含 SPEC/AGENTS/TASKS/PLAN/diagrams/spec.json）。"""
    arch_mmd = sanitize_mermaid_code(spec.architecture_mermaid)
    seq_mmd = sanitize_mermaid_code(spec.sequence_mermaid)
    plan_md = _resolve_spec_plan_md(spec)
    spec_json = json.dumps(spec.to_dict(), ensure_ascii=False, indent=2)

    entries: dict[str, str] = {
        SPEC_ZIP_FILES["spec"]: spec.spec_md,
        SPEC_ZIP_FILES["agents"]: spec.agents_md,
        SPEC_ZIP_FILES["tasks"]: spec.tasks_md,
        SPEC_ZIP_FILES["plan"]: plan_md,
        SPEC_ZIP_FILES["arch_mmd"]: arch_mmd,
        SPEC_ZIP_FILES["seq_mmd"]: seq_mmd,
        SPEC_ZIP_FILES["json"]: spec_json,
    }
    return _build_utf8_zip(entries)


def export_audit_report_zip(report: ArchitectureReport) -> bytes:
    """将 ArchitectureReport 打包为内存 .zip 文件（含架构图、缺口报告、修复提示词与 JSON）。"""
    arch_mmd, flow_mmd = _ensure_report_diagrams(report)
    audit_json = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)

    entries: dict[str, str] = {
        AUDIT_ZIP_FILES["arch_map"]: export_architecture_map_markdown(report),
        AUDIT_ZIP_FILES["gap_audit"]: export_gap_audit_markdown(report),
        AUDIT_ZIP_FILES["remediation"]: _resolve_remediation_prompt(report),
        AUDIT_ZIP_FILES["arch_mmd"]: arch_mmd,
        AUDIT_ZIP_FILES["flow_mmd"]: flow_mmd,
        AUDIT_ZIP_FILES["json"]: audit_json,
    }
    return _build_utf8_zip(entries)


def _build_utf8_zip(entries: dict[str, str]) -> bytes:
    """将路径->文本映射写入紧凑的内存 ZIP 字节流。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, text in entries.items():
            archive.writestr(path, (text or "").encode("utf-8"))
    buffer.seek(0)
    return buffer.getvalue()


def export_spec_html(spec: SpecPack) -> str:
    """将 SpecPack 导出为防 XSS 且支持 Mermaid v11 严格渲染的单文件 HTML。"""
    safe_title = escape_html(spec.project_name or "VibeDoc Spec Pack")
    safe_stack = escape_html(spec.stack)
    safe_lang = escape_html(spec.language)
    safe_mode = escape_html(f"{spec.mode} ({spec.provider_used})")
    arch_mmd = escape_html(sanitize_mermaid_code(spec.architecture_mermaid))
    seq_mmd = escape_html(sanitize_mermaid_code(spec.sequence_mermaid))

    spec_html = render_markdown_to_safe_html(spec.spec_md)
    tasks_html = render_markdown_to_safe_html(spec.tasks_md)
    agents_html = render_markdown_to_safe_html(spec.agents_md)
    generated_at = escape_html(_utc_timestamp())

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{safe_title} — Spec Pack</title>
    <meta name="generator" content="{VIBEDOC_GENERATOR_LABEL}">
    <style>{BASE_HTML_STYLES}</style>
    {_mermaid_init_script()}
</head>
<body>
    <div class="container">
        <header class="doc-header">
            <h1>{safe_title}</h1>
            <div class="meta-row">
                <span class="meta-pill">Stack: {safe_stack}</span>
                <span class="meta-pill">Language: {safe_lang}</span>
                <span class="meta-pill">Mode: {safe_mode}</span>
                <span class="meta-pill">Slices: {len(spec.slices)}</span>
            </div>
        </header>

        <section class="section markdown-body">
            {spec_html}
        </section>

        <section class="section">
            <h2>Architecture &amp; Sequence Diagrams</h2>
            <div class="mermaid-card">
                <div class="mermaid">{arch_mmd}</div>
            </div>
            <div class="mermaid-card">
                <div class="mermaid">{seq_mmd}</div>
            </div>
        </section>

        <section class="section markdown-body">
            {tasks_html}
        </section>

        <section class="section markdown-body">
            {agents_html}
        </section>

        <footer class="doc-footer">
            Generated by {VIBEDOC_GENERATOR_LABEL} at {generated_at}
        </footer>
    </div>
</body>
</html>"""


def _render_findings_table_html(findings: Sequence[AuditFinding]) -> str:
    """渲染审计发现 HTML 表格，所有不可信字段均严格转义与脱敏。"""
    ordered = _sorted_findings(findings)
    if not ordered:
        return '<p><span class="badge badge-healthy">CLEAN</span> No gaps detected.</p>'

    rows: list[str] = [
        "<table><thead><tr>"
        "<th>Severity</th><th>Rule</th><th>Title &amp; Fix Hint</th>"
        "<th>Location</th><th>Evidence</th>"
        "</tr></thead><tbody>"
    ]
    for finding in ordered:
        sev = escape_html(finding.severity)
        loc = escape_html(f"{finding.file_path}:{finding.line}")
        endpoint = f"<br><code>{escape_html(finding.endpoint)}</code>" if finding.endpoint else ""
        evidence = escape_html(redact_secrets(finding.evidence))
        title = escape_html(finding.title)
        fix_hint = escape_html(finding.fix_hint)
        rows.append(
            "<tr>"
            f'<td><span class="badge badge-{sev}">{sev}</span></td>'
            f"<td><code>{escape_html(finding.rule_id)}</code></td>"
            f"<td><strong>{title}</strong><br>{fix_hint}</td>"
            f"<td><code>{loc}</code>{endpoint}</td>"
            f"<td><code>{evidence}</code></td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def _render_routes_table_html(report: ArchitectureReport) -> str:
    """渲染后端路由 HTML 表格。"""
    if not report.routes:
        return "<p>No HTTP routes detected.</p>"

    rows = [
        "<table><thead><tr>"
        "<th>Method</th><th>Path</th><th>Handler</th><th>Auth</th><th>Validators</th><th>Location</th>"
        "</tr></thead><tbody>"
    ]
    for route in report.routes:
        auth_text = ", ".join(route.auth_guards) if route.auth_guards else "Unprotected"
        val_text = ", ".join(route.validators) if route.validators else "None"
        rows.append(
            "<tr>"
            f"<td><code>{escape_html(route.method)}</code></td>"
            f"<td><code>{escape_html(route.path)}</code></td>"
            f"<td><code>{escape_html(route.handler_name)}</code></td>"
            f"<td>{escape_html(auth_text)}</td>"
            f"<td>{escape_html(val_text)}</td>"
            f"<td><code>{escape_html(f'{route.file_path}:{route.line}')}</code></td>"
            "</tr>"
        )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def export_audit_html(report: ArchitectureReport) -> str:
    """将 ArchitectureReport 导出为防 XSS 且支持 Mermaid v11 严格渲染的单文件 HTML。"""
    safe_title = escape_html(report.project_name or "Backend Architecture Audit")
    frameworks = escape_html(", ".join(report.detected_frameworks) or "Unknown")
    mode_label = escape_html(f"{report.mode} ({report.provider_used})")
    arch_mmd, flow_mmd = _ensure_report_diagrams(report)
    counts = report.severity_counts
    remediation_text = escape_html(_resolve_remediation_prompt(report))
    generated_at = escape_html(_utc_timestamp())

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{safe_title} — Architecture &amp; Gap Audit</title>
    <meta name="generator" content="{VIBEDOC_GENERATOR_LABEL}">
    <style>{BASE_HTML_STYLES}</style>
    {_mermaid_init_script()}
</head>
<body>
    <div class="container">
        <header class="doc-header">
            <h1>{safe_title} — Architecture &amp; Gap Audit</h1>
            <div class="meta-row">
                <span class="meta-pill">Frameworks: {frameworks}</span>
                <span class="meta-pill">Files: {report.files_scanned}</span>
                <span class="meta-pill">Mode: {mode_label}</span>
            </div>
        </header>

        <section class="metrics-grid">
            <div class="metric-card">
                <div class="metric-label">Health Score</div>
                <div class="metric-value">{report.score}/100</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Routes</div>
                <div class="metric-value">{len(report.routes)}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Critical / High</div>
                <div class="metric-value">{counts.get(SEVERITY_CRITICAL, 0)} / {counts.get(SEVERITY_HIGH, 0)}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Medium / Low</div>
                <div class="metric-value">{counts.get(SEVERITY_MEDIUM, 0)} / {counts.get(SEVERITY_LOW, 0)}</div>
            </div>
        </section>

        <section class="section">
            <h2>Architecture Map &amp; Request Flow</h2>
            <div class="mermaid-card">
                <div class="mermaid">{escape_html(arch_mmd)}</div>
            </div>
            <div class="mermaid-card">
                <div class="mermaid">{escape_html(flow_mmd)}</div>
            </div>
        </section>

        <section class="section">
            <h2>Gap Audit Findings</h2>
            {_render_findings_table_html(report.findings)}
        </section>

        <section class="section">
            <h2>Detected Routes</h2>
            {_render_routes_table_html(report)}
        </section>

        <section class="section">
            <h2>Agent Remediation Prompt</h2>
            <pre><code>{remediation_text}</code></pre>
        </section>

        <footer class="doc-footer">
            Generated by {VIBEDOC_GENERATOR_LABEL} at {generated_at}
        </footer>
    </div>
</body>
</html>"""
