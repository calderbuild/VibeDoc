"""Tests for Spec Pack generation, Mermaid v11 sanitization, and multi-format exporters."""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any

import pytest
from docx import Document

from export_manager import export_manager
from vibedoc.bundle_exporter import (
    AUDIT_ZIP_FILES,
    SPEC_ZIP_FILES,
    export_audit_html,
    export_audit_markdown,
    export_audit_report_zip,
    export_spec_html,
    export_spec_pack_zip,
)
from vibedoc.gap_auditor import audit_pasted_code
from vibedoc.llm_client import LLMResponse
from vibedoc.mermaid_renderer import (
    sanitize_markdown_mermaid_blocks,
    sanitize_mermaid_code,
    validate_mermaid_syntax,
)
from vibedoc.models import MODE_AI_ENHANCED, MODE_DETERMINISTIC
from vibedoc.samples import SAMPLE_FASTAPI_SAAS
from vibedoc.spec_generator import (
    OUTPUT_LANGUAGES,
    STACK_PRESETS,
    generate_spec_pack,
    refine_idea,
)


@pytest.mark.parametrize("stack", list(STACK_PRESETS.keys()))
@pytest.mark.parametrize("language", list(OUTPUT_LANGUAGES.keys()))
def test_offline_spec_pack_across_all_presets_and_languages(
    stack: str, language: str
) -> None:
    pack = generate_spec_pack(
        idea="Build a multi-tenant webhook relay with HMAC verification and retry queue",
        stack=stack,
        language=language,
        enable_ai=False,
    )
    assert pack.mode == MODE_DETERMINISTIC
    assert pack.provider_used == "offline"
    assert pack.language == language
    assert 4 <= len(pack.slices) <= 6
    assert len(pack.agents_md.splitlines()) < 150
    assert pack.spec_md.strip()
    assert pack.tasks_md.strip()
    assert pack.legacy_plan_md.strip()

    ok_arch, arch_err = validate_mermaid_syntax(pack.architecture_mermaid)
    ok_seq, seq_err = validate_mermaid_syntax(pack.sequence_mermaid)
    assert ok_arch, arch_err
    assert ok_seq, seq_err


def test_auto_stack_detection_and_ssrf_reference_url_guard() -> None:
    cli_pack = generate_spec_pack(
        idea="Build a Python CLI and stdio MCP server for database schema inspection",
        stack="auto",
        enable_ai=False,
    )
    assert cli_pack.stack == "python_cli_mcp"

    go_pack = generate_spec_pack(
        idea="Build a Golang gRPC telemetry collector with React dashboard",
        stack="auto",
        enable_ai=False,
    )
    assert go_pack.stack == "go_react"

    ssrf_pack = generate_spec_pack(
        idea="Build an invoice ledger API with idempotent billing retries",
        reference_url="http://127.0.0.1:8000/internal-docs",
        enable_ai=False,
    )
    assert "security policy" in ssrf_pack.reference_summary.lower()


class _StubSpecLLM:
    def __init__(self, content: str = "", ok: bool = True, exc: Exception | None = None) -> None:
        self._content = content
        self._ok = ok
        self._exc = exc

    def is_live(self) -> bool:
        return True

    def complete(self, system_prompt: str, user_prompt: str, **kwargs: Any) -> LLMResponse:
        if self._exc is not None:
            raise self._exc
        return LLMResponse(
            ok=self._ok,
            content=self._content,
            provider="deepseek",
            model="deepseek-chat",
            latency_ms=35,
            is_live=True,
        )


def test_mocked_ai_spec_pack_json_compaction_and_mermaid_fallback() -> None:
    oversized_agents = "\n".join(f"- rule line {i}" for i in range(200))
    payload = {
        "project_name": "Relay Engine Pro",
        "spec_md": "# Relay Engine Pro\n\n## 1. Problem\nReliable webhook delivery.",
        "agents_md": oversized_agents,
        "architecture_mermaid": "NOT_VALID_MERMAID_AT_ALL",
        "sequence_mermaid": "sequenceDiagram\n    Client->>API: POST /webhooks\n    API-->>Client: 202 Accepted",
        "slices": [
            {
                "id": f"S{i}",
                "title": f"Slice {i}",
                "goal": f"Deliver slice {i}",
                "files_to_touch": [f"api/s{i}.py"],
                "acceptance_criteria": [f"Slice {i} passes"],
                "verification_cmd": "pytest -q",
                "agent_prompt": f"Implement S{i}",
            }
            for i in range(1, 5)
        ],
    }
    pack = generate_spec_pack(
        idea="Build a multi-tenant webhook relay with retry queue",
        llm_client=_StubSpecLLM(content=json.dumps(payload)),
        enable_ai=True,
    )
    assert pack.mode == MODE_AI_ENHANCED
    assert pack.provider_used == "deepseek:deepseek-chat"
    assert pack.project_name == "Relay Engine Pro"
    assert len(pack.agents_md.splitlines()) < 150
    assert len(pack.slices) == 4
    # Invalid AI Mermaid must fall back cleanly to valid deterministic diagram
    ok_arch, errs = validate_mermaid_syntax(pack.architecture_mermaid)
    assert ok_arch, errs

    # Delimited fallback format also parses cleanly
    delimited = (
        "===PROJECT_NAME===\nDelimited App\n"
        "===SPEC_MD===\n# Delimited Spec\nBody text.\n"
        "===AGENTS_MD===\n# AGENTS.md\n- Keep concise.\n"
    )
    pack_delim = generate_spec_pack(
        idea="Build a billing webhook processor service",
        llm_client=_StubSpecLLM(content=delimited),
        enable_ai=True,
    )
    assert pack_delim.mode == MODE_AI_ENHANCED
    assert "Delimited Spec" in pack_delim.spec_md

    # Exception falls back cleanly to deterministic offline pack
    pack_fail = generate_spec_pack(
        idea="Build a billing webhook processor service",
        llm_client=_StubSpecLLM(exc=RuntimeError("upstream down")),
        enable_ai=True,
    )
    assert pack_fail.mode == MODE_DETERMINISTIC


def test_mermaid_sanitizer_idempotency_chinese_labels_and_markdown_isolation() -> None:
    raw_mermaid = (
        "flowchart TD\n"
        '    A["中文节点: /api/v1 (v2)"] -->|"请求 (JSON)"| end[结束节点]\n'
    )
    once = sanitize_mermaid_code(raw_mermaid)
    twice = sanitize_mermaid_code(once)
    assert once == twice
    assert '""' not in once
    assert "node_end" in once
    ok, errs = validate_mermaid_syntax(once)
    assert ok, errs

    md_doc = (
        "# Heading [Keep Literal] (v1)\n\n"
        "Outside paragraph with [brackets] and \"quotes\" must stay untouched.\n\n"
        "```mermaid\n"
        'flowchart LR\n    A["中文节点: /api/v1 (v2)"] --> B[服务]\n'
        "```\n\n"
        "Trailing text `arr[0]` unchanged.\n"
    )
    cleaned_md = sanitize_markdown_mermaid_blocks(md_doc)
    assert "# Heading [Keep Literal] (v1)" in cleaned_md
    assert 'Outside paragraph with [brackets] and "quotes" must stay untouched.' in cleaned_md
    assert "Trailing text `arr[0]` unchanged." in cleaned_md

    # Validator catches invalid syntax and XSS script tags
    bad_sub, errs_sub = validate_mermaid_syntax("flowchart TD\n    subgraph s1\n    A --> B")
    assert not bad_sub and any("Unclosed subgraph" in e for e in errs_sub)

    bad_xss, errs_xss = validate_mermaid_syntax("flowchart TD\n    A[<script>alert(1)</script>]")
    assert not bad_xss and any("script" in e.lower() for e in errs_xss)


def test_refine_idea_offline_and_mocked_ai() -> None:
    offline = refine_idea("Multi-tenant webhook relay with retries")
    assert "Scope" in offline
    assert "Core Loop" in offline

    live = refine_idea(
        "Multi-tenant webhook relay",
        llm_client=_StubSpecLLM(
            content="- **Scope**: Relay with key sk-live-secret-1234567890abcdef"
        ),
    )
    assert "sk-live-secret-1234567890abcdef" not in live
    assert "[REDACTED]" in live

    with pytest.raises(ValueError):
        refine_idea("hi")


def test_zip_bundles_and_html_xss_neutralization() -> None:
    spec = generate_spec_pack(
        idea='Build <script>alert("xss")</script> webhook relay [link](javascript:alert(1))',
        stack="fastapi_nextjs",
        language="bilingual",
        enable_ai=False,
    )
    spec_zip = export_spec_pack_zip(spec)
    with zipfile.ZipFile(io.BytesIO(spec_zip), "r") as zf:
        names = set(zf.namelist())
        assert names == set(SPEC_ZIP_FILES.values())
        parsed_spec_json = json.loads(zf.read("spec.json").decode("utf-8"))
        assert parsed_spec_json["project_name"] == spec.project_name

    spec_html = export_spec_html(spec)
    assert "securityLevel: 'strict'" in spec_html
    assert '<script>alert("xss")</script>' not in spec_html
    assert 'href="javascript:' not in spec_html.lower()
    assert '<a href="#">link</a>' in spec_html
    assert '<div class="mermaid">' in spec_html

    report = audit_pasted_code(SAMPLE_FASTAPI_SAAS, project_name="<img src=x onerror=alert(1)>")
    audit_zip = export_audit_report_zip(report)
    with zipfile.ZipFile(io.BytesIO(audit_zip), "r") as zf:
        names = set(zf.namelist())
        assert names == set(AUDIT_ZIP_FILES.values())
        audit_json_text = zf.read("audit.json").decode("utf-8")
        assert "sk-live-demo-jwt-secret-9988776655" not in audit_json_text

    audit_md = export_audit_markdown(report)
    assert "sk-live-demo-jwt-secret-9988776655" not in audit_md

    audit_html = export_audit_html(report)
    assert "securityLevel: 'strict'" in audit_html
    assert "<img src=x onerror=alert(1)>" not in audit_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in audit_html


def test_export_manager_html_docx_pdf_and_multi_format_with_cjk_and_xml_chars() -> None:
    md_content = (
        "# 架构方案：高可靠 Webhook 网关 <v2> & 审计\n\n"
        "正文含特殊字符：a < b & c > d，以及 <script>alert(1)</script> 和 [坏链接](javascript:alert(2))。\n\n"
        "| 模块 | 约束 | 阈值 |\n"
        "| --- | --- | --- |\n"
        "| 鉴权 | OAuth2 & JWT | < 50ms |\n"
        "| 队列 | 指数退避 | >= 3 次 |\n\n"
        "```mermaid\n"
        'flowchart TD\n    A["客户端 (Client)"] --> B["网关 & 鉴权"]\n'
        "```\n\n"
        "```python\n"
        "def check(a: int, b: int) -> bool:\n    return a < b and b > 0\n"
        "```\n"
    )
    meta = {"title": "中文架构报告 <Test & Safe>", "author": "QA"}

    html_out = export_manager.export_to_html(md_content, metadata=meta)
    assert "securityLevel: 'strict'" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "javascript:alert" not in html_out

    docx_bytes = export_manager.export_to_docx(md_content, metadata=meta)
    assert docx_bytes[:2] == b"PK"
    doc = Document(io.BytesIO(docx_bytes))
    assert len(doc.tables) == 1
    all_text = "\n".join(p.text for p in doc.paragraphs)
    assert "[mermaid]" in all_text
    assert "[python]" in all_text
    assert "中文架构报告 <Test & Safe>" in all_text

    pdf_bytes = export_manager.export_to_pdf(md_content, metadata=meta)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000

    multi_zip = export_manager.create_multi_format_export(md_content, metadata=meta)
    with zipfile.ZipFile(io.BytesIO(multi_zip), "r") as zf:
        names = zf.namelist()
        assert not any(n.startswith("ERROR_") for n in names)
        assert any(n.endswith(".md") for n in names)
        assert any(n.endswith(".html") for n in names)
        assert any(n.endswith(".docx") for n in names)
        assert any(n.endswith(".pdf") for n in names)
