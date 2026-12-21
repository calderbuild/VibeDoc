"""
VibeDoc v2.0 多格式文档导出管理器

支持 Markdown、防 XSS 的 Mermaid v11 HTML、Word (.docx)、
支持中文与 XML 安全转义的 ReportLab PDF，以及 SpecPack / ArchitectureReport ZIP 包导出。
保持 ExportManager 类与全局 export_manager 实例向后兼容。
"""

from __future__ import annotations

import io
import logging
import os
import re
import zipfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

from vibedoc.bundle_exporter import (
    BASE_HTML_STYLES,
    MERMAID_CDN_URL,
    MERMAID_SECURITY_LEVEL,
    VIBEDOC_GENERATOR_LABEL,
    export_audit_report_zip,
    export_spec_pack_zip,
    render_markdown_to_safe_html,
)
from vibedoc.mermaid_renderer import sanitize_markdown_mermaid_blocks
from vibedoc.models import ArchitectureReport, SpecPack
from vibedoc.security import escape_html

# Word 导出可选依赖
try:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Pt

    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

# PDF 导出可选依赖（基于 ReportLab，零 WeasyPrint 外部库负担）
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

WEASYPRINT_AVAILABLE = False

logger = logging.getLogger(__name__)

# 默认文档元数据与排版常量
DEFAULT_DOC_TITLE = "VibeDoc Architecture Plan"
DEFAULT_DOC_AUTHOR = "VibeDoc v2.0"
DEFAULT_BASE_FILENAME = "vibedoc_plan"
FORMAT_MARKDOWN = "markdown"
FORMAT_HTML = "html"
FORMAT_DOCX = "docx"
FORMAT_PDF = "pdf"

MAX_HEADING_LEVEL = 6
DOCX_CODE_FONT_NAME = "Courier New"
DOCX_CODE_FONT_SIZE_PT = 9
PDF_MARGIN_INCH = 0.85
PDF_FALLBACK_FONT = "Helvetica"
PDF_CID_CJK_FONT = "STSong-Light"
PDF_REGISTERED_TTF_NAME = "VibeDocCJK"
PDF_MAX_TABLE_COLS = 8

# 跨平台常见中文字体路径（macOS / Debian / Ubuntu / Alpine）
CJK_FONT_CANDIDATES: Tuple[str, ...] = (
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/Library/Fonts/Arial Unicode.ttf",
    "/System/Library/Fonts/STHeiti Light.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
)

# Markdown 块解析正则常量
MULTI_BLANK_LINES_PATTERN = re.compile(r"\n{3,}")
WHITESPACE_ONLY_LINE_PATTERN = re.compile(r"(?m)^[ \t]+$")
SAFE_FILENAME_PATTERN = re.compile(r"[^\w\-.]")
ORDERED_LIST_PATTERN = re.compile(r"^\d+\.\s+")
TABLE_SEPARATOR_PATTERN = re.compile(r"^\|?[\s:\-|]+\|?$")
INLINE_BOLD_PATTERN = re.compile(r"\*\*(.*?)\*\*")
INLINE_ITALIC_PATTERN = re.compile(r"\*(.*?)\*")
INLINE_CODE_STRIP_PATTERN = re.compile(r"`([^`]+)`")

_CACHED_PDF_FONT: Optional[str] = None


def _strip_inline_markdown(text: str) -> str:
    """移除行内粗体/斜体/反引号标记，保留干净可读文本。"""
    cleaned = INLINE_BOLD_PATTERN.sub(r"\1", text)
    cleaned = INLINE_ITALIC_PATTERN.sub(r"\1", cleaned)
    cleaned = INLINE_CODE_STRIP_PATTERN.sub(r"\1", cleaned)
    return cleaned


def _split_table_row(line: str) -> List[str]:
    """将单行 Markdown 管道表格拆分为单元格列表。"""
    trimmed = line.strip()
    if trimmed.startswith("|"):
        trimmed = trimmed[1:]
    if trimmed.endswith("|"):
        trimmed = trimmed[:-1]
    return [_strip_inline_markdown(cell.strip()) for cell in trimmed.split("|")]


def _is_table_header_at(lines: List[str], index: int) -> bool:
    """判断第 index 行与下一行是否构成合法 Markdown 表格头。"""
    if index + 1 >= len(lines):
        return False
    header_line = lines[index].strip()
    sep_line = lines[index + 1].strip()
    if "|" not in header_line or "|" not in sep_line:
        return False
    return bool(TABLE_SEPARATOR_PATTERN.match(sep_line)) and "-" in sep_line


def _parse_markdown_blocks(content: str) -> List[Dict[str, Any]]:
    """将 Markdown 解析为块序列（heading/code/table/bullet/ordered/quote/paragraph）。"""
    normalized = (content or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    blocks: List[Dict[str, Any]] = []
    idx = 0

    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("```"):
            block, idx = _consume_code_block(lines, idx)
            blocks.append(block)
            continue
        if _is_table_header_at(lines, idx):
            block, idx = _consume_table_block(lines, idx)
            blocks.append(block)
            continue
        blocks.append(_classify_single_line_block(stripped))
        idx += 1

    return blocks


def _consume_code_block(lines: List[str], start: int) -> Tuple[Dict[str, Any], int]:
    """读取完整围栏代码块（含 mermaid），完整保留缩进与换行。"""
    lang = lines[start].strip()[3:].strip() or "text"
    body_lines: List[str] = []
    idx = start + 1
    while idx < len(lines):
        if lines[idx].strip().startswith("```"):
            idx += 1
            break
        body_lines.append(lines[idx])
        idx += 1
    return {"type": "code", "lang": lang, "text": "\n".join(body_lines)}, idx


def _consume_table_block(lines: List[str], start: int) -> Tuple[Dict[str, Any], int]:
    """读取连续的 Markdown 表格行并对齐列宽。"""
    rows: List[List[str]] = [_split_table_row(lines[start])]
    idx = start + 2  # 跳过表头分隔线
    while idx < len(lines):
        candidate = lines[idx].strip()
        if not candidate or "|" not in candidate:
            break
        rows.append(_split_table_row(candidate))
        idx += 1
    return {"type": "table", "rows": rows}, idx


def _classify_single_line_block(stripped: str) -> Dict[str, Any]:
    """分类单行标题、列表、引用或普通段落。"""
    if stripped.startswith("#"):
        hashes = len(stripped) - len(stripped.lstrip("#"))
        level = min(hashes, MAX_HEADING_LEVEL)
        return {"type": "heading", "level": level, "text": stripped.lstrip("#").strip()}
    if stripped.startswith(("- ", "* ")):
        return {"type": "bullet", "text": _strip_inline_markdown(stripped[2:].strip())}
    if ORDERED_LIST_PATTERN.match(stripped):
        text = ORDERED_LIST_PATTERN.sub("", stripped).strip()
        return {"type": "ordered", "text": _strip_inline_markdown(text)}
    if stripped.startswith(">"):
        return {"type": "quote", "text": _strip_inline_markdown(stripped.lstrip(">").strip())}
    return {"type": "paragraph", "text": _strip_inline_markdown(stripped)}


def _register_pdf_font() -> str:
    """按系统 CJK TTF/TTC -> ReportLab 内置 STSong-Light -> Helvetica 顺序注册字体。"""
    global _CACHED_PDF_FONT
    if _CACHED_PDF_FONT is not None:
        return _CACHED_PDF_FONT
    if not PDF_AVAILABLE:
        return PDF_FALLBACK_FONT

    for font_path in CJK_FONT_CANDIDATES:
        if not os.path.exists(font_path):
            continue
        if _try_register_ttfont(font_path):
            _CACHED_PDF_FONT = PDF_REGISTERED_TTF_NAME
            return _CACHED_PDF_FONT

    try:
        pdfmetrics.registerFont(UnicodeCIDFont(PDF_CID_CJK_FONT))
        _CACHED_PDF_FONT = PDF_CID_CJK_FONT
        return _CACHED_PDF_FONT
    except Exception:  # noqa: BLE001 - CID 字体不可用时安全回退 Helvetica
        _CACHED_PDF_FONT = PDF_FALLBACK_FONT
        return _CACHED_PDF_FONT


def _try_register_ttfont(font_path: str) -> bool:
    """尝试注册单个 TTF/TTC 字体，兼容 macOS/Linux 的 TTC 子字体索引。"""
    try:
        if font_path.lower().endswith(".ttc"):
            pdfmetrics.registerFont(TTFont(PDF_REGISTERED_TTF_NAME, font_path, subfontIndex=0))
        else:
            pdfmetrics.registerFont(TTFont(PDF_REGISTERED_TTF_NAME, font_path))
        return True
    except Exception:  # noqa: BLE001
        return False


def _xml_safe(text: str) -> str:
    """对 ReportLab Paragraph 输入执行完整 XML 实体转义，防止尖括号与 & 崩溃。"""
    return xml_escape(str(text or ""))


def _extract_metadata(metadata: Optional[Dict[str, Any]]) -> Tuple[str, str, str]:
    """提取标准化的 (title, author, date) 三元组。"""
    meta = metadata or {}
    title = str(meta.get("title") or DEFAULT_DOC_TITLE)
    author = str(meta.get("author") or DEFAULT_DOC_AUTHOR)
    date = str(meta.get("date") or datetime.now().strftime("%Y-%m-%d"))
    return title, author, date


class ExportManager:
    """多格式文档导出管理器（Markdown / HTML / DOCX / PDF / ZIP / Spec & Audit Bundles）。"""

    def __init__(self) -> None:
        self.supported_formats: List[str] = [FORMAT_MARKDOWN, FORMAT_HTML]
        if DOCX_AVAILABLE:
            self.supported_formats.append(FORMAT_DOCX)
        if PDF_AVAILABLE:
            self.supported_formats.append(FORMAT_PDF)
        logger.info("ExportManager initialized with formats: %s", ", ".join(self.supported_formats))

    def get_supported_formats(self) -> List[str]:
        """获取当前环境支持的单文档导出格式列表。"""
        return self.supported_formats.copy()

    def export_spec_bundle(self, spec: SpecPack) -> bytes:
        """委托 bundle_exporter 导出完整 Agent 规格包 ZIP。"""
        return export_spec_pack_zip(spec)

    def export_audit_bundle(self, report: ArchitectureReport) -> bytes:
        """委托 bundle_exporter 导出完整架构审计报告 ZIP。"""
        return export_audit_report_zip(report)

    def export_to_markdown(
        self,
        content: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """导出清理后的 Markdown 文档，仅净化 Mermaid 块且不污染正文。"""
        body = sanitize_markdown_mermaid_blocks(content or "")
        if metadata:
            title, author, date = _extract_metadata(metadata)
            header = (
                "---\n"
                f"title: {title}\n"
                f"author: {author}\n"
                f"date: {date}\n"
                f"generator: {VIBEDOC_GENERATOR_LABEL}\n"
                "---\n\n"
            )
            body = header + body
        return self._clean_markdown_content(body)

    def export_to_html(
        self,
        content: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """导出防 XSS、支持 Mermaid v11 严格渲染的自包含 HTML 文档。"""
        title, author, date = _extract_metadata(metadata)
        safe_title = escape_html(title)
        safe_author = escape_html(author)
        safe_date = escape_html(date)
        generated_at = escape_html(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

        try:
            html_content = render_markdown_to_safe_html(content or "")
        except Exception as exc:  # noqa: BLE001 - 渲染异常时安全降级为转义纯文本
            logger.error("HTML export fallback triggered: %s", exc)
            safe_raw = escape_html(content or "")
            return (
                "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"UTF-8\">"
                f"<title>{safe_title}</title></head>"
                f"<body><pre>{safe_raw}</pre></body></html>"
            )

        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{safe_title}</title>
    <meta name="author" content="{safe_author}">
    <meta name="generator" content="{VIBEDOC_GENERATOR_LABEL}">
    <style>{self._get_html_styles()}</style>
    <script src="{MERMAID_CDN_URL}"></script>
    <script>
        document.addEventListener('DOMContentLoaded', function() {{
            if (typeof mermaid !== 'undefined') {{
                mermaid.initialize({{
                    startOnLoad: true,
                    theme: 'neutral',
                    securityLevel: '{MERMAID_SECURITY_LEVEL}',
                    flowchart: {{ useMaxWidth: true }}
                }});
            }}
        }});
    </script>
</head>
<body>
    <div class="container">
        <header class="doc-header">
            <h1>{safe_title}</h1>
            <div class="meta-row">
                <span class="meta-pill">Author: {safe_author}</span>
                <span class="meta-pill">Date: {safe_date}</span>
                <span class="meta-pill">Generator: {VIBEDOC_GENERATOR_LABEL}</span>
            </div>
        </header>

        <main class="markdown-body">
            {html_content}
        </main>

        <footer class="doc-footer">
            Generated by <strong>{VIBEDOC_GENERATOR_LABEL}</strong> | {generated_at}
        </footer>
    </div>
</body>
</html>"""

    def export_to_docx(
        self,
        content: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        """导出为保留表格与代码块的 Word (.docx) 文档。"""
        if not DOCX_AVAILABLE:
            raise ImportError("python-docx 未安装，无法导出 Word 格式")

        title, author, date = _extract_metadata(metadata)
        doc = Document()
        doc.core_properties.title = title
        doc.core_properties.author = author
        doc.core_properties.subject = "VibeDoc Architecture & Specification"
        doc.core_properties.comments = f"Generated by {VIBEDOC_GENERATOR_LABEL}"

        heading = doc.add_heading(title, level=0)
        heading.alignment = WD_ALIGN_PARAGRAPH.CENTER

        meta_para = doc.add_paragraph()
        meta_para.add_run(f"Author: {author}   |   Date: {date}   |   {VIBEDOC_GENERATOR_LABEL}")
        doc.add_paragraph("-" * 60)

        self._parse_markdown_to_docx(doc, content or "")

        doc.add_paragraph("-" * 60)
        footer_para = doc.add_paragraph(f"Generated by {VIBEDOC_GENERATOR_LABEL}")
        footer_para.alignment = WD_ALIGN_PARAGRAPH.CENTER

        stream = io.BytesIO()
        doc.save(stream)
        stream.seek(0)
        return stream.getvalue()

    def export_to_pdf(
        self,
        content: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        """导出为安全转义 XML 且兼容中文字体的 ReportLab PDF 文档。"""
        if not PDF_AVAILABLE:
            raise ImportError("reportlab 未安装，无法导出 PDF 格式")
        return self._export_pdf_reportlab(content or "", metadata)

    def create_multi_format_export(
        self,
        content: str,
        formats: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        """创建多格式导出的内存 ZIP 包。"""
        selected = self.supported_formats.copy() if formats is None else list(formats)
        invalid = set(selected) - set(self.supported_formats)
        if invalid:
            raise ValueError(f"不支持的格式: {', '.join(sorted(invalid))}")

        title, _, _ = _extract_metadata(metadata)
        base_name = SAFE_FILENAME_PATTERN.sub("_", title).strip("_") or DEFAULT_BASE_FILENAME

        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for fmt in selected:
                self._write_format_to_zip(archive, fmt, base_name, content, metadata)
            archive.writestr("README.md", self._build_bundle_readme(selected).encode("utf-8"))

        zip_buffer.seek(0)
        return zip_buffer.getvalue()

    def _render_single_format(
        self,
        fmt: str,
        content: str,
        metadata: Optional[Dict[str, Any]],
    ) -> Tuple[str, bytes]:
        """按格式渲染单文件，返回 (扩展名, 字节内容)。"""
        if fmt == FORMAT_MARKDOWN:
            return "md", self.export_to_markdown(content, metadata).encode("utf-8")
        if fmt == FORMAT_HTML:
            return "html", self.export_to_html(content, metadata).encode("utf-8")
        if fmt == FORMAT_DOCX:
            return "docx", self.export_to_docx(content, metadata)
        if fmt == FORMAT_PDF:
            return "pdf", self.export_to_pdf(content, metadata)
        raise ValueError(f"Unsupported format: {fmt}")

    def _write_format_to_zip(
        self,
        archive: zipfile.ZipFile,
        fmt: str,
        base_name: str,
        content: str,
        metadata: Optional[Dict[str, Any]],
    ) -> None:
        """向 ZIP 压缩包写入单一格式文件，单格式失败时不中断其余格式。"""
        try:
            ext, data = self._render_single_format(fmt, content, metadata)
            archive.writestr(f"{base_name}.{ext}", data)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Format %s export failed: %s", fmt, exc)
            archive.writestr(f"ERROR_{fmt}.txt", f"Format {fmt} failed: {exc}\n".encode("utf-8"))

    def _build_bundle_readme(self, formats: List[str]) -> str:
        """生成多格式导出包的简要说明文档。"""
        fmt_list = ", ".join(formats)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return (
            f"# {VIBEDOC_GENERATOR_LABEL} Multi-Format Export\n\n"
            f"- Exported Formats: {fmt_list}\n"
            f"- Generated At: {timestamp}\n"
            "- Project: https://github.com/calderbuild/VibeDoc\n"
        )

    def _clean_markdown_content(self, content: str) -> str:
        """清理多余空行并统一为 LF 行尾。"""
        normalized = content.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = MULTI_BLANK_LINES_PATTERN.sub("\n\n", normalized)
        cleaned = WHITESPACE_ONLY_LINE_PATTERN.sub("", cleaned)
        return cleaned.strip()

    def _get_html_styles(self) -> str:
        """返回与 bundle_exporter 统一的技术文档样式表。"""
        return BASE_HTML_STYLES

    def _append_docx_block(self, doc: Any, block: Dict[str, Any]) -> None:
        """将单个 Markdown 块写入 Word 文档。"""
        btype = block["type"]
        if btype == "heading":
            doc.add_heading(block["text"], level=block["level"])
            return
        if btype == "bullet":
            doc.add_paragraph(block["text"], style="List Bullet")
            return
        if btype == "ordered":
            doc.add_paragraph(block["text"], style="List Number")
            return
        if btype == "quote":
            para = doc.add_paragraph()
            para.add_run(block["text"]).italic = True
            return
        if btype == "code":
            self._append_docx_code_block(doc, block["lang"], block["text"])
            return
        if btype == "table":
            self._append_docx_table(doc, block["rows"])
            return
        doc.add_paragraph(block["text"])

    def _parse_markdown_to_docx(self, doc: Any, content: str) -> None:
        """将结构化 Markdown 块写入 DOCX，完整保留标题、列表、表格与代码块。"""
        for block in _parse_markdown_blocks(content):
            self._append_docx_block(doc, block)

    def _append_docx_code_block(self, doc: Any, lang: str, code_text: str) -> None:
        """以等宽字体块写入代码或 Mermaid 源码，完整保留缩进与换行。"""
        label_para = doc.add_paragraph()
        label_run = label_para.add_run(f"[{lang}]")
        label_run.bold = True
        label_run.font.name = DOCX_CODE_FONT_NAME
        label_run.font.size = Pt(DOCX_CODE_FONT_SIZE_PT)

        code_para = doc.add_paragraph()
        code_run = code_para.add_run(code_text or "")
        code_run.font.name = DOCX_CODE_FONT_NAME
        code_run.font.size = Pt(DOCX_CODE_FONT_SIZE_PT)

    def _append_docx_table(self, doc: Any, rows: List[List[str]]) -> None:
        """将 Markdown 表格渲染为真实 Word 表格并加粗表头行。"""
        if not rows:
            return
        col_count = max(len(row) for row in rows)
        if col_count == 0:
            return

        table = doc.add_table(rows=len(rows), cols=col_count)
        table.style = "Table Grid"
        for row_idx, row in enumerate(rows):
            self._populate_docx_row(table.rows[row_idx], row, is_header=(row_idx == 0))

    def _populate_docx_row(self, table_row: Any, values: List[str], *, is_header: bool) -> None:
        """填充单个 Word 表格行，表头行自动加粗。"""
        for col_idx, cell in enumerate(table_row.cells):
            text = values[col_idx] if col_idx < len(values) else ""
            para = cell.paragraphs[0]
            run = para.add_run(text)
            if is_header:
                run.bold = True

    def _build_pdf_styles(self, font_name: str) -> Dict[str, Any]:
        """构建绑定到已注册字体（支持 CJK）的 ReportLab 样式集合。"""
        base = getSampleStyleSheet()
        return {
            "title": ParagraphStyle(
                "VibeDocTitle",
                parent=base["Title"],
                fontName=font_name,
                fontSize=18,
                leading=24,
                spaceAfter=14,
                alignment=1,
            ),
            "h1": ParagraphStyle(
                "VibeDocH1",
                parent=base["Heading1"],
                fontName=font_name,
                fontSize=14,
                leading=19,
                spaceBefore=12,
                spaceAfter=6,
            ),
            "h2": ParagraphStyle(
                "VibeDocH2",
                parent=base["Heading2"],
                fontName=font_name,
                fontSize=12,
                leading=16,
                spaceBefore=10,
                spaceAfter=4,
            ),
            "h3": ParagraphStyle(
                "VibeDocH3",
                parent=base["Heading3"],
                fontName=font_name,
                fontSize=10.5,
                leading=14,
                spaceBefore=8,
                spaceAfter=4,
            ),
            "body": ParagraphStyle(
                "VibeDocBody",
                parent=base["Normal"],
                fontName=font_name,
                fontSize=9.5,
                leading=14,
                spaceAfter=5,
            ),
            "code": ParagraphStyle(
                "VibeDocCode",
                parent=base["Code"],
                fontName=font_name,
                fontSize=8.5,
                leading=12,
                backColor=colors.HexColor("#F3F4F6"),
                leftIndent=8,
                rightIndent=8,
                spaceBefore=4,
                spaceAfter=8,
            ),
            "cell": ParagraphStyle(
                "VibeDocCell",
                parent=base["Normal"],
                fontName=font_name,
                fontSize=8.5,
                leading=11.5,
            ),
        }

    def _append_pdf_block(
        self,
        story: List[Any],
        block: Dict[str, Any],
        styles: Dict[str, Any],
    ) -> None:
        """将单个 Markdown 块安全转换为 ReportLab Flowable，全部文本经 XML 转义。"""
        btype = block["type"]
        if btype == "heading":
            style_key = "h1" if block["level"] == 1 else ("h2" if block["level"] == 2 else "h3")
            story.append(Paragraph(_xml_safe(block["text"]), styles[style_key]))
            return
        if btype == "code":
            # 代码块逐行转义 XML 并用 <br/> 保持换行，绝不因 Mermaid 箭头或 HTML 标签报错
            header = f"[{_xml_safe(block['lang'])}]"
            escaped_lines = [_xml_safe(ln).replace(" ", "&nbsp;") for ln in block["text"].split("\n")]
            body_markup = "<br/>".join([header, *escaped_lines])
            story.append(Paragraph(body_markup, styles["code"]))
            return
        if btype == "table":
            self._append_pdf_table(story, block["rows"], styles["cell"])
            return
        if btype == "bullet":
            story.append(Paragraph(f"&bull; {_xml_safe(block['text'])}", styles["body"]))
            return
        if btype == "ordered":
            story.append(Paragraph(f"- {_xml_safe(block['text'])}", styles["body"]))
            return
        story.append(Paragraph(_xml_safe(block["text"]), styles["body"]))

    def _append_pdf_table(
        self,
        story: List[Any],
        rows: List[List[str]],
        cell_style: Any,
    ) -> None:
        """将 Markdown 表格安全渲染为 ReportLab Table。"""
        if not rows:
            return
        col_count = min(max(len(r) for r in rows), PDF_MAX_TABLE_COLS)
        if col_count == 0:
            return

        table_data: List[List[Any]] = []
        for row in rows:
            padded = [row[i] if i < len(row) else "" for i in range(col_count)]
            table_data.append([Paragraph(_xml_safe(cell), cell_style) for cell in padded])

        pdf_table = Table(table_data, repeatRows=1)
        pdf_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEF2F6")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(pdf_table)
        story.append(Spacer(1, 8))

    def _export_pdf_reportlab(
        self,
        content: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        """使用 ReportLab 生成支持中文且完全转义 XML 实体的 PDF 二进制数据。"""
        font_name = _register_pdf_font()
        styles = self._build_pdf_styles(font_name)
        title, author, date = _extract_metadata(metadata)

        buffer = io.BytesIO()
        margin = PDF_MARGIN_INCH * inch
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            topMargin=margin,
            bottomMargin=margin,
            leftMargin=margin,
            rightMargin=margin,
        )

        story: List[Any] = [
            Paragraph(_xml_safe(title), styles["title"]),
            Paragraph(
                f"Author: {_xml_safe(author)} | Date: {_xml_safe(date)} | {VIBEDOC_GENERATOR_LABEL}",
                styles["body"],
            ),
            Spacer(1, 14),
        ]
        for block in _parse_markdown_blocks(content):
            self._append_pdf_block(story, block, styles)

        doc.build(story)
        buffer.seek(0)
        return buffer.getvalue()


# 全局导出管理器实例（保持向后兼容）
export_manager = ExportManager()
