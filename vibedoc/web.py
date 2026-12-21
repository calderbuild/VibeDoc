"""VibeDoc v2.0 FastAPI Web Studio 服务。

提供静态 Web Studio 入口与双向架构工作台 API：
1. Backend Lens：代码粘贴 / 文件与 ZIP 上传逆向解析、7 条确定性缺口审计与可选 AI 复核；
2. Spec Studio：产品想法润色、面向 AI 编程 Agent 的规格包生成；
3. Bundle Export：安全多格式导出（ZIP / Markdown / HTML / JSON / DOCX / PDF）。
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from config import AppConfig, load_config
from export_manager import export_manager
from vibedoc import __version__
from vibedoc.bundle_exporter import (
    export_audit_html,
    export_audit_markdown,
    export_audit_report_zip,
    export_spec_html,
    export_spec_pack_zip,
)
from vibedoc.gap_auditor import audit_pasted_code, audit_sources
from vibedoc.llm_client import (
    PROVIDER_SPECS,
    SUPPORTED_PROVIDERS,
    LLMClient,
    LLMClientError,
    redact_sensitive_text,
)
from vibedoc.models import (
    ArchitectureReport,
    AuditFinding,
    AuthMechanism,
    DataModelInfo,
    ExternalIntegration,
    RouteInfo,
    SliceCard,
    SourceFile,
    SpecPack,
    detect_language,
)
from vibedoc.samples import SAMPLES, list_samples
from vibedoc.security import (
    SUPPORTED_SOURCE_EXTENSIONS,
    SecurityError,
    extract_safe_zip,
    redact_secrets,
    validate_public_url,
)
from vibedoc.spec_generator import (
    OUTPUT_LANGUAGES,
    STACK_PRESETS,
    generate_spec_pack,
    refine_idea,
)

logger = logging.getLogger(__name__)

# 服务与输入安全限制常量
STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML_PATH = STATIC_DIR / "index.html"

MAX_PASTE_CODE_BYTES = 2_000_000
MAX_UPLOAD_BYTES = 5_000_000
MAX_PROJECT_NAME_LENGTH = 80
MIN_IDEA_LENGTH = 8
MAX_IDEA_LENGTH = 8_000
MAX_URL_LENGTH = 2_048

DEFAULT_PROJECT_NAME = "backend"
DEFAULT_SPEC_NAME = "vibedoc-project"
ZIP_EXTENSION = ".zip"

AUDIT_EXPORT_MEDIA_TYPES: Dict[str, Tuple[str, str]] = {
    "zip": ("application/zip", "zip"),
    "md": ("text/markdown; charset=utf-8", "md"),
    "html": ("text/html; charset=utf-8", "html"),
    "json": ("application/json; charset=utf-8", "json"),
}

SPEC_EXPORT_MEDIA_TYPES: Dict[str, Tuple[str, str]] = {
    "zip": ("application/zip", "zip"),
    "md": ("text/markdown; charset=utf-8", "md"),
    "html": ("text/html; charset=utf-8", "html"),
    "docx": (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "docx",
    ),
    "pdf": ("application/pdf", "pdf"),
}

FILENAME_SLUG_PATTERN = re.compile(r"[^A-Za-z0-9._-]+")


class BYOKConfig(BaseModel):
    """单次请求会话级 BYOK 模型覆盖参数（严禁打印或持久化 api_key）。"""

    model_config = ConfigDict(extra="ignore")

    provider: Optional[str] = None
    api_key: Optional[str] = Field(default=None, repr=False)
    model: Optional[str] = None
    base_url: Optional[str] = None


class AuditRequest(BaseModel):
    """Backend Lens 粘贴代码审计请求体。"""

    code: str
    project_name: str = DEFAULT_PROJECT_NAME
    enable_ai: bool = False
    byok: Optional[BYOKConfig] = None


class SpecRequest(BaseModel):
    """Spec Studio 规格包生成请求体。"""

    idea: str
    stack: str = "auto"
    language: str = "en"
    reference_url: str = ""
    enable_ai: bool = True
    byok: Optional[BYOKConfig] = None


class RefineIdeaRequest(BaseModel):
    """产品想法结构化润色请求体。"""

    idea: str
    byok: Optional[BYOKConfig] = None


class ExportAuditRequest(BaseModel):
    """架构审计报告导出请求体，兼容已有报告或源码输入。"""

    report_or_input: Optional[Dict[str, Any]] = None
    report: Optional[Dict[str, Any]] = None
    code: Optional[str] = None
    project_name: Optional[str] = None
    format: str = "zip"


class ExportSpecRequest(BaseModel):
    """Agent 规格包多格式导出请求体。"""

    spec: Dict[str, Any]
    format: str = "zip"


def _sanitize_error_message(message: str, extra_secrets: Tuple[str, ...] = ()) -> str:
    """对返回给客户端的错误消息执行双重脱敏。"""
    masked = redact_sensitive_text(message, extra_secrets)
    return redact_secrets(masked)


def _sanitize_project_name(raw_name: Optional[str], fallback: str) -> str:
    """清理项目名称并限制长度。"""
    cleaned = (raw_name or "").strip()
    if not cleaned:
        return fallback
    return cleaned[:MAX_PROJECT_NAME_LENGTH]


def _slugify_filename(raw_name: str, fallback: str) -> str:
    """将项目名规整为安全的 ASCII 下载文件名，防响应头注入。"""
    cleaned = FILENAME_SLUG_PATTERN.sub("-", (raw_name or "").strip()).strip(".-")
    return (cleaned or fallback)[:64]


def _build_download_response(
    content: bytes,
    media_type: str,
    filename: str,
) -> Response:
    """构造带安全 Content-Disposition 附件头的下载响应。"""
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
    }
    return Response(content=content, media_type=media_type, headers=headers)


def _extract_byok_secrets(byok: Optional[BYOKConfig]) -> Tuple[str, ...]:
    """提取当前请求中的 BYOK 密钥用于异常脱敏，绝不向外暴露。"""
    if byok and byok.api_key:
        return (byok.api_key,)
    return ()


def _validate_byok_override(byok: BYOKConfig) -> Tuple[Optional[str], Optional[str]]:
    """校验自定义 BYOK base_url 的公网安全边界与显式密钥要求，防 SSRF 与服务端密钥外泄。"""
    cleaned_url = (byok.base_url or "").strip()
    cleaned_key = (byok.api_key or "").strip() or None
    if not cleaned_url:
        return None, cleaned_key

    if len(cleaned_url) > MAX_URL_LENGTH:
        raise HTTPException(status_code=400, detail="BYOK base_url is too long.")

    # 显式传入自定义端点时必须携带会话级 api_key，禁止借用服务端环境密钥
    if not cleaned_key:
        raise HTTPException(
            status_code=400,
            detail="Custom BYOK base_url requires an explicit session api_key.",
        )

    try:
        validated_url = validate_public_url(cleaned_url)
    except SecurityError as exc:
        safe_detail = _sanitize_error_message(str(exc), _extract_byok_secrets(byok))
        raise HTTPException(
            status_code=400,
            detail=f"Invalid BYOK base_url: {safe_detail}",
        ) from exc
    return validated_url, cleaned_key


def _build_llm_client(
    app_config: AppConfig,
    byok: Optional[BYOKConfig],
) -> LLMClient:
    """基于应用配置与可选会话级 BYOK 覆盖构建一次性 LLMClient。"""
    if byok is None:
        return app_config.create_llm_client()
    validated_url, validated_key = _validate_byok_override(byok)
    try:
        return app_config.create_llm_client(
            provider=byok.provider or None,
            api_key=validated_key,
            model=byok.model or None,
            base_url=validated_url,
        )
    except ValueError as exc:
        safe_detail = _sanitize_error_message(str(exc), _extract_byok_secrets(byok))
        raise HTTPException(status_code=400, detail=safe_detail) from exc


def _parse_upload_byok(
    byok_json: str,
    provider: Optional[str],
    api_key: Optional[str],
    model: Optional[str],
    base_url: Optional[str],
) -> Optional[BYOKConfig]:
    """解析 multipart 表单中的 BYOK JSON 或平铺覆盖字段。"""
    if byok_json.strip():
        try:
            raw = json.loads(byok_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Invalid byok_json payload") from exc
        if not isinstance(raw, dict):
            raise HTTPException(status_code=400, detail="byok_json must be a JSON object")
        return BYOKConfig(**raw)

    if any((provider, api_key, model, base_url)):
        return BYOKConfig(
            provider=provider,
            api_key=api_key,
            model=model,
            base_url=base_url,
        )
    return None


async def _read_bounded_upload(upload: UploadFile, max_bytes: int) -> bytes:
    """按字节上限读取上传文件，防止大文件耗尽服务端内存。"""
    data = await upload.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
        )
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    return data


def _extract_uploaded_sources(filename: str, raw_bytes: bytes) -> List[SourceFile]:
    """按扩展名校验上传文件并转换为 SourceFile 列表。"""
    safe_name = PurePosixPath(filename.replace("\\", "/")).name or "uploaded.py"
    suffix = PurePosixPath(safe_name).suffix.lower()

    # ZIP 包走安全解压路径，拦截目录穿越、符号链接与压缩炸弹
    if suffix == ZIP_EXTENSION:
        sources = extract_safe_zip(raw_bytes)
        if not sources:
            raise HTTPException(
                status_code=400,
                detail="No supported source files found inside the uploaded ZIP archive.",
            )
        return sources

    if suffix not in SUPPORTED_SOURCE_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_SOURCE_EXTENSIONS | {ZIP_EXTENSION}))
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension '{suffix or 'none'}'. Allowed: {allowed}.",
        )

    content = raw_bytes.decode("utf-8", errors="replace")
    return [
        SourceFile(
            path=safe_name,
            content=content,
            language=detect_language(safe_name),
            size_bytes=len(raw_bytes),
        )
    ]


def _parse_bool_flag(raw_value: str) -> bool:
    """将表单布尔字符串标准化为 Python 布尔值。"""
    return (raw_value or "").strip().lower() in {"1", "true", "yes", "on"}


def _report_from_dict(data: Dict[str, Any]) -> ArchitectureReport:
    """从前端回传的 JSON 字典安全重建 ArchitectureReport 数据模型。"""
    routes = [
        RouteInfo(
            method=str(item.get("method", "GET")),
            path=str(item.get("path", "/")),
            handler_name=str(item.get("handler_name", "")),
            file_path=str(item.get("file_path", "")),
            line=int(item.get("line", 0)),
            framework=str(item.get("framework", "unknown")),
            auth_guards=tuple(item.get("auth_guards") or ()),
            validators=tuple(item.get("validators") or ()),
            db_ops=tuple(item.get("db_ops") or ()),
            external_calls=tuple(item.get("external_calls") or ()),
            has_error_handling=bool(item.get("has_error_handling", False)),
            summary=str(item.get("summary", "")),
        )
        for item in data.get("routes") or []
        if isinstance(item, dict)
    ]
    models = [
        DataModelInfo(
            name=str(item.get("name", "")),
            file_path=str(item.get("file_path", "")),
            line=int(item.get("line", 0)),
            kind=str(item.get("kind", "orm_model")),
            fields=tuple(item.get("fields") or ()),
            relationships=tuple(item.get("relationships") or ()),
        )
        for item in data.get("models") or []
        if isinstance(item, dict)
    ]
    auth_mechanisms = [
        AuthMechanism(
            kind=str(item.get("kind", "")),
            name=str(item.get("name", "")),
            file_path=str(item.get("file_path", "")),
            line=int(item.get("line", 0)),
            details=str(item.get("details", "")),
        )
        for item in data.get("auth_mechanisms") or []
        if isinstance(item, dict)
    ]
    externals = [
        ExternalIntegration(
            service=str(item.get("service", "")),
            kind=str(item.get("kind", "http_client")),
            file_path=str(item.get("file_path", "")),
            line=int(item.get("line", 0)),
            has_timeout=bool(item.get("has_timeout", False)),
            details=str(item.get("details", "")),
        )
        for item in data.get("externals") or []
        if isinstance(item, dict)
    ]
    findings = [
        AuditFinding(
            rule_id=str(item.get("rule_id", "")),
            severity=str(item.get("severity", "info")),
            category=str(item.get("category", "architecture")),
            title=str(item.get("title", "")),
            file_path=str(item.get("file_path", "")),
            line=int(item.get("line", 0)),
            endpoint=item.get("endpoint"),
            evidence=str(item.get("evidence", "")),
            fix_hint=str(item.get("fix_hint", "")),
            source=str(item.get("source", "static")),
        )
        for item in data.get("findings") or []
        if isinstance(item, dict)
    ]
    return ArchitectureReport(
        project_name=str(data.get("project_name") or DEFAULT_PROJECT_NAME),
        detected_frameworks=tuple(data.get("detected_frameworks") or ()),
        files_scanned=int(data.get("files_scanned", 0)),
        routes=tuple(routes),
        models=tuple(models),
        auth_mechanisms=tuple(auth_mechanisms),
        externals=tuple(externals),
        findings=tuple(findings),
        mermaid_architecture=str(data.get("mermaid_architecture", "")),
        mermaid_request_flow=str(data.get("mermaid_request_flow", "")),
        summary_markdown=str(data.get("summary_markdown", "")),
        remediation_prompt=str(data.get("remediation_prompt", "")),
        mode=str(data.get("mode", "deterministic")),
        provider_used=str(data.get("provider_used", "offline")),
        score=int(data.get("score", 100)),
    )


def _spec_from_dict(data: Dict[str, Any]) -> SpecPack:
    """从前端回传的 JSON 字典重建 SpecPack 数据模型。"""
    slices = [
        SliceCard(
            id=str(item.get("id", "")),
            title=str(item.get("title", "")),
            goal=str(item.get("goal", "")),
            files_to_touch=tuple(item.get("files_to_touch") or ()),
            acceptance_criteria=tuple(item.get("acceptance_criteria") or ()),
            verification_cmd=str(item.get("verification_cmd", "")),
            agent_prompt=str(item.get("agent_prompt", "")),
        )
        for item in data.get("slices") or []
        if isinstance(item, dict)
    ]
    return SpecPack(
        project_name=str(data.get("project_name") or DEFAULT_SPEC_NAME),
        idea=str(data.get("idea", "")),
        stack=str(data.get("stack", "auto")),
        language=str(data.get("language", "en")),
        spec_md=str(data.get("spec_md", "")),
        agents_md=str(data.get("agents_md", "")),
        tasks_md=str(data.get("tasks_md", "")),
        architecture_mermaid=str(data.get("architecture_mermaid", "")),
        sequence_mermaid=str(data.get("sequence_mermaid", "")),
        slices=tuple(slices),
        mode=str(data.get("mode", "deterministic")),
        provider_used=str(data.get("provider_used", "offline")),
        legacy_plan_md=str(data.get("legacy_plan_md", "")),
        reference_summary=str(data.get("reference_summary", "")),
    )


def _resolve_audit_report_for_export(payload: ExportAuditRequest) -> ArchitectureReport:
    """支持直接导出已有报告或对原始源码即时审计后导出。"""
    source_obj = payload.report_or_input or payload.report
    if isinstance(source_obj, dict):
        has_report_shape = any(
            key in source_obj for key in ("routes", "findings", "mermaid_architecture", "score")
        )
        if has_report_shape:
            return _report_from_dict(source_obj)
        raw_code = str(source_obj.get("code") or "")
        if raw_code.strip():
            proj = _sanitize_project_name(
                source_obj.get("project_name") or payload.project_name,
                DEFAULT_PROJECT_NAME,
            )
            return audit_pasted_code(raw_code, project_name=proj, enable_ai=False)

    if payload.code and payload.code.strip():
        proj = _sanitize_project_name(payload.project_name, DEFAULT_PROJECT_NAME)
        return audit_pasted_code(payload.code, project_name=proj, enable_ai=False)

    raise HTTPException(
        status_code=400,
        detail="Provide either a completed audit report or non-empty source code to export.",
    )


def _serialize_audit_export(report: ArchitectureReport, fmt: str) -> bytes:
    """将 ArchitectureReport 按指定格式编码为下载字节流。"""
    if fmt == "zip":
        return export_audit_report_zip(report)
    if fmt == "md":
        return export_audit_markdown(report).encode("utf-8")
    if fmt == "html":
        return export_audit_html(report).encode("utf-8")
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2).encode("utf-8")


def _resolve_spec_for_export(raw_spec: Dict[str, Any]) -> SpecPack:
    """支持导出已有 SpecPack 字典，或按 idea 即时生成离线 SpecPack。"""
    has_spec_fields = any(
        key in raw_spec for key in ("spec_md", "agents_md", "tasks_md", "legacy_plan_md")
    )
    if has_spec_fields:
        return _spec_from_dict(raw_spec)
    idea = str(raw_spec.get("idea") or "").strip()
    if len(idea) >= MIN_IDEA_LENGTH:
        return generate_spec_pack(
            idea=idea,
            stack=str(raw_spec.get("stack") or "auto"),
            language=str(raw_spec.get("language") or "en"),
            enable_ai=False,
        )
    raise HTTPException(
        status_code=400,
        detail="Provide a valid SpecPack object or an idea with at least 8 characters.",
    )


def _serialize_spec_export(spec: SpecPack, fmt: str) -> bytes:
    """将 SpecPack 按指定格式编码为下载字节流。"""
    if fmt == "zip":
        return export_spec_pack_zip(spec)
    if fmt == "md":
        return (spec.legacy_plan_md or spec.spec_md).encode("utf-8")
    if fmt == "html":
        return export_spec_html(spec).encode("utf-8")
    content = spec.legacy_plan_md or spec.spec_md
    metadata = {"title": spec.project_name, "author": "VibeDoc v2.0"}
    if fmt == "docx":
        return export_manager.export_to_docx(content, metadata=metadata)
    return export_manager.export_to_pdf(content, metadata=metadata)


def _build_health_payload(cfg: AppConfig) -> Dict[str, Any]:
    """组装绝对不含任何密钥的健康检查与供应商元信息。"""
    summary = cfg.get_config_summary()
    ai_info = summary["ai_model"]
    provider_name = ai_info["provider"]
    spec = PROVIDER_SPECS.get(provider_name)
    public_specs = [
        {
            "name": item.name,
            "display_name": item.display_name,
            "default_model": item.default_model,
            "key_required": item.requires_api_key,
        }
        for item in PROVIDER_SPECS.values()
    ]
    return {
        "status": "ok",
        "version": __version__,
        "provider": provider_name,
        "display_name": spec.display_name if spec else provider_name,
        "model": ai_info["model"],
        "endpoint_host": ai_info["endpoint_host"],
        "is_live": ai_info["is_live"],
        "source": ai_info["source"],
        "available_providers": ai_info["available_providers"],
        "supported_providers": list(SUPPORTED_PROVIDERS),
        "provider_specs": public_specs,
        "samples": list_samples(),
    }


def _register_ui_and_meta_routes(app: FastAPI, cfg: AppConfig) -> None:
    """注册首页、健康检查与示例目录接口。"""

    @app.get("/", include_in_schema=False)
    def serve_index() -> Response:
        if not INDEX_HTML_PATH.exists():
            raise HTTPException(status_code=404, detail="Studio UI assets not found.")
        return FileResponse(INDEX_HTML_PATH, media_type="text/html; charset=utf-8")

    @app.get("/api/health")
    def api_health() -> Dict[str, Any]:
        return _build_health_payload(cfg)

    @app.get("/api/samples")
    def api_samples() -> Dict[str, Any]:
        return {
            "samples": [sample.to_dict(include_code=True) for sample in SAMPLES.values()]
        }


def _register_audit_routes(app: FastAPI, cfg: AppConfig) -> None:
    """注册 Backend Lens 粘贴审计与文件上传审计接口。"""

    @app.post("/api/audit")
    def api_audit(payload: AuditRequest) -> Dict[str, Any]:
        raw_code = payload.code or ""
        if not raw_code.strip():
            raise HTTPException(status_code=400, detail="Source code cannot be empty.")
        if len(raw_code.encode("utf-8")) > MAX_PASTE_CODE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Source code exceeds maximum size ({MAX_PASTE_CODE_BYTES} bytes).",
            )
        client = _build_llm_client(cfg, payload.byok)
        project_name = _sanitize_project_name(payload.project_name, DEFAULT_PROJECT_NAME)
        try:
            report = audit_pasted_code(
                raw_code,
                project_name=project_name,
                llm_client=client,
                enable_ai=payload.enable_ai,
            )
        except (SecurityError, ValueError, LLMClientError) as exc:
            detail = _sanitize_error_message(str(exc), _extract_byok_secrets(payload.byok))
            raise HTTPException(status_code=400, detail=detail) from exc
        return report.to_dict()

    @app.post("/api/audit/upload")
    async def api_audit_upload(
        file: UploadFile = File(...),
        project_name: str = Form(""),
        enable_ai: str = Form("false"),
        byok_json: str = Form(""),
        provider: Optional[str] = Form(None),
        api_key: Optional[str] = Form(None),
        model: Optional[str] = Form(None),
        base_url: Optional[str] = Form(None),
    ) -> Dict[str, Any]:
        raw_bytes = await _read_bounded_upload(file, MAX_UPLOAD_BYTES)
        byok = _parse_upload_byok(byok_json, provider, api_key, model, base_url)
        client = _build_llm_client(cfg, byok)
        filename = file.filename or "uploaded.py"
        resolved_name = _sanitize_project_name(
            project_name or PurePosixPath(filename.replace("\\", "/")).stem,
            DEFAULT_PROJECT_NAME,
        )
        try:
            sources = _extract_uploaded_sources(filename, raw_bytes)
            report = audit_sources(
                sources,
                project_name=resolved_name,
                llm_client=client,
                enable_ai=_parse_bool_flag(enable_ai),
            )
        except (SecurityError, ValueError, LLMClientError) as exc:
            detail = _sanitize_error_message(str(exc), _extract_byok_secrets(byok))
            raise HTTPException(status_code=400, detail=detail) from exc
        return report.to_dict()


def _register_spec_routes(app: FastAPI, cfg: AppConfig) -> None:
    """注册 Spec Studio 生成与想法润色接口。"""

    @app.post("/api/spec")
    def api_spec(payload: SpecRequest) -> Dict[str, Any]:
        idea = (payload.idea or "").strip()
        if len(idea) < MIN_IDEA_LENGTH:
            raise HTTPException(
                status_code=400,
                detail=f"Idea must be at least {MIN_IDEA_LENGTH} characters long.",
            )
        if len(idea) > MAX_IDEA_LENGTH:
            raise HTTPException(
                status_code=400,
                detail=f"Idea exceeds maximum length ({MAX_IDEA_LENGTH} characters).",
            )
        if payload.stack not in STACK_PRESETS:
            allowed = ", ".join(STACK_PRESETS.keys())
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported stack '{payload.stack}'. Allowed: {allowed}.",
            )
        if payload.language not in OUTPUT_LANGUAGES:
            allowed = ", ".join(OUTPUT_LANGUAGES.keys())
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported language '{payload.language}'. Allowed: {allowed}.",
            )
        ref_url = (payload.reference_url or "").strip()
        if len(ref_url) > MAX_URL_LENGTH:
            raise HTTPException(status_code=400, detail="Reference URL is too long.")

        client = _build_llm_client(cfg, payload.byok)
        try:
            spec_pack = generate_spec_pack(
                idea=idea,
                stack=payload.stack,
                language=payload.language,
                reference_url=ref_url,
                llm_client=client,
                enable_ai=payload.enable_ai,
            )
        except (SecurityError, ValueError, LLMClientError) as exc:
            detail = _sanitize_error_message(str(exc), _extract_byok_secrets(payload.byok))
            raise HTTPException(status_code=400, detail=detail) from exc
        return spec_pack.to_dict()

    @app.post("/api/spec/refine")
    def api_spec_refine(payload: RefineIdeaRequest) -> Dict[str, Any]:
        idea = (payload.idea or "").strip()
        if not idea:
            raise HTTPException(status_code=400, detail="Idea cannot be empty.")
        if len(idea) > MAX_IDEA_LENGTH:
            raise HTTPException(
                status_code=400,
                detail=f"Idea exceeds maximum length ({MAX_IDEA_LENGTH} characters).",
            )
        client = _build_llm_client(cfg, payload.byok)
        try:
            refined = refine_idea(idea, llm_client=client)
        except (SecurityError, ValueError, LLMClientError) as exc:
            detail = _sanitize_error_message(str(exc), _extract_byok_secrets(payload.byok))
            raise HTTPException(status_code=400, detail=detail) from exc
        return {
            "refined_idea": refined,
            "provider": client.settings.provider,
            "model": client.settings.model,
            "is_live": client.is_live(),
        }


def _register_export_routes(app: FastAPI) -> None:
    """注册审计报告与规格包的多格式附件下载接口。"""

    @app.post("/api/export/audit")
    def api_export_audit(payload: ExportAuditRequest) -> Response:
        fmt = (payload.format or "").strip().lower()
        if fmt not in AUDIT_EXPORT_MEDIA_TYPES:
            allowed = ", ".join(AUDIT_EXPORT_MEDIA_TYPES.keys())
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported audit export format '{fmt}'. Allowed: {allowed}.",
            )
        report = _resolve_audit_report_for_export(payload)
        try:
            blob = _serialize_audit_export(report, fmt)
        except (SecurityError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=_sanitize_error_message(str(exc))) from exc

        media_type, ext = AUDIT_EXPORT_MEDIA_TYPES[fmt]
        slug = _slugify_filename(report.project_name, DEFAULT_PROJECT_NAME)
        return _build_download_response(blob, media_type, f"{slug}-audit.{ext}")

    @app.post("/api/export/spec")
    def api_export_spec(payload: ExportSpecRequest) -> Response:
        fmt = (payload.format or "").strip().lower()
        if fmt not in SPEC_EXPORT_MEDIA_TYPES:
            allowed = ", ".join(SPEC_EXPORT_MEDIA_TYPES.keys())
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported spec export format '{fmt}'. Allowed: {allowed}.",
            )
        spec = _resolve_spec_for_export(payload.spec)
        try:
            blob = _serialize_spec_export(spec, fmt)
        except (SecurityError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=_sanitize_error_message(str(exc))) from exc

        media_type, ext = SPEC_EXPORT_MEDIA_TYPES[fmt]
        slug = _slugify_filename(spec.project_name, DEFAULT_SPEC_NAME)
        return _build_download_response(blob, media_type, f"{slug}-spec.{ext}")


def create_app(app_config: Optional[AppConfig] = None) -> FastAPI:
    """创建并装配 VibeDoc v2.0 FastAPI Web Studio 应用实例。"""
    cfg = app_config if app_config is not None else load_config()
    app = FastAPI(
        title="VibeDoc v2.0: Bidirectional Architecture Studio",
        version=__version__,
        description="Reverse-engineer backend code into architecture maps & gap audits, or compile product ideas into AI-agent-ready spec packs.",
    )
    app.state.app_config = cfg

    # 挂载前端静态资源目录
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(_request: Request, exc: Exception) -> JSONResponse:
        # 统一脱敏兜底异常，避免任何密钥或内部堆栈外泄
        safe_msg = _sanitize_error_message(str(exc))
        logger.error("Unhandled server error: %s", safe_msg)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error while processing request."},
        )

    _register_ui_and_meta_routes(app, cfg)
    _register_audit_routes(app, cfg)
    _register_spec_routes(app, cfg)
    _register_export_routes(app)
    return app
