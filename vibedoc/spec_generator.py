"""
VibeDoc v2.0 面向 AI 编程 Agent 的规格包生成器

将一句产品想法编译为结构化的 SpecPack（SPEC.md、AGENTS.md、TASKS.md、
架构与时序 Mermaid 图、垂直切片任务卡与兼容汇总 PLAN.md）。
同时支持在线 LLM 增强模式与零密钥离线确定性模式。
"""

from __future__ import annotations

import html
import json
import re
from typing import Any, Mapping, Sequence

from vibedoc.mermaid_renderer import (
    sanitize_mermaid_code,
    sanitize_node_id,
    validate_mermaid_syntax,
)
from vibedoc.models import (
    DEFAULT_PROVIDER_NAME,
    MODE_AI_ENHANCED,
    MODE_DETERMINISTIC,
    SliceCard,
    SpecPack,
)
from vibedoc.security import SecurityError, redact_secrets, safe_fetch_text

# 输入长度与输出边界常量
MIN_IDEA_LENGTH = 8
MIN_REFINE_IDEA_LENGTH = 4
MAX_IDEA_LENGTH = 8_000
MAX_PROJECT_NAME_LENGTH = 64
MAX_REFERENCE_SUMMARY_CHARS = 1_200
MAX_AGENTS_MD_LINES = 145
MIN_SLICE_COUNT = 4
MAX_SLICE_COUNT = 6

# 支持的输出语言常量
LANG_EN = "en"
LANG_ZH = "zh"
LANG_BILINGUAL = "bilingual"

OUTPUT_LANGUAGES: dict[str, str] = {
    LANG_EN: "English",
    LANG_ZH: "中文",
    LANG_BILINGUAL: "Bilingual (EN / 中文)",
}

# 支持的技术栈预设常量
STACK_AUTO = "auto"
STACK_FASTAPI_NEXTJS = "fastapi_nextjs"
STACK_NEXTJS_FULLSTACK = "nextjs_fullstack"
STACK_PYTHON_CLI_MCP = "python_cli_mcp"
STACK_GO_REACT = "go_react"

STACK_PRESETS: dict[str, dict[str, Any]] = {
    STACK_AUTO: {
        "label": "Auto-Detect Stack",
        "backend": "Auto-selected from idea signals",
        "frontend": "Auto-selected from idea signals",
        "database": "PostgreSQL / SQLite",
        "test_cmd": "pytest -q",
        "lint_cmd": "ruff check .",
        "dev_cmd": "uvicorn app.main:app --reload",
    },
    STACK_FASTAPI_NEXTJS: {
        "label": "FastAPI + Next.js",
        "backend": "Python 3.12 + FastAPI + Pydantic v2 + SQLAlchemy",
        "frontend": "Next.js App Router + TypeScript",
        "database": "PostgreSQL + Redis queue",
        "test_cmd": "pytest -q && pnpm --filter web test",
        "lint_cmd": "ruff check api/ && pnpm --filter web lint",
        "dev_cmd": "uvicorn api.main:app --reload --port 8000",
        "files": {
            "schema": ("api/models.py", "api/schemas.py", "migrations/001_init.sql"),
            "write": ("api/routes/core.py", "api/services/core_service.py", "tests/test_core_api.py"),
            "async": ("api/workers/dispatcher.py", "api/services/query_service.py", "tests/test_worker.py"),
            "security": ("api/auth.py", "api/middleware.py", "tests/test_security.py"),
            "e2e": ("web/app/page.tsx", "tests/test_e2e_flow.py", "docker-compose.yml"),
        },
        "verify": {
            "schema": "pytest tests/test_models.py -q",
            "write": "pytest tests/test_core_api.py -q",
            "async": "pytest tests/test_worker.py -q",
            "security": "pytest tests/test_security.py -q",
            "e2e": "ruff check api/ && pytest -q",
        },
    },
    STACK_NEXTJS_FULLSTACK: {
        "label": "Next.js Fullstack",
        "backend": "Next.js Route Handlers + Zod + Prisma ORM",
        "frontend": "Next.js App Router + React + TypeScript",
        "database": "PostgreSQL via Prisma",
        "test_cmd": "pnpm test && pnpm typecheck",
        "lint_cmd": "pnpm lint && pnpm typecheck",
        "dev_cmd": "pnpm dev",
        "files": {
            "schema": ("prisma/schema.prisma", "src/lib/schemas.ts", "src/lib/db.ts"),
            "write": ("src/app/api/items/route.ts", "src/services/core.ts", "tests/api-core.test.ts"),
            "async": ("src/services/worker.ts", "src/app/api/jobs/route.ts", "tests/worker.test.ts"),
            "security": ("src/lib/auth.ts", "src/middleware.ts", "tests/security.test.ts"),
            "e2e": ("src/app/dashboard/page.tsx", "tests/e2e.spec.ts", "package.json"),
        },
        "verify": {
            "schema": "npx prisma validate && pnpm typecheck",
            "write": "pnpm test tests/api-core.test.ts",
            "async": "pnpm test tests/worker.test.ts",
            "security": "pnpm test tests/security.test.ts",
            "e2e": "pnpm lint && pnpm typecheck && pnpm test",
        },
    },
    STACK_PYTHON_CLI_MCP: {
        "label": "Python CLI + MCP",
        "backend": "Python 3.12 stdlib + argparse + stdio JSON-RPC 2.0 MCP",
        "frontend": "CLI terminal output + Agent MCP tools",
        "database": "Local SQLite / JSON state store",
        "test_cmd": "pytest -q",
        "lint_cmd": "ruff check src/ tests/",
        "dev_cmd": "python -m app_cli --help",
        "files": {
            "schema": ("src/models.py", "src/storage.py", "tests/test_models.py"),
            "write": ("src/engine.py", "src/cli.py", "tests/test_cli.py"),
            "async": ("src/mcp_server.py", "src/runner.py", "tests/test_mcp.py"),
            "security": ("src/security.py", "src/config.py", "tests/test_security.py"),
            "e2e": ("src/__main__.py", "tests/test_e2e_cli.py", "pyproject.toml"),
        },
        "verify": {
            "schema": "pytest tests/test_models.py -q",
            "write": "pytest tests/test_cli.py -q",
            "async": "pytest tests/test_mcp.py -q",
            "security": "pytest tests/test_security.py -q",
            "e2e": "ruff check src/ tests/ && pytest -q",
        },
    },
    STACK_GO_REACT: {
        "label": "Go + React",
        "backend": "Go 1.23 + net/http (or chi) + sqlc",
        "frontend": "React + Vite + TypeScript",
        "database": "PostgreSQL + Redis",
        "test_cmd": "go test ./... && pnpm --dir web test",
        "lint_cmd": "go vet ./... && pnpm --dir web lint",
        "dev_cmd": "go run ./cmd/server",
        "files": {
            "schema": ("internal/domain/models.go", "db/migrations/001_init.sql", "internal/store/store.go"),
            "write": ("internal/http/handlers.go", "internal/service/core.go", "internal/http/handlers_test.go"),
            "async": ("internal/worker/queue.go", "internal/service/dispatch.go", "internal/worker/queue_test.go"),
            "security": ("internal/middleware/auth.go", "internal/middleware/ratelimit.go", "internal/middleware/auth_test.go"),
            "e2e": ("web/src/App.tsx", "cmd/server/main.go", "docker-compose.yml"),
        },
        "verify": {
            "schema": "go test ./internal/store/...",
            "write": "go test ./internal/http/...",
            "async": "go test ./internal/worker/...",
            "security": "go test ./internal/middleware/...",
            "e2e": "go vet ./... && go test ./...",
        },
    },
}

# 自动技术栈识别关键词
CLI_MCP_KEYWORDS: tuple[str, ...] = (
    "cli",
    "mcp",
    "command line",
    "terminal",
    "stdio",
    "sdk",
    "命令行",
)
GO_KEYWORDS: tuple[str, ...] = ("golang", " go ", "gin", "fiber", "grpc", "go backend")
NEXTJS_KEYWORDS: tuple[str, ...] = (
    "next.js",
    "nextjs",
    "prisma",
    "trpc",
    "vercel",
    "supabase",
)

# 领域信号模板：用于离线模式下生成贴合真实业务的实体与接口
DOMAIN_PROFILES: tuple[dict[str, Any], ...] = (
    {
        "keywords": ("webhook", "relay", "queue", "retry", "event", "delivery", "回调", "队列"),
        "entities": ("Tenant", "WebhookEndpoint", "DeliveryEvent", "RetryAttempt"),
        "resource": "webhooks",
        "action_verb": "Ingest & dispatch webhook event",
        "async_component": "Retry Queue Worker",
        "external_target": "Customer Webhook Target",
        "invariants": (
            "Verify HMAC signatures on inbound events and sign outbound deliveries with timestamp replay protection.",
            "Enforce per-tenant isolation and bounded exponential backoff with dead-letter archival after max attempts.",
            "Require idempotency keys on ingestion so retries never duplicate downstream side effects.",
            "Block SSRF targets (loopback, RFC1918, cloud metadata IPs) on all registered destination URLs.",
        ),
    },
    {
        "keywords": ("billing", "payment", "invoice", "subscription", "stripe", "checkout", "支付", "账单"),
        "entities": ("Account", "Plan", "Subscription", "InvoiceLedger"),
        "resource": "subscriptions",
        "action_verb": "Create or transition billing ledger entry",
        "async_component": "Billing Reconciliation Worker",
        "external_target": "Payment Gateway API",
        "invariants": (
            "Store monetary amounts as integer minor units (cents) with explicit currency codes.",
            "Enforce idempotency keys on every charge/refund call to prevent double billing.",
            "Record immutable audit ledger entries for every state transition and webhook event.",
            "Verify payment webhook signatures before mutating subscription entitlements.",
        ),
    },
    {
        "keywords": ("agent", "llm", "rag", "prompt", "workflow", "eval", "copilot", "智能体", "知识库"),
        "entities": ("Workspace", "RunSession", "ContextDocument", "EvalTrace"),
        "resource": "runs",
        "action_verb": "Execute grounded agent workflow run",
        "async_component": "Model & Tool Orchestrator",
        "external_target": "LLM Provider API",
        "invariants": (
            "Enforce strict per-request token, latency, and retry budgets with deterministic offline fallback.",
            "Redact API keys and PII before persisting traces, logs, or error messages.",
            "Validate all tool outputs against typed schemas before mutating persisted state.",
            "Separate untrusted retrieved context from system instructions to resist prompt injection.",
        ),
    },
    {
        "keywords": ("chat", "message", "notification", "alert", "realtime", "collab", "通知", "消息"),
        "entities": ("Workspace", "Channel", "MessageRecord", "DeliveryReceipt"),
        "resource": "messages",
        "action_verb": "Publish and fan out message",
        "async_component": "Fan-Out Delivery Worker",
        "external_target": "Notification Provider",
        "invariants": (
            "Enforce channel membership authorization on both HTTP and realtime subscription paths.",
            "Apply per-user rate limits and payload size caps on publish endpoints.",
            "Persist messages before fan-out so offline consumers can recover via cursor pagination.",
            "Apply strict timeouts on third-party email/push providers with circuit breaking.",
        ),
    },
)

DEFAULT_DOMAIN_PROFILE: dict[str, Any] = {
    "entities": ("Workspace", "PrimaryRecord", "WorkflowJob", "AuditLog"),
    "resource": "records",
    "action_verb": "Create and process domain record",
    "async_component": "Background Job Worker",
    "external_target": "External Integration API",
    "invariants": (
        "Require explicit authentication and tenant ownership checks on all mutating endpoints.",
        "Validate all request bodies and query parameters through strict typed schemas.",
        "Use parameterized database queries exclusively and apply explicit timeouts to all outbound calls.",
        "Return uniform structured error envelopes without leaking stack traces or secrets.",
    ),
}

# 文本清理与提取正则常量
LEADING_VERB_PATTERN = re.compile(
    r"^(?:build|create|design|develop|make|implement|launch|write)\s+(?:a|an|the)?\s*"
    r"|^(?:做一个|构建一个|开发一个|设计一个|实现一个|打造一个)\s*",
    re.IGNORECASE,
)
HTML_SCRIPT_STYLE_PATTERN = re.compile(
    r"<(script|style)[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)
HTML_TAG_PATTERN = re.compile(r"<[^>]+>")
WHITESPACE_PATTERN = re.compile(r"\s+")
JSON_FENCE_PATTERN = re.compile(r"```(?:json)?\s*\r?\n?(.*?)\r?\n?```", re.DOTALL | re.IGNORECASE)
DELIMITED_SECTION_PATTERN = re.compile(
    r"===([A-Z0-9_]+)===\s*\r?\n(.*?)(?=\r?\n===[A-Z0-9_]+===|\Z)",
    re.DOTALL,
)


def _validate_idea(idea: str, min_length: int = MIN_IDEA_LENGTH) -> str:
    """校验并清洗产品想法输入，拦截空值、过短或超长文本。"""
    cleaned = (idea or "").strip()
    if len(cleaned) < min_length:
        raise ValueError(f"Idea must be at least {min_length} characters after trimming.")
    if len(cleaned) > MAX_IDEA_LENGTH:
        raise ValueError(f"Idea exceeds maximum allowed length of {MAX_IDEA_LENGTH} characters.")
    return cleaned


def _normalize_stack(stack: str, idea: str) -> str:
    """校验技术栈参数，当为 auto 时按想法关键词自动推断最合适预设。"""
    key = (stack or STACK_AUTO).strip().lower()
    if key not in STACK_PRESETS:
        valid = ", ".join(STACK_PRESETS.keys())
        raise ValueError(f"Unsupported stack preset '{stack}'. Valid presets: {valid}")
    if key != STACK_AUTO:
        return key

    padded = f" {idea.lower()} "
    if any(kw in padded for kw in CLI_MCP_KEYWORDS):
        return STACK_PYTHON_CLI_MCP
    if any(kw in padded for kw in GO_KEYWORDS):
        return STACK_GO_REACT
    if any(kw in padded for kw in NEXTJS_KEYWORDS):
        return STACK_NEXTJS_FULLSTACK
    return STACK_FASTAPI_NEXTJS


def _normalize_language(language: str) -> str:
    """校验输出语言参数。"""
    key = (language or LANG_EN).strip().lower()
    if key not in OUTPUT_LANGUAGES:
        valid = ", ".join(OUTPUT_LANGUAGES.keys())
        raise ValueError(f"Unsupported output language '{language}'. Valid values: {valid}")
    return key


def _derive_project_name(idea: str) -> str:
    """从产品想法中提取简短、无噪音的项目名称。"""
    first_clause = re.split(r"[\n。！？!?;]", idea, maxsplit=1)[0].strip()
    trimmed = LEADING_VERB_PATTERN.sub("", first_clause).strip(" -:,.")
    if not trimmed:
        trimmed = first_clause

    words = trimmed.split()
    if len(words) > 6:
        candidate = " ".join(words[:6])
    else:
        candidate = trimmed

    # 英文想法规整为标题大小写，中文想法保持原样
    if candidate.isascii():
        candidate = " ".join(
            word if word.isupper() else word.capitalize() for word in candidate.split()
        )
    candidate = candidate[:MAX_PROJECT_NAME_LENGTH].strip(" -:,.")
    return candidate or "VibeDoc Project"


def _select_domain_profile(idea: str) -> dict[str, Any]:
    """按产品想法关键词匹配最贴近的领域画像。"""
    lowered = idea.lower()
    for profile in DOMAIN_PROFILES:
        if any(keyword in lowered for keyword in profile["keywords"]):
            return profile
    return DEFAULT_DOMAIN_PROFILE


def _strip_html_to_text(raw_text: str) -> str:
    """安全剥离 HTML 标签并压缩空白，供参考链接上下文摘要使用。"""
    without_scripts = HTML_SCRIPT_STYLE_PATTERN.sub(" ", raw_text)
    without_tags = HTML_TAG_PATTERN.sub(" ", without_scripts)
    unescaped = html.unescape(without_tags)
    return WHITESPACE_PATTERN.sub(" ", unescaped).strip()


def _fetch_reference_summary(reference_url: str) -> str:
    """使用 SSRF 安全抓取参考链接摘要，失败或被拦时返回非致命提示。"""
    cleaned_url = (reference_url or "").strip()
    if not cleaned_url:
        return ""
    try:
        raw = safe_fetch_text(cleaned_url)
    except SecurityError as exc:
        return f"Reference URL skipped by security policy: {exc}"
    except Exception as exc:  # noqa: BLE001 - 外部网络错误必须降级而不中断规格生成
        safe_err = redact_secrets(str(exc))[:160]
        return f"Reference URL unreachable ({type(exc).__name__}): {safe_err}"

    plain = redact_secrets(_strip_html_to_text(raw))
    if not plain:
        return f"Fetched {cleaned_url} (no readable text content extracted)."
    if len(plain) > MAX_REFERENCE_SUMMARY_CHARS:
        plain = f"{plain[:MAX_REFERENCE_SUMMARY_CHARS].rstrip()}..."
    return f"Source ({cleaned_url}): {plain}"


def _enforce_agents_md_budget(agents_md: str) -> str:
    """确保 AGENTS.md 严格小于 150 行，符合现代编码 Agent 上下文窗口要求。"""
    lines = agents_md.replace("\r\n", "\n").strip().split("\n")
    if len(lines) <= MAX_AGENTS_MD_LINES:
        return "\n".join(lines)
    kept = lines[: MAX_AGENTS_MD_LINES - 2]
    kept.append("")
    kept.append("<!-- Compacted to stay strictly under 150 lines for coding agents -->")
    return "\n".join(kept)


def _build_deterministic_diagrams(
    project_name: str,
    stack_key: str,
    profile: Mapping[str, Any],
) -> tuple[str, str]:
    """构建贴合当前领域与技术栈的 Mermaid v11 架构图与请求时序图。"""
    preset = STACK_PRESETS[stack_key]
    slug = sanitize_node_id(project_name, prefix="app")
    resource = profile["resource"]
    worker_label = profile["async_component"]
    external_label = profile["external_target"]
    db_label = preset["database"]

    if stack_key == STACK_PYTHON_CLI_MCP:
        arch_raw = "\n".join(
            [
                "flowchart TD",
                '    user(["Developer / AI Agent"])',
                '    subgraph sg_entry["Entrypoints"]',
                '        cli_ep["CLI (argparse)"]',
                '        mcp_ep["stdio MCP Server (JSON-RPC 2.0)"]',
                "    end",
                f'    subgraph sg_core["{project_name} Core"]',
                f'        {slug}_guard["Input & Security Validator"]',
                f'        {slug}_engine["Core Domain Engine ({resource})"]',
                f'        {slug}_worker["{worker_label}"]',
                "    end",
                f'    store[("{db_label}")]',
                f'    ext(["{external_label}"])',
                "    user --> cli_ep",
                "    user --> mcp_ep",
                f"    cli_ep --> {slug}_guard",
                f"    mcp_ep --> {slug}_guard",
                f"    {slug}_guard --> {slug}_engine",
                f"    {slug}_engine --> store",
                f"    {slug}_engine --> {slug}_worker",
                f"    {slug}_worker --> ext",
            ]
        )
        seq_raw = "\n".join(
            [
                "sequenceDiagram",
                "    participant Agent as Developer or Agent",
                "    participant Entry as CLI or MCP Server",
                "    participant Engine as Core Engine",
                "    participant Store as Local Store",
                f"    Agent->>Entry: Invoke {resource} command or tool",
                "    Entry->>Engine: Validate input & security policy",
                "    Engine->>Store: Persist state and audit record",
                "    Store-->>Engine: Committed",
                "    Engine-->>Entry: Typed result payload",
                "    Entry-->>Agent: Structured JSON or Markdown output",
            ]
        )
        return sanitize_mermaid_code(arch_raw), sanitize_mermaid_code(seq_raw)

    arch_raw = "\n".join(
        [
            "flowchart TD",
            '    client(["Web / API Client"])',
            '    subgraph sg_edge["API & Auth Boundary"]',
            '        auth["AuthN / Tenant Guard"]',
            f'        api["API Router (/api/v1/{resource})"]',
            "    end",
            f'    subgraph sg_core["{project_name} Services"]',
            '        validator["Typed Schema Validator"]',
            f'        svc["Core Service ({resource})"]',
            f'        worker["{worker_label}"]',
            "    end",
            f'    db[("{db_label}")]',
            f'    ext(["{external_label}"])',
            "    client --> auth",
            "    auth --> api",
            "    api --> validator",
            "    validator --> svc",
            "    svc --> db",
            "    svc --> worker",
            "    worker --> ext",
        ]
    )
    seq_raw = "\n".join(
        [
            "sequenceDiagram",
            "    participant Client as Client",
            "    participant Auth as Auth Guard",
            "    participant API as Backend API",
            "    participant DB as Database",
            f"    participant Worker as {worker_label}",
            f"    Client->>API: POST /api/v1/{resource} (Idempotency-Key)",
            "    API->>Auth: Verify credentials and tenant scope",
            "    Auth-->>API: Authorized context",
            "    Note over API: Validate payload with strict schema",
            "    API->>DB: Insert record and enqueue job",
            "    DB-->>API: Transaction committed",
            "    API-->>Client: 202 Accepted with record ID",
            f"    Worker->>DB: Claim pending {resource} job",
            "    Worker->>DB: Mark completed or schedule retry",
        ]
    )
    return sanitize_mermaid_code(arch_raw), sanitize_mermaid_code(seq_raw)


def _build_deterministic_slices(
    project_name: str,
    idea: str,
    stack_key: str,
    profile: Mapping[str, Any],
    language: str,
) -> tuple[SliceCard, ...]:
    """构建 5 张垂直切片任务卡，每张均含精确文件路径、验收标准、验证命令与独立提示词。"""
    preset = STACK_PRESETS[stack_key]
    files = preset["files"]
    verify = preset["verify"]
    entities = ", ".join(profile["entities"])
    resource = profile["resource"]
    worker = profile["async_component"]
    is_zh = language == LANG_ZH

    specs: list[tuple[str, str, str, tuple[str, ...], tuple[str, ...], str]] = [
        (
            "S1",
            "核心数据模型与 Schema 底座" if is_zh else "Core Domain Models & Schema Foundation",
            (
                f"为 {project_name} 建立不可变领域模型（{entities}）与迁移脚本。"
                if is_zh
                else f"Define typed domain models ({entities}), strict validation schemas, and initial migrations for {project_name}."
            ),
            files["schema"],
            (
                f"All primary entities ({entities}) have typed schemas with explicit required/optional bounds.",
                "Invalid or malformed payloads are rejected before hitting persistence.",
                "Migration / schema validation passes cleanly on a fresh database.",
            ),
            verify["schema"],
        ),
        (
            "S2",
            "主写入路径与接口契约" if is_zh else "Primary Write Path & Interface Contract",
            (
                f"实现 {resource} 的核心创建、查询与幂等处理逻辑。"
                if is_zh
                else f"Implement the core {resource} create/read contract with idempotency and structured error envelopes."
            ),
            files["write"],
            (
                f"Core {resource} creation persists records atomically and returns typed responses.",
                "Duplicate requests with the same idempotency key return the original result safely.",
                "Boundary errors return deterministic 4xx JSON error envelopes without stack traces.",
            ),
            verify["write"],
        ),
        (
            "S3",
            f"{worker} 与异步可靠性链路" if is_zh else f"{worker} & Reliability Path",
            (
                f"实现 {worker}、出站超时保护与指数退避重试机制。"
                if is_zh
                else f"Implement {worker} execution, bounded retries, dead-letter handling, and explicit outbound timeouts."
            ),
            files["async"],
            (
                "All outbound network or upstream calls declare explicit timeouts and handle failures gracefully.",
                "Transient upstream failures retry with bounded exponential backoff and record attempt metadata.",
                "Terminal failures transition cleanly to dead-letter / failed state without crashing workers.",
            ),
            verify["async"],
        ),
        (
            "S4",
            "鉴权边界、输入安全与密钥脱敏" if is_zh else "Auth Guards, Security & Failure-Mode Hardening",
            (
                "补齐租户隔离鉴权守卫、SSRF 防护、限流与日志密钥脱敏。"
                if is_zh
                else "Enforce authentication, tenant isolation, SSRF protection, and secret redaction across logs and errors."
            ),
            files["security"],
            (
                "Unauthenticated requests to mutating endpoints receive 401/403 with zero state change.",
                "Cross-tenant resource access attempts are blocked and covered by regression tests.",
                "Secrets, bearer tokens, and passwords never appear in logs or error payloads.",
            ),
            verify["security"],
        ),
        (
            "S5",
            "端到端验收流与可运行打包" if is_zh else "End-to-End Verification & Packaging",
            (
                "串通端到端主链路自测、静态检查与可复现本地启动配置。"
                if is_zh
                else "Wire the end-to-end happy path + failure-path tests, lint checks, and reproducible local startup."
            ),
            files["e2e"],
            (
                f"End-to-end flow for '{project_name}' passes against a clean environment with zero manual patches.",
                "Lint, type checks, and full unit/integration test suite exit 0.",
                "Health endpoint / CLI smoke check reports status without exposing credentials.",
            ),
            verify["e2e"],
        ),
    ]

    cards: list[SliceCard] = []
    for sid, title, goal, target_files, criteria, cmd in specs:
        prompt = _format_slice_agent_prompt(
            project_name=project_name,
            idea=idea,
            slice_id=sid,
            title=title,
            goal=goal,
            files_to_touch=target_files,
            acceptance_criteria=criteria,
            verification_cmd=cmd,
        )
        cards.append(
            SliceCard(
                id=sid,
                title=title,
                goal=goal,
                files_to_touch=target_files,
                acceptance_criteria=criteria,
                verification_cmd=cmd,
                agent_prompt=prompt,
            )
        )
    return tuple(cards)


def _format_slice_agent_prompt(
    *,
    project_name: str,
    idea: str,
    slice_id: str,
    title: str,
    goal: str,
    files_to_touch: Sequence[str],
    acceptance_criteria: Sequence[str],
    verification_cmd: str,
) -> str:
    """生成可直接粘贴给 AI 编程 Agent 的单切片执行提示词。"""
    files_str = ", ".join(f"`{path}`" for path in files_to_touch)
    criteria_lines = "\n".join(f"- {item}" for item in acceptance_criteria)
    return (
        f"Implement slice {slice_id} ({title}) for {project_name}.\n"
        f"Context: {idea}\n"
        f"Read SPEC.md and AGENTS.md first. Stay strictly within {files_str}.\n"
        f"Goal: {goal}\n"
        f"Acceptance criteria:\n{criteria_lines}\n"
        f"Run `{verification_cmd}` and report actual command output before finishing."
    )


def _render_spec_md(
    project_name: str,
    idea: str,
    stack_key: str,
    language: str,
    profile: Mapping[str, Any],
    reference_summary: str,
) -> str:
    """生成离线确定性 SPEC.md，聚焦问题边界、非目标、数据模型、接口契约与失效不变量。"""
    preset = STACK_PRESETS[stack_key]
    entities = profile["entities"]
    resource = profile["resource"]
    invariants = profile["invariants"]
    is_zh = language == LANG_ZH
    is_bi = language == LANG_BILINGUAL

    h_problem = "## 1. 问题与范围 / Problem & Scope" if is_bi else ("## 1. 问题与范围" if is_zh else "## 1. Problem & Scope")
    h_nongoals = "## 2. 明确非目标 / Non-Goals" if is_bi else ("## 2. 明确非目标" if is_zh else "## 2. Non-Goals")
    h_flows = "## 3. 核心用户链路 / Core User Flows" if is_bi else ("## 3. 核心用户链路" if is_zh else "## 3. Core User Flows")
    h_data = "## 4. 数据模型 / Data Model" if is_bi else ("## 4. 数据模型" if is_zh else "## 4. Data Model")
    h_api = "## 5. 接口契约 / API & Interface Contract" if is_bi else ("## 5. 接口契约" if is_zh else "## 5. API & Interface Contract")
    h_sec = "## 6. 安全与故障不变量 / Security & Failure-Mode Invariants" if is_bi else ("## 6. 安全与故障不变量" if is_zh else "## 6. Security & Failure-Mode Invariants")

    entity_rows = "\n".join(
        f"| `{name}` | `id`, `tenant_id`, `status`, `created_at`, `updated_at` | Owned by core domain service |"
        for name in entities
    )
    invariant_lines = "\n".join(f"- {item}" for item in invariants)

    if stack_key == STACK_PYTHON_CLI_MCP:
        contract_block = "\n".join(
            [
                f"- `app_cli run --input <path> --format json|md`: Execute primary {resource} workflow and exit non-zero on policy failure.",
                f"- `app_cli inspect <id>`: Return typed inspection JSON for a persisted `{entities[1]}`.",
                f"- MCP tool `execute_{resource}`: Accepts typed JSON arguments, enforces timeouts/limits, returns structured JSON.",
                "- Error envelope: `{\"error\": {\"code\": \"STRING\", \"message\": \"STRING\", \"retryable\": false}}`.",
            ]
        )
    else:
        contract_block = "\n".join(
            [
                f"- `POST /api/v1/{resource}`: Authenticated write endpoint. Requires `Idempotency-Key` header and validated JSON body; returns `201`/`202` with resource ID.",
                f"- `GET /api/v1/{resource}`: Cursor-paginated list scoped strictly to the authenticated tenant.",
                f"- `GET /api/v1/{resource}/{{id}}`: Fetch single `{entities[1]}` with execution status and recent attempts.",
                f"- `DELETE /api/v1/{resource}/{{id}}`: Soft-delete / revoke resource; requires owner/admin guard.",
                "- `GET /api/health`: Dependency-safe liveness & configuration summary (zero secrets).",
                "- Error envelope: `{\"error\": {\"code\": \"STRING\", \"message\": \"STRING\", \"request_id\": \"UUID\"}}`.",
            ]
        )

    ref_section = ""
    if reference_summary:
        ref_section = f"\n\n## 7. Reference Context\n\n{reference_summary}"

    return f"""# {project_name} — Engineering Specification (SPEC.md)

{h_problem}

- **Product Goal**: {idea}
- **Target Stack**: `{stack_key}` ({preset['backend']} / {preset['frontend']} / {preset['database']})
- **Delivery Mode**: Vertical-slice incremental delivery designed for AI coding agents and human reviewers.

{h_nongoals}

- Do not introduce multi-region active-active clustering, custom auth crypto, or speculative plugin marketplaces in v1.
- Do not add heavy background brokers or third-party SDKs beyond the declared stack preset.
- Do not persist secrets, bearer tokens, or raw PII inside logs, traces, or exported snapshots.

{h_flows}

1. **Provision & Configure**: Authorized operator creates a scoped `{entities[0]}` and configures `{entities[1]}` with validated parameters.
2. **Primary Execution Loop**: Caller triggers `{profile['action_verb']}` via a typed boundary with an idempotency key; state persists atomically before side effects run.
3. **Async Processing & Recovery**: `{profile['async_component']}` processes queued work with explicit timeouts, bounded retries, and observable terminal failure states.
4. **Inspection & Audit**: Operator queries status, delivery/execution history, and `{entities[-1]}` records scoped strictly to their tenant.

{h_data}

| Entity | Core Fields | Ownership & Constraint |
| --- | --- | --- |
{entity_rows}

{h_api}

{contract_block}

{h_sec}

{invariant_lines}{ref_section}
""".strip()


def _render_agents_md(
    project_name: str,
    stack_key: str,
    profile: Mapping[str, Any],
    language: str,
) -> str:
    """生成严格小于 150 行的现代 AGENTS.md 仓库协作契约。"""
    preset = STACK_PRESETS[stack_key]
    invariants = "\n".join(f"- {item}" for item in profile["invariants"])
    header_note = (
        f"# AGENTS.md — {project_name}（Agent 协作契约）"
        if language == LANG_ZH
        else f"# AGENTS.md — {project_name}"
    )

    content = f"""{header_note}

Repository contract for Claude Code, Codex, Cursor, and Antigravity. Read `SPEC.md` and `TASKS.md` before editing files.

## Stack & Commands

- **Backend**: {preset['backend']}
- **Frontend / Surface**: {preset['frontend']}
- **Storage**: {preset['database']}
- **Run locally**: `{preset['dev_cmd']}`
- **Lint**: `{preset['lint_cmd']}`
- **Test**: `{preset['test_cmd']}`

## Architecture Boundaries

- Keep transport handlers thin: validate inputs at the boundary, delegate business rules to service modules, and isolate storage queries in repository/model modules.
- Never import transport/request objects inside domain services or background workers.
- Keep one slice per PR/change set using the file targets declared in `TASKS.md`.

## Coding Standards

- Prefer explicit types, immutable/frozen DTOs where practical, and named constants instead of magic numbers.
- Keep functions single-responsibility and shallow (`<= 3` logical nesting levels).
- Never silence errors with bare `except:` or empty `catch`; return typed error envelopes and structured logs.
- Every outbound HTTP/RPC/DB call must declare an explicit timeout and bounded retry policy.

## Do-Not-Break Invariants

{invariants}
- Never commit `.env` files, real API keys, or production credentials.
- Never weaken auth guards, schema validation, or existing regression tests to make a check pass.

## Verification Before Completion

1. Run the slice's `verification_cmd` from `TASKS.md` and observe exit code 0.
2. Run `{preset['lint_cmd']}` and `{preset['test_cmd']}` before handing off.
3. Report exact commands run and files modified; mark anything unexecuted as unverified.
""".strip()
    return _enforce_agents_md_budget(content)


def _render_tasks_md(project_name: str, slices: Sequence[SliceCard]) -> str:
    """将垂直切片任务卡渲染为清晰的 TASKS.md。"""
    sections: list[str] = [
        f"# {project_name} — Vertical Slice Tasks (TASKS.md)",
        "",
        "Execute slices sequentially (`S1` -> `S5`). Each slice is independently testable and ships a working vertical boundary.",
        "",
    ]
    for card in slices:
        files_md = ", ".join(f"`{path}`" for path in card.files_to_touch)
        criteria_md = "\n".join(f"- [ ] {item}" for item in card.acceptance_criteria)
        sections.extend(
            [
                f"## {card.id}: {card.title}",
                "",
                f"- **Goal**: {card.goal}",
                f"- **Files to touch**: {files_md}",
                f"- **Verification**: `{card.verification_cmd}`",
                "",
                "### Acceptance Criteria",
                criteria_md,
                "",
                "### Agent Prompt",
                "```text",
                card.agent_prompt,
                "```",
                "",
            ]
        )
    return "\n".join(sections).strip()


def _render_legacy_plan_md(
    project_name: str,
    idea: str,
    stack_key: str,
    spec_md: str,
    agents_md: str,
    tasks_md: str,
    architecture_mermaid: str,
    sequence_mermaid: str,
) -> str:
    """合并生成单文档 PLAN.md，兼容单文件 .md/.html/.docx/.pdf 导出。"""
    return f"""# {project_name} — Unified Architecture Plan

> **Idea**: {idea}
> **Stack Preset**: `{stack_key}`

---

{spec_md}

---

## Architecture Diagram

```mermaid
{architecture_mermaid}
```

## Request Sequence Diagram

```mermaid
{sequence_mermaid}
```

---

{tasks_md}

---

{agents_md}
""".strip()


def _build_offline_spec_pack(
    idea: str,
    stack_key: str,
    language: str,
    reference_summary: str,
) -> SpecPack:
    """在零 API 密钥条件下生成完整、确定性、面向 Agent 的 SpecPack。"""
    project_name = _derive_project_name(idea)
    profile = _select_domain_profile(idea)
    arch_mmd, seq_mmd = _build_deterministic_diagrams(project_name, stack_key, profile)
    slices = _build_deterministic_slices(project_name, idea, stack_key, profile, language)
    spec_md = _render_spec_md(
        project_name=project_name,
        idea=idea,
        stack_key=stack_key,
        language=language,
        profile=profile,
        reference_summary=reference_summary,
    )
    agents_md = _render_agents_md(project_name, stack_key, profile, language)
    tasks_md = _render_tasks_md(project_name, slices)
    legacy_plan_md = _render_legacy_plan_md(
        project_name=project_name,
        idea=idea,
        stack_key=stack_key,
        spec_md=spec_md,
        agents_md=agents_md,
        tasks_md=tasks_md,
        architecture_mermaid=arch_mmd,
        sequence_mermaid=seq_mmd,
    )

    return SpecPack(
        project_name=project_name,
        idea=idea,
        stack=stack_key,
        language=language,
        spec_md=spec_md,
        agents_md=agents_md,
        tasks_md=tasks_md,
        architecture_mermaid=arch_mmd,
        sequence_mermaid=seq_mmd,
        slices=slices,
        mode=MODE_DETERMINISTIC,
        provider_used=DEFAULT_PROVIDER_NAME,
        legacy_plan_md=legacy_plan_md,
        reference_summary=reference_summary,
    )


def _is_llm_live(llm_client: Any) -> bool:
    """以鸭子类型安全探测 LLM 客户端是否具备在线调用能力。"""
    if llm_client is None:
        return False
    checker = getattr(llm_client, "is_live", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except Exception:  # noqa: BLE001
        return False


def _build_llm_spec_prompts(
    idea: str,
    stack_key: str,
    language: str,
    reference_summary: str,
) -> tuple[str, str]:
    """构造面向现代编码 Agent 规格包的结构化提示词。"""
    preset = STACK_PRESETS[stack_key]
    lang_label = OUTPUT_LANGUAGES[language]
    system_prompt = (
        "You are a staff software architect generating a 2026 AI-agent-ready Spec Pack. "
        "Return ONLY valid JSON with keys: project_name, spec_md, agents_md, "
        "architecture_mermaid, sequence_mermaid, slices. "
        "No marketing fluff, no Gantt timelines. Keep agents_md strictly under 120 lines. "
        "slices must be a list of 4 to 6 objects with keys: id, title, goal, "
        "files_to_touch (list of strings), acceptance_criteria (list of strings), "
        "verification_cmd, agent_prompt. "
        "architecture_mermaid must start with 'flowchart TD'. "
        "sequence_mermaid must start with 'sequenceDiagram'. "
        "Quote every Mermaid label containing spaces, slashes, colons, parentheses, or Unicode."
    )
    ref_line = f"\nReference context:\n{reference_summary}\n" if reference_summary else ""
    user_prompt = (
        f"Product idea: {idea}\n"
        f"Stack preset: {stack_key} ({preset['backend']} / {preset['frontend']} / {preset['database']})\n"
        f"Output language: {lang_label}\n"
        f"{ref_line}"
        "spec_md must cover: Problem, Non-Goals, Core User Flows, Data Model, API Contract, "
        "and Security & Failure-Mode Invariants."
    )
    return system_prompt, user_prompt


def _parse_json_payload(raw_text: str) -> dict[str, Any] | None:
    """尝试从原始模型输出中解析 JSON 对象（兼容 markdown json 围栏）。"""
    cleaned = (raw_text or "").strip()
    if not cleaned:
        return None
    candidates = [cleaned]
    fence_match = JSON_FENCE_PATTERN.search(cleaned)
    if fence_match:
        candidates.insert(0, fence_match.group(1).strip())
    brace_start = cleaned.find("{")
    brace_end = cleaned.rfind("}")
    if brace_start != -1 and brace_end > brace_start:
        candidates.append(cleaned[brace_start : brace_end + 1])

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            continue
    return None


def _parse_delimited_payload(raw_text: str) -> dict[str, Any] | None:
    """当模型未返回 JSON 时，尝试解析 ===SECTION=== 分隔格式。"""
    matches = DELIMITED_SECTION_PATTERN.findall(raw_text or "")
    if not matches:
        return None
    mapping: dict[str, Any] = {}
    for key, body in matches:
        mapping[key.lower()] = body.strip()
    return mapping or None


def _parse_llm_slices(
    raw_slices: Any,
    fallback_slices: tuple[SliceCard, ...],
) -> tuple[SliceCard, ...]:
    """将模型返回的切片列表规整为 SliceCard，数量不足时安全回退。"""
    if not isinstance(raw_slices, list):
        return fallback_slices

    parsed: list[SliceCard] = []
    for idx, item in enumerate(raw_slices[:MAX_SLICE_COUNT], start=1):
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        goal = str(item.get("goal") or "").strip()
        if not title or not goal:
            continue
        files = _coerce_str_tuple(item.get("files_to_touch"))
        criteria = _coerce_str_tuple(item.get("acceptance_criteria"))
        sid = str(item.get("id") or f"S{idx}").strip()
        cmd = str(item.get("verification_cmd") or "pytest -q").strip()
        prompt = str(item.get("agent_prompt") or f"Implement {sid}: {title}. {goal}").strip()
        parsed.append(
            SliceCard(
                id=sid,
                title=title,
                goal=goal,
                files_to_touch=files,
                acceptance_criteria=criteria,
                verification_cmd=cmd,
                agent_prompt=prompt,
            )
        )

    if len(parsed) < MIN_SLICE_COUNT:
        return fallback_slices
    return tuple(parsed)


def _coerce_str_tuple(value: Any) -> tuple[str, ...]:
    """将列表或逗号分隔字符串转为非空字符串元组。"""
    if isinstance(value, (list, tuple)):
        return tuple(str(v).strip() for v in value if str(v).strip())
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    return ()


def _pick_valid_mermaid(candidate: Any, fallback: str) -> str:
    """净化并校验 LLM 生成的 Mermaid 图，非法时静默回退到确定性版本。"""
    if not isinstance(candidate, str) or not candidate.strip():
        return fallback
    sanitized = sanitize_mermaid_code(candidate)
    is_valid, _ = validate_mermaid_syntax(sanitized)
    return sanitized if is_valid else fallback


def _merge_llm_spec(
    payload: Mapping[str, Any],
    baseline: SpecPack,
    provider_label: str,
) -> SpecPack:
    """将模型输出与离线基线合并，确保每个字段完整且图表语法 100% 合法。"""
    project_name = str(payload.get("project_name") or "").strip() or baseline.project_name
    spec_md = str(payload.get("spec_md") or "").strip() or baseline.spec_md
    raw_agents = str(payload.get("agents_md") or "").strip() or baseline.agents_md
    agents_md = _enforce_agents_md_budget(raw_agents)

    slices = _parse_llm_slices(payload.get("slices"), baseline.slices)
    raw_tasks = str(payload.get("tasks_md") or "").strip()
    tasks_md = raw_tasks if raw_tasks and "slices" not in payload else _render_tasks_md(project_name, slices)

    arch_mmd = _pick_valid_mermaid(payload.get("architecture_mermaid"), baseline.architecture_mermaid)
    seq_mmd = _pick_valid_mermaid(payload.get("sequence_mermaid"), baseline.sequence_mermaid)
    legacy_plan_md = _render_legacy_plan_md(
        project_name=project_name,
        idea=baseline.idea,
        stack_key=baseline.stack,
        spec_md=spec_md,
        agents_md=agents_md,
        tasks_md=tasks_md,
        architecture_mermaid=arch_mmd,
        sequence_mermaid=seq_mmd,
    )

    return SpecPack(
        project_name=project_name[:MAX_PROJECT_NAME_LENGTH],
        idea=baseline.idea,
        stack=baseline.stack,
        language=baseline.language,
        spec_md=redact_secrets(spec_md),
        agents_md=redact_secrets(agents_md),
        tasks_md=redact_secrets(tasks_md),
        architecture_mermaid=arch_mmd,
        sequence_mermaid=seq_mmd,
        slices=slices,
        mode=MODE_AI_ENHANCED,
        provider_used=provider_label,
        legacy_plan_md=redact_secrets(legacy_plan_md),
        reference_summary=baseline.reference_summary,
    )


def _format_provider_label(response: Any) -> str:
    """从 LLM 响应对象提取可展示的 provider:model 标签。"""
    provider = str(getattr(response, "provider", "") or DEFAULT_PROVIDER_NAME).strip()
    model = str(getattr(response, "model", "") or "").strip()
    if model and model != provider:
        return f"{provider}:{model}"
    return provider


def generate_spec_pack(
    idea: str,
    stack: str = STACK_AUTO,
    language: str = LANG_EN,
    reference_url: str = "",
    llm_client: Any = None,
    enable_ai: bool = True,
) -> SpecPack:
    """
    生成现代 AI-Agent-Ready 规格包（SpecPack）。

    优先在 enable_ai=True 且 llm_client 在线时调用模型增强内容；
    当处于离线、无密钥或模型返回异常时，无缝回退到高质量确定性离线规格包。
    """
    cleaned_idea = _validate_idea(idea, min_length=MIN_IDEA_LENGTH)
    resolved_stack = _normalize_stack(stack, cleaned_idea)
    resolved_lang = _normalize_language(language)
    reference_summary = _fetch_reference_summary(reference_url)

    baseline = _build_offline_spec_pack(
        idea=cleaned_idea,
        stack_key=resolved_stack,
        language=resolved_lang,
        reference_summary=reference_summary,
    )

    if not enable_ai or not _is_llm_live(llm_client):
        return baseline

    system_prompt, user_prompt = _build_llm_spec_prompts(
        cleaned_idea, resolved_stack, resolved_lang, reference_summary
    )
    try:
        # 仅使用两参数签名调用，兼容任意鸭子类型测试桩与 LLMClient
        response = llm_client.complete(system_prompt, user_prompt)
    except Exception:  # noqa: BLE001 - LLM 失败时无损回退确定性输出
        return baseline

    if not getattr(response, "ok", True) or not getattr(response, "is_live", True):
        return baseline

    content = str(getattr(response, "content", "") or "").strip()
    payload = _parse_json_payload(content) or _parse_delimited_payload(content)
    if not payload or not any(
        payload.get(key) for key in ("spec_md", "agents_md", "slices", "tasks_md")
    ):
        return baseline

    return _merge_llm_spec(payload, baseline, _format_provider_label(response))


def _build_offline_refined_idea(idea: str) -> str:
    """在离线模式下将粗略想法提炼为范围、目标用户、核心闭环与约束。"""
    project_name = _derive_project_name(idea)
    profile = _select_domain_profile(idea)
    inferred_stack = _normalize_stack(STACK_AUTO, idea)
    entities = ", ".join(profile["entities"])

    return "\n".join(
        [
            f"### {project_name}",
            f"- **Scope**: Deliver an end-to-end MVP for: {idea} (recommended stack: `{inferred_stack}`).",
            f"- **Target Users**: Developers and operators who need reliable `{profile['resource']}` workflows without manual glue code.",
            f"- **Core Loop**: Authenticated user submits a validated request -> system persists `{entities}` atomically -> `{profile['async_component']}` executes side effects with retries and observable status.",
            "- **Key Constraints & Non-Goals**: Enforce tenant isolation, schema validation, explicit timeouts, and secret redaction from day one; defer multi-region clustering and custom billing UIs until post-v1.",
        ]
    )


def refine_idea(idea: str, llm_client: Any = None) -> str:
    """将一句粗略产品想法锐化为包含范围、目标用户、核心闭环与约束的清晰需求描述。"""
    cleaned = _validate_idea(idea, min_length=MIN_REFINE_IDEA_LENGTH)
    if not _is_llm_live(llm_client):
        return _build_offline_refined_idea(cleaned)

    system_prompt = (
        "You are a concise product architect. Sharpen the user's rough product idea into "
        "four tight Markdown bullets: Scope, Target Users, Core Loop, and Key Constraints & Non-Goals. "
        "Keep under 180 words, concrete and technical, zero marketing fluff."
    )
    user_prompt = f"Rough idea:\n{cleaned}"
    try:
        response = llm_client.complete(system_prompt, user_prompt)
    except Exception:  # noqa: BLE001
        return _build_offline_refined_idea(cleaned)

    if getattr(response, "ok", True) and getattr(response, "is_live", True):
        refined = str(getattr(response, "content", "") or "").strip()
        if refined:
            return redact_secrets(refined)
    return _build_offline_refined_idea(cleaned)
