# VibeDoc v2.0: Bidirectional AI Architecture Studio

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Web%20Studio-009688.svg)](https://fastapi.tiangolo.com/)
[![MCP](https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-1D4ED8.svg)](https://modelcontextprotocol.io/)
[![GitHub stars](https://img.shields.io/github/stars/calderbuild/VibeDoc?style=social)](https://github.com/calderbuild/VibeDoc)

<div align="center">

**Map existing backend code into architecture diagrams and gap audits in under 1 second, or compile a product idea into an agent-ready spec pack.**

Best Topic Award, OpenManus Hackathon

[Live Demo](https://vibedoc-seven.vercel.app) | [中文文档](./README.zh.md) | [Deployment Guide](./DEPLOYMENT.md) | [Security Policy](./SECURITY.md) | [Demo Video](https://www.bilibili.com/video/BV1ieagzQEAC/) | [Issues](https://github.com/calderbuild/VibeDoc/issues)

</div>

---

## Why VibeDoc v2.0

In v1, VibeDoc turned a one-line idea into a long PRD and copy-paste prompts. Modern coding agents (Claude Code, Codex, Cursor, Antigravity) work better from tight repository contracts (`SPEC.md`, `AGENTS.md`, vertical task slices) than from 5,000-word waterfall documents. At the same time, fast AI-assisted coding created the reverse problem: repositories full of opaque backend routes with missing auth checks, raw unvalidated JSON payloads, unhandled database calls, and hardcoded secrets.

VibeDoc v2.0 closes both sides of that loop inside one zero-build FastAPI Web Studio, a CLI CI gate, and a zero-dependency stdio MCP server. Core static analysis and deterministic exports run locally with zero API keys; optional live LLMs layer semantic review and richer spec synthesis on top.

## Core Capabilities

### 1. Backend Lens (Code -> Architecture Map & Gap Audit)

Paste single or multi-file backend code (`# file:` / `// file:`), upload `.py`, `.js`, `.ts`, or `.zip` archives, or point the CLI/MCP server at a local repository.

- **Supported stacks**: Python (`FastAPI`, `Flask`, `Django` / DRF via stdlib `ast`) and JavaScript/TypeScript (`Express`, `Fastify`, `Hono`, `Next.js` App Router).
- **Interactive Mermaid v11 diagrams**: Generates an Architecture Map (Clients, Auth Guards / `No Auth` bypass edges, Routes, Data Models, External Services) and a Request & Auth Flow sequence diagram with zoom, raw copy, and SVG download.
- **7 deterministic gap checks (< 1s, zero API keys)**:
  - `AUTH-001`: Mutating or sensitive routes missing authentication guards
  - `VAL-001`: Raw `request.json()` / `req.body` or untyped payloads without schema validation (Pydantic, Zod, Joi, Yup)
  - `ERR-001`: Database or external calls without error handling
  - `SEC-001`: Hardcoded secrets or API credentials (evidence automatically redacted)
  - `SEC-002`: SQL string interpolation or concatenation in queries
  - `SEC-003`: Wildcard CORS (`*`) or `debug=True` exposure
  - `REL-001`: Outbound HTTP calls (`requests`, `httpx`, `fetch`, `axios`) missing explicit timeouts
- **Actionable outputs**: 0 to 100 health score, filterable findings with exact `file:line` references, a copy-paste **Agent Remediation Prompt** grouped by severity, optional `[AI Review]` findings when an LLM key is configured, and `.zip` / `.md` / `.html` / `.json` export.
- **Built-in demos**: Ships with 3 runnable-style backend fixtures (`fastapi`, `express`, `hardened`) so you can test immediately without preparing files.

![VibeDoc v2.0 Backend Lens](./image/v2-backend-lens.png)

### 2. Spec Studio (Idea -> AI-Agent-Ready Spec Pack)

Compile a product idea and optional reference URL (SSRF-guarded) into files coding agents can consume directly:

- `SPEC.md`: Problem statement, non-goals, core user flows, data model, API contract, and security/failure invariants.
- `AGENTS.md`: Concise repository contract (module boundaries, style rules, verification commands, invariants).
- `TASKS.md`: 4 to 6 vertical slice cards with target files, acceptance criteria, runnable verification commands, and self-contained agent prompts.
- **Diagrams & multi-format export**: Sanitized Mermaid v11 architecture and sequence diagrams, exported as an agent-ready `.zip` bundle or standalone `.md`, `.html`, `.docx`, and `.pdf` documents.
- **Zero-key fallback**: Works in deterministic offline mode when no API key is configured, and upgrades automatically when a live provider is available.

![VibeDoc v2.0 Spec Studio](./image/v2-spec-studio.png)

### 3. CLI CI Gate & Zero-Dependency stdio MCP Server

The same Python core powers terminal workflows and agent tool calls:

- **CLI (`python -m vibedoc`)**: `audit`, `spec`, `mcp`, and `serve` subcommands. Passing `--fail-on critical|high|medium|low` exits with code `2` when findings meet or exceed the threshold, making it ready for GitHub Actions.
- **stdio MCP server (`python -m vibedoc mcp`)**: Pure standard-library JSON-RPC 2.0 server exposing `analyze_backend_architecture`, `audit_backend_gaps`, and `generate_agent_spec_pack`.

## Multi-Provider LLM Support

VibeDoc never defaults to a paid OpenAI Platform key. When `VIBEDOC_PROVIDER=auto` (default), it selects the first configured provider in this order, or falls back cleanly to zero-key offline mode:

| Priority | Provider | Environment Variables | Default Model | Notes |
| --- | --- | --- | --- | --- |
| 1 | DeepSeek | `DEEPSEEK_API_KEY` | `deepseek-chat` | OpenAI-compatible endpoint |
| 2 | Google Gemini | `GEMINI_API_KEY` or `GOOGLE_API_KEY` | `gemini-2.5-flash` | Gemini OpenAI-compatible endpoint |
| 3 | SiliconFlow | `SILICONFLOW_API_KEY` | `Qwen/Qwen2.5-72B-Instruct` | Backward-compatible with v1 |
| 4 | Ollama (Local) | `OLLAMA_BASE_URL` (opt. `OLLAMA_MODEL`) | `qwen2.5-coder:7b` | No API key required |
| 5 | OpenAI-Compatible BYOK | `VIBEDOC_API_BASE_URL` + `VIBEDOC_API_KEY` | `custom-model` | Any compatible endpoint |
| 6 | Offline Deterministic | None required | `deterministic-offline` | Instant Backend Lens & offline Spec Packs |

You can also override `VIBEDOC_PROVIDER` or `VIBEDOC_MODEL` globally, or supply session-only BYOK settings in the Web Studio header drawer (kept strictly in browser memory and never written to disk or `localStorage`).

## Quick Start

### Local Web Studio

Prerequisites: Python 3.11+ (Python 3.12 recommended). No Node.js build step or API key is required.

```bash
git clone https://github.com/calderbuild/VibeDoc.git
cd VibeDoc

python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate

pip install -r requirements.txt
cp .env.example .env           # Optional: add DEEPSEEK_API_KEY or GEMINI_API_KEY for live AI
python app.py
```

Open `http://localhost:7860` to use the Studio (`GET /api/health` reports the active provider without exposing secrets).

### CLI Examples

```bash
# Run the built-in vulnerable FastAPI demo in <1s (zero API keys)
python -m vibedoc audit --sample fastapi

# Audit a local backend directory as a CI gate (exits 2 on high/critical findings)
python -m vibedoc audit ./src --fail-on high --out-dir ./vibedoc-report

# Generate an offline Agent Spec Pack into a directory and a ZIP bundle
python -m vibedoc spec "Multi-tenant webhook relay with idempotent retry queue" \
  --stack fastapi_nextjs --offline --out-dir ./spec-out --zip ./spec-pack.zip
```

### MCP Server Setup (Claude Code, Cursor, Codex, Antigravity)

Add VibeDoc to your client's MCP configuration:

```json
{
  "mcpServers": {
    "vibedoc": {
      "command": "python",
      "args": ["-m", "vibedoc", "mcp"],
      "cwd": "/absolute/path/to/VibeDoc"
    }
  }
}
```

### Docker

```bash
# Runs on http://localhost:7860 with built-in /api/health check (works even without .env)
docker compose up --build
```

## Architecture

```
+-----------------------------------------------------------------------+
|  FastAPI Web Studio (app.py / vibedoc/web.py + static/)               |
|  CLI & CI Gate (python -m vibedoc)                                    |
|  Zero-Dep stdio MCP Server (python -m vibedoc mcp)                    |
+----------------------------------+------------------------------------+
                                   |
          +------------------------+------------------------+
          v                                                 v
+-------------------------------+         +-------------------------------+
| Backend Lens Engine           |         | Spec Studio Engine            |
| - vibedoc/code_analyzer.py    |         | - vibedoc/spec_generator.py   |
| - vibedoc/gap_auditor.py      |         | - vibedoc/mermaid_renderer.py |
| - vibedoc/samples.py          |         | - vibedoc/bundle_exporter.py  |
+---------------+---------------+         +---------------+---------------+
                |                                         |
                +-------------------+---------------------+
                                    v
+-----------------------------------------------------------------------+
| Shared Core: models.py | security.py | llm_client.py | config.py      |
| Document Export: export_manager.py (MD / HTML / DOCX / PDF / ZIP)     |
+-----------------------------------------------------------------------+
```

## Testing & Verification

```bash
pytest -q
ruff check .
```

## Documentation

- [Deployment Guide](./DEPLOYMENT.md)
- [Security Policy](./SECURITY.md)
- [Contributor & Agent Guidelines](./AGENTS.md)
- [v1 Sample Development Plan](./HandVoice_Development_Plan.md)

## Community

<div align="center">
<img src="./image/discussion_group.jpg" width="300" alt="VibeDoc Community QR Code">

Scan to join the VibeDoc community group.
</div>

## License

[MIT License](LICENSE)

## Author & Citation

VibeDoc is built by **Calder (Lin Luo)**, an AI Agent & Evaluation Engineer.

- Website: [https://calderbuild.github.io/](https://calderbuild.github.io/)
- GitHub: [@calderbuild](https://github.com/calderbuild) | [Issues](https://github.com/calderbuild/VibeDoc/issues)
- X: [@CalderBuild](https://x.com/CalderBuild)
- LinkedIn: [Lin Luo](https://www.linkedin.com/in/lin-luo-2bb268454/)
- Email: johnrobertdestiny@gmail.com
- Demo video: [Bilibili](https://www.bilibili.com/video/BV1ieagzQEAC/)

To cite VibeDoc, use GitHub's "Cite this repository" widget (`CITATION.cff`) or:

```bibtex
@software{luo_vibedoc_2026,
  author  = {Luo, Lin},
  title   = {VibeDoc: Bidirectional AI Architecture Studio for Agent Spec Packs and Backend Gap Audits},
  version = {2.0.0},
  year    = {2026},
  url     = {https://github.com/calderbuild/VibeDoc}
}
```

## Related Work by Calder

- [MeetSpot](https://github.com/calderbuild/MeetSpot): Multi-person fair meeting point agent combining geometric center optimization with LLM constraint parsing.
- [WeFinance](https://github.com/calderbuild/WeFinance): Vision LLM personal finance agent for bill extraction and budget tracking.
- [AgentCut](https://github.com/calderbuild/agentcut): Six-agent AI video production pipeline built with FastAPI SSE and FFmpeg.
- [MD_Audit](https://github.com/calderbuild/MD_Audit): Markdown SEO diagnostic agent pairing deterministic rules with LLM semantic review.
- [QualityAgent (IEEE IRAI 2026)](https://calderbuild.github.io/about/#research) and [Empirical AI Evaluation Writing](https://calderbuild.github.io/blog/): Research and production failure analyses on multi-agent systems.

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=calderbuild/VibeDoc&type=Date)](https://star-history.com/#calderbuild/VibeDoc&Date)
