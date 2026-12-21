# Repository Guidelines

## Project Structure & Module Organization
VibeDoc v2.0 is a modular FastAPI + CLI + stdio MCP package centered in `vibedoc/`:

- `app.py`: Thin FastAPI/Uvicorn entry point serving the Web Studio on `HOST:PORT` (default `0.0.0.0:7860`).
- `config.py`: Multi-provider `AppConfig`, `AIModelConfig`, and `MCPServiceConfig` with `validate_config()`, `get_config_summary()`, and live `refresh()`.
- `export_manager.py`: Backward-compatible multi-format document exporter (Markdown, HTML, DOCX, ReportLab PDF, and bundle ZIPs).
- `vibedoc/models.py`: Frozen shared dataclasses (`SourceFile`, `RouteInfo`, `DataModelInfo`, `AuthMechanism`, `ExternalIntegration`, `AuditFinding`, `ArchitectureReport`, `SliceCard`, `SpecPack`, `LLMResult`) and severity/category constants.
- `vibedoc/security.py`: SSRF-safe URL validator/fetcher, zip-slip and zip-bomb archive guard, secret redactor, and HTML/link sanitizers.
- `vibedoc/llm_client.py`: Self-contained multi-provider OpenAI-compatible HTTP client (`deepseek`, `gemini`, `siliconflow`, `ollama`, `openai_compatible`, `offline`) with per-request BYOK overrides.
- `vibedoc/code_analyzer.py`, `vibedoc/gap_auditor.py`, `vibedoc/samples.py`: Pure-Python AST and JS/TS backend architecture extractor, 7 deterministic audit rules, health scoring, remediation prompt generator, and built-in demo backends.
- `vibedoc/spec_generator.py`, `vibedoc/mermaid_renderer.py`, `vibedoc/bundle_exporter.py`: Agent-ready Spec Pack compiler (`SPEC.md`, `AGENTS.md`, `TASKS.md`), Mermaid v11 sanitizer/builders, and ZIP/HTML/MD exporters.
- `vibedoc/cli.py`, `vibedoc/__main__.py`, `vibedoc/mcp_server.py`: `python -m vibedoc` CLI (`audit`, `spec`, `mcp`, `serve`) and zero-dependency stdio JSON-RPC 2.0 MCP server.
- `vibedoc/web.py`, `vibedoc/static/`: FastAPI routes (`/api/health`, `/api/samples`, `/api/audit`, `/api/audit/upload`, `/api/spec`, `/api/spec/refine`, `/api/export/*`) and zero-build HTML/CSS/Vanilla JS Architecture Studio UI.
- `tests/`: Automated `pytest` unit, security, CLI, MCP, and API smoke suite.
- Root infra: `requirements.txt`, `.env.example`, `Dockerfile`, `docker-compose.yml`, `CITATION.cff`, `SECURITY.md`, `DEPLOYMENT.md`.

## Build, Test & Development Commands
```bash
python -m venv .venv && source .venv/bin/activate  # create local env (Python 3.12 recommended)
pip install -r requirements.txt                    # install dependencies
python app.py                                      # launch Web Studio on http://localhost:7860
python -m vibedoc audit --sample fastapi           # run deterministic Backend Lens demo
python -m vibedoc spec "Webhook relay" --offline   # generate offline Agent Spec Pack
python -m vibedoc mcp                              # start stdio JSON-RPC 2.0 MCP server
pytest -q                                          # run full automated test suite
ruff check .                                       # lint Python modules
docker compose up --build                          # containerized build with /api/health check
```

## Coding Style & Naming Conventions
- Follow PEP8, 4-space indentation, and LF (`\n`) line endings.
- Keep functions single-responsibility with `<= 3` logical nesting levels.
- Promote magic numbers and strings to named constants in the nearest module scope.
- Add concise Chinese comments on key business logic branches to support bilingual reviewers.
- Use `snake_case` for functions and variables, `PascalCase` for dataclasses and classes, and `kebab-case` for static/asset filenames.

## Testing & Determinism Invariants
- Keep `vibedoc/code_analyzer.py` and `vibedoc/gap_auditor.py` deterministic, pure, and functional with zero API keys; optional LLM semantic review must never break or fail the deterministic baseline report.
- Never require a paid OpenAI Platform API key as the default provider; keep `offline` deterministic mode working cleanly in CI.
- Run `pytest -q` and `ruff check .` before opening a PR, and add regression tests for any new audit rule, security boundary, or export format.

## Commit & Pull Request Guidelines
- Use Conventional Commit prefixes (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`) with subjects under 72 characters and concise rationale in the body.
- Summarize verification results (`pytest -q`, `ruff check .`, and any UI/CLI/MCP smoke output) in the PR description. Avoid force-pushing shared branches.

## Security & Configuration Tips
- Never commit `.env` or real API keys; keep `.env.example` synchronized with `config.py`.
- Validate environment configuration via `config.AppConfig.validate_config()` before deployment and confirm secrets never appear in `get_config_summary()`, `/api/health`, logs, or error payloads.
- Route all external URL fetches through `vibedoc.security.safe_fetch_text()`, all `.zip` uploads through `vibedoc.security.extract_safe_zip()`, and all surfaced error/evidence strings through `vibedoc.security.redact_secrets()`.
