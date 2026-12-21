# Security Policy

## Supported Versions

Security fixes are maintained for the current major release:

| Version | Supported |
| ------- | --------- |
| 2.0.x   | Yes       |
| < 2.0   | No        |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report issues privately by email so they can be investigated and patched before public disclosure.

- Contact: **johnrobertdestiny@gmail.com**
- Target response: initial acknowledgment within 48 hours and a status update within 7 days.

Please include the affected file or endpoint, reproduction steps, potential impact, and a suggested fix if you have one.

## Security Architecture in VibeDoc v2.0

VibeDoc v2.0 enforces explicit input, network, archive, rendering, and credential boundaries inside `vibedoc/security.py`, `vibedoc/llm_client.py`, and `config.py`:

### 1. SSRF Protection on Reference URLs
- `validate_public_url()` and `safe_fetch_text()` accept only `http` and `https` URLs and reject embedded credentials (`user:pass@host`).
- DNS targets are resolved before connecting and blocked if they map to loopback, RFC 1918 private ranges, link-local addresses, cloud metadata endpoints (`169.254.169.254`), multicast, reserved ranges, IPv4-mapped IPv6 private addresses, or `.local` / `.internal` hostnames.
- Redirects are followed manually (`allow_redirects=False`) with full re-validation on every hop, bounded redirect count, strict timeouts, and a hard byte cap during streaming reads.

### 2. Archive Upload Safety (`.zip`)
- `extract_safe_zip()` rejects zip-slip path traversal (`..`), absolute paths, symbolic links, excessive entry counts, and oversized uncompressed archives (zip bombs).
- Ignored directories (such as `.git`, `node_modules`, `.venv`, `__pycache__`) and non-source file extensions are skipped before analysis.

### 3. Credential Handling and Secret Redaction
- Server-side provider keys (`DEEPSEEK_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `SILICONFLOW_API_KEY`, `VIBEDOC_API_KEY`) are loaded exclusively from environment variables or an untracked local `.env` file.
- `AIModelConfig.api_key` and `ProviderSettings.api_key` disable `repr` output (`repr=False`) and are omitted from `/api/health` and `AppConfig.get_config_summary()`.
- Browser BYOK overrides entered in the Web Studio are kept strictly in page memory for the active request and are never written to disk, `localStorage`, or process environment variables.
- `redact_secrets()` and `redact_sensitive_text()` mask Bearer tokens, JWTs, API keys (`sk-`, `AIza`, `ghp_`, `AKIA`, Slack tokens), database URL passwords, and secret assignments before returning audit evidence, MCP errors, or HTTP error messages.

### 4. Output Escaping and Diagram Rendering
- Exported HTML documents escape metadata and untrusted strings via `escape_html()`, restrict rendered links to `http` / `https` (`is_safe_link()` blocks `javascript:` URIs), and initialize Mermaid v11 with `securityLevel: 'strict'`.
- ReportLab PDF generation escapes XML control characters (`<`, `>`, `&`) before creating flowables.

### 5. Container Hardening
- The official `Dockerfile` builds on `python:3.12-slim`, installs only required runtime dependencies, drops root privileges to `appuser` (UID 1000), and exposes port `7860` with an `/api/health` healthcheck.

## Operator Best Practices

- Keep `.env` untracked (ignored in `.gitignore`) and never commit live API keys.
- Run `python -c "from config import AppConfig; print(AppConfig().validate_config())"` before deployment.
- Terminate TLS and enforce rate limits at your reverse proxy (Caddy, Nginx, or platform ingress) when exposing VibeDoc on a public network.
- If you only need architecture mapping and deterministic gap auditing, run VibeDoc in `offline` mode with no API keys configured at all.

## Contact

- Security reports: johnrobertdestiny@gmail.com
- General bug reports: [GitHub Issues](https://github.com/calderbuild/VibeDoc/issues)
- Demo video: [Bilibili](https://www.bilibili.com/video/BV1ieagzQEAC/)
