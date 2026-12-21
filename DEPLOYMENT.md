# VibeDoc v2.0 部署指南

本文档覆盖 VibeDoc v2.0 的全部实测部署与接入方式，包括本地 Python 运行、命令行 CI 门禁、零依赖 stdio MCP 服务、Docker Compose 容器部署、Vercel FastAPI 托管，以及 Hugging Face / ModelScope Docker Spaces 托管。

VibeDoc v2.0 默认支持零密钥离线运行。即便不配置任何模型 API Key，也可以直接使用后端架构逆向映射和 7 项确定性缺口检查，并导出 Mermaid 图表与确定性 Agent 规格包。

## 1. 本地 Python 运行

环境要求：Python 3.11+（推荐 Python 3.12）。

```bash
git clone https://github.com/calderbuild/VibeDoc.git
cd VibeDoc

python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate

pip install -r requirements.txt
cp .env.example .env           # 可选：不配置密钥也能以离线模式启动
python app.py
```

服务默认监听 `0.0.0.0:7860`，打开 `http://localhost:7860` 进入 Web Studio，健康检查接口为 `GET http://localhost:7860/api/health`。

## 2. CLI 与 CI 门禁

无需启动 Web 服务，即可直接通过 `python -m vibedoc` 审计仓库或生成规格包。

```bash
# 试跑内置 FastAPI 漏洞示例并输出 Markdown 报告
python -m vibedoc audit --sample fastapi

# 审计本地代码目录，命中 high 及以上缺口时返回退出码 2（可直接接入 GitHub Actions）
python -m vibedoc audit ./src --fail-on high --out-dir ./vibedoc-report

# 输出 JSON 或打包 ZIP
python -m vibedoc audit ./src --format json --zip ./audit-bundle.zip

# 离线零密钥生成 Agent 规格包（SPEC.md / AGENTS.md / TASKS.md / Mermaid 图）
python -m vibedoc spec "Build a multi-tenant webhook relay with retry queue" \
  --stack fastapi_nextjs --lang en --offline --out-dir ./spec-out

# 通过 CLI 启动 Web Studio（支持自定义端口）
python -m vibedoc serve --host 0.0.0.0 --port 7860
```

退出码约定：`0` 表示成功且通过门禁，`1` 表示参数或运行错误，`2` 表示触发 `--fail-on` 审计门禁。

## 3. 接入 AI 编程 Agent（stdio MCP 服务器）

`python -m vibedoc mcp` 启动基于标准库的零外部依赖 JSON-RPC 2.0 stdio MCP 服务器，暴露三个工具：`analyze_backend_architecture`、`audit_backend_gaps` 和 `generate_agent_spec_pack`。日志全部写入 `stderr`，`stdout` 仅输出协议帧。

在 Claude Code、Cursor、Codex 或 Antigravity 的 MCP 配置中加入：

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

如果使用虚拟环境，将 `command` 指向 `.venv/bin/python` 即可。

## 4. Docker 与 Docker Compose 部署

仓库根目录的 `Dockerfile` 基于 `python:3.12-slim`，以非 root 用户 `appuser`（UID 1000）运行，暴露端口 `7860`，内置 `/api/health` 健康检查。

### 使用 Docker Compose

```bash
git clone https://github.com/calderbuild/VibeDoc.git
cd VibeDoc

# 可选：需要在线 AI 增强时再创建 .env，缺失 .env 时 compose 也能正常启动
cp .env.example .env

docker compose up --build -d
docker compose logs -f vibedoc
```

验证服务状态：

```bash
curl -fsS http://localhost:7860/api/health
```

### 使用纯 Docker 命令

```bash
docker build -t vibedoc:2.0 .

# 零密钥离线模式启动
docker run -d --name vibedoc -p 7860:7860 vibedoc:2.0

# 启用 DeepSeek 在线模型
docker run -d --name vibedoc -p 7860:7860 \
  -e DEEPSEEK_API_KEY=your_deepseek_key \
  vibedoc:2.0
```

## 5. Vercel Python FastAPI 部署

仓库根目录已内置 `vercel.json` 与 `.vercelignore`，通过 Vercel 原生 FastAPI 运行时直接托管 `app.py` 与 `vibedoc/static/**` 静态资源（公开演示站：`https://vibedoc-seven.vercel.app`）。

1. 安装并登录 Vercel CLI 后，在仓库根目录执行部署：

```bash
vercel --prod --yes
```

2. 面向公开访问的演示站点建议保持零服务端环境变量，避免访客消耗个人模型额度。零密钥状态下，Backend Lens、确定性 Spec Pack 以及 `.zip`/`.md`/`.html`/`.docx`/`.pdf` 导出均正常可用，访客也可以在页面顶部抽屉填入仅驻留浏览器内存的会话级 BYOK 密钥。
3. 部署后执行健康检查，确认 `/api/health` 返回 HTTP 200 且 `provider` 为 `offline`：

```bash
curl -fsS https://your-deployment.vercel.app/api/health
```

## 6. Hugging Face / ModelScope Docker Spaces 部署

VibeDoc v2.0 已切换为 FastAPI + 零构建静态前端，托管到 Spaces 平台时直接选用 Docker SDK：

1. 新建 Space / 创空间并选择 **Docker** SDK，从 `https://github.com/calderbuild/VibeDoc` 的默认分支（`master`）导入。
2. 确认应用端口为 `7860`（与 `Dockerfile` 中 `EXPOSE 7860` 和 `PORT=7860` 一致，平台若注入自定义 `PORT`，`app.py` 会自动读取）。
3. 按需在平台 Secrets 中添加任意一个模型密钥（如 `DEEPSEEK_API_KEY` 或 `GEMINI_API_KEY`）。不填密钥时，空间会以零密钥确定性模式直接运行。

## 7. 环境变量参考

`VIBEDOC_PROVIDER=auto`（默认）时，按以下顺序自动探测在线供应商：`deepseek` -> `gemini` -> `siliconflow` -> `ollama` -> `openai_compatible` -> `offline`。

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | HTTP 监听地址 |
| `PORT` | `7860` | HTTP 监听端口 |
| `ENVIRONMENT` | `development` | 运行环境标识（Docker 中默认 `production`） |
| `DEBUG` | `false` | 调试开关 |
| `LOG_LEVEL` | `INFO` | 日志级别 |
| `VIBEDOC_PROVIDER` | `auto` | 可选 `auto`、`deepseek`、`gemini`、`siliconflow`、`ollama`、`openai_compatible`、`offline` |
| `VIBEDOC_MODEL` | 空 | 全局模型名覆盖，不填则使用对应供应商默认模型 |
| `DEEPSEEK_API_KEY` | 空 | 优先级 1，默认模型 `deepseek-chat` |
| `GEMINI_API_KEY` | 空 | 优先级 2，默认模型 `gemini-2.5-flash`（兼容 `GOOGLE_API_KEY`） |
| `SILICONFLOW_API_KEY` | 空 | 优先级 3，默认模型 `Qwen/Qwen2.5-72B-Instruct` |
| `OLLAMA_BASE_URL` | 空 | 优先级 4，例如 `http://localhost:11434`（免密钥） |
| `OLLAMA_MODEL` | `qwen2.5-coder:7b` | Ollama 默认模型名 |
| `VIBEDOC_API_BASE_URL` | 空 | 优先级 5，自定义 OpenAI 兼容端点地址 |
| `VIBEDOC_API_KEY` | 空 | 优先级 5，自定义 OpenAI 兼容端点密钥 |
| `API_TIMEOUT` | `90` | 上游 LLM HTTP 请求超时（秒） |
| `DEEPWIKI_MCP_URL` | 空 | 可选外部 DeepWiki MCP 端点（默认关闭） |
| `FETCH_MCP_URL` | 空 | 可选外部 Fetch MCP 端点（默认关闭） |
| `MCP_TIMEOUT` | `30` | 外部 MCP 超时（秒） |

## 8. 故障排查

检查当前配置是否合法（不会打印任何密钥值）：

```bash
python -c "from config import AppConfig; c = AppConfig(); print(c.validate_config()); print(c.get_config_summary())"
```

- **端口 `7860` 被占用**：通过 `PORT=8080 python app.py` 或 `python -m vibedoc serve --port 8080` 更换端口。
- **配置了 `VIBEDOC_PROVIDER` 但未配置对应密钥**：`validate_config()` 会返回缺失的变量名，改为 `VIBEDOC_PROVIDER=auto` 或 `offline` 即可回退零密钥模式。
- **容器健康检查不通过**：运行 `docker logs vibedoc` 确认服务已在 `7860` 启动且 `/api/health` 返回 HTTP 200。
