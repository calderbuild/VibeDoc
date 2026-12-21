# VibeDoc v2.0：双向 AI 架构工作台

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Web%20Studio-009688.svg)](https://fastapi.tiangolo.com/)
[![MCP](https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-1D4ED8.svg)](https://modelcontextprotocol.io/)
[![GitHub stars](https://img.shields.io/github/stars/calderbuild/VibeDoc?style=social)](https://github.com/calderbuild/VibeDoc)

<div align="center">

**1 秒内把后端代码逆向成架构图与缺口审计报告，或把产品想法编译成面向 AI 编程 Agent 的规格包。**

OpenManus Hackathon 最佳选题奖（Best Topic Award）

[在线演示](https://vibedoc-seven.vercel.app) | [English](./README.md) | [部署指南](./DEPLOYMENT.md) | [安全策略](./SECURITY.md) | [演示视频](https://www.bilibili.com/video/BV1ieagzQEAC/) | [问题反馈](https://github.com/calderbuild/VibeDoc/issues)

</div>

---

## 为什么升级到 v2.0

v1 版本解决的是「一句想法生成长篇 PRD 和开发提示词」。到了 2026 年，Claude Code、Codex、Cursor 和 Antigravity 这类编程 Agent 更依赖精炼的 `SPEC.md`、`AGENTS.md` 与带验收命令的垂直任务卡，长篇瀑布式文档反而会拖慢执行。与此同时，高频 AI 写代码带来了反方向的痛点：团队接手现有或 AI 生成的后端仓库时，往往很难看清路由怎样串起鉴权和数据库，上线前也容易漏掉参数校验、异常处理或硬编码密钥。

VibeDoc v2.0 将这两条链路收拢进同一套核心引擎，对外提供零构建的 FastAPI Web Studio、CLI CI 门禁以及零外部依赖的 stdio MCP 服务器。核心静态分析与确定性导出在本地零密钥即可运行，配置模型密钥后可叠加语义审查与在线规格生成。

## 核心能力

### 1. Backend Lens（后端代码 -> 架构地图与缺口审计）

支持粘贴单文件或多文件代码（`# file:` / `// file:`）、上传 `.py` / `.js` / `.ts` / `.zip` 压缩包，或通过 CLI / MCP 直接扫描本地仓库目录。

- **支持技术栈**：Python（基于标准库 `ast` 解析 FastAPI、Flask、Django / DRF）与 JavaScript / TypeScript（Express、Fastify、Hono、Next.js App Router）。
- **交互式 Mermaid v11 图表**：自动生成架构拓扑图（客户端、鉴权守卫或 `No Auth` 旁路边、路由、数据模型、外部服务）以及请求鉴权时序图，支持缩放、源码复制和 SVG 下载。
- **7 项确定性缺口检查（1 秒内出结果，零 API Key）**：
  - `AUTH-001`：变更类或敏感接口缺少鉴权守卫
  - `VAL-001`：直接读取裸 `request.json()` / `req.body` 或未做 Schema 校验（Pydantic、Zod、Joi、Yup）
  - `ERR-001`：数据库操作或外部请求缺少错误处理
  - `SEC-001`：硬编码密钥或凭据（证据自动脱敏）
  - `SEC-002`：SQL 字符串拼接或插值风险
  - `SEC-003`：通配符 CORS（`*`）或 `debug=True` 暴露
  - `REL-001`：出站 HTTP 请求（`requests`、`httpx`、`fetch`、`axios`）缺少超时设置
- **可直接落地的产物**：0 到 100 健康分、按严重级别筛选的 `file:line` 精确定位清单、一键复制的 **Agent 修复提示词**、可选 `[AI Review]` 语义审查结果，以及 `.zip` / `.md` / `.html` / `.json` 导出。
- **内置示例**：自带 3 套后端示例（`fastapi`、`express`、`hardened`），打开即可试用。

![VibeDoc v2.0 Backend Lens 界面](./image/v2-backend-lens.png)

### 2. Spec Studio（产品想法 -> Agent 规格包）

输入产品想法与可选参考链接（带 SSRF 校验），生成可直接放进代码仓库的规格包：

- `SPEC.md`：问题定义、非目标边界、核心用户流程、数据模型、API 契约与安全/故障不变量。
- `AGENTS.md`：精简的仓库级 Agent 约定（模块边界、编码规范、测试命令与不可破坏约束）。
- `TASKS.md`：4 到 6 张垂直切片任务卡，每张包含目标文件、验收标准、可运行校验命令和独立 Agent 提示词。
- **图表与多格式导出**：经语法清洗的 Mermaid v11 架构图与时序图，支持一键打包 `.zip`，也支持导出 `.md`、`.html`、`.docx` 和 `.pdf`。
- **零密钥回退**：未配置 API Key 时自动以确定性离线模式生成，配置任意支持的在线模型后自动切换在线增强。

![VibeDoc v2.0 Spec Studio 界面](./image/v2-spec-studio.png)

### 3. CLI CI 门禁与零依赖 stdio MCP 服务器

Web、命令行和 Agent 共用同一套纯 Python 核心，直接覆盖日常研发链路：

- **CLI（`python -m vibedoc`）**：提供 `audit`、`spec`、`mcp`、`serve` 四个子命令。带 `--fail-on critical|high|medium|low` 运行审计时，命中阈值返回退出码 `2`，可直接作为 GitHub Actions 门禁。
- **stdio MCP 服务器（`python -m vibedoc mcp`）**：纯标准库实现 JSON-RPC 2.0，暴露 `analyze_backend_architecture`、`audit_backend_gaps` 与 `generate_agent_spec_pack` 三个工具。

## 多模型供应商支持

VibeDoc 不把按量付费的 OpenAI Platform API 设为默认项。`VIBEDOC_PROVIDER=auto`（默认）时按以下优先级自动选择，未配置任何密钥时自动进入零密钥离线模式：

| 优先级 | 供应商 | 环境变量 | 默认模型 | 说明 |
| --- | --- | --- | --- | --- |
| 1 | DeepSeek | `DEEPSEEK_API_KEY` | `deepseek-chat` | OpenAI 兼容接口 |
| 2 | Google Gemini | `GEMINI_API_KEY` 或 `GOOGLE_API_KEY` | `gemini-2.5-flash` | Gemini OpenAI 兼容接口 |
| 3 | SiliconFlow | `SILICONFLOW_API_KEY` | `Qwen/Qwen2.5-72B-Instruct` | 兼容 v1 配置 |
| 4 | Ollama（本地） | `OLLAMA_BASE_URL`（可选 `OLLAMA_MODEL`） | `qwen2.5-coder:7b` | 无需 API Key |
| 5 | OpenAI 兼容 BYOK | `VIBEDOC_API_BASE_URL` + `VIBEDOC_API_KEY` | `custom-model` | 任意兼容端点 |
| 6 | 离线确定性模式 | 无需配置 | `deterministic-offline` | 零密钥运行后端审计与离线规格包 |

除了环境变量，也可以在 Web Studio 顶部设置抽屉中填入会话级 BYOK 参数。该密钥仅驻留浏览器当前内存，不会写入磁盘或 `localStorage`。

## 快速开始

### 启动本地 Web Studio

环境要求：Python 3.11+（推荐 Python 3.12），无需安装 Node.js 前端构建链，也无需先申请 API Key。

```bash
git clone https://github.com/calderbuild/VibeDoc.git
cd VibeDoc

python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate

pip install -r requirements.txt
cp .env.example .env           # 可选：需要在线模型时填入 DEEPSEEK_API_KEY 或 GEMINI_API_KEY
python app.py
```

访问 `http://localhost:7860` 即可使用（`GET /api/health` 返回当前供应商状态且不暴露任何密钥）。

### 命令行用法

```bash
# 零密钥 1 秒试跑内置 FastAPI 漏洞示例
python -m vibedoc audit --sample fastapi

# 审计本地后端目录并启用 CI 门禁（命中 high/critical 返回退出码 2）
python -m vibedoc audit ./src --fail-on high --out-dir ./vibedoc-report

# 离线生成 Agent 规格包并同时打包 ZIP
python -m vibedoc spec "多租户 Webhook 中继服务，支持幂等重试队列" \
  --stack fastapi_nextjs --lang zh --offline --out-dir ./spec-out --zip ./spec-pack.zip
```

### 接入 Claude Code / Cursor / Codex / Antigravity（MCP）

在对应客户端的 MCP 配置文件中加入：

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

### Docker 启动

```bash
# 默认映射 http://localhost:7860 并自带 /api/health 健康检查（无 .env 也能启动）
docker compose up --build
```

## 系统架构

```
+-----------------------------------------------------------------------+
|  FastAPI Web Studio (app.py / vibedoc/web.py + static/)               |
|  CLI 与 CI 门禁 (python -m vibedoc)                                    |
|  零依赖 stdio MCP 服务器 (python -m vibedoc mcp)                        |
+----------------------------------+------------------------------------+
                                   |
          +------------------------+------------------------+
          v                                                 v
+-------------------------------+         +-------------------------------+
| Backend Lens 后端审计引擎      |         | Spec Studio 规格包引擎         |
| - vibedoc/code_analyzer.py    |         | - vibedoc/spec_generator.py   |
| - vibedoc/gap_auditor.py      |         | - vibedoc/mermaid_renderer.py |
| - vibedoc/samples.py          |         | - vibedoc/bundle_exporter.py  |
+---------------+---------------+         +---------------+---------------+
                |                                         |
                +-------------------+---------------------+
                                    v
+-----------------------------------------------------------------------+
| 共享核心层: models.py | security.py | llm_client.py | config.py        |
| 多格式导出: export_manager.py (MD / HTML / DOCX / PDF / ZIP)           |
+-----------------------------------------------------------------------+
```

## 测试与检查

```bash
pytest -q
ruff check .
```

## 相关文档

- [部署指南](./DEPLOYMENT.md)
- [安全策略](./SECURITY.md)
- [贡献与 Agent 开发约定](./AGENTS.md)
- [v1 示例开发方案](./HandVoice_Development_Plan.md)

## 交流群

<div align="center">
<img src="./image/discussion_group.jpg" width="300" alt="VibeDoc 交流群二维码">

扫码加入 VibeDoc 交流群。
</div>

## 开源协议

[MIT License](LICENSE)

## 作者与引用

VibeDoc 由 **Calder（罗林 / Lin Luo）** 维护，专注于 AI Agent 工程与评测。

- 个人主页：[https://calderbuild.github.io/](https://calderbuild.github.io/)
- GitHub：[@calderbuild](https://github.com/calderbuild) | [Issues](https://github.com/calderbuild/VibeDoc/issues)
- X：[@CalderBuild](https://x.com/CalderBuild)
- LinkedIn：[Lin Luo](https://www.linkedin.com/in/lin-luo-2bb268454/)
- 邮箱：johnrobertdestiny@gmail.com
- 演示视频：[Bilibili](https://www.bilibili.com/video/BV1ieagzQEAC/)

引用本项目可直接使用仓库右侧的 Citation 入口（`CITATION.cff`）或以下 BibTeX：

```bibtex
@software{luo_vibedoc_2026,
  author  = {Luo, Lin},
  title   = {VibeDoc: Bidirectional AI Architecture Studio for Agent Spec Packs and Backend Gap Audits},
  version = {2.0.0},
  year    = {2026},
  url     = {https://github.com/calderbuild/VibeDoc}
}
```

## 相关开源项目

- [MeetSpot](https://github.com/calderbuild/MeetSpot)：多人公平会面地点推荐 Agent，结合几何中心优化与 LLM 约束解析。
- [WeFinance](https://github.com/calderbuild/WeFinance)：基于视觉大模型的个人财务账单提取与预算追踪 Agent。
- [AgentCut](https://github.com/calderbuild/agentcut)：基于 FastAPI SSE 与 FFmpeg 的六智能体 AI 视频生产流水线。
- [MD_Audit](https://github.com/calderbuild/MD_Audit)：结合确定性规则与 LLM 语义审查的 Markdown SEO 诊断工具。
- [QualityAgent (IEEE IRAI 2026)](https://calderbuild.github.io/about/#research) 与 [Empirical AI Evaluation Writing](https://calderbuild.github.io/blog/)：多智能体评测与生产故障实证分析。

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=calderbuild/VibeDoc&type=Date)](https://star-history.com/#calderbuild/VibeDoc&Date)
