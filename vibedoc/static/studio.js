/**
 * VibeDoc v2.0: Bidirectional Architecture Studio Client
 * Zero-build Vanilla ES module: Backend Lens, Spec Studio, CLI & MCP.
 * Security invariant: BYOK keys live strictly in JS memory, never in storage.
 */

const MERMAID_CDN_URL = "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";
const MERMAID_LOAD_TIMEOUT_MS = 4500;
const MIN_IDEA_LEN = 8;
const MAX_IDEA_LEN = 8000;
const ZOOM_MIN = 0.5;
const ZOOM_MAX = 2.25;
const ZOOM_STEP = 0.25;
const RING_CIRCUMFERENCE = 2 * Math.PI * 26;

const state = {
  theme: "light",
  activeTab: "audit",
  health: null,
  samples: [],
  // Strictly session-only in-memory BYOK overrides (never persisted to storage)
  byok: {
    provider: "",
    model: "",
    api_key: "",
    base_url: "",
  },
  // Backend Lens state
  uploadedFile: null,
  auditReport: null,
  auditDiagramMode: "architecture",
  auditZoom: 1,
  auditRawMode: false,
  auditSevFilter: "all",
  auditSubtab: "findings",
  auditBusy: false,
  // Spec Studio state
  specPack: null,
  specDiagramMode: "architecture",
  specZoom: 1,
  specRawMode: false,
  specSubtab: "spec_md",
  specBusy: false,
  previousIdeaBeforeRefine: null,
  // Mermaid runtime
  mermaidApi: null,
  mermaidFailed: false,
  mermaidRenderCounter: 0,
  // MCP config active client
  mcpClient: "claude",
};

const MCP_CLIENT_CONFIGS = {
  claude: {
    path: "~/.claude.json or project .mcp.json",
    json: {
      mcpServers: {
        vibedoc: {
          command: "python",
          args: ["-m", "vibedoc", "mcp"],
          cwd: "/path/to/VibeDoc",
        },
      },
    },
  },
  cursor: {
    path: ".cursor/mcp.json",
    json: {
      mcpServers: {
        vibedoc: {
          command: "python",
          args: ["-m", "vibedoc", "mcp"],
          cwd: "/path/to/VibeDoc",
        },
      },
    },
  },
  codex: {
    path: "~/.codex/config.toml (or JSON MCP bridge)",
    json: {
      mcpServers: {
        vibedoc: {
          command: "python",
          args: ["-m", "vibedoc", "mcp"],
          cwd: "/path/to/VibeDoc",
          env: {
            VIBEDOC_PROVIDER: "auto",
          },
        },
      },
    },
  },
  antigravity: {
    path: "Antigravity MCP Servers settings (mcp_config.json)",
    json: {
      mcpServers: {
        vibedoc: {
          command: "python",
          args: ["-m", "vibedoc", "mcp"],
          cwd: "/path/to/VibeDoc",
        },
      },
    },
  },
};

/* ==========================================================================
   DOM Helpers & Security Utilities
   ========================================================================== */

function $(id) {
  return document.getElementById(id);
}

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(message) {
  const region = $("toast-region");
  if (!region) return;
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.textContent = message;
  region.appendChild(toast);
  window.setTimeout(() => {
    toast.remove();
  }, 2600);
}

async function copyText(text, successLabel = "Copied to clipboard") {
  if (!text) {
    showToast("Nothing to copy");
    return;
  }
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    showToast(successLabel);
  } catch {
    showToast("Copy failed. Select and copy manually.");
  }
}

function activeByokPayload() {
  const { provider, model, api_key, base_url } = state.byok;
  if (!provider && !model && !api_key && !base_url) return null;
  const payload = {};
  if (provider) payload.provider = provider;
  if (model) payload.model = model;
  if (api_key) payload.api_key = api_key;
  if (base_url) payload.base_url = base_url;
  return payload;
}

async function parseErrorDetail(response) {
  try {
    const data = await response.json();
    if (typeof data.detail === "string") return data.detail;
    if (Array.isArray(data.detail) && data.detail.length > 0) {
      return data.detail.map((item) => item.msg || JSON.stringify(item)).join("; ");
    }
    if (data.error) return String(data.error);
  } catch {
    // Fall back to HTTP status text
  }
  return `Request failed with HTTP ${response.status}`;
}

function filenameFromDisposition(headerValue, fallbackName) {
  if (!headerValue) return fallbackName;
  const match = /filename="?([^";]+)"?/i.exec(headerValue);
  return match && match[1] ? match[1] : fallbackName;
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ==========================================================================
   Safe Lightweight Markdown Renderer (HTML-escaped first)
   ========================================================================== */

function formatInlineMarkdown(escapedLine) {
  return escapedLine
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>");
}

function renderMarkdownSafe(rawText) {
  const source = (rawText || "").replace(/\r\n/g, "\n");
  if (!source.trim()) {
    return "<p>No content generated.</p>";
  }
  const lines = source.split("\n");
  const out = [];
  let inCode = false;
  let codeLines = [];
  let inList = false;
  let inTable = false;

  const closeList = () => {
    if (inList) {
      out.push("</ul>");
      inList = false;
    }
  };
  const closeTable = () => {
    if (inTable) {
      out.push("</tbody></table>");
      inTable = false;
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    if (raw.trim().startsWith("```")) {
      closeList();
      closeTable();
      if (!inCode) {
        inCode = true;
        codeLines = [];
      } else {
        out.push(`<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      codeLines.push(raw);
      continue;
    }

    const trimmed = raw.trim();
    if (!trimmed) {
      closeList();
      closeTable();
      continue;
    }

    // Markdown table handling
    if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
      closeList();
      const cells = trimmed
        .slice(1, -1)
        .split("|")
        .map((c) => c.trim());
      const isSeparator = cells.every((c) => /^:?-{2,}:?$/.test(c));
      if (isSeparator) continue;
      if (!inTable) {
        const nextLine = (lines[i + 1] || "").trim();
        const hasHeaderSep =
          nextLine.startsWith("|") &&
          nextLine
            .slice(1, -1)
            .split("|")
            .every((c) => /^:?-{2,}:?$/.test(c.trim()));
        if (hasHeaderSep) {
          out.push(
            `<table><thead><tr>${cells
              .map((c) => `<th>${formatInlineMarkdown(escapeHtml(c))}</th>`)
              .join("")}</tr></thead><tbody>`
          );
          inTable = true;
          continue;
        }
        out.push("<table><tbody>");
        inTable = true;
      }
      out.push(
        `<tr>${cells.map((c) => `<td>${formatInlineMarkdown(escapeHtml(c))}</td>`).join("")}</tr>`
      );
      continue;
    }
    closeTable();

    const headingMatch = /^(#{1,3})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      closeList();
      const level = headingMatch[1].length;
      out.push(`<h${level}>${formatInlineMarkdown(escapeHtml(headingMatch[2]))}</h${level}>`);
      continue;
    }

    const listMatch = /^[-*+]\s+(.+)$/.exec(trimmed) || /^\d+\.\s+(.+)$/.exec(trimmed);
    if (listMatch) {
      if (!inList) {
        out.push("<ul>");
        inList = true;
      }
      out.push(`<li>${formatInlineMarkdown(escapeHtml(listMatch[1]))}</li>`);
      continue;
    }

    closeList();
    out.push(`<p>${formatInlineMarkdown(escapeHtml(trimmed))}</p>`);
  }

  if (inCode) {
    out.push(`<pre><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
  }
  closeList();
  closeTable();
  return out.join("\n");
}

/* ==========================================================================
   Theme & Mermaid v11 Engine (with graceful offline raw-source fallback)
   ========================================================================== */

function initTheme() {
  let saved = "light";
  try {
    const stored = window.localStorage.getItem("vibedoc_theme");
    if (stored === "dark" || stored === "light") {
      saved = stored;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      saved = "dark";
    }
  } catch {
    // Ignore storage access errors in private contexts
  }
  applyTheme(saved, false);
}

function applyTheme(theme, persist = true) {
  state.theme = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", state.theme);
  if (persist) {
    try {
      window.localStorage.setItem("vibedoc_theme", state.theme);
    } catch {
      // Non-fatal
    }
  }
  if (state.mermaidApi) {
    configureMermaid(state.mermaidApi);
    if (state.auditReport) renderAuditDiagram();
    if (state.specPack && state.specSubtab === "diagrams") renderSpecDiagram();
  }
}

function configureMermaid(api) {
  api.initialize({
    startOnLoad: false,
    securityLevel: "strict",
    theme: state.theme === "dark" ? "dark" : "neutral",
    flowchart: { htmlLabels: true, curve: "basis" },
    sequence: { useMaxWidth: false },
  });
}

async function ensureMermaid() {
  if (state.mermaidApi) return state.mermaidApi;
  if (state.mermaidFailed) return null;

  try {
    const importPromise = import(MERMAID_CDN_URL);
    const timeoutPromise = new Promise((_, reject) => {
      window.setTimeout(() => reject(new Error("Mermaid CDN timeout")), MERMAID_LOAD_TIMEOUT_MS);
    });
    const mod = await Promise.race([importPromise, timeoutPromise]);
    const api = mod.default || mod;
    configureMermaid(api);
    state.mermaidApi = api;
    return api;
  } catch {
    state.mermaidFailed = true;
    return null;
  }
}

async function renderMermaidStage({
  code,
  containerEl,
  noteEl,
  downloadBtn,
  zoom,
  rawMode,
  prefix,
}) {
  const cleanCode = (code || "").trim();
  containerEl.style.transform = `scale(${rawMode ? 1 : zoom})`;

  if (!cleanCode) {
    containerEl.innerHTML = `<pre class="code-block">No diagram available for this output.</pre>`;
    noteEl.hidden = true;
    if (downloadBtn) downloadBtn.disabled = true;
    return;
  }

  if (rawMode) {
    containerEl.innerHTML = `<pre class="code-block">${escapeHtml(cleanCode)}</pre>`;
    noteEl.hidden = true;
    if (downloadBtn) downloadBtn.disabled = true;
    return;
  }

  const api = await ensureMermaid();
  if (!api) {
    containerEl.innerHTML = `<pre class="code-block">${escapeHtml(cleanCode)}</pre>`;
    noteEl.textContent =
      "Mermaid CDN unreachable in offline mode; showing raw Mermaid source. Copy or export .md/.zip to render anywhere.";
    noteEl.hidden = false;
    if (downloadBtn) downloadBtn.disabled = true;
    return;
  }

  try {
    state.mermaidRenderCounter += 1;
    const renderId = `vibedoc-${prefix}-${state.mermaidRenderCounter}`;
    const { svg } = await api.render(renderId, cleanCode);
    containerEl.innerHTML = svg;
    noteEl.hidden = true;
    if (downloadBtn) downloadBtn.disabled = false;
  } catch (err) {
    containerEl.innerHTML = `<pre class="code-block">${escapeHtml(cleanCode)}</pre>`;
    noteEl.textContent = `Mermaid preview fallback (${err?.message || "parse warning"}): raw Mermaid source shown.`;
    noteEl.hidden = false;
    if (downloadBtn) downloadBtn.disabled = true;
  }
}

function downloadRenderedSvg(containerEl, filename) {
  const svgEl = containerEl.querySelector("svg");
  if (!svgEl) {
    showToast("Switch out of raw source mode to download SVG");
    return;
  }
  let svgMarkup = svgEl.outerHTML;
  if (!svgMarkup.includes('xmlns="http://www.w3.org/2000/svg"')) {
    svgMarkup = svgMarkup.replace("<svg", '<svg xmlns="http://www.w3.org/2000/svg"');
  }
  const blob = new Blob([svgMarkup], { type: "image/svg+xml;charset=utf-8" });
  triggerBlobDownload(blob, filename);
  showToast(`Downloaded ${filename}`);
}

/* ==========================================================================
   Health Status & BYOK Session Drawer
   ========================================================================== */

function updateProviderStatusUI() {
  const dot = $("provider-status-dot");
  const label = $("provider-status-text");
  const envInfo = $("byok-env-info");

  const hasByok = Boolean(activeByokPayload());
  if (hasByok) {
    const prov = state.byok.provider || "custom";
    const modelSuffix = state.byok.model ? ` · ${state.byok.model}` : "";
    dot.className = "status-dot is-byok";
    label.textContent = `BYOK ${prov}${modelSuffix}`;
  } else if (state.health) {
    if (state.health.is_live) {
      dot.className = "status-dot is-live";
      label.textContent = `${state.health.display_name || state.health.provider} live`;
    } else {
      dot.className = "status-dot";
      label.textContent = "Offline deterministic";
    }
  } else {
    dot.className = "status-dot";
    label.textContent = "Offline deterministic";
  }

  if (state.health && envInfo) {
    const avail = state.health.available_providers || [];
    const availText = avail.length > 0 ? avail.join(", ") : "none (offline deterministic active)";
    envInfo.textContent = `Server default: ${state.health.provider} (${state.health.model}) · Env keys: ${availText}`;
  }
}

function setByokDrawerOpen(isOpen) {
  const drawer = $("byok-drawer");
  const pill = $("provider-status-pill");
  const gear = $("btn-open-byok");
  drawer.hidden = !isOpen;
  pill.setAttribute("aria-expanded", String(isOpen));
  gear.setAttribute("aria-expanded", String(isOpen));
  if (isOpen) {
    $("byok-provider").focus();
  }
}

async function fetchHealthAndSamples() {
  try {
    const [healthRes, samplesRes] = await Promise.all([
      fetch("/api/health"),
      fetch("/api/samples"),
    ]);
    if (healthRes.ok) {
      state.health = await healthRes.json();
      if (!state.health.is_live) {
        $("spec-enable-ai").checked = false;
      }
      updateProviderStatusUI();
    }
    if (samplesRes.ok) {
      const data = await samplesRes.json();
      state.samples = Array.isArray(data.samples) ? data.samples : [];
      bindDynamicSamples();
    }
  } catch {
    updateProviderStatusUI();
  }
}

function findSampleByKeyOrAlias(targetKey) {
  if (!state.samples.length) return null;
  const exact = state.samples.find((s) => s.key === targetKey);
  if (exact) return exact;
  const normalized = targetKey.toLowerCase();
  return (
    state.samples.find(
      (s) =>
        (s.key || "").toLowerCase().includes(normalized) ||
        normalized.includes((s.key || "").toLowerCase())
    ) || state.samples[0]
  );
}

function bindDynamicSamples() {
  const container = $("audit-sample-buttons");
  if (!container || !state.samples.length) return;
  container.innerHTML = state.samples
    .map(
      (sample) =>
        `<button type="button" class="sample-chip" data-sample="${escapeHtml(sample.key)}" title="${escapeHtml(sample.description || "")}">${escapeHtml(sample.title || sample.key)}</button>`
    )
    .join("");
}

/* ==========================================================================
   Workspace Tab Navigation
   ========================================================================== */

function switchWorkspaceTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".workspace-tabs .tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  ["audit", "spec", "cli"].forEach((name) => {
    const panel = $(`panel-${name}`);
    if (!panel) return;
    const active = name === tabName;
    panel.hidden = !active;
    panel.classList.toggle("is-active", active);
  });
}

/* ==========================================================================
   Tab 1: Backend Lens (Audit)
   ========================================================================== */

function updateAuditCodeCounter() {
  const code = $("audit-code").value;
  const lines = code ? code.split("\n").length : 0;
  $("audit-code-stats").textContent = `${lines} ${lines === 1 ? "line" : "lines"}`;
}

function validateAuditInput(showError = true) {
  const codeEl = $("audit-code");
  const errEl = $("audit-code-error");
  const hasCode = Boolean(codeEl.value.trim());
  const valid = hasCode || Boolean(state.uploadedFile);

  if (!valid && showError) {
    codeEl.classList.add("is-invalid");
    errEl.textContent = "Paste backend source code, pick a sample, or drop a .py/.js/.ts/.zip file.";
    errEl.hidden = false;
  } else {
    codeEl.classList.remove("is-invalid");
    errEl.hidden = true;
  }
  return valid;
}

function setUploadedFile(file) {
  state.uploadedFile = file || null;
  const label = $("audit-dropzone-label");
  const clearBtn = $("btn-clear-upload");
  if (file) {
    const kb = Math.max(1, Math.round(file.size / 1024));
    label.innerHTML = `Selected <code>${escapeHtml(file.name)}</code> (${kb} KB), ready to analyze`;
    clearBtn.hidden = false;
    if (!$("audit-project-name").value.trim()) {
      $("audit-project-name").value = file.name.replace(/\.[^.]+$/, "");
    }
    validateAuditInput(false);
  } else {
    label.innerHTML =
      "Drop <code>.py</code>, <code>.js</code>, <code>.ts</code>, or <code>.zip</code>, or click to browse";
    clearBtn.hidden = true;
    $("audit-file-input").value = "";
  }
}

function setAuditViewState(view) {
  $("audit-empty-state").hidden = view !== "empty";
  $("audit-loading-state").hidden = view !== "loading";
  $("audit-populated-state").hidden = view !== "populated";
}

function showAuditError(message) {
  $("audit-error-text").textContent = message;
  $("audit-error-banner").hidden = false;
  if (!state.auditReport) {
    setAuditViewState("empty");
  } else {
    setAuditViewState("populated");
  }
}

async function loadAndRunSample(sampleKey, autoRun = true) {
  const sample = findSampleByKeyOrAlias(sampleKey);
  if (!sample) {
    showAuditError("Built-in sample catalog has not loaded yet. Refresh the page and try again.");
    return;
  }
  setUploadedFile(null);
  $("audit-code").value = sample.code || "";
  $("audit-project-name").value = sample.project_name || sample.key || "sample-backend";
  updateAuditCodeCounter();
  validateAuditInput(false);

  document.querySelectorAll(".sample-chip").forEach((chip) => {
    chip.classList.toggle("is-selected", chip.dataset.sample === sample.key);
  });

  if (autoRun) {
    await runAudit();
  }
}

async function runAudit() {
  if (state.auditBusy) return;
  if (!validateAuditInput(true)) return;

  state.auditBusy = true;
  $("audit-error-banner").hidden = true;
  const submitBtn = $("btn-analyze-audit");
  submitBtn.disabled = true;
  setAuditViewState("loading");

  const projectName = $("audit-project-name").value.trim() || "backend";
  const enableAi = $("audit-enable-ai").checked;
  const byok = activeByokPayload();

  try {
    let response;
    if (state.uploadedFile) {
      const formData = new FormData();
      formData.append("file", state.uploadedFile);
      formData.append("project_name", projectName);
      formData.append("enable_ai", String(enableAi));
      if (byok) {
        formData.append("byok_json", JSON.stringify(byok));
      }
      response = await fetch("/api/audit/upload", {
        method: "POST",
        body: formData,
      });
    } else {
      response = await fetch("/api/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: $("audit-code").value,
          project_name: projectName,
          enable_ai: enableAi,
          byok,
        }),
      });
    }

    if (!response.ok) {
      throw new Error(await parseErrorDetail(response));
    }

    const report = await response.json();
    state.auditReport = report;
    state.auditSevFilter = "all";
    state.auditZoom = 1;
    state.auditRawMode = false;
    $("audit-zoom-label").textContent = "100%";
    $("audit-toggle-raw").textContent = "Source";

    renderAuditReport(report);
    setAuditViewState("populated");
  } catch (err) {
    showAuditError(err?.message || "Failed to analyze backend code.");
  } finally {
    state.auditBusy = false;
    submitBtn.disabled = false;
  }
}

function scoreColorToken(score) {
  if (score >= 85) return "var(--sev-healthy)";
  if (score >= 65) return "var(--sev-medium)";
  if (score >= 40) return "var(--sev-high)";
  return "var(--sev-critical)";
}

function renderAuditReport(report) {
  const score = Number.isFinite(report.score) ? report.score : 0;
  $("audit-score-value").textContent = String(score);
  const arc = $("audit-score-arc");
  const offset = RING_CIRCUMFERENCE * (1 - Math.max(0, Math.min(100, score)) / 100);
  arc.style.strokeDashoffset = String(offset);
  arc.style.stroke = scoreColorToken(score);

  $("audit-result-title").textContent = report.project_name || "backend";
  const modeBadge = $("audit-mode-badge");
  const isAi = report.mode === "ai_enhanced";
  modeBadge.textContent = isAi
    ? `AI Enhanced · ${report.provider_used || "live"}`
    : "Deterministic Static";
  modeBadge.classList.toggle("is-live", isAi);

  const frameworks = Array.isArray(report.detected_frameworks) ? report.detected_frameworks : [];
  $("audit-frameworks").innerHTML = frameworks.length
    ? frameworks.map((fw) => `<span class="fw-badge">${escapeHtml(fw)}</span>`).join("")
    : `<span class="fw-badge">Generic Backend</span>`;

  const routes = Array.isArray(report.routes) ? report.routes : [];
  const models = Array.isArray(report.models) ? report.models : [];
  const authList = Array.isArray(report.auth_mechanisms) ? report.auth_mechanisms : [];
  const externals = Array.isArray(report.externals) ? report.externals : [];
  const findings = Array.isArray(report.findings) ? report.findings : [];

  $("metric-routes").textContent = String(routes.length);
  $("metric-models").textContent = String(models.length);
  $("metric-auth").textContent = String(authList.length);
  $("metric-externals").textContent = String(externals.length);
  $("audit-files-scanned").textContent = `${report.files_scanned || 0} ${
    report.files_scanned === 1 ? "file" : "files"
  } scanned`;

  $("subtab-findings-count").textContent = String(findings.length);
  $("subtab-routes-count").textContent = String(routes.length);

  // Severity pills
  const counts = report.severity_counts || {};
  const levels = [
    ["critical", "Critical"],
    ["high", "High"],
    ["medium", "Medium"],
    ["low", "Low"],
  ];
  if (findings.length === 0) {
    $("audit-severity-pills").innerHTML = `<span class="sev-pill sev-healthy">0 Gaps · Hardened</span>`;
  } else {
    $("audit-severity-pills").innerHTML = levels
      .map(([key, label]) => {
        const count = counts[key] || 0;
        const zeroCls = count === 0 ? " is-zero" : "";
        return `<span class="sev-pill sev-${key}${zeroCls} tabular">${label} ${count}</span>`;
      })
      .join("");
  }

  // Filter buttons reset
  document.querySelectorAll("#findings-filter-bar .filter-chip").forEach((chip) => {
    chip.classList.toggle("is-active", chip.dataset.sevFilter === state.auditSevFilter);
  });

  renderAuditFindings(findings);
  renderAuditRoutesAndComponents(routes, models, authList, externals);
  $("audit-remediation-code").textContent =
    report.remediation_prompt || "No remediation actions required.";

  renderAuditDiagram();
}

function renderAuditFindings(allFindings) {
  const container = $("audit-findings-list");
  if (!allFindings.length) {
    container.innerHTML = `
      <div class="zero-findings-card">
        <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path>
          <polyline points="22 4 12 14.01 9 11.01"></polyline>
        </svg>
        <div>
          <h3>Zero audit gaps detected</h3>
          <p>All scanned routes, queries, and outbound HTTP integrations passed static authentication, validation, error handling, secret hygiene, and timeout checks.</p>
        </div>
      </div>`;
    return;
  }

  const filtered =
    state.auditSevFilter === "all"
      ? allFindings
      : allFindings.filter((item) => (item.severity || "").toLowerCase() === state.auditSevFilter);

  if (!filtered.length) {
    container.innerHTML = `<p class="code-pane-desc">No findings match severity "${escapeHtml(
      state.auditSevFilter
    )}". Select All to view all ${allFindings.length} findings.</p>`;
    return;
  }

  container.innerHTML = filtered
    .map((f) => {
      const sev = escapeHtml((f.severity || "info").toLowerCase());
      const isLlm = f.source === "llm";
      const sourceLabel = isLlm ? "AI Review" : "Static";
      const loc = `${f.file_path || "unknown"}:${f.line || 0}`;
      const endpointHtml = f.endpoint
        ? `<span class="endpoint-badge">${escapeHtml(f.endpoint)}</span>`
        : "";
      const evidenceHtml = f.evidence
        ? `<pre class="finding-evidence">${escapeHtml(f.evidence)}</pre>`
        : "";
      return `
        <article class="finding-card sev-${sev}">
          <div class="finding-head">
            <span class="sev-pill sev-${sev}">${sev.toUpperCase()}</span>
            <span class="rule-id">${escapeHtml(f.rule_id || "RULE")}</span>
            <span class="source-tag${isLlm ? " is-llm" : ""}">[${sourceLabel}]</span>
            <h3 class="finding-title">${escapeHtml(f.title || "Architecture gap")}</h3>
          </div>
          <div class="finding-meta">
            <span class="loc-badge">${escapeHtml(loc)}</span>
            ${endpointHtml}
          </div>
          ${evidenceHtml}
          <p class="finding-fix"><strong>Fix:</strong> ${escapeHtml(f.fix_hint || "")}</p>
        </article>`;
    })
    .join("");
}

function renderAuditRoutesAndComponents(routes, models, authList, externals) {
  const tbody = $("audit-routes-tbody");
  if (!routes.length) {
    tbody.innerHTML = `<tr><td colspan="6">No HTTP route definitions detected in the scanned files.</td></tr>`;
  } else {
    tbody.innerHTML = routes
      .map((r) => {
        const method = escapeHtml((r.method || "GET").toUpperCase());
        const isProtected = Boolean(r.is_protected || (r.auth_guards && r.auth_guards.length));
        const authHtml = isProtected
          ? `<span class="auth-badge is-protected">Protected</span><div class="route-handler">${escapeHtml(
              (r.auth_guards || []).join(", ")
            )}</div>`
          : `<span class="auth-badge is-unprotected">Unprotected</span>`;
        const validators = (r.validators || []).length
          ? escapeHtml(r.validators.join(", "))
          : `<span class="label-opt">None</span>`;
        const ops = [...(r.db_ops || []), ...(r.external_calls || [])];
        const opsHtml = ops.length
          ? escapeHtml(ops.join(", "))
          : `<span class="label-opt">None</span>`;
        const loc = `${r.file_path || ""}:${r.line || 0}`;
        return `
          <tr>
            <td><span class="method-badge method-${method}">${method}</span></td>
            <td>
              <span class="route-path">${escapeHtml(r.path || "/")}</span>
              <span class="route-handler">${escapeHtml(r.handler_name || "")}</span>
            </td>
            <td>${authHtml}</td>
            <td>${validators}</td>
            <td>${opsHtml}</td>
            <td><span class="loc-badge">${escapeHtml(loc)}</span></td>
          </tr>`;
      })
      .join("");
  }

  const strip = $("audit-components-strip");
  const modelsHtml = models.length
    ? models
        .map(
          (m) =>
            `<li><strong>${escapeHtml(m.name)}</strong><span class="label-opt">${escapeHtml(
              m.kind || ""
            )}</span></li>`
        )
        .join("")
    : `<li class="label-opt">No data models detected</li>`;
  const authHtml = authList.length
    ? authList
        .map(
          (a) =>
            `<li><strong>${escapeHtml(a.name)}</strong><span class="label-opt">${escapeHtml(
              a.kind || ""
            )}</span></li>`
        )
        .join("")
    : `<li class="label-opt">No auth middleware detected</li>`;
  const extHtml = externals.length
    ? externals
        .map(
          (e) =>
            `<li><strong>${escapeHtml(e.service)}</strong><span class="label-opt">${
              e.has_timeout ? "timeout set" : escapeHtml(e.kind || "external")
            }</span></li>`
        )
        .join("")
    : `<li class="label-opt">No external integrations detected</li>`;

  strip.innerHTML = `
    <div class="comp-box"><h3>Data Models (${models.length})</h3><ul class="comp-list">${modelsHtml}</ul></div>
    <div class="comp-box"><h3>Auth Mechanisms (${authList.length})</h3><ul class="comp-list">${authHtml}</ul></div>
    <div class="comp-box"><h3>Externals (${externals.length})</h3><ul class="comp-list">${extHtml}</ul></div>
  `;
}

function activeAuditMermaidCode() {
  if (!state.auditReport) return "";
  return state.auditDiagramMode === "request_flow"
    ? state.auditReport.mermaid_request_flow || ""
    : state.auditReport.mermaid_architecture || "";
}

async function renderAuditDiagram() {
  await renderMermaidStage({
    code: activeAuditMermaidCode(),
    containerEl: $("audit-diagram-render"),
    noteEl: $("audit-diagram-note"),
    downloadBtn: $("audit-download-svg"),
    zoom: state.auditZoom,
    rawMode: state.auditRawMode,
    prefix: "audit",
  });
}

async function exportAudit(format) {
  if (!state.auditReport) return;
  try {
    const response = await fetch("/api/export/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        report_or_input: state.auditReport,
        format,
      }),
    });
    if (!response.ok) {
      throw new Error(await parseErrorDetail(response));
    }
    const blob = await response.blob();
    const fallback = `${state.auditReport.project_name || "backend"}-audit.${format}`;
    const filename = filenameFromDisposition(
      response.headers.get("Content-Disposition"),
      fallback
    );
    triggerBlobDownload(blob, filename);
    showToast(`Exported ${filename}`);
  } catch (err) {
    showToast(err?.message || "Export failed");
  }
}

/* ==========================================================================
   Tab 2: Spec Studio
   ========================================================================== */

function updateSpecIdeaCounter() {
  const len = $("spec-idea").value.length;
  $("spec-idea-counter").textContent = `${len} / ${MAX_IDEA_LEN}`;
}

function validateSpecIdea(showError = true) {
  const el = $("spec-idea");
  const errEl = $("spec-idea-error");
  const len = el.value.trim().length;
  let message = "";
  if (len < MIN_IDEA_LEN) {
    message = `Enter at least ${MIN_IDEA_LEN} characters describing what you want to build.`;
  } else if (len > MAX_IDEA_LEN) {
    message = `Idea exceeds maximum length of ${MAX_IDEA_LEN} characters.`;
  }
  if (message && showError) {
    el.classList.add("is-invalid");
    errEl.textContent = message;
    errEl.hidden = false;
    return false;
  }
  el.classList.remove("is-invalid");
  errEl.hidden = true;
  return !message;
}

function validateSpecRefUrl(showError = true) {
  const el = $("spec-ref-url");
  const errEl = $("spec-url-error");
  const val = el.value.trim();
  if (!val) {
    el.classList.remove("is-invalid");
    errEl.hidden = true;
    return true;
  }
  let valid = false;
  try {
    const parsed = new URL(val);
    valid = parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    valid = false;
  }
  if (!valid && showError) {
    el.classList.add("is-invalid");
    errEl.textContent = "Reference URL must start with http:// or https://.";
    errEl.hidden = false;
    return false;
  }
  el.classList.remove("is-invalid");
  errEl.hidden = true;
  return valid;
}

function setSpecViewState(view) {
  $("spec-empty-state").hidden = view !== "empty";
  $("spec-loading-state").hidden = view !== "loading";
  $("spec-populated-state").hidden = view !== "populated";
}

function showSpecError(message) {
  $("spec-error-text").textContent = message;
  $("spec-error-banner").hidden = false;
  if (!state.specPack) {
    setSpecViewState("empty");
  } else {
    setSpecViewState("populated");
  }
}

async function runRefineIdea() {
  const ideaEl = $("spec-idea");
  const rawIdea = ideaEl.value.trim();
  if (!rawIdea) {
    validateSpecIdea(true);
    return;
  }
  const btn = $("btn-refine-idea");
  btn.disabled = true;
  const originalLabel = btn.innerHTML;
  btn.textContent = "Refining...";

  try {
    const response = await fetch("/api/spec/refine", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        idea: rawIdea,
        byok: activeByokPayload(),
      }),
    });
    if (!response.ok) {
      throw new Error(await parseErrorDetail(response));
    }
    const data = await response.json();
    state.previousIdeaBeforeRefine = rawIdea;
    ideaEl.value = data.refined_idea || rawIdea;
    updateSpecIdeaCounter();
    validateSpecIdea(false);
    $("spec-refine-label").textContent = data.is_live
      ? `Refined via ${data.provider || "AI"}`
      : "Refined via deterministic structurer";
    $("spec-refine-notice").hidden = false;
  } catch (err) {
    showSpecError(err?.message || "Failed to refine idea.");
  } finally {
    btn.disabled = false;
    btn.innerHTML = originalLabel;
  }
}

async function runGenerateSpec() {
  if (state.specBusy) return;
  const ideaOk = validateSpecIdea(true);
  const urlOk = validateSpecRefUrl(true);
  if (!ideaOk || !urlOk) return;

  state.specBusy = true;
  $("spec-error-banner").hidden = true;
  $("btn-generate-spec").disabled = true;
  setSpecViewState("loading");

  try {
    const response = await fetch("/api/spec", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        idea: $("spec-idea").value.trim(),
        stack: $("spec-stack").value,
        language: $("spec-language").value,
        reference_url: $("spec-ref-url").value.trim(),
        enable_ai: $("spec-enable-ai").checked,
        byok: activeByokPayload(),
      }),
    });
    if (!response.ok) {
      throw new Error(await parseErrorDetail(response));
    }
    const pack = await response.json();
    state.specPack = pack;
    state.specZoom = 1;
    state.specRawMode = false;
    $("spec-zoom-label").textContent = "100%";
    $("spec-toggle-raw").textContent = "Source";
    renderSpecPack(pack);
    setSpecViewState("populated");
  } catch (err) {
    showSpecError(err?.message || "Failed to generate spec pack.");
  } finally {
    state.specBusy = false;
    $("btn-generate-spec").disabled = false;
  }
}

function renderSpecPack(pack) {
  $("spec-result-title").textContent = pack.project_name || "Spec Pack";
  const isAi = pack.mode === "ai_enhanced";
  $("spec-meta-badges").innerHTML = `
    <span class="mode-badge${isAi ? " is-live" : ""}">${
      isAi ? `AI · ${escapeHtml(pack.provider_used || "live")}` : "Deterministic Offline"
    }</span>
    <span class="fw-badge">${escapeHtml(pack.stack || "auto")}</span>
    <span class="fw-badge">${escapeHtml(pack.language || "en")}</span>
  `;

  const refBanner = $("spec-ref-banner");
  if (pack.reference_summary) {
    refBanner.textContent = `Reference context: ${pack.reference_summary}`;
    refBanner.hidden = false;
  } else {
    refBanner.hidden = true;
  }

  $("spec-md-rendered").innerHTML = renderMarkdownSafe(pack.spec_md);
  $("spec-md-raw").textContent = pack.spec_md || "";

  $("agents-md-rendered").innerHTML = renderMarkdownSafe(pack.agents_md);
  $("agents-md-raw").textContent = pack.agents_md || "";
  const agentsLines = pack.agents_md ? pack.agents_md.split("\n").length : 0;
  $("agents-line-count").textContent = `${agentsLines} lines`;

  const slices = Array.isArray(pack.slices) ? pack.slices : [];
  $("spec-slice-count").textContent = String(slices.length);
  $("spec-tasks-raw").textContent = pack.tasks_md || "";

  const slicesGrid = $("spec-slices-grid");
  if (!slices.length) {
    slicesGrid.innerHTML = `<p class="code-pane-desc">No structured slice cards found; view Raw TASKS.md above.</p>`;
  } else {
    slicesGrid.innerHTML = slices
      .map((slice, idx) => {
        const files = (slice.files_to_touch || [])
          .map((f) => `<span class="file-chip">${escapeHtml(f)}</span>`)
          .join("");
        const criteria = (slice.acceptance_criteria || [])
          .map((c) => `<li>${escapeHtml(c)}</li>`)
          .join("");
        return `
          <article class="slice-card">
            <div class="slice-head">
              <span class="slice-id">${escapeHtml(slice.id || `S${idx + 1}`)}</span>
              <button type="button" class="btn-ghost btn-xs" data-copy-slice-idx="${idx}">Copy Prompt</button>
            </div>
            <h3 class="slice-title">${escapeHtml(slice.title || "Implementation Slice")}</h3>
            <p class="slice-goal">${escapeHtml(slice.goal || "")}</p>
            <div class="slice-files">${files}</div>
            <ul class="slice-criteria">${criteria}</ul>
            ${
              slice.verification_cmd
                ? `<div class="slice-verify"><code>${escapeHtml(
                    slice.verification_cmd
                  )}</code><button type="button" class="btn-ghost btn-xs" data-copy-slice-cmd="${idx}">Copy</button></div>`
                : ""
            }
            ${
              slice.agent_prompt
                ? `<details class="slice-prompt-details"><summary>Agent Prompt</summary><div class="slice-prompt-box"><pre class="code-block">${escapeHtml(
                    slice.agent_prompt
                  )}</pre></div></details>`
                : ""
            }
          </article>`;
      })
      .join("");
  }

  if (state.specSubtab === "diagrams") {
    renderSpecDiagram();
  }
}

function activeSpecMermaidCode() {
  if (!state.specPack) return "";
  return state.specDiagramMode === "sequence"
    ? state.specPack.sequence_mermaid || ""
    : state.specPack.architecture_mermaid || "";
}

async function renderSpecDiagram() {
  await renderMermaidStage({
    code: activeSpecMermaidCode(),
    containerEl: $("spec-diagram-render"),
    noteEl: $("spec-diagram-note"),
    downloadBtn: $("spec-download-svg"),
    zoom: state.specZoom,
    rawMode: state.specRawMode,
    prefix: "spec",
  });
}

async function exportSpec(format) {
  if (!state.specPack) return;
  try {
    const response = await fetch("/api/export/spec", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        spec: state.specPack,
        format,
      }),
    });
    if (!response.ok) {
      throw new Error(await parseErrorDetail(response));
    }
    const blob = await response.blob();
    const fallback = `${state.specPack.project_name || "vibedoc"}-spec.${format}`;
    const filename = filenameFromDisposition(
      response.headers.get("Content-Disposition"),
      fallback
    );
    triggerBlobDownload(blob, filename);
    showToast(`Exported ${filename}`);
  } catch (err) {
    showToast(err?.message || "Export failed");
  }
}

/* ==========================================================================
   Tab 3: CLI & MCP Config Renderer
   ========================================================================== */

function renderMcpClientConfig(clientKey) {
  state.mcpClient = clientKey;
  const entry = MCP_CLIENT_CONFIGS[clientKey] || MCP_CLIENT_CONFIGS.claude;
  $("mcp-config-path").textContent = entry.path;
  $("mcp-config-code").textContent = JSON.stringify(entry.json, null, 2);
  document.querySelectorAll("[data-mcp-client]").forEach((btn) => {
    const active = btn.dataset.mcpClient === clientKey;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", String(active));
  });
}

/* ==========================================================================
   Event Wiring
   ========================================================================== */

function bindEvents() {
  // Topbar tabs
  document.querySelectorAll(".workspace-tabs .tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchWorkspaceTab(btn.dataset.tab));
  });

  // Theme toggle
  $("btn-theme-toggle").addEventListener("click", () => {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  });

  // BYOK drawer toggle & Escape key
  const toggleDrawer = () => setByokDrawerOpen($("byok-drawer").hidden);
  $("provider-status-pill").addEventListener("click", toggleDrawer);
  $("btn-open-byok").addEventListener("click", toggleDrawer);
  $("btn-close-byok").addEventListener("click", () => setByokDrawerOpen(false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !$("byok-drawer").hidden) {
      setByokDrawerOpen(false);
    }
  });

  $("btn-byok-apply").addEventListener("click", () => {
    state.byok = {
      provider: $("byok-provider").value.trim(),
      model: $("byok-model").value.trim(),
      api_key: $("byok-api-key").value.trim(),
      base_url: $("byok-base-url").value.trim(),
    };
    updateProviderStatusUI();
    setByokDrawerOpen(false);
    showToast("Session provider settings applied (memory only)");
  });

  $("btn-byok-reset").addEventListener("click", () => {
    state.byok = { provider: "", model: "", api_key: "", base_url: "" };
    $("byok-provider").value = "";
    $("byok-model").value = "";
    $("byok-api-key").value = "";
    $("byok-base-url").value = "";
    updateProviderStatusUI();
    showToast("Cleared session BYOK override");
  });

  // Audit sample buttons (delegated for dynamic sample list)
  $("audit-sample-buttons").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-sample]");
    if (btn) loadAndRunSample(btn.dataset.sample, true);
  });
  document.querySelectorAll("[data-quick-sample]").forEach((btn) => {
    btn.addEventListener("click", () => loadAndRunSample(btn.dataset.quickSample, true));
  });

  // Audit dropzone & file input
  const dropzone = $("audit-dropzone");
  const fileInput = $("audit-file-input");
  dropzone.addEventListener("click", (event) => {
    if (event.target.closest("#btn-clear-upload")) return;
    fileInput.click();
  });
  dropzone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files[0]) {
      setUploadedFile(fileInput.files[0]);
    }
  });
  dropzone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropzone.classList.add("is-dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragover"));
  dropzone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropzone.classList.remove("is-dragover");
    if (event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0]) {
      setUploadedFile(event.dataTransfer.files[0]);
    }
  });
  $("btn-clear-upload").addEventListener("click", (event) => {
    event.stopPropagation();
    setUploadedFile(null);
  });

  // Audit textarea blur validation + live input clear
  const auditCode = $("audit-code");
  auditCode.addEventListener("blur", () => {
    if (auditCode.value.trim() === "" && !state.uploadedFile) {
      validateAuditInput(true);
    }
  });
  auditCode.addEventListener("input", () => {
    updateAuditCodeCounter();
    if (auditCode.classList.contains("is-invalid")) {
      validateAuditInput(true);
    }
  });

  $("audit-form").addEventListener("submit", (event) => {
    event.preventDefault();
    runAudit();
  });
  $("btn-audit-retry").addEventListener("click", runAudit);
  $("btn-audit-dismiss-error").addEventListener("click", () => {
    $("audit-error-banner").hidden = true;
  });

  // Audit diagram controls
  document.querySelectorAll("[data-audit-diagram]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.auditDiagramMode = btn.dataset.auditDiagram;
      document.querySelectorAll("[data-audit-diagram]").forEach((el) => {
        const active = el === btn;
        el.classList.toggle("is-active", active);
        el.setAttribute("aria-selected", String(active));
      });
      renderAuditDiagram();
    });
  });

  const setAuditZoom = (next) => {
    state.auditZoom = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, next));
    $("audit-zoom-label").textContent = `${Math.round(state.auditZoom * 100)}%`;
    if (!state.auditRawMode) {
      $("audit-diagram-render").style.transform = `scale(${state.auditZoom})`;
    }
  };
  $("audit-zoom-in").addEventListener("click", () => setAuditZoom(state.auditZoom + ZOOM_STEP));
  $("audit-zoom-out").addEventListener("click", () => setAuditZoom(state.auditZoom - ZOOM_STEP));
  $("audit-zoom-reset").addEventListener("click", () => setAuditZoom(1));
  $("audit-toggle-raw").addEventListener("click", () => {
    state.auditRawMode = !state.auditRawMode;
    $("audit-toggle-raw").textContent = state.auditRawMode ? "Diagram" : "Source";
    renderAuditDiagram();
  });
  $("audit-copy-mermaid").addEventListener("click", () =>
    copyText(activeAuditMermaidCode(), "Copied Mermaid diagram")
  );
  $("audit-download-svg").addEventListener("click", () => {
    const name = `${state.auditReport?.project_name || "backend"}-${state.auditDiagramMode}.svg`;
    downloadRenderedSvg($("audit-diagram-render"), name);
  });

  // Audit subtabs
  document.querySelectorAll("[data-audit-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.auditSubtab;
      state.auditSubtab = target;
      document.querySelectorAll("[data-audit-subtab]").forEach((el) => {
        const active = el === btn;
        el.classList.toggle("is-active", active);
        el.setAttribute("aria-selected", String(active));
      });
      ["findings", "routes", "prompt"].forEach((key) => {
        const pane = $(`audit-pane-${key}`);
        pane.hidden = key !== target;
        pane.classList.toggle("is-active", key === target);
      });
    });
  });

  // Findings severity filter
  $("findings-filter-bar").addEventListener("click", (event) => {
    const chip = event.target.closest("[data-sev-filter]");
    if (!chip || !state.auditReport) return;
    state.auditSevFilter = chip.dataset.sevFilter;
    document.querySelectorAll("#findings-filter-bar .filter-chip").forEach((el) => {
      el.classList.toggle("is-active", el === chip);
    });
    renderAuditFindings(state.auditReport.findings || []);
  });

  $("btn-copy-remediation").addEventListener("click", () =>
    copyText(state.auditReport?.remediation_prompt || "", "Copied Agent Remediation Prompt")
  );

  // Audit exports
  document.querySelectorAll("[data-export-audit]").forEach((btn) => {
    btn.addEventListener("click", () => exportAudit(btn.dataset.exportAudit));
  });

  // Spec form blur validation + live input clear
  const specIdea = $("spec-idea");
  specIdea.addEventListener("blur", () => validateSpecIdea(true));
  specIdea.addEventListener("input", () => {
    updateSpecIdeaCounter();
    if (specIdea.classList.contains("is-invalid")) {
      validateSpecIdea(true);
    }
  });

  const specRefUrl = $("spec-ref-url");
  specRefUrl.addEventListener("blur", () => validateSpecRefUrl(true));
  specRefUrl.addEventListener("input", () => {
    if (specRefUrl.classList.contains("is-invalid")) {
      validateSpecRefUrl(true);
    }
  });

  $("btn-refine-idea").addEventListener("click", runRefineIdea);
  $("btn-undo-refine").addEventListener("click", () => {
    if (state.previousIdeaBeforeRefine !== null) {
      $("spec-idea").value = state.previousIdeaBeforeRefine;
      state.previousIdeaBeforeRefine = null;
      updateSpecIdeaCounter();
      $("spec-refine-notice").hidden = true;
    }
  });

  document.querySelectorAll("[data-example-idea]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("spec-idea").value = btn.dataset.exampleIdea;
      updateSpecIdeaCounter();
      validateSpecIdea(false);
      runGenerateSpec();
    });
  });

  $("spec-form").addEventListener("submit", (event) => {
    event.preventDefault();
    runGenerateSpec();
  });
  $("btn-spec-retry").addEventListener("click", runGenerateSpec);
  $("btn-spec-dismiss-error").addEventListener("click", () => {
    $("spec-error-banner").hidden = true;
  });

  // Spec subtabs
  document.querySelectorAll("[data-spec-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.specSubtab;
      state.specSubtab = target;
      document.querySelectorAll("[data-spec-subtab]").forEach((el) => {
        const active = el === btn;
        el.classList.toggle("is-active", active);
        el.setAttribute("aria-selected", String(active));
      });
      ["spec_md", "agents_md", "tasks_md", "diagrams"].forEach((key) => {
        const pane = $(`spec-pane-${key}`);
        pane.hidden = key !== target;
        pane.classList.toggle("is-active", key === target);
      });
      if (target === "diagrams" && state.specPack) {
        renderSpecDiagram();
      }
    });
  });

  // Spec raw/rendered toggles & copy buttons
  document.querySelectorAll("[data-toggle-md-raw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const prefix = btn.dataset.toggleMdRaw;
      const rendered = $(`${prefix}-md-rendered`);
      const raw = $(`${prefix}-md-raw`);
      const showRaw = raw.hidden;
      raw.hidden = !showRaw;
      rendered.hidden = showRaw;
      btn.textContent = showRaw ? "Rendered" : "Raw Markdown";
    });
  });

  $("btn-toggle-tasks-raw").addEventListener("click", () => {
    const grid = $("spec-slices-grid");
    const raw = $("spec-tasks-raw");
    const showRaw = raw.hidden;
    raw.hidden = !showRaw;
    grid.hidden = showRaw;
    $("btn-toggle-tasks-raw").textContent = showRaw ? "Slice Cards" : "Raw TASKS.md";
  });

  document.querySelectorAll("[data-copy-spec-field]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const field = btn.dataset.copySpecField;
      copyText(state.specPack?.[field] || "", `Copied ${field.toUpperCase().replace("_", ".")}`);
    });
  });

  $("spec-slices-grid").addEventListener("click", (event) => {
    const promptBtn = event.target.closest("[data-copy-slice-idx]");
    if (promptBtn && state.specPack?.slices) {
      const slice = state.specPack.slices[Number(promptBtn.dataset.copySliceIdx)];
      copyText(slice?.agent_prompt || slice?.goal || "", `Copied ${slice?.id || "slice"} prompt`);
      return;
    }
    const cmdBtn = event.target.closest("[data-copy-slice-cmd]");
    if (cmdBtn && state.specPack?.slices) {
      const slice = state.specPack.slices[Number(cmdBtn.dataset.copySliceCmd)];
      copyText(slice?.verification_cmd || "", "Copied verification command");
    }
  });

  // Spec diagram controls
  document.querySelectorAll("[data-spec-diagram]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.specDiagramMode = btn.dataset.specDiagram;
      document.querySelectorAll("[data-spec-diagram]").forEach((el) => {
        const active = el === btn;
        el.classList.toggle("is-active", active);
        el.setAttribute("aria-selected", String(active));
      });
      renderSpecDiagram();
    });
  });

  const setSpecZoom = (next) => {
    state.specZoom = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, next));
    $("spec-zoom-label").textContent = `${Math.round(state.specZoom * 100)}%`;
    if (!state.specRawMode) {
      $("spec-diagram-render").style.transform = `scale(${state.specZoom})`;
    }
  };
  $("spec-zoom-in").addEventListener("click", () => setSpecZoom(state.specZoom + ZOOM_STEP));
  $("spec-zoom-out").addEventListener("click", () => setSpecZoom(state.specZoom - ZOOM_STEP));
  $("spec-zoom-reset").addEventListener("click", () => setSpecZoom(1));
  $("spec-toggle-raw").addEventListener("click", () => {
    state.specRawMode = !state.specRawMode;
    $("spec-toggle-raw").textContent = state.specRawMode ? "Diagram" : "Source";
    renderSpecDiagram();
  });
  $("spec-copy-mermaid").addEventListener("click", () =>
    copyText(activeSpecMermaidCode(), "Copied Mermaid diagram")
  );
  $("spec-download-svg").addEventListener("click", () => {
    const name = `${state.specPack?.project_name || "vibedoc"}-${state.specDiagramMode}.svg`;
    downloadRenderedSvg($("spec-diagram-render"), name);
  });

  // Spec exports
  document.querySelectorAll("[data-export-spec]").forEach((btn) => {
    btn.addEventListener("click", () => exportSpec(btn.dataset.exportSpec));
  });

  // Tab 3: CLI & MCP copy & client switcher
  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copyText, "Copied command"));
  });
  document.querySelectorAll("[data-mcp-client]").forEach((btn) => {
    btn.addEventListener("click", () => renderMcpClientConfig(btn.dataset.mcpClient));
  });
  $("btn-copy-mcp-config").addEventListener("click", () =>
    copyText($("mcp-config-code").textContent, "Copied MCP JSON config")
  );
}

/* ==========================================================================
   Bootstrap
   ========================================================================== */

initTheme();
bindEvents();
renderMcpClientConfig("claude");
updateAuditCodeCounter();
updateSpecIdeaCounter();
fetchHealthAndSamples();
