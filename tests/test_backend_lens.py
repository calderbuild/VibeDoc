"""Tests for Backend Lens static analyzer, 7 deterministic gap rules, and optional AI review."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

from vibedoc.code_analyzer import analyze_sources, parse_pasted_sources
from vibedoc.gap_auditor import (
    RULE_AI_SEMANTIC,
    RULE_AUTH_UNPROTECTED,
    RULE_ERR_HANDLING,
    RULE_REL_MISSING_TIMEOUT,
    RULE_SEC_CORS_OR_DEBUG,
    RULE_SEC_HARDCODED_SECRET,
    RULE_SEC_SQL_INJECTION,
    RULE_VAL_RAW_BODY,
    audit_pasted_code,
    audit_path,
)
from vibedoc.llm_client import LLMResponse
from vibedoc.mermaid_renderer import validate_mermaid_syntax
from vibedoc.models import MODE_AI_ENHANCED, MODE_DETERMINISTIC, SOURCE_LLM, SOURCE_STATIC
from vibedoc.samples import (
    SAMPLE_EXPRESS_PRISMA,
    SAMPLE_FASTAPI_SAAS,
    SAMPLE_HARDENED_FASTAPI,
    get_sample,
)

ALL_SEVEN_RULES = {
    RULE_AUTH_UNPROTECTED,
    RULE_VAL_RAW_BODY,
    RULE_ERR_HANDLING,
    RULE_SEC_HARDCODED_SECRET,
    RULE_SEC_SQL_INJECTION,
    RULE_SEC_CORS_OR_DEBUG,
    RULE_REL_MISSING_TIMEOUT,
}


def test_fastapi_saas_sample_hits_all_seven_rules_with_exact_lines_and_redaction() -> None:
    report = audit_pasted_code(SAMPLE_FASTAPI_SAAS, project_name="Billing SaaS")
    assert report.mode == MODE_DETERMINISTIC
    assert report.files_scanned == 3
    assert "fastapi" in report.detected_frameworks
    assert len(report.routes) == 6
    assert len(report.models) == 3

    hit_rules = {f.rule_id for f in report.findings}
    assert hit_rules == ALL_SEVEN_RULES
    assert report.score == 0

    # Verify exact relative line numbers within each virtual file
    by_rule = {(f.rule_id, f.file_path): f for f in report.findings}
    assert by_rule[(RULE_SEC_HARDCODED_SECRET, "app/auth.py")].line == 4
    assert by_rule[(RULE_SEC_CORS_OR_DEBUG, "app/main.py")].line == 11
    assert by_rule[(RULE_VAL_RAW_BODY, "app/main.py")].line == 49
    assert by_rule[(RULE_REL_MISSING_TIMEOUT, "app/main.py")].line == 54
    assert by_rule[(RULE_SEC_SQL_INJECTION, "app/main.py")].line == 64

    # Hardcoded secret literal must never appear unredacted in evidence or prompt
    leaked_literal = "sk-live-demo-jwt-secret-9988776655"
    for finding in report.findings:
        assert leaked_literal not in finding.evidence
    assert leaked_literal not in report.remediation_prompt

    # Generated Mermaid diagrams must pass v11 syntax check
    ok_arch, arch_errs = validate_mermaid_syntax(report.mermaid_architecture)
    ok_flow, flow_errs = validate_mermaid_syntax(report.mermaid_request_flow)
    assert ok_arch, arch_errs
    assert ok_flow, flow_errs


def test_express_prisma_sample_hits_all_seven_rules_and_redacts_secret() -> None:
    report = audit_pasted_code(SAMPLE_EXPRESS_PRISMA, project_name="Express Projects")
    assert report.files_scanned == 3
    assert "express" in report.detected_frameworks
    assert len(report.routes) == 5
    assert len(report.models) == 3

    hit_rules = {f.rule_id for f in report.findings}
    assert hit_rules == ALL_SEVEN_RULES
    assert report.score == 0

    by_rule = {(f.rule_id, f.file_path): f for f in report.findings}
    assert by_rule[(RULE_SEC_HARDCODED_SECRET, "src/middleware/auth.ts")].line == 4
    assert by_rule[(RULE_SEC_CORS_OR_DEBUG, "src/routes/projects.ts")].line == 11
    assert by_rule[(RULE_VAL_RAW_BODY, "src/routes/projects.ts")].line == 43
    assert by_rule[(RULE_REL_MISSING_TIMEOUT, "src/routes/projects.ts")].line == 46
    assert by_rule[(RULE_SEC_SQL_INJECTION, "src/routes/projects.ts")].line == 55

    leaked = "super_hardcoded_express_jwt_secret_2026"
    for finding in report.findings:
        assert leaked not in finding.evidence
    assert leaked not in report.remediation_prompt


def test_hardened_fastapi_has_zero_false_positives() -> None:
    report = audit_pasted_code(SAMPLE_HARDENED_FASTAPI, project_name="Hardened Orders")
    assert report.files_scanned == 4
    assert len(report.routes) == 5
    assert report.score == 100
    assert len(report.findings) == 0
    assert report.has_findings_at_or_above("low") is False


def test_flask_django_and_nextjs_route_extraction() -> None:
    flask_code = '''# file: flask_app.py
from flask import Flask, request
app = Flask(__name__)

@app.route("/api/items", methods=["POST"])
@login_required
def create_item():
    data = request.get_json()
    return {"ok": True}

if __name__ == "__main__":
    app.run(debug=True)
'''
    flask_report = audit_pasted_code(flask_code, project_name="FlaskSvc")
    assert "flask" in flask_report.detected_frameworks
    assert len(flask_report.routes) == 1
    assert flask_report.routes[0].is_protected is True
    rule_ids = {f.rule_id for f in flask_report.findings}
    assert RULE_VAL_RAW_BODY in rule_ids
    assert RULE_SEC_CORS_OR_DEBUG in rule_ids
    assert RULE_AUTH_UNPROTECTED not in rule_ids

    django_code = '''# file: urls.py
from django.urls import path
from . import views

urlpatterns = [
    path("api/reports/", views.list_reports),
]
'''
    sources = parse_pasted_sources(django_code)
    fws, routes, _, _, _ = analyze_sources(sources)
    assert "django" in fws
    assert len(routes) == 1
    assert routes[0].path == "/api/reports/"

    nextjs_code = '''// file: src/app/api/orders/route.ts
import { NextRequest, NextResponse } from "next/server";

export async function POST(request: NextRequest) {
  const body = await request.json();
  await fetch("https://upstream.example.com/hook", { method: "POST", body: JSON.stringify(body) });
  return NextResponse.json({ ok: true });
}
'''
    next_report = audit_pasted_code(nextjs_code, project_name="NextApp")
    assert "nextjs" in next_report.detected_frameworks
    assert len(next_report.routes) == 1
    assert next_report.routes[0].path == "/api/orders"
    next_rules = {f.rule_id for f in next_report.findings}
    assert {RULE_AUTH_UNPROTECTED, RULE_VAL_RAW_BODY, RULE_REL_MISSING_TIMEOUT} <= next_rules


def test_broken_syntax_resilience() -> None:
    mixed = '''# file: broken.py
def oops(
    return 123

# file: good.py
from fastapi import FastAPI
app = FastAPI()

@app.delete("/api/users/{uid}")
def delete_user(uid: int):
    return {"deleted": uid}
'''
    report = audit_pasted_code(mixed, project_name="MixedSyntax")
    assert report.files_scanned == 2
    assert len(report.routes) == 1
    assert any(f.rule_id == RULE_AUTH_UNPROTECTED for f in report.findings)


def test_audit_path_directory_and_zip(tmp_path: Path) -> None:
    proj_dir = tmp_path / "demo_backend"
    (proj_dir / "app").mkdir(parents=True)
    (proj_dir / "node_modules" / "ignored").mkdir(parents=True)
    (proj_dir / "app" / "main.py").write_text(
        get_sample("hardened").code.split("# file: app/main.py\n", 1)[1],
        encoding="utf-8",
    )
    (proj_dir / "node_modules" / "ignored" / "bad.js").write_text(
        'const SECRET_KEY = "sk-should-be-ignored-1234567890";\n',
        encoding="utf-8",
    )

    dir_report = audit_path(proj_dir)
    assert dir_report.files_scanned == 1
    assert dir_report.score == 100

    zip_file = tmp_path / "sample.zip"
    with zipfile.ZipFile(zip_file, "w") as zf:
        zf.writestr("main.py", SAMPLE_FASTAPI_SAAS.split("# file: app/main.py\n", 1)[1])
    zip_report = audit_path(zip_file)
    assert zip_report.files_scanned == 1
    assert zip_report.has_findings_at_or_above("high") is True


class _StubLiveLLM:
    def __init__(self, response: Any = None, exc: Exception | None = None) -> None:
        self._response = response
        self._exc = exc

    def is_live(self) -> bool:
        return True

    def complete(self, system_prompt: str, user_prompt: str, **kwargs: Any) -> Any:
        if self._exc is not None:
            raise self._exc
        return self._response


def test_optional_ai_review_merge_and_graceful_fallback() -> None:
    ai_payload = json.dumps(
        [
            {
                "severity": "high",
                "category": "auth",
                "title": "Potential IDOR on invoice lookup",
                "file_path": "app/main.py",
                "line": 38,
                "endpoint": "GET /api/invoices",
                "evidence": "list_invoices returns all rows without tenant filter",
                "fix_hint": "Filter Invoice queries by current user tenant_id.",
            }
        ]
    )
    stub = _StubLiveLLM(
        response=LLMResponse(
            ok=True,
            content=ai_payload,
            provider="deepseek",
            model="deepseek-chat",
            latency_ms=42,
            is_live=True,
        )
    )
    report = audit_pasted_code(
        SAMPLE_HARDENED_FASTAPI,
        project_name="HardenedPlusAI",
        llm_client=stub,
        enable_ai=True,
    )
    assert report.mode == MODE_AI_ENHANCED
    assert report.provider_used == "deepseek/deepseek-chat"
    # Deterministic health score stays 100 because only SOURCE_STATIC findings deduct score
    assert report.score == 100
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == RULE_AI_SEMANTIC
    assert report.findings[0].source == SOURCE_LLM

    # Failing LLM falls back cleanly without breaking deterministic baseline
    failing_stub = _StubLiveLLM(exc=RuntimeError("network timeout"))
    fallback = audit_pasted_code(
        SAMPLE_FASTAPI_SAAS,
        project_name="FallbackCheck",
        llm_client=failing_stub,
        enable_ai=True,
    )
    assert fallback.mode == MODE_DETERMINISTIC
    assert fallback.provider_used == "offline"
    assert all(f.source == SOURCE_STATIC for f in fallback.findings)
    assert {f.rule_id for f in fallback.findings} == ALL_SEVEN_RULES


def test_axios_outbound_calls_not_flagged_as_routes() -> None:
    js_axios = '''// file: src/worker.ts
import axios from "axios";

export async function notifyBilling() {
  await axios.post("https://api.stripe.com/v1/charges", { amount: 100 }, { timeout: 5000 });
  await axios.delete("https://api.stripe.com/v1/charges/ch_1", { timeout: 5000 });
}
'''
    report = audit_pasted_code(js_axios, project_name="AxiosWorker")
    assert report.routes == ()
    assert not any(f.rule_id == RULE_AUTH_UNPROTECTED for f in report.findings)


def test_global_auth_patterns_fastapi_and_express_zero_false_auth_findings() -> None:
    py_global = '''# file: app/main.py
from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel

def get_current_user():
    return {"id": 1}

class ItemPayload(BaseModel):
    name: str

app = FastAPI(dependencies=[Depends(get_current_user)])
items_router = APIRouter(prefix="/v2")

@app.post("/api/items")
def create_item(payload: ItemPayload):
    return {"ok": True}

@items_router.delete("/items/{item_id}")
def delete_item(item_id: int):
    return {"deleted": item_id}

app.include_router(items_router, dependencies=[Depends(get_current_user)])
'''
    py_report = audit_pasted_code(py_global, project_name="GlobalPyAuth")
    assert len(py_report.routes) == 2
    assert all(r.is_protected for r in py_report.routes)
    assert not any(f.rule_id == RULE_AUTH_UNPROTECTED for f in py_report.findings)

    js_global = '''// file: src/routes.ts
import express from "express";
const router = express.Router();
router.use(requireAuth);

router.delete("/api/items/:id", async (req, res) => {
  try {
    return res.json({ deleted: req.params.id });
  } catch (err) {
    return res.status(500).json({ error: "fail" });
  }
});
'''
    js_report = audit_pasted_code(js_global, project_name="GlobalJsAuth")
    assert len(js_report.routes) == 1
    assert js_report.routes[0].is_protected is True
    assert not any(f.rule_id == RULE_AUTH_UNPROTECTED for f in js_report.findings)
