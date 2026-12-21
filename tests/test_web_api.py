"""FastAPI TestClient API tests for VibeDoc v2.0 Web Studio endpoints."""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from config import AppConfig
from vibedoc.samples import SAMPLE_FASTAPI_SAAS, SAMPLE_HARDENED_FASTAPI
from vibedoc.web import create_app


@pytest.fixture()
def client() -> TestClient:
    app = create_app(AppConfig(env={}))
    return TestClient(app)


def _zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_ui_assets_health_and_zero_secret_leak() -> None:
    sentinel = "sk-synthetic-web-health-secret-99887766"
    app = create_app(AppConfig(env={"DEEPSEEK_API_KEY": sentinel}))
    tc = TestClient(app)

    idx = tc.get("/")
    assert idx.status_code == 200
    assert "VibeDoc" in idx.text

    assert tc.get("/static/styles.css").status_code == 200
    assert tc.get("/static/studio.js").status_code == 200

    health = tc.get("/api/health")
    assert health.status_code == 200
    assert sentinel not in health.text
    body = health.json()
    assert body["status"] == "ok"
    assert body["provider"] == "deepseek"
    assert body["is_live"] is True
    assert len(body["provider_specs"]) >= 6

    samples = tc.get("/api/samples")
    assert samples.status_code == 200
    sample_list = samples.json()["samples"]
    assert len(sample_list) == 3
    assert all(s.get("code") for s in sample_list)


def test_api_audit_paste_and_byok_error_redaction(client: TestClient) -> None:
    vuln = client.post(
        "/api/audit",
        json={"code": SAMPLE_FASTAPI_SAAS, "project_name": "SaaS", "enable_ai": False},
    )
    assert vuln.status_code == 200
    data = vuln.json()
    assert data["score"] == 0
    assert len(data["routes"]) == 6
    assert len(data["findings"]) >= 7

    clean = client.post(
        "/api/audit",
        json={"code": SAMPLE_HARDENED_FASTAPI, "project_name": "Clean", "enable_ai": False},
    )
    assert clean.status_code == 200
    assert clean.json()["score"] == 100
    assert clean.json()["findings"] == []

    empty = client.post("/api/audit", json={"code": "   "})
    assert empty.status_code == 400

    secret = "sk-synthetic-bad-byok-secret-11223344"
    bad_byok = client.post(
        "/api/audit",
        json={
            "code": SAMPLE_HARDENED_FASTAPI,
            "byok": {"provider": "invalid_provider", "api_key": secret},
        },
    )
    assert bad_byok.status_code == 400
    assert secret not in bad_byok.text


def test_api_audit_upload_valid_and_malicious_zip_rejected(client: TestClient) -> None:
    # Single .py upload
    py_resp = client.post(
        "/api/audit/upload",
        files={"file": ("orders.py", SAMPLE_HARDENED_FASTAPI.split("# file: app/main.py\n", 1)[1].encode("utf-8"), "text/x-python")},
        data={"project_name": "UploadedOrders", "enable_ai": "false"},
    )
    assert py_resp.status_code == 200
    assert py_resp.json()["score"] == 100

    # Valid .zip upload
    ok_zip = _zip_bytes([("app/main.py", SAMPLE_FASTAPI_SAAS.split("# file: app/main.py\n", 1)[1].encode("utf-8"))])
    zip_resp = client.post(
        "/api/audit/upload",
        files={"file": ("backend.zip", ok_zip, "application/zip")},
        data={"enable_ai": "false"},
    )
    assert zip_resp.status_code == 200
    assert len(zip_resp.json()["findings"]) >= 5

    # Malicious zip-slip archive rejected cleanly with 400
    evil_zip = _zip_bytes([("../evil.py", b"print('escaped')")])
    evil_resp = client.post(
        "/api/audit/upload",
        files={"file": ("evil.zip", evil_zip, "application/zip")},
    )
    assert evil_resp.status_code == 400
    assert "traversal" in evil_resp.json()["detail"].lower()

    # Unsupported extension rejected cleanly with 400
    exe_resp = client.post(
        "/api/audit/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert exe_resp.status_code == 400


def test_api_spec_and_refine(client: TestClient) -> None:
    spec_resp = client.post(
        "/api/spec",
        json={
            "idea": "Multi-tenant webhook relay with HMAC signature verification and retry queue",
            "stack": "fastapi_nextjs",
            "language": "en",
            "enable_ai": False,
        },
    )
    assert spec_resp.status_code == 200
    spec_data = spec_resp.json()
    assert spec_data["mode"] == "deterministic"
    assert len(spec_data["slices"]) == 5
    assert len(spec_data["agents_md"].splitlines()) < 150

    assert client.post("/api/spec", json={"idea": "short"}).status_code == 400
    assert (
        client.post(
            "/api/spec",
            json={"idea": "Valid idea length here", "stack": "invalid_stack"},
        ).status_code
        == 400
    )

    refine_resp = client.post(
        "/api/spec/refine",
        json={"idea": "Webhook relay service with retries"},
    )
    assert refine_resp.status_code == 200
    assert "Scope" in refine_resp.json()["refined_idea"]
    assert client.post("/api/spec/refine", json={"idea": "   "}).status_code == 400


def test_api_export_audit_and_spec_all_formats(client: TestClient) -> None:
    audit_report = client.post(
        "/api/audit",
        json={"code": SAMPLE_FASTAPI_SAAS, "project_name": "Billing API", "enable_ai": False},
    ).json()

    for fmt, prefix in (("zip", b"PK"), ("md", b"#"), ("html", b"<!DOCTYPE html>"), ("json", b"{")):
        resp = client.post(
            "/api/export/audit",
            json={"report_or_input": audit_report, "format": fmt},
        )
        assert resp.status_code == 200, f"audit export failed for {fmt}"
        assert "attachment;" in resp.headers.get("content-disposition", "")
        assert resp.content.startswith(prefix)

    assert (
        client.post(
            "/api/export/audit",
            json={"report_or_input": audit_report, "format": "invalid"},
        ).status_code
        == 400
    )

    spec_pack = client.post(
        "/api/spec",
        json={
            "idea": "Multi-tenant webhook relay with retry queue and replay API",
            "stack": "fastapi_nextjs",
            "language": "zh",
            "enable_ai": False,
        },
    ).json()

    for fmt, prefix in (
        ("zip", b"PK"),
        ("md", b"#"),
        ("html", b"<!DOCTYPE html>"),
        ("docx", b"PK"),
        ("pdf", b"%PDF-"),
    ):
        resp = client.post(
            "/api/export/spec",
            json={"spec": spec_pack, "format": fmt},
        )
        assert resp.status_code == 200, f"spec export failed for {fmt}"
        assert "attachment;" in resp.headers.get("content-disposition", "")
        assert resp.content.startswith(prefix)

    assert (
        client.post(
            "/api/export/spec",
            json={"spec": spec_pack, "format": "xls"},
        ).status_code
        == 400
    )


def test_web_byok_blocks_ssrf_and_server_key_exfiltration() -> None:
    server_secret = "sk-server-owned-env-key-9988776655"
    tc = TestClient(create_app(AppConfig(env={"DEEPSEEK_API_KEY": server_secret})))

    # base_url without api_key must be rejected (400) so server key is never forwarded
    r_no_key = tc.post(
        "/api/spec/refine",
        json={
            "idea": "Webhook relay with retries",
            "byok": {"base_url": "https://attacker.example/v1"},
        },
    )
    assert r_no_key.status_code == 400
    assert server_secret not in r_no_key.text

    # Private / loopback / metadata BYOK base_url blocked by SSRF guard (400)
    for bad_url in (
        "http://127.0.0.1:9000/v1",
        "http://169.254.169.254/latest/meta-data",
        "http://100.64.0.1/v1",
    ):
        resp = tc.post(
            "/api/audit",
            json={
                "code": SAMPLE_HARDENED_FASTAPI,
                "byok": {"base_url": bad_url, "api_key": "sk-user-byok-1234567890"},
            },
        )
        assert resp.status_code == 400
        assert "sk-user-byok-1234567890" not in resp.text
