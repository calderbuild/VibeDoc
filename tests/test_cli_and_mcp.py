"""Tests for `python -m vibedoc` CLI subcommands and real subprocess stdio MCP server."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

from vibedoc.cli import EXIT_GATE_FAILED, EXIT_OK, main as cli_main
from vibedoc.samples import SAMPLE_FASTAPI_SAAS, SAMPLE_HARDENED_FASTAPI

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cli_audit_samples_exit_codes_and_artifacts(
    tmp_path: Path, capsys: object
) -> None:
    out_dir = tmp_path / "audit_out"
    zip_path = tmp_path / "audit_bundle.zip"

    # Vulnerable FastAPI sample fails high severity gate with exit code 2
    rc_vuln = cli_main(
        [
            "audit",
            "--sample",
            "fastapi",
            "--format",
            "json",
            "--fail-on",
            "high",
            "--out-dir",
            str(out_dir),
            "--zip",
            str(zip_path),
        ]
    )
    assert rc_vuln == EXIT_GATE_FAILED
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    parsed = json.loads(captured.out)
    assert parsed["score"] == 0
    assert parsed["severity_counts"]["critical"] >= 3
    assert "[VibeDoc Gate] Failed" in captured.err

    for expected in (
        "ARCHITECTURE_MAP.md",
        "GAP_AUDIT.md",
        "REMEDIATION_PROMPT.md",
        "diagrams/architecture.mmd",
        "diagrams/request_flow.mmd",
        "audit.json",
    ):
        assert (out_dir / expected).is_file()
    assert zip_path.is_file()
    with zipfile.ZipFile(zip_path, "r") as zf:
        assert "audit.json" in zf.namelist()

    # Hardened sample passes high severity gate with exit code 0
    rc_clean = cli_main(
        ["audit", "--sample", "hardened", "--format", "json", "--fail-on", "high"]
    )
    assert rc_clean == EXIT_OK
    clean_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert clean_out["score"] == 100
    assert clean_out["findings"] == []


def test_cli_spec_offline_out_dir_and_zip(tmp_path: Path, capsys: object) -> None:
    out_dir = tmp_path / "spec_out"
    zip_path = tmp_path / "spec_bundle.zip"

    rc = cli_main(
        [
            "spec",
            "Multi-tenant webhook relay with HMAC verification and retry queue",
            "--stack",
            "fastapi_nextjs",
            "--lang",
            "en",
            "--offline",
            "--out-dir",
            str(out_dir),
            "--zip",
            str(zip_path),
        ]
    )
    assert rc == EXIT_OK
    summary = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert summary["mode"] == "deterministic"
    assert summary["slices"] == 5

    for expected in (
        "SPEC.md",
        "AGENTS.md",
        "TASKS.md",
        "PLAN.md",
        "diagrams/architecture.mmd",
        "diagrams/sequence.mmd",
        "spec.json",
    ):
        assert (out_dir / expected).is_file()
    assert len((out_dir / "AGENTS.md").read_text(encoding="utf-8").splitlines()) < 150
    assert zip_path.is_file()


def test_mcp_stdio_real_subprocess_roundtrip() -> None:
    requests_lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            }
        ),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "analyze_backend_architecture",
                    "arguments": {"code": SAMPLE_FASTAPI_SAAS, "project_name": "MCPDemo"},
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "audit_backend_gaps",
                    "arguments": {
                        "code": SAMPLE_HARDENED_FASTAPI,
                        "project_name": "HardenedMCP",
                        "fail_on": "high",
                    },
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "generate_agent_spec_pack",
                    "arguments": {
                        "idea": "Webhook relay with exponential retry queue and replay API",
                        "stack": "fastapi_nextjs",
                        "language": "en",
                        "enable_ai": False,
                    },
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "nonexistent_tool", "arguments": {}},
            }
        ),
        "{broken json line",
    ]

    proc = subprocess.run(
        [sys.executable, "-B", "-m", "vibedoc", "mcp"],
        input="\n".join(requests_lines) + "\n",
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0

    # Every line emitted on stdout must be pure JSON-RPC 2.0 (zero log contamination)
    raw_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    # 9 input lines minus 1 silent notification = 8 response frames
    assert len(raw_lines) == 8
    frames = [json.loads(ln) for ln in raw_lines]
    for frame in frames:
        assert frame["jsonrpc"] == "2.0"

    by_id = {frame["id"]: frame for frame in frames}
    assert by_id[1]["result"]["serverInfo"]["name"] == "vibedoc"
    assert by_id[2]["result"] == {}

    tool_names = [t["name"] for t in by_id[3]["result"]["tools"]]
    assert tool_names == [
        "analyze_backend_architecture",
        "audit_backend_gaps",
        "generate_agent_spec_pack",
    ]

    arch_res = by_id[4]["result"]
    assert arch_res["isError"] is False
    assert arch_res["structuredContent"]["project_name"] == "MCPDemo"
    assert len(arch_res["structuredContent"]["routes"]) == 6

    audit_res = by_id[5]["result"]
    assert audit_res["isError"] is False
    assert audit_res["structuredContent"]["score"] == 100
    assert audit_res["structuredContent"]["passed_gate"] is True

    spec_res = by_id[6]["result"]
    assert spec_res["isError"] is False
    assert len(spec_res["structuredContent"]["slices"]) == 5
    assert "SPEC.md" in spec_res["structuredContent"]

    assert by_id[7]["error"]["code"] == -32602
    assert by_id[None]["error"]["code"] == -32700
