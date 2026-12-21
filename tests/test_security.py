"""Security boundary tests for SSRF, zip extraction, secret redaction, and HTML safety."""

from __future__ import annotations

import io
import socket
import stat
import zipfile
from typing import Any

import pytest

from vibedoc import security


def _build_zip_bytes(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    """Create an in-memory ZIP archive with optional Unix external_attr mode."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    "blocked_url",
    [
        "",
        "   ",
        "http://127.0.0.1/admin",
        "http://localhost:8000/health",
        "https://LOCALHOST./secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/cgnat",
        "http://[64:ff9b::1]/nat64",
        "http://198.18.0.1/benchmark",
        "http://10.0.0.1/internal",
        "http://172.16.0.5/api",
        "http://192.168.1.10/db",
        "http://[::1]/loopback",
        "http://[::ffff:127.0.0.1]/mapped",
        "http://service.internal/v1",
        "http://printer.local/status",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://example.com/file.txt",
        "https://user:pass@example.com/docs",
        "https://example.com/\r\nInjected: yes",
    ],
)
def test_validate_public_url_blocks_ssrf_and_unsafe_schemes(blocked_url: str) -> None:
    with pytest.raises(security.SecurityError):
        security.validate_public_url(blocked_url)


def test_validate_public_url_allows_public_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        assert host == "docs.example.com"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert security.validate_public_url("https://docs.example.com/spec") == (
        "https://docs.example.com/spec"
    )


def test_validate_public_url_blocks_dns_resolving_to_private_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.24.0.9", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(security.SecurityError, match="non-public"):
        security.validate_public_url("https://rebind.example.com/data")


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        chunks: list[bytes] | None = None,
        encoding: str = "utf-8",
    ) -> None:
        self.status_code = status_code
        self.headers = headers or {}
        self._chunks = chunks or []
        self.encoding = encoding
        self.closed = False

    def iter_content(self, chunk_size: int = 8192) -> Any:
        yield from self._chunks

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def close(self) -> None:
        self.closed = True


def test_safe_fetch_text_blocks_redirect_to_private_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def fake_get(url: str, **kwargs: Any) -> _FakeResponse:
        calls.append(url)
        assert kwargs.get("allow_redirects") is False
        return _FakeResponse(
            status_code=302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(security.requests, "get", fake_get)

    with pytest.raises(security.SecurityError, match="non-public"):
        security.safe_fetch_text("https://public.example.com/start")
    assert len(calls) == 1


def test_safe_fetch_text_enforces_max_bytes_and_max_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(host: str, port: int, type: int = 0) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    monkeypatch.setattr(
        security.requests,
        "get",
        lambda url, **kw: _FakeResponse(chunks=[b"abcdef", b"ghijkl"]),
    )
    assert security.safe_fetch_text("https://public.example.com/doc", max_bytes=8) == "abcdefgh"

    monkeypatch.setattr(
        security.requests,
        "get",
        lambda url, **kw: _FakeResponse(
            status_code=302, headers={"Location": "https://public.example.com/loop"}
        ),
    )
    with pytest.raises(security.SecurityError, match="redirects"):
        security.safe_fetch_text("https://public.example.com/loop", max_redirects=2)


def test_pinned_host_adapter_pins_validated_ip_and_preserves_tls_sni() -> None:
    import requests as req_lib

    adapter = security._PinnedHostAdapter(
        pinned_ip="93.184.216.34",
        original_host="docs.example.com",
    )
    prepared = req_lib.Request("GET", "https://docs.example.com/spec").prepare()
    host_params, pool_kwargs = adapter.build_connection_pool_key_attributes(
        prepared, verify=True
    )
    assert host_params["host"] == "93.184.216.34"
    assert pool_kwargs["server_hostname"] == "docs.example.com"
    assert pool_kwargs["assert_hostname"] == "docs.example.com"


def test_extract_safe_zip_blocks_zip_slip_and_absolute_paths() -> None:
    traversal_zip = _build_zip_bytes([("../evil.py", b"print('boom')", None)])
    with pytest.raises(security.SecurityError, match="traversal"):
        security.extract_safe_zip(traversal_zip)

    nested_traversal_zip = _build_zip_bytes([("src/../../evil.py", b"x=1", None)])
    with pytest.raises(security.SecurityError, match="traversal"):
        security.extract_safe_zip(nested_traversal_zip)

    abs_zip = _build_zip_bytes([("/etc/passwd.py", b"x=1", None)])
    with pytest.raises(security.SecurityError, match="Absolute path"):
        security.extract_safe_zip(abs_zip)

    win_abs_zip = _build_zip_bytes([("C:\\evil.py", b"x=1", None)])
    with pytest.raises(security.SecurityError, match="Absolute path"):
        security.extract_safe_zip(win_abs_zip)


def test_extract_safe_zip_blocks_symlinks() -> None:
    symlink_zip = _build_zip_bytes(
        [("link.py", b"/etc/passwd", stat.S_IFLNK | 0o777)]
    )
    with pytest.raises(security.SecurityError, match="Symlink"):
        security.extract_safe_zip(symlink_zip)


def test_extract_safe_zip_blocks_zip_bomb_and_limits() -> None:
    # Highly compressible repeated payload (> 65KB and ratio > 50)
    bomb_data = b"A" * 200_000
    bomb_zip = _build_zip_bytes([("bomb.py", bomb_data, None)])
    with pytest.raises(security.SecurityError, match="compression ratio"):
        security.extract_safe_zip(bomb_zip)

    # Exceed max_files limit
    many_files = [(f"mod_{i}.py", f"x = {i}\n".encode("utf-8"), None) for i in range(6)]
    many_zip = _build_zip_bytes(many_files)
    with pytest.raises(security.SecurityError, match="maximum source file limit"):
        security.extract_safe_zip(many_zip, max_files=5)

    # Exceed max_total_bytes limit
    two_files = _build_zip_bytes(
        [("a.py", b"a" * 300, None), ("b.py", b"b" * 300, None)]
    )
    with pytest.raises(security.SecurityError, match="byte limit"):
        security.extract_safe_zip(two_files, max_total_bytes=400)

    # Corrupt zip bytes
    with pytest.raises(security.SecurityError, match="Invalid"):
        security.extract_safe_zip(b"not-a-zip-archive")


def test_extract_safe_zip_filters_ignored_dirs_and_keeps_supported_sources() -> None:
    valid_zip = _build_zip_bytes(
        [
            ("app/main.py", b"from fastapi import FastAPI\napp = FastAPI()\n", None),
            ("prisma/schema.prisma", b"model User { id Int @id }\n", None),
            ("node_modules/pkg/index.js", b"export const x = 1;\n", None),
            (".git/config.py", b"ignored = True\n", None),
            ("README.txt", b"ignored text\n", None),
        ]
    )
    files = security.extract_safe_zip(valid_zip)
    paths = [f.path for f in files]
    assert paths == ["app/main.py", "prisma/schema.prisma"]
    assert files[0].language == "python"
    assert files[1].language == "sql"


def test_redact_secrets_masks_tokens_keys_jwt_and_db_urls() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890"
    raw = (
        "Authorization: Bearer tok_super_secret_value_12345\n"
        "OPENAI=sk-proj-fake1234567890abcdef\n"
        "GEMINI=AIzaSyFakeKeyValue1234567890abcdef\n"
        "GH=ghp_1234567890abcdefghij1234567890\n"
        "AWS=AKIAIOSFODNN7EXAMPLE\n"
        f"JWT={fake_jwt}\n"
        "DATABASE_URL=postgresql://admin:Sup3rPass!@db.internal:5432/prod\n"
        'api_key = "my_secret_value_999"\n'
        "password: my_db_password_123"
    )
    redacted = security.redact_secrets(raw)
    for leaked in (
        "tok_super_secret_value_12345",
        "sk-proj-fake1234567890abcdef",
        "AIzaSyFakeKeyValue1234567890abcdef",
        "ghp_1234567890abcdefghij1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        fake_jwt,
        "Sup3rPass!",
        "my_secret_value_999",
        "my_db_password_123",
    ):
        assert leaked not in redacted
    assert redacted.count(security.REDACTED_PLACEHOLDER) >= 8


def test_escape_html_and_safe_links() -> None:
    escaped = security.escape_html('<script>alert("xss")</script> & \'test\'')
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
    assert "&quot;xss&quot;" in escaped
    assert "&#x27;test&#x27;" in escaped
    assert security.escape_html(None) == ""

    assert security.is_safe_link("https://example.com/docs") is True
    assert security.is_safe_link("http://example.com") is True
    assert security.is_safe_link("javascript:alert(1)") is False
    assert security.is_safe_link("data:text/html,<h1>x</h1>") is False
    assert security.sanitize_safe_url("javascript:void(0)") == ""
    assert security.sanitize_safe_url(" https://example.com ") == "https://example.com"
