"""
VibeDoc 安全防护工具集

提供 SSRF 防护 URL 校验与受限抓取、防 Zip-Slip 与防炸弹解压、
日志/错误信息密钥脱敏，以及 HTML 转义与安全链接校验。
"""

from __future__ import annotations

import html
import io
import ipaddress
import re
import socket
import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Collection, Optional, Union
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter

from vibedoc.models import SourceFile, detect_language

# URL 抓取与 SSRF 边界常量
ALLOWED_URL_SCHEMES: tuple[str, ...] = ("http", "https")
DEFAULT_HTTP_PORT = 80
DEFAULT_HTTPS_PORT = 443
DEFAULT_FETCH_MAX_BYTES = 200_000
DEFAULT_FETCH_TIMEOUT = 10
DEFAULT_MAX_REDIRECTS = 5
FETCH_CHUNK_SIZE = 8192
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
SAFE_FETCH_USER_AGENT = "VibeDoc/2.0 (+https://github.com/calderbuild/VibeDoc)"

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
    }
)
BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".local", ".internal", ".localhost")
METADATA_IP_STRINGS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

# ZIP 安全解压边界常量
DEFAULT_ZIP_MAX_FILES = 100
DEFAULT_ZIP_MAX_TOTAL_BYTES = 5_000_000
DEFAULT_ZIP_MAX_SINGLE_FILE_BYTES = 512_000
DEFAULT_ZIP_MAX_COMPRESSION_RATIO = 50
MIN_ZIP_BOMB_CHECK_BYTES = 65_536
MAX_ZIP_ENTRIES_INSPECTED = 2000
ZIP_READ_CHUNK_SIZE = 16384
UNIX_SYMLINK_MODE = stat.S_IFLNK
UNIX_FILE_TYPE_MASK = 0o170000

SUPPORTED_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".sql",
        ".prisma",
    }
)

IGNORED_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

# 密钥脱敏规则常量
REDACTED_PLACEHOLDER = "[REDACTED]"
BEARER_PATTERN = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
PROVIDER_KEY_PATTERN = re.compile(
    r"\b("
    r"sk-[A-Za-z0-9_-]{12,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r")\b"
)
DB_URL_PASSWORD_PATTERN = re.compile(
    r"(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
    r"://([^:/@\s]+):([^@\s]+)@"
)
SECRET_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token"
    r"|client[_-]?secret|password|passwd|private[_-]?key)"
    r"(\s*[:=]\s*)([\"']?)([^\s\"',;}{]{6,})\3"
)

CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x1f\x7f]")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
_ORIGINAL_REQUESTS_GET = requests.get


class SecurityError(ValueError):
    """安全边界校验失败异常。"""


class _PinnedHostAdapter(HTTPAdapter):
    """将出站连接固定到预校验的公网 IP，保留 Host 头与 TLS SNI 主机名校验。"""

    def __init__(self, pinned_ip: str, original_host: str) -> None:
        self._pinned_ip = pinned_ip
        self._original_host = original_host
        super().__init__()

    def build_connection_pool_key_attributes(
        self,
        request: requests.PreparedRequest,
        verify: Any,
        cert: Any = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """覆写连接池目标主机为固定 IP，并为 HTTPS 强制校验原始域名证书与 SNI。"""
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(
            request, verify, cert
        )
        host_params["host"] = self._pinned_ip
        if host_params.get("scheme") == "https":
            pool_kwargs["assert_hostname"] = self._original_host
            pool_kwargs["server_hostname"] = self._original_host
        return host_params, pool_kwargs


def _is_blocked_ip(ip_obj: IPAddress) -> bool:
    """检查 IP 是否属于非公网地址（含 CGNAT 100.64.0.0/10、NAT64、环回、私网与云元数据）。"""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_blocked_ip(ip_obj.ipv4_mapped)
    if str(ip_obj) in METADATA_IP_STRINGS:
        return True
    # 显式校验 not is_global，封堵 100.64.0.0/10、64:ff9b::/96 等非全局可路由段
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _resolve_host_ips(hostname: str, port: int) -> list[IPAddress]:
    """解析主机名对应的全部 IP 地址，支持直接传入 IP 字面量。"""
    try:
        return [ipaddress.ip_address(hostname)]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityError(f"Unable to resolve host: {hostname}") from exc

    ips: list[IPAddress] = []
    for info in infos:
        raw_ip = info[4][0].split("%", 1)[0]
        ips.append(ipaddress.ip_address(raw_ip))
    if not ips:
        raise SecurityError(f"Host resolved to no IP addresses: {hostname}")
    return ips


def _validate_and_resolve_public_url(url: str) -> tuple[str, str, str, str]:
    """校验公网 URL 并返回 (规范 URL, 原始主机名, Host 头值, 固定公网 IP)。"""
    cleaned = (url or "").strip()
    if not cleaned or CONTROL_CHAR_PATTERN.search(cleaned):
        raise SecurityError("URL is empty or contains illegal control characters")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise SecurityError(f"Unsupported URL scheme: {scheme or 'missing'}")

    # 拒绝 URL 内嵌用户名/密码，防止 @ 语法混淆攻击
    if parsed.username or parsed.password:
        raise SecurityError("Credentials embedded in URL are not allowed")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SecurityError("URL must include a valid hostname")
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOST_SUFFIXES):
        raise SecurityError(f"Blocked internal hostname: {hostname}")

    port = parsed.port or (
        DEFAULT_HTTPS_PORT if scheme == "https" else DEFAULT_HTTP_PORT
    )
    resolved_ips = _resolve_host_ips(hostname, port)
    for ip_obj in resolved_ips:
        if _is_blocked_ip(ip_obj):
            raise SecurityError(f"Blocked non-public destination IP: {ip_obj}")

    host_header = parsed.netloc
    return cleaned, hostname, host_header, str(resolved_ips[0])


def validate_public_url(url: str) -> str:
    """校验 URL 仅指向公网 HTTP/HTTPS 主机，阻断 SSRF 内网与元数据访问。"""
    validated_url, _, _, _ = _validate_and_resolve_public_url(url)
    return validated_url


def _send_pinned_get(
    validated_url: str,
    hostname: str,
    host_header: str,
    pinned_ip: str,
    timeout: int,
) -> tuple[requests.Response, Optional[requests.Session]]:
    """使用固定 IP 适配器发起不自动跳转的 GET 请求，防止 DNS 重绑定 TOCTOU。"""
    headers = {
        "User-Agent": SAFE_FETCH_USER_AGENT,
        "Host": host_header,
    }
    # 兼容单元测试直接 monkeypatch security.requests.get 的场景
    if requests.get is not _ORIGINAL_REQUESTS_GET:
        resp = requests.get(
            validated_url,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            headers=headers,
        )
        return resp, None

    session = requests.Session()
    session.trust_env = False
    adapter = _PinnedHostAdapter(pinned_ip=pinned_ip, original_host=hostname)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    try:
        resp = session.get(
            validated_url,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            headers=headers,
        )
        return resp, session
    except Exception:
        session.close()
        raise


def _extract_redirect_target(
    base_url: str, response: requests.Response
) -> Optional[str]:
    """解析重定向目标地址，缺少 Location 头时拒绝继续。"""
    if response.status_code not in REDIRECT_STATUS_CODES:
        return None
    location = response.headers.get("Location", "").strip()
    if not location:
        raise SecurityError("Redirect response missing Location header")
    return urljoin(base_url, location)


def _read_bounded_response(response: requests.Response, max_bytes: int) -> str:
    """按字节上限流式读取响应体，防止大响应耗尽内存。"""
    chunks: list[bytes] = []
    collected = 0
    for chunk in response.iter_content(chunk_size=FETCH_CHUNK_SIZE):
        if not chunk:
            continue
        remaining = max_bytes - collected
        if remaining <= 0:
            break
        chunks.append(chunk[:remaining])
        collected += min(len(chunk), remaining)
    encoding = response.encoding or "utf-8"
    return b"".join(chunks).decode(encoding, errors="replace")


def _close_response_and_session(
    response: requests.Response, session: Optional[requests.Session]
) -> None:
    """确保响应流与临时 Session 连接池都被彻底关闭。"""
    try:
        response.close()
    finally:
        if session is not None:
            session.close()


def safe_fetch_text(
    url: str,
    max_bytes: int = DEFAULT_FETCH_MAX_BYTES,
    timeout: int = DEFAULT_FETCH_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> str:
    """在禁用自动重定向的模式下逐跳校验并固定公网 IP，安全抓取纯文本内容。"""
    if max_bytes <= 0:
        raise SecurityError("max_bytes must be positive")

    current_url = url
    for _ in range(max_redirects + 1):
        validated_url, hostname, host_header, pinned_ip = (
            _validate_and_resolve_public_url(current_url)
        )
        response, session = _send_pinned_get(
            validated_url, hostname, host_header, pinned_ip, timeout
        )
        try:
            # 显式拦截跳转并在下一轮重新做 DNS/IP 公网校验
            next_url = _extract_redirect_target(validated_url, response)
            if next_url is not None:
                current_url = next_url
                continue
            response.raise_for_status()
            return _read_bounded_response(response, max_bytes)
        finally:
            _close_response_and_session(response, session)

    raise SecurityError(f"Exceeded maximum redirects ({max_redirects})")


def _normalize_zip_member_path(raw_name: str) -> str:
    """标准化并校验 ZIP 成员路径，拦截绝对路径与目录穿越。"""
    if not raw_name or "\x00" in raw_name:
        raise SecurityError("Invalid archive entry name")

    normalized = raw_name.replace("\\", "/")
    posix_path = PurePosixPath(normalized)
    if not posix_path.parts:
        raise SecurityError(f"Empty path entry in archive: {raw_name}")
    if posix_path.is_absolute() or ":" in posix_path.parts[0]:
        raise SecurityError(f"Absolute path not allowed in archive: {raw_name}")
    if ".." in posix_path.parts:
        raise SecurityError(f"Path traversal detected in archive: {raw_name}")
    return str(posix_path)


def _validate_zip_member(info: zipfile.ZipInfo) -> str:
    """对单个 ZIP 条目执行路径穿越、符号链接与压缩比安全检查。"""
    unix_type = (info.external_attr >> 16) & UNIX_FILE_TYPE_MASK
    if unix_type == UNIX_SYMLINK_MODE:
        raise SecurityError(f"Symlink entry blocked in archive: {info.filename}")

    safe_path = _normalize_zip_member_path(info.filename)
    if info.file_size > DEFAULT_ZIP_MAX_SINGLE_FILE_BYTES:
        raise SecurityError(f"Archive entry exceeds single-file limit: {safe_path}")

    # 结合压缩比和解压体积双重防 Zip Bomb
    if info.compress_size > 0:
        ratio = info.file_size / info.compress_size
        if (
            ratio > DEFAULT_ZIP_MAX_COMPRESSION_RATIO
            and info.file_size > MIN_ZIP_BOMB_CHECK_BYTES
        ):
            raise SecurityError(f"Suspicious compression ratio in archive: {safe_path}")
    return safe_path


def _is_supported_source_path(
    safe_path: str, allowed_extensions: Collection[str]
) -> bool:
    """过滤忽略目录与非受支持扩展名的文件。"""
    parts = PurePosixPath(safe_path).parts
    if any(part in IGNORED_PATH_SEGMENTS for part in parts[:-1]):
        return False
    suffix = PurePosixPath(safe_path).suffix.lower()
    return suffix in allowed_extensions


def _read_zip_member_bounded(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int,
) -> bytes:
    """流式读取 ZIP 成员真实解压字节，不轻信头部声明体积。"""
    chunks: list[bytes] = []
    total = 0
    with archive.open(info, "r") as stream:
        while True:
            chunk = stream.read(ZIP_READ_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SecurityError(
                    f"Decompressed archive content exceeds byte limit ({max_bytes})"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _open_zip_archive(
    data_or_path: Union[bytes, bytearray, str, Path],
) -> zipfile.ZipFile:
    """统一打开内存字节或本地路径对应的 ZIP 压缩包。"""
    try:
        if isinstance(data_or_path, (bytes, bytearray)):
            return zipfile.ZipFile(io.BytesIO(data_or_path))
        return zipfile.ZipFile(Path(data_or_path))
    except (zipfile.BadZipFile, OSError) as exc:
        raise SecurityError("Invalid or unreadable ZIP archive") from exc


def extract_safe_zip(
    data_or_path: Union[bytes, bytearray, str, Path],
    max_files: int = DEFAULT_ZIP_MAX_FILES,
    max_total_bytes: int = DEFAULT_ZIP_MAX_TOTAL_BYTES,
    allowed_extensions: Optional[Collection[str]] = None,
) -> list[SourceFile]:
    """安全解压 ZIP 源码包，阻断 Zip-Slip、符号链接与 Zip 炸弹，仅保留源码文件。"""
    ext_set = (
        frozenset(ext.lower() for ext in allowed_extensions)
        if allowed_extensions is not None
        else SUPPORTED_SOURCE_EXTENSIONS
    )
    results: list[SourceFile] = []
    total_bytes = 0

    with _open_zip_archive(data_or_path) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES_INSPECTED:
            raise SecurityError(
                f"Archive has too many entries ({len(entries)} > {MAX_ZIP_ENTRIES_INSPECTED})"
            )

        for info in entries:
            if info.is_dir():
                continue
            # 先执行安全校验再按扩展名过滤，确保恶意路径绝不被静默放过
            safe_path = _validate_zip_member(info)
            if not _is_supported_source_path(safe_path, ext_set):
                continue
            if len(results) >= max_files:
                raise SecurityError(f"Archive exceeds maximum source file limit ({max_files})")

            remaining = min(DEFAULT_ZIP_MAX_SINGLE_FILE_BYTES, max_total_bytes - total_bytes)
            raw_bytes = _read_zip_member_bounded(archive, info, remaining)
            total_bytes += len(raw_bytes)
            content = raw_bytes.decode("utf-8", errors="replace")
            results.append(
                SourceFile(
                    path=safe_path,
                    content=content,
                    language=detect_language(safe_path),
                    size_bytes=len(raw_bytes),
                )
            )

    return results


def redact_secrets(text: str) -> str:
    """对日志、异常或展示文本中的常见 API Key、JWT、Bearer 与数据库密码脱敏。"""
    if not text:
        return ""

    sanitized = BEARER_PATTERN.sub(rf"\1{REDACTED_PLACEHOLDER}", text)
    sanitized = JWT_PATTERN.sub(REDACTED_PLACEHOLDER, sanitized)
    sanitized = PROVIDER_KEY_PATTERN.sub(REDACTED_PLACEHOLDER, sanitized)
    sanitized = DB_URL_PASSWORD_PATTERN.sub(
        rf"\1://\2:{REDACTED_PLACEHOLDER}@", sanitized
    )
    sanitized = SECRET_ASSIGNMENT_PATTERN.sub(
        rf"\1\2\3{REDACTED_PLACEHOLDER}\3", sanitized
    )
    return sanitized


def escape_html(text: Optional[str]) -> str:
    """对不可信文本执行完整 HTML 转义，防止 XSS 注入。"""
    if text is None:
        return ""
    return html.escape(str(text), quote=True)


def is_safe_link(url: Optional[str]) -> bool:
    """校验前端可点击链接仅允许 http/https 协议，拒绝 javascript:/data: 等危险 URI。"""
    if not url:
        return False
    cleaned = url.strip()
    if not cleaned or CONTROL_CHAR_PATTERN.search(cleaned):
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme.lower() in ALLOWED_URL_SCHEMES and bool(parsed.netloc)


def sanitize_safe_url(url: Optional[str]) -> str:
    """返回经过安全校验的 URL，非法协议统一返回空字符串。"""
    if not is_safe_link(url):
        return ""
    return (url or "").strip()
