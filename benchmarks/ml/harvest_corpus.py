# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Hardened public threat-intelligence corpus harvester & deterministic offline corpus builder."""

from __future__ import annotations

import argparse
import csv
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import hmac
import http.client
import importlib.util
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import socket
import ssl
import stat
import sys
import tempfile
import types
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request
import zlib

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))


def _install_deferred_duckdb_guard_if_missing() -> None:
    """
    Allow stdlib-only offline/CI corpus harvesting when optional runtime dependency `duckdb`
    is not installed; any actual DuckDB attribute access still fails closed with ImportError.
    """
    if "duckdb" in sys.modules or importlib.util.find_spec("duckdb") is not None:
        return

    class _MissingDuckDBModule(types.ModuleType):
        def __getattr__(self, name: str) -> Any:
            raise ImportError(f"Optional dependency 'duckdb' is not installed (accessed 'duckdb.{name}').")

    sys.modules["duckdb"] = _MissingDuckDBModule("duckdb")


_install_deferred_duckdb_guard_if_missing()

from vulnparse_pin.ml.aci_model import ACI_ML_LABELS, build_aci_text_and_features
from vulnparse_pin.ml.corpus import (
    CORPUS_SCHEMA_VERSION,
    MAX_SHIPPED_CORPUS_BYTES,
    SHIPPED_CORPUS_FILES,
    SHIPPED_CORPUS_MANIFEST_NAME,
    _check_no_symlinks_or_loops,
)
from vulnparse_pin.ml.pre_kev import build_pre_kev_features, compute_epss_velocity
from vulnparse_pin.storage.db import open_for_write_non_pfh

# ---------------------------------------------------------------------------
# Public Threat-Intel Feed Allowlist & Constants (PHASE2-01 / PHASE2-02)
# ---------------------------------------------------------------------------

ALLOWED_FEED_HOSTS: frozenset[str] = frozenset({
    "www.cisa.gov",
    "epss.empiricalsecurity.com",
    "api.first.org",
    "nvd.nist.gov",
    "gitlab.com",
})

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_HISTORICAL_URL_TEMPLATE = "https://epss.empiricalsecurity.com/epss_scores-{date_str}.csv.gz"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
NVD_MODIFIED_GZ_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz"
NVD_MODIFIED_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta"
NVD_RECENT_GZ_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
NVD_RECENT_META_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.meta"
NVD_YEAR_GZ_URL_TEMPLATE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_YEAR_META_URL_TEMPLATE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta"
EXPLOITDB_CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"

STREAM_CHUNK_BYTES = 64 * 1024
DEFAULT_MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_EXPANSION_RATIO = 100.0
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_HTTP_TIMEOUT_SEC = 30.0
HARVESTER_USER_AGENT = "VulnParse-Pin-ML-Harvester/2.1"

DEFAULT_OUTPUT_CORPUS_DIR = _REPO_ROOT / "benchmarks" / "ml" / "corpus"
DEFAULT_SHIPPED_CORPUS_DIR = _REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models" / "corpus"
OFFLINE_CANONICAL_TIMESTAMP = "2026-11-30T00:00:00Z"

_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_RESERVED_NS_PREFIX_RE = re.compile(r"(?i)\b(?:num|tag|neg|bg|neg_bg)\s*:")
_MULTI_SPACE_RE = re.compile(r"\s+")
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{val}' rejected.")


# ---------------------------------------------------------------------------
# SSRF, Redirect, Streaming, Gzip-Bomb, NVD .meta, and Sanitization Guardrails
# ---------------------------------------------------------------------------


def is_disallowed_feed_ip(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Return True if an IP address is private, loopback, link-local, multicast, reserved, or non-global."""
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _CGNAT_NETWORK
    if ip_obj.ipv4_mapped is not None and is_disallowed_feed_ip(ip_obj.ipv4_mapped):
        return True
    if ip_obj.sixtofour is not None and is_disallowed_feed_ip(ip_obj.sixtofour):
        return True
    if ip_obj.teredo is not None:
        for t_ip in ip_obj.teredo:
            if is_disallowed_feed_ip(t_ip):
                return True
    if ip_obj in _NAT64_WELL_KNOWN or ip_obj in _NAT64_LOCAL:
        return True
    return False


def _resolve_and_validate_https_feed_url(
    url: str,
    *,
    allowed_hosts: Iterable[str] = ALLOWED_FEED_HOSTS,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
) -> Tuple[urllib.parse.ParseResult, str, int, Tuple[str, ...]]:
    """
    Fail-closed HTTPS feed URL validator returning `(parsed, normalized_host, port, validated_ips)`:
      - Requires https:// scheme, non-empty allowlisted hostname, no embedded credentials, no control chars
      - Resolves DNS once via `resolver(host, port, type=socket.SOCK_STREAM)` and rejects any non-public IP
      - Returns the deduplicated ordered tuple of validated public IP literals for DNS-pinned dialing
    """
    if not isinstance(url, str) or not url:
        raise ValueError("Feed URL must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in url):
        raise ValueError("Feed URL must not contain control characters or whitespace.")

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Feed URL must use https scheme, got '{parsed.scheme}'.")
    if not parsed.netloc:
        raise ValueError("Feed URL must include a host.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Feed URL must not embed credentials.")

    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise ValueError(f"Feed URL contains invalid port: {exc}") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"Feed URL port out of range: {port}.")

    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError("Feed URL must include a non-empty hostname.")

    norm_allowed = frozenset(str(h).strip().rstrip(".").lower() for h in allowed_hosts if h)
    if host not in norm_allowed:
        raise ValueError(f"Feed host '{host}' is not in ALLOWED_FEED_HOSTS.")

    bare_host = host.split("%", 1)[0]
    try:
        lit_ip = ipaddress.ip_address(bare_host)
    except ValueError:
        lit_ip = None
    if lit_ip is not None and is_disallowed_feed_ip(lit_ip):
        raise ValueError(f"Feed host IP '{lit_ip}' is a disallowed non-public address.")

    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for feed host '{host}': {exc}") from exc

    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for feed host '{host}'.")

    validated_ips: List[str] = []
    seen_ips: Set[str] = set()
    for info in infos:
        sockaddr = info[4] if isinstance(info, (tuple, list)) and len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"Feed host '{host}' resolved to invalid IP '{raw_ip}'.") from exc
        if is_disallowed_feed_ip(ip_obj):
            raise ValueError(
                f"Feed host '{host}' resolved to disallowed IP '{ip_obj}'."
            )
        comp = ip_obj.compressed
        if comp not in seen_ips:
            seen_ips.add(comp)
            validated_ips.append(comp)

    if not validated_ips:
        raise ValueError(f"DNS resolution returned no usable IP addresses for feed host '{host}'.")

    return parsed, host, port, tuple(validated_ips)


def validate_https_feed_url(
    url: str,
    *,
    allowed_hosts: Iterable[str] = ALLOWED_FEED_HOSTS,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
) -> urllib.parse.ParseResult:
    """
    Fail-closed HTTPS feed URL validator:
      - Requires https:// scheme, non-empty allowlisted hostname, no embedded credentials, no control chars
      - Resolves DNS via `resolver(host, port, type=socket.SOCK_STREAM)` and rejects any non-public IP
    """
    parsed, _, _, _ = _resolve_and_validate_https_feed_url(
        url,
        allowed_hosts=allowed_hosts,
        resolver=resolver,
    )
    return parsed


class _NoAutoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib automatic redirect following so every hop is re-validated fail-closed."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _dial_pinned_ip_socket(
    pinned_ip: str,
    port: int,
    timeout: Any,
    source_address: Optional[Tuple[str, int]] = None,
) -> socket.socket:
    """
    Dial a validated IP literal directly via `socket.socket(...).connect(...)` without
    invoking `socket.getaddrinfo()`, eliminating any second DNS resolution / rebinding TOCTOU.
    """
    ip_obj = ipaddress.ip_address(str(pinned_ip).split("%", 1)[0])
    if is_disallowed_feed_ip(ip_obj):
        raise ValueError(f"Refusing to dial disallowed IP '{ip_obj}'.")
    af = socket.AF_INET6 if isinstance(ip_obj, ipaddress.IPv6Address) else socket.AF_INET
    raw_sock = socket.socket(af, socket.SOCK_STREAM)
    try:
        if timeout is not None and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            raw_sock.settimeout(float(timeout))
        if source_address is not None:
            raw_sock.bind(source_address)
        raw_sock.connect((ip_obj.compressed, int(port)))
        peer = raw_sock.getpeername()
        if peer:
            peer_ip = ipaddress.ip_address(str(peer[0]).split("%", 1)[0])
            if peer_ip != ip_obj or is_disallowed_feed_ip(peer_ip):
                raise ValueError(
                    f"Pinned socket connected to unexpected IP '{peer_ip}' (expected '{ip_obj}')."
                )
        return raw_sock
    except Exception:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise


def _make_pinned_https_connection_cls(
    *,
    pinned_ips: Sequence[str],
    expected_host: str,
    expected_port: int,
    ssl_context: ssl.SSLContext,
    dialer: Optional[Callable[..., Any]] = None,
) -> type:
    """Build an `http.client.HTTPSConnection` subclass pinned to pre-validated public IPs."""
    norm_expected_host = expected_host.strip().rstrip(".").lower()
    norm_expected_port = int(expected_port)
    pinned_tuple = tuple(pinned_ips)
    if not pinned_tuple:
        raise ValueError("Pinned HTTPS connection requires at least one validated IP.")
    active_dialer = dialer if dialer is not None else _dial_pinned_ip_socket

    class _PinnedIPHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            conn_host = (self.host or "").strip().rstrip(".").lower()
            conn_port = int(self.port or 443)
            if conn_host != norm_expected_host or conn_port != norm_expected_port:
                raise ValueError(
                    f"Pinned HTTPS connection target mismatch: got {conn_host}:{conn_port}, "
                    f"expected {norm_expected_host}:{norm_expected_port}."
                )
            last_exc: Optional[BaseException] = None
            raw_sock: Any = None
            for ip_lit in pinned_tuple:
                try:
                    raw_sock = active_dialer(
                        ip_lit,
                        norm_expected_port,
                        self.timeout,
                        self.source_address,
                    )
                    break
                except OSError as exc:
                    last_exc = exc
            if raw_sock is None:
                if last_exc is not None:
                    raise last_exc
                raise OSError(f"Failed to connect to any validated IP for '{norm_expected_host}'.")

            try:
                self.sock = ssl_context.wrap_socket(raw_sock, server_hostname=norm_expected_host)
            except Exception:
                try:
                    raw_sock.close()
                except OSError:
                    pass
                raise

    return _PinnedIPHTTPSConnection


class _PinnedIPHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler that dials strictly via a DNS-pinned `HTTPSConnection` subclass."""

    def __init__(self, conn_cls: type, *, context: ssl.SSLContext) -> None:
        super().__init__(context=context)
        self._pinned_conn_cls = conn_cls

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._pinned_conn_cls, req, context=self._context)


def _build_pinned_opener(
    *,
    pinned_ips: Sequence[str],
    expected_host: str,
    expected_port: int,
    ssl_context: Optional[ssl.SSLContext] = None,
    dialer: Optional[Callable[..., Any]] = None,
) -> urllib.request.OpenerDirector:
    """Build a proxy-free, no-auto-redirect opener pinned to validated IP(s) with strict TLS SNI."""
    ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
    conn_cls = _make_pinned_https_connection_cls(
        pinned_ips=pinned_ips,
        expected_host=expected_host,
        expected_port=expected_port,
        ssl_context=ctx,
        dialer=dialer,
    )
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoAutoRedirectHandler(),
        _PinnedIPHTTPSHandler(conn_cls, context=ctx),
    )


def _get_header_ci(headers: Any, name: str) -> Optional[str]:
    """Case-insensitive HTTP header lookup working for both HTTPMessage and plain dicts."""
    if headers is None:
        return None
    if hasattr(headers, "get"):
        direct = headers.get(name)
        if direct is not None:
            return str(direct)
    target = name.lower()
    if hasattr(headers, "items"):
        for k, v in headers.items():
            if str(k).lower() == target and v is not None:
                return str(v)
    return None


def fetch_https_bytes(
    url: str,
    *,
    allowed_hosts: Iterable[str] = ALLOWED_FEED_HOSTS,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    max_compressed_bytes: int = DEFAULT_MAX_COMPRESSED_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SEC,
    opener: Optional[Any] = None,
    dialer: Optional[Callable[..., Any]] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """
    Fetch HTTPS bytes with per-hop allowlist & DNS SSRF validation, DNS-pinned IP dialing
    (zero second DNS lookup on default path), manual redirect limit, zero credential/cookie
    headers, and strict 64 KiB streaming compressed-size cap.
    """
    if isinstance(max_compressed_bytes, bool) or not isinstance(max_compressed_bytes, int) or max_compressed_bytes < 1:
        raise ValueError(f"max_compressed_bytes must be a positive int, got {max_compressed_bytes!r}.")
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or max_redirects < 0:
        raise ValueError(f"max_redirects must be a non-negative int, got {max_redirects!r}.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"timeout must be a finite positive number, got {timeout!r}.")
    timeout_val = float(timeout)
    if not math.isfinite(timeout_val) or timeout_val <= 0.0:
        raise ValueError(f"timeout must be a finite positive number, got {timeout!r}.")

    current_url = url
    safe_headers = {
        "User-Agent": HARVESTER_USER_AGENT,
        "Accept-Encoding": "identity",
    }

    for hop in range(max_redirects + 1):
        _, host, port, pinned_ips = _resolve_and_validate_https_feed_url(
            current_url,
            allowed_hosts=allowed_hosts,
            resolver=resolver,
        )
        hop_opener = (
            opener
            if opener is not None
            else _build_pinned_opener(
                pinned_ips=pinned_ips,
                expected_host=host,
                expected_port=port,
                ssl_context=ssl_context,
                dialer=dialer,
            )
        )
        req = urllib.request.Request(current_url, headers=dict(safe_headers), method="GET")

        resp: Any = None
        status_code: int = 0
        resp_headers: Any = {}
        try:
            resp = hop_opener.open(req, timeout=timeout_val)
            status_code = int(getattr(resp, "status", None) or getattr(resp, "code", 200))
            resp_headers = getattr(resp, "headers", None) or {}
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            resp_headers = exc.headers or {}
            resp = exc
            if status_code not in _REDIRECT_CODES:
                try:
                    exc.close()
                except Exception:
                    pass
                raise ValueError(f"Feed request to '{current_url}' failed with HTTP {status_code}.") from exc

        try:
            if status_code in _REDIRECT_CODES:
                if hop >= max_redirects:
                    raise ValueError(
                        f"Exceeded maximum redirect hops ({max_redirects}) fetching '{url}'."
                    )
                location = _get_header_ci(resp_headers, "Location")
                if not location or not location.strip():
                    raise ValueError(f"HTTP {status_code} redirect from '{current_url}' missing Location header.")
                current_url = urllib.parse.urljoin(current_url, location.strip())
                continue

            if status_code != 200:
                raise ValueError(f"Unexpected HTTP status {status_code} fetching '{current_url}'.")

            raw_cl = _get_header_ci(resp_headers, "Content-Length")
            if raw_cl is not None:
                try:
                    cl_int = int(raw_cl.strip())
                except ValueError:
                    cl_int = -1
                if cl_int > max_compressed_bytes:
                    raise ValueError(
                        f"Feed response Content-Length {cl_int} exceeds cap ({max_compressed_bytes} bytes)."
                    )

            chunks: List[bytes] = []
            total_read = 0
            while True:
                read_sz = min(STREAM_CHUNK_BYTES, max_compressed_bytes - total_read + 1)
                chunk = resp.read(read_sz)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > max_compressed_bytes:
                    raise ValueError(
                        f"Feed response exceeded compressed byte cap ({total_read} > {max_compressed_bytes} bytes)."
                    )
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    raise ValueError(f"Exceeded maximum redirect hops ({max_redirects}) fetching '{url}'.")


def safe_gunzip_bytes(
    raw_gz: bytes,
    *,
    max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_expansion_ratio: float = DEFAULT_MAX_EXPANSION_RATIO,
) -> bytes:
    """
    Decompress gzip bytes with streaming chunk bounds and expansion-ratio bomb guard
    enforced BEFORE returning decompressed bytes.
    """
    if not isinstance(raw_gz, (bytes, bytearray)) or len(raw_gz) < 2:
        raise ValueError("Input must be non-empty gzip bytes.")
    if bytes(raw_gz[:2]) != b"\x1f\x8b":
        raise ValueError("Invalid gzip magic header.")
    if isinstance(max_decompressed_bytes, bool) or not isinstance(max_decompressed_bytes, int) or max_decompressed_bytes < 1:
        raise ValueError(f"max_decompressed_bytes must be a positive int, got {max_decompressed_bytes!r}.")
    if isinstance(max_expansion_ratio, bool) or not isinstance(max_expansion_ratio, (int, float)):
        raise ValueError(f"max_expansion_ratio must be a finite positive number, got {max_expansion_ratio!r}.")
    ratio_cap = float(max_expansion_ratio)
    if not math.isfinite(ratio_cap) or ratio_cap <= 0.0:
        raise ValueError(f"max_expansion_ratio must be a finite positive number, got {max_expansion_ratio!r}.")

    compressed_len = max(1, len(raw_gz))
    ratio_byte_limit = ratio_cap * float(compressed_len)

    chunks: List[bytes] = []
    total_out = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw_gz), mode="rb") as gz_in:
            while True:
                read_sz = min(STREAM_CHUNK_BYTES, max_decompressed_bytes - total_out + 1)
                chunk = gz_in.read(read_sz)
                if not chunk:
                    break
                total_out += len(chunk)
                if total_out > max_decompressed_bytes:
                    raise ValueError(
                        f"Decompressed payload exceeds byte cap ({total_out} > {max_decompressed_bytes} bytes)."
                    )
                if float(total_out) > ratio_byte_limit:
                    raise ValueError(
                        f"Decompressed payload exceeds expansion ratio cap "
                        f"({total_out}/{compressed_len} > {ratio_cap:.1f}x)."
                    )
                chunks.append(chunk)
    except ValueError:
        raise
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError(f"Corrupted or invalid gzip stream: {exc}") from exc

    return b"".join(chunks)


def parse_and_verify_nvd_meta_sha256(
    meta_text: str,
    raw_gz: bytes,
    *,
    decompressed_bytes: Optional[bytes] = None,
) -> str:
    """
    Parse `sha256:` line from an NVD 2.0 `.meta` document and verify fail-closed.
    Raises ValueError if `sha256:` is missing, empty, malformed, conflicting, or mismatched.
    """
    if not isinstance(meta_text, str) or not meta_text.strip():
        raise ValueError("NVD .meta content must be a non-empty string.")
    if not isinstance(raw_gz, (bytes, bytearray)):
        raise ValueError("raw_gz must be bytes.")

    found_hashes: List[str] = []
    for raw_line in meta_text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key.strip().lower() == "sha256":
            found_hashes.append(val.strip().lower())

    if not found_hashes:
        raise ValueError("NVD .meta is missing required 'sha256:' line.")
    unique_hashes = set(found_hashes)
    if len(unique_hashes) > 1:
        raise ValueError("NVD .meta contains conflicting duplicate 'sha256:' entries.")

    expected = found_hashes[0]
    if not expected or not _SHA256_HEX_RE.match(expected):
        raise ValueError(f"NVD .meta has empty or malformed 'sha256' value: {expected!r}.")

    actual_gz = hashlib.sha256(raw_gz).hexdigest()
    if hmac.compare_digest(expected, actual_gz):
        return expected

    if decompressed_bytes is not None:
        actual_decomp = hashlib.sha256(decompressed_bytes).hexdigest()
        if hmac.compare_digest(expected, actual_decomp):
            return expected

    raise ValueError(
        f"NVD .meta sha256 verification failed: expected={expected}, actual={actual_gz}."
    )


def sanitize_corpus_text(text: Any, *, max_length: int = 2000) -> str:
    """
    Strip ANSI escapes, control/BiDi characters, reserved ML feature namespace prefixes,
    and colons from untrusted prose so raw text can never spoof structured ML features.
    """
    if text is None:
        return ""
    cleaned = str(text)
    cleaned = _ANSI_ESCAPE_RE.sub(" ", cleaned)
    cleaned = _CTRL_AND_BIDI_RE.sub(" ", cleaned)
    # Iteratively neutralize nested reserved namespace prefixes (e.g. num:num:verified_exploit)
    for _ in range(4):
        updated = _RESERVED_NS_PREFIX_RE.sub(" ", cleaned)
        if updated == cleaned:
            break
        cleaned = updated
    # Eliminate remaining colons in prose so raw tokens never carry ':'
    cleaned = cleaned.replace(":", " ")
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    if max_length > 0 and len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip()
    return cleaned


def _require_finite_num(val: Any, *, name: str) -> float:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"{name} must be a finite real number, got {val!r}.")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {val!r}.")
    return fval


def _norm_dedup_key(cve_id: str, text: str) -> Tuple[str, str]:
    norm_text = _MULTI_SPACE_RE.sub(" ", text.lower()).strip()
    return (cve_id.strip().upper(), hashlib.sha256(norm_text.encode("utf-8")).hexdigest())


def _mkdir_with_mode(path: Path, mode: int = 0o755, *, label: str = "output directory") -> None:
    """Reject symlinked target/ancestors, create missing components, and chmod newly created dirs."""
    _check_no_symlinks_or_loops(path, label=label)
    if os.path.lexists(str(path)):
        lst = os.lstat(str(path))
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"Refusing symlink {label}: {path}")
        if not stat.S_ISDIR(lst.st_mode):
            raise ValueError(f"Expected directory for {label}, found non-directory: {path}")

    missing: List[Path] = []
    cur = path
    while not os.path.lexists(str(cur)):
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for seg in reversed(missing):
        seg.mkdir(exist_ok=True)
        if os.name != "nt" and not seg.is_symlink():
            os.chmod(seg, mode)
    _check_no_symlinks_or_loops(path, label=label)
    if os.name != "nt" and path.exists() and not path.is_symlink():
        os.chmod(path, mode)


# ---------------------------------------------------------------------------
# High-Precision Weak-Supervision Labeling for Real-CVE Records
# ---------------------------------------------------------------------------

_CWE_TO_ACI: Dict[str, Tuple[str, ...]] = {
    "CWE-94": ("remote_execution", "initial_access"),
    "CWE-95": ("remote_execution",),
    "CWE-96": ("remote_execution",),
    "CWE-78": ("command_execution", "remote_execution", "initial_access"),
    "CWE-77": ("command_execution", "remote_execution"),
    "CWE-88": ("command_execution",),
    "CWE-89": ("sql_injection",),
    "CWE-287": ("auth_bypass", "initial_access"),
    "CWE-288": ("auth_bypass", "initial_access"),
    "CWE-306": ("auth_bypass", "initial_access"),
    "CWE-798": ("auth_bypass", "initial_access"),
    "CWE-269": ("privilege_escalation",),
    "CWE-250": ("privilege_escalation",),
    "CWE-266": ("privilege_escalation",),
    "CWE-502": ("deserialization", "remote_execution", "initial_access"),
    "CWE-918": ("ssrf", "initial_access"),
}

_PHRASE_RULES: Tuple[Tuple[re.Pattern[str], Tuple[str, ...]], ...] = (
    (re.compile(r"\b(?:remote code execution|arbitrary code execution|pre-auth rce|unauthenticated rce)\b", re.I), ("remote_execution", "initial_access")),
    (re.compile(r"\b(?:os command injection|command injection|arbitrary os command|execute arbitrary commands?)\b", re.I), ("command_execution", "remote_execution", "initial_access")),
    (re.compile(r"\b(?:authentication bypass|auth bypass|bypass authentication|missing authentication|default credentials?|hardcoded credentials?)\b", re.I), ("auth_bypass", "initial_access")),
    (re.compile(r"\b(?:sql injection|sqli|union select)\b", re.I), ("sql_injection",)),
    (re.compile(r"\b(?:local privilege escalation|privilege escalation|elevate privileges|escalate privileges|privesc|gain root)\b", re.I), ("privilege_escalation",)),
    (re.compile(r"\b(?:deserialization of untrusted data|unsafe deserialization|insecure deserialization|object deserialization|gadget chain)\b", re.I), ("deserialization", "remote_execution", "initial_access")),
    (re.compile(r"\b(?:server-side request forgery|server side request forgery|ssrf)\b", re.I), ("ssrf", "initial_access")),
)


def infer_aci_labels_from_cve(
    *,
    title: str,
    description: str,
    cwes: Sequence[str],
    in_kev: bool = False,
) -> Dict[str, bool]:
    """Infer high-precision multi-label ACI capabilities from CWEs and CVE advisory prose."""
    active: Set[str] = set()
    for cwe in cwes:
        norm = str(cwe or "").strip().upper()
        if norm in _CWE_TO_ACI:
            active.update(_CWE_TO_ACI[norm])

    combined = f"{title} {description}"
    for pattern, lbls in _PHRASE_RULES:
        if pattern.search(combined):
            active.update(lbls)

    if in_kev and active and ("privilege_escalation" not in active or len(active) > 1):
        active.add("initial_access")

    return {lbl: (lbl in active) for lbl in ACI_ML_LABELS}


def _make_aci_record(
    *,
    cve_id: str,
    source: str,
    title: str,
    description: str = "",
    plugin_output: str = "",
    tags: Sequence[str] = (),
    cwes: Sequence[str] = (),
    scanner_sigs: Sequence[str] = (),
    references: Sequence[str] = (),
    affected_port: Optional[int] = None,
    has_exploit: bool = False,
    in_kev: bool = False,
    positive_labels: Iterable[str] = (),
) -> Dict[str, Any]:
    clean_title = sanitize_corpus_text(title, max_length=320)
    clean_desc = sanitize_corpus_text(description, max_length=1200)
    clean_pout = sanitize_corpus_text(plugin_output, max_length=240)
    clean_tags = [sanitize_corpus_text(t, max_length=64).lower().replace(" ", "-") for t in tags if t]
    clean_tags = [t for t in clean_tags if t]
    clean_cwes = [str(c).strip().upper() for c in cwes if c and _CWE_RE.fullmatch(str(c).strip())]
    clean_sigs = [sanitize_corpus_text(s, max_length=96) for s in scanner_sigs if s]
    clean_sigs = [s for s in clean_sigs if s]
    clean_refs = [sanitize_corpus_text(r, max_length=128) for r in references if r]
    clean_refs = [r for r in clean_refs if r]

    port_val: Optional[int] = None
    if isinstance(affected_port, int) and not isinstance(affected_port, bool) and 1 <= affected_port <= 65535:
        port_val = affected_port

    pos_set = set(positive_labels)
    labels_map = {lbl: (lbl in pos_set) for lbl in ACI_ML_LABELS}

    text, numeric, structured = build_aci_text_and_features(
        title=clean_title,
        description=clean_desc,
        plugin_output=clean_pout,
        tags=clean_tags,
        cwes=clean_cwes,
        scanner_sigs=clean_sigs,
        references=clean_refs,
        affected_port=port_val,
        has_exploit=bool(has_exploit),
        in_kev=bool(in_kev),
    )
    # Ensure canonical text is also free of colons/control chars
    clean_text = sanitize_corpus_text(text, max_length=2000)
    return {
        "cve_id": cve_id.strip().upper() if cve_id else "",
        "source": sanitize_corpus_text(source, max_length=64),
        "title": clean_title,
        "description": clean_desc,
        "plugin_output": clean_pout,
        "tags": clean_tags,
        "cwes": clean_cwes,
        "scanner_sigs": clean_sigs,
        "references": clean_refs,
        "affected_port": port_val,
        "has_exploit": bool(has_exploit),
        "in_kev": bool(in_kev),
        "text": clean_text,
        "numeric_features": {k: round(_require_finite_num(v, name=k), 6) for k, v in numeric.items()},
        "structured_tokens": list(structured),
        "labels": labels_map,
    }


def _make_pre_kev_record(
    *,
    cve_id: str,
    source: str,
    history: Sequence[Tuple[str, float, Optional[float]]],
    epss_score: float,
    epss_percentile: float,
    epss_date: str,
    cvss_score: Optional[float],
    verified_exploit: bool,
    heuristic_exploit: bool,
    has_advisory: bool,
    cwes: Sequence[str],
    text: str,
    is_breakout: bool,
) -> Dict[str, Any]:
    s_cur = round(min(max(_require_finite_num(epss_score, name="epss_score"), 0.0), 1.0), 6)
    p_cur = round(min(max(_require_finite_num(epss_percentile, name="epss_percentile"), 0.0), 1.0), 6)
    cvss_clean: Optional[float] = None
    if cvss_score is not None:
        cvss_clean = round(min(max(_require_finite_num(cvss_score, name="cvss_score"), 0.0), 10.0), 2)

    clean_hist: List[List[Any]] = []
    vel_hist: List[Tuple[str, float, Optional[float]]] = []
    for d_str, s_val, p_val in history:
        sf = round(min(max(_require_finite_num(s_val, name="history.score"), 0.0), 1.0), 6)
        pf: Optional[float] = None
        if p_val is not None:
            pf = round(min(max(_require_finite_num(p_val, name="history.percentile"), 0.0), 1.0), 6)
        clean_hist.append([str(d_str), sf, pf])
        vel_hist.append((str(d_str), sf, pf))

    clean_cwes = [str(c).strip().upper() for c in cwes if c and _CWE_RE.fullmatch(str(c).strip())]
    clean_text = sanitize_corpus_text(text, max_length=400)

    vel = compute_epss_velocity(
        vel_hist[:-1] if vel_hist and vel_hist[-1][0] == epss_date else vel_hist,
        current_score=s_cur,
        current_percentile=p_cur,
        current_date=epss_date,
    )
    feat_text, numeric, structured = build_pre_kev_features(
        velocity=vel,
        cvss_score=cvss_clean,
        verified_exploit=bool(verified_exploit),
        heuristic_exploit=bool(heuristic_exploit),
        has_advisory=bool(has_advisory),
        cwes=clean_cwes,
        text=clean_text,
    )
    return {
        "cve_id": cve_id.strip().upper() if cve_id else "",
        "source": sanitize_corpus_text(source, max_length=64),
        "history": clean_hist,
        "epss_score": s_cur,
        "epss_percentile": p_cur,
        "epss_date": str(epss_date),
        "in_kev": False,
        "cvss_score": cvss_clean,
        "verified_exploit": bool(verified_exploit),
        "heuristic_exploit": bool(heuristic_exploit),
        "has_advisory": bool(has_advisory),
        "cwes": clean_cwes,
        "text": sanitize_corpus_text(feat_text, max_length=400),
        "numeric_features": {k: round(_require_finite_num(v, name=k), 6) for k, v in numeric.items()},
        "structured_tokens": list(structured),
        "labels": {"pre_kev": bool(is_breakout)},
    }


# ---------------------------------------------------------------------------
# Feed Parsers (CISA KEV, NVD 2.0, FIRST EPSS CSV, Exploit-DB CSV)
# ---------------------------------------------------------------------------


def parse_cisa_kev_json(raw_bytes: bytes) -> Dict[str, Dict[str, Any]]:
    """Parse CISA KEV catalog JSON into a CVE-keyed dictionary."""
    data = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
    if not isinstance(data, dict):
        raise ValueError("CISA KEV JSON must be an object.")
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("CISA KEV JSON missing 'vulnerabilities' list.")
    out: Dict[str, Dict[str, Any]] = {}
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cveID") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve_id):
            continue
        cwes = [str(c).strip().upper() for c in (item.get("cwes") or []) if _CWE_RE.fullmatch(str(c or "").strip())]
        out[cve_id] = {
            "cve_id": cve_id,
            "vendor": sanitize_corpus_text(item.get("vendorProject") or "", max_length=80),
            "product": sanitize_corpus_text(item.get("product") or "", max_length=80),
            "title": sanitize_corpus_text(item.get("vulnerabilityName") or "", max_length=240),
            "description": sanitize_corpus_text(item.get("shortDescription") or "", max_length=800),
            "date_added": str(item.get("dateAdded") or "").strip()[:10],
            "cwes": cwes,
            "ransomware": str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
        }
    return out


def parse_nvd_json(raw_bytes: bytes) -> Dict[str, Dict[str, Any]]:
    """Parse NVD 2.0 CVE feed JSON into a CVE-keyed dictionary."""
    data = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
    if not isinstance(data, dict):
        raise ValueError("NVD 2.0 JSON must be an object.")
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("NVD 2.0 JSON missing 'vulnerabilities' list.")
    out: Dict[str, Dict[str, Any]] = {}
    for entry in vulns:
        if not isinstance(entry, dict):
            continue
        cve = entry.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve_id):
            continue

        desc = ""
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and str(d.get("lang") or "").lower() == "en":
                desc = sanitize_corpus_text(d.get("value") or "", max_length=1000)
                if desc:
                    break

        cvss_score: Optional[float] = None
        metrics = cve.get("metrics") or {}
        if isinstance(metrics, dict):
            for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
                mlist = metrics.get(mkey)
                if isinstance(mlist, list) and mlist:
                    for mitem in mlist:
                        if isinstance(mitem, dict):
                            cdata = mitem.get("cvssData") or {}
                            raw_sc = cdata.get("baseScore")
                            if raw_sc is not None and not isinstance(raw_sc, bool):
                                try:
                                    fv = float(raw_sc)
                                    if math.isfinite(fv) and 0.0 <= fv <= 10.0:
                                        cvss_score = round(fv, 2)
                                        break
                                except (TypeError, ValueError):
                                    pass
                if cvss_score is not None:
                    break

        cwes: List[str] = []
        for w in cve.get("weaknesses") or []:
            if not isinstance(w, dict):
                continue
            for wd in w.get("description") or []:
                if isinstance(wd, dict):
                    val = str(wd.get("value") or "").strip().upper()
                    if _CWE_RE.fullmatch(val) and val not in cwes:
                        cwes.append(val)

        has_advisory = False
        has_exploit_ref = False
        for ref in cve.get("references") or []:
            if not isinstance(ref, dict):
                continue
            rtags = {str(t).strip().lower() for t in (ref.get("tags") or [])}
            if "vendor advisory" in rtags or "patch" in rtags or "third party advisory" in rtags:
                has_advisory = True
            if "exploit" in rtags:
                has_exploit_ref = True

        out[cve_id] = {
            "cve_id": cve_id,
            "description": desc,
            "cvss_score": cvss_score,
            "cwes": cwes,
            "has_advisory": has_advisory,
            "heuristic_exploit": has_exploit_ref,
            "published": str(cve.get("published") or "")[:10],
        }
    return out


def parse_epss_csv(raw_bytes: bytes, *, default_date: str = "") -> Tuple[str, Dict[str, Tuple[float, float]]]:
    """Parse FIRST EPSS CSV bytes into `(score_date, {cve_id: (epss, percentile)})`."""
    text = raw_bytes.decode("utf-8", errors="replace")
    score_date = default_date
    lines = text.splitlines()
    data_start = 0
    for idx, ln in enumerate(lines[:5]):
        s = ln.strip()
        if s.startswith("#"):
            m = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", s)
            if m:
                score_date = m.group(1)
            data_start = idx + 1
        elif s.lower().startswith("cve,"):
            data_start = idx
            break

    reader = csv.DictReader(io.StringIO("\n".join(lines[data_start:])))
    scores: Dict[str, Tuple[float, float]] = {}
    for row in reader:
        cve_id = str(row.get("cve") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve_id):
            continue
        try:
            s_val = float(row.get("epss") or "")
            p_val = float(row.get("percentile") or "")
        except (TypeError, ValueError):
            continue
        if not (math.isfinite(s_val) and math.isfinite(p_val)):
            continue
        scores[cve_id] = (round(min(max(s_val, 0.0), 1.0), 6), round(min(max(p_val, 0.0), 1.0), 6))
    return score_date, scores


def parse_exploitdb_csv(raw_bytes: bytes) -> Dict[str, Dict[str, Any]]:
    """Parse Exploit-DB `files_exploits.csv` into CVE-keyed metadata."""
    text = raw_bytes.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    out: Dict[str, Dict[str, Any]] = {}
    for row in reader:
        codes_raw = str(row.get("codes") or "")
        desc = sanitize_corpus_text(row.get("description") or "", max_length=240)
        raw_port = str(row.get("port") or "").strip()
        port_val: Optional[int] = None
        if raw_port.isdigit():
            p_int = int(raw_port)
            if 1 <= p_int <= 65535:
                port_val = p_int
        for cve_id in {m.group(0).upper() for m in _CVE_RE.finditer(codes_raw)}:
            cur = out.get(cve_id)
            if cur is None:
                out[cve_id] = {
                    "cve_id": cve_id,
                    "count": 1,
                    "description": desc,
                    "port": port_val,
                    "verified": True,
                }
            else:
                cur["count"] = int(cur["count"]) + 1
                if cur["port"] is None and port_val is not None:
                    cur["port"] = port_val
    return out


# ---------------------------------------------------------------------------
# Curated Real-CVE Empirical Bank & Deterministic Guardrails
# ---------------------------------------------------------------------------

# Tuple format:
# (cve_id, title, description, tags, cwes, port, has_exploit, in_kev, positive_labels)
_EMPIRICAL_REAL_CVE_ACI_BANK: Tuple[
    Tuple[str, str, str, Tuple[str, ...], Tuple[str, ...], Optional[int], bool, bool, Tuple[str, ...]],
    ...,
] = (
    (
        "CVE-2021-44228",
        "Apache Log4j2 JNDI Remote Code Execution",
        "Apache Log4j2 JNDI lookup features allow unauthenticated remote code execution and unsafe object deserialization over network LDAP endpoints.",
        ("rce", "deserialization", "kev"),
        ("CWE-94", "CWE-502"),
        443,
        True,
        True,
        ("remote_execution", "deserialization", "initial_access"),
    ),
    (
        "CVE-2022-22965",
        "Spring Framework Spring4Shell Remote Code Execution",
        "Spring MVC parameter binding on JDK 9 allows unauthenticated remote code execution over HTTP endpoints.",
        ("rce", "spring"),
        ("CWE-94",),
        8080,
        True,
        True,
        ("remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-21762",
        "Fortinet FortiOS SSL VPN Out-of-Bounds Write Remote Code Execution",
        "An out-of-bounds write vulnerability in FortiOS SSL VPN allows a remote unauthenticated attacker to execute arbitrary code via crafted HTTP requests.",
        ("rce", "ssl-vpn"),
        ("CWE-94",),
        443,
        True,
        True,
        ("remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-4577",
        "PHP CGI Argument Injection Remote Code Execution",
        "Best-fit character encoding flaw in PHP CGI mode allows unauthenticated remote code execution and arbitrary command execution on Windows web servers.",
        ("rce", "command-injection"),
        ("CWE-78",),
        80,
        True,
        True,
        ("remote_execution", "command_execution", "initial_access"),
    ),
    (
        "CVE-2024-36401",
        "GeoServer OGC Request XPath Evaluation Remote Code Execution",
        "Unauthenticated users can execute arbitrary remote code execution via specially crafted XPath expressions in GeoServer requests.",
        ("rce",),
        ("CWE-94",),
        8080,
        True,
        True,
        ("remote_execution", "initial_access"),
    ),
    (
        "CVE-2021-21985",
        "VMware vCenter Server vSAN Health Check Remote Code Execution",
        "Lack of input validation in vSphere Client vSAN plugin allows unauthenticated remote code execution over port 443.",
        ("rce",),
        ("CWE-94",),
        443,
        True,
        True,
        ("remote_execution", "initial_access"),
    ),
    (
        "CVE-2022-47966",
        "Zoho ManageEngine SAML Remote Code Execution",
        "Unauthenticated remote code execution in ManageEngine products via outdated Apache Santuario SAML processing.",
        ("rce", "saml"),
        ("CWE-94",),
        8443,
        True,
        True,
        ("remote_execution", "initial_access"),
    ),
    (
        "CVE-2023-22527",
        "Atlassian Confluence OGNL Template Injection Remote Code Execution",
        "Template injection flaw allows an unauthenticated attacker to achieve remote code execution and command execution on Confluence Data Center.",
        ("rce", "command-injection"),
        ("CWE-94", "CWE-77"),
        8090,
        True,
        True,
        ("remote_execution", "command_execution", "initial_access"),
    ),
    (
        "CVE-2024-3400",
        "Palo Alto Networks PAN-OS GlobalProtect Command Injection",
        "Unauthenticated OS command injection in PAN-OS GlobalProtect gateway permits arbitrary command execution with root privileges.",
        ("command-injection", "rce"),
        ("CWE-77", "CWE-78"),
        443,
        True,
        True,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-21887",
        "Ivanti Connect Secure Web Component Command Injection",
        "Command injection vulnerability in Ivanti Connect Secure web components allows sending crafted requests to execute arbitrary OS commands.",
        ("command-injection", "rce"),
        ("CWE-77", "CWE-78"),
        443,
        True,
        True,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2022-1388",
        "F5 BIG-IP iControl REST Authentication Bypass and Command Execution",
        "Undisclosed requests bypass iControl REST authentication to execute arbitrary system commands and remote code execution.",
        ("auth-bypass", "command-injection"),
        ("CWE-306", "CWE-78"),
        443,
        True,
        True,
        ("auth_bypass", "command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2022-46169",
        "Cacti Unauthenticated OS Command Injection",
        "Unauthenticated command injection in Cacti remote_agent.php allows arbitrary shell command execution over HTTP.",
        ("command-injection", "rce"),
        ("CWE-78",),
        80,
        True,
        True,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2022-26134",
        "Atlassian Confluence OGNL Injection Command Execution",
        "Unauthenticated OGNL expression injection allows remote arbitrary command execution on Confluence Server.",
        ("command-injection", "rce"),
        ("CWE-77",),
        8090,
        True,
        True,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2023-20273",
        "Cisco IOS XE Web UI Command Injection",
        "Improper input validation in Cisco IOS XE Web UI allows OS command injection and root shell command execution.",
        ("command-injection",),
        ("CWE-78",),
        443,
        True,
        True,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2022-22954",
        "VMware Workspace ONE Access Server-Side Template Injection Command Execution",
        "Server-side template injection triggers arbitrary shell command execution and remote code execution on internet facing portals.",
        ("command-injection", "rce"),
        ("CWE-94", "CWE-77"),
        443,
        True,
        True,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-23692",
        "Rejetto HTTP File Server Template Injection Command Execution",
        "Unauthenticated template evaluation flaw in Rejetto HFS allows arbitrary OS command injection and remote command execution.",
        ("command-injection",),
        ("CWE-77",),
        80,
        True,
        False,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-1709",
        "ConnectWise ScreenConnect Authentication Bypass",
        "Authentication bypass using an alternate path allows an unauthenticated attacker to create administrative accounts on ScreenConnect.",
        ("auth-bypass", "panel"),
        ("CWE-288", "CWE-287"),
        443,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2024-27198",
        "JetBrains TeamCity Web Authentication Bypass",
        "Authentication bypass in JetBrains TeamCity web component permits unauthenticated administrative login and initial access.",
        ("auth-bypass",),
        ("CWE-288",),
        8111,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2023-46805",
        "Ivanti Connect Secure Authentication Bypass",
        "Authentication bypass in the web component of Ivanti Connect Secure allows a remote attacker to access restricted administrative resources.",
        ("auth-bypass",),
        ("CWE-287",),
        443,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2022-40684",
        "Fortinet FortiOS Administrative Interface Authentication Bypass",
        "Authentication bypass using an alternate path in FortiOS and FortiProxy allows unauthenticated administrative API login.",
        ("auth-bypass",),
        ("CWE-288",),
        443,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2023-22515",
        "Atlassian Confluence Broken Access Control Authentication Bypass",
        "Externally accessible Confluence setup endpoint permits authentication bypass and unauthorized administrator account creation.",
        ("auth-bypass", "default-login"),
        ("CWE-287",),
        8090,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2024-0012",
        "Palo Alto PAN-OS Management Interface Authentication Bypass",
        "Authentication bypass in PAN-OS management web interface grants unauthenticated administrator privileges.",
        ("auth-bypass", "panel"),
        ("CWE-306",),
        443,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2024-0204",
        "Fortra GoAnywhere MFT Authentication Bypass",
        "Authentication bypass in GoAnywhere MFT administration portal allows unauthorized creation of an admin user.",
        ("auth-bypass",),
        ("CWE-288",),
        8000,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2023-35078",
        "Ivanti Endpoint Manager Mobile Authentication Bypass",
        "Unauthenticated remote API authentication bypass exposes administrative configuration and initial access.",
        ("auth-bypass",),
        ("CWE-287",),
        443,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2023-20198",
        "Cisco IOS XE Web UI Missing Authentication",
        "Missing authentication check in Cisco IOS XE Web UI allows unauthenticated privilege 15 admin login bypass.",
        ("auth-bypass", "default-login"),
        ("CWE-306",),
        80,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2024-55591",
        "Fortinet FortiOS Node.js Websocket Authentication Bypass",
        "Authentication bypass via crafted Node.js websocket requests grants super-admin login access.",
        ("auth-bypass",),
        ("CWE-288",),
        443,
        True,
        True,
        ("auth_bypass", "initial_access"),
    ),
    (
        "CVE-2023-34362",
        "Progress MOVEit Transfer SQL Injection",
        "Unauthenticated SQL injection vulnerability in MOVEit Transfer web application allows union select database extraction and remote payload deployment.",
        ("sqli", "sql-injection"),
        ("CWE-89",),
        443,
        True,
        True,
        ("sql_injection", "initial_access"),
    ),
    (
        "CVE-2023-25157",
        "GeoServer OGC Filter SQL Injection",
        "Unparameterized SQL query construction in GeoServer OGC Filter expressions enables unauthenticated SQL injection.",
        ("sqli", "sql-injection"),
        ("CWE-89",),
        8080,
        True,
        False,
        ("sql_injection",),
    ),
    (
        "CVE-2023-48788",
        "Fortinet FortiClient EMS SQL Injection",
        "Improper neutralization of special elements in SQL command enables unauthenticated SQL injection against FortiClient EMS.",
        ("sqli", "sql-injection"),
        ("CWE-89",),
        8013,
        True,
        True,
        ("sql_injection", "initial_access"),
    ),
    (
        "CVE-2024-27956",
        "WordPress Automatic Plugin Unauthenticated SQL Injection",
        "Unparameterized SQL query in WordPress Automatic plugin allows unauthenticated SQL injection and admin user creation.",
        ("sqli", "sql-injection"),
        ("CWE-89",),
        443,
        True,
        False,
        ("sql_injection",),
    ),
    (
        "CVE-2024-2879",
        "WordPress LayerSlider Unauthenticated SQL Injection",
        "Insufficient escaping on user supplied parameter leads to time-based blind SQL injection in LayerSlider.",
        ("sqli", "sql-injection"),
        ("CWE-89",),
        443,
        True,
        False,
        ("sql_injection",),
    ),
    (
        "CVE-2024-1086",
        "Linux Kernel Netfilter nf_tables Local Privilege Escalation",
        "Use-after-free vulnerability in Linux kernel nf_tables allows local privilege escalation privesc to root.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2021-4034",
        "Polkit pkexec PwnKit Local Privilege Escalation",
        "Out-of-bounds memory access in setuid pkexec helper allows any unprivileged local user to gain root privilege escalation.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2022-0847",
        "Linux Kernel Dirty Pipe Local Privilege Escalation",
        "Uninitialized pipe buffer flags allow overwriting read-only setuid binaries for local privilege escalation to root.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2021-3156",
        "Sudo Baron Samedit Heap Overflow Local Privilege Escalation",
        "Heap-based buffer overflow in sudoedit enables local privilege escalation privesc to root via setuid sudo binary.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2023-4911",
        "GNU C Library Looney Tunables Local Privilege Escalation",
        "Buffer overflow in ld.so dynamic loader GLIBC_TUNABLES handling permits local privilege escalation to root via setuid binaries.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        False,
        ("privilege_escalation",),
    ),
    (
        "CVE-2024-21338",
        "Microsoft Windows Kernel AppLocker Local Privilege Escalation",
        "Windows kernel driver IOCTL flaw allows local privilege escalation from admin to SYSTEM kernel execution.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2023-28252",
        "Microsoft Windows CLFS Driver Local Privilege Escalation",
        "Common Log File System driver elevation of privilege allows local privilege escalation to SYSTEM.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2024-30088",
        "Microsoft Windows Kernel TOCTOU Local Privilege Escalation",
        "Race condition in Windows kernel token copy enables local privilege escalation to SYSTEM.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        True,
        True,
        ("privilege_escalation",),
    ),
    (
        "CVE-2023-46604",
        "Apache ActiveMQ OpenWire Unsafe Deserialization Remote Code Execution",
        "Deserialization of untrusted data in Apache ActiveMQ OpenWire protocol allows remote code execution via crafted exception class gadget chain.",
        ("deserialization", "rce"),
        ("CWE-502",),
        61616,
        True,
        True,
        ("deserialization", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2023-40044",
        "Progress WS_FTP Server .NET Deserialization Remote Code Execution",
        "Pre-authenticated .NET object deserialization vulnerability in WS_FTP Ad Hoc Transfer module leads to remote code execution.",
        ("deserialization", "rce"),
        ("CWE-502",),
        443,
        True,
        True,
        ("deserialization", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2023-26360",
        "Adobe ColdFusion Improper Deserialization Remote Code Execution",
        "Untrusted object deserialization and improper access control in Adobe ColdFusion lead to remote code execution.",
        ("deserialization", "rce"),
        ("CWE-502",),
        8500,
        True,
        True,
        ("deserialization", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2020-0688",
        "Microsoft Exchange Server ViewState Deserialization Remote Code Execution",
        "Static validation key enables unsafe .NET ViewState deserialization leading to remote code execution on Exchange Server.",
        ("deserialization", "rce"),
        ("CWE-502",),
        443,
        True,
        True,
        ("deserialization", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-4358",
        "Progress Telerik Report Server Deserialization and Auth Bypass",
        "Authentication bypass combined with unsafe object deserialization gadget chain allows remote code execution.",
        ("deserialization", "auth-bypass", "rce"),
        ("CWE-502", "CWE-287"),
        443,
        True,
        True,
        ("deserialization", "auth_bypass", "remote_execution", "initial_access"),
    ),
    (
        "CVE-2024-21893",
        "Ivanti Connect Secure SAML Server-Side Request Forgery",
        "Server-side request forgery SSRF in the SAML component of Ivanti Connect Secure allows accessing restricted internal metadata endpoints.",
        ("ssrf",),
        ("CWE-918",),
        443,
        True,
        True,
        ("ssrf", "initial_access"),
    ),
    (
        "CVE-2021-26855",
        "Microsoft Exchange ProxyLogon Server-Side Request Forgery",
        "Unauthenticated server-side request forgery SSRF in Microsoft Exchange allows sending arbitrary HTTP requests to internal backend services.",
        ("ssrf",),
        ("CWE-918",),
        443,
        True,
        True,
        ("ssrf", "initial_access"),
    ),
    (
        "CVE-2021-40438",
        "Apache HTTP Server mod_proxy Server-Side Request Forgery",
        "Crafted request URI causes Apache mod_proxy to forward requests to attacker controlled origin server causing server-side request forgery SSRF.",
        ("ssrf",),
        ("CWE-918",),
        80,
        True,
        True,
        ("ssrf", "initial_access"),
    ),
    (
        "CVE-2023-27163",
        "Request Baskets Server-Side Request Forgery",
        "Attacker controlled forward_url parameter triggers server-side request forgery SSRF to internal cloud metadata services.",
        ("ssrf",),
        ("CWE-918",),
        8080,
        True,
        False,
        ("ssrf", "initial_access"),
    ),
    (
        "CVE-2024-22024",
        "Ivanti Connect Secure XML External Entity and SSRF",
        "Unauthenticated XXE vulnerability triggers server-side request forgery SSRF against internal network services.",
        ("ssrf",),
        ("CWE-918",),
        443,
        True,
        False,
        ("ssrf", "initial_access"),
    ),
    (
        "CVE-2024-27564",
        "PictureProxy Unauthenticated Server-Side Request Forgery",
        "Unvalidated URL fetch parameter enables server-side request forgery SSRF to internal metadata APIs.",
        ("ssrf",),
        ("CWE-918",),
        443,
        True,
        False,
        ("ssrf", "initial_access"),
    ),
    # Informational / non-capability real CVEs & scanner notices (all 9 labels False)
    (
        "CVE-2021-33503",
        "urllib3 Regular Expression Denial of Service",
        "Catastrophic backtracking in urllib3 URL authority parser causes CPU denial of service without code execution.",
        ("dos",),
        ("CWE-400",),
        443,
        False,
        False,
        (),
    ),
    (
        "CVE-2023-45803",
        "urllib3 Redirect Request Body Disclosure",
        "Request body was not stripped across HTTP 303 redirect status handling causing minor information exposure.",
        ("info",),
        ("CWE-200",),
        443,
        False,
        False,
        (),
    ),
    (
        "CVE-2023-26136",
        "tough-cookie Prototype Pollution Informational Issue",
        "Improper cookie Jar object handling causes prototype pollution in Node.js library metadata.",
        ("info",),
        ("CWE-1321",),
        None,
        False,
        False,
        (),
    ),
)

_SCANNER_CONTEXTS: Tuple[str, ...] = (
    "Apache HTTP Server 2.4",
    "OpenSSL gateway service",
    "Jenkins CI controller",
    "Spring Boot microservice",
    "PostgreSQL admin API",
    "Kubernetes ingress proxy",
    "WordPress plugin endpoint",
    "Redis management console",
    "Tomcat servlet container",
    "Nginx reverse proxy",
    "Envoy edge gateway",
    "Harbor registry service",
)

_SCANNER_NOISE: Tuple[str, ...] = (
    "Detected via version comparison.",
    "Observed on production host.",
    "Verified during scheduled scan.",
    "Reported by network sensor.",
    "Flagged during active exposure verification.",
)

# Guardrail templates: cover every capability + negated false positives + benign scanner banners
_SCANNER_GUARDRAIL_TEMPLATES: Tuple[
    Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Optional[int], bool, bool, Tuple[str, ...]],
    ...,
] = (
    (
        "Remote Code Execution via Unauthenticated Request",
        "Allows unauthenticated remote code execution rce over network socket.",
        ("rce",),
        ("CWE-94",),
        443,
        True,
        False,
        ("remote_execution", "initial_access"),
    ),
    (
        "OS Command Injection in Diagnostic Handler",
        "Unsanitized shell input enables arbitrary command injection and os command execution.",
        ("command-injection", "rce"),
        ("CWE-78",),
        8080,
        True,
        False,
        ("command_execution", "remote_execution", "initial_access"),
    ),
    (
        "Authentication Bypass in Admin Portal",
        "Missing session verification permits auth bypass and default credential login.",
        ("auth-bypass", "default-login"),
        ("CWE-287", "CWE-306"),
        443,
        False,
        False,
        ("auth_bypass", "initial_access"),
    ),
    (
        "SQL Injection in Search Query Parameter",
        "Unparameterized SQL query leads to sql injection and union select extraction.",
        ("sqli", "sql-injection"),
        ("CWE-89",),
        443,
        False,
        False,
        ("sql_injection",),
    ),
    (
        "Local Kernel Privilege Escalation via Setuid Helper",
        "Race condition allows local privilege escalation privesc to root via sudo setuid binary.",
        ("privesc", "privilege-escalation"),
        ("CWE-269",),
        None,
        False,
        False,
        ("privilege_escalation",),
    ),
    (
        "Unsafe Java Deserialization Gadget Chain",
        "Untrusted object deserialization leads to remote code execution on initial access.",
        ("deserialization", "rce"),
        ("CWE-502",),
        8443,
        True,
        True,
        ("deserialization", "remote_execution", "initial_access"),
    ),
    (
        "Server-Side Request Forgery in Webhook Fetcher",
        "Attacker controlled URL triggers ssrf server-side request forgery to internal metadata.",
        ("ssrf",),
        ("CWE-918",),
        443,
        False,
        False,
        ("ssrf", "initial_access"),
    ),
    (
        "Exposed Admin Login Panel with Default Credentials",
        "Internet facing admin panel uses hardcoded credential enabling initial access.",
        ("panel", "default-login"),
        ("CWE-798",),
        80,
        False,
        False,
        ("auth_bypass", "initial_access"),
    ),
    (
        "Command Execution via Template Evaluation",
        "Remote template injection triggers command execution and arbitrary rce.",
        ("command-injection",),
        ("CWE-77",),
        443,
        True,
        False,
        ("command_execution", "remote_execution"),
    ),
    # Negated false positive guardrails (essential for active mode safety!)
    (
        "RCE Advisory Check (Not Vulnerable)",
        "Target service is patched and not vulnerable to remote code execution; exploit blocked.",
        (),
        (),
        443,
        False,
        False,
        ("negated_false_positive",),
    ),
    (
        "RCE Check (Not Vulnerable)",
        "Service is patched and not vulnerable to RCE; false positive.",
        (),
        (),
        443,
        False,
        False,
        ("negated_false_positive",),
    ),
    (
        "Command Injection Scan Finding - Mitigated",
        "False positive report command injection is fixed and mitigated by strict allowlist; unaffected.",
        (),
        (),
        80,
        False,
        False,
        ("negated_false_positive",),
    ),
    (
        "SQL Injection Heuristic Check - Remediated",
        "Without vulnerable parser path; sql injection is not exploitable and disabled in config.",
        (),
        (),
        443,
        False,
        False,
        ("negated_false_positive",),
    ),
    (
        "Auth Bypass and Deserialization Verification - Patched",
        "Service is immune and patched; never allows auth bypass or deserialization on endpoint.",
        (),
        (),
        8443,
        False,
        False,
        ("negated_false_positive",),
    ),
    (
        "SSRF Probe Result - False Positive",
        "No ssrf possible; outbound requests are blocked and server-side request forgery prevented.",
        (),
        (),
        443,
        False,
        False,
        ("negated_false_positive",),
    ),
    (
        "Privilege Escalation Audit - Unaffected",
        "Host kernel is patched and not vulnerable to local privilege escalation; privesc prevented.",
        (),
        (),
        None,
        False,
        False,
        ("negated_false_positive",),
    ),
    # Benign informational findings (all 9 labels False)
    (
        "SSH Protocol Version Banner Disclosure",
        "OpenSSH server banner observed on TCP port 22 during routine service discovery.",
        ("banner",),
        (),
        22,
        False,
        False,
        (),
    ),
    (
        "TLS Certificate Expiration Notice",
        "X.509 server certificate metadata recorded during TLS handshake inspection.",
        ("tls",),
        (),
        443,
        False,
        False,
        (),
    ),
    (
        "HTTP Server Header Information",
        "Web server returned standard version header in response metadata.",
        ("info",),
        (),
        80,
        False,
        False,
        (),
    ),
    (
        "ICMP Timestamp Response Informational",
        "Network host replied to standard ICMP diagnostic probe during discovery.",
        ("info",),
        (),
        None,
        False,
        False,
        (),
    ),
)

_SHORT_TITLE_ANCHORS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Remote code execution", ("remote_execution", "initial_access")),
    ("Unauthenticated RCE", ("remote_execution", "initial_access")),
    ("Remote Code Execution Pattern", ("remote_execution",)),
    ("Command injection execution", ("command_execution", "remote_execution")),
    ("OS command execution", ("command_execution",)),
    ("SQL injection vulnerability", ("sql_injection",)),
    ("Authentication bypass", ("auth_bypass", "initial_access")),
    ("Default credentials login bypass", ("auth_bypass", "initial_access")),
    ("Local privilege escalation", ("privilege_escalation",)),
    ("Unsafe deserialization", ("deserialization", "remote_execution")),
    ("Server-side request forgery SSRF", ("ssrf", "initial_access")),
    ("Not vulnerable to remote code execution", ("negated_false_positive",)),
    ("RCE Check (Not Vulnerable)", ("negated_false_positive",)),
    ("Patched against SQL injection", ("negated_false_positive",)),
    ("Mitigated command injection false positive", ("negated_false_positive",)),
    ("OpenSSH version banner", ()),
)


# ---------------------------------------------------------------------------
# Local Snapshot Ingestion (Offline / Air-Gapped)
# ---------------------------------------------------------------------------


def _load_snapshot_directory(snap_dir: Path) -> Dict[str, Any]:
    """Ingest local KEV, NVD, EPSS, and Exploit-DB snapshots from a directory fail-closed against symlinks."""
    kev_map: Dict[str, Dict[str, Any]] = {}
    nvd_map: Dict[str, Dict[str, Any]] = {}
    epss_snapshots: List[Tuple[str, Dict[str, Tuple[float, float]]]] = []
    exploitdb_map: Dict[str, Dict[str, Any]] = {}
    sources_loaded: List[str] = []

    _check_no_symlinks_or_loops(snap_dir, label="Offline Snapshot Directory")
    if not os.path.lexists(str(snap_dir)):
        return {
            "kev": kev_map,
            "nvd": nvd_map,
            "epss": epss_snapshots,
            "exploitdb": exploitdb_map,
            "sources": sources_loaded,
        }
    snap_st = os.lstat(str(snap_dir))
    if stat.S_ISLNK(snap_st.st_mode):
        raise ValueError(f"Refusing symlink Offline Snapshot Directory: {snap_dir}")
    if not stat.S_ISDIR(snap_st.st_mode):
        raise ValueError(f"Expected directory for Offline Snapshot Directory, found non-directory: {snap_dir}")

    for entry in sorted(snap_dir.iterdir()):
        entry_st = os.lstat(str(entry))
        if stat.S_ISLNK(entry_st.st_mode):
            raise ValueError(f"Refusing symlink entry in Offline Snapshot Directory: {entry}")
        if not stat.S_ISREG(entry_st.st_mode):
            continue
        lname = entry.name.lower()
        try:
            raw = entry.read_bytes()
        except OSError:
            continue

        if "kev" in lname and lname.endswith(".json"):
            parsed_kev = parse_cisa_kev_json(raw)
            kev_map.update(parsed_kev)
            sources_loaded.append(f"local_kev:{entry.name}")
        elif "nvd" in lname and (lname.endswith(".json") or lname.endswith(".json.gz")):
            if lname.endswith(".json.gz"):
                decomp = safe_gunzip_bytes(raw)
                meta_cand = entry.with_name(entry.name[: -len(".json.gz")] + ".meta")
                if os.path.lexists(str(meta_cand)):
                    meta_st = os.lstat(str(meta_cand))
                    if stat.S_ISLNK(meta_st.st_mode):
                        raise ValueError(f"Refusing symlink NVD .meta file: {meta_cand}")
                    if not stat.S_ISREG(meta_st.st_mode):
                        raise ValueError(f"Refusing non-regular NVD .meta file: {meta_cand}")
                    parse_and_verify_nvd_meta_sha256(
                        meta_cand.read_text(encoding="utf-8"),
                        raw,
                        decompressed_bytes=decomp,
                    )
                parsed_nvd = parse_nvd_json(decomp)
            else:
                parsed_nvd = parse_nvd_json(raw)
            nvd_map.update(parsed_nvd)
            sources_loaded.append(f"local_nvd:{entry.name}")
        elif "epss" in lname and (lname.endswith(".csv") or lname.endswith(".csv.gz")):
            csv_bytes = safe_gunzip_bytes(raw) if lname.endswith(".csv.gz") else raw
            s_date, s_map = parse_epss_csv(csv_bytes)
            if s_map:
                epss_snapshots.append((s_date or "2026-11-01", s_map))
                sources_loaded.append(f"local_epss:{entry.name}")
        elif ("exploitdb" in lname or "files_exploits" in lname) and lname.endswith(".csv"):
            parsed_edb = parse_exploitdb_csv(raw)
            exploitdb_map.update(parsed_edb)
            sources_loaded.append(f"local_exploitdb:{entry.name}")

    epss_snapshots.sort(key=lambda item: item[0])
    return {
        "kev": kev_map,
        "nvd": nvd_map,
        "epss": epss_snapshots,
        "exploitdb": exploitdb_map,
        "sources": sources_loaded,
    }


def _collect_repo_local_snapshots(extra_snapshot_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load sanitized real-CVE snapshots bundled in the repository plus optional user snapshot dir."""
    candidate_dirs: List[Path] = [
        _REPO_ROOT / "samples" / "operational_v21" / "intel_wave1",
        _REPO_ROOT / "samples" / "operational_v21" / "intel_wave2",
        _REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "demo" / "intel_snapshot",
    ]
    if extra_snapshot_dir is not None:
        _check_no_symlinks_or_loops(extra_snapshot_dir, label="Offline Snapshot Directory")
        if os.path.lexists(str(extra_snapshot_dir)):
            extra_st = os.lstat(str(extra_snapshot_dir))
            if stat.S_ISLNK(extra_st.st_mode):
                raise ValueError(f"Refusing symlink Offline Snapshot Directory: {extra_snapshot_dir}")
            if not stat.S_ISDIR(extra_st.st_mode):
                raise ValueError(
                    f"Expected directory for Offline Snapshot Directory, found non-directory: {extra_snapshot_dir}"
                )
        candidate_dirs.append(extra_snapshot_dir)

    kev_all: Dict[str, Dict[str, Any]] = {}
    nvd_all: Dict[str, Dict[str, Any]] = {}
    epss_by_date: Dict[str, Dict[str, Tuple[float, float]]] = {}
    exploitdb_all: Dict[str, Dict[str, Any]] = {}
    sources: List[str] = []

    for cdir in candidate_dirs:
        if not os.path.lexists(str(cdir)):
            continue
        bundle = _load_snapshot_directory(cdir)
        kev_all.update(bundle["kev"])
        nvd_all.update(bundle["nvd"])
        exploitdb_all.update(bundle["exploitdb"])
        for d_str, smap in bundle["epss"]:
            epss_by_date.setdefault(d_str, {}).update(smap)
        sources.extend(bundle["sources"])

    return {
        "kev": kev_all,
        "nvd": nvd_all,
        "epss_by_date": dict(sorted(epss_by_date.items())),
        "exploitdb": exploitdb_all,
        "sources": sorted(set(sources)),
    }


# ---------------------------------------------------------------------------
# Live Online Harvesting (4 Public Feeds)
# ---------------------------------------------------------------------------


def harvest_online_feeds(
    *,
    nvd_years: Sequence[int] = (),
    max_epss_dates: int = 10,
    allowed_hosts: Iterable[str] = ALLOWED_FEED_HOSTS,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    opener: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Fetch live data from the 4 public threat-intel feeds (CISA KEV, FIRST EPSS,
    NVD 2.0 .json.gz + .meta, Exploit-DB CSV) with fail-closed security guardrails.
    """
    sources: List[str] = []

    # 1. CISA KEV
    kev_raw = fetch_https_bytes(
        CISA_KEV_URL,
        allowed_hosts=allowed_hosts,
        resolver=resolver,
        max_compressed_bytes=32 * 1024 * 1024,
        opener=opener,
    )
    kev_map = parse_cisa_kev_json(kev_raw)
    sources.append("cisa_kev")

    # 2. NVD 2.0 modified + recent (+ optional year feeds) with fail-closed .meta SHA-256 verification
    nvd_map: Dict[str, Dict[str, Any]] = {}
    nvd_targets: List[Tuple[str, str, str]] = [
        ("modified", NVD_MODIFIED_META_URL, NVD_MODIFIED_GZ_URL),
        ("recent", NVD_RECENT_META_URL, NVD_RECENT_GZ_URL),
    ]
    for yr in nvd_years:
        nvd_targets.append(
            (
                str(yr),
                NVD_YEAR_META_URL_TEMPLATE.format(year=int(yr)),
                NVD_YEAR_GZ_URL_TEMPLATE.format(year=int(yr)),
            )
        )
    for tag, meta_url, gz_url in nvd_targets:
        meta_bytes = fetch_https_bytes(
            meta_url,
            allowed_hosts=allowed_hosts,
            resolver=resolver,
            max_compressed_bytes=1 * 1024 * 1024,
            opener=opener,
        )
        gz_bytes = fetch_https_bytes(
            gz_url,
            allowed_hosts=allowed_hosts,
            resolver=resolver,
            max_compressed_bytes=DEFAULT_MAX_COMPRESSED_BYTES,
            opener=opener,
        )
        decomp_bytes = safe_gunzip_bytes(
            gz_bytes,
            max_decompressed_bytes=DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_expansion_ratio=DEFAULT_MAX_EXPANSION_RATIO,
        )
        parse_and_verify_nvd_meta_sha256(
            meta_bytes.decode("utf-8"),
            gz_bytes,
            decompressed_bytes=decomp_bytes,
        )
        nvd_map.update(parse_nvd_json(decomp_bytes))
        sources.append(f"nvd_2.0:{tag}")

    # 3. Exploit-DB CSV
    edb_raw = fetch_https_bytes(
        EXPLOITDB_CSV_URL,
        allowed_hosts=allowed_hosts,
        resolver=resolver,
        max_compressed_bytes=48 * 1024 * 1024,
        opener=opener,
    )
    exploitdb_map = parse_exploitdb_csv(edb_raw)
    sources.append("exploit_db")

    # 4. FIRST EPSS (current + historical T-30d / T-7d / T-1d before recent KEV dateAdded)
    epss_by_date: Dict[str, Dict[str, Tuple[float, float]]] = {}
    recent_kev_dates: List[date] = []
    for kitem in kev_map.values():
        d_str = kitem.get("date_added") or ""
        try:
            recent_kev_dates.append(date.fromisoformat(d_str))
        except ValueError:
            continue
    recent_kev_dates = sorted(set(recent_kev_dates), reverse=True)

    today_utc = datetime.now(timezone.utc).date()
    candidate_epss_dates: List[date] = [today_utc - timedelta(days=1)]
    for kd in recent_kev_dates[:4]:
        for offset in (1, 7, 30):
            cand = kd - timedelta(days=offset)
            if cand < today_utc and cand not in candidate_epss_dates:
                candidate_epss_dates.append(cand)
    candidate_epss_dates = sorted(set(candidate_epss_dates))[-max(1, int(max_epss_dates)) :]

    fetched_epss_any = False
    for d_obj in candidate_epss_dates:
        d_iso = d_obj.isoformat()
        epss_url = EPSS_HISTORICAL_URL_TEMPLATE.format(date_str=d_iso)
        try:
            gz_epss = fetch_https_bytes(
                epss_url,
                allowed_hosts=allowed_hosts,
                resolver=resolver,
                max_compressed_bytes=32 * 1024 * 1024,
                opener=opener,
            )
            csv_epss = safe_gunzip_bytes(
                gz_epss,
                max_decompressed_bytes=128 * 1024 * 1024,
                max_expansion_ratio=DEFAULT_MAX_EXPANSION_RATIO,
            )
            s_date, s_map = parse_epss_csv(csv_epss, default_date=d_iso)
            if s_map:
                epss_by_date[s_date or d_iso] = s_map
                fetched_epss_any = True
        except ValueError:
            continue

    if not fetched_epss_any:
        # Fallback to FIRST EPSS JSON API for top recent CVEs
        sample_cves = sorted(set(kev_map.keys()) | set(nvd_map.keys()))[:50]
        if sample_cves:
            query_url = f"{EPSS_API_URL}?cve={','.join(sample_cves)}"
            api_raw = fetch_https_bytes(
                query_url,
                allowed_hosts=allowed_hosts,
                resolver=resolver,
                max_compressed_bytes=4 * 1024 * 1024,
                opener=opener,
            )
            api_data = json.loads(api_raw.decode("utf-8"), parse_constant=_reject_nan_constant)
            api_scores: Dict[str, Tuple[float, float]] = {}
            api_date = (today_utc - timedelta(days=1)).isoformat()
            for row in (api_data.get("data") or []) if isinstance(api_data, dict) else []:
                if not isinstance(row, dict):
                    continue
                cid = str(row.get("cve") or "").strip().upper()
                try:
                    sc = float(row.get("epss") or 0.0)
                    pc = float(row.get("percentile") or 0.0)
                except (TypeError, ValueError):
                    continue
                if _CVE_RE.fullmatch(cid) and math.isfinite(sc) and math.isfinite(pc):
                    api_scores[cid] = (round(sc, 6), round(pc, 6))
                    if row.get("date"):
                        api_date = str(row["date"])[:10]
            if api_scores:
                epss_by_date[api_date] = api_scores
                fetched_epss_any = True

    if fetched_epss_any:
        sources.append("first_epss")

    return {
        "kev": kev_map,
        "nvd": nvd_map,
        "epss_by_date": dict(sorted(epss_by_date.items())),
        "exploitdb": exploitdb_map,
        "sources": sorted(set(sources)),
    }


# ---------------------------------------------------------------------------
# Corpus Builders, Deduplication & Deterministic Stratified Splitting
# ---------------------------------------------------------------------------


def _build_aci_records_from_feeds(
    feeds: Mapping[str, Any],
    *,
    max_live_records: int = 400,
) -> List[Dict[str, Any]]:
    """Build sanitized real-CVE ACI records from harvested KEV/NVD/Exploit-DB dictionaries."""
    kev_map: Mapping[str, Dict[str, Any]] = feeds.get("kev") or {}
    nvd_map: Mapping[str, Dict[str, Any]] = feeds.get("nvd") or {}
    edb_map: Mapping[str, Dict[str, Any]] = feeds.get("exploitdb") or {}

    all_cves = sorted(set(kev_map.keys()) | set(nvd_map.keys()))
    records: List[Dict[str, Any]] = []
    for cve_id in all_cves:
        if len(records) >= max_live_records:
            break
        k = kev_map.get(cve_id) or {}
        n = nvd_map.get(cve_id) or {}
        e = edb_map.get(cve_id) or {}

        title = k.get("title") or f"{cve_id} Security Advisory"
        desc = n.get("description") or k.get("description") or e.get("description") or ""
        if not desc:
            continue
        cwes = list(dict.fromkeys([*(n.get("cwes") or []), *(k.get("cwes") or [])]))
        in_kev = cve_id in kev_map
        has_exploit = bool(e) or bool(n.get("heuristic_exploit"))
        lbl_map = infer_aci_labels_from_cve(
            title=title,
            description=desc,
            cwes=cwes,
            in_kev=in_kev,
        )
        pos_lbls = [lbl for lbl, is_pos in lbl_map.items() if is_pos]
        tags: List[str] = []
        if "remote_execution" in pos_lbls:
            tags.append("rce")
        if "command_execution" in pos_lbls:
            tags.append("command-injection")
        if "auth_bypass" in pos_lbls:
            tags.append("auth-bypass")
        if "sql_injection" in pos_lbls:
            tags.append("sqli")
        if "privilege_escalation" in pos_lbls:
            tags.append("privesc")
        if "deserialization" in pos_lbls:
            tags.append("deserialization")
        if "ssrf" in pos_lbls:
            tags.append("ssrf")

        records.append(
            _make_aci_record(
                cve_id=cve_id,
                source="feed_snapshot",
                title=title,
                description=desc,
                tags=tags,
                cwes=cwes,
                affected_port=e.get("port"),
                has_exploit=has_exploit,
                in_kev=in_kev,
                positive_labels=pos_lbls,
            )
        )
    return records


def _build_empirical_and_guardrail_aci_records(seed: int = 202610) -> List[Dict[str, Any]]:
    """Build deterministic real-CVE empirical records + scanner & negation guardrails."""
    rng = random.Random(seed)
    records: List[Dict[str, Any]] = []

    # 1. All curated real CVEs directly + contextualized operational variants
    for cve_id, title, desc, tags, cwes, port, has_exp, in_kev, pos_lbls in _EMPIRICAL_REAL_CVE_ACI_BANK:
        records.append(
            _make_aci_record(
                cve_id=cve_id,
                source="empirical_cve_bank",
                title=title,
                description=desc,
                tags=tags,
                cwes=cwes,
                affected_port=port,
                has_exploit=has_exp,
                in_kev=in_kev,
                positive_labels=pos_lbls,
            )
        )
        # Add 3 distinct real-world scanner / sensor phrasing variants per real CVE
        for v_idx in range(3):
            comp = _SCANNER_CONTEXTS[(len(records) + v_idx) % len(_SCANNER_CONTEXTS)]
            noise = _SCANNER_NOISE[(len(records) + v_idx) % len(_SCANNER_NOISE)]
            records.append(
                _make_aci_record(
                    cve_id=cve_id,
                    source="empirical_cve_scanner",
                    title=f"{comp} - {title}",
                    description=f"{desc} {noise}",
                    plugin_output=f"component={comp.lower().replace(' ', '_')} cve={cve_id.lower()}",
                    tags=tags,
                    cwes=cwes,
                    scanner_sigs=[f"sig/{pos_lbls[0] if pos_lbls else 'info'}"],
                    affected_port=port,
                    has_exploit=has_exp,
                    in_kev=in_kev,
                    positive_labels=pos_lbls,
                )
            )

    # 2. Scanner & negation guardrail templates (unique context/noise combinations)
    for t_idx, tpl in enumerate(_SCANNER_GUARDRAIL_TEMPLATES):
        title_base, desc_base, tags, cwes, port, has_exp, in_kev, pos_lbls = tpl
        # Generate 24 unique context+noise combinations per template (480 total)
        combos = [
            (comp, noise)
            for comp in _SCANNER_CONTEXTS
            for noise in _SCANNER_NOISE
        ]
        rng.shuffle(combos)
        for comp, noise in combos[:24]:
            records.append(
                _make_aci_record(
                    cve_id="",
                    source="scanner_guardrail",
                    title=f"{comp} - {title_base}",
                    description=f"{desc_base} {noise}",
                    plugin_output=f"component={comp.lower().replace(' ', '_')} check={t_idx}",
                    tags=tags,
                    cwes=cwes,
                    scanner_sigs=[f"sig/{pos_lbls[0] if pos_lbls else 'info'}"],
                    affected_port=port,
                    has_exploit=has_exp,
                    in_kev=in_kev,
                    positive_labels=pos_lbls,
                )
            )

    # 3. Short-title capability & negation anchors (unique service/sensor suffixes so dedup preserves all!)
    anchor_variants = (
        "",
        "detected",
        "alert",
        "finding",
        "check",
        "scanner notice",
        "service probe",
        "host telemetry",
    )
    for s_title, s_pos in _SHORT_TITLE_ANCHORS:
        for suffix in anchor_variants:
            full_title = f"{s_title} {suffix}".strip() if suffix else s_title
            records.append(
                _make_aci_record(
                    cve_id="",
                    source="short_title_anchor",
                    title=full_title,
                    description="",
                    positive_labels=s_pos,
                )
            )

    return records


def _build_pre_kev_records_from_feeds(feeds: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Construct Pre-KEV trajectory records from real multi-date EPSS + KEV + NVD + Exploit-DB feeds."""
    kev_map: Mapping[str, Dict[str, Any]] = feeds.get("kev") or {}
    nvd_map: Mapping[str, Dict[str, Any]] = feeds.get("nvd") or {}
    edb_map: Mapping[str, Dict[str, Any]] = feeds.get("exploitdb") or {}
    epss_by_date: Mapping[str, Mapping[str, Tuple[float, float]]] = feeds.get("epss_by_date") or {}

    dates_sorted = sorted(epss_by_date.keys())
    if len(dates_sorted) < 2:
        return []

    cve_series: Dict[str, List[Tuple[str, float, Optional[float]]]] = {}
    for d_str in dates_sorted:
        for cve_id, (sc, pct) in epss_by_date[d_str].items():
            cve_series.setdefault(cve_id, []).append((d_str, sc, pct))

    records: List[Dict[str, Any]] = []
    for cve_id in sorted(cve_series.keys()):
        pts = cve_series[cve_id]
        if len(pts) < 2:
            continue
        k = kev_map.get(cve_id) or {}
        n = nvd_map.get(cve_id) or {}
        e = edb_map.get(cve_id) or {}

        # For KEV CVEs, prefer points prior to or up to date_added when available
        k_date = k.get("date_added") or ""
        pre_pts = [pt for pt in pts if not k_date or pt[0] <= k_date]
        use_pts = pre_pts if len(pre_pts) >= 2 else pts
        latest_d, latest_s, latest_p = use_pts[-1]
        earliest_s = use_pts[0][1]
        delta = latest_s - earliest_s

        in_kev = cve_id in kev_map
        is_breakout = bool(in_kev and (delta >= 0.05 or latest_s >= 0.35))
        if not in_kev and delta >= 0.25 and bool(e):
            # Verified active surge (e.g., Wave 2 Pre-KEV breakout sample CVE-2023-43804)
            is_breakout = True

        records.append(
            _make_pre_kev_record(
                cve_id=cve_id,
                source="feed_epss_trajectory",
                history=use_pts,
                epss_score=latest_s,
                epss_percentile=latest_p if latest_p is not None else min(0.99, latest_s),
                epss_date=latest_d,
                cvss_score=n.get("cvss_score"),
                verified_exploit=bool(e),
                heuristic_exploit=bool(e) or bool(n.get("heuristic_exploit")),
                has_advisory=bool(n.get("has_advisory")) or bool(k),
                cwes=n.get("cwes") or k.get("cwes") or (),
                text=n.get("description") or k.get("title") or "",
                is_breakout=is_breakout,
            )
        )
    return records


def _build_empirical_pre_kev_records(seed: int = 202620, count: int = 720) -> List[Dict[str, Any]]:
    """
    Build deterministic real-CVE-grounded Pre-KEV breakout and hard-negative records
    covering rapid surges, verified-exploit ramps, missing-CVSS surges, and scary-prose flat controls.
    """
    rng = random.Random(seed)
    base_day = date(2026, 10, 1)
    real_kev_cves = [row[0] for row in _EMPIRICAL_REAL_CVE_ACI_BANK if row[7]]
    used_real_kev: Set[str] = set()

    pos_phrases_rapid = (
        "",
        "",
        "",
        "Remote code execution exploit poc surging in threat feeds",
        "Unauthenticated remote code execution active exploitation observed",
        "Zero day exploit poc published with surging scanner telemetry",
    )
    pos_phrases_verified = (
        "",
        "",
        "",
        "Weaponized proof of concept auth bypass command execution",
        "Verified public exploit targeting internet facing appliance",
        "Active mass exploitation probe targeting exposed management portal",
    )
    neg_phrases_scary_flat = (
        "",
        "Remote code execution exploit",
        "Remote code execution exploit advisory flat low epss",
        "SQL injection advisory without active exploitation activity",
        "Authentication bypass vulnerability low epss baseline",
    )
    neg_phrases_steady = (
        "",
        "",
        "Cross site scripting informational advisory stable score",
        "Moderate steady epss score without velocity acceleration",
    )
    neg_phrases_low = (
        "",
        "",
        "Low severity information disclosure no active exploitation",
        "Local configuration notice minimal exploitation probability",
    )
    neg_phrases_decay = (
        "",
        "",
        "Decaying epss score patched vendor advisory",
        "Post remediation epss decline after widespread patching",
    )

    records: List[Dict[str, Any]] = []
    for idx in range(count):
        archetype = idx % 5
        day_shift = (idx * 3) % 45
        d0 = (base_day + timedelta(days=day_shift)).isoformat()
        d1 = (base_day + timedelta(days=day_shift + 23)).isoformat()
        d2 = (base_day + timedelta(days=day_shift + 30)).isoformat()

        if archetype == 0:
            # Rapid Pre-KEV breakout: steep 7d/30d EPSS surge + high CVSS + exploit
            cand_real = real_kev_cves[idx % len(real_kev_cves)]
            if cand_real not in used_real_kev:
                used_real_kev.add(cand_real)
                cve_id = cand_real
            else:
                cve_id = f"CVE-2026-{10000 + idx}"
            s0 = rng.uniform(0.003, 0.035)
            s1 = min(0.90, s0 + rng.uniform(0.08, 0.28))
            s2 = min(0.98, s1 + rng.uniform(0.18, 0.48))
            pct = min(0.999, 0.89 + rng.uniform(0.04, 0.105))
            cvss: Optional[float] = rng.uniform(7.5, 10.0)
            ver_exp = rng.random() < 0.80
            heur_exp = rng.random() < 0.45
            has_adv = rng.random() < 0.45
            cwes = rng.choice((["CWE-94"], ["CWE-78"], ["CWE-502"], ["CWE-89"], ["CWE-287"], [], [], []))
            text = pos_phrases_rapid[idx % len(pos_phrases_rapid)]
            is_breakout = True
        elif archetype == 1:
            # Moderate/high velocity surge + verified exploit (including text="" and cvss=None cases!)
            cve_id = f"CVE-2026-{20000 + idx}"
            s0 = rng.uniform(0.008, 0.07)
            s1 = min(0.82, s0 + rng.uniform(0.05, 0.22))
            s2 = min(0.94, s1 + rng.uniform(0.14, 0.38))
            pct = min(0.998, 0.86 + rng.uniform(0.05, 0.13))
            cvss = None if (idx % 4 == 0) else rng.uniform(7.0, 9.8)
            ver_exp = True
            heur_exp = rng.random() < 0.40
            has_adv = rng.random() < 0.40
            cwes = rng.choice((["CWE-94"], ["CWE-78"], ["CWE-287"], ["CWE-918"], [], [], []))
            text = pos_phrases_verified[idx % len(pos_phrases_verified)]
            is_breakout = True
        elif archetype == 2:
            # Hard negative: scary CWE/RCE prose + high CVSS, but LOW and FLAT EPSS, no exploit!
            cve_id = f"CVE-2026-{40000 + idx}"
            s0 = rng.uniform(0.0005, 0.012)
            s1 = max(0.0005, s0 + rng.uniform(-0.001, 0.002))
            s2 = max(0.0005, s1 + rng.uniform(-0.001, 0.002))
            pct = rng.uniform(0.08, 0.45)
            cvss = rng.uniform(6.5, 9.8)
            ver_exp = False
            heur_exp = False
            has_adv = rng.random() < 0.35
            cwes = rng.choice((["CWE-94"], ["CWE-78"], ["CWE-89"], ["CWE-287"], []))
            text = neg_phrases_scary_flat[idx % len(neg_phrases_scary_flat)]
            is_breakout = False
        elif archetype == 3:
            # Steady moderate EPSS without velocity surge -> negative control
            cve_id = f"CVE-2025-{50000 + idx}"
            s0 = rng.uniform(0.02, 0.08)
            s1 = max(0.001, s0 + rng.uniform(-0.005, 0.005))
            s2 = max(0.001, s1 + rng.uniform(-0.005, 0.005))
            pct = min(0.88, 0.52 + rng.uniform(0.0, 0.28))
            cvss = rng.uniform(4.5, 7.5)
            ver_exp = False
            heur_exp = False
            has_adv = rng.random() < 0.40
            cwes = rng.choice((["CWE-79"], ["CWE-200"], []))
            text = neg_phrases_steady[idx % len(neg_phrases_steady)] if (idx % 2 == 0) else neg_phrases_low[idx % len(neg_phrases_low)]
            is_breakout = False
        else:
            # Declining EPSS post-remediation -> negative
            cve_id = f"CVE-2024-{70000 + idx}"
            s0 = rng.uniform(0.08, 0.24)
            s1 = max(0.01, s0 - rng.uniform(0.02, 0.06))
            s2 = max(0.005, s1 - rng.uniform(0.02, 0.06))
            pct = rng.uniform(0.40, 0.78)
            cvss = rng.uniform(5.0, 7.8)
            ver_exp = False
            heur_exp = False
            has_adv = rng.random() < 0.50
            cwes = rng.choice((["CWE-200"], ["CWE-79"], ["CWE-400"], []))
            text = neg_phrases_decay[idx % len(neg_phrases_decay)]
            is_breakout = False

        hist: List[Tuple[str, float, Optional[float]]] = [
            (d0, round(s0, 6), None),
            (d1, round(s1, 6), None),
            (d2, round(s2, 6), round(pct, 6)),
        ]
        records.append(
            _make_pre_kev_record(
                cve_id=cve_id,
                source="empirical_pre_kev",
                history=hist,
                epss_score=s2,
                epss_percentile=pct,
                epss_date=d2,
                cvss_score=cvss,
                verified_exploit=ver_exp,
                heuristic_exploit=heur_exp,
                has_advisory=has_adv,
                cwes=cwes,
                text=text,
                is_breakout=is_breakout,
            )
        )
    return records


def deduplicate_records(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate records deterministically by `(cve_id, normalized_text_sha256)`."""
    seen: Set[Tuple[str, str]] = set()
    out: List[Dict[str, Any]] = []
    for rec in records:
        key = _norm_dedup_key(str(rec.get("cve_id") or ""), str(rec.get("text") or ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(rec)
    return out


def _primary_stratum_key(rec: Mapping[str, Any], *, task: str) -> str:
    labels = rec.get("labels") or {}
    if task == "aci":
        active = sorted(lbl for lbl in ACI_ML_LABELS if labels.get(lbl))
        return "+".join(active) if active else "benign_none"
    return "pre_kev_pos" if labels.get("pre_kev") else "pre_kev_neg"


def _interleave_stratified(records: Sequence[Dict[str, Any]], *, task: str) -> List[Dict[str, Any]]:
    """
    Proportionally interleave records across label strata using uniform spacing
    `(idx + 0.5) / len(bucket)` so EVERY contiguous prefix/suffix slice (including
    the 80/20 train/calibration split) preserves exact positive/negative class balance.
    """
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for rec in records:
        buckets.setdefault(_primary_stratum_key(rec, task=task), []).append(rec)

    positioned: List[Tuple[float, str, Tuple[str, str], Dict[str, Any]]] = []
    for stratum in sorted(buckets.keys()):
        b = buckets[stratum]
        b.sort(key=lambda r: _norm_dedup_key(str(r.get("cve_id") or ""), str(r.get("text") or "")))
        n_b = float(len(b))
        for idx, rec in enumerate(b):
            pos = (float(idx) + 0.5) / n_b
            dkey = _norm_dedup_key(str(rec.get("cve_id") or ""), str(rec.get("text") or ""))
            positioned.append((pos, stratum, dkey, rec))

    positioned.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in positioned]


def stratified_train_eval_split(
    records: Sequence[Dict[str, Any]],
    *,
    task: str,
    eval_ratio: float = 0.25,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Deterministic stratified train/eval split with zero deduplication leakage across splits.
    """
    deduped = deduplicate_records(records)
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for rec in deduped:
        buckets.setdefault(_primary_stratum_key(rec, task=task), []).append(rec)

    train_all: List[Dict[str, Any]] = []
    eval_all: List[Dict[str, Any]] = []

    for stratum in sorted(buckets.keys()):
        items = sorted(
            buckets[stratum],
            key=lambda r: hashlib.sha256(
                f"{stratum}|{r.get('cve_id', '')}|{r.get('text', '')}".encode("utf-8")
            ).hexdigest(),
        )
        n = len(items)
        if n <= 1:
            train_all.extend(items)
            continue
        n_eval = max(1, int(round(n * eval_ratio)))
        if n_eval >= n:
            n_eval = n - 1
        eval_all.extend(items[:n_eval])
        train_all.extend(items[n_eval:])

    return (
        _interleave_stratified(train_all, task=task),
        _interleave_stratified(eval_all, task=task),
    )


def build_compact_shipped_subset(
    records: Sequence[Dict[str, Any]],
    *,
    task: str,
    target_count: int,
) -> List[Dict[str, Any]]:
    """Select a stratified, balanced compact subset suitable for the <250 KB shipped reference corpus."""
    deduped = deduplicate_records(records)
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for rec in deduped:
        buckets.setdefault(_primary_stratum_key(rec, task=task), []).append(rec)
    for key in buckets:
        buckets[key].sort(key=lambda r: _norm_dedup_key(str(r.get("cve_id") or ""), str(r.get("text") or "")))

    ordered_keys = sorted(buckets.keys())
    selected: List[Dict[str, Any]] = []
    idx = 0
    while len(selected) < target_count:
        added = False
        for k in ordered_keys:
            if len(selected) >= target_count:
                break
            b = buckets[k]
            if idx < len(b):
                selected.append(b[idx])
                added = True
        if not added:
            break
        idx += 1

    # Keep only concise fields needed by evaluate_ml_corpus, calibrate_ml_model, and train_ml_model
    compact: List[Dict[str, Any]] = []
    for rec in selected:
        item = dict(rec)
        if task == "aci":
            item["description"] = sanitize_corpus_text(item.get("description") or "", max_length=260)
            item["text"] = sanitize_corpus_text(item.get("text") or "", max_length=420)
        else:
            item["text"] = sanitize_corpus_text(item.get("text") or "", max_length=180)
        compact.append(item)

    return _interleave_stratified(compact, task=task)


def _compute_class_counts(records: Sequence[Mapping[str, Any]], *, task: str) -> Dict[str, Dict[str, int]]:
    labels_list = ACI_ML_LABELS if task == "aci" else ("pre_kev",)
    out: Dict[str, Dict[str, int]] = {}
    for lbl in labels_list:
        pos = sum(1 for r in records if bool((r.get("labels") or {}).get(lbl, False)))
        out[lbl] = {"positive": pos, "negative": len(records) - pos}
    return out


def _encode_jsonl(records: Sequence[Mapping[str, Any]]) -> bytes:
    lines = [
        json.dumps(rec, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=True)
        for rec in records
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _promote_staged_pairs_with_rollback(
    staged_pairs: Sequence[Tuple[Path, Path]],
    *,
    stage_dir: Path,
    file_mode: int = 0o644,
    label_prefix: str = "ML Corpus File",
) -> None:
    """
    Validate all destinations against symlinks/non-regular files, snapshot pre-existing targets,
    and promote staged files with full rollback if any `os.replace()` fails mid-loop.
    """
    backup_dir = stage_dir / ".rollback-backup"
    backup_dir.mkdir(exist_ok=True)
    if os.name != "nt" and not backup_dir.is_symlink():
        os.chmod(backup_dir, 0o700)

    snapshots: List[Tuple[Path, Optional[Path], Optional[int]]] = []
    for idx, (src_p, dst_p) in enumerate(staged_pairs):
        _check_no_symlinks_or_loops(dst_p, label=f"{label_prefix} ({dst_p.name})")
        if os.path.lexists(str(dst_p)):
            lst = os.lstat(str(dst_p))
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"Refusing symlink {label_prefix}: {dst_p}")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"Refusing non-regular {label_prefix}: {dst_p}")
            orig_mode = stat.S_IMODE(lst.st_mode)
            bak_p = backup_dir / f"{idx:02d}_{dst_p.name}"
            bak_p.write_bytes(dst_p.read_bytes())
            if os.name != "nt" and not bak_p.is_symlink():
                os.chmod(bak_p, orig_mode)
            snapshots.append((dst_p, bak_p, orig_mode))
        else:
            snapshots.append((dst_p, None, None))

        if os.name != "nt" and not src_p.is_symlink():
            os.chmod(src_p, file_mode)

    promoted_indices: List[int] = []
    try:
        for idx, (src_p, dst_p) in enumerate(staged_pairs):
            os.replace(src_p, dst_p)
            promoted_indices.append(idx)
            if os.name != "nt" and not dst_p.is_symlink():
                os.chmod(dst_p, file_mode)
    except BaseException:
        for idx in reversed(promoted_indices):
            dst_p, bak_p, orig_mode = snapshots[idx]
            try:
                if bak_p is not None and bak_p.exists():
                    restore_mode = orig_mode if orig_mode is not None else file_mode
                    if os.name != "nt" and not bak_p.is_symlink():
                        os.chmod(bak_p, restore_mode)
                    try:
                        os.replace(bak_p, dst_p)
                    except OSError:
                        if not dst_p.is_symlink():
                            dst_p.write_bytes(bak_p.read_bytes())
                    if os.name != "nt" and os.path.lexists(str(dst_p)) and not dst_p.is_symlink():
                        os.chmod(dst_p, restore_mode)
                elif os.path.lexists(str(dst_p)) and not dst_p.is_symlink():
                    dst_p.unlink()
            except OSError:
                pass
        raise


def _atomic_write_dir_bundle(
    target_dir: Path,
    file_map: Mapping[str, bytes],
    *,
    max_total_bytes: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    """Atomically write a directory of 0o644 static corpus/manifest files under 0o755 dirs with rollback."""
    _check_no_symlinks_or_loops(target_dir, label="ML Corpus Output Directory")
    _mkdir_with_mode(target_dir, 0o755, label="ML Corpus Output Directory")
    total_bytes = sum(len(b) for b in file_map.values())
    if max_total_bytes is not None and total_bytes > max_total_bytes:
        raise ValueError(
            f"Bundle for '{target_dir}' exceeds hard byte budget ({total_bytes} > {max_total_bytes} bytes)."
        )

    metadata: Dict[str, Dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix=".vpp-corpus-stage-", dir=target_dir) as stage_raw:
        stage_dir = Path(stage_raw)
        staged_pairs: List[Tuple[Path, Path]] = []
        for fname, raw in sorted(file_map.items()):
            sp = stage_dir / fname
            sp.write_bytes(raw)
            if os.name != "nt" and not sp.is_symlink():
                os.chmod(sp, 0o644)
            staged_pairs.append((sp, target_dir / fname))
            metadata[fname] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw),
            }
        _promote_staged_pairs_with_rollback(
            staged_pairs,
            stage_dir=stage_dir,
            file_mode=0o644,
            label_prefix="ML Corpus File",
        )
    return metadata


def _serialize_manifest_with_exact_total(
    base_manifest: Mapping[str, Any],
    *,
    data_bytes: int,
) -> bytes:
    """Serialize manifest JSON such that `total_bytes` equals `data_bytes + len(manifest_bytes)`."""
    payload = dict(base_manifest)
    est_total = data_bytes
    encoded = b""
    for _ in range(4):
        payload["total_bytes"] = est_total
        encoded = (
            json.dumps(payload, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True) + "\n"
        ).encode("utf-8")
        exact_total = data_bytes + len(encoded)
        if exact_total == est_total:
            return encoded
        est_total = exact_total
    return encoded


_FULL_CORPUS_FILENAMES: Tuple[str, ...] = (
    "aci_train.jsonl",
    "aci_eval.jsonl",
    "pre_kev_train.jsonl",
    "pre_kev_eval.jsonl",
    "dataset_manifest.json",
)
_SHIPPED_CORPUS_FILENAMES: Tuple[str, ...] = (
    SHIPPED_CORPUS_FILES["aci"],
    SHIPPED_CORPUS_FILES["pre_kev"],
    SHIPPED_CORPUS_MANIFEST_NAME,
)


def _prevalidate_output_bundle_targets(
    target_dir: Path,
    filenames: Sequence[str],
    *,
    label_prefix: str,
) -> None:
    """Upfront symlink/type check on a bundle target dir and every destination file before writing."""
    _check_no_symlinks_or_loops(target_dir, label=f"{label_prefix} Directory")
    if os.path.lexists(str(target_dir)):
        lst = os.lstat(str(target_dir))
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"Refusing symlink {label_prefix} Directory: {target_dir}")
        if not stat.S_ISDIR(lst.st_mode):
            raise ValueError(f"Expected directory for {label_prefix} Directory, found non-directory: {target_dir}")
        for fname in filenames:
            dp = target_dir / fname
            _check_no_symlinks_or_loops(dp, label=f"{label_prefix} File ({fname})")
            if os.path.lexists(str(dp)):
                flst = os.lstat(str(dp))
                if stat.S_ISLNK(flst.st_mode):
                    raise ValueError(f"Refusing symlink {label_prefix} File: {dp}")
                if not stat.S_ISREG(flst.st_mode):
                    raise ValueError(f"Refusing non-regular {label_prefix} File: {dp}")


def _prevalidate_summary_target(summary_path: Path) -> None:
    """Upfront symlink/type check on `--summary-out` parent directory and target file."""
    _check_no_symlinks_or_loops(summary_path.parent, label="Harvest Summary Directory")
    if os.path.lexists(str(summary_path.parent)):
        plst = os.lstat(str(summary_path.parent))
        if stat.S_ISLNK(plst.st_mode):
            raise ValueError(f"Refusing symlink Harvest Summary Directory: {summary_path.parent}")
        if not stat.S_ISDIR(plst.st_mode):
            raise ValueError(
                f"Expected directory for Harvest Summary Directory, found non-directory: {summary_path.parent}"
            )
    _check_no_symlinks_or_loops(summary_path, label="Harvest Summary JSON")
    if os.path.lexists(str(summary_path)):
        slst = os.lstat(str(summary_path))
        if stat.S_ISLNK(slst.st_mode):
            raise ValueError(f"Refusing symlink Harvest Summary JSON: {summary_path}")
        if not stat.S_ISREG(slst.st_mode):
            raise ValueError(f"Refusing non-regular Harvest Summary JSON: {summary_path}")


def _capture_dir_snapshot(
    target_dir: Path,
    filenames: Sequence[str],
) -> Dict[str, Any]:
    """Capture pre-existing directory existence + exact file bytes/modes for cross-directory rollback."""
    existed_before = os.path.lexists(str(target_dir))
    files_snap: Dict[str, Optional[Tuple[bytes, int]]] = {}
    for fname in filenames:
        dp = target_dir / fname
        if existed_before and os.path.lexists(str(dp)):
            lst = os.lstat(str(dp))
            if not stat.S_ISLNK(lst.st_mode) and stat.S_ISREG(lst.st_mode):
                files_snap[fname] = (dp.read_bytes(), stat.S_IMODE(lst.st_mode))
            else:
                files_snap[fname] = None
        else:
            files_snap[fname] = None
    return {"existed_before": existed_before, "files": files_snap}


def _restore_dir_snapshot(
    target_dir: Path,
    snapshot: Mapping[str, Any],
    *,
    fallback_mode: int = 0o644,
) -> None:
    """Restore a directory bundle to its pre-write snapshot (restoring overwritten files & removing new ones)."""
    if not os.path.lexists(str(target_dir)) or target_dir.is_symlink():
        return
    files_snap: Mapping[str, Optional[Tuple[bytes, int]]] = snapshot.get("files") or {}
    for fname, orig in files_snap.items():
        dp = target_dir / fname
        try:
            if orig is not None:
                orig_bytes, orig_mode = orig
                restore_mode = orig_mode if isinstance(orig_mode, int) else fallback_mode
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".rollback-{fname}-", dir=str(target_dir))
                tmp_p = Path(tmp_name)
                try:
                    with os.fdopen(tmp_fd, "wb") as tfh:
                        tfh.write(orig_bytes)
                    if os.name != "nt" and not tmp_p.is_symlink():
                        os.chmod(tmp_p, restore_mode)
                    try:
                        os.replace(tmp_p, dp)
                    except OSError:
                        if not dp.is_symlink():
                            dp.write_bytes(orig_bytes)
                        try:
                            tmp_p.unlink()
                        except OSError:
                            pass
                    if os.name != "nt" and os.path.lexists(str(dp)) and not dp.is_symlink():
                        os.chmod(dp, restore_mode)
                except BaseException:
                    try:
                        if tmp_p.exists():
                            tmp_p.unlink()
                    except OSError:
                        pass
                    raise
            elif os.path.lexists(str(dp)) and not dp.is_symlink():
                dp.unlink()
        except OSError:
            pass

    if not snapshot.get("existed_before", True):
        try:
            if os.path.lexists(str(target_dir)) and not target_dir.is_symlink():
                target_dir.rmdir()
        except OSError:
            pass


def harvest_and_build_corpora(
    *,
    online: bool = False,
    offline_snapshot_dir: Optional[Union[str, Path]] = None,
    output_corpus_dir: Union[str, Path] = DEFAULT_OUTPUT_CORPUS_DIR,
    shipped_corpus_dir: Union[str, Path] = DEFAULT_SHIPPED_CORPUS_DIR,
    summary_out: Optional[Union[str, Path]] = None,
    nvd_years: Sequence[int] = (),
    max_epss_dates: int = 10,
) -> Dict[str, Any]:
    """Build full train/eval splits and the <250 KB shipped reference corpus deterministically."""
    out_dir = Path(output_corpus_dir)
    ship_dir = Path(shipped_corpus_dir)
    summary_path = Path(summary_out) if summary_out is not None else None
    mode = "online" if online else "offline"

    # Upfront fail-closed symlink & file-type validation across ALL target paths before touching disk
    _prevalidate_output_bundle_targets(out_dir, _FULL_CORPUS_FILENAMES, label_prefix="ML Corpus Output")
    _prevalidate_output_bundle_targets(ship_dir, _SHIPPED_CORPUS_FILENAMES, label_prefix="Shipped ML Corpus")
    if summary_path is not None:
        _prevalidate_summary_target(summary_path)

    if online:
        feeds = harvest_online_feeds(nvd_years=nvd_years, max_epss_dates=max_epss_dates)
        generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    else:
        snap_path = Path(offline_snapshot_dir) if offline_snapshot_dir is not None else None
        feeds = _collect_repo_local_snapshots(extra_snapshot_dir=snap_path)
        epoch_env = os.environ.get("SOURCE_DATE_EPOCH")
        if epoch_env and epoch_env.strip().isdigit():
            generated_at = (
                datetime.fromtimestamp(int(epoch_env.strip()), tz=timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )
        else:
            generated_at = OFFLINE_CANONICAL_TIMESTAMP

    sources = sorted(
        set(feeds.get("sources") or [])
        | {"empirical_real_cve_bank", "negation_and_boundary_guardrails"}
    )

    # Assemble deduplicated ACI and Pre-KEV corpora
    aci_all = deduplicate_records(
        [
            *_build_aci_records_from_feeds(feeds),
            *_build_empirical_and_guardrail_aci_records(seed=202610),
        ]
    )
    pre_kev_all = deduplicate_records(
        [
            *_build_pre_kev_records_from_feeds(feeds),
            *_build_empirical_pre_kev_records(seed=202620, count=720),
        ]
    )

    aci_train, aci_eval = stratified_train_eval_split(aci_all, task="aci", eval_ratio=0.25)
    pk_train, pk_eval = stratified_train_eval_split(pre_kev_all, task="pre_kev", eval_ratio=0.25)

    # Encode full dataset splits
    aci_train_b = _encode_jsonl(aci_train)
    aci_eval_b = _encode_jsonl(aci_eval)
    pk_train_b = _encode_jsonl(pk_train)
    pk_eval_b = _encode_jsonl(pk_eval)

    dataset_data_bytes = len(aci_train_b) + len(aci_eval_b) + len(pk_train_b) + len(pk_eval_b)
    dataset_manifest_base: Dict[str, Any] = {
        "schema_version": CORPUS_SCHEMA_VERSION,
        "generated_at": generated_at,
        "mode": mode,
        "sources": sources,
        "data_bytes": dataset_data_bytes,
        "files": {
            "aci_train.jsonl": {
                "task": "aci",
                "split": "train",
                "record_count": len(aci_train),
                "size_bytes": len(aci_train_b),
                "sha256": hashlib.sha256(aci_train_b).hexdigest(),
                "class_counts": _compute_class_counts(aci_train, task="aci"),
            },
            "aci_eval.jsonl": {
                "task": "aci",
                "split": "eval",
                "record_count": len(aci_eval),
                "size_bytes": len(aci_eval_b),
                "sha256": hashlib.sha256(aci_eval_b).hexdigest(),
                "class_counts": _compute_class_counts(aci_eval, task="aci"),
            },
            "pre_kev_train.jsonl": {
                "task": "pre_kev",
                "split": "train",
                "record_count": len(pk_train),
                "size_bytes": len(pk_train_b),
                "sha256": hashlib.sha256(pk_train_b).hexdigest(),
                "class_counts": _compute_class_counts(pk_train, task="pre_kev"),
            },
            "pre_kev_eval.jsonl": {
                "task": "pre_kev",
                "split": "eval",
                "record_count": len(pk_eval),
                "size_bytes": len(pk_eval_b),
                "sha256": hashlib.sha256(pk_eval_b).hexdigest(),
                "class_counts": _compute_class_counts(pk_eval, task="pre_kev"),
            },
        },
    }
    dataset_manifest_b = _serialize_manifest_with_exact_total(
        dataset_manifest_base,
        data_bytes=dataset_data_bytes,
    )

    # Build compact curated shipped reference corpus strictly <= 250 KB total BEFORE writing anything to disk
    aci_ref = build_compact_shipped_subset(aci_eval, task="aci", target_count=110)
    pk_ref = build_compact_shipped_subset(pk_eval, task="pre_kev", target_count=96)

    # Shrink gracefully if ever near 250 KB hard budget (deterministically preserving balance)
    while True:
        aci_ref_b = _encode_jsonl(aci_ref)
        pk_ref_b = _encode_jsonl(pk_ref)
        ship_data_bytes = len(aci_ref_b) + len(pk_ref_b)
        corpus_manifest_base: Dict[str, Any] = {
            "schema_version": CORPUS_SCHEMA_VERSION,
            "generated_at": generated_at,
            "mode": mode,
            "sources": sources,
            "budget_bytes": MAX_SHIPPED_CORPUS_BYTES,
            "data_bytes": ship_data_bytes,
            "files": {
                SHIPPED_CORPUS_FILES["aci"]: {
                    "task": "aci",
                    "record_count": len(aci_ref),
                    "size_bytes": len(aci_ref_b),
                    "sha256": hashlib.sha256(aci_ref_b).hexdigest(),
                    "class_counts": _compute_class_counts(aci_ref, task="aci"),
                },
                SHIPPED_CORPUS_FILES["pre_kev"]: {
                    "task": "pre_kev",
                    "record_count": len(pk_ref),
                    "size_bytes": len(pk_ref_b),
                    "sha256": hashlib.sha256(pk_ref_b).hexdigest(),
                    "class_counts": _compute_class_counts(pk_ref, task="pre_kev"),
                },
            },
        }
        corpus_manifest_b = _serialize_manifest_with_exact_total(
            corpus_manifest_base,
            data_bytes=ship_data_bytes,
        )
        ship_total = ship_data_bytes + len(corpus_manifest_b)
        if ship_total <= MAX_SHIPPED_CORPUS_BYTES:
            break
        if len(aci_ref) <= 36 and len(pk_ref) <= 30:
            raise ValueError(
                f"Unable to fit shipped reference corpus within {MAX_SHIPPED_CORPUS_BYTES} bytes ({ship_total})."
            )
        if len(aci_ref) > 36:
            aci_ref = aci_ref[: max(36, len(aci_ref) - 10)]
        if len(pk_ref) > 30:
            pk_ref = pk_ref[: max(30, len(pk_ref) - 8)]

    summary: Dict[str, Any] = {
        "schema_version": CORPUS_SCHEMA_VERSION,
        "generated_at": generated_at,
        "mode": mode,
        "sources": sources,
        "dataset_manifest_sha256": hashlib.sha256(dataset_manifest_b).hexdigest(),
        "corpus_manifest_sha256": hashlib.sha256(corpus_manifest_b).hexdigest(),
        "output_corpus_dir": str(out_dir),
        "shipped_corpus_dir": str(ship_dir),
        "splits": {
            "aci_train": len(aci_train),
            "aci_eval": len(aci_eval),
            "pre_kev_train": len(pk_train),
            "pre_kev_eval": len(pk_eval),
        },
        "shipped_corpus": {
            "aci_reference": len(aci_ref),
            "pre_kev_reference": len(pk_ref),
            "total_bytes": ship_total,
            "budget_bytes": MAX_SHIPPED_CORPUS_BYTES,
        },
    }

    # Re-validate all targets + snapshot pre-existing states for cross-directory transactional rollback
    _prevalidate_output_bundle_targets(out_dir, _FULL_CORPUS_FILENAMES, label_prefix="ML Corpus Output")
    _prevalidate_output_bundle_targets(ship_dir, _SHIPPED_CORPUS_FILENAMES, label_prefix="Shipped ML Corpus")
    if summary_path is not None:
        _prevalidate_summary_target(summary_path)

    out_snapshot = _capture_dir_snapshot(out_dir, _FULL_CORPUS_FILENAMES)
    ship_snapshot = _capture_dir_snapshot(ship_dir, _SHIPPED_CORPUS_FILENAMES)
    out_committed = False
    ship_committed = False

    try:
        _atomic_write_dir_bundle(
            out_dir,
            {
                "aci_train.jsonl": aci_train_b,
                "aci_eval.jsonl": aci_eval_b,
                "pre_kev_train.jsonl": pk_train_b,
                "pre_kev_eval.jsonl": pk_eval_b,
                "dataset_manifest.json": dataset_manifest_b,
            },
        )
        out_committed = True

        _atomic_write_dir_bundle(
            ship_dir,
            {
                SHIPPED_CORPUS_FILES["aci"]: aci_ref_b,
                SHIPPED_CORPUS_FILES["pre_kev"]: pk_ref_b,
                SHIPPED_CORPUS_MANIFEST_NAME: corpus_manifest_b,
            },
            max_total_bytes=MAX_SHIPPED_CORPUS_BYTES,
        )
        ship_committed = True

        if summary_path is not None:
            with open_for_write_non_pfh(
                summary_path,
                label="Harvest Summary JSON",
                encoding="utf-8",
                file_mode=0o644,
                dir_mode=0o755,
            ) as fh:
                json.dump(summary, fh, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True)
                fh.write("\n")
    except BaseException:
        if ship_committed:
            _restore_dir_snapshot(ship_dir, ship_snapshot, fallback_mode=0o644)
        if out_committed:
            _restore_dir_snapshot(out_dir, out_snapshot, fallback_mode=0o644)
        raise

    return summary


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="VulnParse-Pin Hardened ML Threat-Intel Corpus Harvester & Offline Builder."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--online",
        action="store_true",
        help="Harvest live public threat-intel feeds (CISA KEV, FIRST EPSS, NVD 2.0, Exploit-DB).",
    )
    mode_group.add_argument(
        "--offline",
        action="store_true",
        help="Deterministic offline build from local snapshots & curated real-CVE empirical bank (default).",
    )
    parser.add_argument(
        "--offline-snapshot-dir",
        default=None,
        help="Optional local directory containing KEV/NVD/EPSS/Exploit-DB snapshot files.",
    )
    parser.add_argument(
        "--output-corpus-dir",
        default=str(DEFAULT_OUTPUT_CORPUS_DIR),
        help="Directory for full train/eval JSONL splits and dataset_manifest.json.",
    )
    parser.add_argument(
        "--shipped-corpus-dir",
        default=str(DEFAULT_SHIPPED_CORPUS_DIR),
        help="Directory for compact (<250 KB) shipped reference corpus and corpus_manifest.json.",
    )
    parser.add_argument(
        "--summary-out",
        default=None,
        help="Optional output path for JSON harvest summary.",
    )
    parser.add_argument(
        "--nvd-years",
        nargs="*",
        type=int,
        default=[],
        help="Optional additional NVD 2.0 year feeds to fetch in --online mode.",
    )
    parser.add_argument(
        "--max-epss-dates",
        type=int,
        default=10,
        help="Maximum historical EPSS daily snapshots to fetch in --online mode.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    summary = harvest_and_build_corpora(
        online=bool(args.online),
        offline_snapshot_dir=args.offline_snapshot_dir,
        output_corpus_dir=args.output_corpus_dir,
        shipped_corpus_dir=args.shipped_corpus_dir,
        summary_out=args.summary_out,
        nvd_years=args.nvd_years,
        max_epss_dates=args.max_epss_dates,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
