# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Opt-in standalone HTTPS CMDB snapshot fetcher for VulnParse-Pin.

Fetches offline inventory snapshots from ServiceNow, Qualys CSAM, or CrowdStrike
Falcon using strictly the Python 3.11+ standard library, environment-sourced
credentials, DNS-pinned IP dialing (SSRF/rebinding defense), zero redirect
following, bounded 128 MiB streaming reads, and atomic 0o600 file writes.

Usage:
    python3 scripts/pull_cmdb_snapshot.py \\
        --provider servicenow \\
        --base-url https://acme.service-now.com \\
        --output servicenow_snapshot.json
"""

from __future__ import annotations

import argparse
import base64
import errno
import http.client
import inspect
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import sys
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlencode, urlsplit, urlunsplit
import xml.etree.ElementTree as ET
from xml.parsers import expat


SUPPORTED_PROVIDERS: Tuple[str, ...] = ("servicenow", "qualys", "crowdstrike")
QUALYS_FORMATS: Tuple[str, ...] = ("json", "xml")

MAX_RESPONSE_BYTES = 128 * 1024 * 1024  # 128 MiB hard cap
STREAM_CHUNK_BYTES = 64 * 1024
DEFAULT_TIMEOUT_SEC = 30.0
DEFAULT_SERVICENOW_TABLE = "cmdb_ci_server"
DEFAULT_PAGE_LIMIT = 1000
DEFAULT_MAX_PAGES = 100
CROWDSTRIKE_ENTITY_BATCH_SIZE = 100
SNAPSHOT_USER_AGENT = "VulnParse-Pin-CMDB-Snapshot/2.2"

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_METADATA_EXACT_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.aws.internal",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
        "metadata.internal",
    }
)
_LOCAL_EXACT_HOSTS = frozenset({"localhost"})
_LOCAL_HOST_SUFFIXES = (".local", ".localhost")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_SERVICENOW_TABLE_RE = re.compile(r"^[A-Za-z0-9_]{1,128}$")
_QUALYS_CURSOR_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

_ERR_SERVICENOW_ENV = (
    "ServiceNow authentication requires SERVICENOW_TOKEN or both "
    "SERVICENOW_USER and SERVICENOW_PASSWORD in the environment."
)
_ERR_QUALYS_ENV = (
    "Qualys authentication requires QUALYS_USERNAME and QUALYS_PASSWORD in the environment."
)
_ERR_CROWDSTRIKE_ENV = (
    "CrowdStrike authentication requires CROWDSTRIKE_CLIENT_ID and "
    "CROWDSTRIKE_CLIENT_SECRET in the environment."
)


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{val}' rejected.")


def _parse_json_strict(raw_bytes: bytes, *, context_label: str) -> Any:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{context_label} is not valid UTF-8 JSON: {exc}") from exc
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Malformed JSON in {context_label}: {exc}") from exc


def redact_url_for_log(url: str) -> str:
    """Return scheme://host[:port]/path with credentials, query strings, and fragments removed."""
    raw = str(url or "").strip()
    if not raw:
        return "<empty-url>"
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "<invalid-url>"
    if not parts.scheme or not parts.netloc:
        return "<invalid-url>"
    host_port = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme.lower(), host_port, parts.path or "", "", ""))


def _parse_ip_literal(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    bare = host.split("%", 1)[0].strip()
    if not bare:
        return None
    try:
        return ipaddress.ip_address(bare)
    except ValueError:
        try:
            return ipaddress.IPv4Address(socket.inet_aton(bare))
        except OSError:
            return None


def is_disallowed_cmdb_ip(
    ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
    *,
    allow_private_cmdb: bool = False,
) -> bool:
    """
    Return True if `ip_obj` must be blocked.

    Always blocks link-local (including 169.254.169.254 IMDS and fe80::/10),
    unspecified, multicast, and NAT64 prefixes even when `allow_private_cmdb=True`.
    By default (`allow_private_cmdb=False`), also blocks RFC1918, ULA, loopback,
    CGNAT, reserved, and non-global addresses.
    """
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and is_disallowed_cmdb_ip(
            ip_obj.ipv4_mapped, allow_private_cmdb=allow_private_cmdb
        ):
            return True
        if ip_obj.sixtofour is not None and is_disallowed_cmdb_ip(
            ip_obj.sixtofour, allow_private_cmdb=allow_private_cmdb
        ):
            return True
        if ip_obj.teredo is not None:
            for t_ip in ip_obj.teredo:
                if is_disallowed_cmdb_ip(t_ip, allow_private_cmdb=allow_private_cmdb):
                    return True
        if ip_obj in _NAT64_WELL_KNOWN or ip_obj in _NAT64_LOCAL:
            return True

    if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True

    if allow_private_cmdb:
        # On-prem opt-in permits RFC1918/ULA/CGNAT/loopback while keeping reserved blocks closed
        if ip_obj.is_reserved and not ip_obj.is_private and not ip_obj.is_loopback:
            return True
        return False

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or not ip_obj.is_global:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return False


def validate_cmdb_base_url(
    base_url: str,
    *,
    allow_private_cmdb: bool = False,
) -> Tuple[str, str, int, str]:
    """
    Validate `--base-url` syntax and static SSRF rules before any DNS or socket call.
    Returns `(normalized_base_url, host, port, base_path)`.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("CMDB base URL must be a non-empty string.")
    raw = base_url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise ValueError("CMDB base URL must not contain control characters or whitespace.")

    parts = urlsplit(raw)
    if parts.scheme.lower() != "https":
        raise ValueError(f"CMDB base URL must use https scheme (got '{parts.scheme or 'none'}').")
    if not parts.netloc:
        raise ValueError("CMDB base URL must include a host.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("CMDB base URL must not embed credentials.")
    if parts.query or parts.fragment:
        raise ValueError("CMDB base URL must not include a query string or fragment.")

    try:
        port = parts.port if parts.port is not None else 443
    except ValueError as exc:
        raise ValueError(f"CMDB base URL contains an invalid port: {exc}") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"CMDB base URL port out of range: {port}.")

    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError("CMDB base URL must include a non-empty hostname.")

    if host in _METADATA_EXACT_HOSTS:
        raise ValueError(f"CMDB host '{host}' is a blocked metadata hostname.")
    if not allow_private_cmdb:
        if host in _LOCAL_EXACT_HOSTS or host.endswith(_LOCAL_HOST_SUFFIXES):
            raise ValueError(
                f"CMDB host '{host}' is a blocked local hostname (pass --allow-private-cmdb for on-prem)."
            )

    lit_ip = _parse_ip_literal(host)
    if lit_ip is not None:
        if is_disallowed_cmdb_ip(lit_ip, allow_private_cmdb=allow_private_cmdb):
            raise ValueError(
                f"CMDB host IP '{lit_ip}' is a disallowed address "
                "(private/loopback/link-local/metadata blocked by default)."
            )
        host = lit_ip.compressed

    base_path = (parts.path or "").rstrip("/")
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if port != 443 else host_fmt
    normalized = f"https://{netloc}{base_path}"
    return normalized, host, port, base_path


def resolve_and_validate_cmdb_url(
    url: str,
    *,
    allow_private_cmdb: bool = False,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
) -> Tuple[str, int, str, Tuple[str, ...]]:
    """
    Validate a full HTTPS request URL and resolve DNS once into pinned validated IPs.
    Returns `(host, port, request_target, pinned_ips)`.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("CMDB request URL must be a non-empty string.")
    raw = url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise ValueError("CMDB request URL must not contain control characters or whitespace.")

    parts = urlsplit(raw)
    if parts.scheme.lower() != "https":
        raise ValueError(f"CMDB request URL must use https scheme (got '{parts.scheme or 'none'}').")
    if not parts.netloc:
        raise ValueError("CMDB request URL must include a host.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("CMDB request URL must not embed credentials.")
    if parts.fragment:
        raise ValueError("CMDB request URL must not include a fragment.")

    try:
        port = parts.port if parts.port is not None else 443
    except ValueError as exc:
        raise ValueError(f"CMDB request URL contains an invalid port: {exc}") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"CMDB request URL port out of range: {port}.")

    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError("CMDB request URL must include a non-empty hostname.")

    if host in _METADATA_EXACT_HOSTS:
        raise ValueError(f"CMDB host '{host}' is a blocked metadata hostname.")
    if not allow_private_cmdb:
        if host in _LOCAL_EXACT_HOSTS or host.endswith(_LOCAL_HOST_SUFFIXES):
            raise ValueError(f"CMDB host '{host}' is a blocked local hostname.")

    path = parts.path or "/"
    request_target = f"{path}?{parts.query}" if parts.query else path

    lit_ip = _parse_ip_literal(host)
    if lit_ip is not None:
        if is_disallowed_cmdb_ip(lit_ip, allow_private_cmdb=allow_private_cmdb):
            raise ValueError(f"CMDB host IP '{lit_ip}' is a disallowed address.")
        return lit_ip.compressed, port, request_target, (lit_ip.compressed,)

    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for CMDB host '{host}': {exc}") from exc

    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for CMDB host '{host}'.")

    validated_ips: List[str] = []
    seen: Set[str] = set()
    for info in infos:
        sockaddr = info[4] if isinstance(info, (tuple, list)) and len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"CMDB host '{host}' resolved to invalid IP '{raw_ip}'.") from exc
        if is_disallowed_cmdb_ip(ip_obj, allow_private_cmdb=allow_private_cmdb):
            raise ValueError(f"CMDB host '{host}' resolved to disallowed IP '{ip_obj}'.")
        comp = ip_obj.compressed
        if comp not in seen:
            seen.add(comp)
            validated_ips.append(comp)

    if not validated_ips:
        raise ValueError(f"DNS resolution returned no usable addresses for CMDB host '{host}'.")

    return host, port, request_target, tuple(validated_ips)


def _dial_pinned_ip_socket(
    pinned_ip: str,
    port: int,
    timeout: Any,
    source_address: Optional[Tuple[str, int]] = None,
    *,
    allow_private_cmdb: bool = False,
) -> socket.socket:
    """
    Dial a validated IP literal directly without calling `socket.getaddrinfo()`,
    verifying peer IP after connect to prevent DNS rebinding TOCTOU.
    """
    ip_obj = ipaddress.ip_address(str(pinned_ip).split("%", 1)[0])
    if is_disallowed_cmdb_ip(ip_obj, allow_private_cmdb=allow_private_cmdb):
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
            if peer_ip != ip_obj or is_disallowed_cmdb_ip(
                peer_ip, allow_private_cmdb=allow_private_cmdb
            ):
                raise ValueError(
                    f"Pinned socket connected to unexpected IP '{peer_ip}' (expected '{ip_obj}')."
                )
        return raw_sock
    except BaseException:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise


def _make_pinned_https_connection(
    *,
    expected_host: str,
    expected_port: int,
    pinned_ips: Sequence[str],
    timeout: float,
    allow_private_cmdb: bool,
    ssl_context: Optional[ssl.SSLContext] = None,
    dialer: Optional[Callable[..., Any]] = None,
) -> http.client.HTTPSConnection:
    ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
    if ssl_context is None and hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    pinned_tuple = tuple(pinned_ips)
    if not pinned_tuple:
        raise ValueError("Pinned HTTPS connection requires at least one validated IP.")
    norm_host = expected_host.strip().rstrip(".").lower()
    norm_port = int(expected_port)

    def _default_dial(
        ip_lit: str, port_num: int, to: Any, src_addr: Optional[Tuple[str, int]]
    ) -> socket.socket:
        return _dial_pinned_ip_socket(
            ip_lit,
            port_num,
            to,
            src_addr,
            allow_private_cmdb=allow_private_cmdb,
        )

    active_dialer = dialer if dialer is not None else _default_dial

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            conn_host = (self.host or "").strip().rstrip(".").lower()
            conn_port = int(self.port or 443)
            if conn_host != norm_host or conn_port != norm_port:
                raise ValueError(
                    f"Pinned HTTPS connection target mismatch: got {conn_host}:{conn_port}, "
                    f"expected {norm_host}:{norm_port}."
                )
            last_exc: Optional[BaseException] = None
            raw_sock: Any = None
            for ip_lit in pinned_tuple:
                ip_obj = ipaddress.ip_address(str(ip_lit).split("%", 1)[0])
                if is_disallowed_cmdb_ip(ip_obj, allow_private_cmdb=allow_private_cmdb):
                    raise ValueError(f"Refusing to dial disallowed IP '{ip_obj}'.")
                try:
                    raw_sock = active_dialer(ip_lit, norm_port, self.timeout, self.source_address)
                    peer = raw_sock.getpeername() if hasattr(raw_sock, "getpeername") else None
                    if peer:
                        peer_ip = ipaddress.ip_address(str(peer[0]).split("%", 1)[0])
                        if peer_ip != ip_obj or is_disallowed_cmdb_ip(
                            peer_ip, allow_private_cmdb=allow_private_cmdb
                        ):
                            try:
                                raw_sock.close()
                            except OSError:
                                pass
                            raise ValueError(
                                f"Pinned socket connected to unexpected IP '{peer_ip}' (expected '{ip_obj}')."
                            )
                    break
                except OSError as exc:
                    last_exc = exc
            if raw_sock is None:
                if last_exc is not None:
                    raise last_exc
                raise OSError(f"Failed to connect to any validated IP for '{norm_host}'.")

            try:
                self.sock = ctx.wrap_socket(raw_sock, server_hostname=norm_host)
            except BaseException:
                try:
                    raw_sock.close()
                except OSError:
                    pass
                raise

    return _PinnedHTTPSConnection(norm_host, norm_port, timeout=timeout, context=ctx)


def https_request_pinned(
    method: str,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[bytes] = None,
    allow_private_cmdb: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_RESPONSE_BYTES,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    dialer: Optional[Callable[..., Any]] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """
    Execute a single DNS-pinned HTTPS request with zero redirects, zero env proxies,
    strict TLS verification, and bounded 64 KiB streaming byte cap.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1 or max_bytes > MAX_RESPONSE_BYTES:
        raise ValueError(f"max_bytes must be an integer in [1, {MAX_RESPONSE_BYTES}].")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number.")
    timeout_val = float(timeout)
    if not math.isfinite(timeout_val) or timeout_val <= 0.0:
        raise ValueError("timeout must be a finite positive number.")

    host, port, request_target, pinned_ips = resolve_and_validate_cmdb_url(
        url,
        allow_private_cmdb=allow_private_cmdb,
        resolver=resolver,
    )

    host_header = f"[{host}]" if ":" in host else host
    if port != 443:
        host_header = f"{host_header}:{port}"

    req_headers: Dict[str, str] = {
        "Host": host_header,
        "User-Agent": SNAPSHOT_USER_AGENT,
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if headers:
        for hk, hv in headers.items():
            if "\r" in str(hk) or "\n" in str(hk) or "\r" in str(hv) or "\n" in str(hv):
                raise ValueError("HTTP header contains forbidden CR/LF characters.")
            req_headers[str(hk)] = str(hv)

    conn = _make_pinned_https_connection(
        expected_host=host,
        expected_port=port,
        pinned_ips=pinned_ips,
        timeout=timeout_val,
        allow_private_cmdb=allow_private_cmdb,
        ssl_context=ssl_context,
        dialer=dialer,
    )
    safe_url = redact_url_for_log(url)
    try:
        conn.request(method.upper(), request_target, body=body, headers=req_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        if status in _REDIRECT_CODES:
            raise ValueError(f"Refusing HTTP {status} redirect from {safe_url}.")
        if status < 200 or status >= 300:
            raise RuntimeError(f"CMDB request to {safe_url} failed with HTTP {status}.")

        raw_cl = resp.getheader("Content-Length")
        if raw_cl is not None:
            try:
                cl_int = int(raw_cl.strip())
            except ValueError:
                cl_int = -1
            if cl_int > max_bytes:
                raise ValueError(
                    f"CMDB response from {safe_url} Content-Length {cl_int} exceeds {max_bytes} byte cap."
                )

        chunks: List[bytes] = []
        total_read = 0
        while True:
            read_sz = min(STREAM_CHUNK_BYTES, max_bytes - total_read + 1)
            chunk = resp.read(read_sz)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise ValueError(
                    f"CMDB response from {safe_url} exceeded {max_bytes} byte cap."
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _read_env_value(environ: Mapping[str, str], env_key: str) -> str:
    raw = str(environ.get(env_key, "") or "").strip()
    if "\r" in raw or "\n" in raw or "\x00" in raw:
        raise ValueError("Environment credential contains forbidden control characters.")
    return raw


def _basic_auth_header(principal: str, credential: str) -> str:
    raw = f"{principal}:{credential}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _normalize_xml_head_utf8(raw_bytes: bytes) -> bytes:
    """Decode the full bounded XML response payload to UTF-8 for fail-closed DTD/ENTITY inspection."""
    sample = raw_bytes
    try:
        if sample.startswith(b"\xef\xbb\xbf"):
            return sample[3:].lstrip()
        if sample.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            return sample.decode("utf-32", errors="strict").encode("utf-8").lstrip()
        if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
            return sample.decode("utf-16", errors="strict").encode("utf-8").lstrip()
        # Detect BOM-less UTF-16LE / UTF-16BE XML prologs
        pos = 0
        while pos + 1 < len(sample) and sample[pos : pos + 2] in (b" \x00", b"\t\x00", b"\n\x00", b"\r\x00"):
            pos += 2
        if pos + 1 < len(sample) and sample[pos : pos + 2] == b"<\x00":
            return sample.decode("utf-16-le", errors="strict").encode("utf-8").lstrip()
        pos = 0
        while pos + 1 < len(sample) and sample[pos : pos + 2] in (b"\x00 ", b"\x00\t", b"\x00\n", b"\x00\r"):
            pos += 2
        if pos + 1 < len(sample) and sample[pos : pos + 2] == b"\x00<":
            return sample.decode("utf-16-be", errors="strict").encode("utf-8").lstrip()
    except UnicodeDecodeError as exc:
        raise ValueError(f"Malformed encoded XML snapshot response: {exc}") from exc
    return sample.lstrip()


def _scan_xml_bytes_fail_closed(stripped: bytes) -> None:
    """Single-pass lexical byte scanner rejecting unclosed constructs and <!DOCTYPE/<!ENTITY declarations."""
    i = 0
    n = len(stripped)
    while i < n:
        lt = stripped.find(b"<", i)
        if lt == -1:
            break
        if stripped.startswith(b"<!--", lt):
            end = stripped.find(b"-->", lt + 4)
            if end == -1:
                raise ValueError("Qualys XML snapshot response contains unclosed XML comment.")
            i = end + 3
            continue
        if stripped.startswith(b"<![CDATA[", lt):
            end = stripped.find(b"]]>", lt + 9)
            if end == -1:
                raise ValueError("Qualys XML snapshot response contains unclosed CDATA section.")
            i = end + 3
            continue
        if stripped.startswith(b"<?", lt):
            end = stripped.find(b"?>", lt + 2)
            if end == -1:
                raise ValueError(
                    "Qualys XML snapshot response contains unclosed XML processing instruction."
                )
            i = end + 2
            continue
        if stripped.startswith(b"<!", lt):
            raise ValueError(
                "Qualys XML snapshot response contains forbidden <!DOCTYPE>/<!ENTITY> markup."
            )
        i = lt + 1


def _validate_xml_with_expat_fail_closed(raw_bytes: bytes) -> None:
    """Validate exact XML bytes with Expat handlers aborting on any DTD/entity/notation declaration."""
    parser = expat.ParserCreate()

    def _reject_dtd(*_args: Any, **_kwargs: Any) -> Any:
        raise ValueError(
            "Qualys XML snapshot response contains forbidden <!DOCTYPE>/<!ENTITY> markup."
        )

    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.NotationDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = _reject_dtd
    try:
        parser.Parse(raw_bytes, True)
    except ValueError:
        raise
    except expat.ExpatError as exc:
        raise ValueError(f"Malformed Qualys XML response: {exc}") from exc


def _validate_qualys_xml_bytes(raw_bytes: bytes) -> None:
    stripped = _normalize_xml_head_utf8(raw_bytes)
    if b"\x00" in stripped:
        raise ValueError("Qualys XML snapshot response contains forbidden NUL byte.")
    if not stripped.startswith(b"<"):
        raise ValueError("Qualys XML snapshot response does not start with XML markup.")
    _scan_xml_bytes_fail_closed(stripped)
    _validate_xml_with_expat_fail_closed(raw_bytes)


def fetch_servicenow_snapshot(
    base_url: str,
    *,
    table: str = DEFAULT_SERVICENOW_TABLE,
    limit: int = DEFAULT_PAGE_LIMIT,
    max_pages: int = DEFAULT_MAX_PAGES,
    allow_private_cmdb: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_RESPONSE_BYTES,
    environ: Optional[Mapping[str, str]] = None,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    dialer: Optional[Callable[..., Any]] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """Fetch ServiceNow CMDB Table API snapshot as UTF-8 JSON bytes."""
    env = os.environ if environ is None else environ
    norm_base, _, _, _ = validate_cmdb_base_url(base_url, allow_private_cmdb=allow_private_cmdb)

    clean_table = str(table or "").strip()
    if not _SERVICENOW_TABLE_RE.fullmatch(clean_table):
        raise ValueError(f"Invalid ServiceNow table name: {table!r}.")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 10000:
        raise ValueError("limit must be an integer between 1 and 10000.")
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1 or max_pages > 1000:
        raise ValueError("max_pages must be an integer between 1 and 1000.")

    bearer_val = _read_env_value(env, "SERVICENOW_TOKEN")
    user_val = _read_env_value(env, "SERVICENOW_USER")
    pass_val = _read_env_value(env, "SERVICENOW_PASSWORD")

    if bearer_val:
        auth_header = f"Bearer {bearer_val}"
    elif user_val and pass_val:
        auth_header = _basic_auth_header(user_val, pass_val)
    else:
        raise ValueError(_ERR_SERVICENOW_ENV)

    all_records: List[Any] = []
    cumulative_bytes = 0

    for page_idx in range(max_pages):
        offset = page_idx * limit
        query = urlencode(
            {
                "sysparm_display_value": "all",
                "sysparm_limit": str(limit),
                "sysparm_offset": str(offset),
            }
        )
        req_url = f"{norm_base}/api/now/table/{clean_table}?{query}"
        remaining_cap = max_bytes - cumulative_bytes
        if remaining_cap < 1:
            raise ValueError(f"Cumulative ServiceNow snapshot exceeded {max_bytes} byte cap.")

        raw = https_request_pinned(
            "GET",
            req_url,
            headers={"Accept": "application/json", "Authorization": auth_header},
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=remaining_cap,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )
        cumulative_bytes += len(raw)
        payload = _parse_json_strict(raw, context_label="ServiceNow response")
        if not isinstance(payload, dict) or not isinstance(payload.get("result"), list):
            raise ValueError("ServiceNow response missing expected 'result' list.")
        page_rows = payload["result"]
        all_records.extend(page_rows)
        if len(page_rows) < limit:
            break
    else:
        print(
            f"[WARNING] ServiceNow snapshot reached --max-pages={max_pages} cap; results may be truncated.",
            file=sys.stderr,
        )

    rendered = (json.dumps({"result": all_records}, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if len(rendered) > max_bytes:
        raise ValueError(f"Serialized ServiceNow snapshot exceeds {max_bytes} byte cap.")
    return rendered


def _qualys_is_truthy(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    return False


def _xml_local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _validate_qualys_cursor(raw_cursor: Any, *, seen_cursors: Set[str]) -> str:
    if isinstance(raw_cursor, bool) or raw_cursor is None:
        raise RuntimeError(
            "Qualys response indicated hasMoreRecords=true without a valid lastSeenAssetId/lastId cursor."
        )
    cursor = str(raw_cursor).strip()
    if not cursor or not _QUALYS_CURSOR_RE.fullmatch(cursor):
        raise RuntimeError(
            "Qualys response returned an invalid pagination cursor for lastSeenAssetId/lastId."
        )
    if cursor in seen_cursors:
        raise RuntimeError(
            f"Qualys pagination cursor did not advance (repeated cursor '{cursor}')."
        )
    return cursor


def _extract_qualys_json_page(
    parsed: Any,
) -> Tuple[bool, Optional[Any], List[Any]]:
    if not isinstance(parsed, dict) or not isinstance(parsed.get("ServiceResponse"), dict):
        return False, None, []
    sr = parsed["ServiceResponse"]
    resp_code = sr.get("responseCode")
    if isinstance(resp_code, str) and resp_code.strip() and resp_code.strip().upper() != "SUCCESS":
        raise RuntimeError(f"Qualys API returned error responseCode={resp_code.strip()!r}.")

    has_more = _qualys_is_truthy(sr.get("hasMoreRecords")) or _qualys_is_truthy(sr.get("hasMore"))
    raw_cursor = sr.get("lastSeenAssetId")
    if raw_cursor is None or (isinstance(raw_cursor, str) and not raw_cursor.strip()):
        raw_cursor = sr.get("lastId")

    data = sr.get("data")
    page_items: List[Any] = []
    if isinstance(data, list):
        page_items = list(data)
    elif isinstance(data, dict):
        ha = data.get("HostAsset")
        if isinstance(ha, list):
            page_items = [{"HostAsset": item} for item in ha]
        elif isinstance(ha, dict):
            page_items = [{"HostAsset": ha}]
        else:
            page_items = [data]

    if (raw_cursor is None or (isinstance(raw_cursor, str) and not raw_cursor.strip())) and has_more and page_items:
        last_item = page_items[-1]
        if isinstance(last_item, dict):
            inner = last_item.get("HostAsset") if isinstance(last_item.get("HostAsset"), dict) else last_item
            if isinstance(inner, dict) and inner.get("id") is not None:
                raw_cursor = inner.get("id")

    return has_more, raw_cursor, page_items


def _extract_qualys_xml_page(
    raw_bytes: bytes,
) -> Tuple[bool, Optional[str], List[ET.Element]]:
    _validate_qualys_xml_bytes(raw_bytes)
    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Qualys XML response: {exc}") from exc

    if _xml_local_name(root.tag) != "ServiceResponse":
        return False, None, []

    has_more = False
    raw_cursor: Optional[str] = None
    fallback_last_id: Optional[str] = None
    page_elements: List[ET.Element] = []

    for child in list(root):
        cname = _xml_local_name(child.tag)
        ctext = (child.text or "").strip()
        if cname == "responseCode" and ctext and ctext.upper() != "SUCCESS":
            raise RuntimeError(f"Qualys API returned error responseCode={ctext!r}.")
        elif cname in ("hasMoreRecords", "hasMore"):
            has_more = _qualys_is_truthy(ctext)
        elif cname == "lastSeenAssetId" and ctext:
            raw_cursor = ctext
        elif cname == "lastId" and ctext and raw_cursor is None:
            fallback_last_id = ctext
        elif cname == "data":
            page_elements.extend(list(child))

    if raw_cursor is None:
        raw_cursor = fallback_last_id

    if raw_cursor is None and has_more and page_elements:
        last_el = page_elements[-1]
        for sub in list(last_el):
            if _xml_local_name(sub.tag) == "id" and (sub.text or "").strip():
                raw_cursor = (sub.text or "").strip()
                break

    return has_more, raw_cursor, page_elements


def fetch_qualys_snapshot(
    base_url: str,
    *,
    output_format: str = "json",
    limit: int = DEFAULT_PAGE_LIMIT,
    max_pages: int = DEFAULT_MAX_PAGES,
    allow_private_cmdb: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_RESPONSE_BYTES,
    environ: Optional[Mapping[str, str]] = None,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    dialer: Optional[Callable[..., Any]] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """Fetch paginated Qualys CSAM HostAsset API snapshot as UTF-8 JSON or XML bytes."""
    env = os.environ if environ is None else environ
    norm_base, _, _, _ = validate_cmdb_base_url(base_url, allow_private_cmdb=allow_private_cmdb)

    fmt = str(output_format or "json").strip().lower()
    if fmt not in QUALYS_FORMATS:
        raise ValueError(f"Unsupported Qualys format '{output_format}'. Expected one of: {', '.join(QUALYS_FORMATS)}.")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 10000:
        raise ValueError("limit must be an integer between 1 and 10000.")
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1 or max_pages > 1000:
        raise ValueError("max_pages must be an integer between 1 and 1000.")

    user_val = _read_env_value(env, "QUALYS_USERNAME")
    pass_val = _read_env_value(env, "QUALYS_PASSWORD")
    if not user_val or not pass_val:
        raise ValueError(_ERR_QUALYS_ENV)

    req_url = f"{norm_base}/qps/rest/2.0/search/am/hostasset"
    auth_header = _basic_auth_header(user_val, pass_val)
    if fmt == "json":
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Requested-With": "VulnParse-Pin-CMDB-Snapshot",
            "Authorization": auth_header,
        }
    else:
        headers = {
            "Accept": "application/xml",
            "Content-Type": "application/xml",
            "X-Requested-With": "VulnParse-Pin-CMDB-Snapshot",
            "Authorization": auth_header,
        }

    cumulative_bytes = 0
    last_seen_id: Optional[str] = None
    seen_cursors: Set[str] = set()
    all_json_items: List[Any] = []
    all_xml_elements: List[ET.Element] = []

    for page_idx in range(max_pages):
        remaining_cap = max_bytes - cumulative_bytes
        if remaining_cap < 1:
            raise ValueError(f"Cumulative Qualys snapshot exceeded {max_bytes} byte cap.")

        if fmt == "json":
            sr_req: Dict[str, Any] = {"preferences": {"limitResults": limit}}
            if last_seen_id is not None:
                sr_req["filters"] = {
                    "Criteria": [
                        {
                            "field": "id",
                            "operator": "GREATER",
                            "value": last_seen_id,
                        }
                    ]
                }
            body = json.dumps({"ServiceRequest": sr_req}, allow_nan=False).encode("utf-8")
        else:
            if last_seen_id is not None:
                body = (
                    f"<ServiceRequest><preferences><limitResults>{limit}</limitResults></preferences>"
                    f'<filters><Criteria field="id" operator="GREATER">{last_seen_id}</Criteria></filters>'
                    "</ServiceRequest>"
                ).encode("utf-8")
            else:
                body = (
                    f"<ServiceRequest><preferences><limitResults>{limit}</limitResults></preferences></ServiceRequest>"
                ).encode("utf-8")

        raw = https_request_pinned(
            "POST",
            req_url,
            headers=headers,
            body=body,
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=remaining_cap,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )
        cumulative_bytes += len(raw)

        if fmt == "json":
            parsed = _parse_json_strict(raw, context_label="Qualys JSON response")
            has_more, raw_cursor, page_items = _extract_qualys_json_page(parsed)
            if page_idx == 0 and not has_more:
                rendered = (json.dumps(parsed, indent=2, allow_nan=False) + "\n").encode("utf-8")
                if len(rendered) > max_bytes:
                    raise ValueError(f"Serialized Qualys JSON snapshot exceeds {max_bytes} byte cap.")
                return rendered
            all_json_items.extend(page_items)
            if not has_more:
                break
            if page_idx + 1 < max_pages:
                next_cursor = _validate_qualys_cursor(raw_cursor, seen_cursors=seen_cursors)
                seen_cursors.add(next_cursor)
                last_seen_id = next_cursor
        else:
            _validate_qualys_xml_bytes(raw)
            has_more, raw_cursor, page_elements = _extract_qualys_xml_page(raw)
            if page_idx == 0 and not has_more:
                return raw
            all_xml_elements.extend(page_elements)
            if not has_more:
                break
            if page_idx + 1 < max_pages:
                next_cursor = _validate_qualys_cursor(raw_cursor, seen_cursors=seen_cursors)
                seen_cursors.add(next_cursor)
                last_seen_id = next_cursor
    else:
        print(
            f"[WARNING] Qualys snapshot reached --max-pages={max_pages} cap; results may be truncated.",
            file=sys.stderr,
        )

    if fmt == "json":
        merged_payload = {
            "ServiceResponse": {
                "responseCode": "SUCCESS",
                "count": len(all_json_items),
                "hasMoreRecords": "false",
                "data": all_json_items,
            }
        }
        rendered = (json.dumps(merged_payload, indent=2, allow_nan=False) + "\n").encode("utf-8")
        if len(rendered) > max_bytes:
            raise ValueError(f"Serialized Qualys JSON snapshot exceeds {max_bytes} byte cap.")
        return rendered

    merged_root = ET.Element("ServiceResponse")
    rc_el = ET.SubElement(merged_root, "responseCode")
    rc_el.text = "SUCCESS"
    cnt_el = ET.SubElement(merged_root, "count")
    cnt_el.text = str(len(all_xml_elements))
    more_el = ET.SubElement(merged_root, "hasMoreRecords")
    more_el.text = "false"
    data_el = ET.SubElement(merged_root, "data")
    for child in all_xml_elements:
        data_el.append(child)
    rendered_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        + ET.tostring(merged_root, encoding="utf-8")
        + b"\n"
    )
    if len(rendered_xml) > max_bytes:
        raise ValueError(f"Serialized Qualys XML snapshot exceeds {max_bytes} byte cap.")
    return rendered_xml


def fetch_crowdstrike_snapshot(
    base_url: str,
    *,
    limit: int = DEFAULT_PAGE_LIMIT,
    max_pages: int = DEFAULT_MAX_PAGES,
    allow_private_cmdb: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_RESPONSE_BYTES,
    environ: Optional[Mapping[str, str]] = None,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    dialer: Optional[Callable[..., Any]] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> bytes:
    """
    Fetch CrowdStrike Falcon host inventory via OAuth2 token exchange,
    `/devices/queries/devices/v1`, and `/devices/entities/devices/v2`.
    """
    env = os.environ if environ is None else environ
    norm_base, _, _, _ = validate_cmdb_base_url(base_url, allow_private_cmdb=allow_private_cmdb)

    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 5000:
        raise ValueError("limit must be an integer between 1 and 5000.")
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1 or max_pages > 1000:
        raise ValueError("max_pages must be an integer between 1 and 1000.")

    cid_val = _read_env_value(env, "CROWDSTRIKE_CLIENT_ID")
    csec_val = _read_env_value(env, "CROWDSTRIKE_CLIENT_SECRET")
    if not cid_val or not csec_val:
        raise ValueError(_ERR_CROWDSTRIKE_ENV)

    # Step 1: OAuth2 client_credentials exchange
    oauth_url = f"{norm_base}/oauth2/token"
    oauth_body = urlencode({"client_id": cid_val, "client_secret": csec_val}).encode("utf-8")
    oauth_raw = https_request_pinned(
        "POST",
        oauth_url,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=oauth_body,
        allow_private_cmdb=allow_private_cmdb,
        timeout=timeout,
        max_bytes=min(max_bytes, 1024 * 1024),
        resolver=resolver,
        dialer=dialer,
        ssl_context=ssl_context,
    )
    oauth_payload = _parse_json_strict(oauth_raw, context_label="CrowdStrike OAuth2 response")
    if not isinstance(oauth_payload, dict):
        raise ValueError("CrowdStrike OAuth2 response must be a JSON object.")
    bearer_val = str(oauth_payload.get("access_token") or "").strip()
    if not bearer_val or "\r" in bearer_val or "\n" in bearer_val:
        raise ValueError("CrowdStrike OAuth2 response missing valid access credential.")
    auth_header = f"Bearer {bearer_val}"

    # Step 2: Query device IDs (paginated)
    device_ids: List[str] = []
    seen_ids: Set[str] = set()
    offset: Optional[str] = None
    cumulative_bytes = 0

    for _ in range(max_pages):
        params: Dict[str, str] = {"limit": str(limit)}
        if offset:
            params["offset"] = offset
        query_url = f"{norm_base}/devices/queries/devices/v1?{urlencode(params)}"
        remaining_cap = max_bytes - cumulative_bytes
        if remaining_cap < 1:
            raise ValueError(f"Cumulative CrowdStrike snapshot exceeded {max_bytes} byte cap.")

        q_raw = https_request_pinned(
            "GET",
            query_url,
            headers={"Accept": "application/json", "Authorization": auth_header},
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=remaining_cap,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )
        cumulative_bytes += len(q_raw)
        q_payload = _parse_json_strict(q_raw, context_label="CrowdStrike device query response")
        if not isinstance(q_payload, dict) or not isinstance(q_payload.get("resources"), list):
            raise ValueError("CrowdStrike device query response missing expected 'resources' list.")
        page_ids = [str(x).strip() for x in q_payload["resources"] if isinstance(x, str) and str(x).strip()]
        if not page_ids and isinstance(q_payload.get("errors"), list) and q_payload["errors"]:
            raise RuntimeError(
                f"CrowdStrike device query returned {len(q_payload['errors'])} API error(s)."
            )
        for did in page_ids:
            if did not in seen_ids:
                seen_ids.add(did)
                device_ids.append(did)

        meta = q_payload.get("meta") if isinstance(q_payload.get("meta"), dict) else {}
        pagination = meta.get("pagination") if isinstance(meta.get("pagination"), dict) else {}
        next_offset = pagination.get("offset")
        total_val = pagination.get("total")
        if not page_ids or len(page_ids) < limit:
            break
        if isinstance(total_val, int) and len(device_ids) >= total_val:
            break
        if next_offset is None or str(next_offset).strip() == "" or str(next_offset) == str(offset):
            break
        offset = str(next_offset).strip()
    else:
        print(
            f"[WARNING] CrowdStrike device query reached --max-pages={max_pages} cap; results may be truncated.",
            file=sys.stderr,
        )

    # Step 3: Fetch device entities in batches
    all_entities: List[Any] = []
    entities_url = f"{norm_base}/devices/entities/devices/v2"
    for start in range(0, len(device_ids), CROWDSTRIKE_ENTITY_BATCH_SIZE):
        batch = device_ids[start : start + CROWDSTRIKE_ENTITY_BATCH_SIZE]
        remaining_cap = max_bytes - cumulative_bytes
        if remaining_cap < 1:
            raise ValueError(f"Cumulative CrowdStrike snapshot exceeded {max_bytes} byte cap.")
        req_body = json.dumps({"ids": batch}, allow_nan=False).encode("utf-8")
        e_raw = https_request_pinned(
            "POST",
            entities_url,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": auth_header,
            },
            body=req_body,
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=remaining_cap,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )
        cumulative_bytes += len(e_raw)
        e_payload = _parse_json_strict(e_raw, context_label="CrowdStrike device entities response")
        if not isinstance(e_payload, dict) or not isinstance(e_payload.get("resources"), list):
            raise ValueError("CrowdStrike device entities response missing expected 'resources' list.")
        e_errors = e_payload.get("errors")
        if isinstance(e_errors, list) and e_errors:
            raise RuntimeError(
                f"CrowdStrike device entities returned {len(e_errors)} API error(s)."
            )
        if e_errors is not None and not isinstance(e_errors, list):
            raise RuntimeError("CrowdStrike device entities returned unexpected API error payload.")
        all_entities.extend(e_payload["resources"])

    rendered = (json.dumps({"resources": all_entities}, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if len(rendered) > max_bytes:
        raise ValueError(f"Serialized CrowdStrike snapshot exceeds {max_bytes} byte cap.")
    return rendered


_UMASK_LOCK = threading.Lock()
_DARWIN_ROOT_SYMLINK_TARGETS: Dict[str, Tuple[str, str]] = {
    "/var": ("private/var", "/private/var"),
    "/tmp": ("private/tmp", "/private/tmp"),
    "/etc": ("private/etc", "/private/etc"),
}


def _is_trusted_darwin_root_symlink(cur: Path, st: os.stat_result) -> Optional[Path]:
    """
    Recognize macOS's three immutable Signed System Volume root symlinks
    (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`)
    strictly when running on Darwin, owned by root (uid 0), and resolving
    to a root-owned non-symlink directory under `/private`.
    """
    if sys.platform != "darwin" or not stat.S_ISLNK(st.st_mode):
        return None
    expected = _DARWIN_ROOT_SYMLINK_TARGETS.get(cur.as_posix())
    if expected is None or getattr(st, "st_uid", -1) != 0:
        return None
    expected_rel, expected_abs = expected
    try:
        link_target = os.readlink(cur)
        if link_target not in (expected_rel, expected_abs):
            return None
        target_path = Path(expected_abs)
        target_st = os.lstat(target_path)
    except OSError:
        return None
    if (
        stat.S_ISLNK(target_st.st_mode)
        or not stat.S_ISDIR(target_st.st_mode)
        or getattr(target_st, "st_uid", -1) != 0
    ):
        return None
    return target_path


def _check_no_symlinks_in_path(path: Path, *, label: str = "Snapshot output") -> None:
    """Walk every raw path segment (before collapsing '..') and fail closed on any symlink or loop."""
    raw = str(path)
    if "\x00" in raw or not raw.strip():
        raise ValueError(f"{label} path must be non-empty and must not contain NUL bytes.")
    expanded = path.expanduser()
    if not expanded.is_absolute():
        expanded = Path(os.getcwd()) / expanded

    anchor = Path(expanded.anchor) if expanded.anchor else Path("/")
    parts = expanded.parts[1:] if expanded.anchor else expanded.parts
    cur = anchor
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        try:
            st = os.lstat(str(cur))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop in {label} path: {cur}") from exc
            raise ValueError(f"Could not inspect {label} path for symlinks: {cur}") from exc
        if stat.S_ISLNK(st.st_mode):
            darwin_target = _is_trusted_darwin_root_symlink(cur, st)
            if darwin_target is not None:
                cur = darwin_target
                continue
            raise ValueError(f"Refusing symlink in {label} path: {cur}")


def _dir_fd_supported(fn: Any) -> bool:
    if fn in os.supports_dir_fd:
        return True
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "dir_fd" in params


def _lstat_supports_dir_fd(lstat_fn: Any) -> bool:
    return _dir_fd_supported(lstat_fn)


def _replace_supports_dir_fd(replace_fn: Any) -> bool:
    if replace_fn in os.supports_dir_fd:
        return True
    try:
        params = inspect.signature(replace_fn).parameters
    except (TypeError, ValueError):
        return False
    if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()):
        return True
    return "src_dir_fd" in params and "dst_dir_fd" in params


def _mkdir_parents_pinned_snapshot(dir_path: Path, *, mode: int = 0o700) -> Path:
    """Create missing snapshot parent directories one segment at a time via O_DIRECTORY | O_NOFOLLOW dir_fd."""
    abs_p = Path(os.path.normpath(os.path.abspath(str(dir_path))))
    _check_no_symlinks_in_path(abs_p, label="Snapshot output parent")
    if (
        os.name != "posix"
        or not _dir_fd_supported(os.mkdir)
        or not _dir_fd_supported(os.open)
        or not hasattr(os, "O_DIRECTORY")
    ):
        if not abs_p.exists():
            missing: List[Path] = []
            probe = abs_p
            while not os.path.lexists(str(probe)):
                missing.append(probe)
                if probe.parent == probe:
                    break
                probe = probe.parent
            for anc in reversed(missing):
                _check_no_symlinks_in_path(anc, label="Snapshot output parent")
                if os.name == "posix":
                    with _UMASK_LOCK:
                        old_umask = os.umask(0o777 & ~mode)
                        try:
                            try:
                                os.mkdir(str(anc), mode)
                            except FileExistsError:
                                pass
                        finally:
                            os.umask(old_umask)
                else:
                    try:
                        os.mkdir(str(anc), mode)
                    except FileExistsError:
                        pass
        _check_no_symlinks_in_path(abs_p, label="Snapshot output parent")
        if not abs_p.is_dir():
            raise ValueError(f"Snapshot output parent must be a non-symlink directory: {abs_p}")
        return abs_p
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    parts = abs_p.parts
    if not parts or parts[0] != os.sep:
        raise ValueError(f"Snapshot output parent must be an absolute POSIX path: {abs_p}")
    cur_fd = os.open(os.sep, dir_flags)
    try:
        for idx, seg in enumerate(parts[1:]):
            if not seg or seg in (".", ".."):
                continue
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                with _UMASK_LOCK:
                    old_umask = os.umask(0o777 & ~mode)
                    try:
                        try:
                            os.mkdir(seg, mode, dir_fd=cur_fd)
                        except FileExistsError:
                            pass
                    finally:
                        os.umask(old_umask)
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise ValueError(
                            f"Snapshot output parent must be a non-symlink directory: {abs_p}"
                        ) from exc
                    raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR) and idx == 0:
                    top_p = Path(os.sep) / seg
                    st_top = os.lstat(str(top_p))
                    darwin_p = _is_trusted_darwin_root_symlink(top_p, st_top)
                    if darwin_p is not None:
                        next_fd = _open_darwin_trusted_root_fd_snapshot(darwin_p, dir_flags)
                    else:
                        raise ValueError(
                            f"Snapshot output parent must be a non-symlink directory: {top_p}"
                        ) from exc
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(
                        f"Snapshot output parent must be a non-symlink directory: {abs_p}"
                    ) from exc
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
    finally:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
    _check_no_symlinks_in_path(abs_p, label="Snapshot output parent")
    return abs_p


def _open_darwin_trusted_root_fd_snapshot(darwin_p: Path, dir_flags: int) -> int:
    """Open a trusted macOS root symlink target (e.g. /private/var) segment-by-segment."""
    sub_fd = os.open(os.sep, dir_flags)
    try:
        for dseg in darwin_p.parts[1:]:
            if not dseg or dseg in (".", ".."):
                continue
            n_fd = os.open(dseg, dir_flags, dir_fd=sub_fd)
            os.close(sub_fd)
            sub_fd = n_fd
    except BaseException:
        try:
            os.close(sub_fd)
        except OSError:
            pass
        raise
    return sub_fd


def _open_dir_pinned_nofollow_snapshot(
    dir_path: Path,
    *,
    label: str = "Snapshot output parent",
) -> int:
    """Open `dir_path` segment-by-segment with O_RDONLY | O_DIRECTORY | O_NOFOLLOW from `/`."""
    raw = Path(dir_path).expanduser()
    _check_no_symlinks_in_path(raw, label=label)
    abs_p = Path(os.path.normpath(os.path.abspath(str(raw))))
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if (
        os.name != "posix"
        or not hasattr(os, "O_DIRECTORY")
        or not _lstat_supports_dir_fd(os.open)
    ):
        st_p = os.lstat(str(abs_p))
        open_p = abs_p
        if stat.S_ISLNK(st_p.st_mode):
            darwin_p = _is_trusted_darwin_root_symlink(abs_p, st_p)
            if darwin_p is None:
                raise ValueError(f"{label} must be a non-symlink directory: {abs_p}")
            open_p = darwin_p
        elif not stat.S_ISDIR(st_p.st_mode):
            raise ValueError(f"{label} must be a non-symlink directory: {abs_p}")
        try:
            return os.open(str(open_p), dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError(f"{label} must be a non-symlink directory: {abs_p}") from exc
            raise

    parts = abs_p.parts
    if not parts or parts[0] != os.sep:
        raise ValueError(f"Expected absolute POSIX path for {label}: {abs_p}")

    cur_fd = os.open(os.sep, dir_flags)
    try:
        for idx, seg in enumerate(parts[1:]):
            if not seg or seg in (".", ".."):
                continue
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR) and idx == 0:
                    top_p = Path(os.sep) / seg
                    st_top = os.lstat(str(top_p))
                    darwin_p = _is_trusted_darwin_root_symlink(top_p, st_top)
                    if darwin_p is not None:
                        next_fd = _open_darwin_trusted_root_fd_snapshot(darwin_p, dir_flags)
                    else:
                        raise ValueError(f"{label} must be a non-symlink directory: {top_p}") from exc
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"{label} must be a non-symlink directory: {abs_p}") from exc
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
        raise
    return cur_fd


def atomic_write_snapshot_bytes(
    output_path: Union[Path, str],
    data: bytes,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Path:
    """
    Atomically write snapshot bytes with O_NOFOLLOW, 0o600 permissions,
    symlink rejection across target & parents, and bounded size enforcement.
    """
    if output_path is None:
        raise ValueError("Snapshot output path must not be None.")
    raw_str = str(output_path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError("Snapshot output path must be non-empty without NUL bytes.")
    if len(data) > max_bytes:
        raise ValueError(f"Snapshot payload size {len(data)} exceeds {max_bytes} byte cap.")

    target = Path(raw_str).expanduser()
    _check_no_symlinks_in_path(target, label="Snapshot output")

    if os.path.lexists(str(target)):
        st_existing = os.lstat(str(target))
        if stat.S_ISLNK(st_existing.st_mode):
            raise ValueError(f"Refusing symlink Snapshot output: {target}")
        if not stat.S_ISREG(st_existing.st_mode):
            raise ValueError(f"Refusing non-regular Snapshot output: {target}")
        if os.name == "posix" and int(getattr(st_existing, "st_nlink", 1)) > 1:
            raise ValueError(
                f"Refusing hardlinked Snapshot output (st_nlink={st_existing.st_nlink}): {target}"
            )

    parent = target.parent
    if not os.path.lexists(str(parent)):
        _mkdir_parents_pinned_snapshot(parent, mode=0o700)
    else:
        st_parent = os.lstat(str(parent))
        if stat.S_ISLNK(st_parent.st_mode):
            darwin_parent = _is_trusted_darwin_root_symlink(parent, st_parent)
            if darwin_parent is None:
                raise ValueError(f"Snapshot output parent must be a non-symlink directory: {parent}")
            parent = darwin_parent
        elif not stat.S_ISDIR(st_parent.st_mode):
            raise ValueError(f"Snapshot output parent must be a non-symlink directory: {parent}")

    _check_no_symlinks_in_path(target, label="Snapshot output")

    tmp_name = f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = parent / tmp_name
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW

    parent_dir_fd = -1
    if os.name == "posix":
        parent_dir_fd = _open_dir_pinned_nofollow_snapshot(target.parent, label="Snapshot output parent")

    fd = -1
    tmp_created = False
    tmp_unlink = True
    try:
        parent_st_orig = os.fstat(parent_dir_fd) if parent_dir_fd >= 0 else None
        if os.name == "posix":
            with _UMASK_LOCK:
                prev_umask = os.umask(0o077)
                try:
                    if parent_dir_fd >= 0 and _dir_fd_supported(os.open):
                        fd = os.open(tmp_name, open_flags, 0o600, dir_fd=parent_dir_fd)
                    else:
                        fd = os.open(str(tmp_path), open_flags, 0o600)
                finally:
                    os.umask(prev_umask)
        else:
            fd = os.open(str(tmp_path), open_flags, 0o600)
        tmp_created = True
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise ValueError(f"Refusing non-regular temp snapshot file: {tmp_path}")
        if os.name == "posix" and int(getattr(st_fd, "st_nlink", 1)) > 1:
            raise ValueError(f"Refusing hardlinked temp snapshot file (st_nlink={st_fd.st_nlink}): {tmp_path}")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

        _check_no_symlinks_in_path(target, label="Snapshot output")
        if parent_st_orig is not None:
            chk_fd = _open_dir_pinned_nofollow_snapshot(target.parent, label="Snapshot output parent")
            try:
                st_cur_parent = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if not stat.S_ISDIR(st_cur_parent.st_mode):
                raise ValueError(f"Refusing symlink or non-directory Snapshot output parent: {parent}")
            if (st_cur_parent.st_dev, st_cur_parent.st_ino) != (parent_st_orig.st_dev, parent_st_orig.st_ino):
                raise ValueError(
                    f"Refusing atomic replace because Snapshot output parent directory changed mid-write: {parent}"
                )
        st_pre: Optional[os.stat_result] = None
        if parent_dir_fd >= 0 and _lstat_supports_dir_fd(os.lstat):
            try:
                st_pre = os.lstat(target.name, dir_fd=parent_dir_fd)
            except FileNotFoundError:
                st_pre = None
        elif os.path.lexists(str(target)):
            st_pre = os.lstat(str(target))
        if st_pre is not None:
            if stat.S_ISLNK(st_pre.st_mode):
                raise ValueError(f"Refusing symlink Snapshot output: {target}")
            if not stat.S_ISREG(st_pre.st_mode):
                raise ValueError(f"Refusing non-regular Snapshot output: {target}")
            if os.name == "posix" and int(getattr(st_pre, "st_nlink", 1)) > 1:
                raise ValueError(
                    f"Refusing hardlinked Snapshot output (st_nlink={st_pre.st_nlink}): {target}"
                )
        if parent_dir_fd >= 0 and _replace_supports_dir_fd(os.replace):
            os.replace(tmp_name, target.name, src_dir_fd=parent_dir_fd, dst_dir_fd=parent_dir_fd)
        else:
            os.replace(str(tmp_path), str(target))
        tmp_unlink = False
        if parent_dir_fd >= 0:
            try:
                os.fsync(parent_dir_fd)
            except OSError:
                pass
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_created and tmp_unlink:
            if parent_dir_fd >= 0 and _dir_fd_supported(os.unlink):
                try:
                    os.unlink(tmp_name, dir_fd=parent_dir_fd)
                except OSError:
                    pass
            elif os.path.lexists(str(tmp_path)):
                try:
                    os.unlink(str(tmp_path))
                except OSError:
                    pass
        raise
    finally:
        if parent_dir_fd >= 0:
            try:
                os.close(parent_dir_fd)
            except OSError:
                pass

    return target


def pull_cmdb_snapshot(
    *,
    provider: str,
    base_url: str,
    output_path: Union[Path, str],
    allow_private_cmdb: bool = False,
    table: str = DEFAULT_SERVICENOW_TABLE,
    output_format: str = "json",
    limit: int = DEFAULT_PAGE_LIMIT,
    max_pages: int = DEFAULT_MAX_PAGES,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = MAX_RESPONSE_BYTES,
    environ: Optional[Mapping[str, str]] = None,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
    dialer: Optional[Callable[..., Any]] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Path:
    """Validate target/output, fetch CMDB snapshot over pinned HTTPS, and write 0o600 atomically."""
    prov = str(provider or "").strip().lower()
    if prov not in SUPPORTED_PROVIDERS:
        raise ValueError(
            f"Unsupported provider '{provider}'. Expected one of: {', '.join(SUPPORTED_PROVIDERS)}."
        )
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1 or max_bytes > MAX_RESPONSE_BYTES:
        raise ValueError(f"max_bytes must be an integer in [1, {MAX_RESPONSE_BYTES}].")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(float(timeout)) or float(timeout) <= 0.0:
        raise ValueError("timeout must be a finite positive number.")

    # Pre-check output path symlink & regular-file safety before performing any network requests
    if output_path is None:
        raise ValueError("Snapshot output path must not be None.")
    out_target = Path(str(output_path)).expanduser()
    _check_no_symlinks_in_path(out_target, label="Snapshot output")
    if os.path.lexists(str(out_target)):
        st_out = os.lstat(str(out_target))
        if stat.S_ISLNK(st_out.st_mode):
            raise ValueError(f"Refusing symlink Snapshot output: {out_target}")
        if not stat.S_ISREG(st_out.st_mode):
            raise ValueError(f"Refusing non-regular Snapshot output: {out_target}")

    if prov == "servicenow":
        data = fetch_servicenow_snapshot(
            base_url,
            table=table,
            limit=limit,
            max_pages=max_pages,
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=max_bytes,
            environ=environ,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )
    elif prov == "qualys":
        data = fetch_qualys_snapshot(
            base_url,
            output_format=output_format,
            limit=limit,
            max_pages=max_pages,
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=max_bytes,
            environ=environ,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )
    else:
        data = fetch_crowdstrike_snapshot(
            base_url,
            limit=limit,
            max_pages=max_pages,
            allow_private_cmdb=allow_private_cmdb,
            timeout=timeout,
            max_bytes=max_bytes,
            environ=environ,
            resolver=resolver,
            dialer=dialer,
            ssl_context=ssl_context,
        )

    return atomic_write_snapshot_bytes(output_path, data, max_bytes=max_bytes)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pull_cmdb_snapshot.py",
        description=(
            "Opt-in HTTPS CMDB snapshot fetcher for VulnParse-Pin "
            "(reads credentials strictly from environment variables)."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "--provider",
        required=True,
        type=str.lower,
        choices=list(SUPPORTED_PROVIDERS),
        help="CMDB/EDR source provider: servicenow, qualys, or crowdstrike.",
    )
    parser.add_argument(
        "--base-url",
        required=True,
        metavar="HTTPS_URL",
        help="Provider HTTPS base URL (e.g. https://acme.service-now.com).",
    )
    parser.add_argument(
        "--output",
        "-o",
        required=True,
        metavar="PATH",
        help="Destination snapshot file path (written atomically with mode 0o600).",
    )
    parser.add_argument(
        "--allow-private-cmdb",
        action="store_true",
        default=False,
        help="Explicitly allow private RFC1918/ULA/loopback on-prem CMDB hosts (still blocks link-local metadata).",
    )
    parser.add_argument(
        "--table",
        default=None,
        metavar="TABLE",
        help="ServiceNow CMDB table name (default: cmdb_ci_server; ServiceNow only).",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        type=str.lower,
        choices=list(QUALYS_FORMATS),
        default=None,
        help="Qualys CSAM response format: json or xml (default: json; Qualys only).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_PAGE_LIMIT,
        metavar="N",
        help="Page size / result limit per API request (default: 1000).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=DEFAULT_MAX_PAGES,
        metavar="N",
        help="Maximum paginated API requests (default: 100).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SEC,
        metavar="SEC",
        help="HTTPS socket timeout in seconds (default: 30.0).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_RESPONSE_BYTES,
        metavar="BYTES",
        help="Maximum cumulative response bytes (hard cap: 134217728 / 128 MiB).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.table is not None and args.provider != "servicenow":
        parser.error(
            f"--table is only supported for --provider servicenow (got --provider {args.provider})."
        )
    if args.output_format is not None and args.provider != "qualys":
        parser.error(
            f"--format is only supported for --provider qualys (got --provider {args.provider})."
        )
    effective_table = args.table if args.table is not None else DEFAULT_SERVICENOW_TABLE
    effective_format = args.output_format if args.output_format is not None else "json"
    safe_target = redact_url_for_log(args.base_url)
    try:
        written = pull_cmdb_snapshot(
            provider=args.provider,
            base_url=args.base_url,
            output_path=args.output,
            allow_private_cmdb=bool(args.allow_private_cmdb),
            table=effective_table,
            output_format=effective_format,
            limit=args.limit,
            max_pages=args.max_pages,
            timeout=args.timeout,
            max_bytes=args.max_bytes,
        )
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"[ERROR] CMDB snapshot fetch failed ({args.provider} @ {safe_target}): {exc}", file=sys.stderr)
        return 1

    print(f"[OK] Wrote {args.provider} snapshot from {safe_target} -> {written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
