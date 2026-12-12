# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Shared fail-closed local HTTP hardening, concurrency bounding, and numeric sanitization."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import math
import os
import re
import socket
import threading
from typing import Any, Dict, Optional, Sequence, Set, Tuple, Type, Union
from urllib.parse import urlsplit

MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_HTTP_CONCURRENCY = 32
HTTP_SOCKET_TIMEOUT = 15.0
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
SERVER_BANNER = "VulnParse-Pin"

_MAX_REQUEST_LINE_BYTES = 65536
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_HARDENING_LOGGER = logging.getLogger("vulnparse_pin.utils.http_hardening")
_CLIENT_DISCONNECT_ERRORS = (
    socket.timeout,
    TimeoutError,
    ConnectionError,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


def safe_finite_nonneg(value: Any, default: float = 0.0) -> float:
    """Return a finite non-negative float, rejecting bool, NaN, Inf, and negative values."""
    if isinstance(default, bool):
        raise ValueError("default must be a finite non-negative number.")
    try:
        fallback = float(default)
    except (TypeError, ValueError) as exc:
        raise ValueError("default must be a finite non-negative number.") from exc
    if not math.isfinite(fallback) or fallback < 0.0:
        raise ValueError("default must be a finite non-negative number.")
    fallback = 0.0 if fallback == 0.0 else fallback

    if value is None or isinstance(value, bool):
        return fallback
    try:
        num = float(value)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(num) or num < 0.0:
        return fallback
    return 0.0 if num == 0.0 else num


def normalize_host_literal(host: str) -> str:
    """Normalize a host string, stripping surrounding IPv6 brackets, canonicalizing IPv6, and lowercasing."""
    raw = str(host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if ":" in raw and "%" not in raw:
        try:
            return str(ipaddress.IPv6Address(raw)).lower()
        except ValueError:
            pass
    return raw.lower()


_normalize_host_literal = normalize_host_literal


def _is_unspecified_bind_host(norm_host: str) -> bool:
    """Return True if host is an unspecified IPv4/IPv6 bind literal (e.g. 0.0.0.0, ::, ::ffff:0.0.0.0)."""
    norm = normalize_host_literal(norm_host)
    if not norm or "%" in norm:
        return False
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    if addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None and addr.ipv4_mapped.is_unspecified:
        return True
    return False


def _validate_allowed_hosts(allowed_hosts: Sequence[str]) -> Set[str]:
    """Validate and canonicalize an explicit HTTP Host/Origin allowlist."""
    if isinstance(allowed_hosts, (str, bytes)):
        raise ValueError("allowed_hosts must be a sequence of hostnames or IP literals, not a string.")
    validated: Set[str] = set()
    for raw_item in allowed_hosts:
        if not isinstance(raw_item, str):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: expected a hostname or IP string.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_item):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: control characters are not permitted.")
        item = raw_item.strip()
        if not item:
            raise ValueError("Invalid --allowed-host entry: must not be empty.")
        if any(ch.isspace() for ch in item):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: whitespace is not permitted.")
        if "\x2a" in item:
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: wildcards are not permitted.")
        if any(ch in item for ch in ("/", "\\", "@", "?", "#", "%")):
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: must be a bare hostname or IP literal.")
        if item.startswith("[") or item.endswith("]"):
            if not (item.startswith("[") and item.endswith("]")):
                raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: malformed IPv6 brackets.")
            inner = item[1:-1]
            if not inner or "[" in inner or "]" in inner:
                raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: malformed IPv6 literal.")
            try:
                addr = ipaddress.IPv6Address(inner)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid --allowed-host entry {raw_item!r}: bracketed host must be a valid IPv6 literal."
                ) from exc
            canonical = str(addr).lower()
        elif "[" in item or "]" in item:
            raise ValueError(f"Invalid --allowed-host entry {raw_item!r}: unexpected bracket character.")
        elif ":" in item:
            try:
                addr = ipaddress.IPv6Address(item)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid --allowed-host entry {raw_item!r}: port suffixes are not allowed and non-IPv6 hosts cannot contain ':'."
                ) from exc
            canonical = str(addr).lower()
        else:
            canonical = item.lower()

        if _is_unspecified_bind_host(canonical):
            raise ValueError(
                f"Invalid --allowed-host entry {raw_item!r}: unspecified wildcard IP is not permitted."
            )
        validated.add(canonical)

    if not validated:
        raise ValueError("Explicit --allowed-host allowlist must contain at least one valid host.")
    return validated


def is_loopback_host(host: str) -> bool:
    """Return True if host is an explicit loopback IP literal or 'localhost'."""
    norm = normalize_host_literal(host)
    if norm in LOOPBACK_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(norm)
        return addr.is_loopback
    except ValueError:
        return False


def validate_http_security(
    *,
    host: str,
    port: int,
    auth_token_env: Optional[str],
) -> Optional[str]:
    """
    Fail-closed validation for local HTTP bind configuration.
    Non-loopback binds require `--auth-token-env` pointing to an env var with >= 16 chars.
    Returns expected Bearer token string if auth is configured/required, else None.
    """
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"Invalid HTTP port {port!r}; expected 0..65535.")

    norm_host = normalize_host_literal(host)
    if not norm_host:
        raise ValueError("HTTP bind host must not be empty.")

    loopback = is_loopback_host(norm_host)
    env_name = str(auth_token_env).strip() if auth_token_env else ""
    token = os.environ.get(env_name, "") if env_name else ""

    if not loopback:
        if not env_name:
            raise ValueError(
                f"Refusing non-loopback HTTP bind '{host}' without --auth-token-env."
            )
        if not token or len(token) < 16:
            raise ValueError(
                f"Refusing non-loopback HTTP bind '{host}': environment variable "
                f"'{env_name}' must be set and at least 16 characters."
            )
        return token

    if env_name:
        if not token:
            raise ValueError(
                f"--auth-token-env '{env_name}' was specified but is unset or empty."
            )
        return token

    return None


def parse_ascii_uint(raw: Optional[str]) -> Optional[int]:
    """Parse a strict ASCII base-10 non-negative integer, returning None on invalid input."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or not _ASCII_DIGITS_RE.match(s):
        return None
    return int(s)


_parse_ascii_uint = parse_ascii_uint


def parse_host_header(raw_host: str) -> Tuple[Optional[str], Optional[int]]:
    """Parse an HTTP Host header into (lowercased hostname, optional valid port)."""
    val = str(raw_host or "").strip()
    if not val:
        return None, None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
        return None, None
    if val.startswith("["):
        end_idx = val.find("]")
        if end_idx == -1:
            return None, None
        inner = val[1:end_idx]
        if not inner or "%" in inner:
            return None, None
        try:
            addr = ipaddress.IPv6Address(inner)
        except ValueError:
            return None, None
        hostname = str(addr).lower()
        rest = val[end_idx + 1 :]
        if not rest:
            return hostname, None
        if not rest.startswith(":"):
            return None, None
        port_val = parse_ascii_uint(rest[1:])
        if port_val is None or port_val < 1 or port_val > 65535:
            return None, None
        return hostname, port_val
    if "[" in val or "]" in val:
        return None, None
    if val.count(":") > 1:
        # Unbracketed IPv6 literal is invalid in HTTP Host header (RFC 9110)
        return None, None
    if ":" in val:
        host_part, port_str = val.rsplit(":", 1)
        port_val = parse_ascii_uint(port_str)
        if not host_part or port_val is None or port_val < 1 or port_val > 65535:
            return None, None
        return host_part.lower(), port_val
    return val.lower(), None


_parse_host_header = parse_host_header


def exceeds_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Return True if JSON structural nesting exceeds `max_depth` levels."""
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]":
            depth = max(0, depth - 1)
    return False


@dataclass(frozen=True)
class HttpSecurityPolicy:
    """Per-request HTTP security checks for DNS rebinding, CSWSH, Bearer auth, and body limits."""

    bind_host: str
    listen_port: int
    allowed_hosts: Set[str]
    expected_token: Optional[str]
    max_body_bytes: int = MAX_MESSAGE_BYTES

    def __post_init__(self) -> None:
        if (
            isinstance(self.listen_port, bool)
            or not isinstance(self.listen_port, int)
            or self.listen_port < 0
            or self.listen_port > 65535
        ):
            raise ValueError(f"Invalid HTTP listen_port {self.listen_port!r}; expected 0..65535.")
        if (
            isinstance(self.max_body_bytes, bool)
            or not isinstance(self.max_body_bytes, int)
            or self.max_body_bytes <= 0
        ):
            raise ValueError(f"Invalid max_body_bytes {self.max_body_bytes!r}; expected integer >= 1.")
        if not self.allowed_hosts or any(_is_unspecified_bind_host(h) for h in self.allowed_hosts):
            raise ValueError(
                "HttpSecurityPolicy.allowed_hosts must be non-empty and must not contain unspecified wildcard IPs."
            )

    def with_listen_port(self, listen_port: int) -> "HttpSecurityPolicy":
        """Return a copy of this policy updated with a resolved ephemeral listen port."""
        if (
            isinstance(listen_port, bool)
            or not isinstance(listen_port, int)
            or listen_port < 0
            or listen_port > 65535
        ):
            raise ValueError(f"Invalid HTTP port {listen_port!r}; expected 0..65535.")
        return HttpSecurityPolicy(
            bind_host=self.bind_host,
            listen_port=listen_port,
            allowed_hosts=self.allowed_hosts,
            expected_token=self.expected_token,
            max_body_bytes=self.max_body_bytes,
        )

    def check_host(self, raw_host: Optional[str]) -> bool:
        if not raw_host:
            return False
        hostname, port = parse_host_header(raw_host)
        if not hostname or hostname not in self.allowed_hosts:
            return False
        if port is None:
            return self.listen_port in (80, 443)
        if port != self.listen_port:
            return False
        return True

    def check_origin(self, raw_origin: Optional[str]) -> bool:
        if raw_origin is None:
            return True
        origin = str(raw_origin).strip()
        if not origin or origin.lower() == "null":
            return False
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        if parsed.path or parsed.query or parsed.fragment:
            return False
        if not parsed.hostname:
            return False
        raw_hostname = parsed.hostname
        if "%" in raw_hostname:
            return False
        if ":" in raw_hostname:
            try:
                origin_host = str(ipaddress.IPv6Address(raw_hostname)).lower()
            except ValueError:
                return False
        else:
            origin_host = raw_hostname.lower()
        if origin_host not in self.allowed_hosts:
            return False
        try:
            parsed_port = parsed.port
        except ValueError:
            return False
        effective_port = parsed_port if parsed_port is not None else (443 if parsed.scheme == "https" else 80)
        if effective_port != self.listen_port:
            return False
        return True

    def check_sec_fetch_site(self, raw_sfs: Optional[str], *, mutating: bool = False) -> bool:
        if raw_sfs is None:
            return True
        if not isinstance(raw_sfs, str):
            raw_text = str(raw_sfs)
        else:
            raw_text = raw_sfs
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_text if ch != "\t"):
            return False
        val = raw_text.strip().lower()
        if not val or val == "cross-site":
            return False
        if mutating:
            return val in ("same-origin", "none")
        return val in ("same-origin", "same-site", "none")

    def check_bearer(self, auth_header: Optional[str]) -> bool:
        if self.expected_token is None:
            return True
        if not auth_header:
            return False
        parts = str(auth_header).split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        provided = parts[1].strip()
        if not provided:
            return False
        return hmac.compare_digest(
            provided.encode("utf-8"),
            self.expected_token.encode("utf-8"),
        )


def build_http_security_policy(
    *,
    host: str,
    port: int,
    auth_token_env: Optional[str],
    max_body_bytes: int = MAX_MESSAGE_BYTES,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> Tuple[str, HttpSecurityPolicy]:
    """Validate bind security fail-closed and build `(normalized_host, HttpSecurityPolicy)`."""
    if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0:
        raise ValueError(f"Invalid max_body_bytes {max_body_bytes!r}; expected integer >= 1.")
    expected_token = validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
    norm_host = normalize_host_literal(host)
    unspecified_bind = _is_unspecified_bind_host(norm_host)

    if allowed_hosts is not None:
        if isinstance(allowed_hosts, (str, bytes)):
            raise ValueError("allowed_hosts must be a sequence of hostnames or IP literals, not a string.")
        raw_allowed = list(allowed_hosts)
        if not raw_allowed:
            if unspecified_bind:
                raise ValueError(
                    f"Refusing unspecified wildcard HTTP bind '{host}' without explicit --allowed-host allowlist."
                )
            raise ValueError("Explicit --allowed-host allowlist must contain at least one valid host.")
        validated_hosts = _validate_allowed_hosts(raw_allowed)
        if is_loopback_host(norm_host):
            effective_allowed_hosts = set(LOOPBACK_HOSTS) | {norm_host} | validated_hosts
        else:
            effective_allowed_hosts = validated_hosts
    else:
        if unspecified_bind:
            raise ValueError(
                f"Refusing unspecified wildcard HTTP bind '{host}' without explicit --allowed-host allowlist."
            )
        if is_loopback_host(norm_host):
            effective_allowed_hosts = set(LOOPBACK_HOSTS) | {norm_host}
        else:
            effective_allowed_hosts = {norm_host}

    policy = HttpSecurityPolicy(
        bind_host=norm_host,
        listen_port=port,
        allowed_hosts=effective_allowed_hosts,
        expected_token=expected_token,
        max_body_bytes=max_body_bytes,
    )
    return norm_host, policy


class HardenedLocalHttpServerMixin:
    """Mixin enforcing bounded concurrency with immediate hardened 503 JSON rejection."""

    allow_reuse_address = True
    daemon_threads = True
    busy_error_message = "Server busy: concurrency limit reached."

    security_policy: HttpSecurityPolicy
    _conn_sem: threading.BoundedSemaphore
    request_timeout: float

    def _init_hardened_state(
        self,
        server_address: Tuple[str, int],
        policy: HttpSecurityPolicy,
        *,
        max_concurrency: int = MAX_HTTP_CONCURRENCY,
        request_timeout: float = HTTP_SOCKET_TIMEOUT,
    ) -> None:
        if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
            raise ValueError(f"Invalid max_concurrency {max_concurrency!r}; expected integer >= 1.")
        if isinstance(request_timeout, bool):
            raise ValueError(f"Invalid request_timeout {request_timeout!r}; expected finite number > 0.")
        try:
            timeout_val = float(request_timeout)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid request_timeout {request_timeout!r}; expected finite number > 0.") from exc
        if not math.isfinite(timeout_val) or timeout_val <= 0.0:
            raise ValueError(f"Invalid request_timeout {request_timeout!r}; expected finite number > 0.")

        self.security_policy = policy
        self._conn_sem = threading.BoundedSemaphore(max_concurrency)
        self.request_timeout = timeout_val
        if ":" in str(server_address[0]):
            self.address_family = socket.AF_INET6

    def _finalize_bound_policy(self) -> None:
        self.security_policy = self.security_policy.with_listen_port(int(getattr(self, "server_port")))

    def _format_busy_payload(self) -> Dict[str, Any]:
        return {"error": self.busy_error_message}

    def _busy_extra_headers(self) -> Sequence[Tuple[str, str]]:
        return ()

    def _build_busy_response(self) -> bytes:
        body = json.dumps(
            self._format_busy_payload(),
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        lines = [
            "HTTP/1.1 503 Service Unavailable",
            f"Server: {SERVER_BANNER}",
            "Content-Type: application/json; charset=utf-8",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
        ]
        for k, v in self._busy_extra_headers():
            lines.append(f"{k}: {v}")
        lines.append("Connection: close")
        lines.append(f"Content-Length: {len(body)}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            try:
                if hasattr(request, "settimeout"):
                    request.settimeout(min(2.0, max(0.1, float(self.request_timeout))))
                request.sendall(self._build_busy_response())
            except OSError:
                pass
            finally:
                self.shutdown_request(request)  # type: ignore[attr-defined]
            return
        try:
            super().process_request(request, client_address)  # type: ignore[misc]
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)  # type: ignore[misc]
        finally:
            self._conn_sem.release()


class BoundedThreadingHTTPServer(HardenedLocalHttpServerMixin, ThreadingHTTPServer):
    """ThreadingHTTPServer bound to an `HttpSecurityPolicy` with bounded concurrency."""

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Type[BaseHTTPRequestHandler],
        policy: HttpSecurityPolicy,
        *,
        max_concurrency: int = MAX_HTTP_CONCURRENCY,
        request_timeout: float = HTTP_SOCKET_TIMEOUT,
    ) -> None:
        self._init_hardened_state(
            server_address,
            policy,
            max_concurrency=max_concurrency,
            request_timeout=request_timeout,
        )
        super().__init__(server_address, handler_cls)
        self._finalize_bound_policy()


class HardenedLocalHttpHandlerBase(BaseHTTPRequestHandler):
    """
    Fail-closed HTTP/1.1 request handler base enforcing:
    - Custom `Server: VulnParse-Pin` banner (no Python/BaseHTTP disclosure)
    - HTTP/0.9 rejection (505 JSON) and oversized request line rejection (414 JSON)
    - Pre-dispatch security checks across ALL HTTP verbs before method routing
    - Strict duplicate header & `Transfer-Encoding` rejection
    - Uniform JSON error responses (with configurable payload envelope) and accurate HEAD framing
    """

    protocol_version = "HTTP/1.1"
    timeout = HTTP_SOCKET_TIMEOUT
    allowed_methods: Tuple[str, ...] = ("GET", "POST")
    extra_security_headers: Tuple[Tuple[str, str], ...] = ()
    extra_single_headers: Tuple[str, ...] = ()
    require_origin_on_mutating: bool = False

    def setup(self) -> None:
        srv_timeout = getattr(self.server, "request_timeout", None)
        if isinstance(srv_timeout, (int, float)) and srv_timeout > 0:
            self.timeout = float(srv_timeout)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP access noise
        return

    def version_string(self) -> str:
        return SERVER_BANNER

    def _format_error_payload(self, status: int, message: str) -> Dict[str, Any]:
        return {"error": str(message)}

    def _send_security_headers(self, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in self.extra_security_headers:
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(extra_headers=extra_headers)
        self.end_headers()
        if body and getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self._send_bytes(
            int(status),
            "application/json; charset=utf-8",
            body,
            extra_headers=extra_headers,
        )

    def _send_json_obj(
        self,
        status: int,
        obj: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        try:
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError) as exc:
            _HARDENING_LOGGER.error("Failed to serialize HTTP JSON response: %s", exc)
            status = int(HTTPStatus.INTERNAL_SERVER_ERROR)
            fallback_obj = self._format_error_payload(status, "Internal serialization error.")
            body = json.dumps(fallback_obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        self._send_json(int(status), body, extra_headers=extra_headers)

    def _send_http_error(
        self,
        status: Union[HTTPStatus, int],
        message: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        if getattr(self, "request_version", None) in (None, "", "HTTP/0.9"):
            self.request_version = self.protocol_version
        self.close_connection = True
        headers = dict(extra_headers or {})
        headers.setdefault("Connection", "close")
        status_int = int(status)
        self._send_json_obj(
            status_int,
            self._format_error_payload(status_int, str(message)),
            extra_headers=headers,
        )

    def send_error(
        self,
        code: int,
        message: Optional[str] = None,
        explain: Optional[str] = None,
    ) -> None:
        try:
            status_code = int(code)
        except (TypeError, ValueError):
            status_code = int(HTTPStatus.BAD_REQUEST)
        shortmsg = self.responses.get(status_code, ("Error", "Error"))[0]
        self._send_http_error(status_code, shortmsg)
        try:
            self.wfile.flush()
        except OSError:
            pass

    def _check_single_header(self, name: str) -> Tuple[bool, Optional[str]]:
        vals = self.headers.get_all(name) or []
        if len(vals) > 1:
            return False, None
        return True, (vals[0] if vals else None)

    def _enforce_security(self) -> bool:
        policy: HttpSecurityPolicy = getattr(self.server, "security_policy")

        if self.headers.get_all("Transfer-Encoding"):
            self._send_http_error(HTTPStatus.NOT_IMPLEMENTED, "Transfer-Encoding is not supported.")
            return False

        ok_host, host_val = self._check_single_header("Host")
        if not ok_host:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Host header.")
            return False
        if not policy.check_host(host_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: invalid or mismatched Host header.")
            return False

        mutating = str(getattr(self, "command", "") or "").upper() in ("POST", "PUT", "PATCH", "DELETE")

        ok_origin, origin_val = self._check_single_header("Origin")
        if not ok_origin:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Origin header.")
            return False
        if self.require_origin_on_mutating and mutating and origin_val is None:
            self._send_http_error(
                HTTPStatus.FORBIDDEN,
                "Forbidden: missing Origin header on mutating browser request.",
            )
            return False
        if not policy.check_origin(origin_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Origin header.")
            return False

        ok_sfs, sfs_val = self._check_single_header("Sec-Fetch-Site")
        if not ok_sfs:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Sec-Fetch-Site header.")
            return False
        if not policy.check_sec_fetch_site(sfs_val, mutating=mutating):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Sec-Fetch-Site header.")
            return False

        ok_auth, auth_val = self._check_single_header("Authorization")
        if not ok_auth:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Authorization header.")
            return False
        if not policy.check_bearer(auth_val):
            self._send_http_error(
                HTTPStatus.UNAUTHORIZED,
                "Unauthorized: missing or invalid Bearer token.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False

        ok_cl, _ = self._check_single_header("Content-Length")
        if not ok_cl:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Content-Length header.")
            return False

        ok_ct, _ = self._check_single_header("Content-Type")
        if not ok_ct:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Content-Type header.")
            return False

        ok_expect, expect_val = self._check_single_header("Expect")
        if not ok_expect:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Expect header.")
            return False
        if expect_val is not None:
            if expect_val.strip().lower() != "100-continue":
                self._send_http_error(
                    HTTPStatus.EXPECTATION_FAILED,
                    "Expectation Failed: unsupported Expect header.",
                )
                return False
            if (
                self.protocol_version >= "HTTP/1.1"
                and str(getattr(self, "request_version", "")) >= "HTTP/1.1"
            ):
                self._expect_100_pending = True

        for hdr_name in self.extra_single_headers:
            ok_extra, _ = self._check_single_header(hdr_name)
            if not ok_extra:
                self._send_http_error(
                    HTTPStatus.BAD_REQUEST,
                    f"Bad Request: duplicate {hdr_name} header.",
                )
                return False

        return True

    def _reject_body_headers_on_bodyless(self) -> bool:
        cl_vals = self.headers.get_all("Content-Length") or []
        if cl_vals:
            if len(cl_vals) > 1:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
                return False
            parsed_cl = parse_ascii_uint(cl_vals[0])
            if parsed_cl is None or parsed_cl > 0:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Request body not permitted on this method.")
                return False
        return True

    def _require_json_content_type(self) -> bool:
        ok_ct, raw_ct = self._check_single_header("Content-Type")
        if not ok_ct:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Type header.")
            return False
        media_type = str(raw_ct or "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._send_http_error(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "Unsupported Media Type: Content-Type must be application/json.",
            )
            return False
        return True

    def _read_bounded_body(self) -> Optional[bytes]:
        cl_vals = self.headers.get_all("Content-Length") or []
        if not cl_vals:
            self._send_http_error(HTTPStatus.LENGTH_REQUIRED, "Content-Length header is required.")
            return None
        if len(cl_vals) > 1:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
            return None
        content_length = parse_ascii_uint(cl_vals[0])
        if content_length is None:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")
            return None

        policy: HttpSecurityPolicy = getattr(self.server, "security_policy")
        if content_length > policy.max_body_bytes:
            self._send_http_error(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {policy.max_body_bytes} byte limit.",
            )
            return None

        if getattr(self, "_expect_100_pending", False):
            self._expect_100_pending = False
            self.send_response_only(HTTPStatus.CONTINUE)
            BaseHTTPRequestHandler.end_headers(self)
            self.wfile.flush()

        try:
            body = self.rfile.read(content_length)
        except (socket.timeout, TimeoutError, OSError):
            self._send_http_error(HTTPStatus.REQUEST_TIMEOUT, "Timed out reading request body.")
            return None
        if len(body) != content_length:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Incomplete request body.")
            return None
        return body

    def handle_expect_100(self) -> bool:
        self._expect_100_pending = True
        return True

    def end_headers(self) -> None:
        self._response_started = True
        super().end_headers()

    def handle_one_request(self) -> None:
        self._security_checked = False
        self._response_started = False
        self._expect_100_pending = False
        try:
            self.raw_requestline = self.rfile.readline(_MAX_REQUEST_LINE_BYTES + 1)
            if len(self.raw_requestline) > _MAX_REQUEST_LINE_BYTES:
                self.requestline = ""
                self.request_version = self.protocol_version
                self.command = ""
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            raw_line = self.raw_requestline.decode("iso-8859-1").rstrip("\r\n")
            pre_words = raw_line.split()
            if len(pre_words) == 2:
                self.requestline = raw_line
                self.command = pre_words[0]
                self.request_version = self.protocol_version
                self._send_http_error(
                    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED,
                    "HTTP/0.9 is not supported.",
                )
                self.wfile.flush()
                return
            if not self.parse_request():
                return
            if self.request_version == "HTTP/0.9":
                self.request_version = self.protocol_version
                self._send_http_error(
                    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED,
                    "HTTP/0.9 is not supported.",
                )
                self.wfile.flush()
                return
            if not self._enforce_security():
                self.wfile.flush()
                return
            self._security_checked = True
            cmd = str(self.command or "")
            handler_fn = getattr(self, f"do_{cmd}", None) if cmd in self.allowed_methods else None
            if callable(handler_fn):
                try:
                    handler_fn()
                except _CLIENT_DISCONNECT_ERRORS:
                    self.close_connection = True
                    return
                except Exception as exc:
                    _HARDENING_LOGGER.exception("Unhandled HTTP handler error for %s: %s", cmd, exc)
                    if not getattr(self, "_response_started", False):
                        if hasattr(self, "_headers_buffer"):
                            self._headers_buffer = []
                        try:
                            self._send_http_error(
                                HTTPStatus.INTERNAL_SERVER_ERROR,
                                "Internal server error.",
                            )
                            self.wfile.flush()
                        except _CLIENT_DISCONNECT_ERRORS:
                            pass
                    self.close_connection = True
                    return
            else:
                if cmd in ("HEAD", "OPTIONS", "DELETE", "TRACE"):
                    if not self._reject_body_headers_on_bodyless():
                        self.wfile.flush()
                        return
                self._send_http_error(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "Method not allowed",
                    extra_headers={"Allow": ", ".join(self.allowed_methods)},
                )
            self.wfile.flush()
        except _CLIENT_DISCONNECT_ERRORS:
            self.close_connection = True
            return


__all__ = [
    "BoundedThreadingHTTPServer",
    "HTTP_SOCKET_TIMEOUT",
    "HardenedLocalHttpHandlerBase",
    "HardenedLocalHttpServerMixin",
    "HttpSecurityPolicy",
    "LOOPBACK_HOSTS",
    "MAX_HTTP_CONCURRENCY",
    "MAX_JSON_DEPTH",
    "MAX_MESSAGE_BYTES",
    "SERVER_BANNER",
    "build_http_security_policy",
    "exceeds_json_depth",
    "is_loopback_host",
    "normalize_host_literal",
    "parse_ascii_uint",
    "parse_host_header",
    "safe_finite_nonneg",
    "validate_http_security",
]
