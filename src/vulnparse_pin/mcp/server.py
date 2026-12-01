# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Pure-Python JSON-RPC 2.0 MCP server supporting stdio and fail-closed streamable-http."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import sys
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from vulnparse_pin import __version__
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher, ToolDisabledError
from vulnparse_pin.mcp.ui_app import (
    WORKBENCH_MIME_TYPE,
    WORKBENCH_RESOURCE_META,
    WORKBENCH_RESOURCE_URI,
    render_workbench_html,
)

MAX_MESSAGE_BYTES = 4 * 1024 * 1024
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
DEFAULT_PROTOCOL_VERSION = "2025-03-26"


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _normalize_host_literal(host: str) -> str:
    raw = str(host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    return raw.lower()


def is_loopback_host(host: str) -> bool:
    """Return True if host is an explicit loopback address or localhost."""
    norm = _normalize_host_literal(host)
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
    Fail-closed validation for streamable-http bind configuration.
    Returns expected bearer token string if auth is configured/required, else None.
    """
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"Invalid HTTP port {port!r}; expected 0..65535.")

    norm_host = _normalize_host_literal(host)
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


def _parse_host_header(raw_host: str) -> Tuple[Optional[str], Optional[int]]:
    val = str(raw_host or "").strip()
    if not val:
        return None, None
    if val.startswith("["):
        end_idx = val.find("]")
        if end_idx == -1:
            return None, None
        hostname = val[1:end_idx].lower()
        rest = val[end_idx + 1 :]
        if not rest:
            return hostname, None
        if not rest.startswith(":"):
            return None, None
        port_str = rest[1:]
        if not port_str.isdigit():
            return None, None
        return hostname, int(port_str)
    if ":" in val:
        host_part, port_str = val.rsplit(":", 1)
        if not host_part or not port_str.isdigit():
            return None, None
        return host_part.lower(), int(port_str)
    return val.lower(), None


@dataclass(frozen=True)
class HttpSecurityPolicy:
    """Per-request HTTP security checks for DNS rebinding, CSWSH, auth, and body limits."""

    bind_host: str
    listen_port: int
    allowed_hosts: Set[str]
    expected_token: Optional[str]
    max_body_bytes: int = MAX_MESSAGE_BYTES

    def check_host(self, raw_host: Optional[str]) -> bool:
        if not raw_host:
            return False
        hostname, port = _parse_host_header(raw_host)
        if not hostname or hostname not in self.allowed_hosts:
            return False
        if port is not None and port != self.listen_port:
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
        if not parsed.hostname:
            return False
        if parsed.hostname.lower() not in self.allowed_hosts:
            return False
        effective_port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        if effective_port != self.listen_port:
            return False
        return True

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


class VppMcpServer:
    """Stateless pure-Python JSON-RPC 2.0 MCP server for VulnParse-Pin."""

    def __init__(self, config: McpServerConfig) -> None:
        self.config = config
        self.dispatcher = McpToolDispatcher(config)

    def handle_message(self, payload: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(payload, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object.")
        if payload.get("jsonrpc") != "2.0":
            return _jsonrpc_error(payload.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'.")
        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(payload.get("id"), -32600, "Invalid Request: missing method.")

        has_id = "id" in payload
        req_id = payload.get("id")
        params = payload.get("params")
        if params is not None and not isinstance(params, dict):
            if not has_id:
                return None
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")
        params_dict: Dict[str, Any] = params or {}

        # Notifications carry no id and require no JSON-RPC response
        if not has_id:
            return None

        if method == "initialize":
            client_proto = str(params_dict.get("protocolVersion") or "").strip()
            chosen_proto = (
                client_proto
                if client_proto in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": chosen_proto,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "vulnparse-pin",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "notifications/initialized":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": self.dispatcher.list_tools()})

        if method == "tools/call":
            tool_name = params_dict.get("name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required.")
            arguments = params_dict.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object.")
            try:
                tool_res = self.dispatcher.call_tool(tool_name.strip(), arguments or {})
                return _jsonrpc_result(req_id, tool_res)
            except ToolDisabledError as exc:
                return _jsonrpc_error(
                    req_id,
                    -32601,
                    str(exc),
                    data={"isError": True, "tool": tool_name.strip()},
                )
            except Exception as exc:
                return _jsonrpc_error(req_id, -32603, f"Internal error executing tool '{tool_name}': {exc}")

        if method == "resources/list":
            return _jsonrpc_result(
                req_id,
                {
                    "resources": [
                        {
                            "uri": WORKBENCH_RESOURCE_URI,
                            "name": "VulnParse-Pin Workbench",
                            "description": "Interactive VulnParse-Pin SEP-1865 triage, Pre-KEV, ACI@3.0 ML attribution, and Remediation@1.0 counterfactual simulator.",
                            "mimeType": WORKBENCH_MIME_TYPE,
                            "_meta": WORKBENCH_RESOURCE_META,
                        }
                    ]
                },
            )

        if method == "resources/read":
            uri = params_dict.get("uri")
            if uri != WORKBENCH_RESOURCE_URI:
                return _jsonrpc_error(req_id, -32002, f"Resource not found: {uri!r}")
            return _jsonrpc_result(
                req_id,
                {
                    "contents": [
                        {
                            "uri": WORKBENCH_RESOURCE_URI,
                            "mimeType": WORKBENCH_MIME_TYPE,
                            "text": render_workbench_html(),
                            "_meta": WORKBENCH_RESOURCE_META,
                        }
                    ]
                },
            )

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def handle_raw_bytes(self, raw_bytes: bytes) -> Optional[bytes]:
        if len(raw_bytes) > MAX_MESSAGE_BYTES:
            err = _jsonrpc_error(None, -32600, f"Message exceeds {MAX_MESSAGE_BYTES} byte limit.")
            return json.dumps(err, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        try:
            decoded = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            return json.dumps(err, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

        if isinstance(decoded, list):
            if not decoded:
                err = _jsonrpc_error(None, -32600, "Invalid Request: empty batch.")
                return json.dumps(err, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            responses: List[Dict[str, Any]] = []
            for item in decoded:
                resp = self.handle_message(item)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                return None
            return json.dumps(responses, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

        resp = self.handle_message(decoded)
        if resp is None:
            return None
        return json.dumps(resp, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

    def serve_stdio(
        self,
        stdin_stream: Optional[BinaryIO] = None,
        stdout_stream: Optional[BinaryIO] = None,
    ) -> int:
        in_bin = stdin_stream if stdin_stream is not None else sys.stdin.buffer
        out_bin = stdout_stream if stdout_stream is not None else sys.stdout.buffer

        def _write_line(payload: bytes) -> None:
            out_bin.write(payload + b"\n")
            out_bin.flush()

        while True:
            raw_line = in_bin.readline(MAX_MESSAGE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_MESSAGE_BYTES and not raw_line.endswith(b"\n"):
                while True:
                    drain = in_bin.readline(65536)
                    if not drain or drain.endswith(b"\n"):
                        break
                err = _jsonrpc_error(None, -32600, f"Message exceeds {MAX_MESSAGE_BYTES} byte limit.")
                _write_line(json.dumps(err, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
                continue

            stripped = raw_line.strip()
            if not stripped:
                continue

            # Support optional Content-Length header framing in addition to NDJSON
            if stripped.lower().startswith(b"content-length:"):
                content_length: Optional[int] = None
                header_line = stripped
                bad_header = False
                while header_line:
                    if b":" in header_line:
                        h_name, h_val = header_line.split(b":", 1)
                        if h_name.strip().lower() == b"content-length":
                            try:
                                content_length = int(h_val.strip())
                            except ValueError:
                                bad_header = True
                    next_hdr = in_bin.readline(8192)
                    if not next_hdr:
                        break
                    header_line = next_hdr.strip()

                if bad_header or content_length is None or content_length < 0:
                    err = _jsonrpc_error(None, -32600, "Invalid Content-Length frame header.")
                    _write_line(json.dumps(err, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
                    continue
                if content_length > MAX_MESSAGE_BYTES:
                    err = _jsonrpc_error(None, -32600, f"Message exceeds {MAX_MESSAGE_BYTES} byte limit.")
                    _write_line(json.dumps(err, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
                    break
                body = _read_exact(in_bin, content_length)
                if body is None:
                    break
                resp_bytes = self.handle_raw_bytes(body)
            else:
                resp_bytes = self.handle_raw_bytes(stripped)

            if resp_bytes is not None:
                _write_line(resp_bytes)

        return 0


def _read_exact(stream: BinaryIO, n_bytes: int) -> Optional[bytes]:
    chunks: List[bytes] = []
    remaining = n_bytes
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class VppMcpHttpServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to a VppMcpServer and HttpSecurityPolicy."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        mcp_server: VppMcpServer,
        policy: HttpSecurityPolicy,
    ) -> None:
        self.mcp_server = mcp_server
        self.security_policy = policy
        super().__init__(server_address, _VppMcpHttpHandler)
        # Update policy listen_port with resolved port when bound to ephemeral port 0
        self.security_policy = HttpSecurityPolicy(
            bind_host=policy.bind_host,
            listen_port=int(self.server_port),
            allowed_hosts=policy.allowed_hosts,
            expected_token=policy.expected_token,
            max_body_bytes=policy.max_body_bytes,
        )


class _VppMcpHttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP access noise unless explicitly debugging
        return

    def _send_json(self, status: int, body: bytes, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_http_error(self, status: HTTPStatus, message: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
        payload = json.dumps({"error": message}, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        self._send_json(int(status), payload, extra_headers=extra_headers)

    def _enforce_security(self) -> bool:
        srv = self.server
        policy = srv.security_policy

        if not policy.check_host(self.headers.get("Host")):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: invalid or mismatched Host header.")
            return False
        if not policy.check_origin(self.headers.get("Origin")):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Origin header.")
            return False
        if not policy.check_bearer(self.headers.get("Authorization")):
            self._send_http_error(
                HTTPStatus.UNAUTHORIZED,
                "Unauthorized: missing or invalid Bearer token.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False
        return True

    def do_GET(self) -> None:
        if not self._enforce_security():
            return
        if self.path.split("?", 1)[0] == "/healthz":
            payload = json.dumps({"status": "ok", "version": __version__}).encode("utf-8")
            self._send_json(int(HTTPStatus.OK), payload)
            return
        self._send_http_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "Method Not Allowed: use POST /mcp.",
            extra_headers={"Allow": "POST"},
        )

    def do_DELETE(self) -> None:
        if not self._enforce_security():
            return
        self._send_http_error(HTTPStatus.METHOD_NOT_ALLOWED, "Method Not Allowed.", extra_headers={"Allow": "POST"})

    def do_POST(self) -> None:
        if not self._enforce_security():
            return

        req_path = self.path.split("?", 1)[0]
        if req_path not in ("/mcp", "/"):
            self._send_http_error(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {req_path}")
            return

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            self._send_http_error(HTTPStatus.LENGTH_REQUIRED, "Content-Length header is required.")
            return
        try:
            content_length = int(raw_cl.strip())
        except ValueError:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")
            return
        if content_length < 0:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Negative Content-Length is invalid.")
            return

        srv = self.server
        if content_length > srv.security_policy.max_body_bytes:
            self.close_connection = True
            self._send_http_error(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {srv.security_policy.max_body_bytes} byte limit.",
                extra_headers={"Connection": "close"},
            )
            return

        body = self.rfile.read(content_length)
        if len(body) != content_length:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Incomplete request body.")
            return

        resp_bytes = srv.mcp_server.handle_raw_bytes(body)
        if resp_bytes is None:
            self.send_response(int(HTTPStatus.ACCEPTED))
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return

        self._send_json(int(HTTPStatus.OK), resp_bytes)


def create_http_server(
    config: McpServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    auth_token_env: Optional[str] = None,
) -> VppMcpHttpServer:
    """Validate HTTP security invariants fail-closed and return a bound ThreadingHTTPServer."""
    expected_token = validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
    norm_host = _normalize_host_literal(host)
    if is_loopback_host(norm_host):
        allowed_hosts = set(LOOPBACK_HOSTS)
    else:
        allowed_hosts = {norm_host}
    policy = HttpSecurityPolicy(
        bind_host=norm_host,
        listen_port=int(port),
        allowed_hosts=allowed_hosts,
        expected_token=expected_token,
        max_body_bytes=MAX_MESSAGE_BYTES,
    )
    mcp_server = VppMcpServer(config)
    return VppMcpHttpServer((norm_host, int(port)), mcp_server, policy)


def serve_http(
    config: McpServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    auth_token_env: Optional[str] = None,
) -> int:
    """Start the streamable-http MCP server and serve until interrupted."""
    server = create_http_server(config, host=host, port=port, auth_token_env=auth_token_env)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
