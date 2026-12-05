# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""VulnParse-Pin MCP Server & SEP-1865 Interactive Workbench Package."""

from vulnparse_pin.mcp.server import (
    LOOPBACK_HOSTS,
    MAX_MESSAGE_BYTES,
    HttpSecurityPolicy,
    VppMcpHttpServer,
    VppMcpServer,
    create_http_server,
    is_loopback_host,
    serve_http,
    validate_http_security,
)
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher, McpToolSpec, ToolDisabledError
from vulnparse_pin.mcp.ui_app import (
    WORKBENCH_MIME_TYPE,
    WORKBENCH_RESOURCE_META,
    WORKBENCH_RESOURCE_URI,
    render_workbench_html,
)

__all__ = [
    "HttpSecurityPolicy",
    "LOOPBACK_HOSTS",
    "MAX_MESSAGE_BYTES",
    "McpServerConfig",
    "McpToolDispatcher",
    "McpToolSpec",
    "ToolDisabledError",
    "VppMcpHttpServer",
    "VppMcpServer",
    "WORKBENCH_MIME_TYPE",
    "WORKBENCH_RESOURCE_META",
    "WORKBENCH_RESOURCE_URI",
    "create_http_server",
    "is_loopback_host",
    "render_workbench_html",
    "serve_http",
    "validate_http_security",
]
