# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Modular MCP tool handler package for VulnParse-Pin."""

from __future__ import annotations

import sys
from typing import Any

_MISSING = object()


def _tools_attr(name: str, default: Any) -> Any:
    """Resolve a symbol via ``vulnparse_pin.mcp.tools`` first so test monkeypatches intercept."""
    tools_mod = sys.modules.get("vulnparse_pin.mcp.tools")
    if tools_mod is not None:
        val = getattr(tools_mod, name, _MISSING)
        if val is not _MISSING:
            return val
    return default


__all__ = ["_tools_attr"]
