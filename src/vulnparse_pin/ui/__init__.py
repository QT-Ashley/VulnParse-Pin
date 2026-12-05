# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""UI package for VulnParse-Pin v2 (built-in browser GUI + optional Textual TUI)."""

from __future__ import annotations

from importlib.util import find_spec
from typing import Any, List

_TUI_EXPORTS = frozenset({"DeferralModal", "VppApp"})
_GUI_EXPORTS = frozenset(
    {
        "GuiServerConfig",
        "VppGuiApp",
        "VppGuiHttpServer",
        "create_gui_http_server",
        "serve_gui",
    }
)
_OPTIONAL_TUI_DEPS = frozenset({"textual", "rich"})


def _has_optional_tui_deps() -> bool:
    for pkg in _OPTIONAL_TUI_DEPS:
        try:
            if find_spec(pkg) is None:
                return False
        except ValueError:
            return False
    return True


def __getattr__(name: str) -> Any:
    """Lazy-load optional Textual TUI or zero-dependency GUI exports on demand."""
    if name in _TUI_EXPORTS:
        try:
            from vulnparse_pin.ui import app as _tui_app
        except ModuleNotFoundError as exc:
            root_mod = str(exc.name or "").split(".", 1)[0]
            if root_mod in _OPTIONAL_TUI_DEPS:
                raise ImportError(
                    f"'{name}' requires optional TUI dependencies; install with: "
                    f"pip install 'vulnparse-pin[ui]' (missing: {exc.name})"
                ) from exc
            raise
        return getattr(_tui_app, name)
    if name in _GUI_EXPORTS:
        from vulnparse_pin.ui import gui_server as _gui_server

        return getattr(_gui_server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(__all__)


__all__: List[str] = sorted(
    _GUI_EXPORTS | (_TUI_EXPORTS if _has_optional_tui_deps() else frozenset())
)
