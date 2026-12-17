# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import sys
from typing import Any


def _cmd_attr(name: str, default: Any) -> Any:
    """Resolve an attribute from vulnparse_pin.cli.commands first so test monkeypatches intercept cleanly."""
    mod = sys.modules.get("vulnparse_pin.cli.commands")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default
