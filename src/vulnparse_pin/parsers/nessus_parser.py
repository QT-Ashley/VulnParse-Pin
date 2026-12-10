# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deprecated experimental stub for Nessus JSON (disabled; use NessusXMLParser or NessusCSVParser)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, TYPE_CHECKING

from vulnparse_pin.core.classes.dataclass import ScanResult
from vulnparse_pin.parsers.base_parser import BaseParser

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext


EXPERIMENTAL = True
EXPERIMENTAL_REASON = (
    "Deprecated and disabled; use NessusXMLParser (nessus-xml) or NessusCSVParser (nessus-csv)."
)

_DEPRECATION_ERROR = (
    "NessusParser (nessus-json) is deprecated and disabled; "
    "use NessusXMLParser (nessus-xml) or NessusCSVParser (nessus-csv)."
)


class NessusParser(BaseParser):
    """Deprecated stub retained solely for PARSER_SPECS and import compatibility."""

    NAME = "nessus-json"

    def __init__(
        self,
        ctx: Optional["RunContext"] = None,
        filepath: str | Path | None = None,
        *args: Any,
        allow_large: Optional[bool] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(ctx=ctx, filepath=filepath, allow_large=allow_large)

    @classmethod
    def detect_file(
        cls,
        filepath: str | Path,
        *,
        ctx: Optional["RunContext"] = None,
        allow_large: Optional[bool] = None,
        head_bytes: Optional[bytes] = None,
    ) -> bool:
        """Deprecated Nessus JSON parser never matches files."""
        return False

    @classmethod
    def detect(cls, data: Any) -> bool:
        """Deprecated Nessus JSON parser never matches data payloads."""
        return False

    def parse(self, *args: Any, **kwargs: Any) -> ScanResult:
        raise RuntimeError(_DEPRECATION_ERROR)

    def iter_batches(self, batch_size: int = 10_000) -> Iterator[List[Dict[str, Any]]]:
        raise RuntimeError(_DEPRECATION_ERROR)
