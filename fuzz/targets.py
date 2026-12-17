# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Atheris-free fuzz target exercising VulnParse-Pin detectors, XML guards, and parsers offline."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from typing import Any, Callable
import zlib

import ijson
from lxml import etree

from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.parsers._xml_security import (
    inspect_xml_prolog,
    sniff_xml_head_events,
    validate_xml_prolog,
)
from vulnparse_pin.parsers.nessusXML_parser import NessusXMLParser
from vulnparse_pin.parsers.nessus_csv_parser import NessusCSVParser
from vulnparse_pin.parsers.nmap_parser import NmapXMLParser
from vulnparse_pin.parsers.nuclei_jsonl_parser import NucleiJSONLParser
from vulnparse_pin.parsers.ocsf_parser import OcsfParser
from vulnparse_pin.parsers.openvasXML_parser import OpenVASXMLParser
from vulnparse_pin.parsers.qualys_csv_parser import QualysCSVParser
from vulnparse_pin.parsers.qualys_parser import QualysXMLParser
from vulnparse_pin.parsers.sarif_parser import SarifParser

MAX_FUZZ_INPUT_BYTES = 65536

EXPECTED_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    ValueError,
    UnicodeError,
    json.JSONDecodeError,
    LookupError,
    FilePathError,
    etree.LxmlError,
    ijson.JSONError,
    csv.Error,
    zlib.error,
)


class _SilentFuzzLogger:
    """Zero-I/O logger stub preventing log file creation or console noise during fuzzing."""

    def debug(self, *args: Any, **kwargs: Any) -> None:
        return None

    def info(self, *args: Any, **kwargs: Any) -> None:
        return None

    def warning(self, *args: Any, **kwargs: Any) -> None:
        return None

    def error(self, *args: Any, **kwargs: Any) -> None:
        return None

    def critical(self, *args: Any, **kwargs: Any) -> None:
        return None

    def success(self, *args: Any, **kwargs: Any) -> None:
        return None

    def print_info(self, *args: Any, **kwargs: Any) -> None:
        return None

    def print_success(self, *args: Any, **kwargs: Any) -> None:
        return None

    def print_warning(self, *args: Any, **kwargs: Any) -> None:
        return None

    def print_error(self, *args: Any, **kwargs: Any) -> None:
        return None


def _run_expected(fn: Callable[[], Any]) -> None:
    """Execute a fuzz probe, allowing only expected parse/validation errors.

    KeyError, IndexError (subclasses of LookupError), and AttributeError are
    explicitly re-raised so genuine parser indexing/key/attribute defects are
    never masked.
    """
    try:
        fn()
    except (KeyError, IndexError, AttributeError):
        raise
    except EXPECTED_PARSE_ERRORS:
        return


def _drain_parser(parser: Any) -> None:
    for _batch in parser.iter_batches(batch_size=128):
        pass


def fuzz_one_input(data: bytes) -> None:
    """Exercise XML security guards, SchemaDetector, and streaming parsers on bounded bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Expected bytes or bytearray fuzz input, got {type(data).__name__}")

    payload = bytes(data[:MAX_FUZZ_INPUT_BYTES])

    # 1. Exercise hardened XML prolog and streaming sniff guards directly
    _run_expected(lambda: inspect_xml_prolog(payload, is_eof=True))
    _run_expected(lambda: validate_xml_prolog(payload))
    _run_expected(lambda: sniff_xml_head_events(payload))

    # 2. Exercise SchemaDetector and all 9 target streaming parsers inside an isolated workspace
    logger = _SilentFuzzLogger()
    detector = SchemaDetector(PARSER_SPECS)

    with tempfile.TemporaryDirectory(prefix="vpp-fuzz-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        pfh = PermFileHandler(
            logger,
            root_dir=tmp_root,
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_roots_on_read=True,
            enforce_roots_on_write=True,
        )
        pfh.allow_workspace_root(tmp_root)
        ctx = SimpleNamespace(pfh=pfh, logger=logger, paths=None, allow_large=False)

        xml_path = tmp_root / "fuzz_input.xml"
        sarif_path = tmp_root / "fuzz_input.sarif"
        jsonl_path = tmp_root / "fuzz_input.jsonl"
        json_path = tmp_root / "fuzz_input.json"
        gz_path = tmp_root / "fuzz_input.json.gz"
        csv_path = tmp_root / "fuzz_input.csv"
        xml_path.write_bytes(payload)
        sarif_path.write_bytes(payload)
        jsonl_path.write_bytes(payload)
        json_path.write_bytes(payload)
        gz_path.write_bytes(payload)
        csv_path.write_bytes(payload)

        for sample_path in (xml_path, sarif_path, jsonl_path, json_path, gz_path, csv_path):
            _run_expected(lambda p=sample_path: detector.select(ctx, p))

        parser_targets = (
            (SarifParser, sarif_path),
            (NucleiJSONLParser, jsonl_path),
            (NessusXMLParser, xml_path),
            (OpenVASXMLParser, xml_path),
            (NmapXMLParser, xml_path),
            (OcsfParser, json_path),
            (OcsfParser, gz_path),
            (QualysXMLParser, xml_path),
            (QualysCSVParser, csv_path),
            (NessusCSVParser, csv_path),
        )
        for parser_cls, target_path in parser_targets:
            _run_expected(lambda cls=parser_cls, p=target_path: _drain_parser(cls(ctx, p)))
