# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, BinaryIO, Optional
import zlib

import ijson
from ijson.common import IncompleteJSONError

from vulnparse_pin.parsers._xml_security import (
    MAX_XML_PROLOG_BYTES,
    _detect_xml_encoding,
    _strip_bom_and_ws_for_prolog,
    inspect_xml_prolog,
)
from vulnparse_pin.parsers.ocsf_parser import (
    BoundedDecompressStream,
    DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    DEFAULT_RATIO_WARMUP_BYTES,
    GZIP_MAGIC,
    LARGE_MAX_DECOMPRESSED_BYTES,
    decompress_gzip_head_bounded,
)


SUPPORTED_INPUT_EXTENSIONS = (
    ".xml",
    ".nessus",
    ".csv",
    ".json",
    ".sarif",
    ".jsonl",
    ".ndjson",
    ".gz",
)
_HEAD_CHECK_BYTES = 65_536
_LARGE_JSON_PREFIX_BYTES = 262_144
_SMALL_JSON_FULL_STREAM_BYTES = 2 * 1024 * 1024
_MAX_JSONL_LINE_BYTES = 8 * 1024 * 1024
_HEADER_SCAN_MAX_ROWS = 25
_CSV_DELIMITERS = (",", ";", "\t", "|")


def _reject_nan_constant(constant: str) -> Any:
    raise ValueError(f"Non-standard JSON constant is not allowed: {constant!r}")


def max_depth(obj, depth=0):
    """
    Checks depth of json structures. Legacy helper retained for compatibility.
    """
    if isinstance(obj, dict):
        return max([max_depth(v, depth + 1) for v in obj.values()] + [depth])
    elif isinstance(obj, list):
        return max([max_depth(i, depth + 1) for i in obj] + [depth])
    return depth


def is_valid_cve_api_response(data):
    """Check and see if the api response has valid cve data in it."""
    return isinstance(data, dict) and "cve" in data


def _strip_utf8_bom(data: bytes) -> bytes:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:]
    return data


def _trim_incomplete_utf8_tail(data: bytes) -> bytes:
    """Drop trailing truncated UTF-8 multi-byte sequence when slicing a prefix buffer."""
    if not data:
        return data
    # Find last byte that is ASCII (<0x80) or start of multi-byte; check up to 3 trailing bytes
    n = len(data)
    i = n - 1
    while i >= max(0, n - 4) and (data[i] & 0xC0) == 0x80:
        i -= 1
    if i >= max(0, n - 4) and data[i] >= 0xC0:
        b = data[i]
        expected_len = 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4 if (b & 0xF8) == 0xF0 else 1
        if n - i < expected_len:
            return data[:i]
    return data


class _BomStrippingStream:
    """Binary stream wrapper that strips a leading UTF-8 BOM and leading whitespace."""

    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self._started = False
        self._buf = b""

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if not self._started:
            self._started = True
            head = bytearray()
            while len(head) < 64:
                chunk = self._raw.read(max(64, size if size and size > 0 else 65536))
                if not chunk:
                    break
                head.extend(chunk)
                if len(head) >= 3 and not head.startswith(b"\xef\xbb\xbf"):
                    if bytes(head).lstrip():
                        break
                elif len(head) > 3 and bytes(head[3:]).lstrip():
                    break
            data = bytes(head)
            if data.startswith(b"\xef\xbb\xbf"):
                data = data[3:]
            self._buf = data.lstrip()

        if self._buf:
            if size is None or size < 0 or size >= len(self._buf):
                out = self._buf
                self._buf = b""
                return out
            out = self._buf[:size]
            self._buf = self._buf[size:]
            return out

        return self._raw.read(size)


class _PrefixedLineStream:
    """Binary stream wrapper prepending a buffered bytes prefix with bounded read() and readline()."""

    def __init__(self, prefix: bytes, raw: BinaryIO) -> None:
        self._buf = bytearray(prefix)
        self._raw = raw

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size is None or size < 0:
            out = bytes(self._buf) + self._raw.read()
            self._buf.clear()
            return out
        if len(self._buf) >= size:
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        head = bytes(self._buf)
        self._buf.clear()
        return head + self._raw.read(size - len(head))

    def readline(self, limit: int = -1) -> bytes:
        if limit == 0:
            return b""
        max_len = None if (limit is None or limit < 0) else int(limit)
        if self._buf:
            search_end = len(self._buf) if max_len is None else min(len(self._buf), max_len)
            nl_idx = self._buf.find(b"\n", 0, search_end)
            if nl_idx != -1:
                end = nl_idx + 1
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if max_len is not None and len(self._buf) >= max_len:
                out = bytes(self._buf[:max_len])
                del self._buf[:max_len]
                return out
            prefix_part = bytes(self._buf)
            self._buf.clear()
            remaining = -1 if max_len is None else (max_len - len(prefix_part))
            if remaining == 0:
                return prefix_part
            return prefix_part + self._raw.readline(remaining)
        return self._raw.readline(limit if max_len is not None else -1)


def _make_csv_dialect(delim: str) -> Any:
    if delim == ",":
        return csv.excel

    class _DelimDialect(csv.excel):
        delimiter = delim

    return _DelimDialect


def _sniff_csv_candidate_dialects(text: str, raw_lines: list[str]) -> list[Any]:
    """Return ordered candidate CSV dialects, tolerating single-column preamble banners."""
    candidates: list[Any] = []
    seen_delims: set[str] = set()

    def _add(dialect: Any) -> None:
        delim = getattr(dialect, "delimiter", None)
        if delim in _CSV_DELIMITERS and delim not in seen_delims:
            seen_delims.add(delim)
            if getattr(dialect, "quotechar", '"') == '"':
                candidates.append(dialect)
            else:
                candidates.append(_make_csv_dialect(delim))

    snippet = text[:16_384]
    for sample in (snippet[:4096], snippet):
        try:
            _add(csv.Sniffer().sniff(sample, delimiters=",;\t|"))
        except csv.Error:
            pass

    for start in range(1, min(_HEADER_SCAN_MAX_ROWS, len(raw_lines))):
        tail = "\n".join(raw_lines[start : start + 12])
        try:
            _add(csv.Sniffer().sniff(tail, delimiters=",;\t|"))
            break
        except csv.Error:
            continue

    scan_lines = raw_lines[: _HEADER_SCAN_MAX_ROWS * 4]
    delim_counts = [
        (max((ln.count(d) for ln in scan_lines), default=0), d) for d in _CSV_DELIMITERS
    ]
    delim_counts.sort(key=lambda item: item[0], reverse=True)
    for cnt, d in delim_counts:
        if cnt > 0 and d not in seen_delims:
            _add(_make_csv_dialect(d))

    return candidates


def _looks_like_csv_header_row(non_empty_cols: list[str]) -> bool:
    """Reject prose-like lines (e.g. 'Date: Jan 1, 2026') when no data rows confirm a CSV table."""
    for col in non_empty_cols:
        if ": " in col:
            return False
        stripped = col.lstrip("+-")
        if stripped and stripped.replace(".", "", 1).isdigit():
            return False
    return True


def _validate_csv_head_bytes(head: bytes) -> None:
    """Validate CSV head bytes: reject NUL, empty, XML/JSON openers, and prose-only files.

    Scans up to _HEADER_SCAN_MAX_ROWS (25) non-empty rows to accept Qualys CSV exports
    preceded by up to 24 single-column metadata preamble rows.
    """
    if b"\x00" in head:
        raise ValueError("CSV input contains invalid binary NUL bytes.")
    text = _strip_utf8_bom(head).decode("utf-8", errors="replace")
    raw_lines = [ln for ln in text.splitlines() if ln.strip()]
    if not raw_lines:
        raise ValueError("CSV input is empty.")
    if raw_lines[0].lstrip().startswith(("<", "{", "[")):
        raise ValueError("CSV input starts with XML or JSON markup.")

    dialects = _sniff_csv_candidate_dialects(text, raw_lines)
    if not dialects:
        raise ValueError("CSV input missing valid multi-column header.")

    max_parse_rows = _HEADER_SCAN_MAX_ROWS + 3
    for dialect in dialects:
        rows: list[list[str]] = []
        try:
            for row in csv.reader(io.StringIO(text), dialect):
                if not row or all(not str(c).strip() for c in row):
                    continue
                rows.append(row)
                if len(rows) >= max_parse_rows:
                    break
        except csv.Error:
            pass

        scan_limit = min(len(rows), _HEADER_SCAN_MAX_ROWS)
        for idx in range(scan_limit):
            row = rows[idx]
            non_empty_cols = [str(c).strip() for c in row if str(c).strip()]
            if len(non_empty_cols) < 2:
                continue

            following = rows[idx + 1 : idx + 4]
            if following:
                if len(non_empty_cols) >= 3:
                    if len(following[0]) >= 2 and any(str(c).strip() for c in following[0]):
                        return
                else:
                    if all(len(r) >= 2 and any(str(c).strip() for c in r) for r in following):
                        return
            else:
                if not _looks_like_csv_header_row(non_empty_cols):
                    continue
                if len(non_empty_cols) >= 3:
                    return
                if idx == 0 and not any(":" in c for c in non_empty_cols):
                    return

    raise ValueError("CSV input missing valid multi-column header.")


def _parse_jsonl_line(raw_line: bytes, *, strip_bom: bool = False) -> Optional[dict]:
    if len(raw_line) > _MAX_JSONL_LINE_BYTES:
        raise ValueError("JSONL line exceeds maximum safe line length.")
    if strip_bom:
        raw_line = _strip_utf8_bom(raw_line)
    line = raw_line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line.decode("utf-8"), parse_constant=_reject_nan_constant)
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeds maximum safe limit.") from exc
    if not isinstance(obj, dict):
        raise ValueError("JSONL line must decode to a JSON object.")
    return obj


def _validate_jsonl_binary_stream(
    stream: Any,
    *,
    initial_lines: tuple[bytes, ...] = (),
    strip_first_bom: bool = True,
    max_lines: Optional[int] = None,
    empty_error: str = "JSONL file contains no JSON objects.",
) -> None:
    """Validate all non-empty JSONL lines (or up to max_lines) in a binary stream."""
    checked = 0
    bom_pending = strip_first_bom

    for raw_line in initial_lines:
        obj = _parse_jsonl_line(raw_line, strip_bom=bom_pending)
        bom_pending = False
        if obj is not None:
            checked += 1
            if max_lines is not None and checked >= max_lines:
                return

    while True:
        raw_line = stream.readline(_MAX_JSONL_LINE_BYTES + 1)
        if not raw_line:
            break
        obj = _parse_jsonl_line(raw_line, strip_bom=bom_pending)
        bom_pending = False
        if obj is None:
            continue
        checked += 1
        if max_lines is not None and checked >= max_lines:
            break

    if checked == 0:
        raise ValueError(empty_error)


def _validate_ijson_prefix(clean_prefix: bytes) -> bool:
    """Validate a bounded single JSON document prefix via ijson; return True if root is array."""
    is_root_array = False
    try:
        events = ijson.basic_parse(io.BytesIO(clean_prefix))
        first = next(events, None)
        if first is None:
            raise ValueError("Empty JSON document.")
        if first[0] == "start_array":
            is_root_array = True
            second = next(events, None)
            if second is None or second[0] != "start_map":
                raise ValueError("Top-level JSON structure is not an object.")
        elif first[0] != "start_map":
            raise ValueError("Top-level JSON structure is not an object.")
        count = 1
        for _ in events:
            count += 1
            if count >= 2000:
                break
    except IncompleteJSONError as exc:
        if "premature eof" not in str(exc).lower():
            raise ValueError(f"Invalid JSON format: {exc}") from exc
    return is_root_array


def _read_next_non_empty_line(stream: Any, *, strip_bom: bool = False) -> bytes:
    """Read lines up to _MAX_JSONL_LINE_BYTES + 1 until the next non-empty line or EOF."""
    bom_pending = strip_bom
    while True:
        raw_line = stream.readline(_MAX_JSONL_LINE_BYTES + 1)
        if not raw_line:
            return b""
        if bom_pending:
            raw_line = _strip_utf8_bom(raw_line)
            bom_pending = False
        if raw_line.strip():
            return raw_line


class FileInputValidator:
    def __init__(
        self,
        ctx,
        file_path,
        max_size_mb: int = 500,
        max_nesting: Optional[int] = None,
        allow_large: bool = False,
    ):
        """Validate a supported scanner input file via bounded streaming checks."""
        self.ctx = ctx
        self.pfh = getattr(ctx, "pfh", None)
        self.file_path = file_path
        self.allow_large = bool(allow_large)
        self.max_size_bytes = int(max_size_mb) * 1024 * 1024
        self.max_large_size_bytes = 50 * 1024 * 1024 * 1024
        self.max_nesting = max_nesting
        self.report_json = None

    def _open_rb(self) -> BinaryIO:
        if self.pfh is not None and hasattr(self.pfh, "open_for_read"):
            return self.pfh.open_for_read(self.file_path, mode="rb", label="File Validator")
        return open(self.file_path, "rb")

    def _read_head(self, limit: int = _HEAD_CHECK_BYTES) -> bytes:
        with self._open_rb() as f:
            return f.read(limit)

    def _record_allow_large_hint(self) -> None:
        if self.pfh is None:
            return
        try:
            allow_map = getattr(self.pfh, "_allow_large_paths", None)
            if allow_map is None:
                allow_map = {}
                setattr(self.pfh, "_allow_large_paths", allow_map)
            allow_map[str(Path(self.file_path).resolve())] = self.allow_large
        except Exception:
            pass

    def is_valid_extension_structure(self) -> bool:
        fstr = str(self.file_path).lower()
        ext = Path(fstr).suffix
        if ext not in SUPPORTED_INPUT_EXTENSIONS:
            return False
        try:
            head = self._read_head(_HEAD_CHECK_BYTES)
        except Exception:
            return False

        if not head:
            return False

        clean = _strip_utf8_bom(head).lstrip()

        if ext in (".xml", ".nessus"):
            enc, _ = _detect_xml_encoding(head)
            if enc is not None:
                try:
                    norm = _strip_bom_and_ws_for_prolog(head, is_eof=False)
                except ValueError:
                    return False
                return norm.startswith(b"<") if norm else False
            if not clean:
                return False
            return clean.startswith(b"<")
        if not clean:
            return False
        if ext == ".gz":
            if not head.startswith(GZIP_MAGIC):
                return False
            decompressed = decompress_gzip_head_bounded(head, limit=_HEAD_CHECK_BYTES)
            if not decompressed:
                return False
            gz_clean = _strip_utf8_bom(decompressed).lstrip()
            if not gz_clean:
                return False
            if fstr.endswith((".jsonl.gz", ".ndjson.gz")):
                for line in gz_clean.splitlines():
                    s = line.strip()
                    if s:
                        return s.startswith(b"{")
                return False
            return gz_clean.startswith((b"{", b"["))
        if ext in (".json", ".sarif"):
            return clean.startswith((b"{", b"["))
        if ext in (".jsonl", ".ndjson"):
            for line in clean.splitlines():
                s = line.strip()
                if s:
                    return s.startswith(b"{")
            return False
        if ext == ".csv":
            try:
                _validate_csv_head_bytes(head)
            except ValueError:
                return False
            return True
        return False

    def _validate_jsonl_stream(self, max_lines: Optional[int] = None) -> None:
        with self._open_rb() as fh:
            _validate_jsonl_binary_stream(
                fh,
                strip_first_bom=True,
                max_lines=max_lines,
                empty_error="JSONL file contains no JSON objects.",
            )

    def _validate_gzip_stream(self) -> None:
        max_decomp = LARGE_MAX_DECOMPRESSED_BYTES if self.allow_large else DEFAULT_MAX_DECOMPRESSED_BYTES
        fstr = str(self.file_path).lower()
        is_jsonl_gz = fstr.endswith((".jsonl.gz", ".ndjson.gz"))
        with self._open_rb() as raw_fh:
            with BoundedDecompressStream(
                raw_fh,
                max_decompressed_bytes=max_decomp,
                max_ratio=DEFAULT_MAX_COMPRESSION_RATIO,
                ratio_warmup_bytes=DEFAULT_RATIO_WARMUP_BYTES,
            ) as gz_stream:
                if is_jsonl_gz:
                    _validate_jsonl_binary_stream(
                        gz_stream,
                        strip_first_bom=True,
                        max_lines=None,
                        empty_error="Gzip JSONL file contains no JSON objects.",
                    )
                    return

                probe = bytearray()
                clean_probe = b""
                bom_pending = True
                while len(probe) < _LARGE_JSON_PREFIX_BYTES:
                    chunk = gz_stream.read(4096)
                    if not chunk:
                        break
                    if bom_pending:
                        chunk = _strip_utf8_bom(chunk)
                        bom_pending = False
                    probe.extend(chunk)
                    clean_probe = bytes(probe).lstrip()
                    if clean_probe:
                        break

                if not clean_probe:
                    raise ValueError("Empty gzip JSON file.")

                if clean_probe.startswith(b"["):
                    if len(clean_probe) < _LARGE_JSON_PREFIX_BYTES:
                        clean_probe += gz_stream.read(_LARGE_JSON_PREFIX_BYTES - len(clean_probe))
                    _validate_ijson_prefix(_trim_incomplete_utf8_tail(clean_probe))
                    return

                if not clean_probe.startswith(b"{"):
                    raise ValueError("Top-level JSON structure is not an object.")

                prefixed = _PrefixedLineStream(clean_probe, gz_stream)
                first_raw = prefixed.readline(_MAX_JSONL_LINE_BYTES + 1)
                first_clean = first_raw.strip()

                first_is_complete_obj = False
                first_decode_err: Optional[json.JSONDecodeError] = None
                if len(first_raw) <= _MAX_JSONL_LINE_BYTES and first_clean.endswith(b"}"):
                    try:
                        first_obj = json.loads(
                            first_clean.decode("utf-8"), parse_constant=_reject_nan_constant
                        )
                    except json.JSONDecodeError as exc:
                        first_is_complete_obj = False
                        first_decode_err = exc
                    except RecursionError as exc:
                        raise ValueError("JSON nesting depth exceeds maximum safe limit.") from exc
                    else:
                        if not isinstance(first_obj, dict):
                            raise ValueError("Top-level JSON structure is not an object.")
                        first_is_complete_obj = True

                if first_is_complete_obj:
                    second_raw = _read_next_non_empty_line(prefixed, strip_bom=False)
                    if not second_raw:
                        return
                    _validate_jsonl_binary_stream(
                        prefixed,
                        initial_lines=(second_raw,),
                        strip_first_bom=False,
                        max_lines=None,
                        empty_error="Gzip JSONL file contains no JSON objects.",
                    )
                    return

                if (
                    first_decode_err is None
                    and len(first_raw) <= _MAX_JSONL_LINE_BYTES
                    and not first_raw.endswith(b"\n")
                    and not first_clean.endswith(b"}")
                ):
                    raise ValueError("Invalid JSON format: truncated single-line JSON document.")

                extra_prefix = b""
                if first_decode_err is not None:
                    second_raw = _read_next_non_empty_line(prefixed, strip_bom=False)
                    if not second_raw:
                        raise first_decode_err
                    extra_prefix = second_raw

                prefix_bytes = first_raw + extra_prefix
                if len(prefix_bytes) < _LARGE_JSON_PREFIX_BYTES:
                    prefix_bytes += prefixed.read(_LARGE_JSON_PREFIX_BYTES - len(prefix_bytes))
                else:
                    prefix_bytes = prefix_bytes[:_LARGE_JSON_PREFIX_BYTES]
                clean_prefix = _trim_incomplete_utf8_tail(prefix_bytes.lstrip())
                if not clean_prefix:
                    raise ValueError("Empty gzip JSON file.")
                _validate_ijson_prefix(clean_prefix)

    def _validate_json_stream(self, size_bytes: int) -> None:
        with self._open_rb() as fh:
            first_raw = _read_next_non_empty_line(fh, strip_bom=True)
            if not first_raw:
                raise ValueError("Empty JSON file.")
            first_clean = first_raw.strip()
            if not first_clean.startswith((b"{", b"[")):
                raise ValueError("Top-level JSON structure is not an object.")

            # Support multi-object JSONL / NDJSON stored with a .json suffix even when line 1 > 64 KiB
            if (
                first_clean.startswith(b"{")
                and len(first_raw) <= _MAX_JSONL_LINE_BYTES
                and first_clean.endswith(b"}")
            ):
                first_decode_err: Optional[json.JSONDecodeError] = None
                try:
                    first_obj = json.loads(
                        first_clean.decode("utf-8"), parse_constant=_reject_nan_constant
                    )
                except json.JSONDecodeError as exc:
                    first_obj = None
                    first_decode_err = exc
                except RecursionError as exc:
                    raise ValueError("JSON nesting depth exceeds maximum safe limit.") from exc
                else:
                    if not isinstance(first_obj, dict):
                        raise ValueError("Top-level JSON structure is not an object.")

                if first_obj is not None:
                    second_raw = _read_next_non_empty_line(fh, strip_bom=False)
                    if not second_raw:
                        return
                    _validate_jsonl_binary_stream(
                        fh,
                        initial_lines=(second_raw,),
                        strip_first_bom=False,
                        max_lines=None,
                        empty_error="JSONL file contains no JSON objects.",
                    )
                    return

                if first_decode_err is not None:
                    second_raw = _read_next_non_empty_line(fh, strip_bom=False)
                    if not second_raw:
                        raise first_decode_err

        if size_bytes <= _SMALL_JSON_FULL_STREAM_BYTES:
            with self._open_rb() as fh:
                events = ijson.basic_parse(_BomStrippingStream(fh))
                first = next(events, None)
                if first is None:
                    raise ValueError("Empty JSON document.")
                if first[0] == "start_array":
                    second = next(events, None)
                    if second is None or second[0] != "start_map":
                        raise ValueError("Top-level JSON structure is not an object.")
                elif first[0] != "start_map":
                    raise ValueError("Top-level JSON structure is not an object.")
                for _ in events:
                    pass
            return

        # Bounded streaming prefix check for large JSON/SARIF/OCSF (> 2 MB) without loading into RAM
        with self._open_rb() as fh:
            prefix = fh.read(_LARGE_JSON_PREFIX_BYTES)
        clean_prefix = _trim_incomplete_utf8_tail(_strip_utf8_bom(prefix).lstrip())
        if not clean_prefix:
            raise ValueError("Empty JSON file.")

        is_root_array = _validate_ijson_prefix(clean_prefix)

        # Tail sanity check for truncated large JSON object or array
        expected_tail = b"]" if is_root_array else b"}"
        try:
            with self._open_rb() as fh:
                if fh.seekable():
                    fh.seek(max(0, size_bytes - 4096))
                    tail = fh.read(4096).rstrip()
                    if tail and not tail.endswith(expected_tail):
                        raise ValueError(
                            f"Large JSON file appears truncated (missing closing '{expected_tail.decode('ascii')}')."
                        )
        except ValueError:
            raise
        except Exception:
            pass

    def _validate_csv_stream(self) -> None:
        with self._open_rb() as fh:
            head_buf = bytearray()
            while len(head_buf) < _HEAD_CHECK_BYTES:
                chunk = fh.read(_HEAD_CHECK_BYTES - len(head_buf))
                if not chunk:
                    break
                head_buf.extend(chunk)
            head = bytes(head_buf)
            _validate_csv_head_bytes(head)

            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                if b"\x00" in chunk:
                    raise ValueError("CSV input contains invalid binary NUL bytes.")

    def _validate_xml_stream(self) -> None:
        buf = bytearray()
        enc_checked = False
        with self._open_rb() as fh:
            while True:
                chunk = fh.read(_HEAD_CHECK_BYTES)
                if not chunk:
                    inspect_xml_prolog(bytes(buf), is_eof=True)
                    return
                buf.extend(chunk)
                if not enc_checked and len(buf) >= 2:
                    enc, _ = _detect_xml_encoding(bytes(buf))
                    if enc in ("utf-16-le", "utf-16-be"):
                        raise ValueError(
                            "Unsupported BOM-less UTF-16 XML encoding; provide a UTF-16 BOM or UTF-8."
                        )
                    if len(buf) >= 4 or enc is not None:
                        enc_checked = True
                root_reached, _ = inspect_xml_prolog(bytes(buf), is_eof=False)
                if root_reached:
                    return
                if len(buf) > MAX_XML_PROLOG_BYTES:
                    raise ValueError("XML prolog exceeds maximum safe size before root element.")

    def validate(self):
        if not os.path.lexists(self.file_path):
            self.ctx.logger.print_error(f"File does not exist: {self.file_path}")
            sys.exit(1)

        if self.pfh is not None and hasattr(self.pfh, "ensure_readable_file"):
            try:
                self.pfh.ensure_readable_file(self.file_path, label="File Validator", log=False)
            except Exception as exc:
                self.ctx.logger.print_error(f"File failed security validation: {exc}")
                sys.exit(1)
        else:
            try:
                st = os.lstat(self.file_path)
            except OSError as exc:
                self.ctx.logger.print_error(f"File is not accessible: {exc}")
                sys.exit(1)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                self.ctx.logger.print_error(
                    f"Refusing symlink or non-regular file: {self.file_path}"
                )
                sys.exit(1)

        if not os.path.exists(self.file_path):
            self.ctx.logger.print_error(f"File does not exist: {self.file_path}")
            sys.exit(1)

        if not os.access(self.file_path, os.R_OK):
            self.ctx.logger.print_error(f"File is not readable: {self.file_path}")
            sys.exit(1)

        if not self.is_valid_extension_structure():
            self.ctx.logger.print_error("File extention or initial structure invalid.")
            sys.exit(1)

        size_bytes = os.path.getsize(self.file_path)
        limit = self.max_large_size_bytes if self.allow_large else self.max_size_bytes

        if size_bytes > limit:
            self.ctx.logger.print_error(
                f"File exceeds size limit. Size: {size_bytes/1024/1024:.2f} MB exceeds limit"
                f"({limit/1024/1024:.0f} MB). Use --allow-large for enterprise-size reports."
            )
            sys.exit(1)

        if self.allow_large and size_bytes > self.max_size_bytes:
            self.ctx.logger.print_warning(
                f"⚠️ Large file mode enabled. File size = {size_bytes/1024/1024:.2f} MB. "
                f"Parsing may be slow or memory intensive."
            )

        self._record_allow_large_hint()

        ext = Path(str(self.file_path).lower()).suffix
        try:
            if ext == ".gz":
                self._validate_gzip_stream()
                self.ctx.logger.print_success(f"File validated: {self.file_path}")
            elif ext in (".jsonl", ".ndjson"):
                self._validate_jsonl_stream()
                self.ctx.logger.print_success(f"File validated: {self.file_path}")
            elif ext in (".json", ".sarif"):
                self._validate_json_stream(size_bytes)
                self.ctx.logger.print_success(f"File loaded: {self.file_path}")
            elif ext == ".csv":
                self._validate_csv_stream()
                self.ctx.logger.print_success(f"File validated: {self.file_path}")
            else:
                self._validate_xml_stream()
                self.ctx.logger.print_success(f"File validated: {self.file_path}")
        except (IncompleteJSONError, json.JSONDecodeError, zlib.error) as e:
            self.ctx.logger.print_error(f"Invalid JSON format: {e}")
            sys.exit(1)
        except ValueError as e:
            msg = str(e)
            if "not an object" in msg:
                self.ctx.logger.print_error("Top-level JSON structure is not an object.")
            else:
                self.ctx.logger.print_error(f"Invalid input structure: {e}")
            sys.exit(1)
        except Exception as e:
            self.ctx.logger.print_error(f"Error reading file: {e}")
            sys.exit(1)

        return self.file_path
