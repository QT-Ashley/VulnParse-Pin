# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""
VulnCheck KEV++ and ENISA EUVD extended threat-intelligence overlay service.

Provides:
- Fail-closed offline snapshot ingestion (JSON, JSONL/NDJSON, CSV) with zero egress,
  symlink/loop prevention, regular-file checks, 64 MiB byte cap, strict NaN/Infinity
  JSON rejection, and thread-safe CSV field-size-limit restoration.
- Owner-only 0o600 SQLite cache (`vulncheck_euvd_cache.sqlite3`) protected by an
  atomic 0o600 `.sig.json` SHA-256 / optional HMAC-SHA256 sidecar verified fail-closed
  on every open and operation.
- Opt-in HTTPS refresh functions blocked fail-closed under `--offline`, using strict
  HTTPS-only and pinned-IP SSRF guards (no redirects, no embedded credentials, no
  non-routable/loopback/private/link-local/metadata IPs, 64 MiB body cap).
- Statutory-boundary-safe scoring bonus helper that keeps CISA KEV as the sole
  BOD 26-04 trigger and avoids double-counting.
"""

from __future__ import annotations

import contextlib
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import stat
import threading
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlsplit, urlunsplit

fcntl: Any
try:
    import fcntl as _fcntl
    fcntl = _fcntl
except ImportError:
    fcntl = None

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPSConnection

from vulnparse_pin import UA
from vulnparse_pin.io.pfhandler import _UMASK_LOCK, _is_trusted_darwin_root_symlink
from vulnparse_pin.utils.sqlite_hardening import open_sqlite_connection

__all__ = [
    "DEFAULT_CACHE_FILENAME",
    "DEFAULT_VULNCHECK_KEV_ENDPOINT",
    "DEFAULT_EUVD_EXPLOITED_ENDPOINT",
    "MAX_SNAPSHOT_BYTES",
    "VULNCHECK_KEV_BONUS",
    "EUVD_EXPLOITED_BONUS",
    "MAX_EXTENDED_INTEL_BONUS",
    "VulnCheckKevRecord",
    "EuvdRecord",
    "ExtendedIntelOverlay",
    "load_vulncheck_kev_snapshot",
    "load_euvd_snapshot",
    "VulnCheckEuvdCache",
    "refresh_vulncheck_kev_online",
    "refresh_euvd_online",
    "compute_extended_intel_bonus",
]

DEFAULT_CACHE_FILENAME = "vulncheck_euvd_cache.sqlite3"
DEFAULT_VULNCHECK_KEV_ENDPOINT = "https://api.vulncheck.com/v3/index/vulncheck-kev"
DEFAULT_EUVD_EXPLOITED_ENDPOINT = "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"

MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
_MAX_SIG_BYTES = 64 * 1024  # 64 KiB cap for .sig.json sidecar
_MAX_CSV_FIELD_BYTES = 1 * 1024 * 1024  # 1 MiB bounded CSV field limit
_SQLITE_CHUNK_SIZE = 900
_CACHE_SCHEMA_VERSION = 1

VULNCHECK_KEV_BONUS = 1.5
EUVD_EXPLOITED_BONUS = 1.0
MAX_EXTENDED_INTEL_BONUS = 1.5

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CVE_FINDALL_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HEADER_UNSAFE_RE = re.compile(r"[\r\n\x00]")
_DELIM_SPLIT_RE = re.compile(r"[\r\n,;|]+")
_ALIAS_SPLIT_RE = re.compile(r"[\s,;|]+")
_UPPER_ID_PREFIXES = ("cve-", "euvd-", "ghsa-")
_SQLITE_SUFFIXES = frozenset({".sqlite3", ".sqlite", ".db"})
_SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_COMPAT_NETWORK = ipaddress.ip_network("::/96")

_BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.aws.internal",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
        "metadata.internal",
    }
)
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal")
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

_CSV_LIMIT_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Internal Utilities (Time, Validation, Symlink Safety, JSON/CSV Parsing)
# ---------------------------------------------------------------------------


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Invalid non-finite JSON numeric constant '{val}' in extended intelligence payload.")


def _normalize_cve_id(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().upper()
    if _CVE_RE.fullmatch(cleaned) is None:
        return None
    return cleaned


def _require_valid_cve_id(value: Any) -> str:
    norm = _normalize_cve_id(value)
    if norm is None:
        raise ValueError(f"Invalid CVE identifier: {value!r}")
    return norm


def _normalize_optional_text(value: Any) -> Optional[str]:
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    return text if text else None


def _coerce_nonneg_int(value: Any, *, field_name: str, strict: bool = False) -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        if strict:
            raise ValueError(f"Invalid {field_name}: boolean values are not permitted.")
        return 0
    if isinstance(value, int):
        if value < 0:
            if strict:
                raise ValueError(f"Invalid {field_name}: must be >= 0.")
            return 0
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or value < 0 or not value.is_integer():
            if strict:
                raise ValueError(f"Invalid {field_name}: expected non-negative integer.")
            return 0
        return int(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return 0
        if stripped.isdigit():
            return int(stripped)
        if strict:
            raise ValueError(f"Invalid {field_name}: expected non-negative integer.")
        return 0
    if strict:
        raise ValueError(f"Invalid {field_name}: expected non-negative integer.")
    return 0


def _coerce_count_or_list_len(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, (list, tuple, set)):
        return len(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return 0
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped, parse_constant=_reject_nan_constant)
                if isinstance(parsed, list):
                    return len(parsed)
            except (ValueError, RecursionError):
                return 0
        return _coerce_nonneg_int(stripped, field_name="count", strict=False)
    return _coerce_nonneg_int(value, field_name="count", strict=False)


def _coerce_cvss_score(value: Any, *, strict: bool = False) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, dict):
        nested = value.get("baseScore")
        if nested is None:
            nested = value.get("base_score")
        if nested is None:
            nested = value.get("score")
        return _coerce_cvss_score(nested, strict=strict)
    if isinstance(value, bool):
        if strict:
            raise ValueError("Invalid EUVD score: boolean values are not permitted.")
        return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped or stripped.lower() in {"n/a", "na", "none", "null", "-"}:
            return None
        try:
            parsed = float(stripped)
        except ValueError as exc:
            if strict:
                raise ValueError(f"Invalid EUVD score: {value!r}") from exc
            return None
    elif isinstance(value, (int, float)):
        parsed = float(value)
    else:
        if strict:
            raise ValueError(f"Invalid EUVD score type: {type(value).__name__}")
        return None

    if not math.isfinite(parsed) or parsed < 0.0 or parsed > 10.0:
        if strict:
            raise ValueError(f"Invalid EUVD score {parsed!r}: expected finite float in 0.0..10.0.")
        return None
    return 0.0 if parsed == 0.0 else parsed


def _coerce_bool_flag(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    if isinstance(value, str):
        low = value.strip().lower()
        if not low:
            return None
        if low in {"known", "true", "yes", "y", "1"}:
            return True
        if low in {"unknown", "false", "no", "n", "0"}:
            return False
    return None


def _normalize_string_tuple(values: Any) -> Tuple[str, ...]:
    if values is None or isinstance(values, bool):
        return ()
    items: List[str] = []
    if isinstance(values, str):
        stripped = values.strip()
        if not stripped:
            return ()
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped, parse_constant=_reject_nan_constant)
                if isinstance(parsed, list):
                    return _normalize_string_tuple(parsed)
            except (ValueError, RecursionError):
                pass
        for part in _DELIM_SPLIT_RE.split(stripped):
            item_str = part.strip()
            if item_str:
                items.append(item_str)
    elif isinstance(values, (list, tuple, set)):
        for entry in values:
            if isinstance(entry, str):
                for part in _DELIM_SPLIT_RE.split(entry.strip()):
                    item_str = part.strip()
                    if item_str:
                        items.append(item_str)
    return tuple(dict.fromkeys(items))


def _normalize_alias_tuple(values: Any) -> Tuple[str, ...]:
    if values is None or isinstance(values, bool):
        return ()
    items: List[str] = []

    def _add_alias(raw_alias: str) -> None:
        alias = raw_alias.strip()
        if not alias:
            return
        if alias.lower().startswith(_UPPER_ID_PREFIXES):
            alias = alias.upper()
        items.append(alias)

    if isinstance(values, str):
        stripped = values.strip()
        if not stripped:
            return ()
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped, parse_constant=_reject_nan_constant)
                if isinstance(parsed, list):
                    return _normalize_alias_tuple(parsed)
            except (ValueError, RecursionError):
                pass
        for part in _ALIAS_SPLIT_RE.split(stripped):
            _add_alias(part)
    elif isinstance(values, (list, tuple, set)):
        for entry in values:
            if isinstance(entry, str):
                for part in _ALIAS_SPLIT_RE.split(entry.strip()):
                    _add_alias(part)
    return tuple(dict.fromkeys(items))


def _extract_cves_from_value(value: Any) -> List[str]:
    found: List[str] = []
    if value is None or isinstance(value, bool):
        return found
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return found
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped, parse_constant=_reject_nan_constant)
                if isinstance(parsed, list):
                    return _extract_cves_from_value(parsed)
            except (ValueError, RecursionError):
                pass
        for match in _CVE_FINDALL_RE.findall(stripped):
            found.append(match.upper())
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            if isinstance(item, str):
                for match in _CVE_FINDALL_RE.findall(item):
                    found.append(match.upper())
    return list(dict.fromkeys(found))


def _normalize_target_cves(target_cves: Optional[Set[str]]) -> Optional[Set[str]]:
    if target_cves is None:
        return None
    normalized: Set[str] = set()
    for raw in target_cves:
        norm = _normalize_cve_id(raw)
        if norm is not None:
            normalized.add(norm)
    return normalized


def _check_no_symlinks_or_loops(target: Path, *, label: str) -> None:
    """Fail closed with ValueError if any path component or the target itself is a symlink/loop."""
    raw_str = str(target)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"Invalid {label} path.")

    raw = target.expanduser()
    if not raw.is_absolute():
        raw = Path(os.getcwd()) / raw

    anchor = Path(raw.anchor) if raw.anchor else Path("/")
    parts = raw.parts[1:] if raw.anchor else raw.parts
    cur = anchor
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop in {label}: {cur}") from exc
            raise ValueError(f"Could not inspect {label} for symlinks: {cur}") from exc
        if stat.S_ISLNK(st.st_mode):
            darwin_target = _is_trusted_darwin_root_symlink(cur, st)
            if darwin_target is not None:
                cur = darwin_target
                continue
            raise ValueError(f"Refusing symlink {label}: {cur}")


def _to_unresolved_abs_path(path: Union[Path, str], *, label: str) -> Path:
    if not isinstance(path, (Path, str)):
        raise ValueError(f"Invalid {label} path type: {type(path).__name__}")
    raw_str = str(path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"Invalid {label} path: must be a non-empty path without NUL bytes.")
    raw = Path(raw_str).expanduser()
    if not raw.is_absolute():
        raw = Path(os.getcwd()) / raw
    return raw


def _read_bounded_stream_bytes(fh: Any, *, max_bytes: int, label: str) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = fh.read(65536)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size of {max_bytes} bytes.")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_verified_snapshot_bytes(
    path: Union[Path, str],
    *,
    pfh: Optional[Any],
    max_bytes: int,
    label: str,
) -> Tuple[Path, bytes]:
    target = _to_unresolved_abs_path(path, label=label)
    _check_no_symlinks_or_loops(target, label=label)

    try:
        lst = os.lstat(target)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"{label} does not exist: {target}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {target}") from exc
        raise ValueError(f"Unable to inspect {label}: {exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlink {label}: {target}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular {label}: {target}")
    if os.name == "posix" and (lst.st_mode & 0o444) == 0:
        raise ValueError(
            f"Refusing unreadable permissions ({oct(stat.S_IMODE(lst.st_mode))}) on {label}: {target}"
        )
    if lst.st_size > max_bytes:
        raise ValueError(
            f"{label} size ({lst.st_size} bytes) exceeds maximum allowed limit ({max_bytes} bytes)."
        )

    if pfh is not None:
        try:
            fh_cm = pfh.open_for_read(target, mode="rb", label=label, log=False)
        except Exception as exc:
            raise ValueError(f"Unable to open {label} via file handler: {exc}") from exc
        with fh_cm as fh:
            if hasattr(fh, "fileno"):
                try:
                    fd_num = fh.fileno()
                    fst = os.fstat(fd_num)
                except (OSError, ValueError, io.UnsupportedOperation):
                    fst = None
                if fst is not None:
                    if not stat.S_ISREG(fst.st_mode):
                        raise ValueError(f"Refusing non-regular {label}: {target}")
                    if os.name == "posix" and (fst.st_mode & 0o444) == 0:
                        raise ValueError(
                            f"Refusing unreadable permissions ({oct(stat.S_IMODE(fst.st_mode))}) on {label}: {target}"
                        )
                    if fst.st_size > max_bytes:
                        raise ValueError(
                            f"{label} size ({fst.st_size} bytes) exceeds maximum allowed limit ({max_bytes} bytes)."
                        )
            data = _read_bounded_stream_bytes(fh, max_bytes=max_bytes, label=label)
        return target, data

    open_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        open_flags |= os.O_NONBLOCK

    try:
        fd = os.open(str(target), open_flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"{label} does not exist: {target}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink {label}: {target}") from exc
        raise ValueError(f"Unable to open {label}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {target}")
        if os.name == "posix" and (fst.st_mode & 0o444) == 0:
            raise ValueError(
                f"Refusing unreadable permissions ({oct(stat.S_IMODE(fst.st_mode))}) on {label}: {target}"
            )
        if fst.st_size > max_bytes:
            raise ValueError(
                f"{label} size ({fst.st_size} bytes) exceeds maximum allowed limit ({max_bytes} bytes)."
            )
    except BaseException:
        os.close(fd)
        raise

    with os.fdopen(fd, "rb") as fh:
        data = _read_bounded_stream_bytes(fh, max_bytes=max_bytes, label=label)
    return target, data


def _decode_strict_utf8_text(raw_bytes: bytes, *, label: str) -> str:
    if b"\x00" in raw_bytes:
        raise ValueError(f"{label} contains forbidden binary NUL bytes.")
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {exc}") from exc


def _parse_jsonl_records(text: str, *, label: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped, parse_constant=_reject_nan_constant)
        except RecursionError as exc:
            raise ValueError(f"{label} JSONL nesting depth exceeded at line {line_no}.") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL at line {line_no} of {label}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object at line {line_no} of {label}, got {type(obj).__name__}.")
        records.append(obj)
    return records


def _parse_csv_records(text: str, *, label: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    with _CSV_LIMIT_LOCK:
        prev_limit = csv.field_size_limit(_MAX_CSV_FIELD_BYTES)
        try:
            stream = io.StringIO(text, newline="")
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                raise ValueError(f"{label} CSV is missing a header row.")
            cleaned_headers = [str(h).strip() for h in reader.fieldnames if h is not None and str(h).strip()]
            if not cleaned_headers:
                raise ValueError(f"{label} CSV header row is empty.")
            for row in reader:
                if not isinstance(row, dict):
                    continue
                cleaned_row: Dict[str, Any] = {}
                for k, v in row.items():
                    if k is None:
                        continue
                    key = str(k).strip()
                    if key:
                        cleaned_row[key] = v
                if any(str(val or "").strip() for val in cleaned_row.values()):
                    records.append(cleaned_row)
        except csv.Error as exc:
            raise ValueError(f"Malformed CSV in {label}: {exc}") from exc
        finally:
            csv.field_size_limit(prev_limit)
    return records


def _extract_json_envelope_items(
    parsed: Any,
    *,
    allowed_keys: Tuple[str, ...],
    label: str,
) -> List[Dict[str, Any]]:
    if isinstance(parsed, list):
        items = parsed
    elif isinstance(parsed, dict):
        items = None
        for key in allowed_keys:
            candidate = parsed.get(key)
            if isinstance(candidate, list):
                items = candidate
                break
        if items is None:
            raise ValueError(
                f"{label} JSON object must contain a list under one of {allowed_keys}."
            )
    else:
        raise ValueError(f"{label} JSON root must be a list or object, got {type(parsed).__name__}.")

    rows: List[Dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            raise ValueError(f"{label} record at index {idx} must be a JSON object.")
        rows.append(entry)
    return rows


def _parse_structured_records(
    raw_bytes: bytes,
    *,
    suffix_hint: str,
    allowed_json_keys: Tuple[str, ...],
    label: str,
) -> List[Dict[str, Any]]:
    text = _decode_strict_utf8_text(raw_bytes, label=label)
    stripped = text.strip()
    if not stripped:
        return []

    ext = suffix_hint.lower()
    if ext == ".csv":
        return _parse_csv_records(text, label=label)
    if ext in {".jsonl", ".ndjson"}:
        return _parse_jsonl_records(text, label=label)

    if ext == ".json" or stripped[0] in {"{", "["}:
        try:
            parsed = json.loads(stripped, parse_constant=_reject_nan_constant)
        except RecursionError as exc:
            raise ValueError(f"{label} JSON nesting depth exceeded.") from exc
        except json.JSONDecodeError as exc:
            non_empty_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            if exc.msg == "Extra data" and len(non_empty_lines) > 1 and all(
                ln.startswith("{") for ln in non_empty_lines
            ):
                return _parse_jsonl_records(text, label=label)
            raise ValueError(f"Invalid JSON in {label}: {exc}") from exc
        return _extract_json_envelope_items(parsed, allowed_keys=allowed_json_keys, label=label)

    return _parse_csv_records(text, label=label)


def _is_present_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return True


def _lookup_row_value(row: Mapping[str, Any], keys: Tuple[str, ...]) -> Any:
    for key in keys:
        if key in row and _is_present_value(row[key]):
            return row[key]
    lower_map = {str(k).strip().lower(): v for k, v in row.items()}
    for key in keys:
        low_key = key.lower()
        if low_key in lower_map and _is_present_value(lower_map[low_key]):
            return lower_map[low_key]
    return None


def _pick_earlier_date(first: Optional[str], second: Optional[str]) -> Optional[str]:
    if not first:
        return second
    if not second:
        return first
    return min(first, second)


# ---------------------------------------------------------------------------
# 1. Data Model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VulnCheckKevRecord:
    """Normalized VulnCheck KEV++ intelligence record keyed by CVE ID."""

    cve_id: str
    in_vulncheck_kev: bool = True
    vulncheck_ransomware: bool = False
    date_added: Optional[str] = None
    vendor_project: Optional[str] = None
    product: Optional[str] = None
    xdb_count: int = 0
    reported_exploitation_count: int = 0
    sources: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        norm_cve = _require_valid_cve_id(self.cve_id)
        object.__setattr__(self, "cve_id", norm_cve)
        object.__setattr__(self, "in_vulncheck_kev", bool(self.in_vulncheck_kev))
        object.__setattr__(self, "vulncheck_ransomware", bool(self.vulncheck_ransomware))
        object.__setattr__(self, "date_added", _normalize_optional_text(self.date_added))
        object.__setattr__(self, "vendor_project", _normalize_optional_text(self.vendor_project))
        object.__setattr__(self, "product", _normalize_optional_text(self.product))
        object.__setattr__(
            self,
            "xdb_count",
            _coerce_nonneg_int(self.xdb_count, field_name="xdb_count", strict=True),
        )
        object.__setattr__(
            self,
            "reported_exploitation_count",
            _coerce_nonneg_int(
                self.reported_exploitation_count,
                field_name="reported_exploitation_count",
                strict=True,
            ),
        )
        object.__setattr__(self, "sources", _normalize_string_tuple(self.sources))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "in_vulncheck_kev": self.in_vulncheck_kev,
            "vulncheck_ransomware": self.vulncheck_ransomware,
            "date_added": self.date_added,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "xdb_count": self.xdb_count,
            "reported_exploitation_count": self.reported_exploitation_count,
            "sources": list(self.sources),
        }


@dataclass(frozen=True)
class EuvdRecord:
    """Normalized ENISA EUVD intelligence record keyed by CVE ID."""

    cve_id: str
    euvd_id: str
    euvd_exploited: bool = False
    euvd_score: Optional[float] = None
    date_published: Optional[str] = None
    enisa_id: Optional[str] = None
    aliases: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        norm_cve = _require_valid_cve_id(self.cve_id)
        raw_euvd = _normalize_optional_text(self.euvd_id)
        if not raw_euvd:
            raise ValueError("EuvdRecord.euvd_id must be a non-empty string.")
        norm_euvd = raw_euvd.upper() if raw_euvd.lower().startswith("euvd-") else raw_euvd
        norm_score = _coerce_cvss_score(self.euvd_score, strict=True)
        object.__setattr__(self, "cve_id", norm_cve)
        object.__setattr__(self, "euvd_id", norm_euvd)
        object.__setattr__(self, "euvd_exploited", bool(self.euvd_exploited))
        object.__setattr__(self, "euvd_score", norm_score)
        object.__setattr__(self, "date_published", _normalize_optional_text(self.date_published))
        object.__setattr__(self, "enisa_id", _normalize_optional_text(self.enisa_id))
        object.__setattr__(self, "aliases", _normalize_alias_tuple(self.aliases))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "euvd_id": self.euvd_id,
            "euvd_exploited": self.euvd_exploited,
            "euvd_score": self.euvd_score,
            "date_published": self.date_published,
            "enisa_id": self.enisa_id,
            "aliases": list(self.aliases),
        }


@dataclass(frozen=True)
class ExtendedIntelOverlay:
    """Combined per-CVE lookup result across VulnCheck KEV++ and ENISA EUVD."""

    in_vulncheck_kev: bool = False
    vulncheck_ransomware: bool = False
    euvd_id: Optional[str] = None
    euvd_exploited: bool = False
    euvd_score: Optional[float] = None
    sources: Tuple[str, ...] = ()
    cve_id: Optional[str] = None
    vulncheck_date_added: Optional[str] = None
    vulncheck_vendor_project: Optional[str] = None
    vulncheck_product: Optional[str] = None
    vulncheck_xdb_count: int = 0
    vulncheck_reported_exploitation_count: int = 0
    euvd_date_published: Optional[str] = None
    euvd_enisa_id: Optional[str] = None
    euvd_aliases: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.cve_id is not None:
            object.__setattr__(self, "cve_id", _require_valid_cve_id(self.cve_id))
        object.__setattr__(self, "in_vulncheck_kev", bool(self.in_vulncheck_kev))
        object.__setattr__(self, "vulncheck_ransomware", bool(self.vulncheck_ransomware))
        raw_euvd = _normalize_optional_text(self.euvd_id)
        if raw_euvd is not None and raw_euvd.lower().startswith("euvd-"):
            raw_euvd = raw_euvd.upper()
        object.__setattr__(self, "euvd_id", raw_euvd)
        object.__setattr__(self, "euvd_exploited", bool(self.euvd_exploited))
        object.__setattr__(self, "euvd_score", _coerce_cvss_score(self.euvd_score, strict=True))
        object.__setattr__(self, "sources", _normalize_string_tuple(self.sources))
        object.__setattr__(self, "vulncheck_date_added", _normalize_optional_text(self.vulncheck_date_added))
        object.__setattr__(self, "vulncheck_vendor_project", _normalize_optional_text(self.vulncheck_vendor_project))
        object.__setattr__(self, "vulncheck_product", _normalize_optional_text(self.vulncheck_product))
        object.__setattr__(
            self,
            "vulncheck_xdb_count",
            _coerce_nonneg_int(self.vulncheck_xdb_count, field_name="vulncheck_xdb_count", strict=True),
        )
        object.__setattr__(
            self,
            "vulncheck_reported_exploitation_count",
            _coerce_nonneg_int(
                self.vulncheck_reported_exploitation_count,
                field_name="vulncheck_reported_exploitation_count",
                strict=True,
            ),
        )
        object.__setattr__(self, "euvd_date_published", _normalize_optional_text(self.euvd_date_published))
        object.__setattr__(self, "euvd_enisa_id", _normalize_optional_text(self.euvd_enisa_id))
        object.__setattr__(self, "euvd_aliases", _normalize_alias_tuple(self.euvd_aliases))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "in_vulncheck_kev": self.in_vulncheck_kev,
            "vulncheck_ransomware": self.vulncheck_ransomware,
            "euvd_id": self.euvd_id,
            "euvd_exploited": self.euvd_exploited,
            "euvd_score": self.euvd_score,
            "sources": list(self.sources),
            "vulncheck_date_added": self.vulncheck_date_added,
            "vulncheck_vendor_project": self.vulncheck_vendor_project,
            "vulncheck_product": self.vulncheck_product,
            "vulncheck_xdb_count": self.vulncheck_xdb_count,
            "vulncheck_reported_exploitation_count": self.vulncheck_reported_exploitation_count,
            "euvd_date_published": self.euvd_date_published,
            "euvd_enisa_id": self.euvd_enisa_id,
            "euvd_aliases": list(self.euvd_aliases),
        }


# ---------------------------------------------------------------------------
# 2. Offline Snapshot Ingestion (Zero Egress Required)
# ---------------------------------------------------------------------------


def _merge_vulncheck_records(existing: VulnCheckKevRecord, incoming: VulnCheckKevRecord) -> VulnCheckKevRecord:
    return VulnCheckKevRecord(
        cve_id=existing.cve_id,
        in_vulncheck_kev=existing.in_vulncheck_kev or incoming.in_vulncheck_kev,
        vulncheck_ransomware=existing.vulncheck_ransomware or incoming.vulncheck_ransomware,
        date_added=_pick_earlier_date(existing.date_added, incoming.date_added),
        vendor_project=existing.vendor_project or incoming.vendor_project,
        product=existing.product or incoming.product,
        xdb_count=max(existing.xdb_count, incoming.xdb_count),
        reported_exploitation_count=max(
            existing.reported_exploitation_count,
            incoming.reported_exploitation_count,
        ),
        sources=tuple(dict.fromkeys((*existing.sources, *incoming.sources))),
    )


def _parse_vulncheck_rows(
    rows: Sequence[Mapping[str, Any]],
    *,
    target_cves: Optional[Set[str]] = None,
) -> Dict[str, VulnCheckKevRecord]:
    norm_targets = _normalize_target_cves(target_cves)
    results: Dict[str, VulnCheckKevRecord] = {}
    if norm_targets is not None and not norm_targets:
        return results

    for row in rows:
        raw_cves = _lookup_row_value(row, ("cve", "cveID", "cve_id", "cves", "CVE"))
        cves = _extract_cves_from_value(raw_cves)
        if not cves:
            continue

        raw_ransomware = _lookup_row_value(
            row,
            (
                "knownRansomwareCampaignUse",
                "known_ransomware_campaign_use",
                "vulncheck_ransomware",
                "ransomware",
            ),
        )
        ransomware_flag = _coerce_bool_flag(raw_ransomware) is True

        raw_in_kev = _lookup_row_value(row, ("in_vulncheck_kev",))
        in_kev_flag = True if raw_in_kev is None else (_coerce_bool_flag(raw_in_kev) is not False)

        date_added = _normalize_optional_text(
            _lookup_row_value(row, ("date_added", "dateAdded", "cisa_date_added"))
        )
        vendor_project = _normalize_optional_text(
            _lookup_row_value(row, ("vendorProject", "vendor_project", "vendor"))
        )
        product = _normalize_optional_text(_lookup_row_value(row, ("product",)))

        xdb_raw = _lookup_row_value(row, ("vulncheck_xdb", "xdb_count", "xdb"))
        xdb_count = _coerce_count_or_list_len(xdb_raw)

        rep_raw = _lookup_row_value(
            row,
            ("vulncheck_reported_exploitation", "reported_exploitation_count"),
        )
        rep_count = _coerce_count_or_list_len(rep_raw)

        explicit_sources = _normalize_string_tuple(_lookup_row_value(row, ("sources", "source")))
        merged_sources = tuple(dict.fromkeys(("vulncheck_kev", *explicit_sources)))

        for cve_id in cves:
            if norm_targets is not None and cve_id not in norm_targets:
                continue
            record = VulnCheckKevRecord(
                cve_id=cve_id,
                in_vulncheck_kev=in_kev_flag,
                vulncheck_ransomware=ransomware_flag,
                date_added=date_added,
                vendor_project=vendor_project,
                product=product,
                xdb_count=xdb_count,
                reported_exploitation_count=rep_count,
                sources=merged_sources,
            )
            if cve_id in results:
                results[cve_id] = _merge_vulncheck_records(results[cve_id], record)
            else:
                results[cve_id] = record

    return results


def load_vulncheck_kev_snapshot(
    path: Union[Path, str],
    *,
    pfh: Optional[Any] = None,
    target_cves: Optional[Set[str]] = None,
) -> Dict[str, VulnCheckKevRecord]:
    """
    Load a local offline VulnCheck KEV++ snapshot (JSON, JSONL/NDJSON, or CSV).

    Enforces symlink/loop protection, regular-file checks, 64 MiB byte cap,
    strict JSON `parse_constant` rejecting `NaN`/`Infinity`, and thread-safe
    `csv.field_size_limit` restoration.
    """
    target, raw_bytes = _read_verified_snapshot_bytes(
        path,
        pfh=pfh,
        max_bytes=MAX_SNAPSHOT_BYTES,
        label="VulnCheck KEV snapshot",
    )
    rows = _parse_structured_records(
        raw_bytes,
        suffix_hint=target.suffix,
        allowed_json_keys=("data", "vulnerabilities"),
        label="VulnCheck KEV snapshot",
    )
    return _parse_vulncheck_rows(rows, target_cves=target_cves)


def _merge_euvd_records(existing: EuvdRecord, incoming: EuvdRecord) -> EuvdRecord:
    if incoming.euvd_exploited and not existing.euvd_exploited:
        primary_id = incoming.euvd_id
    elif existing.euvd_exploited and not incoming.euvd_exploited:
        primary_id = existing.euvd_id
    else:
        primary_id = min(existing.euvd_id, incoming.euvd_id)

    scores = [s for s in (existing.euvd_score, incoming.euvd_score) if s is not None]
    merged_score = max(scores) if scores else None

    return EuvdRecord(
        cve_id=existing.cve_id,
        euvd_id=primary_id,
        euvd_exploited=existing.euvd_exploited or incoming.euvd_exploited,
        euvd_score=merged_score,
        date_published=_pick_earlier_date(existing.date_published, incoming.date_published),
        enisa_id=existing.enisa_id or incoming.enisa_id,
        aliases=tuple(dict.fromkeys((*existing.aliases, *incoming.aliases))),
    )


def _parse_euvd_rows(
    rows: Sequence[Mapping[str, Any]],
    *,
    target_cves: Optional[Set[str]] = None,
    default_exploited: bool = False,
) -> Dict[str, EuvdRecord]:
    norm_targets = _normalize_target_cves(target_cves)
    results: Dict[str, EuvdRecord] = {}
    if norm_targets is not None and not norm_targets:
        return results

    for row in rows:
        raw_id = _normalize_optional_text(_lookup_row_value(row, ("id", "euvd_id", "euvdId")))
        enisa_id = _normalize_optional_text(_lookup_row_value(row, ("enisa_id", "enisaId")))
        euvd_id = raw_id or enisa_id
        if not euvd_id:
            continue

        raw_aliases = _lookup_row_value(row, ("aliases", "alias"))
        raw_cve = _lookup_row_value(row, ("cve", "cve_id", "cveId", "cveID", "cves", "CVE"))

        alias_tokens = _normalize_alias_tuple(raw_aliases)
        cves = list(
            dict.fromkeys(
                [
                    *_extract_cves_from_value(raw_aliases),
                    *_extract_cves_from_value(raw_cve),
                ]
            )
        )
        if not cves:
            continue

        all_aliases = tuple(dict.fromkeys((*alias_tokens, *cves)))

        raw_exploited = _lookup_row_value(
            row,
            (
                "exploited",
                "known_exploited",
                "euvd_exploited",
                "isExploited",
                "is_exploited",
                "exploitedInWild",
                "exploited_in_wild",
            ),
        )
        parsed_exploited = _coerce_bool_flag(raw_exploited)
        euvd_exploited = default_exploited if parsed_exploited is None else parsed_exploited

        raw_score = _lookup_row_value(
            row,
            ("baseScore", "cvss", "base_score", "euvd_score", "cvss_score", "cvssScore"),
        )
        euvd_score = _coerce_cvss_score(raw_score, strict=False)

        date_published = _normalize_optional_text(
            _lookup_row_value(row, ("datePublished", "date_published", "published", "dateUpdated"))
        )

        for cve_id in cves:
            if norm_targets is not None and cve_id not in norm_targets:
                continue
            record = EuvdRecord(
                cve_id=cve_id,
                euvd_id=euvd_id,
                euvd_exploited=euvd_exploited,
                euvd_score=euvd_score,
                date_published=date_published,
                enisa_id=enisa_id,
                aliases=all_aliases,
            )
            if cve_id in results:
                results[cve_id] = _merge_euvd_records(results[cve_id], record)
            else:
                results[cve_id] = record

    return results


def load_euvd_snapshot(
    path: Union[Path, str],
    *,
    pfh: Optional[Any] = None,
    target_cves: Optional[Set[str]] = None,
) -> Dict[str, EuvdRecord]:
    """
    Load a local offline ENISA EUVD snapshot (JSON, JSONL/NDJSON, or CSV).

    Enforces symlink/loop protection, regular-file checks, 64 MiB byte cap,
    strict JSON `parse_constant` rejecting `NaN`/`Infinity`, non-finite/bool score
    rejection, and thread-safe `csv.field_size_limit` restoration.
    """
    target, raw_bytes = _read_verified_snapshot_bytes(
        path,
        pfh=pfh,
        max_bytes=MAX_SNAPSHOT_BYTES,
        label="ENISA EUVD snapshot",
    )
    rows = _parse_structured_records(
        raw_bytes,
        suffix_hint=target.suffix,
        allowed_json_keys=("items", "vulnerabilities"),
        label="ENISA EUVD snapshot",
    )
    return _parse_euvd_rows(rows, target_cves=target_cves, default_exploited=False)


# ---------------------------------------------------------------------------
# 3. Signed 0o600 Local SQLite Cache (VulnCheckEuvdCache)
# ---------------------------------------------------------------------------


class VulnCheckEuvdCache:
    """
    Owner-only (0o600) SQLite cache for VulnCheck KEV++ and ENISA EUVD records
    with atomic 0o600 `.sig.json` integrity verification (SHA-256 + optional HMAC-SHA256).

    Fails closed (`ValueError`) on every open and operation if the database or sidecar
    is tampered, missing, symlinked, non-regular, or exposes group/world permission bits
    (`st_mode & 0o077 != 0`).
    """

    def __init__(
        self,
        path: Optional[Union[Path, str]] = None,
        *,
        cache_dir: Optional[Union[Path, str]] = None,
        db_path: Optional[Union[Path, str]] = None,
        pfh: Optional[Any] = None,
        create_if_missing: bool = True,
    ) -> None:
        self._pfh = pfh
        self._lock = threading.RLock()
        self.db_path = self._resolve_db_path(path=path, cache_dir=cache_dir, db_path=db_path)
        self.sig_path = Path(f"{self.db_path}.sig.json")
        self.lock_path = Path(f"{self.db_path}.lock")
        self._proc_lock_depth = 0
        self._proc_lock_exclusive = False
        self._proc_lock_fd: Optional[int] = None

        _check_no_symlinks_or_loops(self.db_path, label="VulnCheck/EUVD SQLite cache")
        _check_no_symlinks_or_loops(self.sig_path, label="VulnCheck/EUVD SQLite signature")
        _check_no_symlinks_or_loops(self.lock_path, label="VulnCheck/EUVD SQLite lockfile")

        if os.path.lexists(str(self.db_path)):
            with self._process_lock(exclusive=False):
                self._check_all_paths_no_symlinks(forbid_journal_sidecars=True)
                if os.path.lexists(str(self.db_path)):
                    self._verify_integrity_fail_closed()
                    self._verify_sqlite_health_readonly()
                    return

        with self._process_lock(exclusive=bool(create_if_missing)):
            self._check_all_paths_no_symlinks(forbid_journal_sidecars=True)
            db_exists = os.path.lexists(str(self.db_path))
            sig_exists = os.path.lexists(str(self.sig_path))

            if db_exists:
                self._verify_integrity_fail_closed()
                self._verify_sqlite_health_readonly()
            elif sig_exists:
                raise ValueError(
                    f"Orphan SQLite signature sidecar without database file: {self.sig_path}"
                )
            elif create_if_missing:
                self._initialize_new_db()
            else:
                raise FileNotFoundError(f"VulnCheck/EUVD SQLite cache does not exist: {self.db_path}")

    @staticmethod
    def _resolve_db_path(
        *,
        path: Optional[Union[Path, str]],
        cache_dir: Optional[Union[Path, str]],
        db_path: Optional[Union[Path, str]],
    ) -> Path:
        provided = sum(1 for item in (path, cache_dir, db_path) if item is not None)
        if provided == 0:
            raise ValueError("VulnCheckEuvdCache requires a cache directory or SQLite database path.")
        if provided > 1:
            raise ValueError("Specify only one of path, cache_dir, or db_path for VulnCheckEuvdCache.")

        if cache_dir is not None:
            base = _to_unresolved_abs_path(cache_dir, label="VulnCheck/EUVD cache directory")
            _check_no_symlinks_or_loops(base, label="VulnCheck/EUVD cache directory")
            return base / DEFAULT_CACHE_FILENAME

        if db_path is not None:
            resolved = _to_unresolved_abs_path(db_path, label="VulnCheck/EUVD SQLite cache")
            _check_no_symlinks_or_loops(resolved, label="VulnCheck/EUVD SQLite cache")
            if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
                raise ValueError(f"Expected SQLite file path, got directory: {resolved}")
            return resolved

        assert path is not None
        candidate = _to_unresolved_abs_path(path, label="VulnCheck/EUVD SQLite cache")
        _check_no_symlinks_or_loops(candidate, label="VulnCheck/EUVD SQLite cache")
        if os.path.lexists(str(candidate)):
            st = os.lstat(str(candidate))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink VulnCheck/EUVD SQLite cache: {candidate}")
            if stat.S_ISDIR(st.st_mode):
                return candidate / DEFAULT_CACHE_FILENAME
            return candidate
        if candidate.suffix.lower() in _SQLITE_SUFFIXES:
            return candidate
        return candidate / DEFAULT_CACHE_FILENAME

    @staticmethod
    def _hmac_key_bytes() -> Optional[bytes]:
        raw_val = os.getenv("VP_SQLITE_HMAC_KEY")
        return raw_val.encode("utf-8") if raw_val else None

    def _sidecar_paths(self) -> Tuple[Path, ...]:
        base = str(self.db_path)
        return tuple(Path(f"{base}{suffix}") for suffix in _SQLITE_SIDECAR_SUFFIXES)

    def _check_pfh_allowed_roots(self) -> None:
        if self._pfh is not None and getattr(self._pfh, "enforce_roots_on_write", False):
            assert_roots = getattr(self._pfh, "_assert_within_roots", None)
            if callable(assert_roots):
                try:
                    assert_roots(self.db_path, "VulnCheck/EUVD SQLite cache")
                    assert_roots(self.sig_path, "VulnCheck/EUVD SQLite signature")
                    assert_roots(self.lock_path, "VulnCheck/EUVD SQLite lockfile")
                except Exception as exc:
                    raise ValueError(f"VulnCheck/EUVD SQLite cache path violates allowed roots: {exc}") from exc

    def _open_lock_fd(self, *, exclusive: bool) -> Optional[int]:
        nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
        nonblock_flag = getattr(os, "O_NONBLOCK", 0)
        rw_flags = os.O_CREAT | os.O_RDWR | nofollow_flag | nonblock_flag
        ro_flags = os.O_RDONLY | nofollow_flag | nonblock_flag

        def _open_rw_0600() -> int:
            if os.name == "posix":
                with _UMASK_LOCK:
                    prev_umask = os.umask(0o177)
                    try:
                        return os.open(str(self.lock_path), rw_flags, 0o600)
                    finally:
                        os.umask(prev_umask)
            return os.open(str(self.lock_path), rw_flags, 0o600)

        def _validate_open_fd(fd_num: int, *, tighten_mode: bool) -> int:
            try:
                fst = os.fstat(fd_num)
                if not stat.S_ISREG(fst.st_mode):
                    raise ValueError(
                        f"Refusing non-regular VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                    )
                if tighten_mode and os.name == "posix" and hasattr(os, "fchmod"):
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(fd_num, 0o600)
            except BaseException:
                try:
                    os.close(fd_num)
                except OSError:
                    pass
                raise
            return fd_num

        if exclusive:
            self._ensure_parent_dir()
            _check_no_symlinks_or_loops(self.lock_path, label="VulnCheck/EUVD SQLite lockfile")
            try:
                fd = _open_rw_0600()
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(
                        f"Refusing symlink VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                    ) from exc
                if exc.errno == errno.EISDIR:
                    raise ValueError(
                        f"Refusing non-regular VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                    ) from exc
                raise ValueError(
                    f"Unable to open VulnCheck/EUVD SQLite lockfile: {exc}"
                ) from exc
            return _validate_open_fd(fd, tighten_mode=True)

        # Shared (read-only) lock path: open existing lockfile read-only first
        try:
            fd = os.open(str(self.lock_path), ro_flags)
            return _validate_open_fd(fd, tighten_mode=False)
        except FileNotFoundError:
            pass
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(
                    f"Refusing symlink VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                ) from exc
            if exc.errno == errno.EISDIR:
                raise ValueError(
                    f"Refusing non-regular VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                ) from exc
            raise ValueError(
                f"Unable to open VulnCheck/EUVD SQLite lockfile: {exc}"
            ) from exc

        # Lockfile does not exist yet: avoid O_CREAT|O_RDWR on non-writable directories,
        # otherwise try 0o600 creation to take LOCK_SH and degrade cleanly to unlocked
        # read-only mode on RO mounts or missing directories.
        parent_dir = self.lock_path.parent
        if os.path.lexists(str(parent_dir)) and not os.access(str(parent_dir), os.W_OK):
            return None
        try:
            fd = _open_rw_0600()
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(
                    f"Refusing symlink VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                ) from exc
            if exc.errno == errno.EISDIR:
                raise ValueError(
                    f"Refusing non-regular VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                ) from exc
            if exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM):
                try:
                    fd = os.open(str(self.lock_path), ro_flags)
                    return _validate_open_fd(fd, tighten_mode=False)
                except FileNotFoundError:
                    return None
                except OSError as ro_exc:
                    if ro_exc.errno == errno.ELOOP:
                        raise ValueError(
                            f"Refusing symlink VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                        ) from ro_exc
                    if ro_exc.errno == errno.EISDIR:
                        raise ValueError(
                            f"Refusing non-regular VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                        ) from ro_exc
                    if ro_exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM):
                        return None
                    raise ValueError(
                        f"Unable to open VulnCheck/EUVD SQLite lockfile: {ro_exc}"
                    ) from ro_exc
            raise ValueError(
                f"Unable to open VulnCheck/EUVD SQLite lockfile: {exc}"
            ) from exc
        return _validate_open_fd(fd, tighten_mode=True)

    @contextlib.contextmanager
    def _process_lock(self, *, exclusive: bool) -> Iterator[None]:
        """
        Reentrant per-instance, cross-process `fcntl.flock` lock on `<db_path>.lock`.

        Rejects symlinked or non-regular lockfiles fail-closed via `O_NOFOLLOW` +
        `S_ISREG`. On read-only mounts where `<db_path>.lock` does not yet exist,
        `exclusive=False` degrades cleanly to unlocked read-only verification.
        """
        with self._lock:
            if self._proc_lock_depth > 0:
                if exclusive and not self._proc_lock_exclusive:
                    raise RuntimeError(
                        "Cannot upgrade shared VulnCheck/EUVD cache lock to exclusive reentrantly."
                    )
                self._proc_lock_depth += 1
                try:
                    yield
                finally:
                    self._proc_lock_depth -= 1
                return

            _check_no_symlinks_or_loops(self.db_path, label="VulnCheck/EUVD SQLite cache")
            _check_no_symlinks_or_loops(self.sig_path, label="VulnCheck/EUVD SQLite signature")
            _check_no_symlinks_or_loops(self.lock_path, label="VulnCheck/EUVD SQLite lockfile")
            self._check_pfh_allowed_roots()

            if fcntl is None:
                if os.path.lexists(str(self.lock_path)):
                    try:
                        lst = os.lstat(str(self.lock_path))
                    except OSError as exc:
                        raise ValueError(
                            f"Unable to inspect VulnCheck/EUVD SQLite lockfile: {exc}"
                        ) from exc
                    if stat.S_ISLNK(lst.st_mode):
                        raise ValueError(
                            f"Refusing symlink VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                        )
                    if not stat.S_ISREG(lst.st_mode):
                        raise ValueError(
                            f"Refusing non-regular VulnCheck/EUVD SQLite lockfile: {self.lock_path}"
                        )
                self._proc_lock_depth = 1
                self._proc_lock_exclusive = bool(exclusive)
                self._proc_lock_fd = None
                try:
                    yield
                finally:
                    self._proc_lock_depth = 0
                    self._proc_lock_exclusive = False
                    self._proc_lock_fd = None
                return

            fd = self._open_lock_fd(exclusive=exclusive)
            try:
                if fd is not None:
                    lock_op = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
                    fcntl.flock(fd, lock_op)
            except BaseException:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise

            self._proc_lock_depth = 1
            self._proc_lock_exclusive = bool(exclusive)
            self._proc_lock_fd = fd
            try:
                yield
            finally:
                unlock_err: Optional[OSError] = None
                try:
                    if fd is not None:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        except OSError as exc:
                            unlock_err = exc
                finally:
                    self._proc_lock_depth = 0
                    self._proc_lock_exclusive = False
                    self._proc_lock_fd = None
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                if unlock_err is not None:
                    raise unlock_err

    def _check_all_paths_no_symlinks(self, *, forbid_journal_sidecars: bool = False) -> None:
        _check_no_symlinks_or_loops(self.db_path, label="VulnCheck/EUVD SQLite cache")
        _check_no_symlinks_or_loops(self.sig_path, label="VulnCheck/EUVD SQLite signature")
        _check_no_symlinks_or_loops(self.lock_path, label="VulnCheck/EUVD SQLite lockfile")
        self._check_pfh_allowed_roots()
        for sidecar in self._sidecar_paths():
            if os.path.lexists(str(sidecar)):
                _check_no_symlinks_or_loops(sidecar, label="VulnCheck/EUVD SQLite journal sidecar")
                if forbid_journal_sidecars:
                    raise ValueError(
                        f"Refusing unexpected SQLite journal/WAL sidecar at rest: {sidecar.name}"
                    )
                self._assert_regular_owner_only_path(sidecar, label="VulnCheck/EUVD SQLite journal sidecar")

    @staticmethod
    def _assert_regular_owner_only_path(file_path: Path, *, label: str) -> os.stat_result:
        try:
            st = os.lstat(str(file_path))
        except FileNotFoundError as exc:
            raise ValueError(f"Missing {label}: {file_path}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop in {label}: {file_path}") from exc
            raise ValueError(f"Unable to inspect {label}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink {label}: {file_path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {file_path}")
        if os.name == "posix" and (st.st_mode & 0o077) != 0:
            raise ValueError(
                f"Refusing permissive permissions ({oct(stat.S_IMODE(st.st_mode))}) on {label}: "
                f"must be owner-only (0o600)."
            )
        if os.name == "posix" and (st.st_mode & 0o444) == 0:
            raise ValueError(
                f"Refusing unreadable permissions ({oct(stat.S_IMODE(st.st_mode))}) on {label}: {file_path}"
            )
        return st

    @staticmethod
    def _open_verified_readonly_fd(file_path: Path, *, label: str) -> int:
        open_flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            open_flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            open_flags |= os.O_NONBLOCK

        try:
            fd = os.open(str(file_path), open_flags)
        except FileNotFoundError as exc:
            raise ValueError(f"Missing {label}: {file_path}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink {label}: {file_path}") from exc
            raise ValueError(f"Unable to open {label}: {exc}") from exc

        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular {label}: {file_path}")
            if os.name == "posix" and (fst.st_mode & 0o077) != 0:
                raise ValueError(
                    f"Refusing permissive permissions ({oct(stat.S_IMODE(fst.st_mode))}) on {label}: "
                    f"must be owner-only (0o600)."
                )
            if os.name == "posix" and (fst.st_mode & 0o444) == 0:
                raise ValueError(
                    f"Refusing unreadable permissions ({oct(stat.S_IMODE(fst.st_mode))}) on {label}: {file_path}"
                )
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _compute_db_sha256(self) -> str:
        fd = self._open_verified_readonly_fd(self.db_path, label="VulnCheck/EUVD SQLite cache")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _read_verified_sig_payload(self) -> Dict[str, Any]:
        fd = self._open_verified_readonly_fd(self.sig_path, label="VulnCheck/EUVD SQLite signature")
        with os.fdopen(fd, "rb") as fh:
            raw_bytes = _read_bounded_stream_bytes(
                fh,
                max_bytes=_MAX_SIG_BYTES,
                label="VulnCheck/EUVD SQLite signature",
            )
        text = _decode_strict_utf8_text(raw_bytes, label="VulnCheck/EUVD SQLite signature")
        try:
            payload = json.loads(text, parse_constant=_reject_nan_constant)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Corrupt VulnCheck/EUVD SQLite signature sidecar: {exc}") from exc
        if not isinstance(payload, dict):
            raise ValueError("VulnCheck/EUVD SQLite signature sidecar must be a JSON object.")
        return payload

    def _verify_integrity_fail_closed(self) -> Dict[str, Any]:
        self._check_all_paths_no_symlinks(forbid_journal_sidecars=True)
        self._assert_regular_owner_only_path(self.db_path, label="VulnCheck/EUVD SQLite cache")
        self._assert_regular_owner_only_path(self.sig_path, label="VulnCheck/EUVD SQLite signature")

        payload = self._read_verified_sig_payload()
        schema_ver = payload.get("schema_version")
        if isinstance(schema_ver, bool) or schema_ver != _CACHE_SCHEMA_VERSION:
            raise ValueError("Unsupported or invalid schema_version in VulnCheck/EUVD SQLite signature.")

        mode = payload.get("mode")
        if not isinstance(mode, str) or mode not in {"sha256", "hmac-sha256"}:
            raise ValueError("Invalid signature mode in VulnCheck/EUVD SQLite signature sidecar.")

        expected_sha = payload.get("sha256")
        if not isinstance(expected_sha, str) or _SHA256_HEX_RE.fullmatch(expected_sha) is None:
            raise ValueError("Missing or malformed sha256 digest in VulnCheck/EUVD SQLite signature sidecar.")

        current_sha = self._compute_db_sha256()
        if not hmac.compare_digest(expected_sha, current_sha):
            raise ValueError("VulnCheck/EUVD SQLite cache SHA-256 mismatch: database may be tampered.")

        mac_key = self._hmac_key_bytes()
        expected_mac = payload.get("hmac_sha256")

        if mac_key is not None:
            if mode != "hmac-sha256":
                raise ValueError(
                    "VulnCheck/EUVD SQLite signature downgrade detected: HMAC verification is required."
                )
            if not isinstance(expected_mac, str) or _SHA256_HEX_RE.fullmatch(expected_mac) is None:
                raise ValueError("Missing or malformed hmac_sha256 in VulnCheck/EUVD SQLite signature sidecar.")
            computed_mac = hmac.new(mac_key, current_sha.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, computed_mac):
                raise ValueError("VulnCheck/EUVD SQLite cache HMAC-SHA256 verification failed.")
        else:
            if mode == "hmac-sha256" or expected_mac is not None:
                raise ValueError(
                    "VulnCheck/EUVD SQLite cache requires HMAC verification key to validate signature."
                )

        return {
            "mode": mode,
            "sha256": current_sha,
            "updated_at": _normalize_optional_text(payload.get("updated_at")),
        }

    def _write_signature_atomic(self) -> Dict[str, Any]:
        self._check_all_paths_no_symlinks(forbid_journal_sidecars=True)
        self._assert_regular_owner_only_path(self.db_path, label="VulnCheck/EUVD SQLite cache")
        if os.path.lexists(str(self.sig_path)):
            self._assert_regular_owner_only_path(self.sig_path, label="VulnCheck/EUVD SQLite signature")

        current_sha = self._compute_db_sha256()
        mac_key = self._hmac_key_bytes()
        now_utc = _utc_now_z()

        payload: Dict[str, Any] = {
            "schema_version": _CACHE_SCHEMA_VERSION,
            "mode": "hmac-sha256" if mac_key is not None else "sha256",
            "sha256": current_sha,
            "updated_at": now_utc,
        }
        if mac_key is not None:
            payload["hmac_sha256"] = hmac.new(
                mac_key,
                current_sha.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()

        serialized = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        tmp_path = self.sig_path.with_name(
            f".{self.sig_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        )
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            open_flags |= os.O_NOFOLLOW

        fd = -1
        try:
            if os.name == "posix":
                with _UMASK_LOCK:
                    prev_umask = os.umask(0o177)
                    try:
                        fd = os.open(str(tmp_path), open_flags, 0o600)
                    finally:
                        os.umask(prev_umask)
            else:
                fd = os.open(str(tmp_path), open_flags, 0o600)

            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular SQLite signature temp file: {tmp_path}")
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fd = -1
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(str(tmp_path), str(self.sig_path))
        except BaseException:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(str(tmp_path)):
                    os.unlink(str(tmp_path))
            except OSError:
                pass
            raise

        return {
            "mode": payload["mode"],
            "sha256": current_sha,
            "updated_at": now_utc,
        }

    def _ensure_parent_dir(self) -> None:
        parent = self.db_path.parent
        _check_no_symlinks_or_loops(parent, label="VulnCheck/EUVD cache directory")
        if not os.path.lexists(str(parent)):
            if os.name == "posix":
                with _UMASK_LOCK:
                    prev_umask = os.umask(0o077)
                    try:
                        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    finally:
                        os.umask(prev_umask)
            else:
                parent.mkdir(parents=True, exist_ok=True)
        _check_no_symlinks_or_loops(parent, label="VulnCheck/EUVD cache directory")
        st = os.lstat(str(parent))
        if stat.S_ISLNK(st.st_mode):
            if _is_trusted_darwin_root_symlink(parent, st) is None:
                raise ValueError(f"VulnCheck/EUVD cache parent is not a regular directory: {parent}")
        elif not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"VulnCheck/EUVD cache parent is not a regular directory: {parent}")

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vulncheck_kev (
                cve_id TEXT PRIMARY KEY,
                in_vulncheck_kev INTEGER NOT NULL DEFAULT 1,
                vulncheck_ransomware INTEGER NOT NULL DEFAULT 0,
                date_added TEXT,
                vendor_project TEXT,
                product TEXT,
                xdb_count INTEGER NOT NULL DEFAULT 0,
                reported_exploitation_count INTEGER NOT NULL DEFAULT 0,
                sources_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS euvd_records (
                cve_id TEXT PRIMARY KEY,
                euvd_id TEXT NOT NULL,
                euvd_exploited INTEGER NOT NULL DEFAULT 0,
                euvd_score REAL,
                date_published TEXT,
                enisa_id TEXT,
                aliases_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_euvd_id ON euvd_records(euvd_id)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cache_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )

    def _initialize_new_db(self) -> None:
        with self._process_lock(exclusive=True):
            self._ensure_parent_dir()
            now_utc = _utc_now_z()
            created_db = False
            try:
                with open_sqlite_connection(self.db_path, secure_create=True) as conn:
                    created_db = True
                    with conn:
                        self._ensure_schema(conn)
                        conn.executemany(
                            """
                            INSERT INTO cache_meta (key, value) VALUES (?, ?)
                            ON CONFLICT(key) DO UPDATE SET value=excluded.value
                            """,
                            [
                                ("schema_version", str(_CACHE_SCHEMA_VERSION)),
                                ("created_at", now_utc),
                                ("updated_at", now_utc),
                            ],
                        )
                    check_row = conn.execute("PRAGMA integrity_check").fetchone()
                    if not check_row or str(check_row[0]).lower() != "ok":
                        raise ValueError("Newly initialized VulnCheck/EUVD SQLite cache failed integrity_check.")

                self._check_all_paths_no_symlinks(forbid_journal_sidecars=True)
                self._assert_regular_owner_only_path(self.db_path, label="VulnCheck/EUVD SQLite cache")
                self._write_signature_atomic()
            except BaseException as exc:
                if created_db:
                    try:
                        if os.path.lexists(str(self.db_path)):
                            lst = os.lstat(str(self.db_path))
                            if stat.S_ISREG(lst.st_mode) and not stat.S_ISLNK(lst.st_mode):
                                os.unlink(str(self.db_path))
                    except OSError:
                        pass
                if isinstance(exc, sqlite3.DatabaseError):
                    raise ValueError(f"Failed to initialize VulnCheck/EUVD SQLite cache: {exc}") from exc
                raise

    @contextlib.contextmanager
    def _open_readonly_sqlite(self) -> Iterator[sqlite3.Connection]:
        """Open the verified SQLite cache strictly read-only (`mode=ro`, `uri=True`) after symlink/mode checks."""
        self._check_all_paths_no_symlinks(forbid_journal_sidecars=True)
        self._assert_regular_owner_only_path(self.db_path, label="VulnCheck/EUVD SQLite cache")
        ro_uri = f"{Path(os.path.abspath(str(self.db_path))).as_uri()}?mode=ro"
        conn = sqlite3.connect(ro_uri, uri=True)
        try:
            conn.execute("PRAGMA query_only = ON")
            yield conn
        finally:
            conn.close()

    def _verify_sqlite_health_readonly(self) -> None:
        try:
            with self._open_readonly_sqlite() as conn:
                row = conn.execute("PRAGMA quick_check").fetchone()
                if not row or str(row[0]).lower() != "ok":
                    raise ValueError("VulnCheck/EUVD SQLite database failed integrity check.")
                tables = {
                    str(r[0])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                required = {"vulncheck_kev", "euvd_records", "cache_meta"}
                if not required.issubset(tables):
                    raise ValueError(
                        "VulnCheck/EUVD SQLite database is missing required schema tables."
                    )
        except sqlite3.DatabaseError as exc:
            raise ValueError(f"VulnCheck/EUVD SQLite database is unreadable or corrupt: {exc}") from exc

    @staticmethod
    def _coerce_record_list(
        records: Union[Mapping[str, Any], Iterable[Any]],
        expected_type: type,
        label: str,
    ) -> List[Any]:
        raw_items = list(records.values()) if isinstance(records, Mapping) else list(records)
        out: List[Any] = []
        for item in raw_items:
            if not isinstance(item, expected_type):
                raise TypeError(
                    f"{label} expects {expected_type.__name__} instances, got {type(item).__name__}."
                )
            out.append(item)
        return out

    def save_vulncheck_records(
        self,
        records: Union[Mapping[str, VulnCheckKevRecord], Iterable[VulnCheckKevRecord]],
        *,
        replace: bool = False,
        source: Optional[str] = None,
    ) -> int:
        """Persist VulnCheck KEV++ records atomically and re-sign `.sig.json` at `0o600`."""
        record_list = self._coerce_record_list(records, VulnCheckKevRecord, "save_vulncheck_records")
        now_utc = _utc_now_z()

        rows = [
            (
                rec.cve_id,
                1 if rec.in_vulncheck_kev else 0,
                1 if rec.vulncheck_ransomware else 0,
                rec.date_added,
                rec.vendor_project,
                rec.product,
                rec.xdb_count,
                rec.reported_exploitation_count,
                json.dumps(list(rec.sources), separators=(",", ":"), allow_nan=False),
                now_utc,
            )
            for rec in record_list
        ]

        with self._process_lock(exclusive=True):
            self._verify_integrity_fail_closed()
            try:
                with open_sqlite_connection(self.db_path, secure_create=False) as conn:
                    conn.execute("PRAGMA journal_mode=DELETE")
                    conn.execute("PRAGMA synchronous=FULL")
                    with conn:
                        if replace:
                            conn.execute("DELETE FROM vulncheck_kev")
                        if rows:
                            conn.executemany(
                                """
                                INSERT INTO vulncheck_kev (
                                    cve_id, in_vulncheck_kev, vulncheck_ransomware,
                                    date_added, vendor_project, product,
                                    xdb_count, reported_exploitation_count,
                                    sources_json, updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                ON CONFLICT(cve_id) DO UPDATE SET
                                    in_vulncheck_kev=excluded.in_vulncheck_kev,
                                    vulncheck_ransomware=excluded.vulncheck_ransomware,
                                    date_added=excluded.date_added,
                                    vendor_project=excluded.vendor_project,
                                    product=excluded.product,
                                    xdb_count=excluded.xdb_count,
                                    reported_exploitation_count=excluded.reported_exploitation_count,
                                    sources_json=excluded.sources_json,
                                    updated_at=excluded.updated_at
                                """,
                                rows,
                            )
                        meta_updates = [
                            ("updated_at", now_utc),
                            ("vulncheck_last_updated", now_utc),
                        ]
                        clean_source = _normalize_optional_text(source)
                        if clean_source is not None:
                            meta_updates.append(("vulncheck_source", clean_source))
                        conn.executemany(
                            """
                            INSERT INTO cache_meta (key, value) VALUES (?, ?)
                            ON CONFLICT(key) DO UPDATE SET value=excluded.value
                            """,
                            meta_updates,
                        )
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"Failed writing VulnCheck records to SQLite cache: {exc}") from exc

            self._assert_regular_owner_only_path(self.db_path, label="VulnCheck/EUVD SQLite cache")
            self._write_signature_atomic()
            return len(rows)

    def save_euvd_records(
        self,
        records: Union[Mapping[str, EuvdRecord], Iterable[EuvdRecord]],
        *,
        replace: bool = False,
        source: Optional[str] = None,
    ) -> int:
        """Persist ENISA EUVD records atomically and re-sign `.sig.json` at `0o600`."""
        record_list = self._coerce_record_list(records, EuvdRecord, "save_euvd_records")
        now_utc = _utc_now_z()

        rows = [
            (
                rec.cve_id,
                rec.euvd_id,
                1 if rec.euvd_exploited else 0,
                rec.euvd_score,
                rec.date_published,
                rec.enisa_id,
                json.dumps(list(rec.aliases), separators=(",", ":"), allow_nan=False),
                now_utc,
            )
            for rec in record_list
        ]

        with self._process_lock(exclusive=True):
            self._verify_integrity_fail_closed()
            try:
                with open_sqlite_connection(self.db_path, secure_create=False) as conn:
                    conn.execute("PRAGMA journal_mode=DELETE")
                    conn.execute("PRAGMA synchronous=FULL")
                    with conn:
                        if replace:
                            conn.execute("DELETE FROM euvd_records")
                        if rows:
                            conn.executemany(
                                """
                                INSERT INTO euvd_records (
                                    cve_id, euvd_id, euvd_exploited, euvd_score,
                                    date_published, enisa_id, aliases_json, updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                ON CONFLICT(cve_id) DO UPDATE SET
                                    euvd_id=excluded.euvd_id,
                                    euvd_exploited=excluded.euvd_exploited,
                                    euvd_score=excluded.euvd_score,
                                    date_published=excluded.date_published,
                                    enisa_id=excluded.enisa_id,
                                    aliases_json=excluded.aliases_json,
                                    updated_at=excluded.updated_at
                                """,
                                rows,
                            )
                        meta_updates = [
                            ("updated_at", now_utc),
                            ("euvd_last_updated", now_utc),
                        ]
                        clean_source = _normalize_optional_text(source)
                        if clean_source is not None:
                            meta_updates.append(("euvd_source", clean_source))
                        conn.executemany(
                            """
                            INSERT INTO cache_meta (key, value) VALUES (?, ?)
                            ON CONFLICT(key) DO UPDATE SET value=excluded.value
                            """,
                            meta_updates,
                        )
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"Failed writing EUVD records to SQLite cache: {exc}") from exc

            self._assert_regular_owner_only_path(self.db_path, label="VulnCheck/EUVD SQLite cache")
            self._write_signature_atomic()
            return len(rows)

    @staticmethod
    def _decode_json_str_tuple(raw_json: Any) -> Tuple[str, ...]:
        if not isinstance(raw_json, str) or not raw_json.strip():
            return ()
        try:
            parsed = json.loads(raw_json, parse_constant=_reject_nan_constant)
        except (ValueError, RecursionError):
            return ()
        return _normalize_string_tuple(parsed)

    @classmethod
    def _build_overlay(
        cls,
        cve_id: str,
        vc_row: Optional[Tuple[Any, ...]],
        euvd_row: Optional[Tuple[Any, ...]],
    ) -> ExtendedIntelOverlay:
        in_vc = False
        vc_ransomware = False
        vc_date_added: Optional[str] = None
        vc_vendor: Optional[str] = None
        vc_product: Optional[str] = None
        vc_xdb = 0
        vc_rep = 0
        sources_list: List[str] = []

        if vc_row is not None:
            in_vc = bool(vc_row[1])
            vc_ransomware = bool(vc_row[2])
            vc_date_added = _normalize_optional_text(vc_row[3])
            vc_vendor = _normalize_optional_text(vc_row[4])
            vc_product = _normalize_optional_text(vc_row[5])
            vc_xdb = _coerce_nonneg_int(vc_row[6], field_name="xdb_count", strict=False)
            vc_rep = _coerce_nonneg_int(vc_row[7], field_name="reported_exploitation_count", strict=False)
            if in_vc:
                sources_list.append("vulncheck_kev")
                sources_list.extend(cls._decode_json_str_tuple(vc_row[8]))

        euvd_id: Optional[str] = None
        euvd_exploited = False
        euvd_score: Optional[float] = None
        euvd_date_pub: Optional[str] = None
        euvd_enisa: Optional[str] = None
        euvd_aliases: Tuple[str, ...] = ()

        if euvd_row is not None:
            euvd_id = _normalize_optional_text(euvd_row[1])
            euvd_exploited = bool(euvd_row[2])
            euvd_score = _coerce_cvss_score(euvd_row[3], strict=False)
            euvd_date_pub = _normalize_optional_text(euvd_row[4])
            euvd_enisa = _normalize_optional_text(euvd_row[5])
            euvd_aliases = cls._decode_json_str_tuple(euvd_row[6])
            sources_list.append("enisa_euvd")

        return ExtendedIntelOverlay(
            in_vulncheck_kev=in_vc,
            vulncheck_ransomware=vc_ransomware,
            euvd_id=euvd_id,
            euvd_exploited=euvd_exploited,
            euvd_score=euvd_score,
            sources=tuple(dict.fromkeys(sources_list)),
            cve_id=cve_id,
            vulncheck_date_added=vc_date_added,
            vulncheck_vendor_project=vc_vendor,
            vulncheck_product=vc_product,
            vulncheck_xdb_count=vc_xdb,
            vulncheck_reported_exploitation_count=vc_rep,
            euvd_date_published=euvd_date_pub,
            euvd_enisa_id=euvd_enisa,
            euvd_aliases=euvd_aliases,
        )

    def lookup_cve(self, cve_id: str) -> Optional[ExtendedIntelOverlay]:
        """Look up combined VulnCheck KEV++ and ENISA EUVD overlay for a single CVE."""
        with self._process_lock(exclusive=False):
            self._verify_integrity_fail_closed()
            norm_cve = _normalize_cve_id(cve_id)
            if norm_cve is None:
                return None

            try:
                with self._open_readonly_sqlite() as conn:
                    vc_row = conn.execute(
                        """
                        SELECT cve_id, in_vulncheck_kev, vulncheck_ransomware,
                               date_added, vendor_project, product,
                               xdb_count, reported_exploitation_count, sources_json
                        FROM vulncheck_kev
                        WHERE cve_id = ?
                        """,
                        (norm_cve,),
                    ).fetchone()
                    euvd_row = conn.execute(
                        """
                        SELECT cve_id, euvd_id, euvd_exploited, euvd_score,
                               date_published, enisa_id, aliases_json
                        FROM euvd_records
                        WHERE cve_id = ?
                        """,
                        (norm_cve,),
                    ).fetchone()
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"Failed querying VulnCheck/EUVD SQLite cache: {exc}") from exc

            if vc_row is None and euvd_row is None:
                return None
            return self._build_overlay(norm_cve, vc_row, euvd_row)

    def lookup_many(self, cves: Iterable[str]) -> Dict[str, ExtendedIntelOverlay]:
        """Look up combined overlays for many CVEs using <=900-parameter chunked queries."""
        with self._process_lock(exclusive=False):
            self._verify_integrity_fail_closed()
            valid_cves: List[str] = []
            seen: Set[str] = set()
            for raw in cves:
                norm = _normalize_cve_id(raw)
                if norm is not None and norm not in seen:
                    seen.add(norm)
                    valid_cves.append(norm)
            if not valid_cves:
                return {}

            vc_map: Dict[str, Tuple[Any, ...]] = {}
            euvd_map: Dict[str, Tuple[Any, ...]] = {}

            try:
                with self._open_readonly_sqlite() as conn:
                    for idx in range(0, len(valid_cves), _SQLITE_CHUNK_SIZE):
                        chunk = valid_cves[idx : idx + _SQLITE_CHUNK_SIZE]
                        placeholders = ",".join("?" for _ in chunk)
                        vc_rows = conn.execute(
                            f"""
                            SELECT cve_id, in_vulncheck_kev, vulncheck_ransomware,
                                   date_added, vendor_project, product,
                                   xdb_count, reported_exploitation_count, sources_json
                            FROM vulncheck_kev
                            WHERE cve_id IN ({placeholders})
                            """,
                            tuple(chunk),
                        ).fetchall()
                        for row in vc_rows:
                            vc_map[str(row[0])] = row

                        euvd_rows = conn.execute(
                            f"""
                            SELECT cve_id, euvd_id, euvd_exploited, euvd_score,
                                   date_published, enisa_id, aliases_json
                            FROM euvd_records
                            WHERE cve_id IN ({placeholders})
                            """,
                            tuple(chunk),
                        ).fetchall()
                        for row in euvd_rows:
                            euvd_map[str(row[0])] = row
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"Failed batch-querying VulnCheck/EUVD SQLite cache: {exc}") from exc

            out: Dict[str, ExtendedIntelOverlay] = {}
            for cve_id in valid_cves:
                vc_row = vc_map.get(cve_id)
                euvd_row = euvd_map.get(cve_id)
                if vc_row is not None or euvd_row is not None:
                    out[cve_id] = self._build_overlay(cve_id, vc_row, euvd_row)
            return out

    def metadata(self) -> Dict[str, Any]:
        """Return verified integrity metadata and record counts for the SQLite overlay cache."""
        with self._process_lock(exclusive=False):
            sig_info = self._verify_integrity_fail_closed()
            try:
                with self._open_readonly_sqlite() as conn:
                    vc_count = int(conn.execute("SELECT COUNT(*) FROM vulncheck_kev").fetchone()[0])
                    euvd_count = int(conn.execute("SELECT COUNT(*) FROM euvd_records").fetchone()[0])
                    euvd_exploited_count = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM euvd_records WHERE euvd_exploited = 1"
                        ).fetchone()[0]
                    )
                    meta_rows = dict(conn.execute("SELECT key, value FROM cache_meta").fetchall())
            except sqlite3.DatabaseError as exc:
                raise ValueError(f"Failed reading VulnCheck/EUVD SQLite metadata: {exc}") from exc

            return {
                "db_path": str(self.db_path),
                "sig_path": str(self.sig_path),
                "schema_version": _CACHE_SCHEMA_VERSION,
                "signature_mode": sig_info["mode"],
                "sha256": sig_info["sha256"],
                "hmac_enabled": sig_info["mode"] == "hmac-sha256",
                "vulncheck_kev_count": vc_count,
                "euvd_count": euvd_count,
                "euvd_exploited_count": euvd_exploited_count,
                "created_at": meta_rows.get("created_at"),
                "updated_at": meta_rows.get("updated_at") or sig_info["updated_at"],
                "vulncheck_last_updated": meta_rows.get("vulncheck_last_updated"),
                "euvd_last_updated": meta_rows.get("euvd_last_updated"),
                "vulncheck_source": meta_rows.get("vulncheck_source"),
                "euvd_source": meta_rows.get("euvd_source"),
            }


# ---------------------------------------------------------------------------
# 4. Opt-In HTTPS Refresh (Strictly Blocked Under --offline)
# ---------------------------------------------------------------------------


def _redact_url_for_log(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "<invalid-url>"
    if not parts.scheme or not parts.netloc:
        return "<invalid-url>"
    host_port = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme.lower(), host_port, parts.path or "", "", ""))


def _is_disallowed_intel_ip(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Return True if IP is loopback, private, link-local, CGNAT, NAT64, 6to4/Teredo-private, or non-global."""
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or not ip_obj.is_global
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _CGNAT_NETWORK
    if ip_obj.ipv4_mapped is not None and _is_disallowed_intel_ip(ip_obj.ipv4_mapped):
        return True
    if ip_obj.sixtofour is not None and _is_disallowed_intel_ip(ip_obj.sixtofour):
        return True
    if ip_obj.teredo is not None:
        for t_ip in ip_obj.teredo:
            if _is_disallowed_intel_ip(t_ip):
                return True
    if ip_obj in _NAT64_NETWORK or ip_obj in _NAT64_LOCAL_NETWORK or ip_obj in _IPV4_COMPAT_NETWORK:
        return True
    return False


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


def _validate_timeout_tuple(timeout: Tuple[int, int]) -> Tuple[float, float]:
    if not isinstance(timeout, tuple) or len(timeout) != 2:
        raise ValueError("timeout must be a 2-tuple of (connect_timeout, read_timeout).")
    out: List[float] = []
    for idx, val in enumerate(timeout):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"timeout[{idx}] must be a finite positive number.")
        fval = float(val)
        if not math.isfinite(fval) or fval <= 0.0:
            raise ValueError(f"timeout[{idx}] must be a finite positive number.")
        out.append(fval)
    return (out[0], out[1])


def _validate_intel_https_url_strict(url: str, *, label: str) -> Tuple[str, int]:
    if not isinstance(url, str):
        raise ValueError(f"{label} endpoint URL must be a string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"{label} endpoint URL contains forbidden control characters.")
    raw = url.strip()
    if not raw or any(ch.isspace() for ch in raw) or "\\" in raw:
        raise ValueError(f"{label} endpoint URL must not be empty or contain whitespace or backslashes.")

    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValueError(f"{label} endpoint URL is malformed.") from exc

    if parts.scheme.lower() != "https":
        raise ValueError(f"{label} endpoint must use HTTPS.")
    if not parts.netloc:
        raise ValueError(f"{label} endpoint must include a host.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError(f"{label} endpoint must not embed credentials.")

    raw_host = (parts.hostname or "").strip()
    if not raw_host:
        raise ValueError(f"{label} endpoint must include a host.")
    if "%" in raw_host:
        raise ValueError(f"{label} endpoint host must not contain IPv6 zone identifiers.")
    try:
        host = raw_host.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError as exc:
        raise ValueError(f"{label} endpoint host is not a valid hostname.") from exc
    if not host:
        raise ValueError(f"{label} endpoint must include a host.")

    try:
        port = parts.port or 443
    except ValueError as exc:
        raise ValueError(f"{label} endpoint contains an invalid port.") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"{label} endpoint port must be in 1..65535.")

    if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"{label} endpoint host '{host}' is a disallowed local/internal hostname.")

    ip_obj = _parse_ip_literal(host)
    if ip_obj is not None and _is_disallowed_intel_ip(ip_obj):
        raise ValueError(f"{label} endpoint IP '{ip_obj}' is not a routable public address.")

    return host, port


def _resolve_and_validate_public_ip(host: str, port: int, *, label: str) -> str:
    ip_lit = _parse_ip_literal(host)
    if ip_lit is not None:
        if _is_disallowed_intel_ip(ip_lit):
            raise ValueError(f"{label} endpoint IP '{ip_lit}' is not a routable public address.")
        return ip_lit.compressed

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise RuntimeError(f"{label} DNS resolution failed for '{host}': {exc}") from exc

    validated_ips: List[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(
                f"{label} endpoint host '{host}' returned an invalid IP address '{raw_ip}'."
            ) from exc
        if _is_disallowed_intel_ip(ip_obj):
            raise ValueError(
                f"{label} endpoint host '{host}' resolved to non-routable IP '{ip_obj}'."
            )
        if ip_obj.compressed not in validated_ips:
            validated_ips.append(ip_obj.compressed)

    if not validated_ips:
        raise RuntimeError(f"{label} DNS resolution returned no usable public addresses for '{host}'.")
    return validated_ips[0]


class _PinnedIntelHTTPSAdapter(HTTPAdapter):
    """HTTPS adapter pinning TCP connect to a pre-validated public IP while preserving TLS SNI/hostname verification."""

    def __init__(self, pinned_ip: str, **kwargs: Any) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def _pin_pool_connection(self, pool: Any) -> Any:
        pinned_ip = self._pinned_ip

        class _PinnedIntelHTTPSConnection(HTTPSConnection):
            def _new_conn(self) -> socket.socket:
                orig_dns_host = self._dns_host
                self._dns_host = pinned_ip
                try:
                    sock = super()._new_conn()
                finally:
                    self._dns_host = orig_dns_host
                try:
                    peer = sock.getpeername()
                    peer_ip_raw = str(peer[0]).split("%", 1)[0] if peer else ""
                    peer_ip = ipaddress.ip_address(peer_ip_raw)
                    expected_ip = ipaddress.ip_address(str(pinned_ip).split("%", 1)[0])
                    if peer_ip != expected_ip or _is_disallowed_intel_ip(peer_ip):
                        raise ValueError(
                            f"Refusing socket connected to unexpected IP '{peer_ip}' (expected '{expected_ip}')."
                        )
                except BaseException:
                    sock.close()
                    raise
                return sock

        pool.ConnectionCls = _PinnedIntelHTTPSConnection
        return pool

    def get_connection(self, url: Any, proxies: Any = None) -> Any:
        pool = super().get_connection(url, proxies=None)
        return self._pin_pool_connection(pool)

    def get_connection_with_tls_context(
        self,
        request: Any,
        verify: Any,
        proxies: Any = None,
        cert: Any = None,
    ) -> Any:
        pool = super().get_connection_with_tls_context(request, verify, proxies=None, cert=cert)
        return self._pin_pool_connection(pool)


def _get_pinned_https(
    url: str,
    *,
    pinned_ip: str,
    headers: Dict[str, str],
    timeout: Tuple[float, float],
    label: str,
) -> requests.Response:
    ip_obj = _parse_ip_literal(pinned_ip)
    if ip_obj is None or _is_disallowed_intel_ip(ip_obj):
        raise ValueError(f"Refusing pinned {label} IP '{pinned_ip}': not a routable public address.")
    session = requests.Session()
    session.trust_env = False
    session.adapters.pop("http://", None)
    session.mount("https://", _PinnedIntelHTTPSAdapter(pinned_ip))
    try:
        resp = session.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            verify=True,
        )
    except BaseException:
        session.close()
        raise
    orig_close = resp.close

    def _close_all() -> None:
        try:
            orig_close()
        finally:
            session.close()

    resp.close = _close_all
    return resp


def _read_bounded_http_response(
    resp: Any,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    with contextlib.closing(resp):
        status_code = getattr(resp, "status_code", None)
        if (
            (isinstance(status_code, int) and 300 <= status_code < 400)
            or status_code in _REDIRECT_STATUS_CODES
            or bool(getattr(resp, "is_redirect", False))
            or bool(getattr(resp, "is_permanent_redirect", False))
        ):
            raise ValueError(f"Refusing HTTP redirect (status {status_code}) for {label}.")
        if status_code != 200:
            raise RuntimeError(f"{label} HTTPS request failed with HTTP status {status_code}.")

        resp_headers = getattr(resp, "headers", None) or {}
        raw_cl = resp_headers.get("Content-Length") or resp_headers.get("content-length")
        if raw_cl is not None:
            cl_str = str(raw_cl).strip()
            if not cl_str.isascii() or not cl_str.isdigit():
                raise ValueError(f"{label} response contains malformed Content-Length header.")
            if int(cl_str) > max_bytes:
                raise ValueError(
                    f"{label} response Content-Length ({cl_str} bytes) exceeds limit ({max_bytes} bytes)."
                )

        if callable(getattr(resp, "iter_content", None)):
            chunks: List[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"{label} response body exceeds maximum allowed limit ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
            return b"".join(chunks)

        raw_content = getattr(resp, "content", b"")
        if isinstance(raw_content, str):
            raw_content = raw_content.encode("utf-8")
        if len(raw_content) > max_bytes:
            raise ValueError(
                f"{label} response body exceeds maximum allowed limit ({max_bytes} bytes)."
            )
        return bytes(raw_content)


def _read_env_bearer_credential(env_var_name: str) -> str:
    if not isinstance(env_var_name, str) or _ENV_VAR_NAME_RE.fullmatch(env_var_name.strip()) is None:
        raise ValueError(
            "Invalid environment variable name for VulnCheck API authentication "
            "(pass an env var name, never a raw credential)."
        )
    clean_name = env_var_name.strip()
    raw_val = os.environ.get(clean_name)
    if raw_val is None or not raw_val.strip():
        raise ValueError("Required VulnCheck API authentication environment variable is unset or empty.")
    cleaned = raw_val.strip()
    if _HEADER_UNSAFE_RE.search(cleaned) is not None:
        raise ValueError("VulnCheck API authentication value contains forbidden control characters.")
    return cleaned


def refresh_vulncheck_kev_online(
    *,
    cache: VulnCheckEuvdCache,
    api_token_env: str = "VULNCHECK_API_TOKEN",
    endpoint_url: str = DEFAULT_VULNCHECK_KEV_ENDPOINT,
    offline: bool = False,
    timeout: Tuple[int, int] = (5, 20),
) -> Dict[str, Any]:
    """
    Opt-in HTTPS refresh for VulnCheck KEV++ persisted into `cache`.

    Fails closed immediately with `RuntimeError` when `offline=True` (zero sockets).
    Reads authentication strictly from `os.environ.get(api_token_env)` and enforces
    HTTPS-only, pinned-IP SSRF protection, redirect rejection, and a 64 MiB response cap.
    """
    if offline:
        raise RuntimeError("Refusing online VulnCheck KEV refresh in --offline mode.")
    if not isinstance(cache, VulnCheckEuvdCache):
        raise TypeError("cache must be a VulnCheckEuvdCache instance.")

    eff_timeout = _validate_timeout_tuple(timeout)
    host, port = _validate_intel_https_url_strict(endpoint_url, label="VulnCheck KEV")
    bearer_val = _read_env_bearer_credential(api_token_env)
    cache.metadata()

    pinned_ip = _resolve_and_validate_public_ip(host, port, label="VulnCheck KEV")
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {bearer_val}",
        "User-Agent": UA or "VulnParse-Pin",
    }
    resp = _get_pinned_https(
        endpoint_url.strip(),
        pinned_ip=pinned_ip,
        headers=headers,
        timeout=eff_timeout,
        label="VulnCheck KEV",
    )
    body_bytes = _read_bounded_http_response(
        resp,
        max_bytes=MAX_SNAPSHOT_BYTES,
        label="VulnCheck KEV",
    )
    rows = _parse_structured_records(
        body_bytes,
        suffix_hint=".json",
        allowed_json_keys=("data", "vulnerabilities"),
        label="VulnCheck KEV online response",
    )
    records = _parse_vulncheck_rows(rows)
    redacted_endpoint = _redact_url_for_log(endpoint_url)
    with cache._process_lock(exclusive=True):
        saved_count = cache.save_vulncheck_records(records, source=redacted_endpoint)
        meta = cache.metadata()
    return {
        "source": "vulncheck_kev",
        "endpoint": redacted_endpoint,
        "records_fetched": len(records),
        "records_saved": saved_count,
        "bytes_read": len(body_bytes),
        "updated_at": meta["vulncheck_last_updated"],
        "db_path": meta["db_path"],
        "sha256": meta["sha256"],
    }


def refresh_euvd_online(
    *,
    cache: VulnCheckEuvdCache,
    endpoint_url: str = DEFAULT_EUVD_EXPLOITED_ENDPOINT,
    offline: bool = False,
    timeout: Tuple[int, int] = (5, 20),
) -> Dict[str, Any]:
    """
    Opt-in HTTPS refresh for ENISA EUVD persisted into `cache`.

    Fails closed immediately with `RuntimeError` when `offline=True` (zero sockets).
    Enforces HTTPS-only, pinned-IP SSRF protection, redirect rejection, and a 64 MiB cap.
    """
    if offline:
        raise RuntimeError("Refusing online ENISA EUVD refresh in --offline mode.")
    if not isinstance(cache, VulnCheckEuvdCache):
        raise TypeError("cache must be a VulnCheckEuvdCache instance.")

    eff_timeout = _validate_timeout_tuple(timeout)
    host, port = _validate_intel_https_url_strict(endpoint_url, label="ENISA EUVD")
    cache.metadata()

    pinned_ip = _resolve_and_validate_public_ip(host, port, label="ENISA EUVD")
    headers = {
        "Accept": "application/json",
        "User-Agent": UA or "VulnParse-Pin",
    }
    resp = _get_pinned_https(
        endpoint_url.strip(),
        pinned_ip=pinned_ip,
        headers=headers,
        timeout=eff_timeout,
        label="ENISA EUVD",
    )
    body_bytes = _read_bounded_http_response(
        resp,
        max_bytes=MAX_SNAPSHOT_BYTES,
        label="ENISA EUVD",
    )
    rows = _parse_structured_records(
        body_bytes,
        suffix_hint=".json",
        allowed_json_keys=("items", "vulnerabilities"),
        label="ENISA EUVD online response",
    )
    endpoint_path = urlsplit(endpoint_url.strip()).path.lower()
    default_exploited = "exploited" in endpoint_path
    records = _parse_euvd_rows(rows, default_exploited=default_exploited)
    redacted_endpoint = _redact_url_for_log(endpoint_url)
    with cache._process_lock(exclusive=True):
        saved_count = cache.save_euvd_records(records, source=redacted_endpoint)
        meta = cache.metadata()
    return {
        "source": "enisa_euvd",
        "endpoint": redacted_endpoint,
        "records_fetched": len(records),
        "records_saved": saved_count,
        "bytes_read": len(body_bytes),
        "updated_at": meta["euvd_last_updated"],
        "db_path": meta["db_path"],
        "sha256": meta["sha256"],
    }


# ---------------------------------------------------------------------------
# 5. Scoring Helper (Statutory Boundary Safe)
# ---------------------------------------------------------------------------


def _normalize_profile_strict(profile: Any) -> str:
    if profile is None:
        return "default"
    if not isinstance(profile, str):
        raise ValueError(f"Unsupported triage profile: {profile!r}")
    profile_key = profile.strip().lower()
    if not profile_key or profile_key in {"default", "legacy_oal", "oal"}:
        return "default"
    if profile_key in {"bod-26-04", "bod_26_04", "ssvc"}:
        return "bod-26-04"
    raise ValueError(f"Unsupported triage profile: {profile!r}")


def compute_extended_intel_bonus(
    *,
    in_cisa_kev: bool,
    in_vulncheck_kev: bool,
    euvd_exploited: bool,
    profile: str = "default",
) -> Tuple[float, List[str]]:
    """
    Compute bounded extended-intelligence exploitation bonus while preserving
    CISA KEV as the sole statutory BOD 26-04 trigger.

    Rules:
    - If neither `in_vulncheck_kev` nor `euvd_exploited` is True -> `(0.0, [])`.
    - Under `bod-26-04` profile -> `(0.0, ["extended_intel_advisory_only_under_bod_26_04"])`
      so CISA BOD 26-04 statutory tiers and SLAs are never altered by non-CISA overlays.
    - When `in_cisa_kev` is already True -> `(0.0, ["extended_intel_corroborates_cisa_kev"])`
      to prevent double-counting.
    - Under `default` profile when `not in_cisa_kev`:
      - `in_vulncheck_kev`: `+1.5`
      - `euvd_exploited`: `+1.0`
      - Capped at `+1.5` total when both are present.
    """
    canon_profile = _normalize_profile_strict(profile)
    cisa = bool(in_cisa_kev)
    vc = bool(in_vulncheck_kev)
    euvd = bool(euvd_exploited)

    if not vc and not euvd:
        return (0.0, [])

    if canon_profile == "bod-26-04":
        return (0.0, ["extended_intel_advisory_only_under_bod_26_04"])

    if cisa:
        return (0.0, ["extended_intel_corroborates_cisa_kev"])

    raw_bonus = 0.0
    reasons: List[str] = []
    if vc:
        raw_bonus += VULNCHECK_KEV_BONUS
        reasons.append("vulncheck_kev_verified_exploitation")
    if euvd:
        raw_bonus += EUVD_EXPLOITED_BONUS
        reasons.append("enisa_euvd_exploited")

    if raw_bonus > MAX_EXTENDED_INTEL_BONUS:
        reasons.append("extended_intel_bonus_capped")
        return (MAX_EXTENDED_INTEL_BONUS, reasons)

    return (raw_bonus, reasons)
