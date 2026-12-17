# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import codecs
from datetime import datetime, timezone
import io
import json
import math
from pathlib import Path
import re
from typing import Any, BinaryIO, Dict, Iterator, List, Optional, Sequence, Tuple, TYPE_CHECKING
import zlib

from vulnparse_pin.core.classes.dataclass import ScanResult
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.id import (
    CloudResourceIdentity,
    extract_cloud_resource_identity,
    normalize_hostname_value,
    normalize_image_or_repo,
    normalize_ip_value,
    normalize_target_uri,
)
from vulnparse_pin.parsers.base_parser import (
    BaseParser,
    HEAD_SNIFF_BYTES,
    NormalizedFindingRecord,
    PURL_RE,
    extract_cves_from_text,
    extract_cwes_from_text,
    extract_ghsas_from_text,
    is_ip_address,
    normalize_cvss_vector,
    normalize_severity,
    safe_excerpt,
)
from vulnparse_pin.utils.cvss_utils import compute_cvss_base_score

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext


GZIP_MAGIC = b"\x1f\x8b"
DEFAULT_MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB default decompression cap
LARGE_MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024 * 1024  # 50 GiB cap with allow_large=True
DEFAULT_MAX_COMPRESSION_RATIO = 100.0
DEFAULT_RATIO_WARMUP_BYTES = 1 * 1024 * 1024  # 1 MiB warmup before ratio enforcement

_MAX_JSON_NESTING_DEPTH = 512
_MAX_OCSF_OBJECT_CHARS = 16 * 1024 * 1024
_SUPPORTED_CLASS_UIDS = frozenset({2002, 2003})
_ENVELOPE_ARRAY_KEYS = frozenset({"findings", "events", "records", "Findings", "Records"})
_ENVELOPE_LOOKAHEAD_ITEMS = 64
_OCSF_WS_CHARS = frozenset((" ", "\t", "\r", "\n"))
_OCSF_WS_RE = re.compile(r"[ \t\r\n]+")
_DEPTH_TOKEN_RE = re.compile(r'["{}\[\]\\]')
_INCOMPLETE_NUM_TAILS = (".", "e", "E", "e+", "e-", "E+", "E-")
_SEMVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?$")
_BARE_CWE_NUM_RE = re.compile(r"^\d{1,6}$")
_MITRE_CWE_URL_RE = re.compile(r"cwe\.mitre\.org/data/definitions/0*(\d{1,6})\b", re.IGNORECASE)

INGESTION_UNSUPPORTED_OCSF_CLASS_SKIPPED = getattr(
    DecisionReasonCodes,
    "INGESTION_UNSUPPORTED_OCSF_CLASS_SKIPPED",
    "INGESTION_UNSUPPORTED_OCSF_CLASS_SKIPPED",
)

_OCSF_SEVERITY_ID_MAP: Dict[int, str] = {
    1: "Informational",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
    6: "Critical",
}

_OCSF_STATUS_ID_MAP: Dict[int, str] = {
    0: "unknown",
    1: "new",
    2: "in_progress",
    3: "suppressed",
    4: "resolved",
    5: "archived",
    6: "deleted",
    99: "other",
}

_OCSF_COMPLIANCE_STATUS_ID_MAP: Dict[int, str] = {
    0: "unknown",
    1: "pass",
    2: "warning",
    3: "fail",
    99: "other",
}

_CONTAINER_RESOURCE_MARKERS = (
    "ecr::image",
    "container",
    "image",
    "docker",
    "oci",
    "artifactregistry",
    "acr",
)

_SECONDARY_RESOURCE_TYPES = frozenset(
    {
        "aws::account",
        "account",
        "aws::organizations::account",
        "vpc",
        "aws::ec2::vpc",
        "subnet",
        "aws::ec2::subnet",
    }
)

_NON_HOST_CLOUD_SERVICES = frozenset(
    {
        "s3",
        "storage",
        "iam",
        "kms",
        "ecr",
        "lambda",
        "dynamodb",
        "sqs",
        "sns",
        "secretsmanager",
        "rds",
        "cloudtrail",
        "logs",
        "microsoft.storage",
        "microsoft.keyvault",
        "microsoft.authorization",
        "microsoft.containerregistry",
    }
)

_NON_HOST_RESOURCE_TYPE_MARKERS = (
    "bucket",
    "s3",
    "storage",
    "volume",
    "ebs",
    "snapshot",
    "disk",
    "iam",
    "role",
    "user",
    "policy",
    "kms",
    "keyvault",
    "secret",
    "lambda",
    "function",
    "ecr",
    "repository",
    "image",
    "container",
    "securitygroup",
    "firewall",
    "network",
    "vpc",
    "subnet",
    "topic",
    "queue",
    "database",
    "rds",
    "sql",
)

_CONTAINER_WORD_RE = re.compile(
    r"(?:^|[:/._-])(?:pod|pods|ecs::task|ecs::tasks|fargate|kubernetes|k8s|ecr|acr|gcr)(?:$|[:/._-])",
    re.IGNORECASE,
)
_CONTAINER_CLOUD_SERVICES = frozenset(
    {
        "ecr",
        "ecs",
        "eks",
        "microsoft.containerregistry",
        "microsoft.containerinstance",
    }
)


def _normalize_ocsf_cwe_uid(raw: Any) -> Optional[str]:
    """Normalize a bare numeric OCSF CWE uid (int or 1-6 digit string) into 'CWE-NNN'."""
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        if 1 <= raw <= 999999:
            return f"CWE-{raw}"
        return None
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        if _BARE_CWE_NUM_RE.fullmatch(s):
            num = int(s)
            return f"CWE-{num}" if num > 0 else None
        return s
    return None


def _collect_ocsf_cwe_entry(entry: Any, out: List[str]) -> None:
    if isinstance(entry, dict):
        uid_norm = _normalize_ocsf_cwe_uid(entry.get("uid"))
        if uid_norm:
            out.append(uid_norm)
        caption = entry.get("caption")
        if isinstance(caption, str) and caption.strip():
            out.append(caption.strip())
        src_url = entry.get("src_url")
        if isinstance(src_url, str) and src_url.strip():
            url_s = src_url.strip()
            out.append(url_s)
            for m in _MITRE_CWE_URL_RE.finditer(url_s):
                num = int(m.group(1))
                if num > 0:
                    out.append(f"CWE-{num}")
    else:
        uid_norm = _normalize_ocsf_cwe_uid(entry)
        if uid_norm:
            out.append(uid_norm)


def _collect_ocsf_cwe_texts(cwe_src: Any, out: List[str]) -> None:
    """Collect normalized CWE strings from an OCSF `cwe` object, `cwes` list, or scalar uid."""
    if cwe_src is None:
        return
    if isinstance(cwe_src, list):
        for item in cwe_src:
            _collect_ocsf_cwe_entry(item, out)
    else:
        _collect_ocsf_cwe_entry(cwe_src, out)


def _is_host_like_cloud_resource(
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
) -> bool:
    """Return True if a cloud resource represents a host/VM/instance rather than a bucket/IAM/PaaS object."""
    if cloud_ident is not None:
        if cloud_ident.service and cloud_ident.service.lower() in _NON_HOST_CLOUD_SERVICES:
            return False
        if cloud_ident.resource_type and cloud_ident.resource_type.lower() in (
            "bucket",
            "buckets",
            "volume",
            "volumes",
            "snapshot",
            "snapshots",
            "disk",
            "disks",
            "role",
            "user",
            "policy",
            "repository",
            "function",
            "key",
            "secret",
            "security-group",
            "db",
            "cluster",
        ):
            return False
    if res_type:
        rt_low = res_type.strip().lower()
        if any(marker in rt_low for marker in _NON_HOST_RESOURCE_TYPE_MARKERS):
            return False
    return True


def _reject_nan_constant(constant: str) -> Any:
    raise ValueError(f"Failed to parse OCSF JSON: invalid non-standard JSON constant {constant!r}")


def _assert_max_json_depth(val: Any, max_depth: int = _MAX_JSON_NESTING_DEPTH, base_depth: int = 0) -> None:
    """Iteratively reject JSON payloads whose nesting depth exceeds max_depth."""
    if not isinstance(val, (dict, list)):
        return
    stack: List[Tuple[Any, int]] = [(val, base_depth + 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(
                f"Failed to parse OCSF JSON: maximum nesting depth ({max_depth}) exceeded"
            )
        next_depth = depth + 1
        if isinstance(cur, dict):
            for child in cur.values():
                if isinstance(child, (dict, list)):
                    stack.append((child, next_depth))
        elif isinstance(cur, list):
            for child in cur:
                if isinstance(child, (dict, list)):
                    stack.append((child, next_depth))


def _assert_raw_json_depth_bounded(
    text: str,
    start_pos: int = 0,
    *,
    base_depth: int = 0,
    max_depth: int = _MAX_JSON_NESTING_DEPTH,
) -> None:
    """Linear O(N) bracket-depth pre-check to reject deep bombs before invoking C json recursion."""
    depth = base_depth
    in_string = False
    pos = start_pos
    n = len(text)
    while pos < n:
        match = _DEPTH_TOKEN_RE.search(text, pos)
        if match is None:
            return
        ch = match.group(0)
        pos = match.end()
        if in_string:
            if ch == "\\":
                pos += 1
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ValueError(
                        f"Failed to parse OCSF JSON: maximum nesting depth ({max_depth}) exceeded"
                    )
            elif ch in ("}", "]"):
                depth -= 1
                if depth <= base_depth:
                    return


def decompress_gzip_head_bounded(raw_head: bytes, *, limit: int = HEAD_SNIFF_BYTES) -> Optional[bytes]:
    """
    Safely decompress at most ``limit`` bytes from a gzip stream head (including
    concatenated multi-member gzip streams) without unbounded memory expansion.
    """
    if not raw_head or not raw_head.startswith(GZIP_MAGIC) or limit < 1:
        return None
    out = bytearray()
    pending = raw_head
    members = 0
    try:
        while pending and len(out) < limit and members < 16:
            if not pending.startswith(GZIP_MAGIC):
                break
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            remaining = limit - len(out)
            chunk = dec.decompress(pending, remaining)
            if chunk:
                out.extend(chunk)
            while dec.unconsumed_tail and len(out) < limit:
                remaining = limit - len(out)
                more = dec.decompress(dec.unconsumed_tail, remaining)
                if not more:
                    break
                out.extend(more)
            if len(out) < limit and not dec.eof:
                tail = dec.flush(limit - len(out))
                if tail:
                    out.extend(tail)
            members += 1
            if dec.eof and dec.unused_data:
                pending = dec.unused_data
            else:
                break
    except zlib.error:
        return None
    return bytes(out[:limit])


class BoundedDecompressStream:
    """
    Streaming gzip decompressor enforcing hard decompressed byte and compression-ratio
    caps fail-closed before unbounded memory allocation can occur.

    Supports single-member and concatenated multi-member gzip streams (RFC 1952).
    """

    def __init__(
        self,
        raw_fh: BinaryIO,
        *,
        max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
        max_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
        ratio_warmup_bytes: int = DEFAULT_RATIO_WARMUP_BYTES,
        chunk_size: int = 65_536,
    ) -> None:
        if isinstance(max_decompressed_bytes, bool) or max_decompressed_bytes < 1:
            raise ValueError("max_decompressed_bytes must be a positive integer.")
        if isinstance(max_ratio, bool) or not math.isfinite(float(max_ratio)) or float(max_ratio) <= 0.0:
            raise ValueError("max_ratio must be a finite positive number.")
        if isinstance(ratio_warmup_bytes, bool) or ratio_warmup_bytes < 0:
            raise ValueError("ratio_warmup_bytes must be a non-negative integer.")
        if isinstance(chunk_size, bool) or chunk_size < 1024:
            raise ValueError("chunk_size must be an integer >= 1024.")

        self._raw = raw_fh
        self.max_decompressed_bytes = int(max_decompressed_bytes)
        self.max_ratio = float(max_ratio)
        self.ratio_warmup_bytes = int(ratio_warmup_bytes)
        self._chunk_size = int(chunk_size)
        self._step_max_bytes = min(self._chunk_size, 65_536)

        self._dec: Optional[zlib._Decompress] = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._out_buf = bytearray()
        self._raw_eof = False
        self._eof = False
        self._closed = False
        self._started_member = False
        self._member_count = 0

        self.compressed_bytes = 0
        self.decompressed_bytes = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def close(self) -> None:
        self._closed = True
        self._dec = None
        self._out_buf.clear()

    def __enter__(self) -> "BoundedDecompressStream":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _check_limits(self) -> None:
        if self.decompressed_bytes > self.max_decompressed_bytes:
            raise ValueError(
                f"Gzip stream exceeds maximum allowed decompressed size "
                f"({self.max_decompressed_bytes} bytes); refusing potential decompression bomb."
            )
        if self.decompressed_bytes >= self.ratio_warmup_bytes and self.decompressed_bytes > 0:
            unconsumed = 0
            if self._dec is not None:
                unconsumed = len(self._dec.unconsumed_tail) + len(self._dec.unused_data)
            consumed_compressed = max(1, self.compressed_bytes - unconsumed)
            ratio = float(self.decompressed_bytes) / float(consumed_compressed)
            if ratio > self.max_ratio:
                raise ValueError(
                    f"Gzip compression ratio ({ratio:.1f}x) exceeds safety limit "
                    f"({self.max_ratio:.1f}x); refusing potential decompression bomb."
                )

    def _decompress_into_buffer(self, data: bytes) -> None:
        if self._dec is None:
            return
        pending = data
        while pending:
            remaining_budget = self.max_decompressed_bytes - self.decompressed_bytes + 1
            step_limit = max(1, min(self._step_max_bytes, remaining_budget))
            try:
                piece = self._dec.decompress(pending, step_limit)
            except zlib.error as exc:
                raise ValueError(f"Corrupt or invalid gzip stream: {exc}") from exc
            if piece:
                self._out_buf.extend(piece)
                self.decompressed_bytes += len(piece)
                self._check_limits()
            if self._dec.unconsumed_tail:
                if not piece and self._dec.unconsumed_tail == pending:
                    raise ValueError("Corrupt gzip stream: decompressor made no forward progress.")
                pending = self._dec.unconsumed_tail
                continue
            if self._dec.eof:
                self._member_count += 1
                unused = self._dec.unused_data
                if unused:
                    if len(unused) == 1 and unused == GZIP_MAGIC[:1] and not self._raw_eof:
                        extra = self._raw.read(1)
                        if extra:
                            self.compressed_bytes += len(extra)
                            unused = unused + extra
                        else:
                            self._raw_eof = True
                    if unused.startswith(GZIP_MAGIC):
                        self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        self._started_member = True
                        pending = unused
                        continue
                    raise ValueError("Corrupt gzip stream: unexpected trailing non-gzip data.")
                self._dec = None
                self._started_member = False
                return
            return

    def _fill_once(self) -> bool:
        if self._eof or self._closed:
            return False

        before = len(self._out_buf)
        while len(self._out_buf) == before:
            if self._dec is None:
                if self._raw_eof:
                    self._eof = True
                    return False
                raw_chunk = self._raw.read(self._chunk_size)
                if not raw_chunk:
                    self._raw_eof = True
                    self._eof = True
                    return False
                if len(raw_chunk) == 1 and raw_chunk == GZIP_MAGIC[:1]:
                    second = self._raw.read(1)
                    raw_chunk = raw_chunk + second
                self.compressed_bytes += len(raw_chunk)
                if not raw_chunk.startswith(GZIP_MAGIC):
                    raise ValueError("Corrupt gzip stream: unexpected trailing non-gzip data.")
                self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                self._started_member = True
                self._decompress_into_buffer(raw_chunk)
                if len(self._out_buf) > before:
                    return True
                continue

            raw_chunk = self._raw.read(self._chunk_size)
            if not raw_chunk:
                self._raw_eof = True
                if self._started_member and not self._dec.eof:
                    remaining_budget = self.max_decompressed_bytes - self.decompressed_bytes + 1
                    try:
                        flushed = self._dec.flush(max(1, min(self._step_max_bytes, remaining_budget)))
                    except zlib.error as exc:
                        raise ValueError(f"Corrupt or truncated gzip stream: {exc}") from exc
                    if flushed:
                        self._out_buf.extend(flushed)
                        self.decompressed_bytes += len(flushed)
                        self._check_limits()
                    if not self._dec.eof:
                        raise ValueError("Truncated or incomplete gzip stream.")
                elif self._member_count == 0 and not self._started_member:
                    raise ValueError("Empty gzip stream.")
                self._dec = None
                self._eof = True
                return len(self._out_buf) > before

            if not self._started_member:
                if len(raw_chunk) == 1 and raw_chunk == GZIP_MAGIC[:1]:
                    second = self._raw.read(1)
                    raw_chunk = raw_chunk + second
                if not raw_chunk.startswith(GZIP_MAGIC):
                    raise ValueError("Invalid gzip stream: missing gzip magic header.")
                self._started_member = True

            self.compressed_bytes += len(raw_chunk)
            self._decompress_into_buffer(raw_chunk)
            if len(self._out_buf) > before:
                return True

        return True

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed BoundedDecompressStream.")
        if size == 0:
            return b""

        if size is None or size < 0:
            parts: List[bytes] = []
            if self._out_buf:
                parts.append(bytes(self._out_buf))
                self._out_buf.clear()
            while self._fill_once():
                parts.append(bytes(self._out_buf))
                self._out_buf.clear()
            return b"".join(parts)

        target = int(size)
        while len(self._out_buf) < target:
            if not self._fill_once():
                break
        if not self._out_buf:
            return b""
        if len(self._out_buf) <= target:
            out = bytes(self._out_buf)
            self._out_buf.clear()
            return out
        out = bytes(self._out_buf[:target])
        del self._out_buf[:target]
        return out

    def readline(self, limit: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed BoundedDecompressStream.")
        if limit == 0:
            return b""
        max_len = None if (limit is None or limit < 0) else int(limit)

        while True:
            search_end = len(self._out_buf) if max_len is None else min(len(self._out_buf), max_len)
            nl_idx = self._out_buf.find(b"\n", 0, search_end)
            if nl_idx != -1:
                end = nl_idx + 1
                out = bytes(self._out_buf[:end])
                del self._out_buf[:end]
                return out
            if max_len is not None and len(self._out_buf) >= max_len:
                out = bytes(self._out_buf[:max_len])
                del self._out_buf[:max_len]
                return out
            if not self._fill_once():
                if not self._out_buf:
                    return b""
                out = bytes(self._out_buf)
                self._out_buf.clear()
                return out


class _PrefixBinaryStream:
    """Binary stream wrapper that prepends an already-read prefix before reading the tail."""

    def __init__(self, prefix: bytes, raw_fh: BinaryIO) -> None:
        self._prefix = prefix
        self._raw = raw_fh

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if self._prefix:
            if size is None or size < 0:
                out = self._prefix + self._raw.read()
                self._prefix = b""
                return out
            if len(self._prefix) >= size:
                out = self._prefix[:size]
                self._prefix = self._prefix[size:]
                return out
            head = self._prefix
            self._prefix = b""
            return head + self._raw.read(size - len(head))
        return self._raw.read(size)


class _OcsfStreamReader:
    """
    Bounded streaming UTF-8 + strict JSON reader supporting:
      1. Single OCSF JSON object ({...})
      2. Top-level JSON array ([{...}, ...])
      3. Envelope object ({"findings"|"events"|"records"|"Findings"|"Records": [{...}, ...]})
      4. Streaming JSONL / NDJSON ({...}\\n{...}\\n)

    Enforces strict UTF-8, rejects NaN/Infinity/-Infinity via parse_constant, and
    rejects nesting depth > 512 fail-closed.
    """

    def __init__(self, raw_fh: Any, *, chunk_bytes: int = 256 * 1024, max_depth: int = _MAX_JSON_NESTING_DEPTH) -> None:
        self._raw = raw_fh
        self._chunk_bytes = chunk_bytes
        self._max_depth = max_depth
        self._utf8_dec = codecs.getincrementaldecoder("utf-8")("strict")
        self._buf = ""
        self._pos = 0
        self._eof = False
        self._started = False
        self._decoder = json.JSONDecoder(parse_constant=_reject_nan_constant)

    def _fill(self) -> bool:
        if self._eof:
            return False
        if self._pos > 0:
            self._buf = self._buf[self._pos :]
            self._pos = 0
        while True:
            raw = self._raw.read(self._chunk_bytes)
            if not raw:
                try:
                    tail = self._utf8_dec.decode(b"", final=True)
                except UnicodeDecodeError as exc:
                    raise ValueError(f"Failed to parse OCSF JSON: invalid UTF-8 ({exc})") from exc
                if not self._started:
                    self._started = True
                    if tail.startswith("\ufeff"):
                        tail = tail[1:]
                if tail:
                    self._buf += tail
                self._eof = True
                return bool(tail)
            try:
                text = self._utf8_dec.decode(raw, final=False)
            except UnicodeDecodeError as exc:
                raise ValueError(f"Failed to parse OCSF JSON: invalid UTF-8 ({exc})") from exc
            if not self._started:
                if not text:
                    continue
                self._started = True
                if text.startswith("\ufeff"):
                    text = text[1:]
            if text:
                self._buf += text
                return True

    def _skip_ws(self) -> None:
        buf = self._buf
        pos = self._pos
        n = len(buf)
        while True:
            if pos < n and buf[pos] in _OCSF_WS_CHARS:
                m = _OCSF_WS_RE.match(buf, pos)
                if m is not None:
                    pos = m.end()
            if pos < n:
                self._pos = pos
                return
            self._pos = pos
            if not self._fill():
                return
            buf = self._buf
            pos = self._pos
            n = len(buf)

    def _peek_optional(self) -> Optional[str]:
        self._skip_ws()
        if self._pos >= len(self._buf):
            return None
        return self._buf[self._pos]

    def _peek(self) -> str:
        ch = self._peek_optional()
        if ch is None:
            raise ValueError("Failed to parse OCSF JSON: unexpected end of file")
        return ch

    def _expect(self, ch: str) -> None:
        got = self._peek()
        if got != ch:
            raise ValueError(f"Failed to parse OCSF JSON: expected '{ch}', got '{got}'")
        self._pos += 1

    def _decode_value(
        self,
        *,
        base_depth: int = 0,
        max_value_chars: int = _MAX_OCSF_OBJECT_CHARS,
    ) -> Any:
        self._skip_ws()
        if self._pos >= len(self._buf):
            raise ValueError("Failed to parse OCSF JSON: unexpected end of file")
        decoder = self._decoder
        min_depth_len = max(2, 2 * max(1, (self._max_depth + 1 - base_depth)))
        while True:
            buf = self._buf
            pos = self._pos
            if len(buf) - pos >= min_depth_len and buf[pos] in ("{", "["):
                _assert_raw_json_depth_bounded(
                    buf,
                    pos,
                    base_depth=base_depth,
                    max_depth=self._max_depth,
                )
            try:
                val, end = decoder.raw_decode(buf, pos)
                if not self._eof:
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        if end == len(buf) or buf[end:] in _INCOMPLETE_NUM_TAILS:
                            if self._fill():
                                continue
                    elif end == len(buf) and buf[pos] not in ('"', "{", "["):
                        if self._fill():
                            continue
                if (end - pos) >= min_depth_len and isinstance(val, (dict, list)):
                    _assert_max_json_depth(val, max_depth=self._max_depth, base_depth=base_depth)
                self._pos = end
                return val
            except RecursionError as exc:
                raise ValueError(
                    f"Failed to parse OCSF JSON: maximum nesting depth ({self._max_depth}) exceeded"
                ) from exc
            except json.JSONDecodeError as exc:
                if self._eof:
                    raise ValueError(f"Failed to parse OCSF JSON: {exc}") from exc
                could_be_truncated = (
                    exc.pos >= len(buf) - 6
                    or "Unterminated string" in exc.msg
                )
                if not could_be_truncated or (len(buf) - pos) > max_value_chars:
                    raise ValueError(f"Failed to parse OCSF JSON: {exc}") from exc
                if not self._fill():
                    raise ValueError(f"Failed to parse OCSF JSON: {exc}") from exc

    def _decode_key(self) -> str:
        ch = self._peek()
        if ch != '"':
            raise ValueError(f"Failed to parse OCSF JSON: expected string key, got '{ch}'")
        key = self._decode_value(base_depth=1, max_value_chars=1024 * 1024)
        if not isinstance(key, str):
            raise ValueError("Failed to parse OCSF JSON: expected string key")
        return key

    def _stream_array_objects_tail(self, *, base_depth: int) -> Iterator[Dict[str, Any]]:
        while True:
            item = self._decode_value(base_depth=base_depth)
            if not isinstance(item, dict):
                raise ValueError(
                    f"Failed to parse OCSF JSON: expected JSON object element, got {type(item).__name__}"
                )
            yield item
            nxt = self._peek()
            if nxt == ",":
                self._pos += 1
                continue
            if nxt == "]":
                self._pos += 1
                return
            raise ValueError(f"Failed to parse OCSF JSON: expected ',' or ']', got '{nxt}'")

    def _stream_array_objects(self, *, base_depth: int) -> Iterator[Dict[str, Any]]:
        self._expect("[")
        if base_depth > self._max_depth:
            raise ValueError(
                f"Failed to parse OCSF JSON: maximum nesting depth ({self._max_depth}) exceeded"
            )
        if self._peek() == "]":
            self._pos += 1
            return
        yield from self._stream_array_objects_tail(base_depth=base_depth)

    def _read_candidate_envelope_array(self, *, base_depth: int) -> Tuple[bool, List[Any]]:
        """
        Read up to ``_ENVELOPE_LOOKAHEAD_ITEMS`` elements from a candidate envelope array.

        Returns ``(True, buffered)`` only when all buffered elements are dicts, element 0
        carries a valid integer ``class_uid``, and more elements remain (having consumed
        the separator comma) so the caller can stream the tail in O(1) RAM. Otherwise
        finishes decoding the entire JSON array and returns ``(False, items)``.
        """
        self._expect("[")
        if base_depth > self._max_depth:
            raise ValueError(
                f"Failed to parse OCSF JSON: maximum nesting depth ({self._max_depth}) exceeded"
            )
        if self._peek() == "]":
            self._pos += 1
            return False, []

        items: List[Any] = []
        all_dicts = True
        while True:
            item = self._decode_value(base_depth=base_depth)
            if not isinstance(item, dict):
                all_dicts = False
            items.append(item)

            nxt = self._peek()
            if nxt == "]":
                self._pos += 1
                return False, items
            if nxt != ",":
                raise ValueError(f"Failed to parse OCSF JSON: expected ',' or ']', got '{nxt}'")
            self._pos += 1

            if (
                all_dicts
                and len(items) == _ENVELOPE_LOOKAHEAD_ITEMS
                and _strict_int(items[0].get("class_uid")) is not None
            ):
                return True, items

    def iter_ocsf_objects(self) -> Iterator[Dict[str, Any]]:
        first = self._peek_optional()
        if first is None:
            raise ValueError("Failed to parse OCSF JSON: input is empty")

        if first == "[":
            yield from self._stream_array_objects(base_depth=1)
            trailing = self._peek_optional()
            if trailing is not None:
                raise ValueError(f"Failed to parse OCSF JSON: unexpected trailing data starting with '{trailing}'")
            return

        if first != "{":
            raise ValueError(
                f"Failed to parse OCSF JSON: expected top-level JSON object or array, got '{first}'"
            )

        # Parse the first object key-by-key so huge envelope arrays stream in O(1) RAM
        # while remaining RFC 8259 key-order independent for single OCSF findings.
        self._pos += 1  # consume '{'
        first_obj: Dict[str, Any] = {}
        streamed_envelope = False

        if self._peek() == "}":
            self._pos += 1
        else:
            while True:
                key = self._decode_key()
                self._expect(":")
                if key == "class_uid" and streamed_envelope:
                    raise ValueError(
                        "Ambiguous OCSF JSON: outer object declared 'class_uid' after streaming >64-item envelope array"
                    )
                if (
                    key in _ENVELOPE_ARRAY_KEYS
                    and "class_uid" not in first_obj
                    and not streamed_envelope
                    and self._peek() == "["
                ):
                    should_stream, buffered = self._read_candidate_envelope_array(base_depth=2)
                    if should_stream:
                        streamed_envelope = True
                        yield from buffered
                        buffered.clear()
                        yield from self._stream_array_objects_tail(base_depth=2)
                    else:
                        first_obj[key] = buffered
                else:
                    first_obj[key] = self._decode_value(base_depth=1)
                nxt = self._peek()
                if nxt == ",":
                    self._pos += 1
                    continue
                if nxt == "}":
                    self._pos += 1
                    break
                raise ValueError(f"Failed to parse OCSF JSON: expected ',' or '}}', got '{nxt}'")

        if not streamed_envelope:
            unwrapped_env = False
            if "class_uid" not in first_obj:
                for env_k, env_val in first_obj.items():
                    if env_k in _ENVELOPE_ARRAY_KEYS and isinstance(env_val, list):
                        unwrapped_env = True
                        for elem in env_val:
                            if not isinstance(elem, dict):
                                raise ValueError(
                                    f"Failed to parse OCSF JSON: expected JSON object element, got {type(elem).__name__}"
                                )
                            yield elem
                        break
            if not unwrapped_env:
                yield first_obj

        # If more objects follow (JSONL / NDJSON), continue streaming them cleanly
        while True:
            nxt = self._peek_optional()
            if nxt is None:
                return
            if nxt != "{":
                raise ValueError(
                    f"Failed to parse OCSF JSON: unexpected trailing data starting with '{nxt}'"
                )
            obj = self._decode_value(base_depth=0)
            if not isinstance(obj, dict):
                raise ValueError(
                    f"Failed to parse OCSF JSON: expected JSON object, got {type(obj).__name__}"
                )
            unwrapped_env = False
            if "class_uid" not in obj:
                for env_k, env_val in obj.items():
                    if env_k in _ENVELOPE_ARRAY_KEYS and isinstance(env_val, list):
                        unwrapped_env = True
                        for elem in env_val:
                            if not isinstance(elem, dict):
                                raise ValueError(
                                    f"Failed to parse OCSF JSON: expected JSON object element, got {type(elem).__name__}"
                                )
                            yield elem
                        break
            if not unwrapped_env:
                yield obj


def _coerce_str_list(val: Any) -> List[str]:
    if val is None:
        return []
    if isinstance(val, str):
        s = val.strip()
        return [s] if s else []
    if isinstance(val, (list, tuple)):
        out: List[str] = []
        for item in val:
            if item is not None:
                s = str(item).strip()
                if s:
                    out.append(s)
        return out
    s = str(val).strip()
    return [s] if s else []


def _slugify(value: Optional[str], default: str = "ocsf") -> str:
    if not value:
        return default
    slug = re.sub(r"[^a-z0-9_-]+", "-", str(value).strip().lower()).strip("-")
    return slug[:64] or default


def _format_ocsf_timestamp(raw: Any) -> Optional[str]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        s = raw.strip()
        return s or None
    if isinstance(raw, (int, float)) and math.isfinite(float(raw)):
        val = float(raw)
        if val <= 0:
            return None
        # OCSF epoch timestamps are milliseconds; handle seconds defensively too
        secs = val / 1000.0 if val >= 1e11 else val
        try:
            return datetime.fromtimestamp(secs, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        except (OSError, OverflowError, ValueError):
            return None
    return None


def _strict_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.strip().lstrip("-").isdigit():
        try:
            return int(val.strip())
        except ValueError:
            return None
    return None


def _inspect_ocsf_candidate_dict(obj: Dict[str, Any], stats: Dict[str, Any]) -> None:
    if "template-id" in obj and isinstance(obj.get("info"), dict) and "class_uid" not in obj:
        stats["saw_non_ocsf"] = True
        return
    if "runs" in obj and isinstance(obj.get("runs"), list) and str(obj.get("version") or "").strip() == "2.1.0":
        stats["saw_non_ocsf"] = True
        return

    stats["inspected"] += 1
    class_uid = _strict_int(obj.get("class_uid"))
    cat_uid = _strict_int(obj.get("category_uid"))
    sev_id = _strict_int(obj.get("severity_id"))
    finding_info = obj.get("finding_info")
    metadata = obj.get("metadata")
    vulns = obj.get("vulnerabilities")
    comp = obj.get("compliance")
    resources = obj.get("resources")

    if class_uid in _SUPPORTED_CLASS_UIDS:
        stats["has_supported_class"] = True
        stats["matched_classes"].add(class_uid)
    elif class_uid is not None:
        stats["other_classes"].add(class_uid)

    if cat_uid == 2:
        stats["has_category_uid_2"] = True
    if sev_id is not None and (0 <= sev_id <= 6 or sev_id == 99):
        stats["has_severity_id"] = True
    if isinstance(finding_info, dict):
        stats["has_finding_info"] = True
    if isinstance(metadata, dict):
        ver = str(metadata.get("version") or "").strip()
        if ver and _SEMVER_RE.match(ver):
            stats["has_metadata_version"] = True
    if isinstance(vulns, list) or isinstance(obj.get("vulnerability"), dict):
        stats["has_domain_block"] = True
    if isinstance(comp, dict):
        stats["has_domain_block"] = True
    if isinstance(resources, list):
        stats["has_resources"] = True


def _extract_head_sample_dicts(clean_bytes: bytes, max_samples: int = 16) -> Tuple[List[Dict[str, Any]], bool]:
    """
    Extract up to ``max_samples`` OCSF candidate dicts from a bounded 64 KiB UTF-8 head,
    handling single objects, arrays, envelopes, JSONL, and truncated 64 KiB boundaries
    purely via stdlib.
    """
    text = clean_bytes.decode("utf-8", errors="ignore").lstrip()
    if not text or text[0] not in ("{", "["):
        return [], False

    decoder = json.JSONDecoder(parse_constant=_reject_nan_constant)
    samples: List[Dict[str, Any]] = []

    # Fast path: complete single JSON object / array / envelope within the 64 KiB head
    try:
        parsed, end = decoder.raw_decode(text, 0)
        rest = text[end:].lstrip()
        if isinstance(parsed, dict):
            if not rest:
                if "class_uid" not in parsed:
                    for env_k, env_val in parsed.items():
                        if env_k in _ENVELOPE_ARRAY_KEYS and isinstance(env_val, list):
                            return [x for x in env_val[:max_samples] if isinstance(x, dict)], True
                return [parsed], True
            if rest.startswith("{"):
                # JSONL / concatenated objects
                samples.append(parsed)
                pos = end
                n = len(text)
                while pos < n and len(samples) < max_samples:
                    while pos < n and text[pos] in _OCSF_WS_CHARS:
                        pos += 1
                    if pos >= n or text[pos] != "{":
                        break
                    try:
                        obj, nxt_end = decoder.raw_decode(text, pos)
                    except Exception:
                        break
                    if isinstance(obj, dict):
                        samples.append(obj)
                    pos = nxt_end
                return samples, True
        elif isinstance(parsed, list):
            return [x for x in parsed[:max_samples] if isinstance(x, dict)], True
    except Exception:
        pass

    # Streaming prefix extraction for large (> 64 KiB) truncated arrays, envelopes, or huge objects
    pos = 0
    n = len(text)

    def _skip_ws(p: int) -> int:
        while p < n and text[p] in _OCSF_WS_CHARS:
            p += 1
        return p

    def _scan_partial_object_markers(obj_text: str) -> Optional[Dict[str, Any]]:
        """Extract top-level keys/values visible before a 64 KiB truncation boundary."""
        p = _skip_ws(0)
        if p >= len(obj_text) or obj_text[p] != "{":
            return None
        p += 1
        out: Dict[str, Any] = {}
        while p < len(obj_text):
            while p < len(obj_text) and obj_text[p] in _OCSF_WS_CHARS:
                p += 1
            if p >= len(obj_text) or obj_text[p] == "}":
                break
            if obj_text[p] != '"':
                break
            try:
                key, p = decoder.raw_decode(obj_text, p)
            except Exception:
                break
            while p < len(obj_text) and obj_text[p] in _OCSF_WS_CHARS:
                p += 1
            if p >= len(obj_text) or obj_text[p] != ":":
                break
            p += 1
            while p < len(obj_text) and obj_text[p] in _OCSF_WS_CHARS:
                p += 1
            if p >= len(obj_text):
                break
            try:
                val, p = decoder.raw_decode(obj_text, p)
                out[key] = val
            except Exception:
                # Key's value itself was truncated; record structural type marker if object/array
                if obj_text[p] == "{":
                    out[key] = {}
                elif obj_text[p] == "[":
                    out[key] = []
                break
            while p < len(obj_text) and obj_text[p] in _OCSF_WS_CHARS:
                p += 1
            if p < len(obj_text) and obj_text[p] == ",":
                p += 1
            else:
                break
        return out if out else None

    if text[0] == "[":
        pos = _skip_ws(1)
        while pos < n and len(samples) < max_samples:
            if text[pos] == "]":
                break
            try:
                obj, nxt = decoder.raw_decode(text, pos)
            except Exception:
                partial = _scan_partial_object_markers(text[pos:])
                if partial is not None:
                    samples.append(partial)
                break
            if isinstance(obj, dict):
                samples.append(obj)
            pos = _skip_ws(nxt)
            if pos < n and text[pos] == ",":
                pos = _skip_ws(pos + 1)
            else:
                break
        return samples, bool(samples)

    # Truncated object or truncated envelope starting with '{'
    pos = _skip_ws(1)
    top_partial: Dict[str, Any] = {}
    env_samples: List[Dict[str, Any]] = []
    while pos < n and len(samples) < max_samples:
        if text[pos] == "}":
            break
        if text[pos] != '"':
            break
        try:
            key, pos = decoder.raw_decode(text, pos)
        except Exception:
            break
        pos = _skip_ws(pos)
        if pos >= n or text[pos] != ":":
            break
        pos = _skip_ws(pos + 1)
        if pos >= n:
            break
        if key in _ENVELOPE_ARRAY_KEYS and "class_uid" not in top_partial and text[pos] == "[":
            arr_pos = _skip_ws(pos + 1)
            arr_dicts: List[Dict[str, Any]] = []
            arr_closed = False
            while arr_pos < n:
                if text[arr_pos] == "]":
                    arr_pos = _skip_ws(arr_pos + 1)
                    arr_closed = True
                    break
                try:
                    item, nxt = decoder.raw_decode(text, arr_pos)
                except Exception:
                    partial = _scan_partial_object_markers(text[arr_pos:])
                    if partial is not None and len(arr_dicts) < max_samples:
                        arr_dicts.append(partial)
                    break
                if isinstance(item, dict) and len(arr_dicts) < max_samples:
                    arr_dicts.append(item)
                arr_pos = _skip_ws(nxt)
                if arr_pos < n and text[arr_pos] == ",":
                    arr_pos = _skip_ws(arr_pos + 1)
                    if len(arr_dicts) >= max_samples and _strict_int(arr_dicts[0].get("class_uid")) is not None:
                        return arr_dicts, True
                elif arr_pos < n and text[arr_pos] == "]":
                    arr_pos = _skip_ws(arr_pos + 1)
                    arr_closed = True
                    break
                else:
                    break
            if arr_closed:
                top_partial[key] = arr_dicts
                if arr_dicts and not env_samples:
                    env_samples = arr_dicts
                pos = arr_pos
                if pos < n and text[pos] == ",":
                    pos = _skip_ws(pos + 1)
                    continue
                break
            if arr_dicts:
                return arr_dicts, True
            break
        try:
            val, pos = decoder.raw_decode(text, pos)
            top_partial[key] = val
        except Exception:
            if text[pos] == "{":
                top_partial[key] = {}
            elif text[pos] == "[":
                top_partial[key] = []
            break
        pos = _skip_ws(pos)
        if pos < n and text[pos] == ",":
            pos = _skip_ws(pos + 1)
        else:
            break

    if "class_uid" in top_partial:
        return [top_partial], True
    if env_samples:
        return env_samples[:max_samples], True
    if top_partial:
        samples.append(top_partial)
    return samples, bool(samples)


def _select_best_cvss(cvss_entries: Sequence[Dict[str, Any]]) -> Tuple[Optional[float], Optional[str]]:
    """Select the highest-precedence CVSS (v4.0 > v3.1 > v3.0 > v2.0) score and vector."""
    best_rank = -1
    best_score: Optional[float] = None
    best_vector: Optional[str] = None

    for entry in cvss_entries:
        if not isinstance(entry, dict):
            continue
        ver_raw = str(entry.get("version") or "").strip().lower()
        vec_raw = entry.get("vector_string") or entry.get("vector")
        vec = normalize_cvss_vector(str(vec_raw) if vec_raw is not None else None)
        if not ver_raw and vec:
            uvec = vec.upper()
            if uvec.startswith("CVSS:4.0"):
                ver_raw = "4.0"
            elif uvec.startswith("CVSS:3.1"):
                ver_raw = "3.1"
            elif uvec.startswith("CVSS:3.0"):
                ver_raw = "3.0"
            elif uvec.startswith("AV:"):
                ver_raw = "2.0"

        if ver_raw.startswith("4"):
            rank = 4
        elif ver_raw.startswith("3.1"):
            rank = 3
        elif ver_raw.startswith("3"):
            rank = 2
        elif ver_raw.startswith("2"):
            rank = 1
        else:
            rank = 0

        score: Optional[float] = None
        for sk in ("base_score", "overall_score", "score"):
            cand = BaseParser._safe_float(entry.get(sk))
            if cand is not None and 0.0 <= cand <= 10.0:
                score = cand
                break
        if score is None and vec:
            computed = compute_cvss_base_score(vec)
            if computed is not None and 0.0 <= float(computed) <= 10.0:
                score = float(computed)

        if score is None and vec is None:
            continue
        if rank > best_rank or (rank == best_rank and best_score is None and score is not None):
            best_rank = rank
            best_score = score
            best_vector = vec

    return best_score, best_vector


def _extract_resource_tags(resource: Dict[str, Any]) -> Tuple[Dict[str, str], List[str]]:
    kv: Dict[str, str] = {}
    tag_list: List[str] = []

    raw_tags = resource.get("tags")
    if isinstance(raw_tags, list):
        for item in raw_tags:
            if isinstance(item, dict):
                k = str(item.get("name") or item.get("key") or "").strip()
                v = str(item.get("value") or "").strip()
                if k:
                    kv[k] = v
                    tag_list.append(f"{k}:{v}" if v else k)
            elif item is not None:
                s = str(item).strip()
                if s:
                    tag_list.append(s)
    elif isinstance(raw_tags, dict):
        for k, v in raw_tags.items():
            ks = str(k).strip()
            vs = str(v).strip() if v is not None else ""
            if ks:
                kv[ks] = vs
                tag_list.append(f"{ks}:{vs}" if vs else ks)

    raw_labels = resource.get("labels")
    if isinstance(raw_labels, list):
        for lbl in raw_labels:
            if lbl is None:
                continue
            s = str(lbl).strip()
            if not s:
                continue
            tag_list.append(s)
            if ":" in s and "://" not in s:
                lk, lv = s.split(":", 1)
                if lk.strip():
                    kv.setdefault(lk.strip(), lv.strip())
            elif "=" in s:
                lk, lv = s.split("=", 1)
                if lk.strip():
                    kv.setdefault(lk.strip(), lv.strip())

    dedup_tags = list(dict.fromkeys(tag_list))
    return kv, dedup_tags


def _format_os_value(raw_os: Any) -> Optional[str]:
    if isinstance(raw_os, dict):
        os_name = str(raw_os.get("name") or "").strip()
        os_ver = str(raw_os.get("version") or "").strip()
        return " ".join(p for p in (os_name, os_ver) if p) or None
    if isinstance(raw_os, str) and raw_os.strip():
        return raw_os.strip()
    return None


def _resolve_resource_cloud_ident(
    resource: Dict[str, Any],
    res_data: Dict[str, Any],
) -> Optional[CloudResourceIdentity]:
    res_uid = str(resource.get("uid") or "").strip() or None
    res_uid_alt = str(resource.get("uid_alt") or "").strip() or None
    res_name = str(resource.get("name") or "").strip() or None
    for cand in (
        res_uid,
        res_uid_alt,
        res_data.get("arn"),
        res_data.get("resource_id"),
        res_data.get("id"),
        res_name,
    ):
        if isinstance(cand, str) and cand.strip():
            parsed_ci = extract_cloud_resource_identity(cand.strip())
            if parsed_ci is not None:
                return parsed_ci
    return None


def _extract_identity_tokens(raw_values: Sequence[Any]) -> set[str]:
    tokens: set[str] = set()
    for val in raw_values:
        if not isinstance(val, str):
            continue
        s = val.strip()
        if not s:
            continue
        tokens.add(s.lower())
        ci = extract_cloud_resource_identity(s)
        if ci is not None:
            if ci.canonical_id:
                tokens.add(ci.canonical_id.lower())
            if ci.relative_path:
                tokens.add(ci.relative_path.lower())
            if ci.resource_id:
                tokens.add(ci.resource_id.lower())
    return tokens


def _extract_ip_tokens(raw_values: Sequence[Any], iface_lists: Sequence[Any]) -> set[str]:
    ips: set[str] = set()
    cands: List[Any] = list(raw_values)
    for iface_src in iface_lists:
        if isinstance(iface_src, list):
            for iface in iface_src:
                if isinstance(iface, dict):
                    cands.append(iface.get("ip"))
                    cands.append(iface.get("private_ip"))
                    cands.append(iface.get("public_ip"))
    for cand in cands:
        if isinstance(cand, str) and cand.strip():
            nip = normalize_ip_value(cand.strip())
            if nip:
                ips.add(nip)
    return ips


def _extract_host_tokens(raw_values: Sequence[Any]) -> set[str]:
    hosts: set[str] = set()
    for cand in raw_values:
        if not isinstance(cand, str):
            continue
        hs = cand.strip()
        if not hs or "://" in hs or "/" in hs or any(c.isspace() for c in hs):
            continue
        if is_ip_address(hs):
            continue
        if extract_cloud_resource_identity(hs) is not None:
            continue
        nh = normalize_hostname_value(hs)
        if nh:
            hosts.add(nh)
    return hosts


def _resource_matches_device_by_id(
    resource: Dict[str, Any],
    res_data: Dict[str, Any],
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
    device: Dict[str, Any],
) -> bool:
    """Return True when a host-like resource shares an explicit identifier with device."""
    if not device or not _is_host_like_cloud_resource(res_type, cloud_ident):
        return False

    res_id_cands: List[Any] = [
        resource.get("uid"),
        resource.get("uid_alt"),
        res_data.get("arn"),
        res_data.get("resource_id"),
        res_data.get("id"),
        res_data.get("instance_id"),
        res_data.get("vm_id"),
        res_data.get("gcp_id"),
    ]
    if cloud_ident is not None:
        res_id_cands.extend((cloud_ident.canonical_id, cloud_ident.relative_path, cloud_ident.resource_id))
    res_ids = _extract_identity_tokens(res_id_cands)

    dev_ids = _extract_identity_tokens(
        (device.get("uid"), device.get("uid_alt"), device.get("instance_uid"))
    )
    return bool(res_ids and dev_ids and (res_ids & dev_ids))


def _resource_matches_device_by_network(
    resource: Dict[str, Any],
    res_data: Dict[str, Any],
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
    device: Dict[str, Any],
) -> bool:
    """Return True when a host-like resource matches device by IP/hostname without conflicting instance IDs."""
    if not device or not _is_host_like_cloud_resource(res_type, cloud_ident):
        return False

    # If both sides declare explicit cloud/instance IDs that disagree, never merge by IP/hostname.
    dev_instance_cands: List[Any] = [device.get("instance_uid")]
    for dc in (device.get("uid"), device.get("uid_alt")):
        if isinstance(dc, str) and dc.strip() and extract_cloud_resource_identity(dc.strip()) is not None:
            dev_instance_cands.append(dc)
    dev_instance_ids = _extract_identity_tokens(dev_instance_cands)

    res_instance_cands: List[Any] = [
        res_data.get("instance_id"),
        res_data.get("vm_id"),
        res_data.get("gcp_id"),
    ]
    if cloud_ident is not None:
        res_instance_cands.extend((cloud_ident.canonical_id, cloud_ident.relative_path, cloud_ident.resource_id))
    res_instance_ids = _extract_identity_tokens(res_instance_cands)
    if dev_instance_ids and res_instance_ids and not (dev_instance_ids & res_instance_ids):
        return False

    res_ips = _extract_ip_tokens(
        (
            resource.get("ip"),
            res_data.get("private_ip"),
            res_data.get("public_ip"),
            res_data.get("ip"),
            res_data.get("ip_address"),
        ),
        (res_data.get("network_interfaces"),),
    )
    dev_ips = _extract_ip_tokens((device.get("ip"),), (device.get("network_interfaces"),))
    if res_ips and dev_ips and (res_ips & dev_ips):
        return True

    res_hosts = _extract_host_tokens(
        (
            resource.get("hostname"),
            res_data.get("hostname"),
            res_data.get("fqdn"),
            res_data.get("dns_name"),
            res_data.get("public_dns_name"),
            res_data.get("private_dns_name"),
            resource.get("name"),
        )
    )
    dev_hosts = _extract_host_tokens((device.get("hostname"), device.get("name")))
    if res_hosts and dev_hosts and (res_hosts & dev_hosts):
        return True

    return False


def _resource_matches_device(
    resource: Dict[str, Any],
    res_data: Dict[str, Any],
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
    device: Dict[str, Any],
) -> bool:
    """Return True only when a host-like resource demonstrably shares identity with event-level device."""
    return _resource_matches_device_by_id(
        resource, res_data, res_type, cloud_ident, device
    ) or _resource_matches_device_by_network(
        resource, res_data, res_type, cloud_ident, device
    )


def _is_container_like_resource(
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
) -> bool:
    rt_low = str(res_type or "").strip().lower()
    if rt_low and (
        any(tok in rt_low for tok in _CONTAINER_RESOURCE_MARKERS)
        or _CONTAINER_WORD_RE.search(rt_low) is not None
    ):
        return True
    if cloud_ident is not None:
        if cloud_ident.service and cloud_ident.service.lower() in _CONTAINER_CLOUD_SERVICES:
            return True
        if "artifactregistry" in (cloud_ident.canonical_id or "").lower():
            return True
    return False


def _is_explicitly_non_container_resource(
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
) -> bool:
    if _is_container_like_resource(res_type, cloud_ident):
        return False
    if cloud_ident is not None:
        return True
    rt_low = str(res_type or "").strip().lower()
    if rt_low and rt_low not in {"resource", "other", "unknown"}:
        return True
    return False


def _resource_directly_matches_container(
    resource: Dict[str, Any],
    res_data: Dict[str, Any],
    res_type: Optional[str],
    cloud_ident: Optional[CloudResourceIdentity],
    top_container: Optional[Dict[str, Any]],
) -> bool:
    if not isinstance(top_container, dict) or not top_container:
        return False
    if _is_explicitly_non_container_resource(res_type, cloud_ident):
        return False

    ctr_id_cands: List[Any] = [
        top_container.get("uid"),
        top_container.get("uid_alt"),
        top_container.get("hash"),
        top_container.get("pod_uuid"),
    ]
    pod_obj = top_container.get("pod")
    if isinstance(pod_obj, dict):
        ctr_id_cands.append(pod_obj.get("uid"))
    img_obj = top_container.get("image")
    if isinstance(img_obj, dict):
        ctr_id_cands.append(img_obj.get("uid"))
    ctr_ids = _extract_identity_tokens(ctr_id_cands)

    res_id_cands: List[Any] = [
        resource.get("uid"),
        resource.get("uid_alt"),
        res_data.get("id"),
        res_data.get("container_id"),
        res_data.get("resource_id"),
        res_data.get("image_digest"),
        res_data.get("digest"),
    ]
    if cloud_ident is not None:
        res_id_cands.extend((cloud_ident.canonical_id, cloud_ident.relative_path, cloud_ident.resource_id))
    res_ids = _extract_identity_tokens(res_id_cands)
    if res_ids and ctr_ids and (res_ids & ctr_ids):
        return True

    ctr_name = str(top_container.get("name") or "").strip().lower()
    res_name = str(resource.get("name") or "").strip().lower()
    if ctr_name and res_name and ctr_name == res_name:
        return True

    return False


def _extract_image_from_resource(
    resource: Dict[str, Any],
    top_container: Optional[Dict[str, Any]],
    cloud_ident: Optional[CloudResourceIdentity],
    *,
    allow_top_container: bool = True,
) -> Optional[str]:
    data = resource.get("data") if isinstance(resource.get("data"), dict) else {}
    for key in ("image_uri", "image_name", "image", "repository_uri"):
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip():
            norm = normalize_image_or_repo(raw.strip())
            if norm:
                return norm
        elif isinstance(raw, dict):
            nm = str(raw.get("name") or "").strip()
            tag = str(raw.get("tag") or "").strip()
            uid = str(raw.get("uid") or "").strip()
            if nm:
                ref = f"{nm}:{tag}" if tag and ":" not in nm and "@" not in nm else nm
                if uid.startswith("sha256:") and "@" not in ref:
                    ref = f"{ref}@{uid}"
                norm = normalize_image_or_repo(ref)
                if norm:
                    return norm

    repo_name = str(data.get("repository_name") or "").strip()
    digest = str(data.get("image_digest") or data.get("digest") or "").strip()
    img_tags = _coerce_str_list(data.get("image_tags") or data.get("tags"))
    registry = str(data.get("registry") or data.get("registry_id") or "").strip()
    if repo_name:
        ref = repo_name
        first_seg = ref.split("/", 1)[0]
        if registry and "/" not in registry and "." in registry and not ref.startswith(registry):
            ref = f"{registry}/{ref}"
        elif (
            cloud_ident is not None
            and cloud_ident.provider == "aws"
            and cloud_ident.service == "ecr"
            and cloud_ident.account_id
            and cloud_ident.region
            and "." not in first_seg
        ):
            ref = f"{cloud_ident.account_id}.dkr.ecr.{cloud_ident.region}.amazonaws.com/{ref}"
        if img_tags and ":" not in ref and "@" not in ref:
            ref = f"{ref}:{img_tags[0]}"
        if digest.startswith("sha256:") and "@" not in ref:
            ref = f"{ref}@{digest}"
        norm = normalize_image_or_repo(ref)
        if norm:
            return norm

    if allow_top_container and isinstance(top_container, dict):
        img_obj = top_container.get("image")
        if isinstance(img_obj, dict):
            nm = str(img_obj.get("name") or "").strip()
            tag = str(img_obj.get("tag") or "").strip()
            uid = str(img_obj.get("uid") or "").strip()
            if nm:
                ref = f"{nm}:{tag}" if tag and ":" not in nm and "@" not in nm else nm
                if uid.startswith("sha256:") and "@" not in ref:
                    ref = f"{ref}@{uid}"
                norm = normalize_image_or_repo(ref)
                if norm:
                    return norm
        elif isinstance(img_obj, str) and img_obj.strip():
            norm = normalize_image_or_repo(img_obj.strip())
            if norm:
                return norm

    if cloud_ident is not None and cloud_ident.provider == "aws" and cloud_ident.service == "ecr" and cloud_ident.resource_id:
        acct = cloud_ident.account_id
        reg = cloud_ident.region
        repo = cloud_ident.resource_id
        if acct and reg:
            ref = f"{acct}.dkr.ecr.{reg}.amazonaws.com/{repo}"
        else:
            ref = repo
        if digest.startswith("sha256:") and "@" not in ref:
            ref = f"{ref}@{digest}"
        return normalize_image_or_repo(ref)

    return None


class OcsfParser(BaseParser):
    """
    Bounded streaming parser for Open Cybersecurity Schema Framework (OCSF) v1.1.0–v1.4.0+
    Vulnerability Findings (class_uid: 2002) and Compliance Findings (class_uid: 2003).

    Supports single JSON objects, JSON arrays, envelope payloads (findings/events/records/Findings/Records),
    JSONL/NDJSON, and gzip-compressed (.json.gz/.jsonl.gz/.ndjson.gz/.gz) streams via
    BoundedDecompressStream.
    """

    NAME = "ocsf"

    def __init__(
        self,
        ctx: "RunContext",
        filepath: str | Path | None = None,
        *,
        allow_large: Optional[bool] = None,
        max_decompressed_bytes: Optional[int] = None,
        max_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
        ratio_warmup_bytes: int = DEFAULT_RATIO_WARMUP_BYTES,
        skip_closed: bool = False,
    ) -> None:
        super().__init__(ctx=ctx, filepath=filepath, allow_large=allow_large)
        self._explicit_max_decompressed_bytes = max_decompressed_bytes
        self.max_ratio = float(max_ratio)
        self.ratio_warmup_bytes = int(ratio_warmup_bytes)
        self.skip_closed = bool(skip_closed)
        self.unsupported_class_counts: Dict[int, int] = {}
        self.closed_skipped_count: int = 0

    def _effective_max_decompressed_bytes(self) -> int:
        if self._explicit_max_decompressed_bytes is not None:
            return int(self._explicit_max_decompressed_bytes)
        return LARGE_MAX_DECOMPRESSED_BYTES if self.allow_large else DEFAULT_MAX_DECOMPRESSED_BYTES

    @classmethod
    def detect_file(
        cls,
        filepath: str | Path,
        *,
        ctx: Optional["RunContext"] = None,
        allow_large: Optional[bool] = None,
        head_bytes: Optional[bytes] = None,
    ) -> Tuple[float, List[Tuple[str, str]]]:
        """Bounded (<= 64 KiB) OCSF detector supporting JSON, JSONL, envelopes, arrays, and .gz."""
        evidence: List[Tuple[str, str]] = []
        path = Path(filepath)
        suffix = path.suffix.lower()
        if suffix not in {".json", ".jsonl", ".ndjson", ".gz"}:
            return 0.0, [("extension", f"rejected:{suffix}")]

        try:
            max_bytes = cls._max_bytes_for(path, ctx=ctx, allow_large=allow_large)
            if path.stat().st_size > max_bytes:
                return 0.0, [("size", "exceeds_limit")]
            raw_head = cls._read_head_bytes(path, ctx=ctx, head_bytes=head_bytes)
        except Exception:
            return 0.0, [("parse", "failed")]

        if not raw_head:
            return 0.0, [("content", "empty")]

        is_gzip = False
        if raw_head.startswith(GZIP_MAGIC):
            decompressed = decompress_gzip_head_bounded(raw_head, limit=HEAD_SNIFF_BYTES)
            if not decompressed:
                return 0.0, [("gzip", "invalid_or_empty")]
            raw_head = decompressed
            is_gzip = True
        elif suffix == ".gz":
            return 0.0, [("gzip", "missing_magic")]

        if raw_head.startswith(b"\xef\xbb\xbf"):
            raw_head = raw_head[3:]
        clean = raw_head.lstrip()
        if not clean or not clean.startswith((b"{", b"[")):
            return 0.0, [("structure", "not_json")]

        samples, parsed_ok = _extract_head_sample_dicts(clean, max_samples=16)
        if not parsed_ok or not samples:
            return 0.0, [("structure", "no_json_objects")]

        stats: Dict[str, Any] = {
            "inspected": 0,
            "has_supported_class": False,
            "matched_classes": set(),
            "other_classes": set(),
            "has_category_uid_2": False,
            "has_severity_id": False,
            "has_finding_info": False,
            "has_metadata_version": False,
            "has_domain_block": False,
            "has_resources": False,
            "saw_non_ocsf": False,
        }

        for obj in samples:
            _inspect_ocsf_candidate_dict(obj, stats)

        if stats["saw_non_ocsf"] and not stats["has_supported_class"]:
            return 0.0, [("schema", "non_ocsf_json")]

        has_supported = bool(stats["has_supported_class"])
        has_finding_info = bool(stats["has_finding_info"])
        has_meta_ver = bool(stats["has_metadata_version"])
        has_cat2 = bool(stats["has_category_uid_2"])
        has_domain = bool(stats["has_domain_block"])
        has_res = bool(stats["has_resources"])
        has_sev_id = bool(stats["has_severity_id"])

        has_ocsf_structural = has_finding_info or has_meta_ver or has_domain or has_res or has_sev_id or has_cat2
        has_category_finding_sig = has_cat2 and has_finding_info and has_meta_ver

        if not ((has_supported and has_ocsf_structural) or has_category_finding_sig):
            return 0.0, [("schema", "not_ocsf")]

        score = 0.70 if has_supported else 0.60
        if has_supported:
            cls_str = ",".join(str(c) for c in sorted(stats["matched_classes"]))
            evidence.append(("class_uid", cls_str))
        elif stats["other_classes"]:
            cls_str = ",".join(str(c) for c in sorted(stats["other_classes"]))
            evidence.append(("class_uid_other", cls_str))

        if has_finding_info:
            score += 0.15
            evidence.append(("structure", "finding_info"))
        if has_meta_ver:
            score += 0.10
            evidence.append(("metadata", "version"))
        if has_cat2:
            score += 0.05
            evidence.append(("category_uid", "2"))
        if has_domain or has_res:
            score += 0.05
            evidence.append(("structure", "ocsf_domain"))
        if has_sev_id:
            score += 0.05
            evidence.append(("severity_id", "present"))
        if is_gzip:
            evidence.append(("compression", "gzip"))

        return min(score, 1.0), evidence

    def iter_batches(self, batch_size: int = 10_000) -> Iterator[List[Dict[str, Any]]]:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        path = self._validate_filepath_and_size()
        return self._stream_batches(path, batch_size)

    def _emit_unsupported_class_warning(self) -> None:
        if not self.unsupported_class_counts:
            return
        total_skipped = sum(self.unsupported_class_counts.values())
        summary = ", ".join(
            f"class_uid={cid} ({cnt})"
            for cid, cnt in sorted(self.unsupported_class_counts.items())
        )
        msg = (
            f"OCSF parser skipped {total_skipped} event(s) with unsupported OCSF class_uid: {summary}."
        )
        logger = getattr(self.ctx, "logger", None)
        if logger is not None:
            if hasattr(logger, "print_warning"):
                logger.print_warning(msg, label="Normalization")
            elif hasattr(logger, "warning"):
                logger.warning(msg)

        services = getattr(self.ctx, "services", None)
        ledger = getattr(services, "ledger", None)
        if ledger is not None:
            ledger.append_event(
                component="Ingestion",
                event_type="decision",
                subject_ref=f"parser:{self.NAME}",
                reason_code=INGESTION_UNSUPPORTED_OCSF_CLASS_SKIPPED,
                reason_text="OCSF ingestion skipped events with unsupported OCSF class_uid values.",
                factor_refs=["ocsf_class_uid", "unsupported_class_counts"],
                confidence="high",
                evidence={
                    "parser": self.NAME,
                    "unsupported_class_counts": {
                        str(cid): int(cnt) for cid, cnt in sorted(self.unsupported_class_counts.items())
                    },
                    "total_skipped": int(total_skipped),
                },
            )

    def _stream_batches(self, path: Path, batch_size: int) -> Iterator[List[Dict[str, Any]]]:
        self.unsupported_class_counts = {}
        self.closed_skipped_count = 0
        batch: List[Dict[str, Any]] = []
        first_scan_date: Optional[str] = None
        event_idx = 0

        with self._open_read(path, self.ctx, mode="rb", label="OCSF") as raw_fh:
            magic = raw_fh.read(2)
            if not magic:
                raise ValueError("Failed to parse OCSF JSON: input file is empty.")

            prefixed = _PrefixBinaryStream(magic, raw_fh)
            is_gzip = magic == GZIP_MAGIC
            if path.suffix.lower() == ".gz" and not is_gzip:
                raise ValueError("Failed to parse OCSF gzip input: missing gzip magic header.")

            stream_cm: Any
            if is_gzip:
                stream_cm = BoundedDecompressStream(
                    prefixed,
                    max_decompressed_bytes=self._effective_max_decompressed_bytes(),
                    max_ratio=self.max_ratio,
                    ratio_warmup_bytes=self.ratio_warmup_bytes,
                )
            else:
                stream_cm = None

            active_stream = stream_cm if stream_cm is not None else prefixed
            try:
                reader = _OcsfStreamReader(active_stream)
                for obj in reader.iter_ocsf_objects():
                    event_idx += 1
                    class_uid = _strict_int(obj.get("class_uid"))
                    if class_uid is None:
                        raise ValueError(
                            f"Failed to parse OCSF record #{event_idx}: missing valid integer 'class_uid'."
                        )

                    if class_uid not in _SUPPORTED_CLASS_UIDS:
                        self.unsupported_class_counts[class_uid] = (
                            self.unsupported_class_counts.get(class_uid, 0) + 1
                        )
                        continue

                    if first_scan_date is None:
                        raw_finding_info = obj.get("finding_info")
                        fi_dict = raw_finding_info if isinstance(raw_finding_info, dict) else {}
                        first_scan_date = (
                            _format_ocsf_timestamp(obj.get("time_dt"))
                            or _format_ocsf_timestamp(obj.get("time"))
                            or _format_ocsf_timestamp(fi_dict.get("created_time_dt"))
                            or _format_ocsf_timestamp(fi_dict.get("created_time"))
                        )

                    status_id = _strict_int(obj.get("status_id"))
                    activity_id = _strict_int(obj.get("activity_id"))
                    if self.skip_closed and (status_id in (4, 5, 6) or activity_id == 3):
                        self.closed_skipped_count += 1
                        continue

                    records = self._extract_records(obj, class_uid, event_idx)
                    for rec in records:
                        batch.append(rec)
                        if len(batch) >= batch_size:
                            yield batch
                            batch = []
            finally:
                if stream_cm is not None:
                    stream_cm.close()

        self._emit_unsupported_class_warning()

        if self._collecting_for_parse:
            scan_stem = path.name
            for ext in (".jsonl.gz", ".ndjson.gz", ".json.gz", ".jsonl", ".ndjson", ".json", ".gz"):
                if scan_stem.lower().endswith(ext):
                    scan_stem = scan_stem[: -len(ext)]
                    break
            self._last_scan_meta = {
                "scan_name": scan_stem or path.stem,
                "scan_date": first_scan_date,
                "empty_assets": [],
            }

        if batch:
            yield batch

    def parse(self) -> ScanResult:
        """Parse OCSF JSON/JSONL/gzip stream into a ScanResult in a single streaming pass."""
        return self._build_scan_result_from_batches(source_label="OCSF")

    def _extract_target_resources_with_flags(
        self, obj: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], bool]:
        raw_res = obj.get("resources")
        res_list = [r for r in raw_res if isinstance(r, dict)] if isinstance(raw_res, list) else []
        if not res_list:
            single = obj.get("resource")
            if isinstance(single, dict):
                res_list = [single]
        if len(res_list) > 1:
            primary = [
                r
                for r in res_list
                if str(r.get("type") or "").strip().lower() not in _SECONDARY_RESOURCE_TYPES
            ]
            if primary:
                res_list = primary
        if not res_list:
            device = obj.get("device")
            if isinstance(device, dict):
                return (
                    [
                        {
                            "uid": device.get("instance_uid") or device.get("uid"),
                            "name": device.get("hostname") or device.get("name"),
                            "hostname": device.get("hostname"),
                            "ip": device.get("ip"),
                            "type": device.get("type") or "Device",
                            "data": device,
                        }
                    ],
                    True,
                )
            return [{}], False
        return res_list, False

    def _extract_target_resources(self, obj: Dict[str, Any]) -> List[Dict[str, Any]]:
        res_list, _ = self._extract_target_resources_with_flags(obj)
        return res_list

    def _extract_asset_fields(
        self,
        obj: Dict[str, Any],
        resource: Dict[str, Any],
        *,
        is_device_synthesized: bool = False,
        allow_device_fallback: Optional[bool] = None,
        allow_top_container: Optional[bool] = None,
    ) -> Dict[str, Any]:
        cloud = obj.get("cloud") if isinstance(obj.get("cloud"), dict) else {}
        cloud_acct_obj = cloud.get("account") if isinstance(cloud.get("account"), dict) else {}
        device = obj.get("device") if isinstance(obj.get("device"), dict) else {}
        top_container = obj.get("container") if isinstance(obj.get("container"), dict) else None
        res_data = resource.get("data") if isinstance(resource.get("data"), dict) else {}
        res_owner = resource.get("owner") if isinstance(resource.get("owner"), dict) else {}
        res_owner_acct = res_owner.get("account") if isinstance(res_owner.get("account"), dict) else {}

        res_uid = str(resource.get("uid") or "").strip() or None
        res_uid_alt = str(resource.get("uid_alt") or "").strip() or None
        res_name = str(resource.get("name") or "").strip() or None
        res_type = str(resource.get("type") or "").strip() or None

        cloud_ident = _resolve_resource_cloud_ident(resource, res_data)

        if allow_device_fallback is None:
            eff_allow_device = bool(device) and (
                is_device_synthesized
                or (res_data is device)
                or _resource_matches_device(resource, res_data, res_type, cloud_ident, device)
            )
        else:
            eff_allow_device = bool(device) and bool(allow_device_fallback)

        if allow_top_container is None:
            if top_container is None:
                eff_allow_top_container = False
            elif len(self._extract_target_resources(obj)) <= 1:
                eff_allow_top_container = (
                    is_device_synthesized
                    or _is_container_like_resource(res_type, cloud_ident)
                    or _is_host_like_cloud_resource(res_type, cloud_ident)
                )
            else:
                eff_allow_top_container = _resource_directly_matches_container(
                    resource, res_data, res_type, cloud_ident, top_container
                ) or _is_container_like_resource(res_type, cloud_ident)
        else:
            eff_allow_top_container = bool(allow_top_container)

        cloud_provider = (
            str(cloud.get("provider") or "").strip().lower()
            or (cloud_ident.provider if cloud_ident is not None else "")
            or None
        )
        cloud_account = (
            str(cloud_acct_obj.get("uid") or cloud.get("project_uid") or res_owner_acct.get("uid") or "").strip()
            or (cloud_ident.account_id if cloud_ident is not None else "")
            or None
        )
        cloud_region = (
            str(resource.get("region") or cloud.get("region") or cloud.get("zone") or "").strip()
            or (cloud_ident.region if cloud_ident is not None else "")
            or None
        )
        cloud_arn = cloud_ident.canonical_id if cloud_ident is not None else None
        cloud_resource_id = (
            (cloud_ident.resource_id if cloud_ident is not None else None)
            or (res_uid_alt if res_uid_alt and not extract_cloud_resource_identity(res_uid_alt) else None)
            or (res_uid if res_uid and not extract_cloud_resource_identity(res_uid) else None)
        )

        # Collect IP address candidates cleanly
        ip_address: Optional[str] = None
        ip_candidates: List[Any] = [
            resource.get("ip"),
            res_data.get("private_ip"),
            res_data.get("public_ip"),
            res_data.get("ip"),
            res_data.get("ip_address"),
        ]
        iface_sources: List[Any] = [res_data.get("network_interfaces")]
        if eff_allow_device:
            ip_candidates.append(device.get("ip"))
            iface_sources.append(device.get("network_interfaces"))
        for iface_src in iface_sources:
            if isinstance(iface_src, list):
                for iface in iface_src:
                    if isinstance(iface, dict):
                        ip_candidates.append(iface.get("ip"))
                        ip_candidates.append(iface.get("private_ip"))
                        ip_candidates.append(iface.get("public_ip"))
        for ip_cand in ip_candidates:
            if isinstance(ip_cand, str) and ip_cand.strip():
                nip = normalize_ip_value(ip_cand.strip())
                if nip:
                    ip_address = nip
                    break

        # Collect container / image reference if present
        image_or_repo = _extract_image_from_resource(
            resource,
            top_container,
            cloud_ident,
            allow_top_container=eff_allow_top_container,
        )

        # Collect hostname candidates cleanly (never mistaking ARNs/Azure paths/URLs for hostnames)
        hostname: Optional[str] = None
        host_candidates: List[Any] = [
            resource.get("hostname"),
            res_data.get("hostname"),
            res_data.get("fqdn"),
            res_data.get("dns_name"),
            res_data.get("public_dns_name"),
            res_data.get("private_dns_name"),
        ]
        if eff_allow_device:
            host_candidates.append(device.get("hostname"))
        if (
            res_name
            and _is_host_like_cloud_resource(res_type, cloud_ident)
            and not extract_cloud_resource_identity(res_name)
            and "://" not in res_name
            and "/" not in res_name
        ):
            host_candidates.append(res_name)
        if cloud_ident is not None and cloud_ident.resource_id:
            if (cloud_ident.provider == "gcp" and cloud_ident.resource_type == "instances") or (
                cloud_ident.provider == "azure" and cloud_ident.resource_type == "virtualmachines"
            ):
                host_candidates.append(cloud_ident.resource_id)

        for h_cand in host_candidates:
            if not isinstance(h_cand, str):
                continue
            hs = h_cand.strip()
            if not hs or "://" in hs or "/" in hs or any(c.isspace() for c in hs):
                continue
            if is_ip_address(hs):
                if ip_address is None:
                    ip_address = normalize_ip_value(hs)
                continue
            if extract_cloud_resource_identity(hs) is not None:
                continue
            nh = normalize_hostname_value(hs)
            if nh:
                hostname = nh
                break

        target_uri: Optional[str] = None
        for uri_cand in (res_data.get("url"), res_data.get("uri"), resource.get("url")):
            if isinstance(uri_cand, str) and "://" in uri_cand:
                nuri = normalize_target_uri(uri_cand)
                if nuri:
                    target_uri = nuri
                    break

        os_str = _format_os_value(res_data.get("os"))
        if os_str is None and eff_allow_device:
            os_str = _format_os_value(device.get("os"))

        res_tags_kv, res_tags_list = _extract_resource_tags(resource)

        cloud_aliases: List[str] = []
        alias_cands: List[Any] = [
            cloud_arn,
            cloud_ident.relative_path if cloud_ident is not None else None,
            cloud_resource_id,
            res_uid,
            res_uid_alt,
            res_data.get("instance_id"),
            res_data.get("vm_id"),
            res_data.get("gcp_id"),
        ]
        if eff_allow_device:
            alias_cands.append(device.get("instance_uid"))
        for alias_cand in alias_cands:
            if isinstance(alias_cand, str) and alias_cand.strip():
                ac = alias_cand.strip()
                if ac not in cloud_aliases:
                    cloud_aliases.append(ac)

        return {
            "ip_address": ip_address,
            "hostname": hostname,
            "target_uri": target_uri,
            "image_or_repo": image_or_repo,
            "os": os_str,
            "cloud_provider": cloud_provider,
            "cloud_account": cloud_account,
            "cloud_region": cloud_region,
            "cloud_arn": cloud_arn,
            "cloud_resource_id": cloud_resource_id,
            "cloud_resource_type": res_type,
            "cloud_aliases": cloud_aliases,
            "resource_uid": res_uid,
            "resource_name": res_name,
            "resource_tags_kv": res_tags_kv,
            "resource_tags_list": res_tags_list,
        }

    def _extract_records(
        self,
        obj: Dict[str, Any],
        class_uid: int,
        event_idx: int,
    ) -> List[NormalizedFindingRecord]:
        finding_info = obj.get("finding_info") if isinstance(obj.get("finding_info"), dict) else {}
        metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        product = metadata.get("product") if isinstance(metadata.get("product"), dict) else {}
        analytic = finding_info.get("analytic") if isinstance(finding_info.get("analytic"), dict) else {}
        top_remediation = obj.get("remediation") if isinstance(obj.get("remediation"), dict) else {}

        meta_version = str(metadata.get("version") or "").strip() or None
        product_name = str(product.get("name") or product.get("vendor_name") or "").strip() or None
        product_slug = _slugify(product_name, default="ocsf")

        finding_uid = str(finding_info.get("uid") or obj.get("uid") or f"event_{event_idx}").strip()
        title = str(finding_info.get("title") or obj.get("message") or "").strip()
        description = str(finding_info.get("desc") or obj.get("message") or "").strip()
        finding_types = _coerce_str_list(finding_info.get("types"))

        status_id = _strict_int(obj.get("status_id"))
        ocsf_status = (
            _OCSF_STATUS_ID_MAP.get(status_id)
            if status_id is not None and status_id in _OCSF_STATUS_ID_MAP
            else (str(obj.get("status") or "").strip().lower().replace(" ", "_") or "unknown")
        )
        status_detail = str(obj.get("status_detail") or "").strip() or None

        references: List[str] = []
        if finding_info.get("src_url"):
            references.append(str(finding_info["src_url"]).strip())
        references.extend(_coerce_str_list(top_remediation.get("references")))

        solution_parts: List[str] = []
        if top_remediation.get("desc"):
            solution_parts.append(str(top_remediation["desc"]).strip())
        top_kbs = _coerce_str_list(top_remediation.get("kb_articles") or top_remediation.get("kb_article_list"))
        if top_kbs:
            solution_parts.append("KB: " + ", ".join(top_kbs))

        cves: List[str] = []
        cwes: List[str] = []
        ghsa_ids: List[str] = []
        cvss_entries: List[Dict[str, Any]] = []
        package_purls: List[str] = []
        package_notes: List[str] = []
        location_uri: Optional[str] = None
        line_number: Optional[int] = None
        exploit_evidence: Optional[bool] = None
        compliance_summary_parts: List[str] = []
        compliance_control: Optional[str] = None
        compliance_tags: List[str] = []

        if class_uid == 2002:
            raw_vulns = obj.get("vulnerabilities")
            vulns: List[Dict[str, Any]] = []
            if isinstance(raw_vulns, list):
                vulns = [v for v in raw_vulns if isinstance(v, dict)]
            elif isinstance(obj.get("vulnerability"), dict):
                vulns = [obj["vulnerability"]]

            cve_texts: List[str] = []
            cwe_texts: List[str] = []
            ghsa_texts: List[str] = [description]

            for v in vulns:
                if not title and v.get("title"):
                    title = str(v["title"]).strip()
                if not description and v.get("desc"):
                    description = str(v["desc"]).strip()

                cve_obj = v.get("cve") if isinstance(v.get("cve"), dict) else {}
                for c_cand in (cve_obj.get("uid"), cve_obj.get("id"), v.get("uid")):
                    if c_cand:
                        cve_texts.append(str(c_cand))

                for cwe_src in (v.get("cwe"), v.get("cwes"), cve_obj.get("cwe"), cve_obj.get("cwes")):
                    _collect_ocsf_cwe_texts(cwe_src, cwe_texts)

                for cvss_src in (cve_obj.get("cvss"), v.get("cvss")):
                    if isinstance(cvss_src, list):
                        cvss_entries.extend(c for c in cvss_src if isinstance(c, dict))
                    elif isinstance(cvss_src, dict):
                        cvss_entries.append(cvss_src)

                for ref_src in (v.get("references"), cve_obj.get("references")):
                    references.extend(_coerce_str_list(ref_src))

                advisory = v.get("advisory") if isinstance(v.get("advisory"), dict) else {}
                if advisory.get("uid"):
                    ghsa_texts.append(str(advisory["uid"]))
                if advisory.get("src_url"):
                    references.append(str(advisory["src_url"]).strip())
                ghsa_texts.append(str(v.get("desc") or ""))

                v_rem = v.get("remediation") if isinstance(v.get("remediation"), dict) else {}
                if v_rem.get("desc"):
                    solution_parts.append(str(v_rem["desc"]).strip())
                references.extend(_coerce_str_list(v_rem.get("references")))
                v_kbs = _coerce_str_list(v_rem.get("kb_articles") or v.get("kb_article_list"))
                if v_kbs:
                    solution_parts.append("KB: " + ", ".join(v_kbs))

                raw_exp = v.get("is_exploit_available")
                if isinstance(raw_exp, bool):
                    if raw_exp:
                        exploit_evidence = True
                    elif exploit_evidence is None:
                        exploit_evidence = False

                pkgs = v.get("affected_packages")
                if isinstance(pkgs, list):
                    for pkg in pkgs:
                        if not isinstance(pkg, dict):
                            continue
                        raw_purl = str(pkg.get("purl") or "").strip()
                        if raw_purl and PURL_RE.search(raw_purl):
                            package_purls.append(raw_purl)
                        p_name = str(pkg.get("name") or "").strip()
                        p_ver = str(pkg.get("version") or "").strip()
                        p_fix = str(pkg.get("fixed_in_version") or "").strip()
                        if p_name:
                            note = f"{p_name}@{p_ver}" if p_ver else p_name
                            if p_fix:
                                note += f" (fixed: {p_fix})"
                            package_notes.append(note)

                aff_code = v.get("affected_code")
                if isinstance(aff_code, list) and location_uri is None:
                    for code_item in aff_code:
                        if not isinstance(code_item, dict):
                            continue
                        file_obj = code_item.get("file") if isinstance(code_item.get("file"), dict) else {}
                        fpath = str(file_obj.get("path") or file_obj.get("name") or "").strip()
                        if fpath:
                            location_uri = fpath
                            sl = _strict_int(code_item.get("start_line"))
                            if sl is not None and sl > 0:
                                line_number = sl
                            break

            cves = extract_cves_from_text(*cve_texts)
            if not cves:
                cves = extract_cves_from_text(finding_uid, title)
            cwes = extract_cwes_from_text(*cwe_texts, " ".join(finding_types), description)
            ghsa_ids = extract_ghsas_from_text(*ghsa_texts, " ".join(references))

        else:
            # class_uid == 2003 (Compliance / CSPM Finding) -> strictly Track B (exposure_weakness)
            comp = obj.get("compliance") if isinstance(obj.get("compliance"), dict) else {}
            controls = _coerce_str_list(comp.get("controls"))
            if comp.get("control"):
                ctrl_s = str(comp["control"]).strip()
                if ctrl_s and ctrl_s not in controls:
                    controls.insert(0, ctrl_s)
            compliance_control = controls[0] if controls else None
            standards = _coerce_str_list(comp.get("standards"))
            requirements = _coerce_str_list(comp.get("requirements"))
            comp_status_id = _strict_int(comp.get("status_id"))
            comp_status = (
                str(comp.get("status") or "").strip()
                or (_OCSF_COMPLIANCE_STATUS_ID_MAP.get(comp_status_id) if comp_status_id is not None else "")
                or None
            )
            if compliance_control:
                compliance_summary_parts.append(f"control: {', '.join(controls[:5])}")
                compliance_tags.append(f"control:{_slugify(compliance_control, default='ctrl')}")
            if standards:
                compliance_summary_parts.append(f"standards: {', '.join(standards[:5])}")
                for std in standards[:5]:
                    compliance_tags.append(f"standard:{_slugify(std, default='std')}")
            if comp_status:
                compliance_summary_parts.append(f"compliance_status: {comp_status}")
            if requirements:
                compliance_summary_parts.append(f"requirements: {', '.join(requirements[:3])}")
            cwes = extract_cwes_from_text(" ".join(finding_types), description)

        cvss_score, cvss_vector = _select_best_cvss(cvss_entries)

        sev_id = _strict_int(obj.get("severity_id"))
        if sev_id is not None and sev_id in _OCSF_SEVERITY_ID_MAP:
            severity = _OCSF_SEVERITY_ID_MAP[sev_id]
        else:
            raw_sev = str(obj.get("severity") or "").strip()
            if raw_sev.lower() == "fatal":
                severity = "Critical"
            else:
                severity = normalize_severity(raw_sev or None, cvss_score)

        if not title:
            if cves:
                title = f"OCSF Vulnerability {cves[0]}"
            elif compliance_control:
                title = f"OCSF Compliance Control {compliance_control}"
            else:
                title = f"OCSF Finding {finding_uid}"

        solution = "\n".join(dict.fromkeys(p for p in solution_parts if p))
        references = list(dict.fromkeys(r for r in references if r))
        primary_purl = package_purls[0] if package_purls else None

        missing_fields: List[str] = []
        if not finding_info.get("title"):
            missing_fields.append("finding_info.title")
        if not description:
            missing_fields.append("finding_info.desc")

        target_resources, is_device_synthesized = self._extract_target_resources_with_flags(obj)
        device = obj.get("device") if isinstance(obj.get("device"), dict) else {}
        top_container = obj.get("container") if isinstance(obj.get("container"), dict) else None

        res_meta: List[Tuple[Dict[str, Any], Optional[str], Optional[CloudResourceIdentity]]] = []
        for resource in target_resources:
            res_data = resource.get("data") if isinstance(resource.get("data"), dict) else {}
            res_type = str(resource.get("type") or "").strip() or None
            cloud_ident = _resolve_resource_cloud_ident(resource, res_data)
            res_meta.append((res_data, res_type, cloud_ident))

        allow_device_flags: List[bool]
        if not device:
            allow_device_flags = [False] * len(target_resources)
        elif is_device_synthesized:
            allow_device_flags = [True] * len(target_resources)
        else:
            dev_id_flags = [
                _resource_matches_device_by_id(resource, res_data, res_type, cloud_ident, device)
                for resource, (res_data, res_type, cloud_ident) in zip(target_resources, res_meta)
            ]
            if any(dev_id_flags):
                allow_device_flags = dev_id_flags
            else:
                allow_device_flags = [
                    _resource_matches_device_by_network(resource, res_data, res_type, cloud_ident, device)
                    for resource, (res_data, res_type, cloud_ident) in zip(target_resources, res_meta)
                ]

        allow_top_container_flags: List[bool]
        if top_container is None:
            allow_top_container_flags = [False] * len(target_resources)
        elif len(target_resources) <= 1:
            allow_top_container_flags = [
                is_device_synthesized
                or _is_container_like_resource(res_type, cloud_ident)
                or _is_host_like_cloud_resource(res_type, cloud_ident)
                for _res_data, res_type, cloud_ident in res_meta
            ]
        else:
            direct_flags = [
                _resource_directly_matches_container(
                    resource, res_data, res_type, cloud_ident, top_container
                )
                for resource, (res_data, res_type, cloud_ident) in zip(target_resources, res_meta)
            ]
            if any(direct_flags):
                allow_top_container_flags = direct_flags
            else:
                allow_top_container_flags = [
                    _is_container_like_resource(res_type, cloud_ident)
                    for _res_data, res_type, cloud_ident in res_meta
                ]

        records: List[NormalizedFindingRecord] = []

        for res_idx, resource in enumerate(target_resources):
            asset_fields = self._extract_asset_fields(
                obj,
                resource,
                is_device_synthesized=is_device_synthesized,
                allow_device_fallback=allow_device_flags[res_idx],
                allow_top_container=allow_top_container_flags[res_idx],
            )

            res_type_low = str(asset_fields["cloud_resource_type"] or "").lower()
            is_container_pkg_scan = (
                class_uid == 2002
                and primary_purl is not None
                and (
                    asset_fields["image_or_repo"] is not None
                    or any(tok in res_type_low for tok in _CONTAINER_RESOURCE_MARKERS)
                )
            )
            detection_mode = "sca_container" if is_container_pkg_scan else "cloud_cspm"

            if class_uid == 2003:
                sig_suffix = compliance_control or finding_uid
                scanner_sig = f"ocsf:{product_slug}:compliance:{sig_suffix}"
            else:
                sig_suffix = finding_uid if finding_uid else (cves[0] if cves else f"event_{event_idx}_{res_idx}")
                scanner_sig = f"ocsf:{product_slug}:{sig_suffix}"

            ev_parts: List[str] = [f"ocsf_class: {class_uid}"]
            if meta_version:
                ev_parts.append(f"ocsf_version: {meta_version}")
            if product_name:
                ev_parts.append(f"product: {product_name}")
            if ocsf_status and ocsf_status != "unknown":
                ev_parts.append(f"ocsf_status: {ocsf_status}")
            if status_detail:
                ev_parts.append(f"status_detail: {status_detail}")
            if asset_fields["cloud_provider"]:
                ev_parts.append(f"cloud_provider: {asset_fields['cloud_provider']}")
            if asset_fields["cloud_account"]:
                ev_parts.append(f"cloud_account: {asset_fields['cloud_account']}")
            if asset_fields["cloud_region"]:
                ev_parts.append(f"cloud_region: {asset_fields['cloud_region']}")
            if asset_fields["cloud_arn"]:
                ev_parts.append(f"resource_arn: {asset_fields['cloud_arn']}")
            elif asset_fields["resource_uid"]:
                ev_parts.append(f"resource_uid: {asset_fields['resource_uid']}")
            if analytic.get("name"):
                ev_parts.append(f"analytic: {analytic['name']}")
            if package_notes:
                ev_parts.append(f"packages: {', '.join(package_notes[:10])}")
            ev_parts.extend(compliance_summary_parts)

            plugin_output = "\n".join(ev_parts)
            raw_excerpt = safe_excerpt(" | ".join(ev_parts) or description, limit=500)

            tags: List[str] = [f"ocsf:{class_uid}"]
            if asset_fields["cloud_provider"]:
                tags.append(f"cloud:{asset_fields['cloud_provider']}")
            if ocsf_status and ocsf_status != "unknown":
                tags.append(f"ocsf_status:{ocsf_status}")
            tags.extend(finding_types)
            tags.extend(compliance_tags)
            tags.extend(asset_fields["resource_tags_list"][:20])
            tags = list(dict.fromkeys(t for t in tags if t))

            rec_missing = list(missing_fields)
            if not any(
                (
                    asset_fields["ip_address"],
                    asset_fields["hostname"],
                    asset_fields["image_or_repo"],
                    asset_fields["cloud_arn"],
                    asset_fields["target_uri"],
                )
            ):
                rec_missing.append("resources")

            fidelity_tier = "high" if not rec_missing else "medium"
            ingestion_conf = 0.95 if not rec_missing else (0.85 if len(rec_missing) == 1 else 0.75)

            eff_location_uri = location_uri or asset_fields["cloud_arn"] or asset_fields["resource_uid"]

            rec: NormalizedFindingRecord = {
                "ip_address": asset_fields["ip_address"],
                "hostname": asset_fields["hostname"],
                "target_uri": asset_fields["target_uri"],
                "image_or_repo": asset_fields["image_or_repo"],
                "os": asset_fields["os"],
                "asset_metadata": {
                    "credentialed": False,
                    "open_ports": [],
                    "cloud_provider": asset_fields["cloud_provider"],
                    "cloud_account": asset_fields["cloud_account"],
                    "cloud_region": asset_fields["cloud_region"],
                    "cloud_arn": asset_fields["cloud_arn"],
                    "cloud_resource_id": asset_fields["cloud_resource_id"],
                    "cloud_resource_type": asset_fields["cloud_resource_type"],
                    "cloud_aliases": asset_fields["cloud_aliases"],
                    "ocsf_class_uid": class_uid,
                    "ocsf_status": ocsf_status,
                    "ocsf_metadata_version": meta_version,
                    "resource_tags": asset_fields["resource_tags_kv"],
                },
                "source_format": "ocsf",
                "scanner_sig": scanner_sig,
                "title": title,
                "description": description,
                "solution": solution,
                "plugin_output": plugin_output,
                "severity": severity,
                "cves": list(cves),
                "cwes": list(cwes),
                "ghsa_ids": list(ghsa_ids),
                "affected_port": None,
                "protocol": None,
                "service_name": None,
                "location_uri": eff_location_uri,
                "line_number": line_number,
                "package_purl": primary_purl,
                "scanner_cvss_score": cvss_score,
                "scanner_cvss_vector": cvss_vector,
                "detection_mode": detection_mode,
                "fidelity_tier": fidelity_tier,
                "ingestion_confidence": ingestion_conf,
                "missing_fields": rec_missing,
                "degraded_input": False,
                "references": list(references),
                "tags": tags,
                "exploit_evidence": exploit_evidence,
                "raw_evidence_excerpt": raw_excerpt,
            }
            records.append(rec)

        return records
