# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Untrusted scanner text sanitization and prompt-injection boundary framing."""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
import unicodedata


UNTRUSTED_CONTENT_TRUST_TAG = "untrusted_scanner_fields_sanitized"
DEFAULT_MAX_RECURSION_DEPTH = 64

DEFAULT_UNTRUSTED_FIELD_NAMES: FrozenSet[str] = frozenset(
    {
        "title",
        "description",
        "solution",
        "plugin_output",
        "evidence_excerpt",
        "raw_location",
        "rationale_summary",
        "summary",
        "rationale",
        "message",
        "notes",
        "evidence",
        "raw_title",
        "remediation_summary",
        "vex_rationale",
        "impact_statement",
        "action_statement",
    }
)

_TRUNCATION_SUFFIX = " ... [truncated]"

_AUDIT_COUNTER_KEYS: Tuple[str, ...] = (
    "stripped_ansi_sequences",
    "stripped_bidi_or_format_chars",
    "stripped_control_chars",
    "escaped_fences",
    "truncated_fields",
    "flagged_injection_markers",
)

# Explicit Unicode Bidirectional override/isolate/mark code points (also Cf)
_BIDI_OVERRIDE_CHARS: FrozenSet[str] = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

# Strictly linear O(N) 7-bit and 8-bit ANSI/VT100 CSI, OSC, DCS/SOS/PM/APC, and ESC matcher.
# Each quantified body excludes its own opener byte and all parameter/intermediate/final classes
# are pairwise disjoint to guarantee zero polynomial backtracking (ReDoS-free).
_ANSI_VT100_RE = re.compile(
    r"\x1b\][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|\x9d[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[PX^_][^\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|[\x90\x98\x9e\x9f][^\x1b\x9c\x90\x98\x9e\x9f]*(?:\x1b\\|\x9c)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[@-~]"
    r"|\x1b[@-Z\\-_]"
)

_BACKTICK_FENCE_RE = re.compile(r"`{3,}")
_TILDE_FENCE_RE = re.compile(r"~{3,}")

# Strictly linear case-insensitive prompt-injection marker detector (audit-only; non-destructive).
_INJECTION_MARKER_RE = re.compile(
    r"(?:"
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)(?:\s+instructions?)?\b"
    r"|\bdisregard\s+(?:all\s+)?(?:prior|previous|above)(?:\s+instructions?)?\b"
    r"|\b(?:system|assistant)\s*:"
    r"|<\|(?:im_start|im_end|system|endoftext)\|>"
    r"|</untrusted"
    r"|\byou\s+are\s+now\b"
    r"|\bcall\s+tool\b"
    r"|\bexecute\s+shell\b"
    r")",
    re.IGNORECASE,
)


def _zero_audit_counts() -> Dict[str, int]:
    return {k: 0 for k in _AUDIT_COUNTER_KEYS}


def _merge_audit_counts(target: Dict[str, int], delta: Dict[str, int]) -> None:
    for key in _AUDIT_COUNTER_KEYS:
        target[key] = target.get(key, 0) + int(delta.get(key, 0))


def _escape_backticks(match: re.Match[str]) -> str:
    return "\\`" * len(match.group(0))


def _escape_tildes(match: re.Match[str]) -> str:
    return "\\~" * len(match.group(0))


def sanitize_untrusted_text(
    value: Optional[str],
    *,
    max_chars: int = 8192,
    escape_markdown_fences: bool = False,
) -> Tuple[str, Dict[str, int]]:
    """
    Sanitize untrusted scanner-originated text for safe display, Markdown rendering,
    and AI/MCP boundary framing without dropping legitimate vulnerability prose.

    Returns ``(sanitized_text, audit_counts)``.
    """
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError(f"max_chars must be a positive integer, got {max_chars!r}.")

    counts = _zero_audit_counts()
    if value is None:
        return "", counts

    text = value if isinstance(value, str) else str(value)
    if not text:
        return "", counts

    # 1. Strip 7-bit & 8-bit ANSI/VT100 escape sequences
    text, ansi_count = _ANSI_VT100_RE.subn("", text)
    counts["stripped_ansi_sequences"] = ansi_count

    # 2. Normalize CRLF and CR line endings to LF before C0 filtering
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")

    # 3. Strip C0/C1 control characters (preserving \n and \t), BiDi overrides, and Unicode Cf chars
    out_chars: List[str] = []
    bidi_count = 0
    ctrl_count = 0
    for ch in text:
        code = ord(ch)
        if code < 0x20:
            if ch == "\n" or ch == "\t":
                out_chars.append(ch)
            else:
                ctrl_count += 1
        elif code == 0x7F or 0x80 <= code <= 0x9F:
            ctrl_count += 1
        elif ch in _BIDI_OVERRIDE_CHARS or unicodedata.category(ch) == "Cf":
            bidi_count += 1
        else:
            out_chars.append(ch)

    text = "".join(out_chars)
    counts["stripped_bidi_or_format_chars"] = bidi_count
    counts["stripped_control_chars"] = ctrl_count

    # 4. Flag prompt-injection markers non-destructively (after de-obfuscating ANSI/BiDi/control chars)
    counts["flagged_injection_markers"] = len(_INJECTION_MARKER_RE.findall(text))

    # 5. Neutralize Markdown code-fence breakouts without inserting Cf characters
    if escape_markdown_fences:
        text, bt_count = _BACKTICK_FENCE_RE.subn(_escape_backticks, text)
        text, tilde_count = _TILDE_FENCE_RE.subn(_escape_tildes, text)
        counts["escaped_fences"] = bt_count + tilde_count

    # 6. Enforce bounded character budget
    if len(text) > max_chars:
        keep = max(0, max_chars - len(_TRUNCATION_SUFFIX))
        text = text[:keep] + _TRUNCATION_SUFFIX
        counts["truncated_fields"] = 1

    return text, counts


def _sanitize_recursive(
    obj: Any,
    *,
    field_names: FrozenSet[str],
    max_chars: int,
    escape_markdown_fences: bool,
    totals: Dict[str, int],
    in_untrusted_field: bool = False,
    depth: int = 0,
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
) -> Any:
    if depth > max_depth:
        raise ValueError("Structured payload exceeds maximum nesting depth.")

    if isinstance(obj, dict):
        if depth >= max_depth:
            raise ValueError("Structured payload exceeds maximum nesting depth.")
        cloned: Dict[Any, Any] = {}
        for k, v in obj.items():
            key_untrusted = isinstance(k, str) and k in field_names
            effective_untrusted = in_untrusted_field or key_untrusted
            if in_untrusted_field and isinstance(k, str):
                out_key, key_delta = sanitize_untrusted_text(
                    k,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, key_delta)
            else:
                out_key = k

            if effective_untrusted and isinstance(v, str):
                clean_str, delta = sanitize_untrusted_text(
                    v,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, delta)
                cloned[out_key] = clean_str
            else:
                cloned[out_key] = _sanitize_recursive(
                    v,
                    field_names=field_names,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                    totals=totals,
                    in_untrusted_field=effective_untrusted,
                    depth=depth + 1,
                    max_depth=max_depth,
                )
        return cloned

    if isinstance(obj, list):
        if depth >= max_depth:
            raise ValueError("Structured payload exceeds maximum nesting depth.")
        out_list: List[Any] = []
        for item in obj:
            if in_untrusted_field and isinstance(item, str):
                clean_str, delta = sanitize_untrusted_text(
                    item,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, delta)
                out_list.append(clean_str)
            else:
                out_list.append(
                    _sanitize_recursive(
                        item,
                        field_names=field_names,
                        max_chars=max_chars,
                        escape_markdown_fences=escape_markdown_fences,
                        totals=totals,
                        in_untrusted_field=in_untrusted_field,
                        depth=depth + 1,
                        max_depth=max_depth,
                    )
                )
        return out_list

    if isinstance(obj, tuple):
        if depth >= max_depth:
            raise ValueError("Structured payload exceeds maximum nesting depth.")
        out_items: List[Any] = []
        for item in obj:
            if in_untrusted_field and isinstance(item, str):
                clean_str, delta = sanitize_untrusted_text(
                    item,
                    max_chars=max_chars,
                    escape_markdown_fences=escape_markdown_fences,
                )
                _merge_audit_counts(totals, delta)
                out_items.append(clean_str)
            else:
                out_items.append(
                    _sanitize_recursive(
                        item,
                        field_names=field_names,
                        max_chars=max_chars,
                        escape_markdown_fences=escape_markdown_fences,
                        totals=totals,
                        in_untrusted_field=in_untrusted_field,
                        depth=depth + 1,
                        max_depth=max_depth,
                    )
                )
        return tuple(out_items)

    if in_untrusted_field and isinstance(obj, str):
        clean_str, delta = sanitize_untrusted_text(
            obj,
            max_chars=max_chars,
            escape_markdown_fences=escape_markdown_fences,
        )
        _merge_audit_counts(totals, delta)
        return clean_str

    return obj


def sanitize_structured_fields(
    obj: Any,
    *,
    field_names: FrozenSet[str] = DEFAULT_UNTRUSTED_FIELD_NAMES,
    max_chars: int = 8192,
    escape_markdown_fences: bool = False,
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
) -> Tuple[Any, Dict[str, int]]:
    """
    Recursively clone dicts/lists/tuples, sanitizing string values whose dict key is in
    ``field_names`` (and all nested keys/values inside untrusted subtrees) while leaving
    canonical identifiers untouched.

    Returns ``(cloned_sanitized_obj, aggregated_audit_counts)``.
    """
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError(f"max_chars must be a positive integer, got {max_chars!r}.")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError(f"max_depth must be a positive integer, got {max_depth!r}.")
    effective_fields = field_names if isinstance(field_names, frozenset) else frozenset(field_names)
    totals = _zero_audit_counts()
    cloned = _sanitize_recursive(
        obj,
        field_names=effective_fields,
        max_chars=max_chars,
        escape_markdown_fences=escape_markdown_fences,
        totals=totals,
        depth=0,
        max_depth=max_depth,
    )
    return cloned, totals


def frame_untrusted_payload(
    payload: Dict[str, Any],
    *,
    max_chars: int = 8192,
    max_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
) -> Dict[str, Any]:
    """
    Sanitize untrusted scanner fields in ``payload`` and attach explicit trust metadata
    (``_content_trust`` and ``_sanitization_audit``) on a cloned dict.
    """
    if not isinstance(payload, dict):
        raise TypeError(f"Expected dict payload for untrusted framing, got {type(payload).__name__}.")
    sanitized, counts = sanitize_structured_fields(payload, max_chars=max_chars, max_depth=max_depth)
    sanitized["_content_trust"] = UNTRUSTED_CONTENT_TRUST_TAG
    sanitized["_sanitization_audit"] = counts
    return sanitized


__all__ = [
    "DEFAULT_MAX_RECURSION_DEPTH",
    "DEFAULT_UNTRUSTED_FIELD_NAMES",
    "UNTRUSTED_CONTENT_TRUST_TAG",
    "frame_untrusted_payload",
    "sanitize_structured_fields",
    "sanitize_untrusted_text",
]
