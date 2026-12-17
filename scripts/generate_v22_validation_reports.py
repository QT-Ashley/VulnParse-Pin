# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley
"""Generate and verify the sanitized VulnParse-Pin v2.2.0 accuracy, scale, and operational report pack.

Runs exclusively on the Python 3.11+ standard library by default (importing
``benchmarks.bench_per_source`` lazily only when ``--run-per-source`` is explicitly
requested). Produces six strictly sanitized, deterministic artifacts under
``examples/v22-accuracy-and-scale-reports/`` (mode ``0o644``) and enforces
fail-closed sanitization, Markdown fence balance, relative link resolution,
and exact scorecard parity checks.
"""

from __future__ import annotations

import argparse
import ast
import errno
import html
from html.parser import HTMLParser
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import urllib.parse
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

fcntl: Any
try:
    import fcntl as _fcntl_mod

    fcntl = _fcntl_mod
except ImportError:
    fcntl = None

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCORECARD_PATH = REPO_ROOT / "benchmarks" / "accuracy" / "accuracy_scorecard.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "examples" / "v22-accuracy-and-scale-reports"
DEFAULT_SHOWCASE_SUMMARY_PATH = (
    REPO_ROOT / "examples" / "validation-reports" / "sanitized_metrics_summary.json"
)

REPORT_FILENAMES: Tuple[str, ...] = (
    "README.md",
    "accuracy_validation_report.md",
    "per_source_benchmark_report.md",
    "operational_closed_loop_simulation_report.md",
    "lifecycle_scaling_benchmark_report.md",
    "sanitized_v22_benchmark_summary.json",
)

MARKDOWN_REPORT_FILENAMES: Tuple[str, ...] = (
    "README.md",
    "accuracy_validation_report.md",
    "per_source_benchmark_report.md",
    "operational_closed_loop_simulation_report.md",
    "lifecycle_scaling_benchmark_report.md",
)

# ---------------------------------------------------------------------------
# Authoritative Empirical Records (Layer 3 & Layer 4)
# ---------------------------------------------------------------------------

_LIFECYCLE_SCALING_ENVIRONMENT: Dict[str, Any] = {
    "platform_system": "Linux",
    "kernel_family": "Linux 6.12",
    "machine_arch": "x86_64",
    "python_version": "3.12.16",
    "cpu_count": 12,
    "ram_gib_class": 32,
    "profile": "bod-26-04",
    "source_doc": "documentation/docs/Accuracy and Validation Benchmarks.md",
}

_LIFECYCLE_SCALING_POINTS: Tuple[Dict[str, Any], ...] = (
    {
        "raw_findings": 250000,
        "unique_findings": 201435,
        "total_assets": 1007,
        "shadow_assets": 149,
        "wave1_sec": 68.644,
        "checkpoint_sec": 0.0007,
        "wal_bytes_before": 0,
        "wal_bytes_after": 0,
        "handoff_sec": 6.391,
        "handoff_closed_findings": 5209,
        "ro_query_ms": 1556.67,
        "render_sec": 5.269,
        "diff_verify_sec": 14.506,
        "diff_verify_status": "VERIFIED_CLOSED",
        "peak_rss_mib": 4999.19,
        "db_size_mib": 275.01,
    },
    {
        "raw_findings": 500000,
        "unique_findings": 342395,
        "total_assets": 1207,
        "shadow_assets": 178,
        "wave1_sec": 116.08,
        "checkpoint_sec": 0.0011,
        "wal_bytes_before": 0,
        "wal_bytes_after": 0,
        "handoff_sec": 10.127,
        "handoff_closed_findings": 8333,
        "ro_query_ms": 1941.41,
        "render_sec": 6.63,
        "diff_verify_sec": 23.505,
        "diff_verify_status": "VERIFIED_CLOSED",
        "peak_rss_mib": 7733.68,
        "db_size_mib": 472.26,
    },
    {
        "raw_findings": 1000000,
        "unique_findings": 560706,
        "total_assets": 1207,
        "shadow_assets": 178,
        "wave1_sec": 297.258,
        "checkpoint_sec": 0.0007,
        "wal_bytes_before": 0,
        "wal_bytes_after": 0,
        "handoff_sec": 16.331,
        "handoff_closed_findings": 8334,
        "ro_query_ms": 2304.77,
        "render_sec": 8.104,
        "diff_verify_sec": 38.076,
        "diff_verify_status": "VERIFIED_CLOSED",
        "peak_rss_mib": 12280.7,
        "db_size_mib": 723.26,
    },
)

_OPERATIONAL_FLEET_EXERCISE: Dict[str, Any] = {
    "total_services": 15,
    "segmented_subnets": 3,
    "subnets": [
        {
            "tier": "Edge DMZ",
            "cidr": "198.51.100.0/24",
            "ip_range": "198.51.100.10-198.51.100.14",
            "exposure": "internet_facing",
            "service_count": 5,
            "services": [
                {
                    "hostname": "edge-01.example.invalid",
                    "ip": "198.51.100.10",
                    "inventory_status": "matched",
                    "role": "KEV-planted Log4j service (CVE-2021-44228, log4j-core 2.14.1)",
                    "wave1_kev_count": 1,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": True,
                },
                {
                    "hostname": "edge-02.example.invalid",
                    "ip": "198.51.100.11",
                    "inventory_status": "matched",
                    "role": "KEV-planted Log4j service (CVE-2021-44228, log4j-core 2.14.1)",
                    "wave1_kev_count": 1,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": True,
                },
                {
                    "hostname": "edge-03.example.invalid",
                    "ip": "198.51.100.12",
                    "inventory_status": "matched",
                    "role": "Non-KEV npm service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "edge-04.example.invalid",
                    "ip": "198.51.100.13",
                    "inventory_status": "matched",
                    "role": "Non-KEV npm service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "edge-05.example.invalid",
                    "ip": "198.51.100.14",
                    "inventory_status": "matched",
                    "role": "Clean decoy (0 CVEs in Wave 1 and Wave 2)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
            ],
        },
        {
            "tier": "Internal App Tier",
            "cidr": "203.0.113.0/24",
            "ip_range": "203.0.113.10-203.0.113.14",
            "exposure": "internal",
            "service_count": 5,
            "services": [
                {
                    "hostname": "internal-01.example.invalid",
                    "ip": "203.0.113.10",
                    "inventory_status": "matched",
                    "role": "Non-KEV Python service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "internal-02.example.invalid",
                    "ip": "203.0.113.11",
                    "inventory_status": "matched",
                    "role": "Non-KEV Python service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "internal-03.example.invalid",
                    "ip": "203.0.113.12",
                    "inventory_status": "matched",
                    "role": "Non-KEV Python service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "internal-04.example.invalid",
                    "ip": "203.0.113.13",
                    "inventory_status": "matched",
                    "role": "Non-KEV Python service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "internal-05.example.invalid",
                    "ip": "203.0.113.14",
                    "inventory_status": "matched",
                    "role": "Clean decoy (0 CVEs in Wave 1 and Wave 2)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
            ],
        },
        {
            "tier": "Data & Shadow Tier",
            "cidr": "192.0.2.0/24",
            "ip_range": "192.0.2.10-192.0.2.14",
            "exposure": "internal_and_unmanaged",
            "service_count": 5,
            "services": [
                {
                    "hostname": "data-01.example.invalid",
                    "ip": "192.0.2.10",
                    "inventory_status": "matched",
                    "role": "KEV-planted Log4j data service (CVE-2021-44228, log4j-core 2.14.1)",
                    "wave1_kev_count": 1,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": True,
                },
                {
                    "hostname": "data-02.example.invalid",
                    "ip": "192.0.2.11",
                    "inventory_status": "matched",
                    "role": "Non-KEV data service (intentionally unpatched control)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "data-03.example.invalid",
                    "ip": "192.0.2.12",
                    "inventory_status": "matched",
                    "role": "Clean decoy (0 CVEs in Wave 1 and Wave 2)",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "shadow-01.unmanaged.example.invalid",
                    "ip": "192.0.2.13",
                    "inventory_status": "unmatched_shadow",
                    "role": "Unmanaged Shadow IT node flagged unmatched_shadow",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
                {
                    "hostname": "shadow-02.unmanaged.example.invalid",
                    "ip": "192.0.2.14",
                    "inventory_status": "unmatched_shadow",
                    "role": "Unmanaged Shadow IT node flagged unmatched_shadow",
                    "wave1_kev_count": 0,
                    "wave2_kev_count": 0,
                    "patched_in_wave2": False,
                },
            ],
        },
    ],
    "wave1": {
        "run_id": "fleet-wave1",
        "total_assets": 15,
        "matched_assets": 13,
        "shadow_assets": 2,
        "false_merge_rate": 0.0,
        "clean_decoys_zero_cves": 3,
        "kev_findings": 3,
        "kev_cve": "CVE-2021-44228",
    },
    "handoff_export": {
        "format": "agent-pr-bundle",
        "goal": "clear-kev",
        "handoff_hmac_env": "VPP_HANDOFF_HMAC_KEY",
        "bundle_files": ["handoff.json", "PR_BRIEF.md", "CHECKLIST.md", "SHA256SUMS"],
        "kev_cleared": 3,
        "assets_touched": 3,
    },
    "pre_patch_gate": {
        "status": "UNRESOLVED",
        "exit_code": 2,
        "fail_on": "handoff-unverified",
    },
    "patch_execution": {
        "target_file": "pom.xml",
        "remediated_dependency": "log4j-core 2.14.1",
        "patched_services": [
            "edge-01.example.invalid",
            "edge-02.example.invalid",
            "data-01.example.invalid",
        ],
        "wave2_trivy_cves_on_patched_nodes": 0,
        "unpatched_non_kev_services_remained_open": True,
    },
    "wave2_verification": {
        "base_run_id": "fleet-wave1",
        "target_run_id": "fleet-wave2",
        "status": "VERIFIED_CLOSED",
        "exit_code": 0,
        "total_assets": 15,
        "matched_assets": 13,
        "shadow_assets": 2,
        "kev_findings_before": 3,
        "kev_findings_after": 0,
        "new_p1_or_kev_regressions": 0,
        "wrong_hmac_fails_closed": True,
    },
    "negative_controls_verified": [
        {
            "control": "UNRESOLVED",
            "gate_flag": "--fail-on handoff-unverified",
            "expected_exit_code": 2,
            "behavior": "0 targeted findings closed before patching; CI blocks merge fail-closed.",
        },
        {
            "control": "PARTIALLY_CLOSED",
            "gate_flag": "--fail-on handoff-unverified",
            "expected_exit_code": 2,
            "behavior": "Some targeted findings closed, but one or more targeted findings remain active.",
        },
        {
            "control": "REGRESSED_OR_NEW_EXPOSURE",
            "gate_flag": "--fail-on handoff-unverified",
            "expected_exit_code": 2,
            "behavior": "New P1 or CISA KEV appeared on a touched asset; takes precedence even if all original findings closed.",
        },
        {
            "control": "UNVERIFIED_ASSET_MISSING",
            "gate_flag": "--fail-on handoff-unverified",
            "expected_exit_code": 2,
            "behavior": "One or more touched assets disappeared from the Wave 2 scan, preventing silent closure by dropping targets.",
        },
        {
            "control": "VEX_CONFLICT_OVERRIDE",
            "gate_flag": "--vex",
            "expected_exit_code": 0,
            "behavior": "Vendor not_affected VEX claim conflicted with live evidence or BOD 26-04 guardrails; logged as VEX_CONFLICT_OVERRIDE while keeping the finding active.",
        },
        {
            "control": "stale-assumption",
            "gate_flag": "--fail-on stale-assumption",
            "expected_exit_code": 2,
            "behavior": "Prior risk deferral invalidated automatically when KEV, EPSS, exposure, or expiration assumptions drifted between waves.",
        },
    ],
}

# ---------------------------------------------------------------------------
# Fail-Closed Sanitization & Structural Verification Gates (Exported)
# ---------------------------------------------------------------------------

_OCTET = r"0*(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

_STRIP_CTRL_WS_RE = re.compile(r"[\x00-\x20]+")
_DANGEROUS_URI_SCHEME_RE = re.compile(
    r"(?:javascript:|vbscript:|data:text/html|data:image/svg\+xml|file:/+)",
    re.IGNORECASE,
)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_IPV6_TOKEN_RE = re.compile(
    r"(?<![0-9a-fA-F:])[0-9a-fA-F:]*(?:::[0-9a-fA-F:.]*|(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:.]+)(?![0-9a-fA-F:])"
)
_IPV6_DOC_NET = ipaddress.IPv6Network("2001:db8::/32")
_IPV4_RFC5737_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

_FORBIDDEN_MARKER_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "private_ipv4_10",
        re.compile(rf"(?<!\d)(?<!\d\.)0*10\.{_OCTET}\.{_OCTET}\.{_OCTET}(?!\d)(?!\.\d)"),
    ),
    (
        "private_ipv4_172",
        re.compile(
            rf"(?<!\d)(?<!\d\.)0*172\.0*(?:1[6-9]|2\d|3[01])\.{_OCTET}\.{_OCTET}(?!\d)(?!\.\d)"
        ),
    ),
    (
        "private_ipv4_192_168",
        re.compile(rf"(?<!\d)(?<!\d\.)0*192\.0*168\.{_OCTET}\.{_OCTET}(?!\d)(?!\.\d)"),
    ),
    (
        "loopback_ipv4_127",
        re.compile(rf"(?<!\d)(?<!\d\.)0*127\.{_OCTET}\.{_OCTET}\.{_OCTET}(?!\d)(?!\.\d)"),
    ),
    (
        "link_local_ipv4_169_254",
        re.compile(rf"(?<!\d)(?<!\d\.)0*169\.0*254\.{_OCTET}\.{_OCTET}(?!\d)(?!\.\d)"),
    ),
    (
        "unspecified_ipv4_0",
        re.compile(r"(?<!\d)(?<!\d\.)0+\.0+\.0+\.0+(?!\d)(?!\.\d)"),
    ),
    ("localhost_token", re.compile(r"\blocalhost\b", re.IGNORECASE)),
    ("dockerfile_lab", re.compile(r"Dockerfile\.lab", re.IGNORECASE)),
    ("docker_compose_lab", re.compile(r"docker-compose\.lab\.yml", re.IGNORECASE)),
    ("nas_vpp_lab_script", re.compile(r"nas-vpp-lab\.sh", re.IGNORECASE)),
    ("nas_ug_lab_script", re.compile(r"nas-ug-lab\.sh", re.IGNORECASE)),
    ("lab_targets_dir", re.compile(r"\.lab_targets", re.IGNORECASE)),
    ("findings_board", re.compile(r"FINDINGS_BOARD\.md", re.IGNORECASE)),
    ("lab_runner", re.compile(r"lab-runner", re.IGNORECASE)),
    ("truenas_marker", re.compile(r"\btruenas\b", re.IGNORECASE)),
    ("ugreen_marker", re.compile(r"\bugreen\b", re.IGNORECASE)),
    ("dxp6800_marker", re.compile(r"\bdxp6800\b", re.IGNORECASE)),
    ("home_shade_path", re.compile(r"/home/shade", re.IGNORECASE)),
    ("vpp_lab_capture", re.compile(r"vpp-lab-capture", re.IGNORECASE)),
    ("scale_lab_vpp", re.compile(r"scale\.lab\.vpp", re.IGNORECASE)),
    ("scale_vpp_lab", re.compile(r"scale\.vpp\.lab", re.IGNORECASE)),
    ("lab_vpp_domain", re.compile(r"\.lab\.vpp\b", re.IGNORECASE)),
    ("vpp_lab_email", re.compile(r"@vpp\.lab\b", re.IGNORECASE)),
    ("vpp_isolated_net", re.compile(r"_vpp-isolated", re.IGNORECASE)),
    ("agent_gemini_dir", re.compile(r"\.gemini\b", re.IGNORECASE)),
    ("agent_antigravity", re.compile(r"\bantigravity\b", re.IGNORECASE)),
    ("agent_brain_dir", re.compile(r"/brain/", re.IGNORECASE)),
    (
        "host_abs_path",
        re.compile(
            r"(?<![A-Za-z0-9_./-])/(?:tmp|opt|targets-ro|home|Users|srv|var|etc|usr|root|mnt)(?=/|[^A-Za-z0-9_/-]|$)",
            re.IGNORECASE,
        ),
    ),
    ("file_uri", re.compile(r"file:/+", re.IGNORECASE)),
    ("inline_event_handler", re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)),
    ("dangerous_uri_scheme", _DANGEROUS_URI_SCHEME_RE),
)

_FORBIDDEN_HTML_TAGS = frozenset({"script", "iframe", "object", "embed", "svg"})
_OPEN_FORBIDDEN_TAG_RE = re.compile(
    r"<\s*(?:script|iframe|object|embed|svg)(?=[\s/>]|$)",
    re.IGNORECASE,
)
_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")


def _reject_non_finite_json(constant: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {constant!r}")


def _assert_finite_tree(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float rejected at {path}: {obj!r}")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            _assert_finite_tree(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            _assert_finite_tree(value, f"{path}[{idx}]")


def _iter_json_strings(obj: Any, path: str = "$") -> Iterable[Tuple[str, str]]:
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_json_strings(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str):
                yield f"{path}.<key:{key}>", key
            yield from _iter_json_strings(value, f"{path}.{key}")


def _iter_decoded_layers(text: str, prefix: str) -> List[Tuple[str, str]]:
    seen: set[str] = {text}
    layers: List[Tuple[str, str]] = [(f"{prefix}:raw", text)]

    html_unescaped = html.unescape(text)
    if html_unescaped not in seen:
        seen.add(html_unescaped)
        layers.append((f"{prefix}:html_unescaped", html_unescaped))

    url_unquoted = urllib.parse.unquote(text)
    if url_unquoted not in seen:
        seen.add(url_unquoted)
        layers.append((f"{prefix}:url_unquoted", url_unquoted))

    cur = text
    for round_idx in range(1, 10):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        if nxt not in seen:
            seen.add(nxt)
            layers.append((f"{prefix}:iterative_decode_r{round_idx}", nxt))
        cur = nxt

    return layers


class _ForbiddenHtmlTagDetector(HTMLParser):
    """Fail-closed stdlib HTMLParser rejecting raw <script> and active HTML elements."""

    def __init__(self, *, label: str, layer_name: str) -> None:
        super().__init__(convert_charrefs=False)
        self._label = label
        self._layer_name = layer_name

    def _check_tag_and_attrs(
        self,
        tag: str,
        attrs: Sequence[Tuple[str, Optional[str]]],
    ) -> None:
        tag_l = tag.lower()
        if tag_l in _FORBIDDEN_HTML_TAGS:
            raise ValueError(
                f"[{self._label}] Forbidden HTML <{tag_l}> tag blocked ({self._layer_name})"
            )
        for attr_name, _ in attrs:
            if attr_name and attr_name.lower().startswith("on"):
                raise ValueError(
                    f"[{self._label}] Forbidden HTML event handler {attr_name!r} "
                    f"blocked ({self._layer_name})"
                )

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._check_tag_and_attrs(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._check_tag_and_attrs(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in _FORBIDDEN_HTML_TAGS:
            raise ValueError(
                f"[{self._label}] Forbidden closing HTML tag for {tag_l!r} "
                f"blocked ({self._layer_name})"
            )


def _assert_no_raw_html_script_tags(text: str, *, label: str, layer_name: str) -> None:
    parser = _ForbiddenHtmlTagDetector(label=label, layer_name=layer_name)
    parser.feed(text)
    parser.close()
    # Guard against truncated/unclosed opening tags (e.g., "<script" without ">")
    # that HTMLParser buffers without emitting handle_starttag.
    trunc_match = _OPEN_FORBIDDEN_TAG_RE.search(text)
    if trunc_match:
        raise ValueError(
            f"[{label}] Unclosed or raw HTML tag blocked ({layer_name}): {trunc_match.group(0)!r}"
        )


def _assert_no_forbidden_ipv6(text: str, *, label: str, layer_name: str) -> None:
    """Parse candidate IPv6 tokens with stdlib ipaddress and reject local/private/mapped-private forms."""
    for match in _IPV6_TOKEN_RE.finditer(text):
        raw_tok = match.group(0)
        tok = raw_tok.rstrip(".")
        if "::" not in tok and tok.count(":") < 2:
            continue
        try:
            addr = ipaddress.IPv6Address(tok)
        except ValueError:
            continue
        if addr in _IPV6_DOC_NET:
            continue
        mapped = addr.ipv4_mapped
        if mapped is not None:
            if any(mapped in net for net in _IPV4_RFC5737_NETS):
                continue
            if (
                mapped.is_private
                or mapped.is_loopback
                or mapped.is_link_local
                or mapped.is_unspecified
                or not mapped.is_global
            ):
                raise ValueError(
                    f"[{label}] Sensitive marker blocked by ipv6_local ({layer_name}): {raw_tok!r}"
                )
            continue
        if (
            addr.is_loopback
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_site_local
            or addr.is_private
        ):
            raise ValueError(
                f"[{label}] Sensitive marker blocked by ipv6_local ({layer_name}): {raw_tok!r}"
            )


def assert_zero_sensitive_markers(text: str, *, label: str) -> None:
    """Reject RFC 1918/loopback/link-local IPs, private lab markers, host paths, and raw <script tags."""
    if not isinstance(text, str):
        raise TypeError(f"[{label}] Expected text string, got {type(text).__name__}")
    for layer_name, candidate in _iter_decoded_layers(text, "text"):
        for rule_name, rx in _FORBIDDEN_MARKER_PATTERNS:
            match = rx.search(candidate)
            if match:
                raise ValueError(
                    f"[{label}] Sensitive marker blocked by {rule_name} "
                    f"({layer_name}): {match.group(0)!r}"
                )
        _assert_no_forbidden_ipv6(candidate, label=label, layer_name=layer_name)
        compact_candidate = _STRIP_CTRL_WS_RE.sub("", candidate)
        uri_match = _DANGEROUS_URI_SCHEME_RE.search(compact_candidate)
        if uri_match:
            raise ValueError(
                f"[{label}] Sensitive marker blocked by dangerous_uri_scheme "
                f"({layer_name}): {uri_match.group(0)!r}"
            )
        _assert_no_raw_html_script_tags(candidate, label=label, layer_name=layer_name)


def assert_balanced_markdown_fences(text: str, *, label: str) -> None:
    """Fail closed if any Markdown fenced code block is unclosed, mismatched, or malformed."""
    if not isinstance(text, str):
        raise TypeError(f"[{label}] Expected Markdown text string, got {type(text).__name__}")
    in_fence = False
    fence_char = ""
    fence_len = 0
    open_line = 0

    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _FENCE_LINE_RE.match(line)
        if not match:
            continue
        marker = match.group(1)
        trailing = match.group(2)
        char = marker[0]
        length = len(marker)

        if not in_fence:
            if char == "`" and "`" in trailing:
                raise ValueError(
                    f"[{label}] Malformed backtick fence info string at line {lineno}: {line!r}"
                )
            in_fence = True
            fence_char = char
            fence_len = length
            open_line = lineno
        else:
            if char == fence_char and length >= fence_len and not trailing.strip():
                in_fence = False
                fence_char = ""
                fence_len = 0
                open_line = 0

    if in_fence:
        raise ValueError(
            f"[{label}] Unbalanced Markdown code fence opened at line {open_line} "
            f"(expected closing {fence_char * fence_len!r})"
        )


def _strip_fenced_markdown(text: str) -> str:
    out_lines: List[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        match = _FENCE_LINE_RE.match(line)
        if match:
            marker = match.group(1)
            trailing = match.group(2)
            char = marker[0]
            length = len(marker)
            if not in_fence:
                in_fence = True
                fence_char = char
                fence_len = length
                continue
            if char == fence_char and length >= fence_len and not trailing.strip():
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
        if not in_fence:
            out_lines.append(line)
    return "\n".join(out_lines)


def assert_relative_links_exist(
    md_path: Path,
    text: str,
    *,
    in_memory_files: Optional[Iterable[str]] = None,
) -> None:
    """Verify every relative Markdown link outside fenced code blocks resolves safely inside allowed roots."""
    prose = _strip_fenced_markdown(text)
    md_p = Path(md_path)
    base_dir = md_p.parent
    _assert_no_symlink_components(base_dir, label=f"{md_p.name} base directory")

    output_root = Path(os.path.abspath(str(base_dir))).resolve()
    allowed_roots: List[Path] = [output_root]
    default_v22_dir = DEFAULT_OUTPUT_DIR.resolve()
    if output_root == default_v22_dir or output_root.is_relative_to(default_v22_dir):
        allowed_roots.extend(
            [
                (REPO_ROOT / "examples" / "validation-reports").resolve(),
                (REPO_ROOT / "documentation" / "docs").resolve(),
                (REPO_ROOT / "benchmarks" / "accuracy").resolve(),
            ]
        )

    in_memory_targets: set[Path] = set()
    if in_memory_files is not None:
        for name in in_memory_files:
            candidate_mem = (output_root / name).resolve()
            if candidate_mem == output_root or candidate_mem.is_relative_to(output_root):
                in_memory_targets.add(candidate_mem)

    for match in _MD_LINK_RE.finditer(prose):
        target = match.group(1).strip()
        if (
            not target
            or target.startswith(("#", "http://", "https://", "mailto:", "tel:"))
            or _URI_SCHEME_RE.match(target) is not None
        ):
            continue
        if "\x00" in target:
            raise ValueError(f"[{md_p.name}] NUL byte in Markdown link target: {target!r}")
        clean_target = urllib.parse.unquote(target.split("#", 1)[0].split("?", 1)[0]).strip()
        if not clean_target:
            continue
        if "\x00" in clean_target:
            raise ValueError(f"[{md_p.name}] NUL byte in decoded Markdown link target: {target!r}")
        if "\\" in clean_target or clean_target.startswith("/") or Path(clean_target).is_absolute():
            raise ValueError(
                f"[{md_p.name}] Absolute or backslash Markdown link target forbidden: {target!r}"
            )

        candidate = base_dir / clean_target
        _assert_no_symlink_components(
            candidate,
            label=f"[{md_p.name}] relative link {target!r}",
        )
        resolved = Path(os.path.abspath(str(candidate))).resolve()
        _assert_no_symlink_components(
            resolved,
            label=f"[{md_p.name}] resolved relative link {target!r}",
        )

        if not any(resolved == root or resolved.is_relative_to(root) for root in allowed_roots):
            raise ValueError(
                f"[{md_p.name}] Relative link escapes allowed directory {target!r} -> {resolved}"
            )

        if in_memory_files is not None and resolved in in_memory_targets:
            if os.path.lexists(str(candidate)):
                lst = os.lstat(str(candidate))
                if stat.S_ISLNK(lst.st_mode):
                    raise ValueError(
                        f"[{md_p.name}] Refusing symlinked relative link target {target!r} -> {candidate}"
                    )
                if not stat.S_ISREG(lst.st_mode):
                    raise ValueError(
                        f"[{md_p.name}] Relative link target is not a regular file: {candidate}"
                    )
            continue

        if not os.path.lexists(str(candidate)):
            raise ValueError(
                f"[{md_p.name}] Broken relative link {target!r} -> {candidate}"
            )
        lst = os.lstat(str(candidate))
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(
                f"[{md_p.name}] Refusing symlinked relative link target {target!r} -> {candidate}"
            )
        if not (stat.S_ISREG(lst.st_mode) or stat.S_ISDIR(lst.st_mode)):
            raise ValueError(
                f"[{md_p.name}] Relative link target is not a regular file or directory: {candidate}"
            )


# ---------------------------------------------------------------------------
# Symlink-Safe Path & Atomic Write Helpers
# ---------------------------------------------------------------------------


def _assert_no_symlink_components(path: Path, *, label: str) -> None:
    raw = str(path)
    if "\x00" in raw or not raw.strip():
        raise ValueError(f"Invalid path with NUL or blank value for {label}.")
    macos_system_links = {"/var", "/tmp", "/etc"} if sys.platform == "darwin" else set()

    # Walk uncollapsed components first so symlink/../target cannot bypass symlink detection.
    raw_path = Path(raw)
    if not raw_path.is_absolute():
        raw_path = Path(os.getcwd()) / raw_path
    raw_parts = raw_path.parts
    cur = Path(raw_parts[0])
    for part in raw_parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if str(cur) in macos_system_links:
            continue
        if os.path.lexists(str(cur)):
            st = os.lstat(str(cur))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink component in {label}: {cur}")

    abs_path = Path(os.path.abspath(raw))
    parts = abs_path.parts
    cur_abs = Path(parts[0])
    for part in parts[1:]:
        cur_abs = cur_abs / part
        if str(cur_abs) in macos_system_links:
            continue
        if os.path.lexists(str(cur_abs)):
            st = os.lstat(str(cur_abs))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink component in {label}: {cur_abs}")


def _read_regular_bytes(
    path: Path,
    *,
    label: str,
    expected_mode: Optional[int] = None,
) -> bytes:
    _assert_no_symlink_components(path, label=label)
    if not os.path.lexists(str(path)):
        raise ValueError(f"Missing {label}: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise ValueError(f"Refusing symlink {label}: {path}") from exc
        if exc.errno == errno.ENOENT:
            raise ValueError(f"Missing {label}: {path}") from exc
        raise ValueError(f"Could not open regular file for {label}: {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Expected regular file for {label}, found non-regular entry: {path}")
        if expected_mode is not None and os.name != "nt":
            mode = stat.S_IMODE(st.st_mode)
            if mode != expected_mode:
                raise ValueError(
                    f"Report artifact {path.name} has mode {oct(mode)} (expected {oct(expected_mode)})"
                )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _read_regular_text(
    path: Path,
    *,
    label: str,
    expected_mode: Optional[int] = None,
) -> str:
    return _read_regular_bytes(path, label=label, expected_mode=expected_mode).decode("utf-8")


def _read_strict_json(path: Path, *, label: str) -> Dict[str, Any]:
    raw = _read_regular_text(path, label=label)
    parsed = json.loads(raw, parse_constant=_reject_non_finite_json)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected top-level JSON object in {label}: {path}")
    _assert_finite_tree(parsed, label)
    return parsed


def _extract_canonical_version(repo_root: Path = REPO_ROOT) -> str:
    init_path = repo_root / "src" / "vulnparse_pin" / "__init__.py"
    tree = ast.parse(
        _read_regular_text(init_path, label="canonical __init__.py"),
        filename=str(init_path),
    )
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value
    raise ValueError(f"Could not find string literal __version__ in {init_path}")


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    if os.path.lexists(str(target)) and stat.S_ISLNK(os.lstat(str(target)).st_mode):
        raise ValueError(f"Refusing to overwrite symlink: {target}")
    fd, tmp_name = tempfile.mkstemp(prefix=".vpp-v22-report-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    fd_owned = True
    try:
        with os.fdopen(fd, "wb") as handle:
            fd_owned = False
            handle.write(data)
            handle.flush()
            if os.name != "nt" and hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), 0o644)
            os.fsync(handle.fileno())
        if os.path.lexists(str(target)) and stat.S_ISLNK(os.lstat(str(target)).st_mode):
            raise ValueError(f"Refusing to overwrite symlink: {target}")
        os.replace(tmp_path, target)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(str(tmp_path)) and not stat.S_ISLNK(os.lstat(str(tmp_path)).st_mode):
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _write_bundle_transactional(output_dir: Path, deliverables: Mapping[str, str]) -> None:
    _assert_no_symlink_components(output_dir, label="output_dir")
    for fname in MARKDOWN_REPORT_FILENAMES:
        if fname in deliverables:
            assert_relative_links_exist(
                output_dir / fname,
                deliverables[fname],
                in_memory_files=deliverables.keys(),
            )

    created_dir = False
    if os.path.lexists(str(output_dir)):
        st = os.lstat(str(output_dir))
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlinked output_dir: {output_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Output path exists and is not a directory: {output_dir}")
    else:
        output_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        created_dir = True

    dir_fd: Optional[int] = None
    locked = False
    try:
        if fcntl is not None and os.name != "nt":
            open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                dir_fd = os.open(str(output_dir), open_flags)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                    raise ValueError(f"Refusing symlinked output_dir: {output_dir}") from exc
                raise
            if created_dir and hasattr(os, "fchmod"):
                os.fchmod(dir_fd, 0o755)
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            locked = True

        snapshots: Dict[str, Optional[bytes]] = {}
        snap_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        if hasattr(os, "O_BINARY"):
            snap_flags |= os.O_BINARY
        for fname in REPORT_FILENAMES:
            target = output_dir / fname
            snap_fd: Optional[int] = None
            try:
                snap_fd = os.open(str(target), snap_flags)
            except FileNotFoundError:
                snapshots[fname] = None
                continue
            except OSError as exc:
                if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
                    raise ValueError(f"Refusing symlinked output target: {target}") from exc
                raise
            try:
                st = os.fstat(snap_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Output target exists and is not a regular file: {target}")
                with os.fdopen(snap_fd, "rb") as handle:
                    snap_fd = None
                    snapshots[fname] = handle.read()
            finally:
                if snap_fd is not None:
                    os.close(snap_fd)

        written: List[str] = []
        try:
            for fname in REPORT_FILENAMES:
                _atomic_write_bytes(output_dir / fname, deliverables[fname].encode("utf-8"))
                written.append(fname)
        except BaseException:
            for fname in reversed(written):
                target = output_dir / fname
                prior = snapshots.get(fname)
                if prior is None:
                    if os.path.lexists(str(target)) and not stat.S_ISLNK(os.lstat(str(target)).st_mode):
                        target.unlink()
                else:
                    _atomic_write_bytes(target, prior)
            raise
    finally:
        if dir_fd is not None:
            try:
                if locked and fcntl is not None:
                    fcntl.flock(dir_fd, fcntl.LOCK_UN)
            finally:
                os.close(dir_fd)


# ---------------------------------------------------------------------------
# Summary Assembly & Parity Checking
# ---------------------------------------------------------------------------


def _extract_accuracy_validation(scorecard: Mapping[str, Any]) -> Dict[str, Any]:
    l1 = scorecard["layer1_temporal_backtest"]
    l2 = scorecard["layer2_multi_scanner_corpus"]
    ext = scorecard["extensions"]

    def _model_slice(m: Mapping[str, Any]) -> Dict[str, Any]:
        return {
            "sample_count": m["sample_count"],
            "positive_count": m["positive_count"],
            "negative_count": m["negative_count"],
            "roc_auc": m["roc_auc"],
            "pr_auc": m["pr_auc"],
            "brier_score": m["brier_score"],
            "ece_10bin": m["ece_10bin"],
            "alert_volume_reduction_at_recall_80_pct": m["alert_volume_reduction_at_recall_80_pct"],
            "alert_volume_reduction_at_recall_90_pct": m["alert_volume_reduction_at_recall_90_pct"],
            "alert_volume_details": m["alert_volume_details"],
            "confusion_matrix": m["confusion_matrix"],
            "ranking_at_k": m["ranking_at_k"],
        }

    def _baseline_slice(b: Mapping[str, Any]) -> Dict[str, Any]:
        return {
            "sample_count": b["sample_count"],
            "roc_auc": b["roc_auc"],
            "pr_auc": b["pr_auc"],
            "confusion_matrix": b["confusion_matrix"],
            "ranking_at_k": b["ranking_at_k"],
        }

    return {
        "suite": scorecard["suite"],
        "schema_version": scorecard["schema_version"],
        "ground_truth_manifest_sha256": scorecard["ground_truth_manifest_sha256"],
        "gate_thresholds": scorecard["gate_thresholds"],
        "overall_gates": scorecard["overall_gates"],
        "layer1_temporal_backtest": {
            "corpus_manifest_sha256": l1["corpus_manifest_sha256"],
            "training_backend": l1["training_backend"],
            "temporal_split": l1["temporal_split"],
            "trained_models": l1["trained_models"],
            "gates": l1["gates"],
            "error_analysis": {
                "decision_threshold": l1["error_analysis"]["decision_threshold"],
                "false_negatives_count": l1["error_analysis"]["false_negatives_count"],
                "false_positives_count": l1["error_analysis"]["false_positives_count"],
            },
            "models": {
                "vpp_composite": _model_slice(l1["models"]["vpp_composite"]),
                "vpp_pre_kev": _model_slice(l1["models"]["vpp_pre_kev"]),
            },
            "baselines": {
                "baseline_cvss_7": _baseline_slice(l1["baselines"]["baseline_cvss_7"]),
                "baseline_cvss_9": _baseline_slice(l1["baselines"]["baseline_cvss_9"]),
                "baseline_epss_10": _baseline_slice(l1["baselines"]["baseline_epss_10"]),
                "baseline_epss_50": _baseline_slice(l1["baselines"]["baseline_epss_50"]),
            },
        },
        "layer2_multi_scanner_corpus": {
            "executed": l2["executed"],
            "status": l2["status"],
            "profile": l2["profile"],
            "ml_mode": l2["ml_mode"],
            "gates": l2["gates"],
            "summary_metrics": l2["summary_metrics"],
            "extraction": l2["extraction"],
            "deduplication": l2["deduplication"],
            "cvss_provenance": l2["cvss_provenance"],
            "negation_and_sast_guardrails": l2["negation_and_sast_guardrails"],
            "bod_26_04_slas": l2["bod_26_04_slas"],
            "deferrals": l2["deferrals"],
            "closed_loop_handoff": l2["closed_loop_handoff"],
        },
        "extensions": {
            "ocsf": ext["ocsf"],
            "vex": ext["vex"],
        },
    }


def _extract_showcase_cross_reference(showcase_path: Path = DEFAULT_SHOWCASE_SUMMARY_PATH) -> Dict[str, Any]:
    showcase = _read_strict_json(showcase_path, label="6-scanner showcase summary")
    raw_rows = sum(int(item["raw_evidence_rows"]) for item in showcase["raw_evidence_by_format"])
    w1 = showcase["wave1_summary"]
    w2 = showcase["wave2_summary"]
    sim_top3 = showcase["simulations"]["top_3"]
    sim_kev = showcase["simulations"]["clear_kev"]
    diff_info = showcase["wave1_to_wave2_diff"]
    return {
        "source_path": "examples/validation-reports/sanitized_metrics_summary.json",
        "vpp_version_captured": showcase["vpp_version"],
        "network_cidr": showcase["sanitization_profile"]["network_cidr"],
        "assets_total": showcase["sanitization_profile"]["assets_total"],
        "assets_matched": showcase["sanitization_profile"]["assets_matched"],
        "assets_shadow": showcase["sanitization_profile"]["assets_shadow"],
        "raw_evidence_rows": raw_rows,
        "wave1_findings": int(w1["total_findings"]),
        "wave2_findings": int(w2["total_findings"]),
        "wave2_cve_findings": int(w2["cve_findings"]),
        "wave2_exposure_findings": int(w2["exposure_findings"]),
        "wave2_kev_findings": int(w2["kev_findings"]),
        "wave2_pre_kev_findings": int(w2["pre_kev_findings"]),
        "remediation_action_count": int(showcase["remediation_action_count"]),
        "top_3_actions": int(sim_top3["selected_action_count"]),
        "top_3_findings_resolved": int(sim_top3["delta"]["finding_count"]),
        "top_3_risk_reduction_pct": float(sim_top3["risk_reduction_pct"]),
        "clear_kev_actions": int(sim_kev["selected_action_count"]),
        "clear_kev_findings_resolved": int(sim_kev["delta"]["finding_count"]),
        "clear_kev_remaining_kevs": int(sim_kev["after"]["kev_count"]),
        "clear_kev_risk_reduction_pct": float(sim_kev["risk_reduction_pct"]),
        "stale_assumptions_invalidated": int(diff_info["summary"]["invalidated_assumptions"]),
        "stale_assumption_exit_code": int(diff_info["exit_code"]),
        "runmanifest_verify_status": str(showcase["runmanifest"]["verify_status"]),
    }


def _build_summary_payload(
    *,
    vpp_version: str,
    scorecard: Mapping[str, Any],
    per_source: Mapping[str, Any],
    showcase_xref: Mapping[str, Any],
) -> Dict[str, Any]:
    return {
        "schema_version": "vpp.v22_benchmark_report_pack.v1",
        "vpp_version": vpp_version,
        "sanitization_profile": {
            "rfc5737_cidrs": ["198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"],
            "rfc2606_domain_suffix": "example.invalid",
            "zero_private_ips": True,
            "zero_loopback_ips": True,
            "zero_host_paths": True,
            "zero_raw_script_tags": True,
        },
        "accuracy_validation": _extract_accuracy_validation(scorecard),
        "per_source_benchmarks": dict(per_source),
        "operational_closed_loop_simulation": {
            "fleet_15_service_closed_loop": dict(_OPERATIONAL_FLEET_EXERCISE),
            "six_scanner_showcase_cross_reference": dict(showcase_xref),
        },
        "lifecycle_scaling_benchmarks": {
            "environment": dict(_LIFECYCLE_SCALING_ENVIRONMENT),
            "scale_points": [dict(row) for row in _LIFECYCLE_SCALING_POINTS],
        },
    }


def _assert_scorecard_parity(summary: Mapping[str, Any], scorecard: Mapping[str, Any]) -> None:
    expected_acc = _extract_accuracy_validation(scorecard)
    actual_acc = summary.get("accuracy_validation")
    if actual_acc != expected_acc:
        raise ValueError(
            "Accuracy validation payload in sanitized_v22_benchmark_summary.json "
            "diverges from benchmarks/accuracy/accuracy_scorecard.json"
        )
    if not expected_acc["overall_gates"].get("passed", False):
        raise ValueError("Accuracy scorecard overall_gates.passed must be true")


def _assert_per_source_integrity(summary: Mapping[str, Any]) -> None:
    ps = summary.get("per_source_benchmarks")
    if not isinstance(ps, dict):
        raise ValueError("Missing per_source_benchmarks section in summary JSON")

    finding_sources = ps.get("finding_sources")
    if not isinstance(finding_sources, list) or len(finding_sources) != 11:
        raise ValueError(
            f"Expected 11 finding_sources in per_source_benchmarks, found "
            f"{len(finding_sources) if isinstance(finding_sources, list) else type(finding_sources).__name__}"
        )
    for row in finding_sources:
        if not row.get("format_matched"):
            raise ValueError(f"Finding source format mismatch: {row.get('source_id')!r}")
        if float(row.get("extraction_completeness", 0.0)) != 1.0:
            raise ValueError(
                f"Finding source extraction_completeness != 1.0 for {row.get('source_id')!r}"
            )

    fusion = ps.get("cross_scanner_fusion") or {}
    if int(fusion.get("formats_fused", 0)) != 9:
        raise ValueError(f"Expected formats_fused == 9, got {fusion.get('formats_fused')!r}")
    if int(fusion.get("false_merges", -1)) != 0 or float(fusion.get("false_merge_rate", -1.0)) != 0.0:
        raise ValueError("Expected zero false merges in cross_scanner_fusion")
    if float(fusion.get("cloud_correlation_accuracy", 0.0)) != 1.0:
        raise ValueError("Expected cloud_correlation_accuracy == 1.0 in cross_scanner_fusion")
    if int(fusion.get("checkpoint_wal_bytes_after", -1)) != 0:
        raise ValueError("Expected checkpoint_wal_bytes_after == 0 in cross_scanner_fusion")

    overlays = ps.get("governance_and_intel_overlays") or {}
    for req_key in ("openvex-0.2.0", "cyclonedx-vex-1.5", "gitops-overlays", "vulncheck-euvd-sqlite"):
        if req_key not in overlays:
            raise ValueError(f"Missing overlay benchmark {req_key!r}")
    if not overlays["openvex-0.2.0"].get("conflict_overrides_verified"):
        raise ValueError("Expected openvex-0.2.0 conflict_overrides_verified == True")
    if not overlays["gitops-overlays"].get("conflict_detection_verified"):
        raise ValueError("Expected gitops-overlays conflict_detection_verified == True")
    if not overlays["vulncheck-euvd-sqlite"].get("hmac_verified"):
        raise ValueError("Expected vulncheck-euvd-sqlite hmac_verified == True")

    cmdb = ps.get("cmdb_compilers")
    if not isinstance(cmdb, list) or len(cmdb) != 11:
        raise ValueError(
            f"Expected 11 cmdb_compilers in per_source_benchmarks, found "
            f"{len(cmdb) if isinstance(cmdb, list) else type(cmdb).__name__}"
        )
    for row in cmdb:
        if not row.get("auto_detect_matched"):
            raise ValueError(f"CMDB auto-detect failed for {row.get('source')!r}")
        if not row.get("schema_valid"):
            raise ValueError(f"CMDB schema validation failed for {row.get('source')!r}")


def _assert_operational_and_scaling_integrity(summary: Mapping[str, Any]) -> None:
    ops = summary.get("operational_closed_loop_simulation") or {}
    fleet = ops.get("fleet_15_service_closed_loop") or {}
    if int(fleet.get("total_services", 0)) != 15 or int(fleet.get("segmented_subnets", 0)) != 3:
        raise ValueError("Expected 15 services across 3 segmented subnets in operational simulation")
    pre_gate = fleet.get("pre_patch_gate") or {}
    if pre_gate.get("status") != "UNRESOLVED" or int(pre_gate.get("exit_code", -1)) != 2:
        raise ValueError("Expected pre_patch_gate UNRESOLVED with exit_code 2")
    w2_ver = fleet.get("wave2_verification") or {}
    if w2_ver.get("status") != "VERIFIED_CLOSED" or int(w2_ver.get("exit_code", -1)) != 0:
        raise ValueError("Expected wave2_verification VERIFIED_CLOSED with exit_code 0")
    if int(w2_ver.get("kev_findings_before", -1)) != 3 or int(w2_ver.get("kev_findings_after", -1)) != 0:
        raise ValueError("Expected KEV findings transition 3 -> 0 in wave2_verification")

    scaling = summary.get("lifecycle_scaling_benchmarks") or {}
    points = scaling.get("scale_points") or []
    scales = [int(p.get("raw_findings", 0)) for p in points]
    if scales != [250000, 500000, 1000000]:
        raise ValueError(f"Unexpected lifecycle scaling points: {scales!r}")
    for pt in points:
        if pt.get("diff_verify_status") != "VERIFIED_CLOSED":
            raise ValueError(f"Expected VERIFIED_CLOSED at scale {pt.get('raw_findings')}")
        if int(pt.get("wal_bytes_after", -1)) != 0:
            raise ValueError(f"Expected WAL compacted to 0 B at scale {pt.get('raw_findings')}")


def verify_generated_report_bundle(
    output_dir: Path,
    *,
    scorecard_path: Path = DEFAULT_SCORECARD_PATH,
) -> Dict[str, Any]:
    """Fail-closed verifier for the 6-file v2.2.0 public benchmark report pack."""
    out_path = Path(output_dir)
    _assert_no_symlink_components(out_path, label="output_dir")
    if not os.path.lexists(str(out_path)):
        raise ValueError(f"Missing report bundle directory: {out_path}")
    dir_st = os.lstat(str(out_path))
    if stat.S_ISLNK(dir_st.st_mode):
        raise ValueError(f"Refusing symlinked report bundle directory: {out_path}")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise ValueError(f"Report bundle path is not a directory: {out_path}")

    contents: Dict[str, str] = {}
    for fname in REPORT_FILENAMES:
        fpath = out_path / fname
        raw = _read_regular_text(
            fpath,
            label=f"report artifact {fname}",
            expected_mode=0o644,
        )
        if not raw.strip():
            raise ValueError(f"Report artifact is empty: {fpath}")
        contents[fname] = raw

    summary_raw = contents["sanitized_v22_benchmark_summary.json"]
    summary = json.loads(summary_raw, parse_constant=_reject_non_finite_json)
    if not isinstance(summary, dict):
        raise ValueError("sanitized_v22_benchmark_summary.json must be a JSON object")
    _assert_finite_tree(summary, "sanitized_v22_benchmark_summary.json")

    scorecard = _read_strict_json(Path(scorecard_path), label="accuracy_scorecard.json")
    _assert_scorecard_parity(summary, scorecard)
    _assert_per_source_integrity(summary)
    _assert_operational_and_scaling_integrity(summary)

    # Run fail-closed marker verification on JSON text and every nested JSON string
    assert_zero_sensitive_markers(summary_raw, label="sanitized_v22_benchmark_summary.json")
    for jpath, val in _iter_json_strings(summary):
        assert_zero_sensitive_markers(
            val,
            label=f"sanitized_v22_benchmark_summary.json:{jpath}",
        )

    # Run fail-closed marker, fence, and relative link checks across all 5 Markdown files
    for fname in MARKDOWN_REPORT_FILENAMES:
        md_text = contents[fname]
        assert_zero_sensitive_markers(md_text, label=fname)
        assert_balanced_markdown_fences(md_text, label=fname)
        assert_relative_links_exist(out_path / fname, md_text)

    return summary


# ---------------------------------------------------------------------------
# Plain-English Markdown Renderers (All 5 Public Reports)
# ---------------------------------------------------------------------------


def _render_readme(summary: Mapping[str, Any]) -> str:
    ver = summary["vpp_version"]
    acc = summary["accuracy_validation"]
    l1 = acc["layer1_temporal_backtest"]
    l1_comp = l1["models"]["vpp_composite"]
    l1_pk = l1["models"]["vpp_pre_kev"]
    l2 = acc["layer2_multi_scanner_corpus"]
    l2_ext = l2["extraction"]
    l2_dedup = l2["deduplication"]
    ext = acc["extensions"]

    ps = summary["per_source_benchmarks"]
    ps_s1 = ps["finding_sources"]
    ps_s2 = ps["cross_scanner_fusion"]
    ps_s4 = ps["cmdb_compilers"]

    ops = summary["operational_closed_loop_simulation"]
    fleet = ops["fleet_15_service_closed_loop"]
    showcase = ops["six_scanner_showcase_cross_reference"]

    scale_1m = summary["lifecycle_scaling_benchmarks"]["scale_points"][-1]

    lines: List[str] = [
        f"# VulnParse-Pin v{ver} — Accuracy, Scale & Operational Validation Reports",
        "",
        f"Welcome to the **VulnParse-Pin v{ver} Public Validation Report Pack**. These reports explain—in plain English and with exact, reproducible numbers—how `vpp` was verified across temporal forecasting, multi-scanner deduplication, per-source parsing and CMDB compilation, full-lifecycle scaling up to `1,000,000` raw findings, and a live 15-service closed-loop patching exercise.",
        "",
        "Every figure in this directory is derived directly from committed offline scorecards, real 32 GB hardware measurements, and sanitized RFC 5737 fleet exercises with zero external network calls.",
        "",
        "---",
        "",
        "## At-a-Glance Verification Scorecard",
        "",
        "| Validation Dimension | What It Proves | Key Verified Result (`v" + ver + "`) | Detailed Report |",
        "| :--- | :--- | :--- | :--- |",
        (
            f"| **Layer 1: Temporal Backtest** | Can `vpp` predict future CISA KEV breakouts without lookahead leakage? "
            f"| **{l1_comp['alert_volume_reduction_at_recall_80_pct']:.2f}% fewer alerts** at 80% recall "
            f"(**{l1_comp['alert_volume_reduction_at_recall_90_pct']:.2f}%** at 90% recall) vs. `CVSS >= 7.0`; "
            f"ROC-AUC `{l1_comp['roc_auc']}`, PR-AUC `{l1_comp['pr_auc']}`, Brier `{l1_comp['brier_score']}` / `{l1_pk['brier_score']}` "
            f"| [`accuracy_validation_report.md`](accuracy_validation_report.md) |"
        ),
        (
            f"| **Layer 2: 8-Scanner Ground Truth + OCSF/VEX** | Zero silent drops, zero false NAT merges, and strict BOD 26-04 / VEX / handoff enforcement? "
            f"| **`{l2_ext['wave1_actual_raw_findings']}/{l2_ext['wave1_expected_raw_findings']}`** Wave 1 & "
            f"**`{l2_ext['wave2_actual_raw_findings']}/{l2_ext['wave2_expected_raw_findings']}`** Wave 2 extraction, "
            f"dedup F1 `{l2_dedup['f1']}` (`{l2_dedup['false_merge_rate']}` false merges), "
            f"`{l2['bod_26_04_slas']['passed_cases']}/{l2['bod_26_04_slas']['total_cases']}` SLAs, "
            f"`{l2['closed_loop_handoff']['actual_status']}`, "
            f"`{ext['ocsf']['fixtures_checked']}/{ext['ocsf']['fixtures_checked']}` OCSF & "
            f"`{ext['vex']['fixtures_checked']}/{ext['vex']['fixtures_checked']}` VEX "
            f"| [`accuracy_validation_report.md`](accuracy_validation_report.md) |"
        ),
        (
            f"| **Per-Source Parsers, Overlays & CMDB** | How fast and cleanly does every supported scanner, overlay, and CMDB compiler run? "
            f"| **`{len(ps_s1)}` finding streams** (`1.0` completeness), **`{ps_s2['formats_fused']}`-format + cloud fusion** "
            f"(`{ps_s2['dedup_compression_pct']:.1f}%` compression, `{ps_s2['false_merges']}` false merges), "
            f"**`4` VEX/GitOps/intel overlays**, **`{len(ps_s4)}/{len(ps_s4)}` CMDB compilers** auto-detected & schema-valid "
            f"| [`per_source_benchmark_report.md`](per_source_benchmark_report.md) |"
        ),
        (
            f"| **Layer 4: Operational Closed-Loop Fleet** | Do real Wave 1 scans, signed handoffs, real code patches, and Wave 2 proofs close cleanly? "
            f"| **`{fleet['total_services']}` isolated services** across `{fleet['segmented_subnets']}` subnets: pre-patch gate exit `{fleet['pre_patch_gate']['exit_code']}` (`{fleet['pre_patch_gate']['status']}`) -> "
            f"real Log4j patch -> **`{fleet['wave2_verification']['status']}`** (exit `{fleet['wave2_verification']['exit_code']}`, KEVs `{fleet['wave2_verification']['kev_findings_before']} -> {fleet['wave2_verification']['kev_findings_after']}`); "
            f"plus 6-scanner showcase (`{showcase['top_3_risk_reduction_pct']:.1f}%` risk cut in Top 3) "
            f"| [`operational_closed_loop_simulation_report.md`](operational_closed_loop_simulation_report.md) |"
        ),
        (
            f"| **Layer 3: 32 GB Lifecycle Scaling** | Does a single host handle 250k -> 1M raw findings end-to-end (ingest to diff proof)? "
            f"| **`{scale_1m['raw_findings']:,}` raw** (`{scale_1m['unique_findings']:,}` unique) full lifecycle in "
            f"**`{scale_1m['peak_rss_mib']:,.2f} MiB`** Peak RSS, **`{scale_1m['db_size_mib']:.2f} MiB`** `.vpp.db`, "
            f"WAL `0 -> 0 B`, `{scale_1m['diff_verify_status']}` "
            f"| [`lifecycle_scaling_benchmark_report.md`](lifecycle_scaling_benchmark_report.md) |"
        ),
        "",
        "---",
        "",
        "## File Index",
        "",
        "| File | Primary Audience | What You Will Find Inside |",
        "| :--- | :--- | :--- |",
        "| [`accuracy_validation_report.md`](accuracy_validation_report.md) | Security Leads, ML Reviewers, Auditors | Plain-English breakdown of Layer 1 no-lookahead temporal backtesting, Layer 2 8-scanner ground-truth extraction/deduplication, CVSS provenance, negation/SAST guardrails, BOD 26-04 SLAs, and OCSF/VEX extension gates. |",
        "| [`per_source_benchmark_report.md`](per_source_benchmark_report.md) | Platform & SecOps Engineers | Hardware-measured per-source throughput, latency, memory delta, and accuracy across all 11 parser streams (9 formats), 9-format + cloud OCSF fusion, 4 VEX/GitOps/VulnCheck-EUVD overlays, and all 11 `vpp assets compile` inventory compilers. |",
        "| [`operational_closed_loop_simulation_report.md`](operational_closed_loop_simulation_report.md) | Engineering Managers, AppSec, CI/CD Owners | Step-by-step walkthrough of the 15-service 3-subnet closed-loop patching workflow (`agent-pr-bundle` -> pre-patch gate block -> real `pom.xml` fix -> `VERIFIED_CLOSED`), fail-closed negative controls, and cross-reference to the 6-scanner validation showcase. |",
        "| [`lifecycle_scaling_benchmark_report.md`](lifecycle_scaling_benchmark_report.md) | Infrastructure Architects & Capacity Planners | Full 6-stage lifecycle timings, WAL compaction behavior, read-only query responsiveness, Peak RSS, and `.vpp.db` footprint across `250,000`, `500,000`, and `1,000,000` raw findings on a single 32 GB Linux host. |",
        "| [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json) | Automation, Auditors & Verification Tests | Strict UTF-8 JSON snapshot containing all verified accuracy, per-source, operational, and scaling metrics (zero `NaN`/`Infinity`, verified parity with `benchmarks/accuracy/accuracy_scorecard.json`). |",
        "",
        "Companion repository references:",
        "",
        "- Authoritative Layer 1 & Layer 2 scorecard: `benchmarks/accuracy/accuracy_scorecard.json`",
        "- Full documentation guide: `documentation/docs/Accuracy and Validation Benchmarks.md`",
        "- Interactive 6-scanner Wave 1 -> Wave 2 showcase (with zero-CDN HTML simulator & dossiers): `examples/validation-reports/README.md`",
        "",
        "---",
        "",
        "## Sanitization & Public-Safety Guarantee",
        "",
        "Every file in this directory is built and checked fail-closed before it is written:",
        "",
        "- **Documentation-Only Addresses & Domains:** All network topologies use strictly **RFC 5737 TEST-NET** ranges (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`) and **RFC 2606** `*.example.invalid` hostnames.",
        "- **Zero Sensitive Leaks:** Automated verification rejects RFC 1918 private networks, loopback addresses, link-local ranges, private lab infrastructure markers, host filesystem paths, inline event handlers, and raw HTML script elements across raw, HTML-unescaped, and URL-decoded layers.",
        "- **Exact Scorecard Parity:** Every accuracy number in `sanitized_v22_benchmark_summary.json` is verified directly against `benchmarks/accuracy/accuracy_scorecard.json` with zero manual transcription.",
        "",
        "---",
        "",
        "## Reproducing Locally (100% Offline)",
        "",
        "```bash",
        "# Regenerate all 6 report files offline (reusing embedded per-source telemetry)",
        "python3 scripts/generate_v22_validation_reports.py",
        "",
        "# Re-run live per-source benchmarks locally and regenerate all 6 files",
        "python3 scripts/generate_v22_validation_reports.py --run-per-source",
        "",
        "# Run fail-closed sanitization, fence, link, mode, and scorecard parity checks only",
        "python3 scripts/generate_v22_validation_reports.py --verify-only",
        "",
        "# Reproduce Layer 1 & Layer 2 accuracy release gates offline",
        "python3 benchmarks/accuracy/run_accuracy_suite.py --cutoff-year 2025 --strict",
        "",
        "# Reproduce Layer 3 full-lifecycle scaling benchmarks offline",
        "python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --findings 500000 --findings 1000000 --profile bod-26-04",
        "```",
        "",
    ]
    return "\n".join(lines)


def _render_accuracy_report(summary: Mapping[str, Any]) -> str:
    ver = summary["vpp_version"]
    acc = summary["accuracy_validation"]
    thresholds = acc["gate_thresholds"]
    l1 = acc["layer1_temporal_backtest"]
    split = l1["temporal_split"]
    trained = l1["trained_models"]
    m_comp = l1["models"]["vpp_composite"]
    m_pk = l1["models"]["vpp_pre_kev"]
    b_cvss7 = l1["baselines"]["baseline_cvss_7"]
    b_cvss9 = l1["baselines"]["baseline_cvss_9"]
    b_epss10 = l1["baselines"]["baseline_epss_10"]
    b_epss50 = l1["baselines"]["baseline_epss_50"]
    av80 = m_comp["alert_volume_details"]["recall_80"]
    av90 = m_comp["alert_volume_details"]["recall_90"]

    l2 = acc["layer2_multi_scanner_corpus"]
    l2_sm = l2["summary_metrics"]
    l2_ext = l2["extraction"]
    l2_dedup = l2["deduplication"]
    l2_cvss = l2["cvss_provenance"]
    l2_guard = l2["negation_and_sast_guardrails"]
    l2_sla = l2["bod_26_04_slas"]
    l2_def = l2["deferrals"]
    l2_hof = l2["closed_loop_handoff"]
    ext = acc["extensions"]

    w2_by_fmt = {row["expected_format"]: row for row in l2_ext["wave2_per_format"]}

    lines: List[str] = [
        f"# VulnParse-Pin v{ver} — Accuracy & Triage Validation Report (Layers 1 & 2)",
        "",
        "> **Plain-English Summary:** This report verifies two core promises of VulnParse-Pin: first, that its prioritization models predict future CISA KEV breakouts on unseen CVEs while cutting CVSS alert fatigue nearly in half (**Layer 1**); and second, that its multi-scanner ingestion, deduplication, provenance, guardrail, SLA, and closed-loop handoff rules behave accurately without silent data loss (**Layer 2**). Every number below matches `benchmarks/accuracy/accuracy_scorecard.json` exactly.",
        "",
        "Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)",
        "",
        "---",
        "",
        "## Overall Release Gate Verdict",
        "",
        f"- **Suite:** `{acc['suite']}` (`schema_version: {acc['schema_version']}`)",
        f"- **Overall Status:** `{'PASSED' if acc['overall_gates']['passed'] else 'FAILED'}` (`layer1_passed: {acc['overall_gates']['layer1_passed']}`, `layer2_passed: {acc['overall_gates']['layer2_passed']}`, `extensions_passed: {acc['overall_gates']['extensions_passed']}`, `failures: {len(acc['overall_gates']['failures'])}`)",
        f"- **Ground-Truth Corpus SHA-256:** `{acc['ground_truth_manifest_sha256']}`",
        "",
        "| Release Gate Metric | Required Threshold | Measured Value | Status |",
        "| :--- | :---: | :---: | :---: |",
        f"| Extraction Completeness (Wave 1 / Wave 2) | `>= {thresholds['min_extraction_completeness']}` | `{l2_sm['extraction_completeness']}` / `{l2_sm['wave2_extraction_completeness']}` | PASS |",
        f"| Cross-Scanner Deduplication F1 | `>= {thresholds['min_dedup_f1']}` | `{l2_sm['dedup_f1']}` | PASS |",
        f"| False Merge Rate (NAT / Distinct Hosts) | `<= {thresholds['max_false_merge_rate']}` | `{l2_sm['false_merge_rate']}` | PASS |",
        f"| CVSS Provenance Hierarchy Accuracy | `>= {thresholds['min_cvss_provenance_accuracy']}` | `{l2_sm['cvss_provenance_accuracy']}` (`{l2_cvss['passed_cases']}/{l2_cvss['total_cases']}`) | PASS |",
        f"| Negation & Static SAST Guardrail Accuracy | `>= {thresholds['min_negation_sast_guardrail_accuracy']}` | `{l2_sm['negation_sast_guardrail_accuracy']}` (`{l2_guard['passed_checks']}/{l2_guard['total_checks']}`) | PASS |",
        f"| CISA BOD 26-04 SLA Mapping Accuracy | `>= {thresholds['min_bod_26_04_sla_accuracy']}` | `{l2_sm['bod_26_04_sla_accuracy']}` (`{l2_sla['passed_cases']}/{l2_sla['total_cases']}`) | PASS |",
        f"| Deferral & Stale-Assumption Accuracy | `>= {thresholds['min_deferral_invalidation_accuracy']}` | `{l2_sm['deferral_invalidation_accuracy']}` (`{l2_def['passed_cases']}/{l2_def['total_cases']}`) | PASS |",
        f"| Closed-Loop Remediation Handoff Proof | `>= {thresholds['min_closed_loop_handoff_accuracy']}` | `{l2_sm['closed_loop_handoff_accuracy']}` (`{l2_hof['actual_status']}`) | PASS |",
        "",
        "---",
        "",
        "## Layer 1: Strict No-Lookahead Temporal Backtest",
        "",
        "### Why This Matters",
        "",
        f"If a risk model is trained and evaluated on a shuffled dataset—or allowed to see whether a CVE is already in CISA KEV—it looks artificially accurate in testing but fails when new vulnerabilities appear. Layer 1 enforces strict chronological separation: models train only on older CVEs (`{split['train_year_min']}-{split['train_year_max']}`) and are graded exclusively on future unseen CVEs (`{split['eval_year_min']}-{split['eval_year_max']}`), with `in_kev` completely removed from input features.",
        "",
        "### Temporal Split & Training Integrity",
        "",
        "| Property | Verified Value |",
        "| :--- | :--- |",
        f"| Chronological Cutoff Year | `{split['cutoff_year']}` (`strict_chronological_order: {split['strict_chronological_order']}`) |",
        f"| Training Window (`{split['train_year_min']}-{split['train_year_max']}`) | `{split['train_records']}` unique CVEs (`{split['train_positive_count']}` positive / `{split['train_negative_count']}` negative) |",
        f"| Held-Out Evaluation Window (`{split['eval_year_min']}-{split['eval_year_max']}`) | `{split['eval_records']}` unique CVEs (`{split['eval_positive_count']}` positive / `{split['eval_negative_count']}` negative) |",
        f"| CVE Overlap Between Train & Eval | `{split['cve_overlap_count']}` |",
        f"| Target Leakage (`in_kev` Excluded) | `{split['in_kev_excluded_from_features']}` |",
        f"| Training Backend & Temporal ACI | `{l1['training_backend']}`, `aci_temporal_enabled: {trained['aci_temporal_enabled']}` |",
        f"| Pre-KEV Model ID | `{trained['pre_kev_model_id']}` |",
        f"| Corpus Manifest SHA-256 | `{l1['corpus_manifest_sha256']}` |",
        "",
        "### Model vs. Baseline Prioritization Scorecard (534 Held-Out CVEs)",
        "",
        "| Model / Baseline | Alerts Fired | Recall | Precision | F1 | ROC-AUC | PR-AUC | Brier Score | ECE (10-bin) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| **`vpp_composite`** (threshold `{m_comp['confusion_matrix']['threshold']}`) "
            f"| `{m_comp['confusion_matrix']['alert_count']}` | `{m_comp['confusion_matrix']['recall']}` "
            f"| `{m_comp['confusion_matrix']['precision']}` | `{m_comp['confusion_matrix']['f1']}` "
            f"| `{m_comp['roc_auc']}` | `{m_comp['pr_auc']}` | `{m_comp['brier_score']}` | `{m_comp['ece_10bin']}` |"
        ),
        (
            f"| **`vpp_pre_kev`** (threshold `{m_pk['confusion_matrix']['threshold']}`) "
            f"| `{m_pk['confusion_matrix']['alert_count']}` | `{m_pk['confusion_matrix']['recall']}` "
            f"| `{m_pk['confusion_matrix']['precision']}` | `{m_pk['confusion_matrix']['f1']}` "
            f"| `{m_pk['roc_auc']}` | `{m_pk['pr_auc']}` | `{m_pk['brier_score']}` | `{m_pk['ece_10bin']}` |"
        ),
        (
            f"| `baseline_cvss_7` (`CVSS >= 7.0`) "
            f"| `{b_cvss7['confusion_matrix']['alert_count']}` | `{b_cvss7['confusion_matrix']['recall']}` "
            f"| `{b_cvss7['confusion_matrix']['precision']}` | `{b_cvss7['confusion_matrix']['f1']}` "
            f"| `{b_cvss7['roc_auc']}` | `{b_cvss7['pr_auc']}` | — | — |"
        ),
        (
            f"| `baseline_cvss_9` (`CVSS >= 9.0`) "
            f"| `{b_cvss9['confusion_matrix']['alert_count']}` | `{b_cvss9['confusion_matrix']['recall']}` "
            f"| `{b_cvss9['confusion_matrix']['precision']}` | `{b_cvss9['confusion_matrix']['f1']}` "
            f"| `{b_cvss9['roc_auc']}` | `{b_cvss9['pr_auc']}` | — | — |"
        ),
        (
            f"| `baseline_epss_10` (`EPSS >= 0.10`) "
            f"| `{b_epss10['confusion_matrix']['alert_count']}` | `{b_epss10['confusion_matrix']['recall']}` "
            f"| `{b_epss10['confusion_matrix']['precision']}` | `{b_epss10['confusion_matrix']['f1']}` "
            f"| `{b_epss10['roc_auc']}` | `{b_epss10['pr_auc']}` | — | — |"
        ),
        (
            f"| `baseline_epss_50` (`EPSS >= 0.50`) "
            f"| `{b_epss50['confusion_matrix']['alert_count']}` | `{b_epss50['confusion_matrix']['recall']}` "
            f"| `{b_epss50['confusion_matrix']['precision']}` | `{b_epss50['confusion_matrix']['f1']}` "
            f"| `{b_epss50['roc_auc']}` | `{b_epss50['pr_auc']}` | — | — |"
        ),
        "",
        "### Alert-Volume Reduction & Ranking-at-K vs. CVSS Triage",
        "",
        "| Operating Point | `vpp` Alerts Needed | `CVSS >= 7.0` Alerts | Reduction vs. `CVSS >= 7.0` | CVSS-Rank Alerts Needed | Reduction vs. CVSS Rank |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| **80% Recall Target** | `{av80['vpp_alerts_needed']}` | `{av80['cvss_ge_7_alerts']}` "
            f"| **`{av80['reduction_vs_cvss_ge_7_pct']:.2f}%`** | `{av80['cvss_rank_alerts_needed']}` "
            f"| **`{av80['reduction_vs_cvss_rank_pct']:.2f}%`** |"
        ),
        (
            f"| **90% Recall Target** | `{av90['vpp_alerts_needed']}` | `{av90['cvss_ge_7_alerts']}` "
            f"| **`{av90['reduction_vs_cvss_ge_7_pct']:.2f}%`** | `{av90['cvss_rank_alerts_needed']}` "
            f"| **`{av90['reduction_vs_cvss_rank_pct']:.2f}%`** |"
        ),
        "",
        "| Top-K Queue Size | `vpp_composite` Precision@K (Hits) | `vpp_composite` Lift@K | `baseline_cvss_7` Precision@K (Hits) | `baseline_cvss_7` Lift@K |",
        "| :---: | :---: | :---: | :---: | :---: |",
    ]
    for k_key, k_label in (("k_10", "Top 10"), ("k_25", "Top 25"), ("k_50", "Top 50"), ("k_100", "Top 100")):
        vr = m_comp["ranking_at_k"][k_key]
        cr = b_cvss7["ranking_at_k"][k_key]
        lines.append(
            f"| **{k_label}** | `{vr['precision_at_k']:.2f}` (`{vr['hits']}/{vr['k_effective']}`) "
            f"| `{vr['lift_at_k']:.2f}x` | `{cr['precision_at_k']:.2f}` (`{cr['hits']}/{cr['k_effective']}`) "
            f"| `{cr['lift_at_k']:.2f}x` |"
        )

    lines.extend(
        [
            "",
            f"> **Methodology & Scope Disclosure:** These figures measure strict temporal generalization on the committed offline reference dataset (`benchmarks/ml/corpus/`, manifest SHA-256 above). On this curated offline corpus, `EPSS >= 0.10` (`baseline_epss_10`) also separates the `{split['eval_positive_count']}` positives cleanly, whereas newly disclosed or pre-enrichment enterprise vulnerability feeds exhibit substantially higher EPSS overlap. Layer 1 therefore proves temporal no-lookahead integrity, probability calibration (`ECE {m_comp['ece_10bin']}` / `{m_pk['ece_10bin']}`), and alert-volume reduction against CVSS (`{m_comp['alert_volume_reduction_at_recall_80_pct']:.2f}%` at 80% recall), while Layers 2–4 verify multi-scanner ground truth, scaling, and live fleet patching. Teams should periodically re-evaluate thresholds against local historical feeds using `vpp ml eval` and `vpp ml calibrate`.",
            "",
            "---",
            "",
            "## Layer 2: Labeled 8-Scanner Ground-Truth Corpus (`--profile bod-26-04`)",
            "",
            "### 1. Extraction Completeness (Zero Silent Drops)",
            "",
            f"All `{l2_sm['formats_covered']}` primary scanner formats were auto-detected cleanly across both Wave 1 (`{l2_ext['wave1_actual_raw_findings']}/{l2_ext['wave1_expected_raw_findings']}`, `{l2_ext['wave1_silent_drops']}` silent drops) and Wave 2 (`{l2_ext['wave2_actual_raw_findings']}/{l2_ext['wave2_expected_raw_findings']}`, `{l2_ext['wave2_silent_drops']}` silent drops):",
            "",
            "| Scanner Format | Wave 1 Fixture | Wave 1 Actual / Expected | Wave 2 Fixture | Wave 2 Actual / Expected | Completeness |",
            "| :--- | :--- | :---: | :--- | :---: | :---: |",
        ]
    )

    for w1_row in l2_ext["wave1_per_format"]:
        fmt = w1_row["expected_format"]
        w2_row = w2_by_fmt[fmt]
        lines.append(
            f"| `{fmt}` | `{w1_row['file']}` | `{w1_row['actual_raw_findings']} / {w1_row['expected_raw_findings']}` "
            f"| `{w2_row['file']}` | `{w2_row['actual_raw_findings']} / {w2_row['expected_raw_findings']}` "
            f"| `{w1_row['completeness']}` |"
        )
    lines.append(
        f"| **Total ({l2_sm['formats_covered']} formats)** | Wave 1 corpus "
        f"| **`{l2_ext['wave1_actual_raw_findings']} / {l2_ext['wave1_expected_raw_findings']}`** "
        f"| Wave 2 patched corpus | **`{l2_ext['wave2_actual_raw_findings']} / {l2_ext['wave2_expected_raw_findings']}`** "
        f"| **`{l2_ext['wave1_completeness']}`** |"
    )

    lines.extend(
        [
            "",
            "### 2. Cross-Scanner Deduplication & Anti-Merge Traps",
            "",
            f"`{l2_ext['wave1_actual_raw_findings']}` raw Wave 1 findings collapsed deterministically into **`{l2_dedup['actual_unique_findings']}`** unique canonical findings (`precision: {l2_dedup['precision']}`, `recall: {l2_dedup['recall']}`, `f1: {l2_dedup['f1']}`, `false_merge_rate: {l2_dedup['false_merge_rate']}`, `tp_pairs: {l2_dedup['tp_pairs']}`, `tn_pairs: {l2_dedup['tn_pairs']}`, `fp_pairs: {l2_dedup['fp_pairs']}`, `fn_pairs: {l2_dedup['fn_pairs']}`).",
            "",
            "| Check Type | Case ID | Verified Behavior | Result |",
            "| :--- | :--- | :--- | :---: |",
        ]
    )

    for grp in l2_dedup["positive_merge_groups"]:
        fmts_s = ", ".join(f"`{f}`" for f in grp["actual_formats"])
        lines.append(
            f"| Positive Merge | `{grp['id']}` | Merged `{grp['actual_source_count']}` scanner detections ({fmts_s}) into `{grp['matched_finding_count']}` canonical finding | PASS |"
        )
    for trap in l2_dedup["negative_non_merge_traps"]:
        detail = f"Kept `{trap['actual_distinct_findings']}` distinct findings separate (`{trap['kind']}`)"
        if trap.get("actual_hostnames"):
            hosts_s = ", ".join(f"`{h}`" for h in trap["actual_hostnames"])
            detail += f" across `{trap['actual_distinct_assets']}` distinct assets ({hosts_s})"
        lines.append(f"| Non-Merge Trap | `{trap['id']}` | {detail} | PASS |")

    lines.extend(
        [
            "",
            "### 3. CVSS Provenance Hierarchy (`5/5` Tiers Verified)",
            "",
            "| CVE | Asset Rule | Expected & Actual Provenance | CVSS Score | Result |",
            "| :--- | :--- | :--- | :---: | :---: |",
        ]
    )
    for case in l2_cvss["cases"]:
        lines.append(
            f"| `{case['primary_cve']}` | `{case['asset_rule_id']}` | `{case['actual_provenance']}` "
            f"| `{case['actual_cvss']}` | {'PASS' if case['passed'] else 'FAIL'} |"
        )

    neg_case = l2_guard["negated_advisory"]
    sast_case = l2_guard["static_sast_p1_cap"]
    lines.extend(
        [
            "",
            "### 4. Negation & Static SAST P1-Cap Guardrails (`2/2` Verified)",
            "",
            f"- **Negated Advisory Guard (`{neg_case['primary_cve']}`):** Detected negated exploit prose (`negated_false_positive_prob: {neg_case['negated_false_positive_prob']}`, `heuristic_exploit: {neg_case['heuristic_exploit']}`), held `applied_uplift: {neg_case['applied_uplift']}`, and kept priority at `{neg_case['priority_tier']}`.",
            f"- **Static SAST P1-Cap (`{sast_case['finding_id']}`):** Assigned `detection_mode: {sast_case['detection_mode']}` with `signal_reliability: {sast_case['signal_reliability']}` and triggered the BOD 26-04 SAST guardrail (`sast_p1_cap_triggered: {sast_case['sast_p1_cap_triggered']}`), capping the finding at `{sast_case['priority_tier']}` (`{sast_case['sla_bucket']}`).",
            "",
            "### 5. CISA BOD 26-04 SLA Mapping (`7/7` Verified)",
            "",
            "| CVE | Asset Rule | Priority Tier | SLA Bucket | SLA Days | Result |",
            "| :--- | :--- | :---: | :--- | :---: | :---: |",
        ]
    )
    for case in l2_sla["cases"]:
        lines.append(
            f"| `{case['primary_cve']}` | `{case['asset_rule_id']}` | `{case['actual_priority_tier']}` "
            f"| `{case['actual_sla_bucket']}` | `{case['actual_sla_days']}` | {'PASS' if case['passed'] else 'FAIL'} |"
        )

    lines.extend(
        [
            "",
            "### 6. Deferral Invalidation, Closed-Loop Handoff & OCSF/VEX Extensions",
            "",
            "| Governance Check | Verified Outcome |",
            "| :--- | :--- |",
        ]
    )
    for case in l2_def["cases"]:
        lines.append(
            f"| Deferral `{case['decision_id']}` (`{case['primary_cve']}`) "
            f"| Resolved cleanly as `{case['actual_decision_status']}` |"
        )
    closed_cves_s = ", ".join(f"`{c}`" for c in l2_hof["actual_closed_cves"])
    lines.extend(
        [
            (
                f"| Closed-Loop Handoff (`{l2_hof['handoff_id']}`, `goal: {l2_hof['goal']}`) "
                f"| **`{l2_hof['actual_status']}`** — `{l2_hof['closed_findings_count']}/{l2_hof['expected_findings_count']}` findings closed across {closed_cves_s}, "
                f"`{l2_hof['remaining_findings_count']}` remaining, `{l2_hof['new_p1_or_kev_count']}` new P1/KEV regressions, `integrity_verified: {l2_hof['integrity_verified']}` |"
            ),
            (
                f"| OCSF Extension Fixtures (`2002` Vulnerability & `2003` Compliance) "
                f"| **`{ext['ocsf']['fixtures_checked']}/{ext['ocsf']['fixtures_checked']}` passed** (`status: {ext['ocsf']['status']}`) |"
            ),
            (
                f"| VEX Extension Fixtures (OpenVEX 0.2.0 & CycloneDX VEX) "
                f"| **`{ext['vex']['fixtures_checked']}/{ext['vex']['fixtures_checked']}` passed** (`status: {ext['vex']['status']}`) |"
            ),
            "",
            "---",
            "",
            "## Reproducing Locally (100% Offline)",
            "",
            "```bash",
            "# Run the complete Layer 1 + Layer 2 + OCSF/VEX accuracy release gate",
            "python3 benchmarks/accuracy/run_accuracy_suite.py --cutoff-year 2025 --strict",
            "",
            "# Evaluate or recalibrate the offline Pre-KEV model against local historical data",
            "vpp ml eval --model pre_kev --corpus benchmarks/ml/corpus/pre_kev_eval.jsonl --json",
            "vpp ml calibrate --model pre_kev --corpus benchmarks/ml/corpus/pre_kev_eval.jsonl --json",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _render_per_source_report(summary: Mapping[str, Any]) -> str:
    ver = summary["vpp_version"]
    ps = summary["per_source_benchmarks"]
    env = ps["environment"]
    s1 = ps["finding_sources"]
    s2 = ps["cross_scanner_fusion"]
    s3 = ps["governance_and_intel_overlays"]
    s4 = ps["cmdb_compilers"]

    fastest_parser = max(s1, key=lambda r: float(r["findings_per_sec"]))
    non_csv_parsers = [r for r in s1 if not str(r["source_id"]).endswith("-csv")] or list(s1)
    min_non_csv_rate = min(float(r["findings_per_sec"]) for r in non_csv_parsers)
    max_non_csv_rate = max(float(r["findings_per_sec"]) for r in non_csv_parsers)
    max_detect_ms = max(float(r["schema_detect_ms"]) for r in s1)
    total_s1_rows = sum(int(r["raw_findings_ingested"]) for r in s1)

    fastest_cmdb = max(s4, key=lambda r: float(r["records_per_sec"]))
    slowest_cmdb = min(s4, key=lambda r: float(r["records_per_sec"]))
    max_compile_ms = max(float(r["compile_ms"]) for r in s4)
    total_cmdb_rows = sum(int(r["records_in"]) for r in s4)

    ram_gib = env.get("ram_gib_rounded")
    if ram_gib is None:
        ram_display = "`N/A`"
    elif not isinstance(ram_gib, bool) and ram_gib in (31, 32):
        ram_display = f"`{ram_gib} GiB` rounded (`32 GB` host class)"
    else:
        ram_display = f"`{ram_gib} GiB` rounded"

    lines: List[str] = [
        f"# VulnParse-Pin v{ver} — Per-Source Parser, Fusion, Overlay & CMDB Benchmark Report",
        "",
        "> **Plain-English Summary:** Real security teams never rely on a single scanner. This report measures every individual input path in VulnParse-Pin `v" + ver + "` on real Linux hardware—**11 finding parser streams** across 9 scanner/cloud formats, **9-format + cloud OCSF fusion**, **4 governance/VEX/threat-intel overlays**, and all **11 `vpp assets compile` CMDB & cloud inventory compilers**—so engineers can see exact throughput, completeness, memory overhead, and schema validation guarantees for the tools they actually run.",
        "",
        "Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)",
        "",
        "---",
        "",
        "## Hardware & Harness Profile",
        "",
        "| Property | Measured Value |",
        "| :--- | :--- |",
        f"| VulnParse-Pin Version | `{env['vpp_version']}` |",
        f"| Platform & Architecture | `{env['platform_system']} ({env['machine_arch']})` |",
        f"| Python Runtime | `{env['python_version']}` |",
        f"| CPUs / System RAM | `{env['cpu_count']}` CPUs / {ram_display} |",
        f"| Deterministic PRNG Seed | `{env['seed']}` |",
        f"| Rows per Finding Stream | `{env['rows_per_source']:,}` (`{total_s1_rows:,}` total raw findings across `{len(s1)}` streams) |",
        f"| Records per CMDB Compiler | `{env['cmdb_records']:,}` (`{total_cmdb_rows:,}` total asset records across `{len(s4)}` compilers) |",
        "",
        "---",
        "",
        "## 1. Finding Format Parsers (11 Streams Across 9 Formats)",
        "",
        "Each stream runs through `SchemaDetector`, streaming `iter_batches()` parsing/normalization, asset correlation, and DuckDB ingestion:",
        "",
        f"- **100% Auto-Detection & Completeness:** Every single one of the `{len(s1)}` streams matched its expected format (`format_matched: true`) and achieved **`1.0000` extraction completeness** (`{total_s1_rows:,} / {total_s1_rows:,}` raw findings, `0` silent drops).",
        f"- **Throughput Span:** Tabular CSV exports run fastest (`{fastest_parser['source_id']}` at **`{fastest_parser['findings_per_sec']:,.2f}` findings/s**), while XML, SARIF, JSONL, and cloud OCSF streams sustain **`{min_non_csv_rate:,.2f}`–`{max_non_csv_rate:,.2f}` findings/s** with `<= {max_detect_ms:.3f} ms` schema detection.",
        "- **Provenance & Signal Reliability Preserved:** Network probes (`0.80`), cloud CSPM OCSF (`0.85`), credentialed host/DAST (`1.00`), and mixed SARIF container/SAST streams (`0.55..0.90`) retain their exact detection modes and reliability scores through DuckDB ingestion.",
        "",
        "| Source Stream | Detected Format | Input Size (Bytes) | Ingested / Expected | Completeness | Detect (ms) | Parse (s) | DuckDB (s) | Total (s) | Findings/s | MiB/s | Unique | Assets | Modes | Reliability | RSS Delta (MiB) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :---: | ---: |",
    ]

    for row in s1:
        modes_str = ", ".join(row["detection_modes_observed"])
        sr = row["signal_reliability_range"]
        sr_str = f"{sr['min']:.2f}..{sr['max']:.2f}"
        lines.append(
            f"| `{row['source_id']}` | `{row['detected_format']}` | `{row['input_bytes']:,}` "
            f"| `{row['raw_findings_ingested']:,} / {row['raw_findings_expected']:,}` "
            f"| `{row['extraction_completeness']:.4f}` | `{row['schema_detect_ms']:.3f}` "
            f"| `{row['parse_normalize_sec']:.4f}` | `{row['duckdb_ingest_sec']:.4f}` "
            f"| `{row['total_ingest_sec']:.4f}` | `{row['findings_per_sec']:,.2f}` "
            f"| `{row['mib_per_sec']:.3f}` | `{row['unique_findings']:,}` "
            f"| `{row['correlated_assets']:,}` | `{modes_str}` | `{sr_str}` "
            f"| `{row['rss_delta_mib']:.3f}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Cross-Scanner + Cloud OCSF 9-Format Multi-Source Fusion",
            "",
            "To verify that multi-scanner consolidation stays fast and accurate when host, container, web, network, and cloud CSPM (AWS/GCP/Azure OCSF) feeds overlap, Section 2 ingests all 9 formats together into one workspace, runs the full 10-pass v2 DuckDB pipeline (`--profile bod-26-04`), verifies NAT/shadow anti-merge protection, and compacts the DuckDB WAL.",
            "",
            "| Fusion Metric | Verified Value | Operational Meaning |",
            "| :--- | ---: | :--- |",
            f"| Formats Fused Together | `{s2['formats_fused']}` | All 9 supported scanner & cloud OCSF formats unified in one run. |",
            f"| Raw Findings Ingested | `{s2['raw_findings_total']:,}` | Overlapping multi-scanner and cloud detections across shared assets. |",
            f"| Unique Canonical Findings | `{s2['unique_findings']:,}` | Consolidated backlog after deterministic deduplication (`{s2['deduplicated_findings']:,}` cross-scanner fused rows). |",
            f"| Duplicates Collapsed | `{s2['duplicates_collapsed']:,}` (`{s2['dedup_compression_pct']:.1f}%`) | Nearly 9 out of 10 overlapping alerts collapsed automatically without losing provenance. |",
            f"| False Merges (NAT / Shadow Traps) | `{s2['false_merges']}` (`{s2['false_merge_rate']:.4f}`) | Zero distinct hosts behind shared IPs or shadow assets were mistakenly merged. |",
            f"| Cloud Assets Correlated (AWS/GCP/Azure) | `{s2['cloud_assets_correlated']}` (`{s2['cloud_correlation_accuracy']:.4f}`) | 100% accurate correlation between OCSF cloud resource UIDs and host scanner telemetry. |",
            f"| End-to-End Timing (Ingest / Full Pipeline) | `{s2['ingest_sec']:.4f}s` / `{s2['pipeline_sec']:.4f}s` | Sub-second 9-format fusion and full 10-pass scoring/triage/remediation DAG. |",
            f"| Post-Checkpoint WAL Size | `{s2['checkpoint_wal_bytes_after']} B` | DuckDB WAL flushed cleanly to zero bytes after commit. |",
            "",
            "---",
            "",
            "## 3. Governance, VEX & Extended Threat-Intelligence Overlays",
            "",
            "Section 3 benchmarks the four governance and extended threat-intelligence overlays introduced or expanded in `v2.2.0`:",
            "",
            "| Overlay Source | Workload Tested | Measured Latency | Throughput | Security & Governance Verification |",
            "| :--- | :--- | ---: | ---: | :--- |",
            (
                f"| **OpenVEX 0.2.0** (`openvex-0.2.0`) "
                f"| `{s3['openvex-0.2.0']['statements_count']:,}` VEX statements "
                f"| `{s3['openvex-0.2.0']['load_ms']:.3f} ms` "
                f"| `{s3['openvex-0.2.0']['statements_per_sec']:,.2f}` statements/s "
                f"| `conflict_overrides_verified: {s3['openvex-0.2.0']['conflict_overrides_verified']}` (`VEX_CONFLICT_OVERRIDE` blocks unsafe `not_affected` claims) |"
            ),
            (
                f"| **CycloneDX VEX 1.5** (`cyclonedx-vex-1.5`) "
                f"| `{s3['cyclonedx-vex-1.5']['statements_count']:,}` VEX statements "
                f"| `{s3['cyclonedx-vex-1.5']['load_ms']:.3f} ms` "
                f"| `{s3['cyclonedx-vex-1.5']['statements_per_sec']:,.2f}` statements/s "
                f"| PURL / BOM reference matching verified offline |"
            ),
            (
                f"| **GitOps Overlays** (`assets.d/` + `decisions.d/`) "
                f"| `{s3['gitops-overlays']['fragments_count']:,}` YAML fragments (`{s3['gitops-overlays']['rules_and_decisions_loaded']:,}` entries) "
                f"| `{s3['gitops-overlays']['load_ms']:.3f} ms` "
                f"| `{s3['gitops-overlays']['fragments_per_sec']:,.2f}` fragments/s "
                f"| `conflict_detection_verified: {s3['gitops-overlays']['conflict_detection_verified']}` (fail-closed duplicate-ID conflict detection) |"
            ),
            (
                f"| **VulnCheck KEV++ & ENISA EUVD SQLite** (`vulncheck-euvd-sqlite`) "
                f"| `{s3['vulncheck-euvd-sqlite']['records_count']:,}` CVE records "
                f"| build+sign `{s3['vulncheck-euvd-sqlite']['build_and_sign_ms']:.3f} ms`, lookup `{s3['vulncheck-euvd-sqlite']['verify_and_lookup_ms']:.3f} ms` "
                f"| `{s3['vulncheck-euvd-sqlite']['lookups_per_sec']:,.2f}` lookups/s "
                f"| `hmac_verified: {s3['vulncheck-euvd-sqlite']['hmac_verified']}` (HMAC-signed local SQLite cache) |"
            ),
            "",
            "---",
            "",
            "## 4. CMDB & Cloud Inventory Compilers (`vpp assets compile`, 11 Sources)",
            "",
            f"All `{len(s4)}` supported CMDB, EDR, cloud, and discovery inventory formats were tested with `{env['cmdb_records']:,}` records each under both `source=\"auto\"` sniffing and explicit compilation, then validated against the Draft 2020-12 `assets.schema.json` contract:",
            "",
            f"- **11/11 Auto-Detected & Schema-Valid:** Every source compiled `{env['cmdb_records']:,} -> {env['cmdb_records']:,}` valid asset rules in `{max_compile_ms:.3f} ms` or less (ranging from **`{fastest_cmdb['records_per_sec']:,.2f}` records/s** on `{fastest_cmdb['source']}` to **`{slowest_cmdb['records_per_sec']:,.2f}` records/s** on deeply nested `{slowest_cmdb['source']}`).",
            "",
            "| Inventory Source | Auto-Detected As | Input Size (Bytes) | Records In | Rules Out | Compile (ms) | Records/s | Schema Valid |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |",
        ]
    )

    for row in s4:
        lines.append(
            f"| `{row['source']}` | `{row['auto_detected_source']}` | `{row['input_bytes']:,}` "
            f"| `{row['records_in']:,}` | `{row['compiled_rules_out']:,}` "
            f"| `{row['compile_ms']:.3f}` | `{row['records_per_sec']:,.2f}` "
            f"| {'PASS' if row['schema_valid'] else 'FAIL'} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## Reproducing Locally (100% Offline)",
            "",
            "```bash",
            "# Execute the full deterministic per-source benchmark harness offline",
            "python3 benchmarks/bench_per_source.py --json-out per_source_results.json --markdown-out per_source_results.md",
            "",
            "# Compile any supported CMDB or cloud inventory export into validated assets.yaml",
            "vpp assets compile inventory_export.json --source auto -o assets.yaml",
            "",
            "# Ingest multi-scanner + cloud OCSF streams with OpenVEX and GitOps overlays offline",
            "vpp scan scans/trivy.sarif scans/cloud_ocsf.jsonl.gz --assets assets.d/ --decisions decisions.d/ --vex app.openvex.json --profile bod-26-04 --offline --db .vpp.db",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def _render_operational_report(summary: Mapping[str, Any]) -> str:
    ver = summary["vpp_version"]
    ops = summary["operational_closed_loop_simulation"]
    fleet = ops["fleet_15_service_closed_loop"]
    w1 = fleet["wave1"]
    hof = fleet["handoff_export"]
    pre = fleet["pre_patch_gate"]
    patch = fleet["patch_execution"]
    w2 = fleet["wave2_verification"]
    showcase = ops["six_scanner_showcase_cross_reference"]

    lines: List[str] = [
        f"# VulnParse-Pin v{ver} — Operational Closed-Loop Fleet Validation Report",
        "",
        "> **Plain-English Summary:** Static parser tests only prove a tool can read files; they do not prove it can guide an engineering team from discovery through real patching and cryptographic closure proof. This report documents our **Layer 4** closed-loop exercise across **15 isolated services spanning 3 segmented subnets**, demonstrating fail-closed CI blocking before patching (`UNRESOLVED`, exit `2`), surgical dependency remediation on `3` CISA KEV services, and tamper-evident Wave 2 closure verification (`VERIFIED_CLOSED`, exit `0`). It also cross-references the companion 6-scanner Wave 1 -> Wave 2 validation showcase.",
        "",
        "Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)",
        "",
        "---",
        "",
        "## Sanitized 15-Service, 3-Subnet Fleet Topology",
        "",
        "All addresses and hostnames below use strictly **RFC 5737 TEST-NET** documentation CIDRs (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`) and **RFC 2606** `*.example.invalid` names:",
        "",
        "| Subnet Tier & CIDR | Hostname | IP Address | Inventory Status | Role in Exercise | Wave 1 KEVs | Wave 2 KEVs |",
        "| :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
    ]

    for subnet in fleet["subnets"]:
        tier_label = f"{subnet['tier']} (`{subnet['cidr']}`)"
        for svc in subnet["services"]:
            lines.append(
                f"| {tier_label} | `{svc['hostname']}` | `{svc['ip']}` "
                f"| `{svc['inventory_status']}` | {svc['role']} "
                f"| `{svc['wave1_kev_count']}` | `{svc['wave2_kev_count']}` |"
            )

    lines.extend(
        [
            "",
            "---",
            "",
            "## End-to-End Closed-Loop Remediation Walkthrough",
            "",
            "### Stage 1 — Wave 1 Baseline Scan (`fleet-wave1`)",
            "",
            f"- **Asset Accuracy:** Ingested all **`{w1['total_assets']}` distinct services** (`{w1['matched_assets']}` matched inventory assets + `{w1['shadow_assets']}` unmanaged Shadow IT nodes flagged `unmatched_shadow`) with **`{w1['false_merge_rate']:.1f}%` false merges**.",
            f"- **Zero False Positives on Clean Decoys:** All `{w1['clean_decoys_zero_cves']}` clean decoys (`edge-05.example.invalid`, `internal-05.example.invalid`, `data-03.example.invalid`) reported **`0` CVE findings**.",
            f"- **Active KEV Identification:** Surfaced all **`{w1['kev_findings']}` active CISA KEV findings** (`{w1['kev_cve']}`) across `edge-01.example.invalid`, `edge-02.example.invalid`, and `data-01.example.invalid`.",
            "",
            "### Stage 2 — Signed `RemediationHandoff@1.0` Bundle Generation",
            "",
            "Exported a cryptographically signed `agent-pr-bundle` targeting all CISA KEV findings (`--goal clear-kev`) using HMAC-SHA256:",
            "",
            "```bash",
            "vpp export --portable --db .vpp.db --run-id fleet-wave1 \\",
            "  --format agent-pr-bundle --goal clear-kev \\",
            "  --handoff-hmac-env VPP_HANDOFF_HMAC_KEY \\",
            "  --output agent_pr_bundle",
            "```",
            "",
            f"- **Bundle Deliverables:** Generated `handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS` scoped cleanly to **`kev_cleared: {hof['kev_cleared']}`** across **`assets_touched: {hof['assets_touched']}`**.",
            "",
            "### Stage 3 — Pre-Patch Fail-Closed Gate Proof (Negative Control)",
            "",
            "Running handoff verification **before** applying any fixes proves that the CI gate blocks unpatched changes fail-closed:",
            "",
            "```bash",
            "vpp diff --portable --db .vpp.db --base fleet-wave1 --target fleet-wave1 \\",
            "  --verify-handoff agent_pr_bundle/handoff.json \\",
            "  --handoff-hmac-env VPP_HANDOFF_HMAC_KEY \\",
            "  --fail-on handoff-unverified",
            "```",
            "",
            f"- **Verified Pre-Patch Result:** Exited with code **`{pre['exit_code']}`** and status **`{pre['status']}`** (`0/3` targeted KEV findings closed).",
            "",
            "### Stage 4 — Real Service Patch Execution",
            "",
            f"- Remediated `{patch['target_file']}` (upgrading/removing vulnerable `{patch['remediated_dependency']}`) on all 3 KEV-planted services (`edge-01.example.invalid`, `edge-02.example.invalid`, `data-01.example.invalid`).",
            f"- Fresh Wave 2 Trivy SARIF scans confirmed **`{patch['wave2_trivy_cves_on_patched_nodes']}` CVEs** on all 3 patched nodes while the intentionally unpatched non-KEV npm, Python, and data services remained open—proving surgical patch scoping.",
            "",
            "### Stage 5 — Wave 2 Closure Proof (`VERIFIED_CLOSED`) & HMAC Tamper Check",
            "",
            "```bash",
            "vpp diff --portable --db .vpp.db --base fleet-wave1 --target fleet-wave2 \\",
            "  --verify-handoff agent_pr_bundle/handoff.json \\",
            "  --handoff-hmac-env VPP_HANDOFF_HMAC_KEY \\",
            "  --fail-on handoff-unverified",
            "```",
            "",
            "| Closed-Loop Verification Metric | Wave 1 (`fleet-wave1`) | Wave 2 (`fleet-wave2`) | Verdict |",
            "| :--- | :---: | :---: | :--- |",
            f"| Total Distinct Assets (`matched` / `unmatched_shadow`) | `{w1['total_assets']}` (`{w1['matched_assets']}` / `{w1['shadow_assets']}`) | `{w2['total_assets']}` (`{w2['matched_assets']}` / `{w2['shadow_assets']}`) | All 15 nodes accounted for (`0%` false merges) |",
            f"| Active CISA KEV Findings (`{w1['kev_cve']}`) | `{w2['kev_findings_before']}` | `{w2['kev_findings_after']}` | 100% of targeted KEVs closed |",
            f"| New `P1` or CISA KEV Regressions on Touched Assets | — | `{w2['new_p1_or_kev_regressions']}` | Zero regressions introduced |",
            f"| Handoff Gate Status (`--fail-on handoff-unverified`) | `{pre['status']}` (exit `{pre['exit_code']}`) | **`{w2['status']}`** (exit `{w2['exit_code']}`) | Fail-closed before patch; verified pass after patch |",
            "| Wrong HMAC Key Tamper Check | — | Non-zero exit (rejected) | Cryptographic signature mismatch fails closed |",
            "",
            "---",
            "",
            "## Verified Fail-Closed Negative-Control Matrix",
            "",
            "A remediation verification gate is only trustworthy if it rejects incomplete fixes, regressions, dropped assets, stale waivers, and conflicting vendor VEX claims. The following negative controls are verified in VulnParse-Pin `v" + ver + "`:",
            "",
            "| Control / Status | Relevant Flag | CI Exit Code | Fail-Closed Behavior Verified |",
            "| :--- | :--- | :---: | :--- |",
        ]
    )

    for nc in fleet["negative_controls_verified"]:
        lines.append(
            f"| `{nc['control']}` | `{nc['gate_flag']}` | `{nc['expected_exit_code']}` | {nc['behavior']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## Companion Cross-Reference: 6-Scanner Live Wave 1 -> Wave 2 Showcase",
            "",
            "For an interactive walkthrough showing full multi-scanner fusion (Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, and Greenbone/OpenVAS), stale-waiver invalidation, Pre-KEV early warnings, and an offline zero-CDN HTML remediation simulator, see `examples/validation-reports/README.md` (`examples/validation-reports/sanitized_metrics_summary.json`):",
            "",
            "| Showcase Metric | Verified Value |",
            "| :--- | :--- |",
            f"| Sanitized Showcase Topology | `{showcase['network_cidr']}` (`{showcase['assets_total']}` assets: `{showcase['assets_matched']}` managed, `{showcase['assets_shadow']}` Shadow IT) |",
            f"| Raw Scanner Evidence -> Deduplicated Backlog | `{showcase['raw_evidence_rows']}` raw rows -> `{showcase['wave1_findings']}` Wave 1 / `{showcase['wave2_findings']}` Wave 2 unique findings (`{showcase['wave2_cve_findings']}` CVEs + `{showcase['wave2_exposure_findings']}` exposures) |",
            f"| Minimum-Patch-Set Compression | `{showcase['wave2_findings']}` Wave 2 findings collapsed into **`{showcase['remediation_action_count']}` ranked remediation actions** |",
            f"| Top 3 Actions Impact (`--top 3`) | Resolves **`{showcase['top_3_findings_resolved']}` findings** and clears **`{showcase['top_3_risk_reduction_pct']:.1f}%`** of operational risk |",
            f"| Clear-KEV Goal Impact (`--goal clear-kev`) | Just **`{showcase['clear_kev_actions']}` container rebuilds** resolve `{showcase['clear_kev_findings_resolved']}` findings, clear **`100%` of KEVs** (`{showcase['wave2_kev_findings']} -> {showcase['clear_kev_remaining_kevs']}`), and cut `{showcase['clear_kev_risk_reduction_pct']:.2f}%` risk |",
            f"| Stale-Assumption Gate (`--fail-on stale-assumption`) | Automatically invalidated **`{showcase['stale_assumptions_invalidated']}` stale waivers** and exited **`{showcase['stale_assumption_exit_code']}`** |",
            f"| Cryptographic `RunManifest` Proof (`vpp verify`) | **`{showcase['runmanifest_verify_status']}`** (100% offline) |",
            "",
        ]
    )
    return "\n".join(lines)


def _render_scaling_report(summary: Mapping[str, Any]) -> str:
    ver = summary["vpp_version"]
    scaling = summary["lifecycle_scaling_benchmarks"]
    env = scaling["environment"]
    points = scaling["scale_points"]
    pt_1m = points[-1]

    lines: List[str] = [
        f"# VulnParse-Pin v{ver} — 32 GB Full-Lifecycle Scaling Benchmark Report (Layer 3)",
        "",
        "> **Plain-English Summary:** Many vulnerability tools publish ingest-only speeds that ignore enrichment, prioritization, database compaction, reporting, and diffing. **Layer 3** tests the **entire end-to-end `vpp` lifecycle**—from Wave 1 multi-scanner ingestion through WAL checkpointing, `RemediationHandoff@1.0` contract creation, read-only paged UI/MCP queries, two-phase Decision Defense Dossier rendering, and Wave 2 closure verification—up to **`1,000,000` raw findings** on a single **32 GB Linux host**.",
        "",
        "Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)",
        "",
        "---",
        "",
        "## Test Harness & 6-Stage Lifecycle Coverage",
        "",
        f"Each scale point (`250,000`, `500,000`, `1,000,000` raw findings) ran in a fresh isolated subprocess on a single **{env['ram_gib_class']} GB Linux host** (`{env['kernel_family']} {env['machine_arch']}`, Python `{env['python_version']}`, `{env['cpu_count']}` CPUs) under `--profile {env['profile']}`:",
        "",
        "1. **Wave 1 Full Pipeline:** Multi-scanner ingestion, offline enrichment snapshot hydration, and the complete pass DAG (`ACI@3.0`, `Scoring@3.0`, `Triage@2.0`, `Remediation@1.0`).",
        "2. **Post-Commit DuckDB WAL Checkpoint:** `VppDatabase.checkpoint()` flushing the write-ahead log cleanly back to `0 B`.",
        "3. **`RemediationHandoff@1.0` Contract Generation:** Selecting and sealing a verifiable remediation handoff bundle.",
        "4. **Read-Only Paged Query (`RO Query`):** Simulating interactive `vpp gui` and `vpp mcp` pagination latency against the live `.vpp.db` file.",
        "5. **Decision Defense Dossier Rendering:** Generating both `dossier.md` and `dossier.html` from DuckDB.",
        "6. **Wave 2 Diff & Closure Verification:** Running `DiffEngine` to confirm `VERIFIED_CLOSED` across thousands of targeted findings.",
        "",
        "---",
        "",
        "## Measured Full-Lifecycle Scaling Telemetry (`250k -> 500k -> 1M` Raw Findings)",
        "",
        "| Scale (Raw) | Unique Findings | Assets (Shadow) | Wave 1 (s) | Checkpoint | Handoff (Closed) | RO Query (ms) | Render (s) | Diff Verify | Peak RSS (MiB) | `.vpp.db` (MiB) |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for pt in points:
        lines.append(
            f"| **{pt['raw_findings']:,}** | `{pt['unique_findings']:,}` "
            f"| `{pt['total_assets']:,}` (`{pt['shadow_assets']:,}`) "
            f"| `{pt['wave1_sec']:.3f}s` "
            f"| `{pt['checkpoint_sec']:.4f}s` (`WAL {pt['wal_bytes_before']} -> {pt['wal_bytes_after']} B`) "
            f"| `{pt['handoff_sec']:.3f}s` (`{pt['handoff_closed_findings']:,}` closed) "
            f"| `{pt['ro_query_ms']:.2f} ms` "
            f"| `{pt['render_sec']:.3f}s` "
            f"| `{pt['diff_verify_sec']:.3f}s` (`{pt['diff_verify_status']}`) "
            f"| `{pt['peak_rss_mib']:,.2f}` "
            f"| `{pt['db_size_mib']:.2f}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## Derived Efficiency & Capacity Takeaways",
            "",
            "The table below derives throughput, deduplication compression, and storage density directly from the measured telemetry above:",
            "",
            "| Scale (Raw) | Wave 1 Throughput (raw/s) | Dedup Compression | Sum of 6 Measured Stages | Peak RSS (GiB) | Storage per Unique Finding |",
            "| ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for pt in points:
        raw_n = int(pt["raw_findings"])
        uniq_n = int(pt["unique_findings"])
        w1_rate = float(raw_n) / float(pt["wave1_sec"])
        dedup_pct = (1.0 - (float(uniq_n) / float(raw_n))) * 100.0
        total_stage_sec = (
            float(pt["wave1_sec"])
            + float(pt["checkpoint_sec"])
            + float(pt["handoff_sec"])
            + (float(pt["ro_query_ms"]) / 1000.0)
            + float(pt["render_sec"])
            + float(pt["diff_verify_sec"])
        )
        rss_gib = float(pt["peak_rss_mib"]) / 1024.0
        kib_per_uniq = (float(pt["db_size_mib"]) * 1024.0) / float(uniq_n)
        lines.append(
            f"| **{raw_n:,}** | `{w1_rate:,.2f}` | `{dedup_pct:.2f}%` "
            f"| `{total_stage_sec:.2f}s` | `{rss_gib:.2f} GiB` | `{kib_per_uniq:.2f} KiB` |"
        )

    lines.extend(
        [
            "",
            "### Practical Operational Guidance",
            "",
            f"- **Comfortable Single-Host Headroom:** Even at `1,000,000` raw findings (`{pt_1m['unique_findings']:,}` unique), Peak RSS stays at **`{pt_1m['peak_rss_mib']:,.2f} MiB` (`{pt_1m['peak_rss_mib'] / 1024.0:.2f} GiB`)**, leaving roughly `20 GiB` of free memory on a `32 GB` workstation or CI runner.",
            f"- **Fast Interactive & Reporting Ergonomics:** Read-only paged inspection stays responsive at **`{pt_1m['ro_query_ms']:.2f} ms`**, and full Markdown + HTML Decision Defense Dossier rendering finishes in **`{pt_1m['render_sec']:.3f}s`** at million-row scale.",
            f"- **Compact, Portable Workspace Storage:** The entire single-file `.vpp.db` database weighs **`{pt_1m['db_size_mib']:.2f} MiB`** at `1,000,000` raw findings, with DuckDB WAL files compacted cleanly back to **`0 B`** in `<= 0.0011s` so artifacts can be archived or copied safely.",
            "- **Running on Smaller Hosts (`4-8 GB` RAM):** Set `VPP_DUCKDB_MEMORY_LIMIT` (for example `2GB`) and `VPP_DUCKDB_THREADS` to cap DuckDB's buffer pool deterministically in constrained CI containers.",
            "",
            "---",
            "",
            "## Reproducing Locally (100% Offline)",
            "",
            "```bash",
            "# Reproduce all three full-lifecycle scaling points on a 32 GB Linux host",
            "python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --findings 500000 --findings 1000000 --profile bod-26-04",
            "",
            "# Run a memory-bounded 250k lifecycle check on a smaller 8 GB runner",
            "VPP_DUCKDB_MEMORY_LIMIT=2GB VPP_DUCKDB_THREADS=4 python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --profile bod-26-04",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# End-to-End Generator & CLI Entrypoint
# ---------------------------------------------------------------------------


def _load_per_source_telemetry(
    *,
    per_source_json: Optional[Path],
    run_per_source: bool,
    output_dir: Path,
) -> Dict[str, Any]:
    if per_source_json is not None and run_per_source:
        raise ValueError("--per-source-json cannot be combined with --run-per-source.")

    if per_source_json is not None:
        return _read_strict_json(Path(per_source_json), label="per-source telemetry JSON")

    if run_per_source:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from benchmarks.bench_per_source import run_per_source_benchmarks

        payload = run_per_source_benchmarks()
        if not isinstance(payload, dict):
            raise ValueError("run_per_source_benchmarks() did not return a dict payload")
        _assert_finite_tree(payload, "run_per_source_benchmarks")
        return payload

    # Idempotent offline reuse: check target output_dir first, then committed default bundle
    for candidate in (
        Path(output_dir) / "sanitized_v22_benchmark_summary.json",
        DEFAULT_OUTPUT_DIR / "sanitized_v22_benchmark_summary.json",
    ):
        if os.path.lexists(str(candidate)):
            existing = _read_strict_json(candidate, label="existing v2.2 benchmark summary")
            embedded = existing.get("per_source_benchmarks")
            if isinstance(embedded, dict):
                return embedded

    raise ValueError(
        "No per-source benchmark telemetry found. Pass --per-source-json PATH, "
        "pass --run-per-source to execute benchmarks/bench_per_source.py, or ensure "
        "examples/v22-accuracy-and-scale-reports/sanitized_v22_benchmark_summary.json exists."
    )


def generate_v22_validation_reports(
    *,
    scorecard_path: Path = DEFAULT_SCORECARD_PATH,
    per_source_json: Optional[Path] = None,
    run_per_source: bool = False,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> Dict[str, Any]:
    """Generate, pre-verify, atomically write (0o644), and post-verify all 6 v2.2.0 report files."""
    sc_path = Path(scorecard_path)
    out_path = Path(output_dir)
    _assert_no_symlink_components(out_path, label="output_dir")

    scorecard = _read_strict_json(sc_path, label="accuracy_scorecard.json")
    per_source = _load_per_source_telemetry(
        per_source_json=per_source_json,
        run_per_source=run_per_source,
        output_dir=out_path,
    )
    showcase_xref = _extract_showcase_cross_reference(DEFAULT_SHOWCASE_SUMMARY_PATH)
    vpp_version = _extract_canonical_version(REPO_ROOT)

    summary = _build_summary_payload(
        vpp_version=vpp_version,
        scorecard=scorecard,
        per_source=per_source,
        showcase_xref=showcase_xref,
    )
    _assert_finite_tree(summary, "summary")
    _assert_scorecard_parity(summary, scorecard)
    _assert_per_source_integrity(summary)
    _assert_operational_and_scaling_integrity(summary)

    summary_json_text = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n"
    deliverables: Dict[str, str] = {
        "README.md": _render_readme(summary),
        "accuracy_validation_report.md": _render_accuracy_report(summary),
        "per_source_benchmark_report.md": _render_per_source_report(summary),
        "operational_closed_loop_simulation_report.md": _render_operational_report(summary),
        "lifecycle_scaling_benchmark_report.md": _render_scaling_report(summary),
        "sanitized_v22_benchmark_summary.json": summary_json_text,
    }

    # Pre-flight fail-closed checks BEFORE writing to output_dir
    assert_zero_sensitive_markers(summary_json_text, label="sanitized_v22_benchmark_summary.json")
    for jpath, val in _iter_json_strings(summary):
        assert_zero_sensitive_markers(
            val,
            label=f"sanitized_v22_benchmark_summary.json:{jpath}",
        )
    for fname in MARKDOWN_REPORT_FILENAMES:
        md_text = deliverables[fname]
        assert_zero_sensitive_markers(md_text, label=fname)
        assert_balanced_markdown_fences(md_text, label=fname)
        assert_relative_links_exist(
            out_path / fname,
            md_text,
            in_memory_files=deliverables.keys(),
        )

    _write_bundle_transactional(out_path, deliverables)
    return verify_generated_report_bundle(out_path, scorecard_path=sc_path)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate and verify the sanitized VulnParse-Pin v2.2.0 accuracy, "
            "per-source, operational closed-loop, and scaling report pack."
        ),
    )
    parser.add_argument(
        "--scorecard",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help="Path to benchmarks/accuracy/accuracy_scorecard.json.",
    )
    parser.add_argument(
        "--per-source-json",
        type=Path,
        default=None,
        help="Optional path to pre-captured per-source telemetry JSON from benchmarks/bench_per_source.py.",
    )
    parser.add_argument(
        "--run-per-source",
        action="store_true",
        default=False,
        help="Execute benchmarks/bench_per_source.py fresh instead of reusing embedded telemetry.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Destination directory for the 6 sanitized report files.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        default=False,
        help="Run all fail-closed sanitization, fence, link, mode, and scorecard parity checks without rewriting.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.verify_only:
        if args.per_source_json is not None or args.run_per_source:
            parser.error("--verify-only cannot be combined with --per-source-json or --run-per-source.")
        summary = verify_generated_report_bundle(args.output_dir, scorecard_path=args.scorecard)
        print(
            f"[PASS] Verified all {len(REPORT_FILENAMES)} sanitized v{summary['vpp_version']} "
            f"validation report files in {args.output_dir}."
        )
        return 0

    if args.per_source_json is not None and args.run_per_source:
        parser.error("--per-source-json cannot be combined with --run-per-source.")

    summary = generate_v22_validation_reports(
        scorecard_path=args.scorecard,
        per_source_json=args.per_source_json,
        run_per_source=args.run_per_source,
        output_dir=args.output_dir,
    )
    ps = summary["per_source_benchmarks"]
    print(
        f"[OK] Generated and verified {len(REPORT_FILENAMES)} v{summary['vpp_version']} report files in "
        f"{args.output_dir} (finding_sources={len(ps['finding_sources'])}, "
        f"cmdb_compilers={len(ps['cmdb_compilers'])}, "
        f"overall_gates_passed={summary['accuracy_validation']['overall_gates']['passed']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
