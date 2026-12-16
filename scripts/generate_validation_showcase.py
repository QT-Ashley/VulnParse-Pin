# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley
"""Generate the sanitized 6-scanner VulnParse-Pin v2.1.0 validation showcase.

This script stages ``samples/operational_v21/`` into an isolated temporary
workspace, deterministically sanitizes lab infrastructure markers (RFC 1918
IPs, ephemeral container FQDNs, host/container paths, lab emails/domains,
OAuth client IDs, demo secrets, scan UUIDs, and raw HTML/Markdown injection
payloads in scanner prose), executes the real offline Wave 1 -> Wave 2
``vpp`` pipeline, verifies all 10 rendered artifacts fail-closed against
every sanitization and truthfulness gate, and atomically writes the bundle
into ``examples/validation-reports/``.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import html
from html.parser import HTMLParser
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple
from xml.parsers import expat

from lxml import etree as lxml_etree

REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from vulnparse_pin import __version__ as _VPP_VERSION
from vulnparse_pin.cli.args import SUBCOMMANDS, build_parser
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.ui_app import WORKBENCH_BRAND_SVG, _WORKBENCH_JS
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import get_run_summary_counts

DEFAULT_CORPUS_DIR = REPO_ROOT / "samples" / "operational_v21"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "examples" / "validation-reports"

SHOWCASE_FILENAMES: Tuple[str, ...] = (
    "README.md",
    "executive_validation_report.md",
    "wave2_executive_roadmap.md",
    "wave2_executive_roadmap.html",
    "wave2_decision_dossier.md",
    "wave2_decision_dossier.html",
    "wave1_to_wave2_diff.md",
    "qbr_simulation_clear_kev.md",
    "wave2_remediation_simulator.html",
    "sanitized_metrics_summary.json",
)

_REQUIRED_CORPUS_FILES: Tuple[str, ...] = (
    "assets.lab.yaml",
    "decisions.lab.yaml",
    "nmap_lab_targets.xml",
    "openvas_lab_targets.xml",
    "trivy_edge_api.sarif",
    "grype_edge_api.sarif",
    "trivy_internal_svc.sarif",
    "trivy_juice_shop.sarif",
    "opengrep_edge_sast.sarif",
    "nuclei_wave1.jsonl",
    "nuclei_wave2.jsonl",
    "intel_wave1/kev.json",
    "intel_wave1/epss.csv",
    "intel_wave1/epss_mid.csv",
    "intel_wave1/nvd.json",
    "intel_wave1/exploitdb.csv",
    "intel_wave2/kev.json",
    "intel_wave2/epss.csv",
    "intel_wave2/nvd.json",
    "intel_wave2/exploitdb.csv",
)

_EDGE_API_IP = "198.51.100.10"
_INTERNAL_SVC_IP = "198.51.100.20"
_JUICE_SHOP_IP = "198.51.100.30"
_DVWA_IP = "198.51.100.31"
_SHADOW_ROGUE_IP = "198.51.100.99"

# ---------------------------------------------------------------------------
# Pre-ingestion deterministic sanitization rules (VAL-02, VAL-04 .. VAL-08)
# ---------------------------------------------------------------------------

_COMPOSE_FQDN_RE = re.compile(
    r"vpp-lab-capture-(?:samples|openvas)-[0-9-]+-"
    r"(edge-api|internal-svc|shadow-rogue|juice-shop|dvwa)-1"
    r"\.vpp-lab-capture-[a-z0-9-]+_vpp-isolated",
    re.IGNORECASE,
)
_COMPOSE_GENERIC_RE = re.compile(
    r"vpp-lab-capture-[a-z0-9._-]+(?:_vpp-isolated)?",
    re.IGNORECASE,
)
_OPENVAS_LABEL_RE = re.compile(
    r"vpp-lab-openvas-(config|target|task)\b",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)

# Exact 1-to-1 RFC 5737 TEST-NET-2 mappings (CIDR before bare IPs)
_EXACT_IP_SUBS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![\d.])172\.28\.20\.0/24(?![\d.])"), "198.51.100.20/32"),
    (re.compile(r"(?<![\d.])172\.28\.10\.10(?![\d.])"), _EDGE_API_IP),
    (re.compile(r"(?<![\d.])172\.28\.20\.20(?![\d.])"), _INTERNAL_SVC_IP),
    (re.compile(r"(?<![\d.])172\.28\.30\.10(?![\d.])"), _JUICE_SHOP_IP),
    (re.compile(r"(?<![\d.])172\.28\.30\.20(?![\d.])"), _DVWA_IP),
    (re.compile(r"(?<![\d.])172\.28\.99\.99(?![\d.])"), _SHADOW_ROGUE_IP),
    (re.compile(r"(?<![\d.])172\.28\.0\.2(?![\d.])"), "198.51.100.2"),
    (re.compile(r"(?<![\d.])192\.168\.99\.100(?![\d.])"), "198.51.100.40"),
    (re.compile(r"(?<![\d.])127\.0\.0\.1(?![\d.])"), "198.51.100.41"),
    (re.compile(r"(?<![\d.])10\.0\.0\.0(?![\d.])"), "198.51.100.0"),
)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_FALLBACK_PRIVATE_IP_SUBS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(rf"(?<![\d.])10\.{_OCTET}\.{_OCTET}\.{_OCTET}(?![\d.])"), "198.51.100.50"),
    (
        re.compile(rf"(?<![\d.])172\.(?:1[6-9]|2\d|3[01])\.{_OCTET}\.{_OCTET}(?![\d.])"),
        "198.51.100.51",
    ),
    (re.compile(rf"(?<![\d.])192\.168\.{_OCTET}\.{_OCTET}(?![\d.])"), "198.51.100.52"),
    (re.compile(rf"(?<![\d.])127\.{_OCTET}\.{_OCTET}\.{_OCTET}(?![\d.])"), "198.51.100.41"),
    (re.compile(rf"(?<![\d.])169\.254\.{_OCTET}\.{_OCTET}(?![\d.])"), "198.51.100.53"),
    (re.compile(r"(?<![\d.])0\.0\.0\.0(?![\d.])"), "198.51.100.54"),
)

_IPV6_LOCAL_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:fe80:[0-9a-fA-F:]+|fc[0-9a-fA-F]{2}:[0-9a-fA-F:]+"
    r"|fd[0-9a-fA-F]{2}:[0-9a-fA-F:]+|::1)(?![0-9a-fA-F:])",
    re.IGNORECASE,
)

_LOCALHOST_URL_RE = re.compile(r"https?://localhost(?::(\d+))?", re.IGNORECASE)
_PENGUIN_URL_RE = re.compile(
    r"https?://penguin\.termina\.linux\.test(?::(\d+))?",
    re.IGNORECASE,
)
_PENGUIN_HOST_RE = re.compile(r"penguin\.termina\.linux\.test", re.IGNORECASE)
_LOCALHOST_WORD_RE = re.compile(r"\blocalhost\b", re.IGNORECASE)

_PATH_SUBS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"file:///targets-ro/(edge-api|internal-svc|juice-shop)/?", re.IGNORECASE),
        r"app/\1/",
    ),
    (re.compile(r"file:///usr/bin/\.\./share/nmap/nmap\.xsl", re.IGNORECASE), "nmap.xsl"),
    (re.compile(r"file://[^\s\"'<>),;]+", re.IGNORECASE), "redacted-file-uri"),
    (re.compile(r"/targets-ro/(edge-api|internal-svc|juice-shop)"), r"app/\1"),
    (re.compile(r"/tmp/vpp-lab/captured/"), "scans/"),
    (re.compile(r"/opt/scanner-cache/nuclei-templates/"), "templates/"),
    (re.compile(r"/srv/edge-api/"), "app/edge-api/"),
    (re.compile(r"/usr/local/bin/python3?\b"), "python3"),
    (re.compile(r"/usr/bin/\.\./share/nmap/nmap\.xsl"), "nmap.xsl"),
    (re.compile(r"/etc/sysctl\.conf\b"), "sysctl.conf"),
    (re.compile(r"opt\.scanner-cache\.opengrep-rules\.", re.IGNORECASE), "sast.rules."),
    (re.compile(r"opt\.scanner-cache\.", re.IGNORECASE), "scanner.cache."),
    (
        re.compile(
            r"(?<![A-Za-z0-9_.:/-])/(?:tmp|opt|targets-ro|home|Users|srv|var|etc|usr|root|mnt)/([^\s\"'<>),;]+)",
            re.IGNORECASE,
        ),
        r"redacted-path/\1",
    ),
)

_DOMAIN_SECRET_SUBS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"@vpp\.lab\b", re.IGNORECASE), "@secops.example.invalid"),
    (re.compile(r"\.lab\.vpp\b", re.IGNORECASE), ".example.invalid"),
    (
        re.compile(r"donotreply@owasp-juice\.shop\b", re.IGNORECASE),
        "noreply@juice-shop.example.invalid",
    ),
    (
        re.compile(r"(?:[A-Za-z0-9-]+\.)*owasp-juice\.shop\b", re.IGNORECASE),
        "juice-shop.example.invalid",
    ),
    (
        re.compile(r"[0-9]{6,}-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com\b", re.IGNORECASE),
        "redacted-oauth-client.example.invalid",
    ),
    (re.compile(r"vpp-lab-demo-insecure-secret-998877"), "REDACTED_DEMO_SECRET"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?\b"),
        "REDACTED_JWT",
    ),
)

_EVENT_HANDLER_RE = re.compile(
    r"\bon[a-z]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s<>`]+)",
    re.IGNORECASE,
)
_EVENT_HANDLER_BARE_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_DANGEROUS_URI_RE = re.compile(
    r"(?:"
    r"j[\s\x00-\x1f]*a[\s\x00-\x1f]*v[\s\x00-\x1f]*a[\s\x00-\x1f]*"
    r"s[\s\x00-\x1f]*c[\s\x00-\x1f]*r[\s\x00-\x1f]*i[\s\x00-\x1f]*"
    r"p[\s\x00-\x1f]*t[\s\x00-\x1f]*:"
    r"|"
    r"d[\s\x00-\x1f]*a[\s\x00-\x1f]*t[\s\x00-\x1f]*a[\s\x00-\x1f]*:"
    r"[\s\x00-\x1f]*t[\s\x00-\x1f]*e[\s\x00-\x1f]*x[\s\x00-\x1f]*t"
    r"[\s\x00-\x1f]*/[\s\x00-\x1f]*h[\s\x00-\x1f]*t[\s\x00-\x1f]*m[\s\x00-\x1f]*l"
    r")",
    re.IGNORECASE,
)
_FENCE_CHARS_RE = re.compile(r"```+|~~~+")

_MARKDOWN_DANGEROUS_TAGS: FrozenSet[str] = frozenset(
    {
        "svg",
        "script",
        "textarea",
        "iframe",
        "object",
        "embed",
        "math",
        "style",
        "details",
        "template",
        "base",
        "noscript",
        "xmp",
        "applet",
        "frame",
        "frameset",
        "noembed",
        "noframes",
        "plaintext",
    }
)
_HTML_DANGEROUS_TAGS: FrozenSet[str] = frozenset(
    {
        "svg",
        "textarea",
        "iframe",
        "object",
        "embed",
        "math",
        "template",
        "base",
        "noscript",
        "xmp",
        "applet",
        "frame",
        "frameset",
        "noembed",
        "noframes",
        "plaintext",
        "image",
        "portal",
        "fencedframe",
        "bgsound",
        "marquee",
        "keygen",
    }
)
_HTML_EXTERNAL_ATTR_RULES: Dict[Tuple[str, str], str] = {
    ("script", "src"): "external_script_src",
    ("link", "href"): "external_link_href",
    ("img", "src"): "external_img_src",
    ("a", "href"): "external_anchor_href",
    ("area", "href"): "external_area_href",
    ("input", "src"): "external_input_src",
    ("body", "background"): "external_body_background",
    ("table", "background"): "external_table_background",
    ("td", "background"): "external_td_background",
    ("th", "background"): "external_th_background",
    ("blockquote", "cite"): "external_blockquote_cite",
    ("q", "cite"): "external_q_cite",
    ("del", "cite"): "external_del_cite",
    ("ins", "cite"): "external_ins_cite",
    ("video", "src"): "external_media_src",
    ("audio", "src"): "external_media_src",
    ("source", "src"): "external_media_src",
    ("track", "src"): "external_media_src",
    ("video", "poster"): "external_media_poster",
    ("form", "action"): "external_form_action",
}
_HTML_GLOBAL_EXTERNAL_ATTRS: Dict[str, str] = {
    "src": "external_global_src",
    "href": "external_global_href",
    "xlink:href": "external_global_xlink_href",
    "action": "external_global_action",
    "formaction": "external_formaction",
    "srcset": "external_srcset",
    "imagesrcset": "external_imagesrcset",
    "ping": "external_ping",
    "poster": "external_global_poster",
    "background": "external_global_background",
    "cite": "external_global_cite",
    "data": "external_global_data",
    "codebase": "external_global_codebase",
    "archive": "external_global_archive",
    "classid": "external_global_classid",
    "longdesc": "external_global_longdesc",
    "manifest": "external_global_manifest",
    "profile": "external_global_profile",
    "usemap": "external_global_usemap",
    "icon": "external_global_icon",
    "dynsrc": "external_global_dynsrc",
    "lowsrc": "external_global_lowsrc",
}


def _consume_amp_entity_token(text: str, pos: int) -> Optional[int]:
    """Consume one ampersand-encoding token after '&' ('amp[;]', '#0*38[;]', or '#x0*26[;]')."""
    n = len(text)
    if pos >= n:
        return None
    if text[pos : pos + 3].lower() == "amp":
        nxt = pos + 3
        if nxt < n and text[nxt] == ";":
            nxt += 1
        return nxt
    if text[pos] == "#":
        if (pos + 1) < n and text[pos + 1] in ("x", "X"):
            j = pos + 2
            start = j
            while j < n and text[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > start:
                digits = text[start:j].lstrip("0") or "0"
                if digits.lower() == "26":
                    if j < n and text[j] == ";":
                        j += 1
                    return j
        else:
            j = pos + 1
            start = j
            while j < n and text[j].isdigit():
                j += 1
            if j > start:
                digits = text[start:j].lstrip("0") or "0"
                if digits == "38":
                    if j < n and text[j] == ";":
                        j += 1
                    return j
    return None


def _decode_angle_and_numeric_entities_once(text: str) -> str:
    """Deterministically decode angle/colon/slash/whitespace/numeric HTML character references."""
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "&":
            out.append(ch)
            i += 1
            continue
        rem = text[i + 1 :]
        rem_low = rem.lower()
        # Unwrap arbitrarily deep &amp; / &#38; / &#x26; chains before any HTML5/numeric entity in O(N)
        first_amp = _consume_amp_entity_token(text, i + 1)
        if first_amp is not None:
            after_amp = first_amp
            while True:
                chained = _consume_amp_entity_token(text, after_amp)
                if chained is None:
                    break
                after_amp = chained
            tail_slice = text[after_amp : after_amp + 36]
            if tail_slice and (
                tail_slice[0] in ("#", "&")
                or html.unescape("&" + tail_slice) != ("&" + tail_slice)
            ):
                out.append("&")
                i = after_amp
                continue
        # Decode any stdlib HTML5 named entity (&name;) whose unescaped value is pure ASCII
        if i + 2 < n and text[i + 1].isascii() and text[i + 1].isalpha():
            semi_idx = text.find(";", i + 2, min(n, i + 35))
            if semi_idx != -1:
                entity_tok = text[i : semi_idx + 1]
                if entity_tok[1:-1].isascii() and entity_tok[1:-1].isalnum():
                    unesc = html.unescape(entity_tok)
                    if unesc != entity_tok and all(ord(c) < 128 for c in unesc):
                        cleaned_unesc = "".join(
                            c if (ord(c) >= 0x20 or c in ("\t", "\n", "\r")) else " "
                            for c in unesc
                        )
                        out.append(cleaned_unesc)
                        i = semi_idx + 1
                        continue
        if rem_low.startswith("lt"):
            j = i + 3
            if j < n and text[j] == ";":
                j += 1
            out.append("<")
            i = j
            continue
        if rem_low.startswith("gt"):
            j = i + 3
            if j < n and text[j] == ";":
                j += 1
            out.append(">")
            i = j
            continue
        if rem_low.startswith("colon"):
            j = i + 6
            if j < n and text[j] == ";":
                out.append(":")
                i = j + 1
                continue
            if j >= n or not (text[j].isascii() and text[j].isalpha()):
                out.append(":")
                i = j
                continue
        if rem_low.startswith("sol"):
            j = i + 4
            if j < n and text[j] == ";":
                out.append("/")
                i = j + 1
                continue
            if j >= n or not (text[j].isascii() and text[j].isalpha()):
                out.append("/")
                i = j
                continue
        if rem_low.startswith("tab"):
            j = i + 4
            if j < n and text[j] == ";":
                out.append("\t")
                i = j + 1
                continue
        if rem_low.startswith("newline"):
            j = i + 8
            if j < n and text[j] == ";":
                out.append("\n")
                i = j + 1
                continue
        if rem_low.startswith("#x"):
            j = i + 3
            start_digits = j
            while j < n and text[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > start_digits:
                code = int(text[start_digits:j], 16)
                if j < n and text[j] == ";":
                    j += 1
                if 0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                    out.append(chr(code))
                else:
                    out.append(" ")
                i = j
                continue
        if rem.startswith("#"):
            j = i + 2
            start_digits = j
            while j < n and text[j].isdigit():
                j += 1
            if j > start_digits:
                code = int(text[start_digits:j], 10)
                if j < n and text[j] == ";":
                    j += 1
                if 0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                    out.append(chr(code))
                else:
                    out.append(" ")
                i = j
                continue
        out.append(ch)
        i += 1
    return "".join(out)


_RESIDUAL_NESTED_AMP_RE = re.compile(
    r"&(?:amp|#0*38|#x0*26);?(?:amp|lt|gt|colon|sol|num|bsol|tab|newline|#x[0-9a-f]+|#\d+)(?:;|(?![a-z0-9]))",
    re.IGNORECASE,
)


def _decode_angle_and_numeric_entities(text: str, *, max_rounds: int = 64) -> str:
    cur = text
    for _ in range(max_rounds):
        nxt = _decode_angle_and_numeric_entities_once(cur)
        if nxt == cur:
            break
        cur = nxt
    if _RESIDUAL_NESTED_AMP_RE.search(cur):
        cur = _RESIDUAL_NESTED_AMP_RE.sub("[sanitized-entity]", cur)
    return cur


class _ProseHtmlNeutralizer(HTMLParser):
    """HTMLParser that replaces every HTML/XML tag, comment, declaration, and PI in prose."""

    CDATA_CONTENT_ELEMENTS = ()

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        self.parts.append("[sanitized-html]")

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        self.parts.append("[sanitized-html]")

    def handle_endtag(self, tag: str) -> None:
        self.parts.append("[sanitized-html]")

    def handle_comment(self, data: str) -> None:
        self.parts.append("[sanitized-html]")

    def handle_decl(self, decl: str) -> None:
        self.parts.append("[sanitized-html]")

    def handle_pi(self, data: str) -> None:
        self.parts.append("[sanitized-html]")

    def unknown_decl(self, data: str) -> None:
        self.parts.append("[sanitized-html]")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_entityref(self, name: str) -> None:
        if name.lower() in ("lt", "gt"):
            self.parts.append(" ")
        else:
            self.parts.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.parts.append(" ")


def _is_html_tag_opener(text: str, idx: int) -> bool:
    """Return True when text[idx] == '<' starts an HTML/XML tag, declaration, or PI (not math '< 5')."""
    n = len(text)
    nxt = idx + 1
    if nxt >= n:
        return False
    c1 = text[nxt]
    if c1.isascii() and c1.isalpha():
        return True
    if c1 in ("/", "!", "?") and (nxt + 1) < n:
        c2 = text[nxt + 1]
        if (c2.isascii() and c2.isalpha()) or (c1 == "!" and c2 in ("-", "[")):
            return True
    return False


def _neutralize_unclosed_html_tags(text: str) -> str:
    """Deterministically neutralize any unclosed or malformed '<tag...' fragments without regexes."""
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "<" and _is_html_tag_opener(text, i):
            j = i + 1
            quote: Optional[str] = None
            while j < n:
                ch = text[j]
                if quote is not None:
                    if ch == quote:
                        quote = None
                elif ch in ("'", '"'):
                    quote = ch
                elif ch == ">":
                    j += 1
                    break
                j += 1
            out.append("[sanitized-html]")
            i = j
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _neutralize_html_in_prose(text: str) -> str:
    decoded = _decode_angle_and_numeric_entities(text)
    parser = _ProseHtmlNeutralizer()
    parser.feed(decoded)
    parser.close()
    return _neutralize_unclosed_html_tags("".join(parser.parts))


def sanitize_showcase_text(text: str, *, mode: str = "generic") -> str:
    """Apply deterministic 1-to-1 showcase sanitization to text.

    Modes:
      - ``generic``: infrastructure markers (IPs, FQDNs, UUIDs, paths, domains, secrets)
      - ``yaml``: same as ``generic`` (preserves YAML syntax cleanly)
      - ``untrusted_prose``: ``generic`` plus raw/escaped HTML tags, event handlers,
        dangerous URI schemes, and Markdown code-fence neutralization
    """
    if not text:
        return text

    out = text

    # VAL-04: Ephemeral compose FQDNs, OpenVAS labels, UUIDs
    out = _COMPOSE_FQDN_RE.sub(lambda m: f"{m.group(1).lower()}.example.invalid", out)
    out = _COMPOSE_GENERIC_RE.sub("lab-host.example.invalid", out)
    out = _OPENVAS_LABEL_RE.sub(lambda m: f"lab-openvas-{m.group(1).lower()}", out)
    out = _UUID_RE.sub("redacted-scan-id", out)

    # VAL-05: Deterministic 1-to-1 RFC 5737 TEST-NET-2 IP & local URL mapping
    for rx, repl in _EXACT_IP_SUBS:
        out = rx.sub(repl, out)
    for rx, repl in _FALLBACK_PRIVATE_IP_SUBS:
        out = rx.sub(repl, out)
    out = _IPV6_LOCAL_RE.sub("2001:db8::1", out)
    out = _LOCALHOST_URL_RE.sub(
        lambda m: (
            f"http://demo-app.example.invalid:{m.group(1)}"
            if m.group(1)
            else "http://demo-app.example.invalid"
        ),
        out,
    )
    out = _PENGUIN_URL_RE.sub(
        lambda m: (
            f"http://demo-client.example.invalid:{m.group(1)}"
            if m.group(1)
            else "http://demo-client.example.invalid"
        ),
        out,
    )
    out = _PENGUIN_HOST_RE.sub("demo-client.example.invalid", out)
    out = _LOCALHOST_WORD_RE.sub("loopback-host", out)

    # VAL-06: Host/container paths & dotted rule IDs
    for rx, repl in _PATH_SUBS:
        out = rx.sub(repl, out)

    # VAL-07: Lab domains, emails, OAuth client IDs, demo secrets, JWTs
    for rx, repl in _DOMAIN_SECRET_SUBS:
        out = rx.sub(repl, out)

    # VAL-08 & VAL-02: Untrusted scanner prose HTML/XSS/Markdown-fence neutralization
    if mode == "untrusted_prose":
        out = _neutralize_html_in_prose(out)
        out = _EVENT_HANDLER_RE.sub("[event-handler-redacted]", out)
        out = _EVENT_HANDLER_BARE_RE.sub("[event-handler-redacted]", out)
        out = _DANGEROUS_URI_RE.sub("[unsafe-uri-redacted]", out)
        out = _FENCE_CHARS_RE.sub("'", out)

    return out


def _sanitize_json_value(obj: Any, *, mode: str = "untrusted_prose") -> Any:
    if isinstance(obj, str):
        return sanitize_showcase_text(obj, mode=mode)
    if isinstance(obj, list):
        return [_sanitize_json_value(item, mode=mode) for item in obj]
    if isinstance(obj, dict):
        return {
            (sanitize_showcase_text(k, mode=mode) if isinstance(k, str) else k): _sanitize_json_value(
                v, mode=mode
            )
            for k, v in obj.items()
        }
    return obj


def _validate_xml_doctype_and_entities(raw_text: str, src: Path) -> None:
    """Reject XML DTD/ENTITY declarations (except plain '<!DOCTYPE nmaprun>') via lexical scan + Expat."""
    if "\x00" in raw_text:
        raise ValueError(f"Refusing XML input containing NUL byte: {src}")
    i = 0
    n = len(raw_text)
    while i < n:
        idx = raw_text.find("<", i)
        if idx == -1:
            break
        if raw_text.startswith("<!--", idx):
            end_comment = raw_text.find("-->", idx + 4)
            if end_comment == -1:
                raise ValueError(f"Refusing XML input containing unclosed comment / DTD/ENTITY construct: {src}")
            i = end_comment + 3
            continue
        if raw_text.startswith("<![CDATA[", idx):
            end_cdata = raw_text.find("]]>", idx + 9)
            if end_cdata == -1:
                raise ValueError(f"Refusing XML input containing unclosed CDATA / DTD/ENTITY construct: {src}")
            i = end_cdata + 3
            continue
        if raw_text.startswith("<?", idx):
            end_pi = raw_text.find("?>", idx + 2)
            if end_pi == -1:
                raise ValueError(
                    f"Refusing XML input containing unclosed processing instruction / DTD/ENTITY construct: {src}"
                )
            i = end_pi + 2
            continue
        if not raw_text.startswith("<!", idx):
            i = idx + 1
            continue
        j = idx + 2
        while j < n and raw_text[j] in " \t\r\n":
            j += 1
        kw_start = j
        while j < n and raw_text[j].isascii() and raw_text[j].isalpha():
            j += 1
        keyword = raw_text[kw_start:j].upper()
        if keyword == "ENTITY":
            raise ValueError(f"Refusing XML input containing DTD/ENTITY declaration: {src}")
        if keyword == "DOCTYPE":
            k = j
            quote: Optional[str] = None
            bracket_depth = 0
            found_end = -1
            while k < n:
                ch = raw_text[k]
                if quote is not None:
                    if ch == quote:
                        quote = None
                elif ch in ("'", '"'):
                    quote = ch
                elif ch == "[":
                    bracket_depth += 1
                elif ch == "]":
                    bracket_depth = max(0, bracket_depth - 1)
                elif ch == ">" and bracket_depth == 0:
                    found_end = k
                    break
                k += 1
            if found_end == -1:
                raise ValueError(f"Refusing XML input containing non-standard DTD/ENTITY declaration: {src}")
            dt_inner = raw_text[idx + 2 : found_end]
            if "[" in dt_inner or "]" in dt_inner or "'" in dt_inner or '"' in dt_inner:
                raise ValueError(f"Refusing XML input containing non-standard DTD/ENTITY declaration: {src}")
            if dt_inner.split() != ["DOCTYPE", "nmaprun"]:
                raise ValueError(f"Refusing XML input containing non-standard DTD/ENTITY declaration: {src}")
            i = found_end + 1
            continue
        raise ValueError(f"Refusing XML input containing non-standard DTD/ENTITY declaration: {src}")

    # Pass 2: Expat lexical-parity verification before lxml_etree.fromstring
    parser = expat.ParserCreate()

    def _on_doctype(doctype_name: str, system_id: Optional[str], public_id: Optional[str], has_internal_subset: int) -> None:
        if doctype_name != "nmaprun" or system_id is not None or public_id is not None or has_internal_subset:
            raise ValueError(f"Refusing XML input containing non-standard DTD/ENTITY declaration: {src}")

    def _reject_dtd(*_args: Any, **_kwargs: Any) -> Any:
        raise ValueError(f"Refusing XML input containing DTD/ENTITY declaration: {src}")

    parser.StartDoctypeDeclHandler = _on_doctype
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.NotationDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = _reject_dtd
    try:
        parser.Parse(raw_text.encode("utf-8"), True)
    except ValueError:
        raise
    except expat.ExpatError as exc:
        raise ValueError(f"Refusing malformed XML input ({src}): {exc}") from exc


def _sanitize_xml_file(src: Path, dst: Path) -> None:
    raw_text = src.read_text(encoding="utf-8")
    _validate_xml_doctype_and_entities(raw_text, src)
    parser = lxml_etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
        remove_comments=True,
        remove_pis=True,
    )
    root = lxml_etree.fromstring(raw_text.encode("utf-8"), parser=parser)
    for elem in root.iter():
        if not isinstance(elem.tag, str):
            continue
        if elem.text:
            elem.text = sanitize_showcase_text(elem.text, mode="untrusted_prose")
        if elem.tail:
            elem.tail = sanitize_showcase_text(elem.tail, mode="untrusted_prose")
        if elem.attrib:
            for key in list(elem.attrib.keys()):
                elem.attrib[key] = sanitize_showcase_text(elem.attrib[key], mode="untrusted_prose")
    serialized = lxml_etree.tostring(root, encoding="unicode", xml_declaration=False)
    dst.write_text('<?xml version="1.0" encoding="UTF-8"?>\n' + serialized, encoding="utf-8")


def _stage_sanitized_corpus(corpus_dir: Path, staged_dir: Path) -> None:
    """Copy and deterministically pre-sanitize ``samples/operational_v21/``."""
    for root_str, dirnames, filenames in os.walk(corpus_dir, followlinks=False):
        root_path = Path(root_str)
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            dpath = root_path / dname
            if dpath.is_symlink():
                raise ValueError(f"Refusing symlinked directory in corpus: {dpath}")
            rel_dir = dpath.relative_to(corpus_dir)
            (staged_dir / rel_dir).mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            src = root_path / fname
            if src.is_symlink():
                raise ValueError(f"Refusing symlinked file in corpus directory: {src}")
            rel = src.relative_to(corpus_dir)
            dst = staged_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            suffix = src.suffix.lower()
            if suffix in (".sarif", ".json"):
                parsed = json.loads(src.read_text(encoding="utf-8"))
                cleaned = _sanitize_json_value(parsed, mode="untrusted_prose")
                if src.name == "opengrep_edge_sast.sarif" and isinstance(cleaned, dict):
                    runs = cleaned.get("runs")
                    if isinstance(runs, list):
                        for run_obj in runs:
                            if isinstance(run_obj, dict) and not run_obj.get("originalUriBaseIds"):
                                run_obj["originalUriBaseIds"] = {
                                    "SRCROOT": {"uri": "app/edge-api/"}
                                }
                dst.write_text(
                    json.dumps(cleaned, ensure_ascii=False, allow_nan=False),
                    encoding="utf-8",
                )
            elif suffix == ".jsonl":
                lines_out: List[str] = []
                for raw_line in src.read_text(encoding="utf-8").splitlines():
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    parsed_row = json.loads(stripped)
                    cleaned_row = _sanitize_json_value(parsed_row, mode="untrusted_prose")
                    lines_out.append(json.dumps(cleaned_row, ensure_ascii=False, allow_nan=False))
                dst.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
            elif suffix == ".xml":
                _sanitize_xml_file(src, dst)
            elif suffix in (".yaml", ".yml"):
                cleaned_yaml = sanitize_showcase_text(src.read_text(encoding="utf-8"), mode="yaml")
                dst.write_text(cleaned_yaml, encoding="utf-8")
            else:
                cleaned_text = sanitize_showcase_text(src.read_text(encoding="utf-8"), mode="generic")
                dst.write_text(cleaned_text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Post-render fail-closed verification gate (VAL-02, VAL-04 .. VAL-10)
# ---------------------------------------------------------------------------

_COMMON_FORBIDDEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "private_ipv4_10",
        re.compile(rf"(?<![\d.])10\.{_OCTET}\.{_OCTET}\.{_OCTET}(?![\d.])"),
    ),
    (
        "private_ipv4_172",
        re.compile(rf"(?<![\d.])172\.(?:1[6-9]|2\d|3[01])\.{_OCTET}\.{_OCTET}(?![\d.])"),
    ),
    (
        "private_ipv4_192_168",
        re.compile(rf"(?<![\d.])192\.168\.{_OCTET}\.{_OCTET}(?![\d.])"),
    ),
    (
        "loopback_ipv4_127",
        re.compile(rf"(?<![\d.])127\.{_OCTET}\.{_OCTET}\.{_OCTET}(?![\d.])"),
    ),
    (
        "link_local_ipv4_169_254",
        re.compile(rf"(?<![\d.])169\.254\.{_OCTET}\.{_OCTET}(?![\d.])"),
    ),
    (
        "unspecified_ipv4_0",
        re.compile(r"(?<![\d.])0\.0\.0\.0(?![\d.])"),
    ),
    ("ipv6_local", _IPV6_LOCAL_RE),
    ("localhost_token", re.compile(r"\blocalhost\b", re.IGNORECASE)),
    ("penguin_termina", re.compile(r"penguin\.termina\.linux\.test", re.IGNORECASE)),
    ("lab_runner", re.compile(r"lab-runner", re.IGNORECASE)),
    ("nas_hardware_ugreen", re.compile(r"\bugreen\b", re.IGNORECASE)),
    ("nas_hardware_dxp6800", re.compile(r"\bdxp6800\b", re.IGNORECASE)),
    ("agent_dir_gemini", re.compile(r"\.gemini\b", re.IGNORECASE)),
    ("agent_dir_antigravity", re.compile(r"\bantigravity\b", re.IGNORECASE)),
    ("agent_dir_brain", re.compile(r"/brain/", re.IGNORECASE)),
    ("ssh_uri", re.compile(r"ssh://", re.IGNORECASE)),
    ("vpp_lab_capture", re.compile(r"vpp-lab-capture", re.IGNORECASE)),
    ("vpp_isolated_net", re.compile(r"_vpp-isolated", re.IGNORECASE)),
    ("vpp_lab_openvas", re.compile(r"vpp-lab-openvas", re.IGNORECASE)),
    ("lab_email_domain", re.compile(r"@vpp\.lab\b", re.IGNORECASE)),
    ("lab_fqdn_domain", re.compile(r"\.lab\.vpp\b", re.IGNORECASE)),
    ("owasp_juice_domain", re.compile(r"owasp-juice\.shop\b", re.IGNORECASE)),
    ("demo_secret_prefix", re.compile(r"vpp-lab-demo", re.IGNORECASE)),
    ("demo_secret_digits", re.compile(r"998877")),
    ("google_oauth_client", re.compile(r"\.apps\.googleusercontent\.com\b", re.IGNORECASE)),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?\b"),
    ),
    (
        "raw_uuid",
        re.compile(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "host_or_container_abs_path",
        re.compile(
            r"(?<![A-Za-z0-9_.:/-])/(?:tmp|opt|targets-ro|home|Users|srv|var|etc|usr|root|mnt)/",
            re.IGNORECASE,
        ),
    ),
    ("file_uri", re.compile(r"file://", re.IGNORECASE)),
    ("dotted_scanner_cache", re.compile(r"opt\.scanner-cache\.", re.IGNORECASE)),
    ("inline_event_handler", re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)),
    ("dangerous_uri_scheme", _DANGEROUS_URI_RE),
)

_CSS_EXTERNAL_RESOURCE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "external_css_url",
        re.compile(r"url[\s\x00-\x1f]*\([\s\x00-\x1f]*(?:['\"][\s\x00-\x1f]*)?(?:https?:[/\\]|//)", re.IGNORECASE),
    ),
    (
        "external_css_import",
        re.compile(
            r"@import[\s\x00-\x1f]*(?:url[\s\x00-\x1f]*\([\s\x00-\x1f]*)?(?:['\"][\s\x00-\x1f]*)?(?:https?:[/\\]|//)",
            re.IGNORECASE,
        ),
    ),
)
_CSS_IMAGE_FUNC_START_RE = re.compile(
    r"(?:-(?:webkit|moz)-)?image(?:-set)?[\s\x00-\x1f]*\(",
    re.IGNORECASE,
)
_CSS_EXTERNAL_REF_RE = re.compile(r"(?:https?:[/\\]|//)", re.IGNORECASE)
_HTML_EXTERNAL_RESOURCE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    *_CSS_EXTERNAL_RESOURCE_PATTERNS,
    (
        "unsafe_dom_sink",
        re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b"),
    ),
    (
        "double_encoded_entity",
        re.compile(r"&amp;(?:amp|lt|gt|colon|sol|num|bsol|tab|newline|#x[0-9a-f]+|#\d+)(?:;|(?![a-z0-9]))", re.IGNORECASE),
    ),
)
_ANY_HTTP_URL_RE = re.compile(r"https?:[/\\]", re.IGNORECASE)
_SIMULATOR_EXTERNAL_URL_RE = re.compile(
    r"(?:https?:[/\\]|//[^\s\"'`<>()\\;/]+)",
    re.IGNORECASE,
)
_WHATWG_EXTERNAL_AUTHORITY_RE = re.compile(
    r"(?:https?:[/\\]|(?://|/\\|\\/|\\\\)[^\s\"'`<>()\\;/]+)",
    re.IGNORECASE,
)
_RAW_JS_PROTO_REL_RE = re.compile(
    r"(?://|/\\|\\/|\\\\)[^\s\"'`<>()\\;/*|]+",
    re.IGNORECASE,
)
_JS_BENIGN_LINE_CMT_RE = re.compile(r"(?m)(^|[ \t;])(//[^\r\n\u2028\u2029]*)")
_JS_CMT_UNIT = r"""(?:/\*[\s\S]*?\*/|//[^\r\n\u2028\u2029]*(?:\r\n|[\r\n\u2028\u2029]))"""
_JS_TMPL_OPEN_GLUE_RE = re.compile(rf"""\$\{{[\s(]*(?:{_JS_CMT_UNIT}[\s(]*)*["'`]""")
_JS_TMPL_CLOSE_GLUE_RE = re.compile(rf"""["'`][\s)]*(?:{_JS_CMT_UNIT}[\s)]*)*\}}""")
_JS_STR_CONCAT_GLUE_RE = re.compile(
    rf"""["'`][\s)]*(?:{_JS_CMT_UNIT}[\s)]*)*\+[\s(]*(?:{_JS_CMT_UNIT}[\s(]*)*["'`]"""
)
_WHATWG_TAB_NL_TABLE = str.maketrans("", "", "\t\r\n")
_CANONICAL_WORKBENCH_RAW_NORM = _WORKBENCH_JS.replace("\r\n", "\n").strip()
_CANONICAL_WORKBENCH_RENDERED_TMPL = "\n".join(
    ln.lstrip(" ") for ln in _WORKBENCH_JS.splitlines() if ln.strip()
)
_CANONICAL_WORKBENCH_VER_RE = re.compile(r"\A[\w.+-]{1,32}\Z")
_LEGACY_COMMITTED_WORKBENCH_JS_SHA256S: FrozenSet[str] = frozenset(
    {
        # Audited v2.1.x static-simulator workbench script committed in examples/validation-reports/wave2_remediation_simulator.html
        "2723d2edc2f48960d5ce7b3fa08a64568933b94546a845bcfc68d4f0d8522b51",
    }
)


def _find_simulator_external_url(text: str, *, allow_multiline_proto_rel_strip: bool = False) -> Optional[str]:
    """Return offending snippet if text contains any http(s)://, //authority, IPv6/IDN/userinfo, \\\\, or tab/NL-obfuscated URL."""
    active_rxs = (
        (_ANY_HTTP_URL_RE, _WHATWG_EXTERNAL_AUTHORITY_RE)
        if allow_multiline_proto_rel_strip
        else (_ANY_HTTP_URL_RE, _SIMULATOR_EXTERNAL_URL_RE)
    )
    for rx in active_rxs:
        m = rx.search(text)
        if m:
            return text[max(0, m.start() - 20) : m.end() + 40]
    no_tab_nl = text.translate(_WHATWG_TAB_NL_TABLE)
    m_http = _ANY_HTTP_URL_RE.search(no_tab_nl)
    if m_http:
        return no_tab_nl[max(0, m_http.start() - 20) : m_http.end() + 40]
    if allow_multiline_proto_rel_strip:
        m_rel = _WHATWG_EXTERNAL_AUTHORITY_RE.search(no_tab_nl)
        if m_rel:
            return no_tab_nl[max(0, m_rel.start() - 20) : m_rel.end() + 40]
    else:
        no_tab = text.replace("\t", "")
        if no_tab != text:
            m_rel = _SIMULATOR_EXTERNAL_URL_RE.search(no_tab)
            if m_rel:
                return no_tab[max(0, m_rel.start() - 20) : m_rel.end() + 40]
    return None
_FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n([\s\S]*?)```")


def _find_css_image_func_external_resource(css_text: str) -> Optional[str]:
    """Balanced-parenthesis scan of CSS image()/image-set() arguments for external URLs or dangerous URIs."""
    n = len(css_text)
    for m in _CSS_IMAGE_FUNC_START_RE.finditer(css_text):
        i = m.end()
        depth = 1
        in_quote: Optional[str] = None
        while i < n and depth > 0:
            ch = css_text[i]
            if in_quote is not None:
                if ch == "\\" and (i + 1) < n:
                    i += 2
                    continue
                if ch == in_quote or ch in ("\n", "\r", "\f"):
                    in_quote = None
                i += 1
                continue
            if ch == "\\" and (i + 1) < n:
                i += 2
                continue
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        arg_body = css_text[m.end() : (i - 1 if depth == 0 else n)]
        for cand in (arg_body, arg_body.translate(_WHATWG_TAB_NL_TABLE)):
            hit = _CSS_EXTERNAL_REF_RE.search(cand) or _DANGEROUS_URI_RE.search(cand)
            if hit:
                return css_text[m.start() : min(n, m.start() + 120)]
    return None


_JS_REGEX_PREFIX_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "in",
        "typeof",
        "void",
        "delete",
        "new",
        "else",
        "do",
        "debugger",
    }
)
_JS_PAREN_STMT_KEYWORDS = frozenset({"if", "while", "for", "with"})
_JS_EXPR_BRACE_PREFIX_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "in",
        "typeof",
        "void",
        "delete",
        "new",
        "yield",
        "await",
    }
)
_JS_LINE_TERMINATORS = frozenset({"\n", "\r", "\u2028", "\u2029"})


def _decode_js_string_escape(js_source: str, idx: int) -> Tuple[str, int]:
    """Decode one JS string/template escape starting at backslash index `idx`; returns (decoded, next_idx)."""
    n = len(js_source)
    if (idx + 1) >= n:
        return ("\\", idx + 1)
    nxt = js_source[idx + 1]
    if nxt == "\r":
        return ("", idx + (3 if (idx + 2 < n and js_source[idx + 2] == "\n") else 2))
    if nxt in ("\n", "\u2028", "\u2029"):
        return ("", idx + 2)
    if nxt == "t":
        return ("\t", idx + 2)
    if nxt == "n":
        return ("\n", idx + 2)
    if nxt == "r":
        return ("\r", idx + 2)
    if nxt == "b":
        return ("\x08", idx + 2)
    if nxt == "f":
        return ("\x0c", idx + 2)
    if nxt == "v":
        return ("\x0b", idx + 2)
    if nxt == "x" and (idx + 3) < n:
        hx = js_source[idx + 2 : idx + 4]
        if all(c in "0123456789abcdefABCDEF" for c in hx):
            return (chr(int(hx, 16)), idx + 4)
    if nxt == "u":
        if (idx + 2) < n and js_source[idx + 2] == "{":
            close = js_source.find("}", idx + 3)
            if close != -1 and close > (idx + 3):
                hx = js_source[idx + 3 : close]
                if all(c in "0123456789abcdefABCDEF" for c in hx):
                    cp = int(hx, 16)
                    if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                        return (chr(cp), close + 1)
                    return ("", close + 1)
        elif (idx + 5) < n:
            hx = js_source[idx + 2 : idx + 6]
            if all(c in "0123456789abcdefABCDEF" for c in hx):
                cp = int(hx, 16)
                if not (0xD800 <= cp <= 0xDFFF):
                    return (chr(cp), idx + 6)
    if nxt in "01234567":
        max_len = 3 if nxt in "0123" else 2
        j = idx + 2
        limit = min(n, idx + 1 + max_len)
        while j < limit and js_source[j] in "01234567":
            j += 1
        oct_val = int(js_source[idx + 1 : j], 8)
        if 0 <= oct_val <= 0xFF:
            return (chr(oct_val), j)
    return (nxt, idx + 2)


def _extract_quoted_literals_from_span(span: str) -> List[str]:
    """Extract closed single/double/backtick JS string literals (decoding escapes) from an ambiguous /.../ span."""
    lits: List[str] = []
    i = 0
    n = len(span)
    while i < n:
        ch = span[i]
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            buf: List[str] = []
            closed = False
            while i < n:
                c = span[i]
                if c == "\\":
                    dec, i = _decode_js_string_escape(span, i)
                    buf.append(dec)
                    continue
                if c == quote:
                    i += 1
                    closed = True
                    break
                if quote in ("'", '"') and c in ("\n", "\r"):
                    i += 1
                    break
                buf.append(c)
                i += 1
            if buf:
                lits.append("".join(buf))
            continue
        i += 1
    return lits


def _is_strictly_benign_js_line_comment(comment_body: str) -> bool:
    """Allow stripping `// ...` only when the tail contains no escapes, quotes, URLs, or block-comment delimiters."""
    tail = comment_body[2:]
    low = tail.lower()
    if "http" in low or "/*" in tail or "*/" in tail:
        return False
    return not any(ch in tail for ch in ("\\", "'", '"', "`", ".", "[", "@", ":"))


def _scan_js_single_line_regex_with_cc_comment(src: str, start_idx: int) -> Optional[int]:
    """If `src[start_idx]` begins a single-line regex literal containing `/*` inside `[...]`, return its end index."""
    n = len(src)
    if start_idx >= n or src[start_idx] != "/" or (start_idx + 1) >= n or src[start_idx + 1] in ("/", "*"):
        return None
    j = start_idx + 1
    in_cc = False
    saw_cc_cmt = False
    while j < n:
        rc = src[j]
        if rc == "\\" and (j + 1) < n:
            if src[j + 1] in _JS_LINE_TERMINATORS:
                return None
            j += 2
            continue
        if rc in _JS_LINE_TERMINATORS:
            return None
        if not in_cc:
            if rc == "/" and (j + 1) < n and src[j + 1] in ("/", "*"):
                return None
            if rc == "[":
                in_cc = True
            elif rc == "/":
                return (j + 1) if saw_cc_cmt else None
        else:
            if rc == "/" and (j + 1) < n and src[j + 1] == "*":
                saw_cc_cmt = True
            elif rc == "]":
                in_cc = False
        j += 1
    return None


def _scan_js_single_line_regex_end(src: str, start_idx: int) -> Optional[int]:
    """If `src[start_idx]` begins a closed single-line JS regex literal `/pattern/flags`, return its end index."""
    n = len(src)
    if start_idx >= n or src[start_idx] != "/" or (start_idx + 1) >= n or src[start_idx + 1] in ("/", "*"):
        return None
    j = start_idx + 1
    in_cc = False
    while j < n:
        rc = src[j]
        if rc == "\\" and (j + 1) < n:
            if src[j + 1] in _JS_LINE_TERMINATORS:
                return None
            j += 2
            continue
        if rc in _JS_LINE_TERMINATORS:
            return None
        if not in_cc:
            if rc == "[":
                in_cc = True
            elif rc == "/":
                j += 1
                while j < n and src[j].isalpha():
                    j += 1
                return j
        else:
            if rc == "]":
                in_cc = False
        j += 1
    return None


def _is_canonical_workbench_js(body: str) -> bool:
    """Return True strictly when `body` matches the canonical offline `_WORKBENCH_JS` template (raw or rendered) or a SHA-256-pinned audited workbench release."""
    body_norm = body.replace("\r\n", "\n").strip()
    if hashlib.sha256(body_norm.encode("utf-8")).hexdigest() in _LEGACY_COMMITTED_WORKBENCH_JS_SHA256S:
        return True
    if body_norm == _CANONICAL_WORKBENCH_RAW_NORM:
        return True
    cur_ver = html.escape(_VPP_VERSION, quote=True)
    if body_norm == _CANONICAL_WORKBENCH_RENDERED_TMPL.replace("__VPP_VERSION__", cur_ver):
        return True
    if body_norm == _CANONICAL_WORKBENCH_RAW_NORM.replace("__VPP_VERSION__", cur_ver):
        return True
    for tmpl in (_CANONICAL_WORKBENCH_RENDERED_TMPL, _CANONICAL_WORKBENCH_RAW_NORM):
        if "__VPP_VERSION__" not in tmpl:
            continue
        prefix = tmpl.split("__VPP_VERSION__", 1)[0]
        if not body_norm.startswith(prefix):
            continue
        end_quote = body_norm.find('"', len(prefix))
        if end_quote == -1:
            continue
        cand_ver = body_norm[len(prefix) : end_quote]
        if _CANONICAL_WORKBENCH_VER_RE.fullmatch(cand_ver) and body_norm == tmpl.replace("__VPP_VERSION__", cand_ver):
            return True
    return False


def _fold_js_concat_and_templates(s: str) -> str:
    """Iteratively collapse adjacent JS string/template concatenations and simple `${("...")}` wrappers."""
    for _ in range(4):
        s2 = _JS_STR_CONCAT_GLUE_RE.sub("", s)
        s2 = _JS_TMPL_OPEN_GLUE_RE.sub("", s2)
        s2 = _JS_TMPL_CLOSE_GLUE_RE.sub("", s2)
        if s2 == s:
            break
        s = s2
    return s


def _skip_js_ws_and_comments(src: str, pos: int) -> int:
    """Advance past JS whitespace, // line comments, and /* ... */ block comments."""
    n = len(src)
    while pos < n:
        ch = src[pos]
        if ch in " \t\r\n\f\v\u2028\u2029":
            pos += 1
            continue
        if ch == "/" and (pos + 1) < n and src[pos + 1] == "/":
            j = pos + 2
            while j < n and src[j] not in _JS_LINE_TERMINATORS:
                j += 1
            pos = n if j >= n else j + 1
            continue
        if ch == "/" and (pos + 1) < n and src[pos + 1] == "*":
            end_c = src.find("*/", pos + 2)
            pos = n if end_c == -1 else end_c + 2
            continue
        break
    return pos


def _peek_js_arrow_after(src: str, pos: int) -> bool:
    """Return True if the next non-whitespace/comment token starting at `pos` is `=>`."""
    p = _skip_js_ws_and_comments(src, pos)
    return (p + 1) < len(src) and src[p] == "=" and src[p + 1] == ">"


def _extract_js_param_idents_from_paren(
    src: str, open_paren_pos: int, *, require_arrow: bool = False
) -> set[str]:
    """Extract parameter binding identifiers from `(...)`, optionally requiring trailing `=>`."""
    n = len(src)
    if open_paren_pos >= n or src[open_paren_pos] != "(":
        return set()
    p = open_paren_pos + 1
    paren_d = 1
    bracket_d = 0
    brace_d = 0
    in_default = False
    expect_prop_val = False
    idents: set[str] = set()
    pending_ident: Optional[str] = None

    while p < n and paren_d > 0:
        p = _skip_js_ws_and_comments(src, p)
        if p >= n:
            return set()
        ch = src[p]
        if ch in ("'", '"', "`"):
            q = ch
            p += 1
            while p < n:
                if src[p] == "\\" and (p + 1) < n:
                    p += 2
                    continue
                if src[p] == q:
                    p += 1
                    break
                p += 1
            continue
        if ch == "(":
            paren_d += 1
            p += 1
            continue
        if ch == ")":
            paren_d -= 1
            if paren_d == 0:
                if pending_ident is not None:
                    idents.add(pending_ident)
                    pending_ident = None
                p += 1
                break
            p += 1
            continue
        if ch == "[":
            bracket_d += 1
            p += 1
            continue
        if ch == "]":
            if bracket_d > 0:
                bracket_d -= 1
            p += 1
            continue
        if ch == "{":
            brace_d += 1
            p += 1
            continue
        if ch == "}":
            if brace_d > 0:
                brace_d -= 1
            p += 1
            continue
        if paren_d == 1:
            if ch == "," and not in_default:
                if pending_ident is not None:
                    idents.add(pending_ident)
                    pending_ident = None
                expect_prop_val = False
                p += 1
                continue
            if ch == "," and in_default and bracket_d == 0 and brace_d == 0:
                in_default = False
                expect_prop_val = False
                p += 1
                continue
            if ch == "=" and (p + 1) < n and src[p + 1] not in ("=", ">"):
                if pending_ident is not None:
                    idents.add(pending_ident)
                    pending_ident = None
                in_default = True
                p += 1
                continue
            if ch == ":" and not in_default and brace_d > 0:
                # Object destructuring `{key: localName}`: discard key, capture localName
                pending_ident = None
                expect_prop_val = True
                p += 1
                continue
            if not in_default and (ch.isalpha() or ch in ("_", "$")):
                j = p + 1
                while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                    j += 1
                w = src[p:j]
                if brace_d > 0 and not expect_prop_val:
                    pending_ident = w
                else:
                    idents.add(w)
                    pending_ident = None
                    expect_prop_val = False
                p = j
                continue
        p += 1

    if paren_d != 0:
        return set()
    if require_arrow and not _peek_js_arrow_after(src, p):
        return set()
    return idents


def _extract_js_fn_or_catch_param_idents(src: str, kw_end: int, kw: str) -> set[str]:
    """Extract parameter identifiers following `function [*][name](...)` or `catch(...)`."""
    p = _skip_js_ws_and_comments(src, kw_end)
    n = len(src)
    if kw == "function":
        if p < n and src[p] == "*":
            p = _skip_js_ws_and_comments(src, p + 1)
        if p < n and (src[p].isalpha() or src[p] in ("_", "$")):
            j = p + 1
            while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                j += 1
            p = _skip_js_ws_and_comments(src, j)
    if p < n and src[p] == "(":
        return _extract_js_param_idents_from_paren(src, p, require_arrow=False)
    return set()


def _peek_js_bare_assign_after(src: str, ident_end: int) -> bool:
    """Return True if the next non-ws/comment token after `ident_end` is a bare `=` assignment (not `==` / `=>`)."""
    p = _skip_js_ws_and_comments(src, ident_end)
    n = len(src)
    if p >= n or src[p] != "=":
        return False
    if (p + 1) < n and src[p + 1] in ("=", ">"):
        return False
    return True


def _extract_js_destructuring_idents(src: str, open_pos: int) -> set[str]:
    """Extract bound identifiers from an ES6 array `[...]` or object `{...}` destructuring pattern starting at `open_pos`."""
    n = len(src)
    if open_pos >= n or src[open_pos] not in ("[", "{"):
        return set()
    idents: set[str] = set()
    # Stack entries: (kind: '[' or '{', expect_prop_val: bool, in_default: bool, default_nest: int, pending_ident: Optional[str])
    stack: List[List[Any]] = [[src[open_pos], False, False, 0, None]]
    p = open_pos + 1
    while p < n and stack:
        p = _skip_js_ws_and_comments(src, p)
        if p >= n:
            break
        ch = src[p]
        top = stack[-1]
        if ch in ("'", '"', "`"):
            q = ch
            p += 1
            while p < n:
                if src[p] == "\\" and (p + 1) < n:
                    p += 2
                    continue
                if src[p] == q:
                    p += 1
                    break
                p += 1
            continue
        if top[2]:  # inside default initializer `= expr`
            if ch in ("(", "[", "{"):
                top[3] += 1
                p += 1
                continue
            if ch in (")", "]", "}"):
                if top[3] > 0:
                    top[3] -= 1
                    p += 1
                    continue
                if (top[0] == "[" and ch == "]") or (top[0] == "{" and ch == "}"):
                    stack.pop()
                    p += 1
                    continue
                break
            if ch == "," and top[3] == 0:
                top[2] = False
                top[1] = False
                p += 1
                continue
            p += 1
            continue
        if ch == "[" and top[0] == "{" and not top[1]:
            # Computed property key `{[expr]: target}`: skip balanced `[...]`
            d_comp = 1
            p += 1
            while p < n and d_comp > 0:
                if src[p] == "[":
                    d_comp += 1
                elif src[p] == "]":
                    d_comp -= 1
                p += 1
            continue
        if ch in ("[", "{"):
            top[4] = None
            top[1] = False
            stack.append([ch, False, False, 0, None])
            p += 1
            continue
        if (top[0] == "[" and ch == "]") or (top[0] == "{" and ch == "}"):
            if top[4] is not None:
                idents.add(top[4])
                top[4] = None
            stack.pop()
            p += 1
            continue
        if ch == ",":
            if top[4] is not None:
                idents.add(top[4])
                top[4] = None
            top[1] = False
            p += 1
            continue
        if ch == ":" and top[0] == "{":
            # `{key: target}`: discard property key in top[4], capture target
            top[4] = None
            top[1] = True
            p += 1
            continue
        if ch == "=" and ((p + 1) >= n or src[p + 1] not in ("=", ">")):
            if top[4] is not None:
                idents.add(top[4])
                top[4] = None
            top[2] = True
            top[3] = 0
            p += 1
            continue
        if ch == "." and src[p : p + 3] == "...":
            p += 3
            continue
        if ch.isalpha() or ch in ("_", "$"):
            j = p + 1
            while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                j += 1
            w = src[p:j]
            if top[0] == "{" and not top[1]:
                top[4] = w
            else:
                idents.add(w)
                top[4] = None
                top[1] = False
            p = j
            continue
        p += 1
    return idents


def _scan_simulator_js_raw_unskipped(js_source: str) -> Optional[str]:
    """
    Grammar-independent raw `<script>` scanner that NEVER skips `/* ... */` or `/.../` spans:
    decodes all JS escapes, folds quoted template/string concatenations (including parenthesized
    `${("...")}` and inline `/*...*/` / `// ...` comments around `+`), strips WHATWG tab/CR/LF
    inside source quoted/template runs (immune to quotes inside `//`, `/*...*/`, and `/.../`
    regex literals) AND in a quote-independent raw-whitespace pass, failing closed on any
    `https?:[/\\]` or WHATWG protocol-relative authority.
    """
    cleaned = _JS_BENIGN_LINE_CMT_RE.sub(
        lambda m: m.group(1) if _is_strictly_benign_js_line_comment(m.group(2)) else m.group(0),
        js_source,
    )
    # Pass 1: unskipped raw escape decode (never skips /* */ or /.../)
    dec_buf: List[str] = []
    # Pass 2: same unskipped decode, stripping \t\r\n inside source '...' / "..." / `...`
    # while preventing quotes inside `// ...`, `/* ... */`, and single-line `/.../` regexes from inverting `in_q`.
    qws_buf: List[str] = []
    # Pass 3: quote-independent pass stripping all raw source \t\r\n and hex/unicode/octal
    # whitespace escapes everywhere (preserving 2-char \t/\r/\n from JS regexes like /\r\n/g).
    no_raw_ws_buf: List[str] = []
    i = 0
    n = len(cleaned)
    in_q: Optional[str] = None
    last_sig_ch = ""
    last_word = ""
    raw_declared_locals: set[str] = set()
    raw_in_var_decl = False
    raw_expect_decl = False
    raw_decl_depth = 0
    _RE_ALLOW_PREV = frozenset("=([,:;!&|?{}+-*%<>^~")
    while i < n:
        ch = cleaned[i]
        if in_q is None and ch == "/" and (i + 1) < n and cleaned[i + 1] == "/":
            # ECMAScript `//` single-line comments NEVER honor `\` line continuation:
            # always terminate at the very next LineTerminator while still decoding & emitting every char.
            j = i
            while j < n and cleaned[j] not in _JS_LINE_TERMINATORS:
                if cleaned[j] == "\\":
                    if (j + 1) < n and cleaned[j + 1] in _JS_LINE_TERMINATORS:
                        dec_buf.append("\\")
                        qws_buf.append("\\")
                        no_raw_ws_buf.append("\\")
                        j += 1
                        break
                    is_two_char_ws = (j + 1) < n and cleaned[j + 1] in ("t", "r", "n")
                    dec, j = _decode_js_string_escape(cleaned, j)
                    dec_buf.append(dec)
                    qws_buf.append(dec)
                    no_raw_ws_buf.append(dec if is_two_char_ws else dec.translate(_WHATWG_TAB_NL_TABLE))
                    continue
                c_cmt = cleaned[j]
                dec_buf.append(c_cmt)
                qws_buf.append(c_cmt)
                if c_cmt not in ("\t", "\r", "\n"):
                    no_raw_ws_buf.append(c_cmt)
                j += 1
            if j < n:
                nl = cleaned[j]
                dec_buf.append(nl)
                qws_buf.append(nl)
                if nl not in ("\t", "\r", "\n"):
                    no_raw_ws_buf.append(nl)
                j += 1
            i = j
            continue
        if in_q is None and ch == "/":
            re_end = _scan_js_single_line_regex_with_cc_comment(cleaned, i)
            if re_end is None and (
                last_sig_ch == ""
                or last_sig_ch in _RE_ALLOW_PREV
                or last_word in _JS_REGEX_PREFIX_KEYWORDS
                or (last_word in ("await", "yield") and last_word not in raw_declared_locals)
            ):
                cand_end = _scan_js_single_line_regex_end(cleaned, i)
                if cand_end is not None and any(q in cleaned[i + 1 : cand_end] for q in ("'", '"', "`")):
                    re_end = cand_end
            if re_end is not None:
                j = i
                while j < re_end:
                    if cleaned[j] == "\\":
                        if (j + 1) < re_end and cleaned[j + 1] in _JS_LINE_TERMINATORS:
                            dec_buf.append("\\")
                            qws_buf.append("\\")
                            no_raw_ws_buf.append("\\")
                            j += 1
                            continue
                        is_two_char_ws = (j + 1) < re_end and cleaned[j + 1] in ("t", "r", "n")
                        dec, j = _decode_js_string_escape(cleaned, j)
                        dec_buf.append(dec)
                        qws_buf.append(dec)
                        no_raw_ws_buf.append(dec if is_two_char_ws else dec.translate(_WHATWG_TAB_NL_TABLE))
                        continue
                    c_re = cleaned[j]
                    dec_buf.append(c_re)
                    qws_buf.append(c_re)
                    if c_re not in ("\t", "\r", "\n"):
                        no_raw_ws_buf.append(c_re)
                    j += 1
                last_sig_ch = "/"
                last_word = ""
                i = re_end
                continue
        if in_q is None and ch == "/" and (i + 1) < n and cleaned[i + 1] == "*":
            end_cmt = cleaned.find("*/", i + 2)
            stop = n if end_cmt == -1 else (end_cmt + 2)
            j = i
            while j < stop:
                if cleaned[j] == "\\":
                    is_two_char_ws = (j + 1) < stop and cleaned[j + 1] in ("t", "r", "n")
                    dec, j = _decode_js_string_escape(cleaned, j)
                    dec_buf.append(dec)
                    qws_buf.append(dec)
                    no_raw_ws_buf.append(dec if is_two_char_ws else dec.translate(_WHATWG_TAB_NL_TABLE))
                    continue
                c_bc = cleaned[j]
                dec_buf.append(c_bc)
                qws_buf.append(c_bc)
                if c_bc not in ("\t", "\r", "\n"):
                    no_raw_ws_buf.append(c_bc)
                j += 1
            i = stop
            continue
        if ch == "\\":
            is_two_char_ws = (i + 1) < n and cleaned[i + 1] in ("t", "r", "n")
            dec, i = _decode_js_string_escape(cleaned, i)
            dec_buf.append(dec)
            if in_q is not None:
                qws_buf.append(dec.translate(_WHATWG_TAB_NL_TABLE))
            else:
                qws_buf.append(dec)
            no_raw_ws_buf.append(dec if is_two_char_ws else dec.translate(_WHATWG_TAB_NL_TABLE))
            continue
        dec_buf.append(ch)
        if ch not in ("\t", "\r", "\n"):
            no_raw_ws_buf.append(ch)
        if in_q is not None:
            if ch == in_q:
                in_q = None
                last_sig_ch = ch
                last_word = ""
                qws_buf.append(ch)
            elif in_q in ("'", '"') and ch in ("\n", "\r"):
                in_q = None
                last_sig_ch = ch
                last_word = ""
                qws_buf.append(ch)
            elif ch not in ("\t", "\r", "\n"):
                qws_buf.append(ch)
        else:
            if ch in ("'", '"', "`"):
                in_q = ch
            elif ch.isalpha() or ch in ("_", "$"):
                # Peek full word for regex-prefix keyword & local/param declaration tracking
                if not last_word or (i > 0 and not (cleaned[i - 1].isalnum() or cleaned[i - 1] in ("_", "$"))):
                    k = i + 1
                    while k < n and (cleaned[k].isalnum() or cleaned[k] in ("_", "$")):
                        k += 1
                    last_word = cleaned[i:k]
                    if raw_expect_decl:
                        raw_declared_locals.add(last_word)
                        raw_expect_decl = False
                    elif last_word in ("const", "let", "var"):
                        raw_in_var_decl = True
                        raw_expect_decl = True
                        raw_decl_depth = 0
                    elif last_word in ("function", "catch"):
                        raw_declared_locals.update(
                            _extract_js_fn_or_catch_param_idents(cleaned, k, last_word)
                        )
                    elif _peek_js_arrow_after(cleaned, k):
                        raw_declared_locals.add(last_word)
                    elif last_word in ("await", "yield") and _peek_js_bare_assign_after(cleaned, k):
                        raw_declared_locals.add(last_word)
                last_sig_ch = ch
            elif ch not in " \t\r\n\f\v\u2028\u2029":
                if ch == "(" and last_word not in _JS_PAREN_STMT_KEYWORDS:
                    raw_declared_locals.update(
                        _extract_js_param_idents_from_paren(cleaned, i, require_arrow=True)
                    )
                if raw_in_var_decl:
                    if raw_expect_decl and ch in ("[", "{"):
                        raw_declared_locals.update(_extract_js_destructuring_idents(cleaned, i))
                        raw_expect_decl = False
                    if ch in ("(", "[", "{"):
                        raw_decl_depth += 1
                    elif ch in (")", "]", "}"):
                        if raw_decl_depth > 0:
                            raw_decl_depth -= 1
                        else:
                            raw_in_var_decl = False
                            raw_expect_decl = False
                    elif ch == "," and raw_decl_depth == 0:
                        raw_expect_decl = True
                    elif ch == ";" and raw_decl_depth == 0:
                        raw_in_var_decl = False
                        raw_expect_decl = False
                    elif ch != ",":
                        raw_expect_decl = False
                last_sig_ch = ch
                last_word = ""
            qws_buf.append(ch)
        i += 1

    folded = _fold_js_concat_and_templates("".join(dec_buf))
    folded_no_qws = _fold_js_concat_and_templates("".join(qws_buf))
    folded_no_raw_ws = _fold_js_concat_and_templates("".join(no_raw_ws_buf))
    folded_no_ws = _fold_js_concat_and_templates(folded.translate(_WHATWG_TAB_NL_TABLE))

    for cand in (folded, folded_no_qws, folded_no_raw_ws, folded_no_ws):
        m_http = _ANY_HTTP_URL_RE.search(cand)
        if m_http:
            return cand[max(0, m_http.start() - 20) : m_http.end() + 40]
    for cand in (folded, folded_no_qws, folded_no_raw_ws):
        m_rel = _RAW_JS_PROTO_REL_RE.search(cand)
        if m_rel:
            return cand[max(0, m_rel.start() - 20) : m_rel.end() + 40]
    return None


def _strip_js_comments_and_decode_escapes_for_scan(js_source: str) -> str:
    """Defense-in-depth pass: strip JS comments (honoring line terminators & regex char classes) and decode JS escapes."""
    out: List[str] = []
    i = 0
    n = len(js_source)
    in_quote: Optional[str] = None
    while i < n:
        ch = js_source[i]
        if in_quote is not None:
            if ch == "\\":
                dec, i = _decode_js_string_escape(js_source, i)
                out.append(dec)
                continue
            out.append(ch)
            if ch == in_quote or (in_quote in ("'", '"') and ch in ("\n", "\r")):
                in_quote = None
            i += 1
            continue
        if ch == "/" and (i + 1) < n and js_source[i + 1] == "/":
            j = i + 2
            while j < n and js_source[j] not in _JS_LINE_TERMINATORS:
                j += 1
            if j < n:
                out.append("\n")
                i = j + 1
            else:
                i = n
            continue
        if ch == "/" and (i + 1) < n and js_source[i + 1] == "*":
            end = js_source.find("*/", i + 2)
            out.append(" ")
            i = n if end == -1 else end + 2
            continue
        # Do not let `/*` inside a single-line regex character class `/a[/*]/` swallow downstream script as a comment
        if ch == "/":
            re_end = _scan_js_single_line_regex_with_cc_comment(js_source, i)
            if re_end is not None:
                out.append(js_source[i:re_end])
                i = re_end
                continue
        if ch == "\\":
            dec, i = _decode_js_string_escape(js_source, i)
            out.append(dec)
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_LIVE_URL_PREFIX_SUFFIXES: Tuple[str, ...] = (
    "https://",
    "http://",
    "https:/\\",
    "http:/\\",
    "https:\\/",
    "http:\\/",
    "https:\\\\",
    "http:\\\\",
    "https:/",
    "http:/",
    "https:\\",
    "http:\\",
    "https:",
    "http:",
    "https",
    "http",
    "htt",
    "ht",
    "h",
    "//",
    "/\\",
    "\\/",
    "\\\\",
    "/",
    "\\",
)
_UNCLOSED_IPV6_TAIL_RE = re.compile(
    r"(?:https?:[/\\]{1,2}|[/\\]{2})\[[0-9a-fA-F:.%a-zA-Z]{0,45}$",
    re.IGNORECASE,
)


def _prev_char_kind(cleaned_s: str, tail_start: int) -> str:
    if tail_start <= 0:
        return "start"
    ch = cleaned_s[tail_start - 1]
    if ch.isalnum():
        return "alnum"
    if ch == ":":
        return "colon"
    if ch in ("/", "\\"):
        return "slash"
    return "other"


def _url_tail_equiv_key(s: str) -> Tuple[str, str]:
    """
    Exact finite-state DFA equivalence key over URL-forming suffixes at the end of `s`:
    - Already-matching external URLs collapse to single sentinel `("MATCHED", "")`.
    - Non-matching mid-string dead prefixes (e.g. `"https:d000"`) are discarded so decoys
      collapse into `<= 130` exact `(prev_char_kind, live_suffix)` DFA states (`< 512`),
      making decoy eviction of live URL prefixes mathematically impossible.
    """
    if _find_simulator_external_url(s, allow_multiline_proto_rel_strip=True) is not None:
        return ("MATCHED", "")
    cleaned_s = s.translate(_WHATWG_TAB_NL_TABLE)
    low = cleaned_s.lower()
    m_v6 = _UNCLOSED_IPV6_TAIL_RE.search(cleaned_s)
    if m_v6:
        return (f"IPV6:{_prev_char_kind(cleaned_s, m_v6.start())}", cleaned_s[m_v6.start() :])
    for suf in _LIVE_URL_PREFIX_SUFFIXES:
        if low.endswith(suf):
            idx_s = len(cleaned_s) - len(suf)
            return (_prev_char_kind(cleaned_s, idx_s), suf)
    return (_prev_char_kind(cleaned_s, len(cleaned_s)), "")


def _url_tail_priority(s: str) -> int:
    """Rank candidates with active URL scheme/authority tails highest when pruning."""
    kind, tail = _url_tail_equiv_key(s)
    if kind == "MATCHED" or kind.startswith("IPV6:"):
        return 0
    if tail.startswith(("https:", "http:", "//", "/\\", "\\/", "\\\\")):
        return 0
    if tail.startswith(("https", "http")):
        return 1
    if tail.startswith(("htt", "ht")):
        return 2
    if tail.startswith(("/", "\\")):
        return 3
    if tail.startswith("h"):
        return 4
    return 5


def _eval_js_expr_tokens_for_urls(run_tokens: List[Tuple[str, str]]) -> List[str]:
    """
    Recursive-descent ECMAScript expression string-option evaluator over `run_tokens` with full
    operator precedence (Comma -> Assign/Cond -> Logical -> Binary -> Add -> Unary -> Postfix -> Primary),
    exact DFA URL-tail equivalence pruning (`<= 147` states, decoy-eviction-proof), iterative redundant
    parenthesis unwrapping, and fail-closed grouping depth cap.
    """
    lit_count = sum(1 for tk, _ in run_tokens if tk == "LIT")
    if lit_count < 2:
        return []

    emitted_set: set[str] = set()
    emitted_list: List[str] = []
    m_toks = len(run_tokens)
    pos = 0
    _MAX_CANDS = 512
    _PRUNE_TRIGGER = 256
    _MAX_GROUP_DEPTH = 96
    _MAX_IPV6_SLOTS = 16

    # Precompute matching `(` -> `)` indices in O(m_toks) for O(1)-depth redundant paren unwrapping
    match_close: Dict[int, int] = {}
    paren_stack: List[int] = []
    for idx_t, tok_t in enumerate(run_tokens):
        if tok_t == ("OP", "("):
            paren_stack.append(idx_t)
        elif tok_t == ("OP", ")") and paren_stack:
            match_close[paren_stack.pop()] = idx_t

    def _record_cand(s: str) -> None:
        if s and s not in emitted_set:
            emitted_set.add(s)
            emitted_list.append(s)

    def _prune_opts(opts: List[str]) -> List[str]:
        dedup: List[str] = []
        seen: set[str] = set()
        for item in opts:
            if item not in seen:
                seen.add(item)
                dedup.append(item)
                if _find_simulator_external_url(item, allow_multiline_proto_rel_strip=True):
                    _record_cand(item)
        if len(dedup) <= _PRUNE_TRIGGER:
            return dedup
        by_key: Dict[Tuple[str, str], str] = {}
        ipv6_slots = 0
        for item in dedup:
            k = _url_tail_equiv_key(item)
            if k[0].startswith("IPV6:"):
                if k not in by_key:
                    if ipv6_slots >= _MAX_IPV6_SLOTS:
                        continue
                    ipv6_slots += 1
                    by_key[k] = item
            elif k not in by_key:
                by_key[k] = item
        pruned = list(by_key.values())
        if len(pruned) > _MAX_CANDS:
            pruned.sort(key=_url_tail_priority)
            pruned = pruned[:_MAX_CANDS]
        return pruned

    def _union_opts(a: List[str], b: List[str]) -> List[str]:
        if not a:
            return b
        if not b:
            return a
        return _prune_opts(a + b)

    def _concat_opts(left: List[str], right: List[str]) -> List[str]:
        if not left:
            return right
        if not right:
            return left
        out: List[str] = []
        seen: set[str] = set()
        seen_keys: Dict[Tuple[str, str], str] = {}
        ipv6_slots = 0
        l_in = _prune_opts(left)
        r_in = _prune_opts(right)
        use_key_dedup = (len(l_in) * len(r_in)) > _PRUNE_TRIGGER
        for a in l_in:
            for b in r_in:
                c = a + b
                if _find_simulator_external_url(c, allow_multiline_proto_rel_strip=True):
                    _record_cand(c)
                if use_key_dedup:
                    ek = _url_tail_equiv_key(c)
                    if ek[0].startswith("IPV6:"):
                        if ek not in seen_keys:
                            if ipv6_slots >= _MAX_IPV6_SLOTS:
                                continue
                            ipv6_slots += 1
                            seen_keys[ek] = c
                    elif ek not in seen_keys:
                        seen_keys[ek] = c
                else:
                    if c not in seen:
                        seen.add(c)
                        out.append(c)
        if use_key_dedup:
            out = list(seen_keys.values())
            if len(out) > _MAX_CANDS:
                out.sort(key=_url_tail_priority)
                out = out[:_MAX_CANDS]
        return out

    # ExprVal = (opts: List[str], array_elems: Optional[List[List[str]]], num_int: Optional[int])
    _EMPTY_VAL: Tuple[List[str], Optional[List[List[str]]], Optional[int]] = ([], None, None)

    def _check_group_depth(depth: int) -> None:
        if depth > _MAX_GROUP_DEPTH:
            raise ValueError(
                f"Strict zero-URL policy violated (simulator JS expression exceeds maximum nesting depth {_MAX_GROUP_DEPTH})"
            )

    def _peek() -> Optional[Tuple[str, str]]:
        return run_tokens[pos] if pos < m_toks else None

    def _parse_comma(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        val = _parse_cond(depth)
        while pos < m_toks and run_tokens[pos] == ("OP", ","):
            for s in val[0]:
                _record_cand(s)
            pos += 1
            val = _parse_cond(depth)
        return val

    def _parse_cond(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        accum_opts: Optional[List[str]] = None
        while True:
            cond_val = _parse_logical(depth)
            if pos < m_toks and run_tokens[pos] == ("OP", "="):
                for s in cond_val[0]:
                    _record_cand(s)
                pos += 1
                continue
            if pos < m_toks and run_tokens[pos] == ("OP", "?"):
                # Yield standalone strings inside condition WITHOUT concatenating them into branches
                for s in cond_val[0]:
                    _record_cand(s)
                pos += 1
                then_val = _parse_comma(depth)
                accum_opts = then_val[0] if accum_opts is None else _union_opts(accum_opts, then_val[0])
                if pos < m_toks and run_tokens[pos] == ("OP", ":"):
                    pos += 1
                    continue
                return (accum_opts, None, None)
            if accum_opts is not None:
                return (_union_opts(accum_opts, cond_val[0]), None, None)
            return cond_val

    def _parse_logical(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        val = _parse_binary(depth)
        while pos < m_toks and run_tokens[pos][0] == "OP" and run_tokens[pos][1] in ("||", "&&", "??"):
            pos += 1
            rhs = _parse_binary(depth)
            val = (_union_opts(val[0], rhs[0]), None, None)
        return val

    _BINARY_OP_SET = frozenset(
        {"===", "!==", "==", "!=", "<=", ">=", "<", ">", "<<", ">>", ">>>", "&", "|", "^", "-", "*", "/", "%", "**"}
    )

    def _parse_binary(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        val = _parse_add(depth)
        while pos < m_toks and (
            (run_tokens[pos][0] == "OP" and run_tokens[pos][1] in _BINARY_OP_SET)
            or (run_tokens[pos][0] == "IDENT" and run_tokens[pos][1] in ("in", "instanceof"))
        ):
            for s in val[0]:
                _record_cand(s)
            pos += 1
            rhs = _parse_add(depth)
            for s in rhs[0]:
                _record_cand(s)
            val = _EMPTY_VAL
        return val

    def _parse_add(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        val = _parse_unary(depth)
        while pos < m_toks and run_tokens[pos] == ("OP", "+"):
            pos += 1
            rhs = _parse_unary(depth)
            val = (_concat_opts(val[0], rhs[0]), None, None)
        return val

    def _parse_unary(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        unary_ops: List[str] = []
        while pos < m_toks:
            tok = run_tokens[pos]
            if (tok[0] == "OP" and tok[1] in ("!", "~", "+", "-")) or (
                tok[0] == "IDENT" and tok[1] in ("typeof", "void", "delete")
            ):
                unary_ops.append(tok[1])
                pos += 1
                continue
            break
        val = _parse_postfix(depth)
        if not unary_ops:
            return val
        for s in val[0]:
            _record_cand(s)
        num = val[2]
        for op in reversed(unary_ops):
            if op == "-" and num is not None:
                num = -num
            elif op == "+" and num is not None:
                num = +num
            else:
                num = None
        return ([], None, num)

    def _parse_call_args(depth: int) -> List[Tuple[List[str], Optional[List[List[str]]], Optional[int]]]:
        nonlocal pos
        args: List[Tuple[List[str], Optional[List[List[str]]], Optional[int]]] = []
        if pos < m_toks and run_tokens[pos] == ("OP", ")"):
            pos += 1
            return args
        while pos < m_toks:
            arg_val = _parse_cond(depth)
            args.append(arg_val)
            if pos < m_toks and run_tokens[pos] == ("OP", ","):
                pos += 1
                if pos < m_toks and run_tokens[pos] == ("OP", ")"):
                    pos += 1
                    break
                continue
            if pos < m_toks and run_tokens[pos] == ("OP", ")"):
                pos += 1
            break
        return args

    def _parse_postfix(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        val = _parse_primary(depth)
        while pos < m_toks:
            tok = run_tokens[pos]
            if tok[0] == "DOT_IDENT":
                meth = tok[1]
                pos += 1
                if pos < m_toks and run_tokens[pos] == ("OP", "("):
                    _check_group_depth(depth + 1)
                    pos += 1
                    call_args = _parse_call_args(depth + 1)
                    if meth == "concat":
                        acc = val[0]
                        for a_opts, _, _ in call_args:
                            acc = _concat_opts(acc, a_opts)
                        val = (acc, None, None)
                    elif meth == "join" and val[1] is not None:
                        elems = val[1]
                        if not call_args:
                            sep_opts = [","]
                        else:
                            sep_opts = call_args[0][0] or [","]
                        joined_all: List[str] = []
                        for sep in sep_opts[:8]:
                            if not elems:
                                joined_all.append("")
                                continue
                            acc = elems[0] if elems[0] else [""]
                            for el in elems[1:]:
                                acc = _concat_opts(acc, [sep])
                                acc = _concat_opts(acc, el if el else [""])
                            joined_all.extend(acc)
                        val = (_prune_opts(joined_all), None, None)
                    elif meth == "toLowerCase":
                        val = (_prune_opts([s.lower() for s in val[0]]), None, None)
                    elif meth == "toUpperCase":
                        val = (_prune_opts([s.upper() for s in val[0]]), None, None)
                    elif meth == "trim":
                        val = (_prune_opts([s.strip() for s in val[0]]), None, None)
                    elif meth == "replace" and len(call_args) >= 2 and val[0] and call_args[0][0] and call_args[1][0]:
                        out_r: List[str] = []
                        for s_src in val[0][:32]:
                            for s_pat in call_args[0][0][:8]:
                                for s_rep in call_args[1][0][:8]:
                                    out_r.append(s_src.replace(s_pat, s_rep, 1))
                        val = (_prune_opts(out_r), None, None)
                    elif meth == "replaceAll" and len(call_args) >= 2 and val[0] and call_args[0][0] and call_args[1][0]:
                        out_ra: List[str] = []
                        for s_src in val[0][:32]:
                            for s_pat in call_args[0][0][:8]:
                                for s_rep in call_args[1][0][:8]:
                                    out_ra.append(s_src.replace(s_pat, s_rep))
                        val = (_prune_opts(out_ra), None, None)
                    elif meth == "slice" and val[0] and len(call_args) >= 1 and call_args[0][2] is not None:
                        s_start = call_args[0][2]
                        s_end: Optional[int] = None
                        valid_slice = True
                        if len(call_args) >= 2:
                            if call_args[1][2] is not None:
                                s_end = call_args[1][2]
                            else:
                                valid_slice = False
                        if valid_slice:
                            val = (_prune_opts([s[s_start:s_end] for s in val[0]]), None, None)
                        else:
                            for s in val[0]:
                                _record_cand(s)
                            val = _EMPTY_VAL
                    elif meth == "substring" and val[0] and len(call_args) >= 1 and call_args[0][2] is not None:
                        sub_a = max(0, call_args[0][2])
                        sub_b: Optional[int] = None
                        valid_sub = True
                        if len(call_args) >= 2:
                            if call_args[1][2] is not None:
                                sub_b = max(0, call_args[1][2])
                            else:
                                valid_sub = False
                        if valid_sub:
                            out_sub: List[str] = []
                            for s_src in val[0]:
                                if sub_b is None:
                                    out_sub.append(s_src[sub_a:])
                                else:
                                    lo_i, hi_i = (sub_a, sub_b) if sub_a <= sub_b else (sub_b, sub_a)
                                    out_sub.append(s_src[lo_i:hi_i])
                            val = (_prune_opts(out_sub), None, None)
                        else:
                            for s in val[0]:
                                _record_cand(s)
                            val = _EMPTY_VAL
                    else:
                        for a_opts, _, _ in call_args:
                            for s in a_opts:
                                _record_cand(s)
                        for s in val[0]:
                            _record_cand(s)
                        val = _EMPTY_VAL
                else:
                    val = _EMPTY_VAL
                continue
            if tok == ("OP", "["):
                _check_group_depth(depth + 1)
                pos += 1
                idx_val = _parse_comma(depth + 1)
                if pos < m_toks and run_tokens[pos] == ("OP", "]"):
                    pos += 1
                for s in idx_val[0]:
                    _record_cand(s)
                if val[1] is not None:
                    elems = val[1]
                    if idx_val[2] is not None and 0 <= idx_val[2] < len(elems):
                        val = (elems[idx_val[2]], None, None)
                    else:
                        merged: List[str] = []
                        for el in elems:
                            merged.extend(el)
                        val = (_prune_opts(merged), None, None)
                else:
                    val = _EMPTY_VAL
                continue
            if tok == ("OP", "("):
                _check_group_depth(depth + 1)
                pos += 1
                call_args = _parse_call_args(depth + 1)
                for a_opts, _, _ in call_args:
                    for s in a_opts:
                        _record_cand(s)
                for s in val[0]:
                    _record_cand(s)
                val = _EMPTY_VAL
                continue
            break
        return val

    def _parse_primary(depth: int) -> Tuple[List[str], Optional[List[List[str]]], Optional[int]]:
        nonlocal pos
        if pos >= m_toks:
            return _EMPTY_VAL
        tk, tv = run_tokens[pos]
        if tk == "LIT":
            pos += 1
            return ([tv], None, None)
        if tk == "TPL_START":
            _check_group_depth(depth + 1)
            pos += 1
            acc: List[str] = [""]
            while pos < m_toks:
                ctk, ctv = run_tokens[pos]
                if ctk == "TPL_END":
                    pos += 1
                    break
                if ctk == "LIT":
                    pos += 1
                    acc = _concat_opts(acc, [ctv])
                elif ctk == "TPL_EXPR_START":
                    pos += 1
                    inner = _parse_comma(depth + 1)
                    if pos < m_toks and run_tokens[pos][0] == "TPL_EXPR_END":
                        pos += 1
                    if inner[0]:
                        acc = _concat_opts(acc, inner[0])
                else:
                    pos += 1
            return (acc, None, None)
        if tk == "OP" and tv == "(":
            orig_close = match_close.get(pos)
            close_idx = orig_close
            unwrapped = 0
            while (
                close_idx is not None
                and (pos + 1) < m_toks
                and run_tokens[pos + 1] == ("OP", "(")
                and match_close.get(pos + 1) == close_idx - 1
            ):
                pos += 1
                close_idx -= 1
                unwrapped += 1
            _check_group_depth(depth + 1)
            pos += 1
            inner = _parse_comma(depth + 1)
            if orig_close is not None and pos == close_idx:
                pos = orig_close + 1
            else:
                consumed = 0
                while consumed <= unwrapped and pos < m_toks and run_tokens[pos] == ("OP", ")"):
                    pos += 1
                    consumed += 1
            return inner
        if tk == "OP" and tv == "[":
            _check_group_depth(depth + 1)
            pos += 1
            elems: List[List[str]] = []
            while pos < m_toks:
                if run_tokens[pos] == ("OP", "]"):
                    pos += 1
                    break
                if run_tokens[pos] == ("OP", ","):
                    elems.append([""])
                    pos += 1
                    continue
                el_val = _parse_cond(depth + 1)
                elems.append(el_val[0])
                if pos < m_toks and run_tokens[pos] == ("OP", ","):
                    pos += 1
                    continue
                if pos < m_toks and run_tokens[pos] == ("OP", "]"):
                    pos += 1
                break
            return ([], elems, None)
        if tk == "NUM":
            pos += 1
            n_int: Optional[int] = None
            raw_clean = tv.replace("_", "")
            if raw_clean.isdigit():
                try:
                    n_int = int(raw_clean)
                except ValueError:
                    n_int = None
            return ([], None, n_int)
        if tk in ("IDENT", "GLUE"):
            pos += 1
            return _EMPTY_VAL
        return _EMPTY_VAL

    # Parse sequence of expressions in run_tokens (defensively advancing past unexpected tokens)
    while pos < m_toks:
        start_pos = pos
        res = _parse_comma(0)
        for s in res[0]:
            _record_cand(s)
        if pos == start_pos:
            pos += 1
    return emitted_list


def _iter_js_string_and_template_literals(js_source: str) -> Iterable[str]:
    """Deterministically extract JS string ('...', \"...\") and template (`...`) literal contents, concatenated template quasis, division-safe regex spans, and recursive-descent expression-evaluated literal compositions."""
    i = 0
    n = len(js_source)
    expect_regex = True
    prev_was_dot = False
    expr_brace_next = False
    stmt_start = True
    just_saw_stmt_ident = False
    pending_stmt_paren = False
    pending_fn_class_stack: List[int] = []
    template_brace_stack: List[int] = []
    template_quasis_stack: List[List[str]] = []
    brace_is_expr_stack: List[bool] = []
    paren_is_stmt_stack: List[bool] = []
    declared_locals: set[str] = set()
    in_var_decl = False
    expect_decl_ident = False
    decl_depth = 0
    run_paren_depth = 0
    run_bracket_depth = 0
    run_ternary_depth = 0
    _GLUE_WORDS = frozenset({"true", "false", "null", "undefined"})
    _STMT_FLUSH_KEYWORDS = frozenset(
        {
            "return", "throw", "case", "var", "let", "const", "function", "class",
            "if", "else", "for", "while", "do", "switch", "break", "continue",
            "try", "catch", "finally", "debugger",
        }
    )
    run_tokens: List[Tuple[str, str]] = []

    def _flush_literal_run() -> Iterable[str]:
        nonlocal run_tokens, run_paren_depth, run_bracket_depth, run_ternary_depth
        if not run_tokens:
            return
        toks = run_tokens
        run_tokens = []
        run_paren_depth = 0
        run_bracket_depth = 0
        run_ternary_depth = 0
        for cand in _eval_js_expr_tokens_for_urls(toks):
            yield cand

    while i < n:
        ch = js_source[i]
        if ch in " \t\r\n\f\v\u2028\u2029":
            i += 1
            continue
        # Skip // single-line comments up to ANY ECMAScript LineTerminator (\n, \r, \u2028, \u2029)
        if ch == "/" and (i + 1) < n and js_source[i + 1] == "/":
            j = i + 2
            while j < n and js_source[j] not in _JS_LINE_TERMINATORS:
                j += 1
            i = n if j >= n else j + 1
            continue
        # Preserve single-line regex with `[/*]` so `/*` inside `[...]` never starts a block comment
        if ch == "/":
            re_cc_end = _scan_js_single_line_regex_with_cc_comment(js_source, i)
            if re_cc_end is not None:
                for out_s in _flush_literal_run():
                    yield out_s
                i = re_cc_end
                while i < n and js_source[i].isalpha():
                    i += 1
                expect_regex = False
                prev_was_dot = False
                expr_brace_next = False
                stmt_start = False
                just_saw_stmt_ident = False
                pending_stmt_paren = False
                continue
        # Skip /* ... */ block comments
        if ch == "/" and (i + 1) < n and js_source[i + 1] == "*":
            end = js_source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        # Skip JS RegExp literals /pattern/flags when `/` occurs in expression-start position,
        # ALSO inspecting any closed quoted literals inside the span so division/regex ambiguities cannot hide URLs
        if ch == "/" and expect_regex:
            j = i + 1
            in_cc = False
            closed = False
            while j < n:
                rc = js_source[j]
                if rc == "\\" and (j + 1) < n:
                    if js_source[j + 1] in _JS_LINE_TERMINATORS:
                        break
                    j += 2
                    continue
                if rc in _JS_LINE_TERMINATORS:
                    break
                if rc == "[":
                    in_cc = True
                elif rc == "]":
                    in_cc = False
                elif rc == "/" and not in_cc:
                    j += 1
                    while j < n and js_source[j].isalpha():
                        j += 1
                    closed = True
                    break
                j += 1
            if closed:
                for out_s in _flush_literal_run():
                    yield out_s
                span_body = js_source[i + 1 : j]
                inner_lits = _extract_quoted_literals_from_span(span_body)
                for inner_lit in inner_lits:
                    yield inner_lit
                if len(inner_lits) >= 2:
                    yield "".join(inner_lits)
                i = j
                expect_regex = False
                prev_was_dot = False
                expr_brace_next = False
                stmt_start = False
                just_saw_stmt_ident = False
                pending_stmt_paren = False
                continue
            for out_s in _flush_literal_run():
                yield out_s
            i += 1
            expect_regex = True
            prev_was_dot = False
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            continue
        # JS single/double-quoted string literals
        if ch in ("'", '"'):
            quote = ch
            i += 1
            buf: List[str] = []
            while i < n:
                c = js_source[i]
                if c == "\\":
                    dec, i = _decode_js_string_escape(js_source, i)
                    buf.append(dec)
                    continue
                if c == quote:
                    i += 1
                    break
                if c in ("\n", "\r"):
                    i += 1
                    break
                buf.append(c)
                i += 1
            lit_val = "".join(buf)
            yield lit_val
            run_tokens.append(("LIT", lit_val.translate(_WHATWG_TAB_NL_TABLE)))
            expect_regex = False
            prev_was_dot = False
            expr_brace_next = False
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            continue
        # JS template literals (`...` with nested ${...} expression support and concatenated quasi emission)
        if ch == "`" or (ch == "}" and template_brace_stack and template_brace_stack[-1] == 0):
            if ch == "`":
                template_quasis_stack.append([])
                run_tokens.append(("TPL_START", ""))
            else:
                template_brace_stack.pop()
                run_tokens.append(("TPL_EXPR_END", ""))
            i += 1
            buf = []
            hit_interp = False
            while i < n:
                c = js_source[i]
                if c == "\\":
                    dec, i = _decode_js_string_escape(js_source, i)
                    buf.append(dec)
                    continue
                if c == "$" and (i + 1) < n and js_source[i + 1] == "{":
                    template_brace_stack.append(0)
                    i += 2
                    expect_regex = True
                    prev_was_dot = False
                    expr_brace_next = True
                    stmt_start = False
                    just_saw_stmt_ident = False
                    pending_stmt_paren = False
                    hit_interp = True
                    break
                if c == "`":
                    i += 1
                    expect_regex = False
                    prev_was_dot = False
                    expr_brace_next = False
                    stmt_start = False
                    just_saw_stmt_ident = False
                    pending_stmt_paren = False
                    break
                buf.append(c)
                i += 1
            chunk = "".join(buf)
            yield chunk
            run_tokens.append(("LIT", chunk.translate(_WHATWG_TAB_NL_TABLE)))
            if hit_interp:
                run_tokens.append(("TPL_EXPR_START", ""))
            else:
                run_tokens.append(("TPL_END", ""))
            if template_quasis_stack:
                template_quasis_stack[-1].append(chunk)
                if not hit_interp:
                    joined_quasis = "".join(template_quasis_stack.pop())
                    if joined_quasis != chunk:
                        yield joined_quasis
            continue
        if ch == "{":
            if in_var_decl and expect_decl_ident:
                declared_locals.update(_extract_js_destructuring_idents(js_source, i))
                expect_decl_ident = False
            if not template_brace_stack:
                for out_s in _flush_literal_run():
                    yield out_s
            else:
                template_brace_stack[-1] += 1
            if in_var_decl:
                decl_depth += 1
            fn_class_body = bool(pending_fn_class_stack and pending_fn_class_stack[-1] == 0)
            if fn_class_body:
                pending_fn_class_stack.pop()
                is_expr = True
            else:
                is_expr = expr_brace_next
            brace_is_expr_stack.append(is_expr)
            i += 1
            expect_regex = True
            prev_was_dot = False
            expr_brace_next = False if fn_class_body else is_expr
            stmt_start = True if fn_class_body else (not is_expr)
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
            continue
        if ch == "}":
            if not template_brace_stack:
                for out_s in _flush_literal_run():
                    yield out_s
            else:
                template_brace_stack[-1] -= 1
            if in_var_decl:
                if decl_depth > 0:
                    decl_depth -= 1
                else:
                    in_var_decl = False
                    expect_decl_ident = False
            was_expr_brace = brace_is_expr_stack.pop() if brace_is_expr_stack else False
            i += 1
            expect_regex = not was_expr_brace
            prev_was_dot = False
            expr_brace_next = False
            stmt_start = not was_expr_brace
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            continue
        # Postfix/prefix ++ and -- operators preserve prior expression-end vs expression-start state
        if (ch == "+" and (i + 1) < n and js_source[i + 1] == "+") or (
            ch == "-" and (i + 1) < n and js_source[i + 1] == "-"
        ):
            prev_was_dot = False
            expr_brace_next = expect_regex
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            i += 2
            continue
        # Arrow function => starts an expression/block
        if ch == "=" and (i + 1) < n and js_source[i + 1] == ">":
            if not template_brace_stack and run_paren_depth == 0 and run_bracket_depth == 0:
                for out_s in _flush_literal_run():
                    yield out_s
            expect_regex = True
            prev_was_dot = False
            expr_brace_next = False
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            i += 2
            continue
        # Dot property access: record DOT_IDENT on next identifier without flushing active expression
        if ch == ".":
            prev_was_dot = True
            expect_regex = False
            expr_brace_next = False
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
            i += 1
            continue
        # Identifiers / keywords
        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (js_source[j].isalnum() or js_source[j] in ("_", "$")):
                j += 1
            word = js_source[i:j]
            if prev_was_dot:
                run_tokens.append(("DOT_IDENT", word))
                expect_regex = False
                expr_brace_next = False
                just_saw_stmt_ident = False
                pending_stmt_paren = False
                expect_decl_ident = False
            else:
                if word in _STMT_FLUSH_KEYWORDS and not template_brace_stack and run_paren_depth == 0 and run_bracket_depth == 0:
                    for out_s in _flush_literal_run():
                        yield out_s
                if word in _GLUE_WORDS:
                    run_tokens.append(("GLUE", word))
                elif word not in _STMT_FLUSH_KEYWORDS:
                    run_tokens.append(("IDENT", word))
                if expect_decl_ident:
                    declared_locals.add(word)
                    expect_decl_ident = False
                elif word in ("const", "let", "var"):
                    in_var_decl = True
                    expect_decl_ident = True
                    decl_depth = 0
                elif word in ("function", "catch"):
                    declared_locals.update(_extract_js_fn_or_catch_param_idents(js_source, j, word))
                elif _peek_js_arrow_after(js_source, j):
                    declared_locals.add(word)
                elif word in ("await", "yield") and _peek_js_bare_assign_after(js_source, j):
                    declared_locals.add(word)
                if word in ("function", "class") and expr_brace_next:
                    pending_fn_class_stack.append(0)
                if word == "async" and expr_brace_next:
                    expect_regex = False
                    expr_brace_next = True
                else:
                    expect_regex = (word in _JS_REGEX_PREFIX_KEYWORDS) or (
                        word in ("await", "yield") and word not in declared_locals
                    )
                    expr_brace_next = word in _JS_EXPR_BRACE_PREFIX_KEYWORDS
                just_saw_stmt_ident = stmt_start and word not in _JS_REGEX_PREFIX_KEYWORDS and word not in _JS_PAREN_STMT_KEYWORDS
                pending_stmt_paren = word in _JS_PAREN_STMT_KEYWORDS
            stmt_start = word in ("else", "do", "debugger")
            prev_was_dot = False
            i = j
            continue
        # Numbers
        if ch.isdigit():
            j = i + 1
            while j < n and (js_source[j].isalnum() or js_source[j] in (".", "_")):
                j += 1
            run_tokens.append(("NUM", js_source[i:j]))
            expect_regex = False
            prev_was_dot = False
            expr_brace_next = False
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            i = j
            continue
        # Track balanced parens for nested `function(...) { ... }` expressions, arrow params, and statement headers (`if`/`while`/`for`/`with`)
        prev_was_dot = False
        if ch == "(":
            if not pending_stmt_paren:
                declared_locals.update(_extract_js_param_idents_from_paren(js_source, i, require_arrow=True))
            run_tokens.append(("OP", "("))
            run_paren_depth += 1
            if in_var_decl:
                decl_depth += 1
            paren_is_stmt_stack.append(pending_stmt_paren)
            pending_stmt_paren = False
            if pending_fn_class_stack:
                pending_fn_class_stack[-1] += 1
            expect_regex = True
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
        elif ch == ")":
            run_tokens.append(("OP", ")"))
            if run_paren_depth > 0:
                run_paren_depth -= 1
            if in_var_decl and decl_depth > 0:
                decl_depth -= 1
            was_stmt_paren = paren_is_stmt_stack.pop() if paren_is_stmt_stack else False
            if pending_fn_class_stack and pending_fn_class_stack[-1] > 0:
                pending_fn_class_stack[-1] -= 1
            if was_stmt_paren:
                expect_regex = True
                expr_brace_next = False
                stmt_start = True
            else:
                expect_regex = False
                expr_brace_next = False
                stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
        elif ch == "[":
            if in_var_decl and expect_decl_ident:
                declared_locals.update(_extract_js_destructuring_idents(js_source, i))
                expect_decl_ident = False
            run_tokens.append(("OP", "["))
            run_bracket_depth += 1
            if in_var_decl:
                decl_depth += 1
            expect_regex = True
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
        elif ch == "]":
            run_tokens.append(("OP", "]"))
            if run_bracket_depth > 0:
                run_bracket_depth -= 1
            if in_var_decl and decl_depth > 0:
                decl_depth -= 1
            expect_regex = False
            expr_brace_next = False
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
        elif ch == ";":
            for out_s in _flush_literal_run():
                yield out_s
            while pending_fn_class_stack and pending_fn_class_stack[-1] == 0:
                pending_fn_class_stack.pop()
            in_var_decl = False
            decl_depth = 0
            expect_regex = True
            expr_brace_next = False
            stmt_start = True
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
        elif ch == ":":
            run_tokens.append(("OP", ":"))
            if run_ternary_depth > 0:
                run_ternary_depth -= 1
            expect_regex = True
            if just_saw_stmt_ident and not paren_is_stmt_stack:
                expr_brace_next = False
                stmt_start = True
            else:
                expr_brace_next = True
                stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
        elif (i + 2) < n and js_source[i : i + 3] in ("===", "!==", ">>>"):
            run_tokens.append(("OP", js_source[i : i + 3]))
            expect_regex = True
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
            i += 3
            continue
        elif (
            ch == "?"
            and (i + 1) < n
            and js_source[i + 1] == "."
            and ((i + 2) >= n or not js_source[i + 2].isdigit())
        ):
            nxt_oc = _skip_js_ws_and_comments(js_source, i + 2)
            if nxt_oc < n and js_source[nxt_oc] in ("[", "("):
                prev_was_dot = False
            else:
                prev_was_dot = True
            expect_regex = False
            expr_brace_next = False
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
            i += 2
            continue
        elif (i + 1) < n and js_source[i : i + 2] in ("&&", "||", "??", "==", "!=", "<=", ">=", "<<", ">>", "**"):
            run_tokens.append(("OP", js_source[i : i + 2]))
            expect_regex = True
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
            i += 2
            continue
        elif ch == "=":
            if not template_brace_stack and run_paren_depth == 0 and run_bracket_depth == 0 and run_ternary_depth == 0:
                for out_s in _flush_literal_run():
                    yield out_s
            else:
                run_tokens.append(("OP", "="))
            expect_regex = True
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
            expect_decl_ident = False
        elif ch in ("+", ",", "?", "!", "~", "&", "|", "^", "-", "*", "%", "<", ">", "/"):
            run_tokens.append(("OP", ch))
            if ch == "?":
                run_ternary_depth += 1
            if ch == "," and in_var_decl and decl_depth == 0:
                expect_decl_ident = True
            elif ch != ",":
                expect_decl_ident = False
            expect_regex = True
            expr_brace_next = True
            stmt_start = False
            just_saw_stmt_ident = False
            pending_stmt_paren = False
        i += 1
    for out_s in _flush_literal_run():
        yield out_s


def _normalize_css_for_security_scan(text: str, *, max_hex_digits: int = 6) -> str:
    """Strip CSS /*...*/ comments (string-quote aware) and decode CSS Syntax L3 escapes for external-URL checks."""
    # 1. Strip /* ... */ comments deterministically while honoring '...' / "..." CSS strings and backslash escapes
    no_comments: List[str] = []
    i = 0
    n = len(text)
    in_quote: Optional[str] = None
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and (i + 1) < n:
                if text[i + 1] == "\r" and (i + 2) < n and text[i + 2] == "\n":
                    no_comments.append(text[i : i + 3])
                    i += 3
                else:
                    no_comments.append(text[i : i + 2])
                    i += 2
                continue
            no_comments.append(ch)
            if ch == in_quote or ch in ("\n", "\r", "\f"):
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            no_comments.append(ch)
            i += 1
            continue
        if ch == "\\" and (i + 1) < n:
            if text[i + 1] == "\r" and (i + 2) < n and text[i + 2] == "\n":
                no_comments.append(text[i : i + 3])
                i += 3
            else:
                no_comments.append(text[i : i + 2])
                i += 2
            continue
        if ch == "/" and (i + 1) < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                break
            i = end + 2
            continue
        no_comments.append(ch)
        i += 1
    cleaned = "".join(no_comments)

    # 2. Decode CSS backslash escapes (\H{1,max_hex_digits}[ws]?, \<newline> line continuation, or \<char>)
    out: List[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch != "\\" or (i + 1) >= n:
            out.append(ch)
            i += 1
            continue
        nxt = cleaned[i + 1]
        if nxt in "0123456789abcdefABCDEF":
            j = i + 1
            limit = min(n, i + 1 + max_hex_digits)
            while j < limit and cleaned[j] in "0123456789abcdefABCDEF":
                j += 1
            code = int(cleaned[i + 1 : j], 16)
            if j < n and cleaned[j] in " \t\f":
                j += 1
            elif j < n and cleaned[j] == "\r":
                j += 2 if (j + 1 < n and cleaned[j + 1] == "\n") else 1
            elif j < n and cleaned[j] == "\n":
                j += 1
            if code in (0x09, 0x0A, 0x0D) or (0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF)):
                out.append(chr(code))
            else:
                out.append(" ")
            i = j
            continue
        if nxt == "\r":
            i += 3 if (i + 2 < n and cleaned[i + 2] == "\n") else 2
            continue
        if nxt in ("\n", "\f"):
            i += 2
            continue
        out.append(nxt)
        i += 2
    return "".join(out)


def _scan_raw_tag_starts(text: str, *, disallowed_tags: FrozenSet[str]) -> Optional[str]:
    """Deterministic non-regex scan for raw/unclosed '<tag' or '</tag' starts matching disallowed_tags."""
    i = 0
    n = len(text)
    while i < n:
        idx = text.find("<", i)
        if idx == -1:
            return None
        j = idx + 1
        is_end = False
        if j < n and text[j] == "/":
            is_end = True
            j += 1
        name_start = j
        if j < n and text[j].isascii() and text[j].isalpha():
            j += 1
            while j < n and (text[j].isascii() and (text[j].isalnum() or text[j] in ("-", "_"))):
                j += 1
            tag_name = text[name_start:j].lower()
            if tag_name in disallowed_tags:
                if j >= n or not (text[j].isascii() and text[j].isalnum()):
                    return f"</{tag_name}>" if is_end else f"<{tag_name}>"
        i = idx + 1
    return None


def _find_disallowed_html_tag(
    text: str,
    *,
    disallowed_tags: FrozenSet[str],
    respect_cdata: bool = False,
) -> Optional[str]:
    """Inspect HTML/Markdown text with stdlib HTMLParser plus unclosed-tag start scanning."""

    class _DisallowedTagParser(HTMLParser):
        CDATA_CONTENT_ELEMENTS = ("script", "style") if respect_cdata else ()

        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self.found: Optional[str] = None

        def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            if self.found is None and tag.lower() in disallowed_tags:
                self.found = f"<{tag.lower()}>"

        def handle_startendtag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            if self.found is None and tag.lower() in disallowed_tags:
                self.found = f"<{tag.lower()}/>"

        def handle_endtag(self, tag: str) -> None:
            if self.found is None and tag.lower() in disallowed_tags:
                self.found = f"</{tag.lower()}>"

    parser = _DisallowedTagParser()
    parser.feed(text)
    parser.close()
    if parser.found is not None:
        return parser.found
    return _scan_raw_tag_starts(text, disallowed_tags=disallowed_tags)


def _validate_css_snippet(
    css_raw: str,
    *,
    source_label: str,
    context: str,
    strict_zero_url: bool,
) -> None:
    """Validate an individual <style> block or style attribute independently across decoded + CSS-normalized layers."""
    if not css_raw:
        return
    for layer_name, cand in _iter_decoded_layers(css_raw, context):
        norm6 = _normalize_css_for_security_scan(cand, max_hex_digits=6)
        norm2 = _normalize_css_for_security_scan(cand, max_hex_digits=2)
        variants: List[Tuple[str, str]] = [(layer_name, cand)]
        if norm6 != cand:
            variants.append((f"{layer_name}:css_norm", norm6))
        if norm2 not in (cand, norm6):
            variants.append((f"{layer_name}:css_norm2", norm2))
        expanded_variants: List[Tuple[str, str]] = []
        seen_css_texts: set[str] = set()
        for check_label, text_to_scan in variants:
            if text_to_scan not in seen_css_texts:
                seen_css_texts.add(text_to_scan)
                expanded_variants.append((check_label, text_to_scan))
            stripped_ws = text_to_scan.translate(_WHATWG_TAB_NL_TABLE)
            if stripped_ws not in seen_css_texts:
                seen_css_texts.add(stripped_ws)
                expanded_variants.append((f"{check_label}:whatwg_strip", stripped_ws))
        for check_label, text_to_scan in expanded_variants:
            for rule_name, rx in _CSS_EXTERNAL_RESOURCE_PATTERNS:
                match = rx.search(text_to_scan)
                if match:
                    raise ValueError(
                        f"[{source_label}] Disallowed HTML construct ({rule_name}, {check_label}): "
                        f"{match.group(0)!r}"
                    )
            img_hit = _find_css_image_func_external_resource(text_to_scan)
            if img_hit is not None:
                raise ValueError(
                    f"[{source_label}] Disallowed HTML construct (external_css_image_set, {check_label}): "
                    f"{img_hit!r}"
                )
            uri_match = _DANGEROUS_URI_RE.search(text_to_scan)
            if uri_match:
                raise ValueError(
                    f"[{source_label}] Disallowed CSS URI scheme (dangerous_uri_scheme, {check_label}): "
                    f"{uri_match.group(0)!r}"
                )
            bad_snippet = _find_simulator_external_url(
                text_to_scan, allow_multiline_proto_rel_strip=True
            )
            if bad_snippet is not None:
                if strict_zero_url:
                    raise ValueError(
                        f"[{source_label}] Strict zero-URL policy violated in simulator CSS "
                        f"({check_label}): {bad_snippet!r}"
                    )
                raise ValueError(
                    f"[{source_label}] Disallowed HTML construct (external_css_url, {check_label}): "
                    f"{bad_snippet!r}"
                )


def _inspect_rendered_html_with_parser(
    html_text: str,
    *,
    source_label: str,
    strict_zero_url: bool = False,
) -> None:
    """Validate rendered HTML elements, attributes, and per-block CSS via HTMLParser(convert_charrefs=False)."""

    class _HtmlSecurityParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self._in_style = False
            self._style_chunks: List[str] = []

        def _flush_style_block(self) -> None:
            if not self._in_style:
                return
            css_body = "".join(self._style_chunks)
            self._in_style = False
            self._style_chunks = []
            _validate_css_snippet(
                css_body,
                source_label=source_label,
                context="style_element",
                strict_zero_url=strict_zero_url,
            )

        def _check_element(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            tag_low = tag.lower()
            for raw_attr_name, raw_attr_val in attrs:
                attr_low = (raw_attr_name or "").strip().lower()
                if not attr_low:
                    continue
                if attr_low.startswith("on") and len(attr_low) > 2 and attr_low[2:].isascii() and attr_low[2:].isalpha():
                    raise ValueError(
                        f"[{source_label}] Disallowed HTML construct (inline_event_handler): "
                        f"<{tag_low} {attr_low}=...>"
                    )
                if tag_low == "meta" and attr_low == "http-equiv" and raw_attr_val is not None:
                    if html.unescape(raw_attr_val).strip().lower() == "refresh":
                        raise ValueError(
                            f"[{source_label}] Disallowed HTML construct (meta_refresh): "
                            f"<meta http-equiv={raw_attr_val!r}>"
                        )
                ext_rule = _HTML_EXTERNAL_ATTR_RULES.get((tag_low, attr_low))
                if ext_rule is not None:
                    raise ValueError(
                        f"[{source_label}] Disallowed HTML construct ({ext_rule}): "
                        f"<{tag_low} {attr_low}={raw_attr_val!r}>"
                    )
                global_ext_rule = _HTML_GLOBAL_EXTERNAL_ATTRS.get(attr_low)
                if global_ext_rule is not None:
                    raise ValueError(
                        f"[{source_label}] Disallowed HTML construct ({global_ext_rule}): "
                        f"<{tag_low} {attr_low}={raw_attr_val!r}>"
                    )
                if attr_low == "style" and raw_attr_val is not None:
                    _validate_css_snippet(
                        raw_attr_val,
                        source_label=source_label,
                        context=f"{tag_low}@style",
                        strict_zero_url=strict_zero_url,
                    )
                if raw_attr_val is not None:
                    unesc_attr = html.unescape(raw_attr_val)
                    compact_val = "".join(
                        ch for ch in unesc_attr if ord(ch) > 0x20 and ord(ch) != 0x7F
                    ).lower()
                    if "javascript:" in compact_val or "data:text/html" in compact_val:
                        raise ValueError(
                            f"[{source_label}] Disallowed HTML construct (dangerous_uri_scheme): "
                            f"<{tag_low} {attr_low}=...>"
                        )
                    if strict_zero_url:
                        for cand_attr in (raw_attr_val, unesc_attr):
                            bad_attr_url = _find_simulator_external_url(
                                cand_attr, allow_multiline_proto_rel_strip=True
                            )
                            if bad_attr_url is not None:
                                raise ValueError(
                                    f"[{source_label}] Strict zero-URL policy violated in simulator attribute "
                                    f"(<{tag_low} {attr_low}>): {bad_attr_url!r}"
                                )

        def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            self._check_element(tag, attrs)
            if tag.lower() == "style":
                self._flush_style_block()
                self._in_style = True
                self._style_chunks = []

        def handle_startendtag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            tag_low = tag.lower()
            if tag_low in ("style", "script"):
                raise ValueError(
                    f"[{source_label}] Disallowed self-closing rawtext HTML tag: <{tag_low}/>"
                )
            self._check_element(tag, attrs)

        def handle_data(self, data: str) -> None:
            if self._in_style:
                self._style_chunks.append(data)

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "style":
                self._flush_style_block()

        def close(self) -> None:
            super().close()
            self._flush_style_block()

    parser = _HtmlSecurityParser()
    parser.feed(html_text)
    parser.close()


def _count_script_start_tokens(html_text: str) -> int:
    """Count raw lowercase '<script' start-tag tokens outside tag-name continuations without regexes."""
    lower = html_text.lower()
    count = 0
    i = 0
    n = len(lower)
    while i < n:
        idx = lower.find("<script", i)
        if idx == -1:
            break
        end_idx = idx + 7
        if end_idx >= n or not (lower[end_idx].isascii() and (lower[end_idx].isalnum() or lower[end_idx] in ("-", "_", ":"))):
            count += 1
        i = end_idx
    return count


def _extract_script_blocks(html_text: str) -> List[Tuple[Dict[str, str], str, int, int]]:
    """Extract all <script> elements via stdlib HTMLParser (fail-closed on malformed/unclosed tags)."""
    line_starts: List[int] = [0]
    for idx, ch in enumerate(html_text):
        if ch == "\n":
            line_starts.append(idx + 1)

    def _to_offset(pos: Tuple[int, int]) -> int:
        line_no, col_no = pos
        return line_starts[line_no - 1] + col_no

    class _ScriptBlockParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self.blocks: List[Tuple[Dict[str, str], str, int, int]] = []
            self._cur_attrs: Dict[str, str] | None = None
            self._body_start: int = 0
            self._buf: List[str] = []

        def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            if tag.lower() == "script":
                if self._cur_attrs is not None:
                    raise ValueError("Nested <script> tag rejected")
                raw_start = self.get_starttag_text() or ""
                self._cur_attrs = {k.lower(): (v if v is not None else "") for k, v in attrs}
                self._body_start = _to_offset(self.getpos()) + len(raw_start)
                self._buf = []

        def handle_startendtag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
            if tag.lower() == "script":
                raise ValueError("Self-closing <script/> tag rejected")

        def handle_data(self, data: str) -> None:
            if self._cur_attrs is not None:
                self._buf.append(data)

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script" and self._cur_attrs is not None:
                body_end = _to_offset(self.getpos())
                self.blocks.append((self._cur_attrs, "".join(self._buf), self._body_start, body_end))
                self._cur_attrs = None
                self._buf = []

        def close(self) -> None:
            super().close()
            if self._cur_attrs is not None:
                raise ValueError("Unclosed <script> tag rejected")

    parser = _ScriptBlockParser()
    parser.feed(html_text)
    parser.close()
    return parser.blocks
_SIMULATOR_BUILTIN_TEXTAREA = (
    '<textarea id="vpp-def-rationale" class="vpp-textarea" '
    'placeholder="Document compensating controls and review plan..."></textarea>'
)
_REPORT_BRAND_SVG = (
    '<svg viewBox="0 0 128 128" width="38" height="38" fill="none" role="img" aria-label="VulnParse-Pin emblem">'
    "<defs>"
    '<clipPath id="vpp-clip-l-report"><path d="M64 23.5 L25 36.5 C27 72 40 94 64 108.5 Z" /></clipPath>'
    '<clipPath id="vpp-clip-r-report"><path d="M64 23.5 L103 36.5 C101 72 88 94 64 108.5 Z" /></clipPath>'
    '<mask id="vpp-cutout-report"><rect width="128" height="128" fill="#FFFFFF" />'
    '<path d="M49 2.5 H79 L75.5 11.5 L74 24.5 L82.5 33 V37.5 H70.5 L69 81 L66.5 125 H61.5 L59 81 L57.5 37.5 H45.5 V33 L54 24.5 L52.5 11.5 Z" fill="#000000" />'
    '<circle cx="64" cy="74" r="13.5" fill="#000000" /></mask>'
    "</defs>"
    '<g mask="url(#vpp-cutout-report)">'
    '<path d="M64 17 L18 32 C20 74 35 100 64 116 Z" fill="#111318" />'
    '<path d="M64 23.5 L25 36.5 C27 72 40 94 64 108.5 Z" fill="#1E2128" />'
    '<g clip-path="url(#vpp-clip-l-report)" stroke="#8B93A1" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M40 28 V43 L47 50 V56" /><path d="M23 55 H35 L42 62 V74" /><path d="M27 69 L36 78 L46 88 V102" />'
    '<circle cx="47" cy="56" r="2.6" fill="#8B93A1" stroke="none" /><circle cx="42" cy="74" r="2.6" fill="#8B93A1" stroke="none" />'
    "</g>"
    '<path d="M64 17 L110 32 C108 74 93 100 64 116 Z" fill="#B91622" />'
    '<path d="M64 23.5 L103 36.5 C101 72 88 94 64 108.5 Z" fill="#FFFFFF" />'
    '<g clip-path="url(#vpp-clip-r-report)" stroke="#B91622" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M88 28 V43 L81 50 V56" /><path d="M105 55 H93 L86 62 V74" /><path d="M101 69 L92 78 L82 88 V102" />'
    '<circle cx="81" cy="56" r="2.6" fill="#B91622" stroke="none" /><circle cx="86" cy="74" r="2.6" fill="#B91622" stroke="none" />'
    "</g>"
    "</g>"
    "<g>"
    '<path d="M53 6 H75 L72 11 L70 26 L78 34 H67.5 L66.2 80 L64 123 L61.8 80 L60.5 34 H50 L58 26 L56 11 Z" fill="#B91622" />'
    '<circle cx="64" cy="74" r="9" fill="#B91622" />'
    '<path d="M64 6 H75 L72 11 L70 26 L78 34 H67.5 L66.2 80 L64 123 Z" fill="#8F101A" />'
    '<path d="M64 65 A9 9 0 0 1 64 83 Z" fill="#8F101A" />'
    "</g>"
    "</svg>"
)
_SIMULATOR_PLACEHOLDER_IP = 'placeholder="10.20.0.15/32"'
_SIMULATOR_PLACEHOLDER_IP_SAFE = 'placeholder="198.51.100.15/32"'


def _reject_non_finite_json(constant: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {constant!r}")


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


def _iter_decoded_layers(text: str, layer_prefix: str) -> List[Tuple[str, str]]:
    """Expand raw text across raw, HTML-unescaped, URL-unquoted, and 3-round iterative decode layers."""
    seen: set[str] = {text}
    layers: List[Tuple[str, str]] = [(f"{layer_prefix}:raw", text)]

    html_unescaped = html.unescape(text)
    if html_unescaped not in seen:
        seen.add(html_unescaped)
        layers.append((f"{layer_prefix}:html_unescaped", html_unescaped))

    url_unquoted = urllib.parse.unquote(text)
    if url_unquoted not in seen:
        seen.add(url_unquoted)
        layers.append((f"{layer_prefix}:url_unquoted", url_unquoted))

    cur = text
    converged = False
    for round_idx in range(1, 65):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            converged = True
            break
        if nxt not in seen:
            seen.add(nxt)
            layers.append((f"{layer_prefix}:iterative_decode_r{round_idx}", nxt))
        cur = nxt
    if not converged and html.unescape(urllib.parse.unquote(cur)) != cur:
        raise ValueError(
            f"[{layer_prefix}] Excessive nested HTML/URL entity encoding (>64 decode rounds)"
        )

    return layers


def _check_layers_for_common_markers(
    text: str,
    *,
    source_label: str,
    layer_prefix: str,
    forbid_md_tags: bool,
) -> None:
    layers = _iter_decoded_layers(text, layer_prefix)
    for layer_name, candidate in layers:
        for rule_name, rx in _COMMON_FORBIDDEN_PATTERNS:
            match = rx.search(candidate)
            if match:
                raise ValueError(
                    f"[{source_label}] Sensitive marker blocked by {rule_name} "
                    f"({layer_name}): {match.group(0)!r}"
                )
        if forbid_md_tags:
            bad_tag = _find_disallowed_html_tag(candidate, disallowed_tags=_MARKDOWN_DANGEROUS_TAGS)
            if bad_tag is not None:
                raise ValueError(
                    f"[{source_label}] Dangerous HTML tag blocked ({layer_name}): "
                    f"{bad_tag!r}"
                )


def _extract_vpp_commands_from_block(block: str) -> List[Tuple[str, List[str]]]:
    extracted: List[Tuple[str, List[str]]] = []
    joined = re.sub(r"\\\r?\n", " ", block)
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for seg in re.split(r"\s*(?:&&|\|\||;|\|)\s*", line):
            seg = seg.strip()
            if not seg:
                continue
            try:
                toks = shlex.split(seg, comments=True)
            except ValueError:
                continue
            if not toks or toks[0] not in ("vpp", "vulnparse-pin"):
                continue
            if len(toks) < 2:
                continue
            first = toks[1]
            if first in ("--version", "-v", "--help", "-h"):
                continue
            extracted.append((first, toks[2:]))
    return extracted


def _verify_markdown_fenced_vpp_commands(content: str, *, source_label: str) -> None:
    _, subparsers_map = build_parser()
    flag_catalog: Dict[str, set[str]] = {}
    for subcommand, subparser in subparsers_map.items():
        opts: set[str] = set()
        for action in subparser._actions:
            opts.update(action.option_strings)
        flag_catalog[subcommand] = opts

    for block in _FENCED_BLOCK_RE.findall(content):
        for subcommand, rest_tokens in _extract_vpp_commands_from_block(block):
            if subcommand not in SUBCOMMANDS:
                raise ValueError(
                    f"[{source_label}] Fenced block uses unknown vpp subcommand: {subcommand!r}"
                )
            valid_flags = flag_catalog[subcommand]
            for tok in rest_tokens:
                if not tok.startswith("--") or tok == "--":
                    continue
                flag_name = tok.split("=", 1)[0]
                if flag_name not in valid_flags:
                    raise ValueError(
                        f"[{source_label}] Fenced block uses unknown flag {flag_name!r} "
                        f"on 'vpp {subcommand}'"
                    )


def assert_zero_sensitive_markers(
    content: str,
    *,
    kind: str,
    source_label: str,
) -> None:
    """Fail-closed verification of rendered showcase artifacts across all decode layers.

    Supported ``kind`` values:
      - ``markdown``
      - ``json``
      - ``html`` (offline roadmap / dossier HTML)
      - ``simulator_html`` (standalone interactive ``simulator-html``)
    """
    if kind not in ("markdown", "json", "html", "simulator_html"):
        raise ValueError(f"Unsupported verification kind: {kind!r}")

    if kind == "markdown":
        _check_layers_for_common_markers(
            content,
            source_label=source_label,
            layer_prefix="md",
            forbid_md_tags=True,
        )
        fence_lines = [
            line.strip() for line in content.splitlines() if line.strip().startswith("```")
        ]
        if len(fence_lines) % 2 != 0:
            raise ValueError(
                f"[{source_label}] Unbalanced Markdown code fences: found {len(fence_lines)} fence lines"
            )
        if re.search(r"^\s*~~~", content, re.MULTILINE):
            raise ValueError(f"[{source_label}] Tilde code fences (~~~) are disallowed in showcase Markdown")
        _verify_markdown_fenced_vpp_commands(content, source_label=source_label)
        return

    if kind == "json":
        parsed = json.loads(content, parse_constant=_reject_non_finite_json)
        _check_layers_for_common_markers(
            content,
            source_label=source_label,
            layer_prefix="json",
            forbid_md_tags=True,
        )
        for jpath, val in _iter_json_strings(parsed):
            _check_layers_for_common_markers(
                val,
                source_label=source_label,
                layer_prefix=f"json_value:{jpath}",
                forbid_md_tags=True,
            )
        return

    # HTML & simulator_html checks
    _check_layers_for_common_markers(
        content,
        source_label=source_label,
        layer_prefix=kind,
        forbid_md_tags=False,
    )

    for layer_name, candidate in _iter_decoded_layers(content, kind):
        for rule_name, rx in _HTML_EXTERNAL_RESOURCE_PATTERNS:
            match = rx.search(candidate)
            if match:
                raise ValueError(
                    f"[{source_label}] Disallowed HTML construct ({rule_name}, {layer_name}): {match.group(0)!r}"
                )

    strict_zero_url = kind == "simulator_html"
    if kind == "simulator_html":
        tag_check_html = content.replace(_SIMULATOR_BUILTIN_TEXTAREA, "", 1).replace(
            WORKBENCH_BRAND_SVG, "", 1
        )
    else:
        tag_check_html = content.replace(_REPORT_BRAND_SVG, "", 1)
    for layer_name, candidate in _iter_decoded_layers(tag_check_html, kind):
        bad_tag = _find_disallowed_html_tag(
            candidate,
            disallowed_tags=_HTML_DANGEROUS_TAGS,
            respect_cdata=(kind == "simulator_html"),
        )
        if bad_tag is not None:
            raise ValueError(
                f"[{source_label}] Disallowed embedded HTML tag ({layer_name}): {bad_tag!r}"
            )
    _inspect_rendered_html_with_parser(content, source_label=source_label, strict_zero_url=strict_zero_url)
    for layer_name, candidate in _iter_decoded_layers(tag_check_html, kind):
        if layer_name != f"{kind}:raw":
            _inspect_rendered_html_with_parser(
                candidate, source_label=source_label, strict_zero_url=strict_zero_url
            )

    # Check any <script type="application/json"> (including #vpp-sim-snapshot) via HTMLParser
    try:
        script_blocks = _extract_script_blocks(content)
    except ValueError as exc:
        raise ValueError(f"[{source_label}] Malformed <script> tag structure: {exc}") from exc

    raw_script_count = _count_script_start_tokens(content)
    if len(script_blocks) != raw_script_count:
        raise ValueError(
            f"[{source_label}] Malformed <script> tag count mismatch "
            f"(parsed={len(script_blocks)}, raw={raw_script_count})"
        )

    json_script_count = 0
    sim_snapshot_bodies: List[str] = []
    for attrs, body, _start, _end in script_blocks:
        is_json_script = attrs.get("type", "").strip().lower() == "application/json"
        if is_json_script:
            json_script_count += 1
            parsed_embed = json.loads(body, parse_constant=_reject_non_finite_json)
            for jpath, val in _iter_json_strings(parsed_embed):
                _check_layers_for_common_markers(
                    val,
                    source_label=source_label,
                    layer_prefix=f"embedded_json:{jpath}",
                    forbid_md_tags=True,
                )
                if kind == "simulator_html" and _find_simulator_external_url(
                    val, allow_multiline_proto_rel_strip=True
                ) is not None:
                    raise ValueError(
                        f"[{source_label}] External URL disallowed inside simulator snapshot ({jpath}): {val!r}"
                    )
            if attrs.get("id") == "vpp-sim-snapshot":
                sim_snapshot_bodies.append(body)
        elif kind == "simulator_html":
            for js_lit in _iter_js_string_and_template_literals(body):
                bad_js_url = _find_simulator_external_url(js_lit, allow_multiline_proto_rel_strip=True)
                if bad_js_url is not None:
                    raise ValueError(
                        f"[{source_label}] Strict zero-URL policy violated in simulator JS literal: {bad_js_url!r}"
                    )
            decoded_js_body = _strip_js_comments_and_decode_escapes_for_scan(body)
            bad_js_decoded = _find_simulator_external_url(
                decoded_js_body, allow_multiline_proto_rel_strip=False
            )
            if bad_js_decoded is not None:
                raise ValueError(
                    f"[{source_label}] Strict zero-URL policy violated in simulator JS decoded pass: {bad_js_decoded!r}"
                )
            bad_js_raw = _scan_simulator_js_raw_unskipped(body)
            if bad_js_raw is not None:
                raise ValueError(
                    f"[{source_label}] Strict zero-URL policy violated in simulator JS raw pass: {bad_js_raw!r}"
                )
            if not _is_canonical_workbench_js(body):
                raise ValueError(
                    f"[{source_label}] Strict zero-URL policy: non-canonical <script> disallowed in simulator_html"
                )

    script_count = len(script_blocks)
    if kind == "html":
        if script_count > 0 and json_script_count != script_count:
            raise ValueError(
                f"[{source_label}] Unexpected <script> element in static HTML report ({script_count})"
            )
        return

    # simulator_html strict offline checks (https?://, protocol-relative //host, IPv6, WHATWG tab/NL)
    for layer_name, candidate in _iter_decoded_layers(content, kind):
        bad_snippet = _find_simulator_external_url(candidate, allow_multiline_proto_rel_strip=False)
        if bad_snippet is not None:
            raise ValueError(
                f"[{source_label}] Strict zero-URL policy violated in simulator HTML ({layer_name}): {bad_snippet!r}"
            )

    if len(sim_snapshot_bodies) != 1:
        raise ValueError(
            f"[{source_label}] Missing <script id=\"vpp-sim-snapshot\" type=\"application/json\">"
        )
    if script_count != 2:
        raise ValueError(
            f"[{source_label}] Expected exactly 2 <script> tags in simulator HTML, found {script_count}"
        )
    snapshot = json.loads(sim_snapshot_bodies[0], parse_constant=_reject_non_finite_json)
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != "vpp.simulator.v1":
        raise ValueError(f"[{source_label}] Invalid simulator snapshot schema_version")


# ---------------------------------------------------------------------------
# Path safety & CLI helpers
# ---------------------------------------------------------------------------

def _validate_corpus_dir(corpus_dir: Path) -> Path:
    if corpus_dir.is_symlink():
        raise ValueError(f"Refusing symlinked corpus directory: {corpus_dir}")
    if not corpus_dir.exists() or not corpus_dir.is_dir():
        raise ValueError(f"Corpus directory does not exist or is not a directory: {corpus_dir}")
    for rel in _REQUIRED_CORPUS_FILES:
        rel_path = Path(rel)
        cur = corpus_dir
        for part in rel_path.parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Refusing symlinked corpus subdirectory: {cur}")
        candidate = corpus_dir / rel_path
        if candidate.is_symlink():
            raise ValueError(f"Refusing symlinked corpus input file: {candidate}")
        if not candidate.is_file():
            raise ValueError(f"Missing required corpus file: {candidate}")
    return corpus_dir


def _validate_output_dir(output_dir: Path) -> Path:
    if output_dir.is_symlink():
        raise ValueError(f"Refusing symlinked output directory: {output_dir}")
    # Also reject symlinked intermediate parents created by caller (skip OS roots)
    os_skip = {Path("/"), Path("/tmp"), Path("/var"), Path("/var/folders")}
    for ancestor in output_dir.parents:
        if ancestor in os_skip:
            break
        if ancestor.is_symlink():
            raise ValueError(f"Refusing output directory beneath symlinked parent: {ancestor}")
    if output_dir.exists() and not output_dir.is_dir():
        raise ValueError(f"Output path exists and is not a directory: {output_dir}")
    if output_dir.exists():
        for name in SHOWCASE_FILENAMES:
            target = output_dir / name
            if target.is_symlink():
                raise ValueError(f"Refusing symlinked output file target: {target}")
    return output_dir


def _must_cli(argv: Sequence[str], label: str, allowed: Tuple[int, ...] = (0,)) -> int:
    rc = cli_main(list(argv))
    if rc not in allowed:
        raise RuntimeError(f"vpp step {label!r} exited with unexpected code {rc} (allowed={allowed})")
    return rc


def _prepare_offline_simulator_html(raw_html: str) -> str:
    """Ensure the static simulator HTML has zero RFC 1918 placeholders and zero http(s):// strings."""
    cleaned = raw_html.replace(_SIMULATOR_PLACEHOLDER_IP, _SIMULATOR_PLACEHOLDER_IP_SAFE, 1)
    snap_blocks = [
        (body, start, end)
        for attrs, body, start, end in _extract_script_blocks(cleaned)
        if attrs.get("id") == "vpp-sim-snapshot"
    ]
    if len(snap_blocks) != 1:
        raise ValueError("Missing vpp-sim-snapshot script tag in exported simulator HTML")

    snap_body, start, end = snap_blocks[0]
    snapshot = json.loads(snap_body, parse_constant=_reject_non_finite_json)

    def _strip_schemes(obj: Any) -> Any:
        if isinstance(obj, str):
            return _ANY_HTTP_URL_RE.sub("", obj)
        if isinstance(obj, list):
            return [_strip_schemes(item) for item in obj]
        if isinstance(obj, dict):
            return {k: _strip_schemes(v) for k, v in obj.items()}
        return obj

    sanitized_snapshot = _strip_schemes(snapshot)
    raw_json = json.dumps(
        sanitized_snapshot,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    safe_json = (
        raw_json.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return cleaned[:start] + safe_json + cleaned[end:]


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vpp-showcase-", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _atomic_write_text(target: Path, content: str) -> None:
    _atomic_write_bytes(target, content.encode("utf-8"))


# ---------------------------------------------------------------------------
# Plain-English report composition
# ---------------------------------------------------------------------------

def _prepend_reader_summary(title: str, bullets: Sequence[str], body: str) -> str:
    lines = [
        f"> **Executive Reader Summary — {title}**",
        ">",
    ]
    for bullet in bullets:
        lines.append(f"> - {bullet}")
    lines.append("")
    lines.append("---")
    lines.append("")
    return "\n".join(lines) + body.lstrip("\n")


def _inject_html_reader_summary(
    html_doc: str,
    title: str,
    bullets: Sequence[Tuple[str, str]],
) -> str:
    """Insert a CSP-safe, zero-external-link Executive Reader Summary card right after </header>."""
    items_html = "\n".join(
        f"        <li><strong>{html.escape(label, quote=True)}:</strong> {html.escape(text, quote=True)}</li>"
        for label, text in bullets
    )
    banner = (
        '\n    <section class="card" aria-label="Executive Reader Summary">\n'
        f"      <h3>Executive Reader Summary — {html.escape(title, quote=True)}</h3>\n"
        "      <ul>\n"
        f"{items_html}\n"
        "      </ul>\n"
        "    </section>\n"
    )
    anchor = "</header>"
    idx = html_doc.find(anchor)
    if idx < 0:
        raise ValueError(f"Expected {anchor!r} anchor in HTML report for {title!r}")
    insert_at = idx + len(anchor)
    return html_doc[:insert_at] + banner + html_doc[insert_at:]


def _format_pct(value: float) -> str:
    return f"{value:.1f}%"


def _build_executive_validation_report(metrics: Dict[str, Any]) -> str:
    w1 = metrics["wave1_summary"]
    w2 = metrics["wave2_summary"]
    sim_kev = metrics["simulations"]["clear_kev"]
    sim_top3 = metrics["simulations"]["top_3"]
    actions = metrics["remediation_actions"]
    assets = metrics["assets"]
    formats = metrics["raw_evidence_by_format"]
    sast_rows = metrics["static_sast_guardrail"]
    pre_kev_rows = metrics["pre_kev_and_kev"]
    diff_sum = metrics["wave1_to_wave2_diff"]
    manifest_info = metrics["runmanifest"]

    total_raw_evidence = sum(int(row["raw_evidence_rows"]) for row in formats)
    shadow_count = sum(1 for a in assets if a["inventory_status"] == "unmatched_shadow")
    matched_count = sum(1 for a in assets if a["inventory_status"] == "matched")
    top3_share_pct = float(sim_top3["risk_reduction_pct"])
    top3_findings_resolved = int(sim_top3["delta"]["finding_count"])
    kev_actions_needed = int(sim_kev["selected_action_count"])
    kev_risk_pct = float(sim_kev["risk_reduction_pct"])
    kev_findings_resolved = int(sim_kev["delta"]["finding_count"])

    top_actions_rows = []
    for act in actions[:8]:
        act_type = act["action_type"]
        target_key = str(act.get("target_key") or "")
        if act_type == "rebuild_image":
            why_note = "Rebuilds the container image and patches dozens of OS/application CVEs in one rollout."
        elif act_type == "remediate_service":
            why_note = "Hardens a live exposed service port or web server configuration on the target host."
        elif act_type == "fix_code_location":
            if "/admin/console" in target_key:
                why_note = "Locks down an exposed, unauthenticated Shadow IT admin console (CWE-306)."
            elif int(act.get("p1_count", 0)) > 0:
                why_note = "Fixes a high-confidence command-injection code path corroborated by ACI@3.0 ML on an internet-facing asset."
            else:
                why_note = "Fixes a static source-code flaw capped at P2 (60-day) by the SAST confidence guardrail."
        else:
            why_note = "Upgrades a single dependency to eliminate targeted CVEs."
        safe_title = str(act["title"]).replace("|", "\\|")
        top_actions_rows.append(
            f"| #{act['rank']} | `{act['action_type']}` | {safe_title} | {act['finding_count']} | "
            f"{act['kev_count']} | {act['p1_count']} | {act['operational_risk_reduced']:.2f} | "
            f"{act['cumulative_risk_share'] * 100:.1f}% | {why_note} |"
        )

    asset_rows = []
    for a in assets:
        status_label = "Managed (`matched`)" if a["inventory_status"] == "matched" else "Shadow IT (`unmatched_shadow`)"
        exposure_label = (
            "Internet-Facing"
            if a["internet_facing"] is True
            else ("Internal Only" if a["internet_facing"] is False else "Unknown (Shadow)")
        )
        ports_str = ", ".join(str(p) for p in a["open_ports"]) if a["open_ports"] else "None"
        safe_key = str(a["canonical_key"]).replace("|", "\\|")
        asset_rows.append(
            f"| `{a['ip_address'] or a['asset_id']}` | `{safe_key}` | {status_label} | "
            f"{exposure_label} | {ports_str} | {a['finding_count']} |"
        )

    format_rows = []
    for row in formats:
        format_rows.append(
            f"| `{row['source_format']}` | {row['raw_evidence_rows']} | {row['distinct_findings']} |"
        )

    sast_capped_count = sum(1 for row in sast_rows if row["priority_tier"] != "P1")
    sast_promoted_count = sum(1 for row in sast_rows if row["priority_tier"] == "P1")
    sast_summary_lines = []
    for row in sast_rows:
        if row["priority_tier"] == "P1":
            tier_note = "corroborated by high-confidence ACI@3.0 ML on an internet-facing asset -> `P1` (`14-day`, behind active 3-day KEVs)"
        else:
            tier_note = f"SAST P1-cap guardrail applied -> capped at `{row['priority_tier']}` (`60-day`)"
        sast_summary_lines.append(
            f"- `{row['location_uri']}:{row['line_number']}` — **{row['title']}** "
            f"(mode=`{row['detection_mode']}`, signal reliability=`{row['signal_reliability']:.2f}`, "
            f"{tier_note})."
        )

    pre_kev_bullet = ""
    for row in pre_kev_rows:
        if row["pre_kev_flag"]:
            pre_kev_bullet = (
                f"- **Pre-KEV Breakout Early Warning (`{row['cve_id']}`):** Even before formal CISA KEV listing, "
                f"EPSS velocity jumped by `+{row['epss_delta_7d']:.3f}` over 7 days (score `{row['epss_score']:.2f}`, "
                f"Pre-KEV score `{row['pre_kev_score']:.2f}`). VulnParse-Pin flags this early so teams patch before mass exploitation begins."
            )
            break

    return "\n".join(
        [
            "# VulnParse-Pin v2.1.0 — Executive Validation Report (6-Scanner Offline Lab)",
            "",
            "This report translates a real, end-to-end **6-scanner vulnerability management exercise** into plain English for security leaders, engineering managers, MSP clients, and compliance auditors. Every number below comes directly from running **VulnParse-Pin (`vpp`) v2.1.0** offline across two scan waves (`lab-wave-1` -> `lab-wave-2`) under the **CISA BOD 26-04** triage profile.",
            "",
            "---",
            "",
            "## The 60-Second Executive Takeaway",
            "",
            f"- **6 Real Scanners Unified Offline:** Ingested live outputs from **Trivy**, **Grype**, **OpenGrep SAST**, **Nuclei**, **Nmap**, and **Greenbone/OpenVAS** across **{len(assets)} targets** spanning 3 tiers ({matched_count} managed assets + {shadow_count} unmanaged Shadow IT hosts).",
            f"- **Noise Collapsed Automatically:** Compressed **{total_raw_evidence} raw scanner evidence rows** into **{w2['total_findings']} deduplicated Wave 2 findings** (`{w2['cve_findings']}` CVE threats + `{w2['exposure_findings']}` live exposures/weaknesses) and grouped them into just **{len(actions)} ranked remediation actions**.",
            f"- **3 Image Rebuilds Eliminate {_format_pct(top3_share_pct)} of Total Risk:** Applying only the **Top 3** container rebuild actions resolves **{top3_findings_resolved} of {w2['total_findings']} findings** and cuts total operational risk by **{_format_pct(top3_share_pct)}** — while just **{kev_actions_needed} actions** clear **100% of CISA KEV** findings ({kev_findings_resolved} findings, **{_format_pct(kev_risk_pct)}** risk reduction).",
            f"- **Stale Waivers Caught Before an Audit:** Between Wave 1 and Wave 2, VulnParse-Pin detected **{w2['deferred_invalidated']} invalidated deferrals** (including `CVE-2021-33503`, whose prior risk acceptance broke when it entered CISA KEV and crossed its EPSS limit) and exited `vpp diff --fail-on stale-assumption` with fail-closed CI code **`{diff_sum['exit_code']}`**.",
            f"- **Pre-KEV Early Warning & SAST Noise Caps:** Caught **{w2['pre_kev_findings']} Pre-KEV breakout findings** from live EPSS velocity surges, merged **OpenVAS + Nuclei + Nmap** detections on Shadow IT host `198.51.100.99` into a single asset without duplicate rows, and applied the `0.55` SAST signal-reliability guardrail across **{len(sast_rows)} static findings** (capping **{sast_capped_count}** at `P2`/`60-day` while letting **{sast_promoted_count}** ML-corroborated exposed command-injection risk surface at `P1`/`14-day`).",
            f"- **Cryptographic Audit Proof Offline:** Sealed the Wave 2 run with a hash-chained `RunManifest` digest (`{manifest_info['manifest_digest']}`) that passed `vpp verify` cleanly (`{manifest_info['verify_status']}`) with zero external network calls.",
            "",
            "---",
            "",
            "## Before vs. After VulnParse-Pin",
            "",
            "| Operational Challenge | Without VulnParse-Pin (Raw Multi-Scanner Spreadsheets) | With VulnParse-Pin v2.1.0 (Verified Wave 2 Results) |",
            "| :--- | :--- | :--- |",
            f"| **Cross-Scanner Duplication** | Analysts chase **{total_raw_evidence} disconnected alerts** across 6 separate scanner formats and schemas. | Deduplicated into **{w2['total_findings']} unique findings** across 6 scanners, preserving every scanner's provenance. |",
            f"| **Remediation Overload** | Patching {w2['total_findings']} findings one-by-one looks like months of engineering backlog. | Compressed into **{len(actions)} minimum-patch actions**; the **Top 3 rebuilds** alone remove **{_format_pct(top3_share_pct)}** of risk ({top3_findings_resolved} findings). |",
            "| **Expired / Broken Risk Waivers** | Static spreadsheet exceptions silently stay \"deferred\" even after active exploitation starts. | **Falsifiable assumptions** automatically invalidated **2 stale deferrals** when KEV/EPSS changed and failed the CI gate (exit code `2`). |",
            "| **Shadow IT Blind Spots** | Unknown hosts discovered by Nmap, OpenVAS, and Nuclei spawn duplicate rows or get missed entirely. | Automatically merged **OpenVAS + Nuclei + Nmap** telemetry onto Shadow IT hosts `198.51.100.99` and `198.51.100.31` with zero duplicate asset records. |",
            f"| **Static SAST Alert Fatigue** | Unverified static code warnings flood P1 queues alongside active internet-facing KEVs. | Signal-reliability (`0.55`) guardrails capped **{sast_capped_count} of {len(sast_rows)} static SAST alerts** at `P2`/`60-day`, promoting only **{sast_promoted_count}** ML-corroborated exposed RCE path (`14-day`). |",
            "| **Executive & Auditor Proof** | Teams manually stitch screenshots and spreadsheets for QBRs and PCI/BOD audits. | One-command offline **Decision Defense Dossier**, **Executive Roadmap**, **QBR Simulation**, and interactive **Zero-CDN HTML Simulator**, all backed by `vpp verify`. |",
            "",
            "---",
            "",
            "## Wave 1 -> Wave 2 Empirical Scorecard",
            "",
            "| Metric | Wave 1 (`lab-wave-1`, ML `shadow`) | Wave 2 (`lab-wave-2`, ML `active`) | Operational Meaning |",
            "| :--- | :---: | :---: | :--- |",
            f"| **Total Assets (Managed / Shadow)** | {len(assets)} ({matched_count} / {shadow_count}) | {len(assets)} ({matched_count} / {shadow_count}) | All 5 targets tracked cleanly; 2 Shadow IT hosts surfaced without inventory noise. |",
            f"| **Deduplicated Findings (Total)** | {w1['total_findings']} | {w2['total_findings']} | Wave 2 detected 1 new live Nuclei probe (`vpp-lab-wave2-xz`) on `edge-api`. |",
            f"| **Track A (CVE Threats) / Track B (Exposures)** | {w1['cve_findings']} / {w1['exposure_findings']} | {w2['cve_findings']} / {w2['exposure_findings']} | Dual-track scoring ranks CVE threats and misconfigurations on one scale. |",
            f"| **CISA KEV Findings** | {w1['kev_findings']} | {w2['kev_findings']} | Persisting `CVE-2021-44228` plus newly added `CVE-2021-33503` (2 assets) and Wave 2 `CVE-2024-3094`. |",
            f"| **Pre-KEV Early Warning Findings** | {w1['pre_kev_findings']} | {w2['pre_kev_findings']} | EPSS 7-day surge triggered early warning on `CVE-2023-43804` before KEV listing. |",
            f"| **Invalidated Deferrals (`deferred_invalidated`)** | {w1['deferred_invalidated']} | {w2['deferred_invalidated']} | Prior waiver on `CVE-2021-33503` broke `in_kev=false` and `max_epss=0.05` across 2 assets. |",
            f"| **Priority Tiers (`P1` / `P2` / `P3` / `P4`)** | {w1['by_priority_tier'].get('P1', 0)} / {w1['by_priority_tier'].get('P2', 0)} / {w1['by_priority_tier'].get('P3', 0)} / {w1['by_priority_tier'].get('P4', 0)} | {w2['by_priority_tier'].get('P1', 0)} / {w2['by_priority_tier'].get('P2', 0)} / {w2['by_priority_tier'].get('P3', 0)} / {w2['by_priority_tier'].get('P4', 0)} | Clear separation between urgent 3-day emergencies and routine upgrade backlog. |",
            f"| **Minimum-Patch Remediation Actions** | {w1['remediation_action_count']} | {len(actions)} | {w2['total_findings']} Wave 2 findings collapse into {len(actions)} actionable engineering tickets. |",
            f"| **Diff Gate (`--fail-on stale-assumption`)** | Baseline | Exit code `{diff_sum['exit_code']}` | CI/CD automatically halts release when prior security assumptions expire. |",
            "",
            "### What Each of the 6 Scanners Contributed",
            "",
            "Each scanner checks a different layer of the stack. VulnParse-Pin ingests all six offline and unifies their evidence into one asset-aware backlog:",
            "",
            "| Scanner | Layer Inspected | Plain-English Role in This Validation Lab |",
            "| :--- | :--- | :--- |",
            "| **Trivy** | Container & OS/App Dependencies (`sarif-2.1.0`) | Identifies vulnerable OS libraries and app packages inside `edge-api`, `internal-svc`, and `juice-shop`. |",
            "| **Grype** | SBOM / Package Cross-Check (`sarif-2.1.0`) | Scans the same `edge-api` packages independently so VulnParse-Pin proves deterministic cross-scanner deduplication. |",
            "| **OpenGrep SAST** | Application Source Code (`sarif-2.1.0`) | Flags static source-code flaws (`CWE-78`, `CWE-89`, `CWE-798`) so `vpp` demonstrates its `0.55` SAST confidence guardrail. |",
            "| **Nuclei** | Live HTTP Templates (`nuclei-jsonl`) | Confirms active exposed routes (`vpp-lab-shadow-admin`, Spring Actuator, Wave 2 `CVE-2024-3094` probe) over the network. |",
            "| **Nmap** | Network Port & Service Discovery (`--nmap`) | Supplies live open-port context (`80`, `3000`, `8080`, `8081`, `8888`, `9000`) to confirm exposure and enrich Shadow IT hosts. |",
            "| **Greenbone / OpenVAS** | Full Network Vulnerability Scan (`openvas-xml`) | Probes live HTTP and service exposures across all 5 targets, fusing directly onto Shadow IT host `198.51.100.99` with zero duplicates. |",
            "",
            "### Scanner Coverage & Deduplication (Wave 2)",
            "",
            "| Scanner Format | Raw Evidence Rows | Distinct Deduplicated Findings |",
            "| :--- | :---: | :---: |",
            *format_rows,
            "",
            "### Target Topology (Sanitized RFC 5737 `198.51.100.0/24`)",
            "",
            "| IP / Identifier | Canonical Asset Key | Inventory Status | Exposure Posture | Open Ports | Wave 2 Findings |",
            "| :--- | :--- | :--- | :--- | :--- | :---: |",
            *asset_rows,
            "",
            "---",
            "",
            "## Minimum-Patch-Set Compression (Top Ranked Actions)",
            "",
            f"Instead of handing engineering teams **{w2['total_findings']} individual tickets**, VulnParse-Pin's `Remediation@1.0` pass computes the smallest set of concrete changes that eliminate the most operational risk first:",
            "",
            "| Rank | Action Type | Recommended Action | Findings Resolved | KEVs | P1s | Risk Reduced | Cumulative Share | Why This Matters |",
            "| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
            *top_actions_rows,
            "",
            f"- **`vpp simulate --goal clear-kev`:** Resolves all **{w2['kev_findings']} KEV findings** (plus **{kev_findings_resolved - w2['kev_findings']} co-located CVEs**, **{kev_findings_resolved} total**) in just **{kev_actions_needed} container rebuilds**, cutting operational risk by **{_format_pct(kev_risk_pct)}**.",
            f"- **`vpp simulate --top 3`:** Resolves **{top3_findings_resolved} of {w2['total_findings']} findings** (**{top3_findings_resolved / w2['total_findings'] * 100:.1f}%** of the entire backlog) and reduces total operational risk by **{_format_pct(top3_share_pct)}** in 3 rebuild rollouts.",
            "",
            "---",
            "",
            "## Highlighted Real-World Triage Decisions Explained Simply",
            "",
            "1. **Automatic Stale-Waiver Reversal (`CVE-2021-33503`):** During Wave 1, the team documented a temporary deferral for `urllib3` (`CVE-2021-33503`) with two explicit safety assumptions: `in_kev: false` and `max_epss: 0.05`. In Wave 2, threat intelligence moved `CVE-2021-33503` into CISA KEV and pushed its EPSS score past `0.05`. VulnParse-Pin immediately marked **both** affected assets (`edge-api` and `internal-tier`) as `deferred_invalidated`, re-elevated them for remediation, and caused `vpp diff --fail-on stale-assumption` to return exit code `2`.",
            f"2. {pre_kev_bullet[2:] if pre_kev_bullet.startswith('- ') else pre_kev_bullet}",
            f"3. **SAST Confidence Guardrail (`app/edge-api/vuln_handlers.py`):** Static analyzers routinely fire high-severity warnings without runtime proof. VulnParse-Pin assigns `static_sast` findings a `0.55` signal reliability, capping routine static warnings at `P2` (`60-day`) while allowing ML-corroborated remote execution risks on exposed hosts to surface at `P1` (`14-day`, behind 3-day active KEVs):",
            *[f"   {line}" for line in sast_summary_lines],
            f"4. **Shadow-IT Multi-Scanner Fusion (`{_SHADOW_ROGUE_IP}`):** An undocumented server (`shadow-rogue.example.invalid`, port `8888`) was observed independently by **Nmap**, **Nuclei** (`vpp-lab-shadow-admin`), and **Greenbone/OpenVAS** (`/phpinfo.php` and HTTP exposure checks). VulnParse-Pin fused all three scanners onto a single `unmatched_shadow` asset record so operators see the complete exposure picture and can promote it into `assets.yaml` with `vpp assets bootstrap` or `vpp gui --allow-write`.",
            "",
            "---",
            "",
            "## Sanitization & Reproducibility Guarantee",
            "",
            "Every artifact in [`examples/validation-reports/`](README.md) is produced directly from the committed offline corpus using a deterministic, fail-closed pipeline:",
            "",
            "- **RFC 5737 & RFC 2606 Network/Identity Hygiene:** All RFC 1918 container addresses are mapped 1-to-1 into documentation space (`198.51.100.0/24`), internal domains and owner emails are mapped to `*.example.invalid`, host/container filesystem paths are normalized to logical project paths (`app/edge-api/`, `scans/`, `templates/`), ephemeral container FQDNs and scanner UUIDs are redacted, and embedded HTML snippets/code fences inside untrusted scanner prose are neutralized prior to ingestion.",
            "- **Fail-Closed Verification:** Before a single file is written, `scripts/generate_validation_showcase.py` inspects every output across raw, HTML-unescaped, URL-decoded, and embedded JSON layers to guarantee zero private IPs, zero host paths, zero credentials, zero XSS sinks, and zero external CDN links in the offline HTML deliverables.",
            "",
            "Reproduce the entire showcase locally with zero internet access:",
            "",
            "```bash",
            "python3 scripts/generate_validation_showcase.py",
            "```",
            "",
            "Or explore the same Wave 2 artifacts directly:",
            "",
            "- [Interactive Offline Remediation Simulator (`wave2_remediation_simulator.html`)](wave2_remediation_simulator.html)",
            "- [Wave 2 Executive Roadmap — Markdown](wave2_executive_roadmap.md) | [Printable HTML](wave2_executive_roadmap.html)",
            "- [Wave 2 Decision Defense Dossier — Markdown](wave2_decision_dossier.md) | [Printable HTML](wave2_decision_dossier.html)",
            "- [Wave 1 -> Wave 2 Drift & Stale-Waiver Diff](wave1_to_wave2_diff.md)",
            "- [Counterfactual QBR Simulation (`--goal clear-kev` vs `--top 3`)](qbr_simulation_clear_kev.md)",
            "- [Structured Metrics Summary (`sanitized_metrics_summary.json`)](sanitized_metrics_summary.json)",
            "",
        ]
    )


def _build_showcase_readme(metrics: Dict[str, Any]) -> str:
    w1 = metrics["wave1_summary"]
    w2 = metrics["wave2_summary"]
    sim_kev = metrics["simulations"]["clear_kev"]
    sim_top3 = metrics["simulations"]["top_3"]
    actions = metrics["remediation_actions"]

    return "\n".join(
        [
            "# VulnParse-Pin v2.1.0 — Sanitized 6-Scanner Validation Showcase",
            "",
            "Welcome to the **VulnParse-Pin v2.1.0 Validation Showcase**. This directory contains real, audit-ready deliverables produced by running **VulnParse-Pin (`vpp`)** completely offline across **6 live vulnerability scanners** (Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, and Greenbone/OpenVAS) over two sequential scan waves (`lab-wave-1` -> `lab-wave-2`).",
            "",
            "If you only have 60 seconds, start with **[`executive_validation_report.md`](executive_validation_report.md)** or open **[`wave2_remediation_simulator.html`](wave2_remediation_simulator.html)** in any web browser (it works 100% offline with zero external CDN requests).",
            "",
            "---",
            "",
            "## What This Validation Pack Proves",
            "",
            f"- **Multi-Scanner Fusion at Real Scale:** `{w1['total_findings']}` Wave 1 findings -> `{w2['total_findings']}` Wave 2 deduplicated findings (`{w2['cve_findings']}` CVE threats + `{w2['exposure_findings']}` exposures/weaknesses) across `5` targets (`3` managed, `2` Shadow IT).",
            f"- **Minimum-Patch-Set Compression:** `{w2['total_findings']}` findings collapse into `{len(actions)}` ranked remediation actions. Applying just the **Top 3** container rebuilds removes **{sim_top3['risk_reduction_pct']:.1f}%** of total operational risk ({sim_top3['delta']['finding_count']} findings), and **{sim_kev['selected_action_count']} actions** clear **100% of CISA KEV** exposures.",
            f"- **Falsifiable Deferrals & Pre-KEV Early Warning:** Automatically invalidated **{w2['deferred_invalidated']} stale waivers** (`CVE-2021-33503`) when KEV/EPSS drifted in Wave 2, surfaced **{w2['pre_kev_findings']} Pre-KEV velocity alerts** (`CVE-2023-43804`), and applied `0.55` SAST confidence guardrails so routine static warnings stay capped at `P2`.",
            "",
            "---",
            "",
            "## File Index",
            "",
            "| File | Best Audience | What You Will See Inside |",
            "| :--- | :--- | :--- |",
            "| [`executive_validation_report.md`](executive_validation_report.md) | CISOs, VPs of Engineering, MSP Clients | Plain-English executive summary, Before-vs-After table, Wave 1 -> Wave 2 scorecard, Top remediation actions, and key triage stories. |",
            "| [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) | Executives, Security Leads, Clients | Standalone zero-CDN interactive what-if simulator: toggle patches on/off in your browser to watch KEV, P1, and SLA burn-down update live. |",
            "| [`wave2_executive_roadmap.md`](wave2_executive_roadmap.md) / [`.html`](wave2_executive_roadmap.html) | Security & Engineering Managers | BOD 26-04 / SSVC SLA buckets, owner-grouped remediation batches, Top Minimum Patch Sets, and Pre-KEV breakouts (Markdown + printable HTML). |",
            "| [`wave2_decision_dossier.md`](wave2_decision_dossier.md) / [`.html`](wave2_decision_dossier.html) | Compliance Auditors, AppSec, Analysts | Complete Decision Defense Dossier explaining *why* every finding was prioritized, deprioritized, or invalidated, with full cross-scanner provenance and sealed `RunManifest` digest. |",
            "| [`wave1_to_wave2_diff.md`](wave1_to_wave2_diff.md) | CI/CD & SecOps Teams | Wave 1 -> Wave 2 drift report showing new probes, KEV additions, and invalidated assumptions (`--fail-on stale-assumption`, exit code `2`). |",
            "| [`qbr_simulation_clear_kev.md`](qbr_simulation_clear_kev.md) | QBR & Pentest Outbrief Stakeholders | Side-by-side counterfactual scenarios comparing `--goal clear-kev` vs `--top 3` with exact SLA and risk burn-down tables. |",
            "| [`sanitized_metrics_summary.json`](sanitized_metrics_summary.json) | Automation & Verification Suites | Strict UTF-8 JSON snapshot of all verified Wave 1/Wave 2 counts, scanner breakdowns, assets, remediation actions, and simulation deltas. |",
            "",
            "---",
            "",
            "## Sanitization & RFC 5737 Topology Note",
            "",
            "To keep every report safe to publish and inspect in public repositories:",
            "",
            "- All target hosts use **RFC 5737 TEST-NET-2** documentation addresses (`198.51.100.0/24`) and **RFC 2606** `*.example.invalid` names (`edge-api.example.invalid`, `internal-svc.example.invalid`, `juice-shop.example.invalid`, `dvwa.example.invalid`, and `shadow-rogue.example.invalid`).",
            "- All host/container filesystem paths, ephemeral compose hostnames, scan UUIDs, OAuth client identifiers, demo secrets, and raw HTML/Markdown injection payloads in scanner descriptions were deterministically sanitized before `vpp` ingestion and verified fail-closed after rendering.",
            "",
            "---",
            "",
            "## Reproducing Locally (100% Offline)",
            "",
            "Regenerate all 10 files directly from the repository's committed offline corpus:",
            "",
            "```bash",
            "python3 scripts/generate_validation_showcase.py",
            "```",
            "",
            "Common `vpp` commands illustrated by this validation workflow:",
            "",
            "```bash",
            "# Export the offline interactive simulator HTML from an existing workspace",
            "vpp export --portable --db .vpp.db --run-id lab-wave-2 --format simulator-html --output wave2_remediation_simulator.html",
            "",
            "# Run a QBR counterfactual simulation to clear all CISA KEV findings",
            "vpp simulate --portable --db .vpp.db --run-id lab-wave-2 --goal clear-kev --output-md qbr_simulation_clear_kev.md",
            "",
            "# Compare Wave 1 to Wave 2 and fail CI if any deferral assumption went stale",
            "vpp diff --portable lab-wave-1 lab-wave-2 --db .vpp.db --decisions decisions.yaml --fail-on stale-assumption --output-md wave1_to_wave2_diff.md",
            "",
            "# Verify the cryptographic RunManifest and hash-chained ledger",
            "vpp verify --portable wave2_runmanifest.json",
            "",
            "# Explore the same run interactively in the built-in local browser workbench",
            "vpp gui --db .vpp.db --run-id lab-wave-2",
            "```",
            "",
        ]
    )


def _demote_markdown_headings(text: str, levels: int = 2) -> str:
    prefix = "#" * levels
    out_lines: List[str] = []
    for line in text.splitlines():
        if re.match(r"^#{1,4}\s+", line):
            out_lines.append(prefix + line)
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def _build_qbr_simulation_doc(
    sim_kev: Dict[str, Any],
    sim_top3: Dict[str, Any],
    sim_kev_md: str,
    sim_top3_md: str,
) -> str:
    kev_d = sim_kev["delta"]
    top3_d = sim_top3["delta"]
    kev_b = sim_kev["before"]
    kev_a = sim_kev["after"]
    top3_a = sim_top3["after"]
    kev_pct = float(sim_kev["risk_reduction_pct"])
    top3_pct = float(sim_top3["risk_reduction_pct"])

    header = "\n".join(
        [
            "> **Executive Reader Summary — Counterfactual QBR Remediation Scenarios**",
            ">",
            f"> - **Scenario A (`--goal clear-kev`):** Applying just **{sim_kev['selected_action_count']} container rebuilds** eliminates **100% of CISA KEV** findings (`{kev_b['kev_count']} -> {kev_a['kev_count']}`), resolves **{kev_d['finding_count']} of {kev_b['finding_count']}** findings, and reduces total operational risk by **{kev_pct:.1f}%**.",
            f"> - **Scenario B (`--top 3`):** Adding the 3rd ranked image rebuild resolves **{top3_d['finding_count']} of {kev_b['finding_count']}** findings (`{top3_d['finding_count'] / kev_b['finding_count'] * 100:.1f}%` of the backlog) and cuts total operational risk by **{top3_pct:.1f}%** (`{kev_b['total_operational_risk']:.2f} -> {top3_a['total_operational_risk']:.2f}`).",
            "> - **Try It Interactively:** Open [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) offline to toggle individual actions live during a QBR or engineering sprint planning session.",
            "",
            "---",
            "",
            "# Counterfactual QBR Remediation Comparison (`--goal clear-kev` vs `--top 3`)",
            "",
            "## Side-by-Side Scenario Comparison",
            "",
            "| Scenario | Actions Selected | Findings Resolved | Remaining Findings | KEVs Remaining | P1s Remaining | Pre-KEVs Remaining | Operational Risk Reduced |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| **Baseline (`lab-wave-2`)** | 0 | 0 | {kev_b['finding_count']} | {kev_b['kev_count']} | {kev_b['p1_count']} | {kev_b['pre_kev_count']} | 0.0% ({kev_b['total_operational_risk']:.2f} total) |",
            f"| **Scenario A: `--goal clear-kev`** | {sim_kev['selected_action_count']} | {kev_d['finding_count']} | {kev_a['finding_count']} | {kev_a['kev_count']} | {kev_a['p1_count']} | {kev_a['pre_kev_count']} | **{kev_pct:.1f}%** (-{kev_d['total_operational_risk']:.2f}) |",
            f"| **Scenario B: `--top 3`** | {sim_top3['selected_action_count']} | {top3_d['finding_count']} | {top3_a['finding_count']} | {top3_a['kev_count']} | {top3_a['p1_count']} | {top3_a['pre_kev_count']} | **{top3_pct:.1f}%** (-{top3_d['total_operational_risk']:.2f}) |",
            "",
            "---",
            "",
            "## Scenario A — Clear All CISA KEV Findings (`vpp simulate --goal clear-kev`)",
            "",
            _demote_markdown_headings(sim_kev_md.strip(), levels=2),
            "",
            "---",
            "",
            "## Scenario B — Top 3 Minimum-Patch Actions (`vpp simulate --top 3`)",
            "",
            _demote_markdown_headings(sim_top3_md.strip(), levels=2),
            "",
        ]
    )
    return header


# ---------------------------------------------------------------------------
# Main end-to-end showcase generator
# ---------------------------------------------------------------------------

def _write_deliverables_transactional(
    out_path: Path,
    deliverables: Dict[str, Tuple[str, str]],
) -> None:
    """Acquire an exclusive directory flock and write all 10 showcase files with rollback on error."""
    out_path.mkdir(parents=True, exist_ok=True)
    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(out_path), open_flags)
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        # Re-validate target entries under the lock and snapshot existing bytes for rollback
        snapshots: Dict[str, bytes | None] = {}
        for fname in SHOWCASE_FILENAMES:
            target = out_path / fname
            if target.is_symlink():
                raise ValueError(f"Refusing symlinked output file target: {target}")
            if target.exists():
                if not target.is_file():
                    raise ValueError(f"Output target exists and is not a regular file: {target}")
                snapshots[fname] = target.read_bytes()
            else:
                snapshots[fname] = None

        written: List[str] = []
        try:
            for fname in SHOWCASE_FILENAMES:
                _, content = deliverables[fname]
                _atomic_write_text(out_path / fname, content)
                written.append(fname)
        except Exception as write_exc:
            rollback_errors: List[str] = []
            for fname in reversed(written):
                target = out_path / fname
                prior = snapshots.get(fname)
                try:
                    if prior is None:
                        if target.exists() and not target.is_symlink():
                            target.unlink()
                    else:
                        _atomic_write_bytes(target, prior)
                except Exception as rb_exc:
                    rollback_errors.append(f"{fname}: {rb_exc}")
            if rollback_errors:
                raise RuntimeError(
                    f"Showcase write failed ({write_exc}) and rollback encountered errors: {rollback_errors}"
                ) from write_exc
            raise
    finally:
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
        finally:
            os.close(dir_fd)


def generate_validation_showcase(
    *,
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> Dict[str, Any]:
    """Run the sanitized offline 6-scanner Wave 1 -> Wave 2 pipeline and write all 10 artifacts."""
    corpus_path = _validate_corpus_dir(Path(corpus_dir)).resolve()
    out_path = _validate_output_dir(Path(output_dir)).resolve()

    env_keys = ("HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "TMPDIR")
    saved_env: Dict[str, str | None] = {key: os.environ.get(key) for key in env_keys}
    orig_cwd = os.getcwd()

    with tempfile.TemporaryDirectory(prefix="vpp-validation-showcase-") as tmp_root_str:
        work_dir = Path(tmp_root_str).resolve()
        staged_corpus = work_dir / "corpus"
        staged_corpus.mkdir(parents=True, exist_ok=True)
        _stage_sanitized_corpus(corpus_path, staged_corpus)

        for env_key, sub in (
            ("HOME", "home"),
            ("XDG_DATA_HOME", "xdg_data"),
            ("XDG_CONFIG_HOME", "xdg_config"),
            ("XDG_CACHE_HOME", "xdg_cache"),
            ("TMPDIR", "tmp"),
        ):
            sub_dir = work_dir / sub
            sub_dir.mkdir(parents=True, exist_ok=True)
            os.environ[env_key] = str(sub_dir)

        try:
            # Isolate CWD to work_dir so --portable resolves data/cache exclusively inside the temp dir
            os.chdir(work_dir)
            exports_dir = work_dir / "exports"
            exports_dir.mkdir(parents=True, exist_ok=True)
            db_path = work_dir / "showcase.vpp.db"
            decisions_path = work_dir / "decisions.lab.yaml"
            shutil.copy2(staged_corpus / "decisions.lab.yaml", decisions_path)

            scanners_w1 = [
                str(staged_corpus / "trivy_edge_api.sarif"),
                str(staged_corpus / "grype_edge_api.sarif"),
                str(staged_corpus / "trivy_internal_svc.sarif"),
                str(staged_corpus / "trivy_juice_shop.sarif"),
                str(staged_corpus / "opengrep_edge_sast.sarif"),
                str(staged_corpus / "openvas_lab_targets.xml"),
                str(staged_corpus / "nuclei_wave1.jsonl"),
            ]
            scanners_w2 = scanners_w1[:-1] + [str(staged_corpus / "nuclei_wave2.jsonl")]
            w1_intel = staged_corpus / "intel_wave1"
            w2_intel = staged_corpus / "intel_wave2"

            # 1. Wave 1 baseline scan
            _must_cli(
                [
                    "scan", "--portable", "--offline",
                    "--run-id", "lab-wave-1",
                    "--profile", "bod-26-04",
                    "--ml-mode", "shadow",
                    "--db", str(db_path),
                    "--nmap", str(staged_corpus / "nmap_lab_targets.xml"),
                    "--assets", str(staged_corpus / "assets.lab.yaml"),
                    "--decisions", str(decisions_path),
                    "--kev-feed", str(w1_intel / "kev.json"),
                    "--epss-feed", str(w1_intel / "epss.csv"),
                    "--nvd", str(w1_intel / "nvd.json"),
                    "--exploit-db", str(w1_intel / "exploitdb.csv"),
                    "--ghsa", str(w1_intel / "ghsa"),
                    *scanners_w1,
                ],
                "wave1-scan",
            )

            # 2. Operator Wave 1 mitigation decision + midpoint EPSS velocity sync
            _must_cli(
                [
                    "defer", "--portable",
                    "--asset", f"*{_EDGE_API_IP}*",
                    "--id", "vpp-lab-debug-vars",
                    "--status", "mitigated",
                    "--rationale", "Restricted debug endpoint via edge WAF ACL during Wave 1 triage.",
                    "--owner", "platform-sec@secops.example.invalid",
                    "--expires", "2027-06-01",
                    "--internet-facing", "true",
                    "--decisions", str(decisions_path),
                    "--db", str(db_path),
                ],
                "wave1-defer",
            )

            _must_cli(
                [
                    "intel", "sync", "--portable",
                    "--feed", "epss",
                    "--epss-feed", str(w1_intel / "epss_mid.csv"),
                    "--refresh",
                ],
                "epss-mid-sync",
            )

            # 3. Wave 2 scan + sealed RunManifest
            manifest_path = exports_dir / "wave2_runmanifest.json"
            _must_cli(
                [
                    "scan", "--portable", "--offline",
                    "--run-id", "lab-wave-2",
                    "--baseline-run-id", "lab-wave-1",
                    "--profile", "bod-26-04",
                    "--ml-mode", "active",
                    "--db", str(db_path),
                    "--nmap", str(staged_corpus / "nmap_lab_targets.xml"),
                    "--assets", str(staged_corpus / "assets.lab.yaml"),
                    "--decisions", str(decisions_path),
                    "--kev-feed", str(w2_intel / "kev.json"),
                    "--epss-feed", str(w2_intel / "epss.csv"),
                    "--nvd", str(w2_intel / "nvd.json"),
                    "--exploit-db", str(w2_intel / "exploitdb.csv"),
                    "--ghsa", str(w2_intel / "ghsa"),
                    "--output-runmanifest", str(manifest_path),
                    *scanners_w2,
                ],
                "wave2-scan",
            )

            # Verify sealed RunManifest offline
            _must_cli(["verify", "--portable", str(manifest_path)], "wave2-verify")
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest_digest = str(
                manifest_data.get("manifest_digest")
                or manifest_data.get("sha256")
                or ""
            )

            # 4. Export Wave 2 artifacts (after RunManifest seal so digest is embedded)
            for fmt, fname in (
                ("roadmap-md", "raw_roadmap.md"),
                ("roadmap-html", "wave2_executive_roadmap.html"),
                ("dossier-md", "raw_dossier.md"),
                ("dossier-html", "wave2_decision_dossier.html"),
                ("remediation-md", "remediation_plan.md"),
                ("remediation-json", "remediation_plan.json"),
                ("simulator-html", "wave2_remediation_simulator.html"),
            ):
                _must_cli(
                    [
                        "export", "--portable",
                        "--db", str(db_path),
                        "--run-id", "lab-wave-2",
                        "--format", fmt,
                        "--output", str(exports_dir / fname),
                    ],
                    f"export-{fmt}",
                )

            # 5. Wave 1 -> Wave 2 diff with fail-closed stale-assumption gate
            diff_md_path = exports_dir / "raw_diff.md"
            diff_json_path = exports_dir / "raw_diff.json"
            diff_rc = _must_cli(
                [
                    "diff", "--portable", "lab-wave-1", "lab-wave-2",
                    "--db", str(db_path),
                    "--decisions", str(decisions_path),
                    "--fail-on", "stale-assumption",
                    "--output-md", str(diff_md_path),
                    "--output-json", str(diff_json_path),
                ],
                "diff-stale-assumption",
                allowed=(0, 2),
            )
            diff_payload = json.loads(diff_json_path.read_text(encoding="utf-8"))

            # 6. Counterfactual QBR simulations (--goal clear-kev and --top 3)
            sim_kev_md_path = exports_dir / "sim_clear_kev.md"
            sim_kev_json_path = exports_dir / "sim_clear_kev.json"
            _must_cli(
                [
                    "simulate", "--portable",
                    "--db", str(db_path),
                    "--run-id", "lab-wave-2",
                    "--goal", "clear-kev",
                    "--output-md", str(sim_kev_md_path),
                    "--output-json", str(sim_kev_json_path),
                ],
                "simulate-clear-kev",
            )
            sim_kev_payload = json.loads(sim_kev_json_path.read_text(encoding="utf-8"))

            sim_top3_md_path = exports_dir / "sim_top3.md"
            sim_top3_json_path = exports_dir / "sim_top3.json"
            _must_cli(
                [
                    "simulate", "--portable",
                    "--db", str(db_path),
                    "--run-id", "lab-wave-2",
                    "--top", "3",
                    "--output-md", str(sim_top3_md_path),
                    "--output-json", str(sim_top3_json_path),
                ],
                "simulate-top3",
            )
            sim_top3_payload = json.loads(sim_top3_json_path.read_text(encoding="utf-8"))

            # 7. Extract exact DuckDB empirical metrics
            with VppDatabase(db_path, read_only=True) as db:
                w1_summary = dict(get_run_summary_counts(db, "lab-wave-1"))
                w2_summary = dict(get_run_summary_counts(db, "lab-wave-2"))
                w1_summary["deferred_invalidated"] = int(
                    w1_summary.get("by_decision_status", {}).get("deferred_invalidated", 0)
                )
                w2_summary["deferred_invalidated"] = int(
                    w2_summary.get("by_decision_status", {}).get("deferred_invalidated", 0)
                )

                run_manifest_row = db.execute(
                    "SELECT manifest_digest FROM runs WHERE run_id = 'lab-wave-2'"
                ).fetchone()
                if run_manifest_row and run_manifest_row[0]:
                    manifest_digest = str(run_manifest_row[0])

                raw_by_format = [
                    {
                        "source_format": str(r[0]),
                        "raw_evidence_rows": int(r[1]),
                        "distinct_findings": int(r[2]),
                    }
                    for r in db.execute(
                        """
                        SELECT source_format, COUNT(*) AS ev_rows, COUNT(DISTINCT finding_id) AS f_cnt
                        FROM finding_evidence
                        WHERE run_id = 'lab-wave-2'
                        GROUP BY source_format
                        ORDER BY ev_rows DESC, source_format ASC
                        """
                    ).fetchall()
                ]

                assets_table = [
                    {
                        "asset_id": str(r[0]),
                        "canonical_key": str(r[1]),
                        "ip_address": r[2],
                        "inventory_status": str(r[3]),
                        "internet_facing": r[4],
                        "open_ports": json.loads(r[5] or "[]"),
                        "finding_count": int(r[6]),
                    }
                    for r in db.execute(
                        """
                        SELECT a.asset_id, a.canonical_key, a.ip_address, a.inventory_status,
                               a.internet_facing, a.open_ports_json, COUNT(f.finding_id) AS f_cnt
                        FROM assets a
                        LEFT JOIN findings f ON f.run_id = a.run_id AND f.asset_id = a.asset_id
                        WHERE a.run_id = 'lab-wave-2'
                        GROUP BY a.asset_id, a.canonical_key, a.ip_address, a.inventory_status,
                                 a.internet_facing, a.open_ports_json
                        ORDER BY f_cnt DESC, a.canonical_key ASC
                        """
                    ).fetchall()
                ]

                sla_breakdown = [
                    {
                        "priority_tier": str(r[0]),
                        "ssvc_action": str(r[1]),
                        "sla_bucket": str(r[2]),
                        "count": int(r[3]),
                    }
                    for r in db.execute(
                        """
                        SELECT priority_tier, ssvc_action, sla_bucket, COUNT(*) AS cnt
                        FROM triage_decisions
                        WHERE run_id = 'lab-wave-2'
                        GROUP BY priority_tier, ssvc_action, sla_bucket
                        ORDER BY cnt DESC, priority_tier ASC
                        """
                    ).fetchall()
                ]

                sast_guardrail = [
                    {
                        "finding_id": str(r[0]),
                        "title": str(r[1]),
                        "detection_mode": str(r[2]),
                        "signal_reliability": float(r[3]),
                        "priority_tier": str(r[4]),
                        "location_uri": str(r[5]),
                        "line_number": int(r[6]) if r[6] is not None else None,
                    }
                    for r in db.execute(
                        """
                        SELECT f.finding_id, f.title, f.detection_mode, f.signal_reliability,
                               td.priority_tier, f.location_uri, f.line_number
                        FROM findings f
                        JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
                        WHERE f.run_id = 'lab-wave-2' AND f.detection_mode = 'static_sast'
                        ORDER BY f.line_number NULLS LAST, f.finding_id ASC
                        """
                    ).fetchall()
                ]

                pre_kev_rows = [
                    {
                        "cve_id": str(r[0]),
                        "epss_score": float(r[1]) if r[1] is not None else None,
                        "epss_delta_7d": float(r[2]) if r[2] is not None else None,
                        "epss_delta_30d": float(r[3]) if r[3] is not None else None,
                        "epss_slope": float(r[4]) if r[4] is not None else None,
                        "pre_kev_score": float(r[5]) if r[5] is not None else None,
                        "pre_kev_flag": bool(r[6]),
                        "pre_kev_reasons": json.loads(r[7] or "[]"),
                        "in_kev": bool(r[8]),
                    }
                    for r in db.execute(
                        """
                        SELECT cve_id, epss_score, epss_delta_7d, epss_delta_30d, epss_slope,
                               pre_kev_score, pre_kev_flag, pre_kev_reasons_json, in_kev
                        FROM enrichment_snapshots
                        WHERE run_id = 'lab-wave-2' AND (pre_kev_flag = TRUE OR in_kev = TRUE)
                        ORDER BY in_kev DESC, pre_kev_score DESC NULLS LAST, cve_id ASC
                        """
                    ).fetchall()
                ]

                rem_actions = [
                    {
                        "rank": int(r[0]),
                        "action_id": str(r[1]),
                        "action_type": str(r[2]),
                        "target_key": str(r[3]),
                        "title": str(r[4]),
                        "finding_count": int(r[5]),
                        "asset_count": int(r[6]),
                        "kev_count": int(r[7]),
                        "p1_count": int(r[8]),
                        "pre_kev_count": int(r[9]),
                        "operational_risk_reduced": round(float(r[10]), 4),
                        "cumulative_risk_share": round(float(r[11]), 6),
                    }
                    for r in db.execute(
                        """
                        SELECT rank, action_id, action_type, target_key, title,
                               finding_count, asset_count, kev_count, p1_count, pre_kev_count,
                               operational_risk_reduced, cumulative_risk_share
                        FROM remediation_actions
                        WHERE run_id = 'lab-wave-2'
                        ORDER BY rank ASC
                        """
                    ).fetchall()
                ]

            metrics: Dict[str, Any] = {
                "schema_version": "vpp.validation_showcase.v1",
                "vpp_version": "2.1.0",
                "sanitization_profile": {
                    "network_cidr": "198.51.100.0/24",
                    "domain_suffix": "example.invalid",
                    "assets_total": len(assets_table),
                    "assets_matched": sum(
                        1 for a in assets_table if a["inventory_status"] == "matched"
                    ),
                    "assets_shadow": sum(
                        1 for a in assets_table if a["inventory_status"] == "unmatched_shadow"
                    ),
                },
                "wave1_summary": w1_summary,
                "wave2_summary": w2_summary,
                "raw_evidence_by_format": raw_by_format,
                "assets": assets_table,
                "bod_26_04_sla_breakdown": sla_breakdown,
                "static_sast_guardrail": sast_guardrail,
                "pre_kev_and_kev": pre_kev_rows,
                "remediation_action_count": len(rem_actions),
                "remediation_actions": rem_actions,
                "wave1_to_wave2_diff": {
                    "exit_code": int(diff_rc),
                    "fail_on": "stale-assumption",
                    "summary": diff_payload.get("summary", {}),
                },
                "simulations": {
                    "clear_kev": {
                        "goal": "clear-kev",
                        "selected_action_count": len(sim_kev_payload.get("selected_actions", [])),
                        "before": sim_kev_payload.get("before", {}),
                        "after": sim_kev_payload.get("after", {}),
                        "delta": sim_kev_payload.get("delta", {}),
                        "risk_reduction_pct": float(sim_kev_payload.get("risk_reduction_pct", 0.0)),
                        "goal_summary": sim_kev_payload.get("goal_summary"),
                    },
                    "top_3": {
                        "top": 3,
                        "selected_action_count": len(sim_top3_payload.get("selected_actions", [])),
                        "before": sim_top3_payload.get("before", {}),
                        "after": sim_top3_payload.get("after", {}),
                        "delta": sim_top3_payload.get("delta", {}),
                        "risk_reduction_pct": float(sim_top3_payload.get("risk_reduction_pct", 0.0)),
                    },
                },
                "runmanifest": {
                    "verify_status": "PASS",
                    "manifest_digest": manifest_digest or "verified-offline",
                },
            }

            # 8. Compose all 10 showcase deliverables in memory first
            raw_roadmap_md = (exports_dir / "raw_roadmap.md").read_text(encoding="utf-8")
            raw_dossier_md = (exports_dir / "raw_dossier.md").read_text(encoding="utf-8")
            raw_diff_md = diff_md_path.read_text(encoding="utf-8")
            raw_sim_kev_md = sim_kev_md_path.read_text(encoding="utf-8")
            raw_sim_top3_md = sim_top3_md_path.read_text(encoding="utf-8")

            roadmap_md = _prepend_reader_summary(
                "Wave 2 Executive Remediation Roadmap",
                [
                    f"Synthesizes **{w2_summary['total_findings']} Wave 2 findings** across **{len(assets_table)} targets** (`3` managed, `2` Shadow IT) into BOD 26-04 SLA buckets and **{len(rem_actions)} Minimum Patch Set actions**.",
                    f"Highlights **{w2_summary['kev_findings']} CISA KEVs**, **{w2_summary['pre_kev_findings']} Pre-KEV velocity breakouts**, and **{w2_summary['deferred_invalidated']} invalidated deferrals** requiring immediate re-triage.",
                    "See [`executive_validation_report.md`](executive_validation_report.md) for the plain-English narrative or open [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) for interactive what-if modeling.",
                ],
                raw_roadmap_md,
            )

            dossier_md = _prepend_reader_summary(
                "Wave 2 Decision Defense Dossier",
                [
                    "Audit-grade record explaining *why* every Wave 2 finding was prioritized, deprioritized, validly deferred, or automatically invalidated under the **CISA BOD 26-04** profile.",
                    f"Preserves cross-scanner provenance across **6 real scanners**, tracks **SAST confidence guardrails**, and embeds the sealed offline `RunManifest` digest (`{metrics['runmanifest']['manifest_digest']}`).",
                    "For an executive overview without full finding tables, start with [`executive_validation_report.md`](executive_validation_report.md) or [`wave2_executive_roadmap.md`](wave2_executive_roadmap.md).",
                ],
                raw_dossier_md,
            )

            diff_md = _prepend_reader_summary(
                "Wave 1 -> Wave 2 Drift & Stale-Assumption Gate",
                [
                    f"Compares `lab-wave-1` (`{w1_summary['total_findings']}` findings) against `lab-wave-2` (`{w2_summary['total_findings']}` findings) with `--fail-on stale-assumption`.",
                    f"Detected **{w2_summary['deferred_invalidated']} invalidated deferrals** (`CVE-2021-33503` entered CISA KEV and crossed its `max_epss: 0.05` predicate) plus **1 new Wave 2 exposure probe**, returning fail-closed CI exit code **`{diff_rc}`**.",
                    "Demonstrates how falsifiable risk acceptances automatically reopen when real-world exploitation changes.",
                ],
                raw_diff_md,
            )

            qbr_md = _build_qbr_simulation_doc(
                metrics["simulations"]["clear_kev"],
                metrics["simulations"]["top_3"],
                raw_sim_kev_md,
                raw_sim_top3_md,
            )

            roadmap_html = _inject_html_reader_summary(
                (exports_dir / "wave2_executive_roadmap.html").read_text(encoding="utf-8"),
                "Wave 2 Executive Remediation Roadmap",
                [
                    (
                        "What You Are Looking At",
                        f"A sanitized 6-scanner offline triage of {w2_summary['total_findings']} findings across {len(assets_table)} targets (3 managed assets and 2 Shadow IT hosts), grouped under CISA BOD 26-04 SLAs.",
                    ),
                    (
                        "Fastest Path to Risk Reduction",
                        f"{w2_summary['total_findings']} findings collapse into {len(rem_actions)} ranked actions. Just {metrics['simulations']['clear_kev']['selected_action_count']} rebuilds clear 100% of CISA KEVs ({metrics['simulations']['clear_kev']['risk_reduction_pct']:.1f}% risk cut), and the Top 3 rebuilds cut {metrics['simulations']['top_3']['risk_reduction_pct']:.1f}% of total risk.",
                    ),
                    (
                        "Urgent Governance Alerts",
                        f"{w2_summary['kev_findings']} active CISA KEVs, {w2_summary['pre_kev_findings']} Pre-KEV breakout alerts, and {w2_summary['deferred_invalidated']} invalidated deferrals that automatically reopened when real-world exploitation changed.",
                    ),
                ],
            )

            dossier_html = _inject_html_reader_summary(
                (exports_dir / "wave2_decision_dossier.html").read_text(encoding="utf-8"),
                "Wave 2 Decision Defense Dossier",
                [
                    (
                        "Purpose of This Dossier",
                        "Provides an audit-ready, plain-English explanation of why every finding was prioritized, capped, deferred, or automatically invalidated under the CISA BOD 26-04 profile.",
                    ),
                    (
                        "Evidence & Integrity",
                        f"Unifies live evidence from 6 scanners (Trivy, Grype, OpenGrep, Nuclei, Nmap, Greenbone/OpenVAS) and anchors every decision to sealed RunManifest digest {metrics['runmanifest']['manifest_digest']}.",
                    ),
                    (
                        "How to Navigate",
                        "Review the Executive Posture Snapshot and Stale-Assumption Alerts below first, then drill into individual findings for CVSS provenance, EPSS velocity, ACI signals, and Minimum Patch Set mappings.",
                    ),
                ],
            )

            deliverables: Dict[str, Tuple[str, str]] = {
                "README.md": ("markdown", _build_showcase_readme(metrics)),
                "executive_validation_report.md": (
                    "markdown",
                    _build_executive_validation_report(metrics),
                ),
                "wave2_executive_roadmap.md": ("markdown", roadmap_md),
                "wave2_executive_roadmap.html": ("html", roadmap_html),
                "wave2_decision_dossier.md": ("markdown", dossier_md),
                "wave2_decision_dossier.html": ("html", dossier_html),
                "wave1_to_wave2_diff.md": ("markdown", diff_md),
                "qbr_simulation_clear_kev.md": ("markdown", qbr_md),
                "wave2_remediation_simulator.html": (
                    "simulator_html",
                    _prepare_offline_simulator_html(
                        (exports_dir / "wave2_remediation_simulator.html").read_text(
                            encoding="utf-8"
                        )
                    ),
                ),
                "sanitized_metrics_summary.json": (
                    "json",
                    json.dumps(metrics, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                ),
            }

            # 9. Fail-closed verification BEFORE touching output_dir
            for fname in SHOWCASE_FILENAMES:
                kind, content = deliverables[fname]
                assert_zero_sensitive_markers(content, kind=kind, source_label=fname)

            # 10. Write verified deliverables transactionally under an exclusive directory flock
            _write_deliverables_transactional(out_path, deliverables)

            return metrics
        finally:
            os.chdir(orig_cwd)
            for env_key, orig_val in saved_env.items():
                if orig_val is None:
                    os.environ.pop(env_key, None)
                else:
                    os.environ[env_key] = orig_val


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate sanitized VulnParse-Pin v2.1.0 6-scanner validation showcase reports."
    )
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=DEFAULT_CORPUS_DIR,
        help="Path to operational_v21 corpus directory.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Destination directory for the 10 sanitized showcase deliverables.",
    )
    args = parser.parse_args(argv)
    metrics = generate_validation_showcase(
        corpus_dir=args.corpus_dir,
        output_dir=args.output_dir,
    )
    w1 = metrics["wave1_summary"]
    w2 = metrics["wave2_summary"]
    print(
        f"[OK] Generated {len(SHOWCASE_FILENAMES)} verified showcase artifacts in {args.output_dir} "
        f"(W1={w1['total_findings']}, W2={w2['total_findings']}, KEV={w2['kev_findings']}, "
        f"Pre-KEV={w2['pre_kev_findings']}, Invalidated={w2['deferred_invalidated']}, "
        f"Actions={metrics['remediation_action_count']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
