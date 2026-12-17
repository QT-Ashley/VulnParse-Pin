# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""
Multi-source asset inventory compiler, idempotent merger, workspace coverage
auditor, shadow-asset bootstrapper, and safe rule promoter for VulnParse-Pin.
"""

from __future__ import annotations

from contextlib import nullcontext
import copy
import csv
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import threading
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
import unicodedata

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from lxml import etree
from ruamel.yaml import YAML

from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    _load_schema,
    _to_json_compatible,
    _validate_against_schema,
    _validate_decision_entry,
    atomic_write_yaml_bytes,
    locked_yaml_file,
    read_regular_yaml_bytes_safe,
)
from vulnparse_pin.core.id import (
    extract_cloud_resource_identity,
    normalize_hostname_value,
    normalize_image_or_repo,
    normalize_ip_value,
    normalize_target_uri,
)
from vulnparse_pin.parsers._xml_security import (
    _detect_xml_encoding,
    _strip_bom_and_ws_for_prolog,
    inspect_xml_prolog,
    prune_element,
    safe_iterparse,
    sniff_xml_head_events,
)
from vulnparse_pin.reporting.renderer import md_escape
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import _KEV_CTES_SQL, _get_conn, _json_loads_safe


SUPPORTED_INVENTORY_SOURCES: Tuple[str, ...] = (
    "auto",
    "netbox-json",
    "netbox-csv",
    "aws-ec2",
    "gcp-compute",
    "azure-vm",
    "csv",
    "nmap-xml",
    "servicenow-json",
    "qualys-asset-xml",
    "qualys-asset-json",
    "crowdstrike-hosts-json",
)

_MAX_INVENTORY_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
_MAX_CSV_FIELD_BYTES = 16 * 1024 * 1024  # 16 MiB CSV cell cap
_CSV_LIMIT_LOCK = threading.Lock()
_SAFE_YAML = YAML(typ="safe", pure=True)
_ALLOWED_ROOT_KEYS = frozenset({"version", "defaults", "rules", "decisions"})
_GLOB_CHARS = frozenset("*?[")

# Strip ANSI CSI, OSC (BEL/ST or unterminated), DCS/SOS/PM/APC, 2-byte ESC, and C1 CSI/OSC
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x9d[^\x07\x9c\x1b]*(?:\x9c|\x07|\x1b\\|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|\x07|$)"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WS_RE = re.compile(r"\s+")
_RULE_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._:-]+")
_HOST_INVALID_RE = re.compile(r"[\s/?#\\@]")

# RFC 5737 documentation/test networks treated as public stand-ins consistently with NmapAdapterPass
_TEST_NET_V4: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_RFC1918_AND_ULA: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_XML_COMMENT_RE = re.compile(rb"<!--.*?-->", re.DOTALL)
_XML_DOCTYPE_OR_ENTITY_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SNOW_CRIT_PREFIX_RE = re.compile(r"^([1-4])\s*[-–:]\s*.*$")
_ENV_VALUE_TOKENS = frozenset(
    {
        "prod",
        "production",
        "staging",
        "stage",
        "dev",
        "development",
        "qa",
        "uat",
        "test",
        "testing",
        "sandbox",
        "dr",
        "preprod",
        "pre-prod",
    }
)

_PUBLIC_EXPOSURE_TOKENS = frozenset(
    {
        "dmz",
        "public",
        "internet-facing",
        "internet_facing",
        "internetfacing",
        "edge",
        "external",
        "externally-facing",
    }
)
_PRIVATE_EXPOSURE_TOKENS = frozenset(
    {
        "internal",
        "private",
        "intranet",
        "corp-only",
        "corp_only",
        "airgapped",
        "air-gapped",
    }
)
_EXPLICIT_EXPOSURE_KEYS = frozenset(
    {
        "internet_facing",
        "internet-facing",
        "internetfacing",
        "is_internet_facing",
        "public_facing",
        "public-facing",
        "exposed",
    }
)
_EXPOSURE_TAG_SKIP_KEYS = frozenset(
    {
        "name",
        "hostname",
        "fqdn",
        "id",
        "asset_id",
        "owner",
        "description",
        "comments",
        "vpp_source",
        "vpp_review_required",
        "aws_name",
        "aws_instance_id",
        "aws_vpc_id",
        "aws_subnet_id",
        "aws_az",
        "aws_instance_type",
        "gcp_id",
        "gcp_zone",
        "gcp_machine_type",
        "azure_vm_id",
        "azure_resource_group",
        "azure_location",
        "netbox_id",
        "netbox_site",
        "netbox_tenant",
        "netbox_platform",
        "netbox_cluster",
        "mac",
        "nmap_os",
        "nmap_open_ports",
        "servicenow_sys_id",
        "servicenow_class",
        "servicenow_os",
        "servicenow_dns_domain",
        "servicenow_owned_by",
        "servicenow_support_group",
        "servicenow_location",
        "qualys_asset_id",
        "qualys_os",
        "qualys_cloud_provider",
        "qualys_cloud_resource_id",
        "crowdstrike_device_id",
        "crowdstrike_machine_domain",
        "crowdstrike_platform",
        "crowdstrike_os_version",
        "crowdstrike_external_ip",
        "crowdstrike_service_provider",
        "crowdstrike_cloud_account",
        "crowdstrike_zone_group",
        "crowdstrike_ou",
        "crowdstrike_site_name",
    }
)

_INACTIVE_STATUSES = frozenset(
    {
        "decommissioned",
        "decommissioning",
        "terminated",
        "offline",
        "stopped",
        "stopping",
        "deallocated",
        "deallocating",
        "deleted",
        "inactive",
        "retired",
        "down",
        "shutting-down",
        "shutting_down",
        "suspended",
        "failed",
        "inventory",
        "vm stopped",
        "vm stopping",
        "vm deallocated",
        "vm deallocating",
        "powerstate/stopped",
        "powerstate/stopping",
        "powerstate/deallocated",
        "powerstate/deallocating",
    }
)

_CRITICALITY_MAP: Dict[str, str] = {
    "critical": "critical",
    "crit": "critical",
    "tier0": "critical",
    "tier-0": "critical",
    "tier_0": "critical",
    "t0": "critical",
    "p0": "critical",
    "1": "critical",
    "mission-critical": "critical",
    "mission_critical": "critical",
    "high": "high",
    "tier1": "high",
    "tier-1": "high",
    "tier_1": "high",
    "t1": "high",
    "p1": "high",
    "2": "high",
    "important": "high",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "tier2": "medium",
    "tier-2": "medium",
    "tier_2": "medium",
    "t2": "medium",
    "p2": "medium",
    "3": "medium",
    "standard": "medium",
    "normal": "medium",
    "low": "low",
    "tier3": "low",
    "tier-3": "low",
    "tier_3": "low",
    "t3": "low",
    "p3": "low",
    "4": "low",
    "minimal": "low",
    "1 - most critical": "critical",
    "most critical": "critical",
    "2 - somewhat critical": "high",
    "somewhat critical": "high",
    "3 - less critical": "medium",
    "less critical": "medium",
    "4 - not critical": "low",
    "not critical": "low",
}

_NETBOX_CSV_MARKERS = frozenset(
    {
        "primary_ip4",
        "primary_ip6",
        "primary_ipv4",
        "primary_ipv6",
        "device_role",
        "device_type",
    }
)

_CANONICAL_CSV_ALIASES: Dict[str, Tuple[str, ...]] = {
    "id": ("id", "rule_id"),
    "asset_id": ("asset_id",),
    "hostname": ("hostname", "host", "fqdn", "dns_name", "dns", "server_name", "name", "computer_name"),
    "hostnames": ("hostnames",),
    "ip": ("ip", "ip_address", "ipv4", "ipv6", "private_ip", "public_ip", "address", "primary_ip4", "primary_ip6", "primary_ip"),
    "ips": ("ips", "ip_addresses", "private_ips", "public_ips"),
    "cidr": ("cidr", "subnet", "network"),
    "cidrs": ("cidrs", "subnets", "networks"),
    "alias": ("alias",),
    "aliases": ("aliases",),
    "uri": ("uri", "url", "target_uri"),
    "uris": ("uris", "urls"),
    "image": ("image", "container_image"),
    "images": ("images",),
    "repo": ("repo", "repository"),
    "repos": ("repos", "repositories"),
    "internet_facing": ("internet_facing", "public", "exposed", "external", "cf_internet_facing"),
    "criticality": ("criticality", "tier", "importance", "business_criticality", "cf_criticality"),
    "owner": ("owner", "team", "owner_team", "contact", "tenant", "cf_owner"),
    "env": ("env", "environment", "environments", "env_tags", "cf_env", "cf_environment"),
    "tags": ("tags", "labels"),
    "status": ("status", "state", "lifecycle", "power_state"),
}
_CANONICAL_CSV_FIELD_SET = frozenset(_CANONICAL_CSV_ALIASES.keys())


# ---------------------------------------------------------------------------
# Security, sanitization, and file I/O helpers
# ---------------------------------------------------------------------------


def _reject_nul_path(path: Union[Path, str], *, label: str) -> Path:
    if path is None:
        raise ValueError(f"{label} path must not be None.")
    raw_str = str(path)
    if "\x00" in raw_str:
        raise ValueError(f"{label} contains forbidden NUL byte.")
    if not raw_str.strip():
        raise ValueError(f"{label} path must not be empty.")
    return Path(path).expanduser()


def _read_bytes_safe(
    path: Union[Path, str],
    *,
    label: str = "Inventory source",
    pfh: Optional[Any] = None,
    max_bytes: int = _MAX_INVENTORY_BYTES,
) -> bytes:
    """
    Fail-closed bounded binary read rejecting symlinks, symlink loops,
    non-regular files, and files exceeding `max_bytes`.
    """
    p = _reject_nul_path(path, label=label)
    _check_no_symlinks_or_loops(p, label=label)

    if pfh is not None:
        with pfh.open_for_read(p, mode="rb", encoding=None, label=label) as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit: {p}")
        return data

    if not os.path.lexists(str(p)):
        raise FileNotFoundError(f"{label} does not exist: {p}")
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {p}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file for {label}: {p}")
    if st.st_size > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} byte limit: {p}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular file for {label}: {p}")
        if fst.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit: {p}")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

    with fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} byte limit: {p}")
    return data


def _strip_ansi_and_control(value: Any) -> str:
    """Strip ANSI/OSC terminal escape sequences, Unicode Cf/BiDi format controls, and control characters."""
    if value is None:
        return ""
    s = str(value)
    s = _ANSI_ESCAPE_RE.sub("", s)
    s = (
        s.replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("\t", " ")
        .replace("\v", " ")
        .replace("\f", " ")
        .replace("\x85", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
    )
    s = _CTRL_ALL_RE.sub("", s)
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf")


def _clean_str(value: Any, *, max_len: Optional[int] = None) -> Optional[str]:
    if value is None:
        return None
    cleaned = _WS_RE.sub(" ", _strip_ansi_and_control(value)).strip()
    if not cleaned:
        return None
    if max_len is not None and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip()
    return cleaned or None


def _sanitize_rule_id(raw: Optional[str], *, prefix: str = "asset", fallback_seed: str = "") -> str:
    """Produce a schema-valid rule/asset ID (1..128 chars, non-whitespace, safe chars)."""
    cleaned = _clean_str(raw) or ""
    slug = _RULE_ID_SAFE_RE.sub("-", cleaned).strip("-._:")
    if not slug:
        seed = f"{prefix}|{fallback_seed or cleaned or 'unnamed'}"
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        slug = f"{prefix}-{digest}"
    if len(slug) > 128:
        digest = hashlib.sha256(slug.encode("utf-8")).hexdigest()[:8]
        slug = f"{slug[:119].rstrip('-._:')}-{digest}"
    return slug


def _deduplicate_rule_id(base_id: str, used_lower: Set[str], seed: str) -> str:
    candidate = base_id
    if candidate.lower() not in used_lower:
        used_lower.add(candidate.lower())
        return candidate
    digest = hashlib.sha256(f"{base_id}|{seed}".encode("utf-8")).hexdigest()[:8]
    stem = base_id[:119].rstrip("-._:") or "asset"
    candidate = f"{stem}-{digest}"
    counter = 2
    while candidate.lower() in used_lower:
        suffix = f"-{digest}-{counter}"
        candidate = f"{base_id[: 128 - len(suffix)].rstrip('-._:')}{suffix}"
        counter += 1
    used_lower.add(candidate.lower())
    return candidate


def _parse_bool_strict(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    s = _clean_str(value)
    if not s:
        return None
    low = s.lower()
    if low in {"true", "1", "yes", "y", "on"}:
        return True
    if low in {"false", "0", "no", "n", "off"}:
        return False
    return None


def _normalize_criticality(value: Any) -> Optional[str]:
    s = _clean_str(value)
    if not s:
        return None
    low = s.lower()
    mapped = _CRITICALITY_MAP.get(low)
    if mapped is not None:
        return mapped
    m = _SNOW_CRIT_PREFIX_RE.match(low)
    if m:
        return _CRITICALITY_MAP.get(m.group(1))
    return None


def _is_inactive_status(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, dict):
        for key in ("value", "label", "name", "Name", "code", "state"):
            if key in value and _is_inactive_status(value[key]):
                return True
        return False
    s = _clean_str(value)
    if not s:
        return False
    low = s.lower()
    if low in _INACTIVE_STATUSES:
        return True
    if low.startswith("powerstate/"):
        return low.split("/", 1)[1].strip() in _INACTIVE_STATUSES
    return False


def _is_glob_pattern(pattern: str) -> bool:
    return any(ch in pattern for ch in _GLOB_CHARS)


def _split_multi_value(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: List[str] = []
        for item in value:
            out.extend(_split_multi_value(item))
        return out
    s = _clean_str(value)
    if not s:
        return []
    parts = re.split(r"[,;|]+", s)
    return [p.strip() for p in parts if p and p.strip()]


def _extract_host_ip_cidr(raw: Any) -> Optional[str]:
    """
    Extract a single host IP from an IP or interface-CIDR string (e.g. NetBox
    '10.20.1.50/24') and return canonical host CIDR ('10.20.1.50/32' or '/128').
    """
    s = _clean_str(raw)
    if not s:
        return None
    if "/" in s:
        try:
            addr = ipaddress.ip_interface(s).ip
        except ValueError:
            return None
        prefix = 32 if addr.version == 4 else 128
        return f"{addr.compressed.lower()}/{prefix}"
    nip = normalize_ip_value(s)
    if not nip:
        return None
    addr = ipaddress.ip_address(nip)
    prefix = 32 if addr.version == 4 else 128
    return f"{addr.compressed.lower()}/{prefix}"


def _normalize_cidr_entry(raw: Any) -> Optional[str]:
    """Normalize a CIDR or bare IP into canonical CIDR string."""
    s = _clean_str(raw)
    if not s:
        return None
    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            return None
        return net.compressed.lower()
    return _extract_host_ip_cidr(s)


def _normalize_hostname_candidate(raw: Any, *, allow_glob: bool = True) -> Optional[str]:
    """Normalize a hostname/FQDN candidate, rejecting IPs and free-text phrases with spaces."""
    s = _clean_str(raw)
    if not s:
        return None
    if _HOST_INVALID_RE.search(s):
        return None
    if normalize_ip_value(s) is not None:
        return None
    if _is_glob_pattern(s):
        if not allow_glob:
            return None
        low = s.lower().rstrip(".")
        return low or None
    nh = normalize_hostname_value(s)
    if not nh or normalize_ip_value(nh) is not None:
        return None
    return nh


def _normalize_uri_candidate(raw: Any) -> Optional[str]:
    s = _clean_str(raw)
    if not s:
        return None
    if _is_glob_pattern(s):
        return s.lower().rstrip("/") or None
    try:
        return normalize_target_uri(s)
    except ValueError:
        return None


def _normalize_image_candidate(raw: Any) -> Optional[str]:
    s = _clean_str(raw)
    if not s:
        return None
    if _is_glob_pattern(s):
        return s.lower().rstrip("/") or None
    try:
        return normalize_image_or_repo(s)
    except ValueError:
        return None


def _is_public_unicast_cidr(cidr_str: str) -> bool:
    """
    Return True if `cidr_str` represents a public global unicast IP/subnet
    (non-private, non-CGNAT, non-loopback, non-link-local, non-reserved,
    non-multicast, non-unspecified; includes RFC 5737 test nets consistent
    with NmapAdapterPass).
    """
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    if net.version == 4 and any(net.subnet_of(tn) for tn in _TEST_NET_V4):
        return True
    if net.version == 4 and net.subnet_of(_CGNAT_V4):
        return False
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_reserved
        or net.is_multicast
        or net.is_unspecified
    ):
        return False
    return bool(net.is_global)


def _is_rfc1918_or_ula_cidr(cidr_str: str) -> bool:
    """Return True if `cidr_str` is strictly inside RFC 1918 IPv4 or RFC 4193 IPv6 ULA."""
    try:
        net = ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False
    return any(net.version == priv.version and net.subnet_of(priv) for priv in _RFC1918_AND_ULA)


def _evaluate_exposure_honesty(
    *,
    source_format: str,
    cidrs: Sequence[str],
    explicit_internet_facing: Optional[bool],
    tags: Dict[str, str],
    env_list: Sequence[str],
    raw_tag_tokens: Sequence[str],
    default_private_exposure: Optional[bool],
) -> Optional[bool]:
    """
    Determine honest `internet_facing` posture without silently guessing False
    on ambiguous cloud/CMDB private-only assets.
    """
    has_public_ip = any(_is_public_unicast_cidr(c) for c in cidrs)

    if source_format == "nmap-xml":
        if has_public_ip:
            return True
        if any(_is_rfc1918_or_ula_cidr(c) for c in cidrs):
            return False
        return None

    tag_explicit_true = explicit_internet_facing is True
    tag_explicit_false = explicit_internet_facing is False

    # Inspect explicit exposure keys and exposure tag tokens
    for k, v in tags.items():
        kl = k.strip().lower()
        vl = v.strip().lower()
        if kl in _EXPLICIT_EXPOSURE_KEYS:
            bval = _parse_bool_strict(vl)
            if bval is True:
                tag_explicit_true = True
            elif bval is False:
                tag_explicit_false = True
            elif vl in _PUBLIC_EXPOSURE_TOKENS:
                tag_explicit_true = True
            elif vl in _PRIVATE_EXPOSURE_TOKENS:
                tag_explicit_false = True
            continue
        if kl in _PUBLIC_EXPOSURE_TOKENS:
            bval = _parse_bool_strict(vl)
            if bval is not False:
                tag_explicit_true = True
            continue
        if kl in _PRIVATE_EXPOSURE_TOKENS:
            bval = _parse_bool_strict(vl)
            if bval is not False:
                tag_explicit_false = True
            continue
        if kl not in _EXPOSURE_TAG_SKIP_KEYS:
            for tok in re.split(r"[,;/\s]+", vl):
                if tok in _PUBLIC_EXPOSURE_TOKENS:
                    tag_explicit_true = True
                elif tok in _PRIVATE_EXPOSURE_TOKENS:
                    tag_explicit_false = True

    for tok_raw in (*env_list, *raw_tag_tokens):
        tok = tok_raw.strip().lower()
        if tok in _PUBLIC_EXPOSURE_TOKENS:
            tag_explicit_true = True
        elif tok in _PRIVATE_EXPOSURE_TOKENS:
            tag_explicit_false = True

    # For CrowdStrike Falcon hosts, external_ip is often a corporate egress NAT IP;
    # honor explicit exposure tags/overrides before falling back to public external_ip inference.
    if source_format == "crowdstrike-hosts-json":
        if explicit_internet_facing is True:
            return True
        if explicit_internet_facing is False:
            return False
        if tag_explicit_true:
            return True
        if tag_explicit_false:
            return False
        if has_public_ip:
            return True
        return default_private_exposure

    # Public global unicast IP implies internet_facing=True for cloud/network/CMDB sources
    if has_public_ip:
        return True

    # For ServiceNow private-IP records, explicit u_internet_facing/internet_facing
    # boolean columns take precedence over incidental environment/tag text tokens.
    if source_format == "servicenow-json" and explicit_internet_facing is not None:
        return explicit_internet_facing

    if tag_explicit_true:
        return True
    if tag_explicit_false:
        return False

    return default_private_exposure


def _dedup_preserve(items: Iterable[Optional[str]]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for item in items:
        if not item:
            continue
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _sanitize_tags(raw_tags: Dict[str, Any]) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    for k, v in raw_tags.items():
        ck = _clean_str(k, max_len=128)
        if not ck:
            continue
        cv = _clean_str(v, max_len=512)
        clean[ck] = cv if cv is not None else ""
    return clean


def _parse_tag_string(raw: Any) -> Tuple[Dict[str, str], List[str]]:
    """Parse tag strings such as 'env=prod,dmz,owner:secops' into (kv_tags, raw_tokens)."""
    kv: Dict[str, str] = {}
    tokens: List[str] = []
    for part in _split_multi_value(raw):
        cleaned = _clean_str(part)
        if not cleaned:
            continue
        if "=" in cleaned:
            k, v = cleaned.split("=", 1)
            ck = _clean_str(k, max_len=128)
            cv = _clean_str(v, max_len=512) or ""
            if ck:
                kv[ck] = cv
                tokens.append(cv)
        elif ":" in cleaned and "://" not in cleaned:
            k, v = cleaned.split(":", 1)
            ck = _clean_str(k, max_len=128)
            cv = _clean_str(v, max_len=512) or ""
            if ck:
                kv[ck] = cv
                tokens.append(cv)
        else:
            kv[cleaned[:128]] = "true"
            tokens.append(cleaned)
    return kv, tokens


def _extract_named_field(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, dict):
        for key in ("slug", "name", "label", "value", "display"):
            found = _clean_str(val.get(key))
            if found:
                return found
        return None
    return _clean_str(val)


def _build_compiled_rule(
    *,
    raw_id: Optional[str],
    id_prefix: str,
    source_format: str,
    used_ids_lower: Set[str],
    asset_id: Optional[str] = None,
    aliases: Sequence[str] = (),
    cidrs: Sequence[str] = (),
    hostnames: Sequence[str] = (),
    uris: Sequence[str] = (),
    images: Sequence[str] = (),
    repos: Sequence[str] = (),
    explicit_internet_facing: Optional[bool] = None,
    criticality: Optional[str] = None,
    owner: Optional[str] = None,
    env: Sequence[str] = (),
    tags: Optional[Dict[str, Any]] = None,
    raw_tag_tokens: Sequence[str] = (),
    default_private_exposure: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    clean_cidrs = _dedup_preserve(cidrs)
    clean_hosts = _dedup_preserve(hostnames)
    clean_aliases = _dedup_preserve(_clean_str(a) for a in aliases)
    clean_uris = _dedup_preserve(uris)
    clean_images = _dedup_preserve(images)
    clean_repos = _dedup_preserve(repos)
    clean_asset_id = _sanitize_rule_id(asset_id, prefix="aid") if _clean_str(asset_id) else None

    if not any((clean_asset_id, clean_aliases, clean_cidrs, clean_hosts, clean_uris, clean_images, clean_repos)):
        return None

    clean_env = _dedup_preserve(_clean_str(e, max_len=64) for e in env)
    clean_tags = _sanitize_tags(tags or {})
    clean_tags["vpp_source"] = source_format

    internet_facing = _evaluate_exposure_honesty(
        source_format=source_format,
        cidrs=clean_cidrs,
        explicit_internet_facing=explicit_internet_facing,
        tags=clean_tags,
        env_list=clean_env,
        raw_tag_tokens=raw_tag_tokens,
        default_private_exposure=default_private_exposure,
    )

    seed = "|".join(
        [
            source_format,
            clean_asset_id or "",
            ",".join(clean_hosts),
            ",".join(clean_cidrs),
            ",".join(clean_uris),
            ",".join(clean_images),
            ",".join(clean_repos),
            ",".join(clean_aliases),
        ]
    )
    preferred_id = raw_id or (clean_hosts[0] if clean_hosts else None) or (
        clean_cidrs[0].split("/", 1)[0] if clean_cidrs else None
    ) or (clean_uris[0] if clean_uris else None) or (clean_images[0] if clean_images else None)
    base_id = _sanitize_rule_id(preferred_id, prefix=id_prefix, fallback_seed=seed)
    rule_id = _deduplicate_rule_id(base_id, used_ids_lower, seed)

    rule: Dict[str, Any] = {"id": rule_id}
    if clean_asset_id:
        rule["asset_id"] = clean_asset_id
    if clean_aliases:
        rule["aliases"] = clean_aliases
    if clean_cidrs:
        rule["cidrs"] = clean_cidrs
    if clean_hosts:
        rule["hostnames"] = clean_hosts
    if clean_uris:
        rule["uris"] = clean_uris
    if clean_images:
        rule["images"] = clean_images
    if clean_repos:
        rule["repos"] = clean_repos

    rule["internet_facing"] = internet_facing
    clean_crit = _normalize_criticality(criticality)
    if clean_crit is not None:
        rule["criticality"] = clean_crit
    clean_owner = _clean_str(owner, max_len=256)
    if clean_owner is not None:
        rule["owner"] = clean_owner
    if clean_env:
        rule["env"] = clean_env
    rule["tags"] = clean_tags
    return rule


# ---------------------------------------------------------------------------
# JSON / XML / CSV parsing & auto-sniffing
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant '{token}' is not allowed.")


def _parse_json_strict(raw_bytes: bytes, path: Path) -> Any:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Inventory file is not valid UTF-8 JSON ({path}): {exc}") from exc
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Malformed JSON in inventory file {path}: {exc}") from exc


def _looks_like_servicenow_record(item: Dict[str, Any]) -> bool:
    if any(
        k in item
        for k in (
            "sys_id",
            "sys_class_name",
            "busines_criticality",
            "business_criticality",
            "u_internet_facing",
            "support_group",
            "install_status",
            "operational_status",
        )
    ):
        return True
    if ("dns_domain" in item or "owned_by" in item) and any(
        k in item for k in ("ip_address", "host_name", "fqdn", "name")
    ):
        return True
    return False


def _looks_like_qualys_host_record(item: Dict[str, Any]) -> bool:
    return any(
        k in item
        for k in (
            "dnsHostName",
            "networkInterface",
            "ec2InstanceId",
            "cloudResourceId",
            "cloudProvider",
            "qwebHostId",
            "trackingMethod",
            "agentInfo",
        )
    )


def _looks_like_crowdstrike_record(item: Dict[str, Any]) -> bool:
    if "device_id" in item:
        return True
    return any(
        k in item for k in ("local_ip", "external_ip", "machine_domain", "service_provider", "zone_group")
    ) and any(k in item for k in ("hostname", "platform_name", "os_version", "cid", "aid", "tags", "instance_id"))


def _looks_like_azure_vm_record(item: Dict[str, Any]) -> bool:
    if any(k in item for k in ("vmId", "privateIps", "publicIps", "powerState")):
        return True
    raw_type = item.get("type")
    if isinstance(raw_type, str) and raw_type.strip().lower() == "microsoft.compute/virtualmachines":
        return True
    props = item.get("properties")
    if isinstance(props, dict) and "vmId" in props:
        return True
    return False


def _xml_local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _reject_any_doctype_in_xml_prolog(raw_bytes: bytes) -> None:
    """Fail closed on ANY XML <!DOCTYPE> or <!ENTITY> declaration in Qualys XML prologs."""
    sample = raw_bytes[: 1024 * 1024]
    is_eof = len(raw_bytes) <= 1024 * 1024
    root_reached, root_pos = inspect_xml_prolog(sample, is_eof=is_eof)
    prolog_utf8 = _strip_bom_and_ws_for_prolog(sample, is_eof=is_eof)
    prolog_slice = prolog_utf8[:root_pos] if root_reached else prolog_utf8
    prolog_no_comments = _XML_COMMENT_RE.sub(b" ", prolog_slice)
    if _XML_DOCTYPE_OR_ENTITY_RE.search(prolog_no_comments):
        raise ValueError("Forbidden XML <!DOCTYPE>/<!ENTITY> declaration in Qualys XML.")
    if not root_reached and len(raw_bytes) > 1024 * 1024:
        raise ValueError("XML prolog exceeds maximum safe size before root element.")


def _looks_like_gcp_compute_record(item: Dict[str, Any]) -> bool:
    """Detect GCP Compute instance records via networkInterfaces or machineType without stealing other formats."""
    if "networkInterfaces" in item:
        return True
    if "machineType" in item:
        if (
            _looks_like_azure_vm_record(item)
            or any(k in item for k in ("primary_ip4", "primary_ip6", "primary_ip", "device_role", "results"))
            or "ServiceResponse" in item
            or "hostAssetList" in item
            or "HostAsset" in item
            or _looks_like_qualys_host_record(item)
            or "resources" in item
            or _looks_like_crowdstrike_record(item)
            or _looks_like_servicenow_record(item)
        ):
            return False
        return True
    return False


def _sniff_json_format(payload: Any, path: Path) -> str:
    if isinstance(payload, dict):
        if "Reservations" in payload and isinstance(payload["Reservations"], list):
            return "aws-ec2"
        if "Instances" in payload and isinstance(payload["Instances"], list):
            return "aws-ec2"
        if "InstanceId" in payload:
            return "aws-ec2"
        if _looks_like_gcp_compute_record(payload):
            return "gcp-compute"
        if "items" in payload:
            items = payload["items"]
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and _looks_like_gcp_compute_record(item):
                        return "gcp-compute"
            elif isinstance(items, dict):
                for zone_obj in items.values():
                    if isinstance(zone_obj, dict) and isinstance(zone_obj.get("instances"), list):
                        return "gcp-compute"
        if _looks_like_azure_vm_record(payload):
            return "azure-vm"
        if "value" in payload and isinstance(payload["value"], list):
            for item in payload["value"]:
                if isinstance(item, dict) and _looks_like_azure_vm_record(item):
                    return "azure-vm"
        if "results" in payload and isinstance(payload["results"], list):
            return "netbox-json"
        if any(k in payload for k in ("primary_ip4", "primary_ip6", "primary_ip", "device_role")):
            return "netbox-json"
        # Enterprise CMDB JSON formats (ServiceNow, Qualys CSAM, CrowdStrike Falcon)
        if "ServiceResponse" in payload and isinstance(payload["ServiceResponse"], dict):
            return "qualys-asset-json"
        if "hostAssetList" in payload and isinstance(payload["hostAssetList"], list):
            return "qualys-asset-json"
        if "HostAsset" in payload and isinstance(payload["HostAsset"], (dict, list)):
            return "qualys-asset-json"
        if "data" in payload and isinstance(payload["data"], list):
            for item in payload["data"]:
                if isinstance(item, dict):
                    if "HostAsset" in item or _looks_like_qualys_host_record(item):
                        return "qualys-asset-json"
                    if _looks_like_azure_vm_record(item):
                        return "azure-vm"
        if "resources" in payload and isinstance(payload["resources"], list):
            return "crowdstrike-hosts-json"
        if _looks_like_crowdstrike_record(payload):
            return "crowdstrike-hosts-json"
        if "result" in payload and isinstance(payload["result"], list):
            return "servicenow-json"
        if "result" in payload and isinstance(payload["result"], dict) and _looks_like_servicenow_record(payload["result"]):
            return "servicenow-json"
        if _looks_like_servicenow_record(payload):
            return "servicenow-json"
        if _looks_like_qualys_host_record(payload):
            return "qualys-asset-json"
        raise ValueError(
            f"Could not auto-detect JSON inventory format for {path}; specify source explicitly."
        )

    if isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            if "Reservations" in item or "InstanceId" in item:
                return "aws-ec2"
            if _looks_like_gcp_compute_record(item):
                return "gcp-compute"
            if _looks_like_azure_vm_record(item):
                return "azure-vm"
            if any(k in item for k in ("primary_ip4", "primary_ip6", "primary_ip", "device_role")):
                return "netbox-json"
            if "HostAsset" in item or _looks_like_qualys_host_record(item):
                return "qualys-asset-json"
            if _looks_like_crowdstrike_record(item):
                return "crowdstrike-hosts-json"
            if _looks_like_servicenow_record(item):
                return "servicenow-json"
        raise ValueError(
            f"Could not auto-detect JSON inventory format for {path}; specify source explicitly."
        )

    raise ValueError(f"Unsupported JSON root type in {path}: expected object or array.")


def _normalize_header_name(header: str) -> str:
    cleaned = _clean_str(header) or ""
    return re.sub(r"[\s-]+", "_", cleaned.lower()).strip("_")


def _sniff_inventory_source(path: Path, raw_bytes: bytes) -> Tuple[str, Optional[Any]]:
    """
    Auto-detect inventory source format from file contents.
    Returns (detected_source, optional_parsed_json_payload).
    """
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError(f"Inventory file is empty: {path}")

    enc, bom_len = _detect_xml_encoding(raw_bytes)
    stripped = raw_bytes[bom_len:].lstrip() if enc == "utf-8" else raw_bytes.lstrip()

    # XML detection (including UTF-16/UTF-32 XML)
    has_xml_start = stripped.startswith(b"<") or enc in ("utf-16", "utf-16-le", "utf-16-be", "utf-32")
    if has_xml_start or path.suffix.lower() == ".xml":
        if not has_xml_start:
            raise ValueError(f"Malformed XML inventory file {path}: input does not start with XML markup.")
        inspect_xml_prolog(raw_bytes[: 1024 * 1024], is_eof=False)
        root_tag_raw, _ = sniff_xml_head_events(raw_bytes[:65_536])
        root_tag = _xml_local_name(root_tag_raw) if root_tag_raw else None
        if root_tag == "nmaprun":
            return "nmap-xml", None
        if root_tag in {"ServiceResponse", "HOST_LIST_OUTPUT"}:
            return "qualys-asset-xml", None
        raise ValueError(
            f"Unsupported XML inventory root '<{root_tag or 'unknown'}>' in {path}; "
            "expected <nmaprun>, <ServiceResponse>, or <HOST_LIST_OUTPUT>."
        )

    # JSON detection
    if stripped.startswith((b"{", b"[")) or path.suffix.lower() == ".json":
        payload = _parse_json_strict(raw_bytes, path)
        return _sniff_json_format(payload, path), payload

    # CSV detection
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Unrecognized binary or non-UTF-8 inventory file {path}: {exc}") from exc

    first_chunk = text.replace("\x00", "")
    try:
        reader = csv.reader(io.StringIO(first_chunk))
        headers = next(reader, None)
    except csv.Error as exc:
        raise ValueError(f"Malformed CSV header in {path}: {exc}") from exc

    if not headers or not any(_clean_str(h) for h in headers):
        raise ValueError(f"CSV inventory file is missing a valid header row: {path}")

    norm_headers = {_normalize_header_name(h) for h in headers if _clean_str(h)}
    if norm_headers.intersection(_NETBOX_CSV_MARKERS):
        return "netbox-csv", None
    return "csv", None


# ---------------------------------------------------------------------------
# Per-format compilers
# ---------------------------------------------------------------------------


def _compile_netbox_json(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    if isinstance(payload, dict):
        if "results" in payload:
            if not isinstance(payload["results"], list):
                raise ValueError(f"NetBox JSON 'results' must be a list in {path}.")
            records = payload["results"]
        else:
            records = [payload]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ValueError(f"NetBox JSON root must be an object or array in {path}.")

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        if not include_inactive and _is_inactive_status(rec.get("status")):
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        uris: List[str] = []
        images: List[str] = []
        repos: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None
        criticality: Optional[str] = None
        owner: Optional[str] = None

        nb_id = _clean_str(rec.get("id"))
        if nb_id:
            tags["netbox_id"] = nb_id

        name = _clean_str(rec.get("name"))
        if name:
            name_ip = _extract_host_ip_cidr(name)
            if name_ip:
                cidrs.append(name_ip)
            else:
                nh = _normalize_hostname_candidate(name)
                if nh:
                    hostnames.append(nh)

        for ip_key in ("primary_ip4", "primary_ip6", "primary_ip", "oob_ip"):
            ip_obj = rec.get(ip_key)
            if isinstance(ip_obj, dict):
                addr_cidr = _extract_host_ip_cidr(ip_obj.get("address"))
                if addr_cidr:
                    cidrs.append(addr_cidr)
                dns_h = _normalize_hostname_candidate(ip_obj.get("dns_name"))
                if dns_h:
                    hostnames.append(dns_h)
            elif ip_obj:
                addr_cidr = _extract_host_ip_cidr(ip_obj)
                if addr_cidr:
                    cidrs.append(addr_cidr)

        extra_ips = rec.get("ip_addresses")
        if isinstance(extra_ips, list):
            for ip_item in extra_ips:
                raw_addr = ip_item.get("address") if isinstance(ip_item, dict) else ip_item
                addr_cidr = _extract_host_ip_cidr(raw_addr)
                if addr_cidr:
                    cidrs.append(addr_cidr)

        role_val = _extract_named_field(rec.get("device_role") or rec.get("role"))
        if role_val:
            tags["netbox_role"] = role_val
        site_val = _extract_named_field(rec.get("site"))
        if site_val:
            tags["netbox_site"] = site_val
        tenant_val = _extract_named_field(rec.get("tenant"))
        if tenant_val:
            tags["netbox_tenant"] = tenant_val
            owner = tenant_val
        platform_val = _extract_named_field(rec.get("platform"))
        if platform_val:
            tags["netbox_platform"] = platform_val
        cluster_val = _extract_named_field(rec.get("cluster"))
        if cluster_val:
            tags["netbox_cluster"] = cluster_val

        # NetBox tags
        raw_tags = rec.get("tags")
        if isinstance(raw_tags, list):
            for t in raw_tags:
                tname = _extract_named_field(t)
                if not tname:
                    continue
                kv, toks = _parse_tag_string(tname)
                tags.update(kv)
                raw_tag_tokens.extend(toks)
                if isinstance(t, dict):
                    slug = _clean_str(t.get("slug"))
                    if slug and slug.lower() not in {x.lower() for x in raw_tag_tokens}:
                        raw_tag_tokens.append(slug)
        elif isinstance(raw_tags, dict):
            for k, v in raw_tags.items():
                ck = _clean_str(k)
                cv = _clean_str(v)
                if ck:
                    tags[ck] = cv or ""

        # Custom fields
        cf = rec.get("custom_fields")
        if isinstance(cf, dict):
            for k, v in cf.items():
                if v is None:
                    continue
                kl = (_clean_str(k) or "").lower().replace("-", "_")
                if kl in {"owner", "team", "contact"}:
                    owner = _clean_str(v) or owner
                elif kl in {"criticality", "tier", "business_criticality"}:
                    criticality = _normalize_criticality(v) or criticality
                elif kl in _EXPLICIT_EXPOSURE_KEYS or kl == "public":
                    bval = _parse_bool_strict(v)
                    if bval is not None:
                        explicit_facing = bval
                elif kl in {"env", "environment"}:
                    env_list.extend(_split_multi_value(v))
                elif kl in {"fqdn", "hostname", "dns_name"}:
                    for h in _split_multi_value(v):
                        nh = _normalize_hostname_candidate(h)
                        if nh:
                            hostnames.append(nh)
                elif kl in {"uri", "uris", "url", "urls"}:
                    for u in _split_multi_value(v):
                        nu = _normalize_uri_candidate(u)
                        if nu:
                            uris.append(nu)
                elif kl in {"image", "images"}:
                    for im in _split_multi_value(v):
                        ni = _normalize_image_candidate(im)
                        if ni:
                            images.append(ni)
                elif kl in {"repo", "repos"}:
                    for rp in _split_multi_value(v):
                        nr = _normalize_image_candidate(rp)
                        if nr:
                            repos.append(nr)
                elif kl in {"alias", "aliases"}:
                    aliases.extend(_split_multi_value(v))
                else:
                    cv = _clean_str(v)
                    if cv is not None and kl:
                        tags[kl] = cv

        # Check top-level overrides if present (e.g. simplified NetBox exports)
        if explicit_facing is None and "internet_facing" in rec:
            explicit_facing = _parse_bool_strict(rec.get("internet_facing"))
        if criticality is None and "criticality" in rec:
            criticality = _normalize_criticality(rec.get("criticality"))
        if rec.get("owner"):
            owner = _clean_str(rec.get("owner")) or owner
        if rec.get("env") or rec.get("environment"):
            env_list.extend(_split_multi_value(rec.get("env") or rec.get("environment")))

        # Check tags for env/criticality/owner fallbacks
        for tk, tv in list(tags.items()):
            tkl = tk.lower()
            if not env_list and tkl in {"env", "environment"} and tv:
                env_list.extend(_split_multi_value(tv))
            if criticality is None and tkl in {"criticality", "tier"}:
                criticality = _normalize_criticality(tv)
            if owner is None and tkl in {"owner", "team"} and tv:
                owner = _clean_str(tv)

        raw_id = f"netbox-{name or nb_id or idx}"
        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix="netbox",
            source_format="netbox-json",
            used_ids_lower=used_ids_lower,
            asset_id=rec.get("asset_id"),
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            uris=uris,
            images=images,
            repos=repos,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


def _compile_aws_ec2(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    instances: List[Dict[str, Any]] = []
    if isinstance(payload, dict):
        if isinstance(payload.get("Reservations"), list):
            for res in payload["Reservations"]:
                if isinstance(res, dict) and isinstance(res.get("Instances"), list):
                    instances.extend(i for i in res["Instances"] if isinstance(i, dict))
        elif isinstance(payload.get("Instances"), list):
            instances.extend(i for i in payload["Instances"] if isinstance(i, dict))
        elif "InstanceId" in payload:
            instances.append(payload)
        else:
            raise ValueError(f"Unrecognized AWS EC2 JSON structure in {path}.")
    elif isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("Instances"), list):
                instances.extend(i for i in item["Instances"] if isinstance(i, dict))
            else:
                instances.append(item)
    else:
        raise ValueError(f"AWS EC2 JSON root must be an object or array in {path}.")

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for idx, inst in enumerate(instances):
        if not include_inactive and _is_inactive_status(inst.get("State")):
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None
        criticality: Optional[str] = None
        owner: Optional[str] = None

        instance_id = _clean_str(inst.get("InstanceId"))
        if instance_id:
            tags["aws_instance_id"] = instance_id
            aliases.append(instance_id)

        for meta_src, meta_dst in (
            ("VpcId", "aws_vpc_id"),
            ("SubnetId", "aws_subnet_id"),
            ("InstanceType", "aws_instance_type"),
        ):
            mv = _clean_str(inst.get(meta_src))
            if mv:
                tags[meta_dst] = mv

        placement = inst.get("Placement")
        if isinstance(placement, dict):
            az = _clean_str(placement.get("AvailabilityZone"))
            if az:
                tags["aws_az"] = az

        for ip_field in ("PrivateIpAddress", "PublicIpAddress"):
            c = _extract_host_ip_cidr(inst.get(ip_field))
            if c:
                cidrs.append(c)

        for dns_field in ("PublicDnsName", "PrivateDnsName"):
            nh = _normalize_hostname_candidate(inst.get(dns_field), allow_glob=False)
            if nh:
                hostnames.append(nh)

        nis = inst.get("NetworkInterfaces")
        if isinstance(nis, list):
            for ni in nis:
                if not isinstance(ni, dict):
                    continue
                c = _extract_host_ip_cidr(ni.get("PrivateIpAddress"))
                if c:
                    cidrs.append(c)
                assoc = ni.get("Association")
                if isinstance(assoc, dict):
                    pub_c = _extract_host_ip_cidr(assoc.get("PublicIp"))
                    if pub_c:
                        cidrs.append(pub_c)
                    pub_dns = _normalize_hostname_candidate(assoc.get("PublicDnsName"), allow_glob=False)
                    if pub_dns:
                        hostnames.append(pub_dns)
                priv_list = ni.get("PrivateIpAddresses")
                if isinstance(priv_list, list):
                    for pitem in priv_list:
                        if not isinstance(pitem, dict):
                            continue
                        pc = _extract_host_ip_cidr(pitem.get("PrivateIpAddress"))
                        if pc:
                            cidrs.append(pc)
                        passoc = pitem.get("Association")
                        if isinstance(passoc, dict):
                            pub_c = _extract_host_ip_cidr(passoc.get("PublicIp"))
                            if pub_c:
                                cidrs.append(pub_c)
                v6_list = ni.get("Ipv6Addresses")
                if isinstance(v6_list, list):
                    for v6 in v6_list:
                        raw_v6 = v6.get("Ipv6Address") if isinstance(v6, dict) else v6
                        c6 = _extract_host_ip_cidr(raw_v6)
                        if c6:
                            cidrs.append(c6)

        # Parse AWS Tags list or dict
        raw_tags = inst.get("Tags")
        tag_pairs: List[Tuple[str, str]] = []
        if isinstance(raw_tags, list):
            for entry in raw_tags:
                if isinstance(entry, dict):
                    tk = _clean_str(entry.get("Key"))
                    tv = _clean_str(entry.get("Value")) or ""
                    if tk:
                        tag_pairs.append((tk, tv))
        elif isinstance(raw_tags, dict):
            for k, v in raw_tags.items():
                tk = _clean_str(k)
                tv = _clean_str(v) or ""
                if tk:
                    tag_pairs.append((tk, tv))

        aws_name: Optional[str] = None
        for tk, tv in tag_pairs:
            tkl = tk.lower().replace("-", "_")
            if tkl == "name":
                aws_name = tv
                if tv:
                    tags["aws_name"] = tv
                    nh = _normalize_hostname_candidate(tv, allow_glob=False)
                    if nh:
                        hostnames.append(nh)
                continue
            if tkl in {"fqdn", "hostname", "dns_name"}:
                nh = _normalize_hostname_candidate(tv, allow_glob=False)
                if nh:
                    hostnames.append(nh)
            elif tkl in {"owner", "team", "contact"} and tv:
                owner = tv
            elif tkl in {"env", "environment"} and tv:
                env_list.extend(_split_multi_value(tv))
            elif tkl in {"criticality", "tier"} and tv:
                criticality = _normalize_criticality(tv) or criticality
            elif tkl in _EXPLICIT_EXPOSURE_KEYS or tkl == "public":
                bval = _parse_bool_strict(tv)
                if bval is not None:
                    explicit_facing = bval
                elif tv:
                    raw_tag_tokens.append(tv)
            tags[tk] = tv

        raw_id = f"aws-{instance_id or aws_name or idx}"
        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix="aws",
            source_format="aws-ec2",
            used_ids_lower=used_ids_lower,
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


def _compile_gcp_compute(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    instances: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        instances = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        if isinstance(payload.get("items"), list):
            instances = [x for x in payload["items"] if isinstance(x, dict)]
        elif isinstance(payload.get("items"), dict):
            for zone_obj in payload["items"].values():
                if isinstance(zone_obj, dict) and isinstance(zone_obj.get("instances"), list):
                    instances.extend(x for x in zone_obj["instances"] if isinstance(x, dict))
        elif "networkInterfaces" in payload or "machineType" in payload or "name" in payload:
            instances = [payload]
        else:
            raise ValueError(f"Unrecognized GCP Compute JSON structure in {path}.")
    else:
        raise ValueError(f"GCP Compute JSON root must be an object or array in {path}.")

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for idx, inst in enumerate(instances):
        if not include_inactive and _is_inactive_status(inst.get("status")):
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None
        criticality: Optional[str] = None
        owner: Optional[str] = None

        name = _clean_str(inst.get("name"))
        gcp_id = _clean_str(inst.get("id"))
        if gcp_id:
            tags["gcp_id"] = gcp_id
            aliases.append(gcp_id)

        zone_raw = _clean_str(inst.get("zone"))
        if zone_raw:
            zone = zone_raw.rsplit("/", 1)[-1]
            if zone:
                tags["gcp_zone"] = zone

        mt_raw = _clean_str(inst.get("machineType"))
        if mt_raw:
            mt = mt_raw.rsplit("/", 1)[-1]
            if mt:
                tags["gcp_machine_type"] = mt

        for h_raw in (inst.get("hostname"), name):
            nh = _normalize_hostname_candidate(h_raw, allow_glob=False)
            if nh:
                hostnames.append(nh)

        nis = inst.get("networkInterfaces")
        if isinstance(nis, list):
            for ni in nis:
                if not isinstance(ni, dict):
                    continue
                for ip_k in ("networkIP", "ipv6Address"):
                    c = _extract_host_ip_cidr(ni.get(ip_k))
                    if c:
                        cidrs.append(c)
                for ac_list_key, nat_key in (("accessConfigs", "natIP"), ("ipv6AccessConfigs", "externalIpv6")):
                    ac_list = ni.get(ac_list_key)
                    if isinstance(ac_list, list):
                        for ac in ac_list:
                            if isinstance(ac, dict):
                                nc = _extract_host_ip_cidr(ac.get(nat_key))
                                if nc:
                                    cidrs.append(nc)
                alias_ranges = ni.get("aliasIpRanges")
                if isinstance(alias_ranges, list):
                    for ar in alias_ranges:
                        if isinstance(ar, dict):
                            ac = _normalize_cidr_entry(ar.get("ipCidrRange"))
                            if ac:
                                cidrs.append(ac)

        labels = inst.get("labels")
        if isinstance(labels, dict):
            for lk, lv in labels.items():
                ck = _clean_str(lk)
                cv = _clean_str(lv) or ""
                if not ck:
                    continue
                lkl = ck.lower().replace("-", "_")
                if lkl in {"owner", "team", "contact"} and cv:
                    owner = cv
                elif lkl in {"env", "environment"} and cv:
                    env_list.extend(_split_multi_value(cv))
                elif lkl in {"criticality", "tier"} and cv:
                    criticality = _normalize_criticality(cv) or criticality
                elif lkl in _EXPLICIT_EXPOSURE_KEYS or lkl == "public":
                    bval = _parse_bool_strict(cv)
                    if bval is not None:
                        explicit_facing = bval
                    elif cv:
                        raw_tag_tokens.append(cv)
                tags[ck] = cv

        gcp_tags = inst.get("tags")
        tag_items: List[str] = []
        if isinstance(gcp_tags, dict) and isinstance(gcp_tags.get("items"), list):
            tag_items = [str(x) for x in gcp_tags["items"] if x is not None]
        elif isinstance(gcp_tags, list):
            tag_items = [str(x) for x in gcp_tags if x is not None]
        for item in tag_items:
            ct = _clean_str(item)
            if ct:
                raw_tag_tokens.append(ct)
                tags[f"gcp_tag_{ct[:110]}"] = "true"

        raw_id = f"gcp-{name or gcp_id or idx}"
        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix="gcp",
            source_format="gcp-compute",
            used_ids_lower=used_ids_lower,
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


def _compile_azure_vm(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    vms: List[Dict[str, Any]] = []
    if isinstance(payload, list):
        vms = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        if isinstance(payload.get("value"), list):
            vms = [x for x in payload["value"] if isinstance(x, dict)]
        elif isinstance(payload.get("data"), list):
            vms = [x for x in payload["data"] if isinstance(x, dict)]
        else:
            vms = [payload]
    else:
        raise ValueError(f"Azure VM JSON root must be an object or array in {path}.")

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for idx, vm in enumerate(vms):
        props = vm.get("properties") if isinstance(vm.get("properties"), dict) else {}

        # Check powerState / instanceView statuses
        is_inactive = False
        if _is_inactive_status(vm.get("powerState")) or _is_inactive_status(props.get("powerState")):
            is_inactive = True
        inst_view = props.get("instanceView") if isinstance(props.get("instanceView"), dict) else {}
        statuses = inst_view.get("statuses") if isinstance(inst_view.get("statuses"), list) else []
        for st_obj in statuses:
            if isinstance(st_obj, dict) and (
                _is_inactive_status(st_obj.get("code")) or _is_inactive_status(st_obj.get("displayStatus"))
            ):
                is_inactive = True
        if not include_inactive and is_inactive:
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None
        criticality: Optional[str] = None
        owner: Optional[str] = None

        name = _clean_str(vm.get("name"))
        vm_id = _clean_str(vm.get("vmId") or props.get("vmId"))
        if vm_id:
            tags["azure_vm_id"] = vm_id
            aliases.append(vm_id)

        rg = _clean_str(vm.get("resourceGroup"))
        if rg:
            tags["azure_resource_group"] = rg
        loc = _clean_str(vm.get("location"))
        if loc:
            tags["azure_location"] = loc

        # az vm list -d flat fields
        for ip_field in ("privateIps", "publicIps"):
            for raw_ip in _split_multi_value(vm.get(ip_field)):
                c = _extract_host_ip_cidr(raw_ip)
                if c:
                    cidrs.append(c)

        # Nested ARM networkProfile if expanded
        net_profile = vm.get("networkProfile") or props.get("networkProfile")
        if isinstance(net_profile, dict) and isinstance(net_profile.get("networkInterfaces"), list):
            for ni in net_profile["networkInterfaces"]:
                if not isinstance(ni, dict):
                    continue
                ni_props = ni.get("properties") if isinstance(ni.get("properties"), dict) else ni
                ip_cfgs = ni_props.get("ipConfigurations")
                if isinstance(ip_cfgs, list):
                    for cfg in ip_cfgs:
                        if not isinstance(cfg, dict):
                            continue
                        cfg_p = cfg.get("properties") if isinstance(cfg.get("properties"), dict) else cfg
                        c = _extract_host_ip_cidr(cfg_p.get("privateIPAddress"))
                        if c:
                            cidrs.append(c)
                        pub_obj = cfg_p.get("publicIPAddress")
                        if isinstance(pub_obj, dict):
                            pub_p = pub_obj.get("properties") if isinstance(pub_obj.get("properties"), dict) else pub_obj
                            pc = _extract_host_ip_cidr(pub_p.get("ipAddress"))
                            if pc:
                                cidrs.append(pc)

        for fqdn in _split_multi_value(vm.get("fqdns")):
            nh = _normalize_hostname_candidate(fqdn, allow_glob=False)
            if nh:
                hostnames.append(nh)
        os_profile = vm.get("osProfile") or props.get("osProfile")
        if isinstance(os_profile, dict):
            cn = _normalize_hostname_candidate(os_profile.get("computerName"), allow_glob=False)
            if cn:
                hostnames.append(cn)
        if name:
            nh = _normalize_hostname_candidate(name, allow_glob=False)
            if nh:
                hostnames.append(nh)

        raw_tags = vm.get("tags")
        if isinstance(raw_tags, dict):
            for tk, tv in raw_tags.items():
                ck = _clean_str(tk)
                cv = _clean_str(tv) or ""
                if not ck:
                    continue
                tkl = ck.lower().replace("-", "_")
                if tkl in {"owner", "team", "contact"} and cv:
                    owner = cv
                elif tkl in {"env", "environment"} and cv:
                    env_list.extend(_split_multi_value(cv))
                elif tkl in {"criticality", "tier"} and cv:
                    criticality = _normalize_criticality(cv) or criticality
                elif tkl in _EXPLICIT_EXPOSURE_KEYS or tkl == "public":
                    bval = _parse_bool_strict(cv)
                    if bval is not None:
                        explicit_facing = bval
                    elif cv:
                        raw_tag_tokens.append(cv)
                tags[ck] = cv

        raw_id = f"azure-{name or vm_id or idx}"
        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix="azure",
            source_format="azure-vm",
            used_ids_lower=used_ids_lower,
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


def _resolve_csv_column_bindings(
    fieldnames: Sequence[str],
    column_map: Optional[Dict[str, str]],
) -> Dict[str, List[str]]:
    """
    Build canonical_field -> list of actual CSV column names.
    Supports `column_map` in either {canonical: csv_header} or {csv_header: canonical} orientation.
    """
    norm_to_orig: Dict[str, str] = {}
    for raw_h in fieldnames:
        if raw_h is None:
            continue
        nh = _normalize_header_name(raw_h)
        if nh and nh not in norm_to_orig:
            norm_to_orig[nh] = raw_h

    bindings: Dict[str, List[str]] = {k: [] for k in _CANONICAL_CSV_ALIASES}

    # Apply default alias matching
    for canonical, aliases in _CANONICAL_CSV_ALIASES.items():
        for alias in aliases:
            if alias in norm_to_orig:
                bindings[canonical].append(norm_to_orig[alias])

    if column_map is not None:
        if not isinstance(column_map, dict):
            raise ValueError("column_map must be a dictionary mapping field names to CSV column headers.")
        for raw_k, raw_v in column_map.items():
            kn = _normalize_header_name(str(raw_k))
            vn = _normalize_header_name(str(raw_v))
            if not kn or not vn:
                raise ValueError(f"Invalid empty key or value in column_map: {raw_k!r} -> {raw_v!r}")
            if kn in _CANONICAL_CSV_FIELD_SET and vn in norm_to_orig:
                bindings[kn] = [norm_to_orig[vn]]
            elif vn in _CANONICAL_CSV_FIELD_SET and kn in norm_to_orig:
                bindings[vn] = [norm_to_orig[kn]]
            elif kn in _CANONICAL_CSV_FIELD_SET:
                available = ", ".join(repr(h) for h in fieldnames if h is not None and _clean_str(h))
                raise ValueError(
                    f"Column map header '{raw_v}' (for canonical field '{kn}') not found in CSV headers "
                    f"[{available}]."
                )
            elif vn in _CANONICAL_CSV_FIELD_SET:
                available = ", ".join(repr(h) for h in fieldnames if h is not None and _clean_str(h))
                raise ValueError(
                    f"Column map header '{raw_k}' (for canonical field '{vn}') not found in CSV headers "
                    f"[{available}]."
                )
            else:
                raise ValueError(
                    f"Unknown canonical field in column_map '{raw_k}={raw_v}'. "
                    f"Supported fields: {', '.join(sorted(_CANONICAL_CSV_FIELD_SET))}"
                )

    return bindings


def _compile_csv(
    raw_bytes: bytes,
    *,
    source_format: str,
    column_map: Optional[Dict[str, str]],
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw_bytes.decode("cp1252")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"CSV inventory file is not valid UTF-8 or Windows-1252 ({path}): {exc}"
            ) from exc

    # Strip embedded NUL control chars so csv.DictReader never crashes on adversarial cells
    clean_text = text.replace("\x00", "")
    with _CSV_LIMIT_LOCK:
        prev_field_limit = csv.field_size_limit()
        try:
            if prev_field_limit < _MAX_CSV_FIELD_BYTES:
                csv.field_size_limit(_MAX_CSV_FIELD_BYTES)
            try:
                reader = csv.DictReader(io.StringIO(clean_text, newline=""))
                fieldnames = reader.fieldnames
            except csv.Error as exc:
                raise ValueError(f"Malformed CSV inventory file {path}: {exc}") from exc

            if not fieldnames or not any(_clean_str(h) for h in fieldnames):
                raise ValueError(f"CSV inventory file is missing a header row: {path}")

            bindings = _resolve_csv_column_bindings(fieldnames, column_map)
            norm_to_orig = {_normalize_header_name(h): h for h in fieldnames if h is not None and _clean_str(h)}

            try:
                rows = list(reader)
            except csv.Error as exc:
                raise ValueError(f"Malformed CSV row in {path}: {exc}") from exc
        finally:
            csv.field_size_limit(prev_field_limit)

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0
    non_empty_rows = 0

    def _row_values(row: Dict[str, Any], canonical: str) -> List[str]:
        vals: List[str] = []
        for col in bindings.get(canonical, ()):
            v = _clean_str(row.get(col))
            if v is not None:
                vals.append(v)
        return vals

    is_netbox = source_format == "netbox-csv"

    for idx, row in enumerate(rows):
        if not any(_clean_str(v) for v in row.values()):
            continue
        non_empty_rows += 1

        status_vals = _row_values(row, "status")
        if not include_inactive and any(_is_inactive_status(sv) for sv in status_vals):
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        uris: List[str] = []
        images: List[str] = []
        repos: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None

        # IPs (host IPs -> /32 or /128; preserve strict network CIDRs in generic CSV)
        for ip_col_key in ("ip", "ips"):
            for raw_val in _row_values(row, ip_col_key):
                for tok in _split_multi_value(raw_val):
                    c: Optional[str] = None
                    if not is_netbox and "/" in tok:
                        try:
                            c = ipaddress.ip_network(tok, strict=True).compressed.lower()
                        except ValueError:
                            c = _extract_host_ip_cidr(tok)
                    else:
                        c = _extract_host_ip_cidr(tok)
                    if c:
                        cidrs.append(c)

        # CIDRs / subnets
        for cidr_col_key in ("cidr", "cidrs"):
            for raw_val in _row_values(row, cidr_col_key):
                for tok in _split_multi_value(raw_val):
                    c = _normalize_cidr_entry(tok)
                    if c:
                        cidrs.append(c)

        # NetBox-specific IP columns (in case primary_ipv4 / oob_ip wasn't in default alias)
        if is_netbox:
            for nb_ip_col in ("primary_ipv4", "primary_ipv6", "oob_ip"):
                orig = norm_to_orig.get(nb_ip_col)
                if orig:
                    raw_val = _clean_str(row.get(orig))
                    if raw_val:
                        c = _extract_host_ip_cidr(raw_val)
                        if c:
                            cidrs.append(c)

        # Hostnames
        for h_col_key in ("hostname", "hostnames"):
            for raw_val in _row_values(row, h_col_key):
                for tok in _split_multi_value(raw_val):
                    ip_c = _extract_host_ip_cidr(tok)
                    if ip_c:
                        cidrs.append(ip_c)
                    else:
                        nh = _normalize_hostname_candidate(tok)
                        if nh:
                            hostnames.append(nh)

        # Aliases, URIs, Images, Repos
        for a_key in ("alias", "aliases"):
            for raw_val in _row_values(row, a_key):
                aliases.extend(_split_multi_value(raw_val))
        for u_key in ("uri", "uris"):
            for raw_val in _row_values(row, u_key):
                for tok in _split_multi_value(raw_val):
                    nu = _normalize_uri_candidate(tok)
                    if nu:
                        uris.append(nu)
        for im_key in ("image", "images"):
            for raw_val in _row_values(row, im_key):
                for tok in _split_multi_value(raw_val):
                    ni = _normalize_image_candidate(tok)
                    if ni:
                        images.append(ni)
        for rp_key in ("repo", "repos"):
            for raw_val in _row_values(row, rp_key):
                for tok in _split_multi_value(raw_val):
                    nr = _normalize_image_candidate(tok)
                    if nr:
                        repos.append(nr)

        # Exposure, criticality, owner, env, tags
        for exp_val in _row_values(row, "internet_facing"):
            bval = _parse_bool_strict(exp_val)
            if bval is not None:
                explicit_facing = bval
            else:
                raw_tag_tokens.append(exp_val)

        crit_vals = _row_values(row, "criticality")
        criticality = _normalize_criticality(crit_vals[0]) if crit_vals else None

        owner_vals = _row_values(row, "owner")
        owner = owner_vals[0] if owner_vals else None

        for ev in _row_values(row, "env"):
            env_list.extend(_split_multi_value(ev))

        for tv in _row_values(row, "tags"):
            kv, toks = _parse_tag_string(tv)
            tags.update(kv)
            raw_tag_tokens.extend(toks)

        if is_netbox:
            for nb_col, tag_key in (
                ("device_role", "netbox_role"),
                ("role", "netbox_role"),
                ("site", "netbox_site"),
                ("tenant", "netbox_tenant"),
                ("platform", "netbox_platform"),
                ("cluster", "netbox_cluster"),
                ("device_type", "netbox_device_type"),
            ):
                orig = norm_to_orig.get(nb_col)
                if orig:
                    mv = _clean_str(row.get(orig))
                    if mv:
                        tags[tag_key] = mv
                        if nb_col == "tenant" and not owner:
                            owner = mv

        id_vals = _row_values(row, "id")
        asset_id_vals = _row_values(row, "asset_id")
        explicit_id = id_vals[0] if id_vals else None
        if is_netbox:
            nb_name_col = norm_to_orig.get("name")
            nb_name = _clean_str(row.get(nb_name_col)) if nb_name_col else None
            raw_id = explicit_id or (f"netbox-{nb_name}" if nb_name else None)
            id_prefix = "netbox"
        else:
            raw_id = explicit_id
            id_prefix = "csv"

        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix=id_prefix,
            source_format=source_format,
            used_ids_lower=used_ids_lower,
            asset_id=asset_id_vals[0] if asset_id_vals else None,
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            uris=uris,
            images=images,
            repos=repos,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    if non_empty_rows > 0 and not rules and skipped_inactive == 0:
        raise ValueError(
            f"No valid asset selectors found in CSV inventory {path}; "
            "verify column headers or pass --column-map."
        )

    return rules, skipped_inactive


def _compile_nmap_xml(
    raw_bytes: bytes,
    *,
    include_inactive: bool,
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    # Hardened prolog guard before streaming parse
    inspect_xml_prolog(raw_bytes[: 1024 * 1024], is_eof=False)

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0
    root_seen = False

    try:
        for event, elem in safe_iterparse(io.BytesIO(raw_bytes), events=("start", "end")):
            tag = elem.tag if isinstance(elem.tag, str) else ""
            if event == "start":
                if tag == "nmaprun":
                    root_seen = True
                continue

            if tag in {"hosthint", "scaninfo", "verbose", "debugging"}:
                prune_element(elem)
                continue

            if tag != "host":
                continue

            status_el = elem.find("status")
            state = (_clean_str(status_el.get("state")) or "up").lower() if status_el is not None else "up"
            if not include_inactive and _is_inactive_status(state):
                skipped_inactive += 1
                prune_element(elem)
                continue

            cidrs: List[str] = []
            hostnames: List[str] = []
            tags: Dict[str, Any] = {}

            for addr_el in elem.findall("address"):
                atype = (_clean_str(addr_el.get("addrtype")) or "").lower()
                aval = _clean_str(addr_el.get("addr"))
                if not aval:
                    continue
                if atype in {"ipv4", "ipv6"}:
                    c = _extract_host_ip_cidr(aval)
                    if c:
                        cidrs.append(c)
                elif atype == "mac":
                    tags["mac"] = aval.lower()

            for hn_el in elem.findall("./hostnames/hostname"):
                hname = _normalize_hostname_candidate(hn_el.get("name"), allow_glob=False)
                if hname:
                    hostnames.append(hname)

            open_ports: List[int] = []
            for port_el in elem.findall("./ports/port"):
                st_el = port_el.find("state")
                p_state = (_clean_str(st_el.get("state")) or "").lower() if st_el is not None else ""
                if p_state not in {"open", "open|filtered"}:
                    continue
                raw_pid = _clean_str(port_el.get("portid"))
                if raw_pid and raw_pid.isdigit():
                    pnum = int(raw_pid)
                    if 0 <= pnum <= 65535 and pnum not in open_ports:
                        open_ports.append(pnum)
            if open_ports:
                open_ports.sort()
                tags["nmap_open_ports"] = ",".join(str(p) for p in open_ports[:32])

            best_os: Optional[str] = None
            best_acc = -1
            for os_el in elem.findall("./os/osmatch"):
                os_name = _clean_str(os_el.get("name"), max_len=128)
                raw_acc = _clean_str(os_el.get("accuracy"))
                acc = int(raw_acc) if raw_acc and raw_acc.isdigit() else 0
                if os_name and acc > best_acc:
                    best_acc = acc
                    best_os = os_name
            if best_os:
                tags["nmap_os"] = best_os

            prune_element(elem)

            preferred = hostnames[0] if hostnames else (cidrs[0].split("/", 1)[0] if cidrs else None)
            raw_id = f"nmap-{preferred}" if preferred else None
            rule = _build_compiled_rule(
                raw_id=raw_id,
                id_prefix="nmap",
                source_format="nmap-xml",
                used_ids_lower=used_ids_lower,
                cidrs=cidrs,
                hostnames=hostnames,
                tags=tags,
                default_private_exposure=None,
            )
            if rule is not None:
                rules.append(rule)
    except etree.XMLSyntaxError as exc:
        raise ValueError(f"Malformed Nmap XML in {path}: {exc}") from exc

    if not root_seen:
        raise ValueError(f"Nmap XML missing <nmaprun> root node: {path}")

    return rules, skipped_inactive


# ---------------------------------------------------------------------------
# Enterprise CMDB compilers (ServiceNow, Qualys CSAM XML/JSON, CrowdStrike)
# ---------------------------------------------------------------------------

_STRUCTURED_TAG_KEYS = frozenset(
    {
        "criticality",
        "tier",
        "business_criticality",
        "busines_criticality",
        "env",
        "environment",
        "owner",
        "team",
        "contact",
        "internet_facing",
        "internet-facing",
        "internetfacing",
        "is_internet_facing",
        "public_facing",
        "public-facing",
        "public",
        "exposed",
        "exposure",
        "zone",
        "role",
        "app",
        "service",
    }
)


def _apply_cmdb_tag_token(
    raw_tag: Any,
    *,
    tags: Dict[str, Any],
    raw_tag_tokens: List[str],
    env_list: List[str],
    current_crit: Optional[str],
    current_owner: Optional[str],
    current_facing: Optional[bool],
    prefix_strip: Sequence[str] = (),
    allow_slash_kv: bool = False,
) -> Tuple[Optional[str], Optional[str], Optional[bool]]:
    """Parse a CMDB/EDR tag string into structured criticality, owner, env, and exposure signals."""
    cleaned = _clean_str(raw_tag)
    if not cleaned:
        return current_crit, current_owner, current_facing

    body = cleaned
    low_body = body.lower()
    for pfx in prefix_strip:
        if low_body.startswith(pfx):
            body = body[len(pfx) :].strip()
            low_body = body.lower()
            break
    if not body:
        return current_crit, current_owner, current_facing

    sep_kv: Optional[Tuple[str, str]] = None
    if "=" in body:
        k_raw, v_raw = body.split("=", 1)
        sep_kv = (k_raw, v_raw)
    elif ":" in body and "://" not in body:
        k_raw, v_raw = body.split(":", 1)
        sep_kv = (k_raw, v_raw)
    elif allow_slash_kv and "/" in body and "://" not in body:
        k_raw, v_raw = body.split("/", 1)
        k_norm = (_clean_str(k_raw) or "").lower().replace("-", "_")
        if k_norm in _STRUCTURED_TAG_KEYS:
            sep_kv = (k_raw, v_raw)

    if sep_kv is not None:
        ck = _clean_str(sep_kv[0], max_len=128)
        cv = _clean_str(sep_kv[1], max_len=512) or ""
        if ck:
            kl = ck.lower().replace("-", "_")
            if kl in {"criticality", "tier", "business_criticality", "busines_criticality"}:
                if current_crit is None:
                    mapped_c = _normalize_criticality(cv)
                    if mapped_c is not None:
                        current_crit = mapped_c
            elif kl in {"env", "environment"} and cv:
                env_list.extend(_split_multi_value(cv))
                raw_tag_tokens.append(cv)
            elif kl in {"owner", "team", "contact"} and cv:
                if current_owner is None:
                    current_owner = cv
            elif kl in _EXPLICIT_EXPOSURE_KEYS or kl in {"public", "exposure"}:
                bval = _parse_bool_strict(cv)
                if bval is not None:
                    if current_facing is None:
                        current_facing = bval
                elif cv:
                    raw_tag_tokens.append(cv)
                    hyphenated = cv.lower().replace(" ", "-")
                    if hyphenated != cv.lower():
                        raw_tag_tokens.append(hyphenated)
            else:
                if cv:
                    raw_tag_tokens.append(cv)
            tags[ck] = cv
        return current_crit, current_owner, current_facing

    # Standalone tag token (e.g. "Internet-Facing", "DMZ", "Internal", "Prod", "Tier0")
    tags[body[:128]] = "true"
    raw_tag_tokens.append(body)
    low = body.lower()
    hyphenated = re.sub(r"\s+", "-", low)
    if hyphenated != low:
        raw_tag_tokens.append(hyphenated)

    if current_crit is None and not low.isdigit():
        mapped_c = _normalize_criticality(low) or _normalize_criticality(hyphenated)
        if mapped_c is not None:
            current_crit = mapped_c
        elif low in {"business critical", "business-critical"}:
            current_crit = "critical"

    if low in _ENV_VALUE_TOKENS or hyphenated in _ENV_VALUE_TOKENS:
        env_list.append(low)

    return current_crit, current_owner, current_facing


def _extract_snow_field(val: Any, *, prefer_value: bool = False) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, dict):
        keys = ("value", "display_value", "name", "label") if prefer_value else ("display_value", "value", "name", "label")
        for key in keys:
            found = _clean_str(val.get(key))
            if found:
                return found
        return None
    return _clean_str(val)


def _extract_snow_bool(val: Any) -> Tuple[Optional[bool], Optional[str]]:
    if val is None:
        return None, None
    if isinstance(val, dict):
        for key in ("value", "display_value"):
            bval = _parse_bool_strict(val.get(key))
            if bval is not None:
                return bval, None
        return None, _extract_snow_field(val)
    bval = _parse_bool_strict(val)
    if bval is not None:
        return bval, None
    return None, _clean_str(val)


def _extract_snow_criticality(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, dict):
        for key in ("display_value", "value"):
            crit = _normalize_criticality(val.get(key))
            if crit is not None:
                return crit
        return None
    return _normalize_criticality(val)


def _is_servicenow_inactive(rec: Dict[str, Any]) -> bool:
    if _is_inactive_status(rec.get("status")) or _is_inactive_status(rec.get("state")):
        return True
    install_st = rec.get("install_status")
    if install_st is not None:
        candidates = (
            [install_st.get("display_value"), install_st.get("value")]
            if isinstance(install_st, dict)
            else [install_st]
        )
        for cand in candidates:
            cs = _clean_str(cand)
            if not cs:
                continue
            cl = cs.lower()
            if cl in _INACTIVE_STATUSES or cl in {"7", "retired", "decommissioned", "absent", "stolen"}:
                return True
    op_st = rec.get("operational_status")
    if op_st is not None:
        candidates = (
            [op_st.get("display_value"), op_st.get("value")]
            if isinstance(op_st, dict)
            else [op_st]
        )
        for cand in candidates:
            cs = _clean_str(cand)
            if not cs:
                continue
            cl = cs.lower()
            if cl in _INACTIVE_STATUSES or cl in {"2", "6", "non-operational", "retired", "offline"}:
                return True
    return False


def _compile_servicenow_json(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    if isinstance(payload, dict):
        if "result" in payload:
            res_val = payload["result"]
            if isinstance(res_val, list):
                records = res_val
            elif isinstance(res_val, dict):
                records = [res_val]
            else:
                raise ValueError(f"ServiceNow JSON 'result' must be a list or object in {path}.")
        else:
            records = [payload]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ValueError(f"ServiceNow JSON root must be an object or array in {path}.")

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for rec in records:
        if not isinstance(rec, dict):
            continue
        if not include_inactive and _is_servicenow_inactive(rec):
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None
        criticality: Optional[str] = None
        owner: Optional[str] = None

        sys_id = _extract_snow_field(rec.get("sys_id"), prefer_value=True)
        if sys_id:
            tags["servicenow_sys_id"] = sys_id
            aliases.append(sys_id)

        sys_class = _extract_snow_field(rec.get("sys_class_name"))
        if sys_class:
            tags["servicenow_class"] = sys_class

        dns_domain = _extract_snow_field(rec.get("dns_domain"))
        if dns_domain:
            tags["servicenow_dns_domain"] = dns_domain

        short_names: List[str] = []
        for h_key in ("fqdn", "host_name", "name"):
            h_val = _extract_snow_field(rec.get(h_key))
            if not h_val:
                continue
            ip_c = _extract_host_ip_cidr(h_val)
            if ip_c:
                cidrs.append(ip_c)
            else:
                nh = _normalize_hostname_candidate(h_val, allow_glob=False)
                if nh:
                    hostnames.append(nh)
                    if "." not in nh:
                        short_names.append(nh)

        if dns_domain:
            dom_clean = dns_domain.strip().lstrip(".").rstrip(".")
            if dom_clean:
                for sn in short_names:
                    combined_fqdn = _normalize_hostname_candidate(f"{sn}.{dom_clean}", allow_glob=False)
                    if combined_fqdn:
                        hostnames.append(combined_fqdn)

        for ip_key in ("ip_address", "ip_addresses", "private_ip", "public_ip"):
            raw_ip_val = rec.get(ip_key)
            if raw_ip_val is None:
                continue
            if isinstance(raw_ip_val, dict):
                raw_ip_val = _extract_snow_field(raw_ip_val)
            for tok in _split_multi_value(raw_ip_val):
                c = _extract_host_ip_cidr(tok)
                if c:
                    cidrs.append(c)

        mac_val = _extract_snow_field(rec.get("mac_address"))
        if mac_val:
            tags["mac"] = mac_val.lower()

        for cloud_key in ("object_id", "vm_inst_id", "correlation_id", "cloud_resource_id"):
            cval = _extract_snow_field(rec.get(cloud_key), prefer_value=True)
            if cval:
                aliases.append(cval)
                if cval.lower().startswith("i-") and "aws_instance_id" not in tags:
                    tags["aws_instance_id"] = cval

        # Exposure fields: u_internet_facing / internet_facing
        for exp_key in ("u_internet_facing", "internet_facing"):
            if exp_key in rec and rec[exp_key] is not None:
                bval, tok_val = _extract_snow_bool(rec[exp_key])
                if bval is not None:
                    explicit_facing = bval
                    break
                if tok_val:
                    raw_tag_tokens.append(tok_val)
                    hyphenated = re.sub(r"\s+", "-", tok_val.lower())
                    if hyphenated != tok_val.lower():
                        raw_tag_tokens.append(hyphenated)

        # Criticality: handle ServiceNow's historical 'busines_criticality' typo + 'business_criticality'
        for crit_key in ("business_criticality", "busines_criticality", "criticality", "u_criticality"):
            if crit_key in rec and rec[crit_key] is not None:
                criticality = _extract_snow_criticality(rec[crit_key])
                if criticality is not None:
                    break

        owned_by = _extract_snow_field(rec.get("owned_by"))
        support_group = _extract_snow_field(rec.get("support_group"))
        managed_by = _extract_snow_field(rec.get("managed_by"))
        assignment_group = _extract_snow_field(rec.get("assignment_group"))
        if owned_by:
            tags["servicenow_owned_by"] = owned_by
        if support_group:
            tags["servicenow_support_group"] = support_group
        owner = owned_by or support_group or managed_by or assignment_group

        os_val = _extract_snow_field(rec.get("os"))
        os_ver = _extract_snow_field(rec.get("os_version"))
        if os_val and os_ver and os_ver.lower() not in os_val.lower():
            tags["servicenow_os"] = f"{os_val} {os_ver}"
        elif os_val:
            tags["servicenow_os"] = os_val
        elif os_ver:
            tags["servicenow_os"] = os_ver

        env_val = _extract_snow_field(rec.get("environment"))
        if env_val:
            tags["servicenow_environment"] = env_val
            env_list.extend(_split_multi_value(env_val))

        loc_val = _extract_snow_field(rec.get("location"))
        if loc_val:
            tags["servicenow_location"] = loc_val

        for tag_key in ("tags", "u_tags"):
            raw_t = rec.get(tag_key)
            if isinstance(raw_t, list):
                for item in raw_t:
                    t_str = _extract_snow_field(item)
                    if t_str:
                        criticality, owner, explicit_facing = _apply_cmdb_tag_token(
                            t_str,
                            tags=tags,
                            raw_tag_tokens=raw_tag_tokens,
                            env_list=env_list,
                            current_crit=criticality,
                            current_owner=owner,
                            current_facing=explicit_facing,
                        )
            elif isinstance(raw_t, dict):
                for tk, tv in raw_t.items():
                    tks = _clean_str(tk)
                    tvs = _extract_snow_field(tv) or ""
                    if tks:
                        criticality, owner, explicit_facing = _apply_cmdb_tag_token(
                            f"{tks}={tvs}" if tvs else tks,
                            tags=tags,
                            raw_tag_tokens=raw_tag_tokens,
                            env_list=env_list,
                            current_crit=criticality,
                            current_owner=owner,
                            current_facing=explicit_facing,
                        )
            elif isinstance(raw_t, str):
                for part in _split_multi_value(raw_t):
                    criticality, owner, explicit_facing = _apply_cmdb_tag_token(
                        part,
                        tags=tags,
                        raw_tag_tokens=raw_tag_tokens,
                        env_list=env_list,
                        current_crit=criticality,
                        current_owner=owner,
                        current_facing=explicit_facing,
                    )

        preferred = sys_id or (hostnames[0] if hostnames else None) or (
            cidrs[0].split("/", 1)[0] if cidrs else None
        )
        raw_id = f"cmdb-snow-{preferred}" if preferred else None
        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix="cmdb-snow",
            source_format="servicenow-json",
            used_ids_lower=used_ids_lower,
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


def _build_qualys_host_rule(
    *,
    source_format: str,
    host_id: Optional[str],
    hostnames_raw: Sequence[Optional[str]],
    ips_raw: Sequence[Optional[str]],
    macs_raw: Sequence[Optional[str]],
    os_val: Optional[str],
    cloud_provider: Optional[str],
    ec2_instance_id: Optional[str],
    azure_vm_id: Optional[str],
    gcp_id: Optional[str],
    cloud_resource_ids: Sequence[Optional[str]],
    tag_names: Sequence[Optional[str]],
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
) -> Optional[Dict[str, Any]]:
    cidrs: List[str] = []
    hostnames: List[str] = []
    aliases: List[str] = []
    tags: Dict[str, Any] = {}
    raw_tag_tokens: List[str] = []
    env_list: List[str] = []
    explicit_facing: Optional[bool] = None
    criticality: Optional[str] = None
    owner: Optional[str] = None

    qid = _clean_str(host_id)
    if qid:
        tags["qualys_asset_id"] = qid
        aliases.append(qid)

    for h_raw in hostnames_raw:
        hs = _clean_str(h_raw)
        if not hs:
            continue
        ip_c = _extract_host_ip_cidr(hs)
        if ip_c:
            cidrs.append(ip_c)
        else:
            nh = _normalize_hostname_candidate(hs, allow_glob=False)
            if nh:
                hostnames.append(nh)

    for ip_raw in ips_raw:
        for tok in _split_multi_value(ip_raw):
            c = _extract_host_ip_cidr(tok)
            if c:
                cidrs.append(c)

    for mac_raw in macs_raw:
        ms = _clean_str(mac_raw)
        if ms and "mac" not in tags:
            tags["mac"] = ms.lower()

    clean_os = _clean_str(os_val, max_len=256)
    if clean_os:
        tags["qualys_os"] = clean_os

    clean_cp = _clean_str(cloud_provider)
    if clean_cp:
        tags["qualys_cloud_provider"] = clean_cp

    clean_ec2 = _clean_str(ec2_instance_id)
    if clean_ec2:
        tags["aws_instance_id"] = clean_ec2
        aliases.append(clean_ec2)

    clean_az = _clean_str(azure_vm_id)
    if clean_az:
        tags["azure_vm_id"] = clean_az
        aliases.append(clean_az)

    clean_gcp = _clean_str(gcp_id)
    if clean_gcp:
        tags["gcp_id"] = clean_gcp
        aliases.append(clean_gcp)

    for crid_raw in cloud_resource_ids:
        crid = _clean_str(crid_raw)
        if not crid:
            continue
        aliases.append(crid)
        if "qualys_cloud_resource_id" not in tags:
            tags["qualys_cloud_resource_id"] = crid
        if crid.lower().startswith("i-") and "aws_instance_id" not in tags:
            tags["aws_instance_id"] = crid

    for tname in tag_names:
        criticality, owner, explicit_facing = _apply_cmdb_tag_token(
            tname,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            env_list=env_list,
            current_crit=criticality,
            current_owner=owner,
            current_facing=explicit_facing,
        )

    preferred = qid or (hostnames[0] if hostnames else None) or (
        cidrs[0].split("/", 1)[0] if cidrs else None
    )
    raw_id = f"cmdb-qualys-{preferred}" if preferred else None
    return _build_compiled_rule(
        raw_id=raw_id,
        id_prefix="cmdb-qualys",
        source_format=source_format,
        used_ids_lower=used_ids_lower,
        aliases=aliases,
        cidrs=cidrs,
        hostnames=hostnames,
        explicit_internet_facing=explicit_facing,
        criticality=criticality,
        owner=owner,
        env=env_list,
        tags=tags,
        raw_tag_tokens=raw_tag_tokens,
        default_private_exposure=default_private_exposure,
    )


def _xml_child_text(elem: etree._Element, local_name: str) -> Optional[str]:
    for child in elem:
        if _xml_local_name(child.tag) == local_name:
            return _clean_str(child.text)
    return None


def _xml_iter_descendants(elem: etree._Element, local_name: str) -> List[etree._Element]:
    return [node for node in elem.iter() if node is not elem and _xml_local_name(node.tag) == local_name]


def _compile_qualys_asset_xml(
    raw_bytes: bytes,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    _reject_any_doctype_in_xml_prolog(raw_bytes)

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0
    root_name: Optional[str] = None

    try:
        for event, elem in safe_iterparse(io.BytesIO(raw_bytes), events=("start", "end")):
            local = _xml_local_name(elem.tag)
            if event == "start":
                if root_name is None and local:
                    root_name = local
                    if root_name not in {"ServiceResponse", "HOST_LIST_OUTPUT"}:
                        raise ValueError(
                            f"Qualys XML missing <ServiceResponse> or <HOST_LIST_OUTPUT> root node "
                            f"(found <{root_name}>): {path}"
                        )
                continue

            if root_name == "ServiceResponse" and local == "HostAsset":
                is_inactive = _is_inactive_status(_xml_child_text(elem, "state")) or _is_inactive_status(
                    _xml_child_text(elem, "status")
                )

                host_id = _xml_child_text(elem, "id")
                hostnames_raw: List[Optional[str]] = [
                    _xml_child_text(elem, "fqdn"),
                    _xml_child_text(elem, "dnsHostName"),
                    _xml_child_text(elem, "name"),
                    _xml_child_text(elem, "netbiosName"),
                ]
                ips_raw: List[Optional[str]] = [_xml_child_text(elem, "address")]
                macs_raw: List[Optional[str]] = []

                for iface in _xml_iter_descendants(elem, "HostAssetInterface"):
                    ips_raw.append(_xml_child_text(iface, "address"))
                    ips_raw.append(_xml_child_text(iface, "ipv6Address"))
                    hostnames_raw.append(_xml_child_text(iface, "hostname"))
                    macs_raw.append(_xml_child_text(iface, "macAddress"))

                tag_names: List[Optional[str]] = []
                for tag_el in _xml_iter_descendants(elem, "TagSimple"):
                    tag_names.append(_xml_child_text(tag_el, "name"))

                os_val = _xml_child_text(elem, "os")
                cloud_provider = _xml_child_text(elem, "cloudProvider")
                ec2_instance_id = _xml_child_text(elem, "ec2InstanceId")
                azure_vm_id = _xml_child_text(elem, "azureVmId")
                gcp_id = _xml_child_text(elem, "gcpInstanceId")
                cloud_resource_ids: List[Optional[str]] = [_xml_child_text(elem, "cloudResourceId")]

                for ec2_el in _xml_iter_descendants(elem, "Ec2AssetSourceSimple"):
                    if _is_inactive_status(_xml_child_text(ec2_el, "instanceState")):
                        is_inactive = True
                    ec2_instance_id = ec2_instance_id or _xml_child_text(ec2_el, "instanceId")
                    cloud_provider = cloud_provider or "AWS"
                    ips_raw.append(_xml_child_text(ec2_el, "privateIpAddress"))
                    ips_raw.append(_xml_child_text(ec2_el, "publicIpAddress"))
                    hostnames_raw.append(_xml_child_text(ec2_el, "publicDnsName"))
                    hostnames_raw.append(_xml_child_text(ec2_el, "privateDnsName"))
                for az_el in _xml_iter_descendants(elem, "AzureAssetSourceSimple"):
                    if _is_inactive_status(_xml_child_text(az_el, "state")):
                        is_inactive = True
                    azure_vm_id = azure_vm_id or _xml_child_text(az_el, "vmId")
                    cloud_resource_ids.append(_xml_child_text(az_el, "resourceId"))
                    cloud_provider = cloud_provider or "AZURE"
                    ips_raw.append(_xml_child_text(az_el, "privateIpAddress"))
                    ips_raw.append(_xml_child_text(az_el, "publicIpAddress"))
                for gcp_el in _xml_iter_descendants(elem, "GcpAssetSourceSimple"):
                    if _is_inactive_status(_xml_child_text(gcp_el, "state")):
                        is_inactive = True
                    gcp_id = gcp_id or _xml_child_text(gcp_el, "instanceId")
                    cloud_resource_ids.append(_xml_child_text(gcp_el, "resourceId"))
                    cloud_provider = cloud_provider or "GCP"
                    ips_raw.append(_xml_child_text(gcp_el, "privateIpAddress"))
                    ips_raw.append(_xml_child_text(gcp_el, "publicIpAddress"))

                if not include_inactive and is_inactive:
                    skipped_inactive += 1
                    prune_element(elem)
                    continue

                prune_element(elem)
                rule = _build_qualys_host_rule(
                    source_format="qualys-asset-xml",
                    host_id=host_id,
                    hostnames_raw=hostnames_raw,
                    ips_raw=ips_raw,
                    macs_raw=macs_raw,
                    os_val=os_val,
                    cloud_provider=cloud_provider,
                    ec2_instance_id=ec2_instance_id,
                    azure_vm_id=azure_vm_id,
                    gcp_id=gcp_id,
                    cloud_resource_ids=cloud_resource_ids,
                    tag_names=tag_names,
                    default_private_exposure=default_private_exposure,
                    used_ids_lower=used_ids_lower,
                )
                if rule is not None:
                    rules.append(rule)
                continue

            if root_name == "HOST_LIST_OUTPUT" and local == "HOST":
                host_id = _xml_child_text(elem, "ID")
                ips_raw = [_xml_child_text(elem, "IP"), _xml_child_text(elem, "IPV6")]
                hostnames_raw = [_xml_child_text(elem, "DNS"), _xml_child_text(elem, "NETBIOS")]
                for dns_data in _xml_iter_descendants(elem, "DNS_DATA"):
                    hostnames_raw.append(_xml_child_text(dns_data, "FQDN"))
                    h_part = _xml_child_text(dns_data, "HOSTNAME")
                    d_part = _xml_child_text(dns_data, "DOMAIN")
                    hostnames_raw.append(h_part)
                    if h_part and d_part and "." not in h_part:
                        hostnames_raw.append(f"{h_part}.{d_part}")

                tag_names = []
                for tag_el in _xml_iter_descendants(elem, "TAG"):
                    tag_names.append(_xml_child_text(tag_el, "NAME"))

                os_val = _xml_child_text(elem, "OS")
                cloud_provider = _xml_child_text(elem, "CLOUD_PROVIDER")
                ec2_instance_id = _xml_child_text(elem, "EC2_INSTANCE_ID")
                cloud_resource_ids = [_xml_child_text(elem, "CLOUD_RESOURCE_ID")]

                prune_element(elem)
                rule = _build_qualys_host_rule(
                    source_format="qualys-asset-xml",
                    host_id=host_id,
                    hostnames_raw=hostnames_raw,
                    ips_raw=ips_raw,
                    macs_raw=(),
                    os_val=os_val,
                    cloud_provider=cloud_provider,
                    ec2_instance_id=ec2_instance_id,
                    azure_vm_id=None,
                    gcp_id=None,
                    cloud_resource_ids=cloud_resource_ids,
                    tag_names=tag_names,
                    default_private_exposure=default_private_exposure,
                    used_ids_lower=used_ids_lower,
                )
                if rule is not None:
                    rules.append(rule)
                continue
    except etree.XMLSyntaxError as exc:
        raise ValueError(f"Malformed Qualys XML in {path}: {exc}") from exc

    if root_name not in {"ServiceResponse", "HOST_LIST_OUTPUT"}:
        raise ValueError(f"Qualys XML missing <ServiceResponse> or <HOST_LIST_OUTPUT> root node: {path}")

    return rules, skipped_inactive


def _extract_qualys_json_records(payload: Any, path: Path) -> List[Dict[str, Any]]:
    raw_items: List[Any] = []
    if isinstance(payload, dict):
        if "ServiceResponse" in payload:
            sr = payload["ServiceResponse"]
            if not isinstance(sr, dict):
                raise ValueError(f"Qualys JSON 'ServiceResponse' must be an object in {path}.")
            data = sr.get("data")
            if data is None:
                raw_items = []
            elif isinstance(data, list):
                raw_items = data
            elif isinstance(data, dict):
                ha = data.get("HostAsset")
                if isinstance(ha, list):
                    raw_items = ha
                elif isinstance(ha, dict):
                    raw_items = [ha]
                else:
                    raw_items = [data]
            else:
                raise ValueError(f"Qualys JSON 'ServiceResponse.data' must be a list or object in {path}.")
        elif "hostAssetList" in payload:
            hal = payload["hostAssetList"]
            if not isinstance(hal, list):
                raise ValueError(f"Qualys JSON 'hostAssetList' must be a list in {path}.")
            raw_items = hal
        elif "data" in payload:
            data = payload["data"]
            if data is None:
                raw_items = []
            elif isinstance(data, list):
                raw_items = data
            elif isinstance(data, dict):
                raw_items = [data]
            else:
                raise ValueError(f"Qualys JSON 'data' must be a list or object in {path}.")
        elif "HostAsset" in payload:
            ha = payload["HostAsset"]
            if isinstance(ha, list):
                raw_items = ha
            elif isinstance(ha, dict):
                raw_items = [ha]
            else:
                raise ValueError(f"Qualys JSON 'HostAsset' must be a list or object in {path}.")
        else:
            raw_items = [payload]
    elif isinstance(payload, list):
        raw_items = payload
    else:
        raise ValueError(f"Qualys JSON root must be an object or array in {path}.")

    records: List[Dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("HostAsset"), dict):
            records.append(item["HostAsset"])
        else:
            records.append(item)
    return records


def _compile_qualys_asset_json(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    records = _extract_qualys_json_records(payload, path)
    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for rec in records:
        host_id = _clean_str(rec.get("id"))
        hostnames_raw: List[Optional[str]] = [
            _clean_str(rec.get("fqdn")),
            _clean_str(rec.get("dnsHostName")),
            _clean_str(rec.get("name")),
            _clean_str(rec.get("netbiosName")),
        ]
        ips_raw: List[Optional[str]] = [_clean_str(rec.get("address"))]
        macs_raw: List[Optional[str]] = []

        # networkInterface: {"list": [{"HostAssetInterface": {...}}]} or dict/list variants
        ni_container = rec.get("networkInterface")
        ni_items: List[Any] = []
        if isinstance(ni_container, dict):
            ni_list = ni_container.get("list")
            if isinstance(ni_list, list):
                ni_items = ni_list
            elif isinstance(ni_list, dict):
                ni_items = [ni_list]
            elif "HostAssetInterface" in ni_container:
                hai = ni_container["HostAssetInterface"]
                ni_items = hai if isinstance(hai, list) else [hai]
        elif isinstance(ni_container, list):
            ni_items = ni_container
        for ni_entry in ni_items:
            if not isinstance(ni_entry, dict):
                continue
            hai_val = ni_entry.get("HostAssetInterface")
            sub_ifaces = hai_val if isinstance(hai_val, list) else ([hai_val] if isinstance(hai_val, dict) else [ni_entry])
            for iface in sub_ifaces:
                if not isinstance(iface, dict):
                    continue
                ips_raw.append(_clean_str(iface.get("address")))
                ips_raw.append(_clean_str(iface.get("ipv6Address")))
                hostnames_raw.append(_clean_str(iface.get("hostname")))
                macs_raw.append(_clean_str(iface.get("macAddress")))

        # tags: {"list": [{"TagSimple": {"name": ...}}]} or dict/list variants
        tags_container = rec.get("tags")
        tag_entries: List[Any] = []
        if isinstance(tags_container, dict):
            t_list = tags_container.get("list")
            if isinstance(t_list, list):
                tag_entries = t_list
            elif isinstance(t_list, dict):
                tag_entries = [t_list]
            elif "TagSimple" in tags_container:
                ts = tags_container["TagSimple"]
                tag_entries = ts if isinstance(ts, list) else [ts]
        elif isinstance(tags_container, list):
            tag_entries = tags_container
        tag_names: List[Optional[str]] = []
        for t_entry in tag_entries:
            if isinstance(t_entry, dict):
                ts_val = t_entry.get("TagSimple")
                sub_tags = ts_val if isinstance(ts_val, list) else ([ts_val] if isinstance(ts_val, dict) else [t_entry])
                for inner in sub_tags:
                    if isinstance(inner, dict):
                        tag_names.append(_clean_str(inner.get("name")))
            elif t_entry is not None:
                tag_names.append(_clean_str(t_entry))

        os_val = _clean_str(rec.get("os"))
        cloud_provider = _clean_str(rec.get("cloudProvider"))
        ec2_instance_id = _clean_str(rec.get("ec2InstanceId"))
        azure_vm_id = _clean_str(rec.get("azureVmId"))
        gcp_id = _clean_str(rec.get("gcpInstanceId"))
        cloud_resource_ids: List[Optional[str]] = [_clean_str(rec.get("cloudResourceId"))]

        is_inactive = _is_inactive_status(rec.get("state")) or _is_inactive_status(rec.get("status"))

        # sourceInfo: {"list": [{"Ec2AssetSourceSimple": {...}}, ...]}
        src_info = rec.get("sourceInfo")
        src_entries: List[Any] = []
        if isinstance(src_info, dict) and isinstance(src_info.get("list"), list):
            src_entries = src_info["list"]
        elif isinstance(src_info, list):
            src_entries = src_info
        for s_entry in src_entries:
            if not isinstance(s_entry, dict):
                continue
            ec2_obj = s_entry.get("Ec2AssetSourceSimple")
            if isinstance(ec2_obj, dict):
                if _is_inactive_status(ec2_obj.get("instanceState")):
                    is_inactive = True
                ec2_instance_id = ec2_instance_id or _clean_str(ec2_obj.get("instanceId"))
                cloud_provider = cloud_provider or "AWS"
                ips_raw.append(_clean_str(ec2_obj.get("privateIpAddress")))
                ips_raw.append(_clean_str(ec2_obj.get("publicIpAddress")))
                hostnames_raw.append(_clean_str(ec2_obj.get("publicDnsName")))
                hostnames_raw.append(_clean_str(ec2_obj.get("privateDnsName")))
            az_obj = s_entry.get("AzureAssetSourceSimple")
            if isinstance(az_obj, dict):
                if _is_inactive_status(az_obj.get("state")):
                    is_inactive = True
                azure_vm_id = azure_vm_id or _clean_str(az_obj.get("vmId"))
                cloud_resource_ids.append(_clean_str(az_obj.get("resourceId")))
                cloud_provider = cloud_provider or "AZURE"
                ips_raw.append(_clean_str(az_obj.get("privateIpAddress")))
                ips_raw.append(_clean_str(az_obj.get("publicIpAddress")))
            gcp_obj = s_entry.get("GcpAssetSourceSimple")
            if isinstance(gcp_obj, dict):
                if _is_inactive_status(gcp_obj.get("state")):
                    is_inactive = True
                gcp_id = gcp_id or _clean_str(gcp_obj.get("instanceId"))
                cloud_resource_ids.append(_clean_str(gcp_obj.get("resourceId")))
                cloud_provider = cloud_provider or "GCP"
                ips_raw.append(_clean_str(gcp_obj.get("privateIpAddress")))
                ips_raw.append(_clean_str(gcp_obj.get("publicIpAddress")))

        if not include_inactive and is_inactive:
            skipped_inactive += 1
            continue

        rule = _build_qualys_host_rule(
            source_format="qualys-asset-json",
            host_id=host_id,
            hostnames_raw=hostnames_raw,
            ips_raw=ips_raw,
            macs_raw=macs_raw,
            os_val=os_val,
            cloud_provider=cloud_provider,
            ec2_instance_id=ec2_instance_id,
            azure_vm_id=azure_vm_id,
            gcp_id=gcp_id,
            cloud_resource_ids=cloud_resource_ids,
            tag_names=tag_names,
            default_private_exposure=default_private_exposure,
            used_ids_lower=used_ids_lower,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


def _compile_crowdstrike_hosts_json(
    payload: Any,
    *,
    include_inactive: bool,
    default_private_exposure: Optional[bool],
    used_ids_lower: Set[str],
    path: Path,
) -> Tuple[List[Dict[str, Any]], int]:
    if isinstance(payload, dict):
        if "resources" in payload:
            if not isinstance(payload["resources"], list):
                raise ValueError(f"CrowdStrike JSON 'resources' must be a list in {path}.")
            records = payload["resources"]
        else:
            records = [payload]
    elif isinstance(payload, list):
        records = payload
    else:
        raise ValueError(f"CrowdStrike JSON root must be an object or array in {path}.")

    rules: List[Dict[str, Any]] = []
    skipped_inactive = 0

    for rec in records:
        if not isinstance(rec, dict):
            continue
        if not include_inactive and _is_inactive_status(rec.get("status")):
            skipped_inactive += 1
            continue

        cidrs: List[str] = []
        hostnames: List[str] = []
        aliases: List[str] = []
        tags: Dict[str, Any] = {}
        raw_tag_tokens: List[str] = []
        env_list: List[str] = []
        explicit_facing: Optional[bool] = None
        criticality: Optional[str] = None
        owner: Optional[str] = None

        device_id = _clean_str(rec.get("device_id") or rec.get("aid"))
        if device_id:
            tags["crowdstrike_device_id"] = device_id
            aliases.append(device_id)

        raw_host = _clean_str(rec.get("hostname"))
        machine_domain = _clean_str(rec.get("machine_domain"))
        if machine_domain:
            tags["crowdstrike_machine_domain"] = machine_domain
        if raw_host:
            ip_c = _extract_host_ip_cidr(raw_host)
            if ip_c:
                cidrs.append(ip_c)
            else:
                nh = _normalize_hostname_candidate(raw_host, allow_glob=False)
                if nh:
                    hostnames.append(nh)
                    if machine_domain and "." not in nh:
                        dom_clean = machine_domain.strip().lstrip(".").rstrip(".")
                        if dom_clean:
                            fqdn_c = _normalize_hostname_candidate(f"{nh}.{dom_clean}", allow_glob=False)
                            if fqdn_c:
                                hostnames.append(fqdn_c)

        local_ip_c = _extract_host_ip_cidr(rec.get("local_ip"))
        if local_ip_c:
            cidrs.append(local_ip_c)

        ext_ip_raw = _clean_str(rec.get("external_ip"))
        ext_ip_c = _extract_host_ip_cidr(ext_ip_raw)
        if ext_ip_c:
            cidrs.append(ext_ip_c)
            tags["crowdstrike_external_ip"] = ext_ip_c.split("/", 1)[0]

        conn_ip_c = _extract_host_ip_cidr(rec.get("connection_ip"))
        if conn_ip_c:
            cidrs.append(conn_ip_c)

        mac_val = _clean_str(rec.get("mac_address") or rec.get("connection_mac_address"))
        if mac_val:
            tags["mac"] = mac_val.lower()

        platform_name = _clean_str(rec.get("platform_name"))
        if platform_name:
            tags["crowdstrike_platform"] = platform_name
        os_ver = _clean_str(rec.get("os_version") or rec.get("os_product_name"))
        if os_ver:
            tags["crowdstrike_os_version"] = os_ver

        sp = _clean_str(rec.get("service_provider"))
        if sp:
            tags["crowdstrike_service_provider"] = sp
        sp_acct = _clean_str(rec.get("service_provider_account_id"))
        if sp_acct:
            tags["crowdstrike_cloud_account"] = sp_acct
        zone_group = _clean_str(rec.get("zone_group"))
        if zone_group:
            tags["crowdstrike_zone_group"] = zone_group

        instance_id = _clean_str(rec.get("instance_id"))
        if instance_id:
            aliases.append(instance_id)
            sp_low = (sp or "").lower()
            if "aws" in sp_low or instance_id.lower().startswith("i-"):
                tags["aws_instance_id"] = instance_id
            elif "azure" in sp_low:
                tags["azure_vm_id"] = instance_id
            elif "gcp" in sp_low or "google" in sp_low:
                tags["gcp_id"] = instance_id
                if zone_group:
                    tags["gcp_zone"] = zone_group

        raw_ou = rec.get("ou")
        if isinstance(raw_ou, list):
            ou_parts = [_clean_str(x) for x in raw_ou]
            ou_clean = "/".join(p for p in ou_parts if p)
            if ou_clean:
                tags["crowdstrike_ou"] = ou_clean
        else:
            ou_clean = _clean_str(raw_ou)
            if ou_clean:
                tags["crowdstrike_ou"] = ou_clean

        site_name = _clean_str(rec.get("site_name"))
        if site_name:
            tags["crowdstrike_site_name"] = site_name

        raw_tags = rec.get("tags")
        if isinstance(raw_tags, list):
            for tag_entry in raw_tags:
                criticality, owner, explicit_facing = _apply_cmdb_tag_token(
                    tag_entry,
                    tags=tags,
                    raw_tag_tokens=raw_tag_tokens,
                    env_list=env_list,
                    current_crit=criticality,
                    current_owner=owner,
                    current_facing=explicit_facing,
                    prefix_strip=("sensorgroupingtags/", "falcongroupingtags/"),
                    allow_slash_kv=True,
                )
        elif isinstance(raw_tags, str):
            for part in _split_multi_value(raw_tags):
                criticality, owner, explicit_facing = _apply_cmdb_tag_token(
                    part,
                    tags=tags,
                    raw_tag_tokens=raw_tag_tokens,
                    env_list=env_list,
                    current_crit=criticality,
                    current_owner=owner,
                    current_facing=explicit_facing,
                    prefix_strip=("sensorgroupingtags/", "falcongroupingtags/"),
                    allow_slash_kv=True,
                )

        if explicit_facing is None and "internet_facing" in rec and rec["internet_facing"] is not None:
            explicit_facing = _parse_bool_strict(rec.get("internet_facing"))

        preferred = device_id or (hostnames[0] if hostnames else None) or (
            cidrs[0].split("/", 1)[0] if cidrs else None
        )
        raw_id = f"cmdb-cs-{preferred}" if preferred else None
        rule = _build_compiled_rule(
            raw_id=raw_id,
            id_prefix="cmdb-cs",
            source_format="crowdstrike-hosts-json",
            used_ids_lower=used_ids_lower,
            aliases=aliases,
            cidrs=cidrs,
            hostnames=hostnames,
            explicit_internet_facing=explicit_facing,
            criticality=criticality,
            owner=owner,
            env=env_list,
            tags=tags,
            raw_tag_tokens=raw_tag_tokens,
            default_private_exposure=default_private_exposure,
        )
        if rule is not None:
            rules.append(rule)

    return rules, skipped_inactive


# ---------------------------------------------------------------------------
# Public API 1: compile_inventory_sources
# ---------------------------------------------------------------------------


def compile_inventory_sources(
    input_paths: Sequence[Union[Path, str]],
    *,
    source: str = "auto",
    column_map: Optional[Dict[str, str]] = None,
    include_inactive: bool = False,
    default_private_exposure: Optional[bool] = None,
    pfh: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Compile one or more inventory exports (NetBox, AWS EC2, GCP Compute, Azure VM,
    generic CSV, Nmap XML, ServiceNow CMDB JSON, Qualys CSAM XML/JSON, or
    CrowdStrike Falcon Hosts JSON) into schema-validated VulnParse-Pin v2 asset rules.
    """
    source_norm = (_clean_str(source) or "auto").lower()
    if source_norm not in SUPPORTED_INVENTORY_SOURCES:
        raise ValueError(
            f"Unsupported inventory source '{source}'. "
            f"Supported sources: {', '.join(SUPPORTED_INVENTORY_SOURCES)}"
        )
    if default_private_exposure is not None and not isinstance(default_private_exposure, bool):
        raise ValueError("default_private_exposure must be True, False, or None.")
    if isinstance(input_paths, (str, Path)):
        raise ValueError("input_paths must be a sequence of paths, not a single string or Path.")
    if not input_paths:
        raise ValueError("At least one inventory input path is required.")

    all_rules: List[Dict[str, Any]] = []
    used_ids_lower: Set[str] = set()
    by_source: Dict[str, int] = {}
    total_skipped_inactive = 0
    sources_processed = 0

    for raw_path in input_paths:
        path = _reject_nul_path(raw_path, label="Inventory source")
        raw_bytes = _read_bytes_safe(path, label="Inventory source", pfh=pfh)

        pre_parsed_json: Optional[Any] = None
        if source_norm == "auto":
            detected, pre_parsed_json = _sniff_inventory_source(path, raw_bytes)
        else:
            detected = source_norm

        if detected == "netbox-json":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_netbox_json(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "aws-ec2":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_aws_ec2(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "gcp-compute":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_gcp_compute(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "azure-vm":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_azure_vm(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected in ("netbox-csv", "csv"):
            file_rules, skipped = _compile_csv(
                raw_bytes,
                source_format=detected,
                column_map=column_map,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "nmap-xml":
            file_rules, skipped = _compile_nmap_xml(
                raw_bytes,
                include_inactive=bool(include_inactive),
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "servicenow-json":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_servicenow_json(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "qualys-asset-xml":
            file_rules, skipped = _compile_qualys_asset_xml(
                raw_bytes,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "qualys-asset-json":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_qualys_asset_json(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        elif detected == "crowdstrike-hosts-json":
            payload = pre_parsed_json if pre_parsed_json is not None else _parse_json_strict(raw_bytes, path)
            file_rules, skipped = _compile_crowdstrike_hosts_json(
                payload,
                include_inactive=bool(include_inactive),
                default_private_exposure=default_private_exposure,
                used_ids_lower=used_ids_lower,
                path=path,
            )
        else:  # pragma: no cover - guarded by SUPPORTED_INVENTORY_SOURCES check
            raise ValueError(f"Unsupported inventory source '{detected}'.")

        sources_processed += 1
        total_skipped_inactive += skipped
        all_rules.extend(file_rules)
        by_source[detected] = by_source.get(detected, 0) + len(file_rules)

    doc_to_validate = {"version": "v2", "rules": all_rules}
    _validate_against_schema(doc_to_validate, "assets.schema.json", "Compiled assets config")

    return {
        "version": "v2",
        "rules": all_rules,
        "stats": {
            "sources_processed": sources_processed,
            "rules_compiled": len(all_rules),
            "skipped_inactive": total_skipped_inactive,
            "by_source": by_source,
        },
    }


# ---------------------------------------------------------------------------
# Public API 2: merge_compiled_rules
# ---------------------------------------------------------------------------


def _is_hand_authored_rule(rule: Dict[str, Any]) -> bool:
    tags = rule.get("tags")
    if not isinstance(tags, dict):
        return True
    src = tags.get("vpp_source")
    return not (isinstance(src, str) and bool(src.strip()))


def _rule_exact_keys(rule: Dict[str, Any]) -> Dict[str, Set[str]]:
    keys: Dict[str, Set[str]] = {
        "id": set(),
        "asset_id": set(),
        "alias": set(),
        "cidr": set(),
        "host": set(),
        "host_ip": set(),
        "uri": set(),
        "image": set(),
        "repo": set(),
    }
    rid = _clean_str(rule.get("id"))
    if rid:
        keys["id"].add(rid.lower())
    aid = _clean_str(rule.get("asset_id"))
    if aid:
        keys["asset_id"].add(aid.lower())

    for alias in rule.get("aliases") or ():
        ca = _clean_str(alias)
        if not ca:
            continue
        keys["alias"].add(ca.lower())
        nip = normalize_ip_value(ca)
        if nip:
            addr = ipaddress.ip_address(nip)
            prefix = 32 if addr.version == 4 else 128
            keys["host_ip"].add(f"{nip}/{prefix}")
        elif not _is_glob_pattern(ca) and "://" not in ca:
            nh = normalize_hostname_value(ca)
            if nh:
                keys["host"].add(nh)

    for cidr in rule.get("cidrs") or ():
        nc = _normalize_cidr_entry(cidr)
        if not nc:
            continue
        keys["cidr"].add(nc)
        try:
            net = ipaddress.ip_network(nc, strict=False)
            if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
                keys["host_ip"].add(nc)
        except ValueError:
            pass

    for host in rule.get("hostnames") or ():
        ch = _clean_str(host)
        if not ch or _is_glob_pattern(ch):
            continue
        nip = normalize_ip_value(ch)
        if nip:
            addr = ipaddress.ip_address(nip)
            prefix = 32 if addr.version == 4 else 128
            host_cidr = f"{nip}/{prefix}"
            keys["cidr"].add(host_cidr)
            keys["host_ip"].add(host_cidr)
        else:
            nh = normalize_hostname_value(ch)
            if nh:
                keys["host"].add(nh)

    for uri in rule.get("uris") or ():
        cu = _clean_str(uri)
        if not cu or _is_glob_pattern(cu):
            continue
        try:
            nu = normalize_target_uri(cu)
        except ValueError:
            nu = None
        if nu and not _is_glob_pattern(nu):
            keys["uri"].add(nu)

    for img in rule.get("images") or ():
        ci = _clean_str(img)
        if not ci or _is_glob_pattern(ci):
            continue
        try:
            ni = normalize_image_or_repo(ci)
        except ValueError:
            ni = None
        if ni and not _is_glob_pattern(ni):
            keys["image"].add(ni)

    # Index non-glob repos ONLY when the rule has no narrower host/host_ip/cidr/uri/image selectors
    # so distinct microservices sharing a monorepo never collide during merge.
    has_narrower_selectors = bool(
        keys["host"]
        or keys["host_ip"]
        or keys["cidr"]
        or keys["uri"]
        or keys["image"]
        or any(_clean_str(x) for x in (rule.get("hostnames") or ()))
        or any(_clean_str(x) for x in (rule.get("cidrs") or ()))
        or any(_clean_str(x) for x in (rule.get("uris") or ()))
        or any(_clean_str(x) for x in (rule.get("images") or ()))
    )
    if not has_narrower_selectors:
        for repo in rule.get("repos") or ():
            cr = _clean_str(repo)
            if not cr or _is_glob_pattern(cr):
                continue
            try:
                nr = normalize_image_or_repo(cr)
            except ValueError:
                nr = None
            if nr and not _is_glob_pattern(nr):
                keys["repo"].add(nr)

    return keys


def _strip_helper_doc_keys(doc: Dict[str, Any]) -> Dict[str, Any]:
    cleaned: Dict[str, Any] = {}
    for k in ("version", "defaults", "rules", "decisions"):
        if k in doc and doc[k] is not None:
            cleaned[k] = copy.deepcopy(doc[k])
    if "version" not in cleaned:
        cleaned["version"] = "v2"
    if "rules" not in cleaned:
        cleaned["rules"] = []
    return cleaned


def _merge_selector_list(existing_vals: Sequence[Any], incoming_vals: Sequence[Any], *, union: bool) -> List[str]:
    inc = _dedup_preserve(_clean_str(v) for v in incoming_vals)
    ex = _dedup_preserve(_clean_str(v) for v in existing_vals)
    if union:
        return _dedup_preserve([*ex, *inc])
    return inc if inc else ex


def merge_compiled_rules(
    existing_doc: Dict[str, Any],
    compiled_rules: Sequence[Dict[str, Any]],
    *,
    overwrite_pinned: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """
    Idempotently merge compiled rules into an existing assets.yaml document while
    preserving defaults, inline decisions, hand-authored rules, and human-pinned
    fields when `overwrite_pinned=False`.
    """
    if existing_doc is None:
        base_doc: Dict[str, Any] = {"version": "v2", "rules": []}
    elif isinstance(existing_doc, dict):
        base_doc = _strip_helper_doc_keys(existing_doc)
    else:
        raise ValueError("existing_doc must be a mapping/dict.")

    if existing_doc:
        _validate_against_schema(base_doc, "assets.schema.json", "Existing assets config")
        for dec in base_doc.get("decisions") or ():
            if isinstance(dec, dict):
                _validate_decision_entry(dec)

    merged_doc: Dict[str, Any] = {"version": "v2"}
    if "defaults" in base_doc:
        merged_doc["defaults"] = copy.deepcopy(base_doc["defaults"])

    existing_rules: List[Dict[str, Any]] = [copy.deepcopy(r) for r in (base_doc.get("rules") or ())]
    hand_authored_indices: Set[int] = {
        idx for idx, r in enumerate(existing_rules) if _is_hand_authored_rule(r)
    }
    preserved_hand_authored = len(hand_authored_indices)

    # Index existing rules by exact match keys
    id_index: Dict[str, int] = {}
    asset_id_index: Dict[str, int] = {}
    alias_index: Dict[str, int] = {}
    cidr_index: Dict[str, int] = {}
    host_index: Dict[str, int] = {}
    host_ip_index: Dict[str, int] = {}
    uri_index: Dict[str, int] = {}
    image_index: Dict[str, int] = {}
    repo_index: Dict[str, int] = {}
    all_indexes: Dict[str, Dict[str, int]] = {
        "id": id_index,
        "asset_id": asset_id_index,
        "alias": alias_index,
        "cidr": cidr_index,
        "host": host_index,
        "host_ip": host_ip_index,
        "uri": uri_index,
        "image": image_index,
        "repo": repo_index,
    }
    rule_keys_cache: Dict[int, Dict[str, Set[str]]] = {}

    def _index_rule(idx: int, rule: Dict[str, Any]) -> None:
        rk = _rule_exact_keys(rule)
        rule_keys_cache[idx] = rk
        for bucket, idx_map in all_indexes.items():
            for k in rk[bucket]:
                idx_map.setdefault(k, idx)

    def _reindex_updated_rule(idx: int, old_rule: Dict[str, Any], new_rule: Dict[str, Any]) -> None:
        old_rk = rule_keys_cache.get(idx) or _rule_exact_keys(old_rule)
        new_rk = _rule_exact_keys(new_rule)
        rule_keys_cache[idx] = new_rk

        for bucket, idx_map in all_indexes.items():
            removed_keys = old_rk[bucket] - new_rk[bucket]
            for stale_k in removed_keys:
                if idx_map.get(stale_k) == idx:
                    del idx_map[stale_k]
                    for other_idx, other_rk in rule_keys_cache.items():
                        if other_idx != idx and stale_k in other_rk[bucket]:
                            idx_map[stale_k] = other_idx
                            break
            for k in new_rk[bucket]:
                idx_map.setdefault(k, idx)

    for idx, r in enumerate(existing_rules):
        _index_rule(idx, r)

    added = 0
    updated = 0
    preserved_pinned_fields = 0

    for raw_inc in compiled_rules:
        if not isinstance(raw_inc, dict):
            raise ValueError("Each compiled rule must be a dict.")
        inc = copy.deepcopy(raw_inc)
        inc_keys = _rule_exact_keys(inc)

        match_idx: Optional[int] = None
        for k in inc_keys["id"]:
            if k in id_index:
                match_idx = id_index[k]
                break
        if match_idx is None:
            for k in inc_keys["asset_id"]:
                if k in asset_id_index:
                    match_idx = asset_id_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["alias"]:
                if k in alias_index:
                    match_idx = alias_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["cidr"]:
                if k in cidr_index:
                    match_idx = cidr_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["host_ip"]:
                if k in host_ip_index:
                    match_idx = host_ip_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["host"]:
                if k in host_index:
                    match_idx = host_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["uri"]:
                if k in uri_index:
                    match_idx = uri_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["image"]:
                if k in image_index:
                    match_idx = image_index[k]
                    break
        if match_idx is None:
            for k in inc_keys["repo"]:
                if k in repo_index:
                    match_idx = repo_index[k]
                    break

        if match_idx is None:
            # Ensure new rule ID does not collide case-insensitively
            used_ids = set(id_index.keys())
            new_id = _deduplicate_rule_id(
                _sanitize_rule_id(inc.get("id"), prefix="asset"),
                used_ids,
                json.dumps(inc, sort_keys=True, default=str),
            )
            inc["id"] = new_id
            new_idx = len(existing_rules)
            existing_rules.append(inc)
            _index_rule(new_idx, inc)
            added += 1
            continue

        # Merge into existing rule
        target = existing_rules[match_idx]
        was_hand_authored = match_idx in hand_authored_indices
        updated += 1

        merged_rule: Dict[str, Any] = {"id": target["id"]}
        if target.get("asset_id"):
            merged_rule["asset_id"] = target["asset_id"]
        elif inc.get("asset_id"):
            merged_rule["asset_id"] = inc["asset_id"]

        # Refresh selectors cleanly (union for hand-authored rules so operator aliases/URIs survive)
        for sel_field in ("aliases", "cidrs", "hostnames", "uris", "images", "repos"):
            ex_list = target.get(sel_field) or []
            inc_list = inc.get(sel_field) or []
            use_union = was_hand_authored or (sel_field == "aliases" and not overwrite_pinned)
            combined = _merge_selector_list(ex_list, inc_list, union=use_union)
            if combined:
                merged_rule[sel_field] = combined

        # Pinned scalar/list fields: internet_facing, criticality, owner, env
        if not overwrite_pinned and target.get("internet_facing") is not None:
            merged_rule["internet_facing"] = target["internet_facing"]
            preserved_pinned_fields += 1
        elif "internet_facing" in inc:
            merged_rule["internet_facing"] = inc["internet_facing"]
        elif "internet_facing" in target:
            merged_rule["internet_facing"] = target["internet_facing"]

        if not overwrite_pinned and target.get("criticality") is not None:
            merged_rule["criticality"] = target["criticality"]
            preserved_pinned_fields += 1
        elif inc.get("criticality") is not None:
            merged_rule["criticality"] = inc["criticality"]
        elif target.get("criticality") is not None:
            merged_rule["criticality"] = target["criticality"]

        if not overwrite_pinned and _clean_str(target.get("owner")):
            merged_rule["owner"] = target["owner"]
            preserved_pinned_fields += 1
        elif _clean_str(inc.get("owner")):
            merged_rule["owner"] = inc["owner"]
        elif _clean_str(target.get("owner")):
            merged_rule["owner"] = target["owner"]

        ex_env = target.get("env")
        has_ex_env = (isinstance(ex_env, str) and bool(ex_env.strip())) or (
            isinstance(ex_env, list) and any(str(x).strip() for x in ex_env)
        )
        inc_env = inc.get("env")
        has_inc_env = (isinstance(inc_env, str) and bool(inc_env.strip())) or (
            isinstance(inc_env, list) and any(str(x).strip() for x in inc_env)
        )
        if not overwrite_pinned and has_ex_env:
            merged_rule["env"] = copy.deepcopy(ex_env)
            preserved_pinned_fields += 1
        elif has_inc_env:
            merged_rule["env"] = copy.deepcopy(inc_env)
        elif has_ex_env:
            merged_rule["env"] = copy.deepcopy(ex_env)

        # Merge tags: preserve custom non-vpp_* tags when overwrite_pinned=False
        ex_tags = dict(target.get("tags") or {}) if isinstance(target.get("tags"), dict) else {}
        inc_tags = dict(inc.get("tags") or {}) if isinstance(inc.get("tags"), dict) else {}
        if overwrite_pinned:
            final_tags = dict(ex_tags)
            final_tags.update(inc_tags)
        else:
            final_tags = dict(inc_tags)
            if was_hand_authored:
                # Keep hand-authored rules free of vpp_source so repeated merges stay idempotent
                final_tags.pop("vpp_source", None)
            for tk, tv in ex_tags.items():
                if not str(tk).startswith("vpp_"):
                    final_tags[tk] = tv
                    preserved_pinned_fields += 1
        if final_tags:
            merged_rule["tags"] = {str(k): str(v) for k, v in final_tags.items()}

        existing_rules[match_idx] = merged_rule
        _reindex_updated_rule(match_idx, target, merged_rule)

    merged_doc["rules"] = existing_rules
    if "decisions" in base_doc:
        merged_doc["decisions"] = copy.deepcopy(base_doc["decisions"])

    _validate_against_schema(merged_doc, "assets.schema.json", "Merged assets config")
    for dec in merged_doc.get("decisions") or ():
        if isinstance(dec, dict):
            _validate_decision_entry(dec)

    stats = {
        "added": added,
        "updated": updated,
        "preserved_hand_authored": preserved_hand_authored,
        "preserved_pinned_fields": preserved_pinned_fields,
    }
    return merged_doc, stats


# ---------------------------------------------------------------------------
# Public API 3: write_assets_yaml
# ---------------------------------------------------------------------------


def write_assets_yaml(
    path: Union[Path, str],
    assets_doc: Dict[str, Any],
    *,
    pfh: Optional[Any] = None,
) -> Path:
    """
    Strip non-schema helper keys, validate against assets.schema.json and
    AssetContextMatcher, and write atomically via ruamel.yaml.
    """
    if not isinstance(assets_doc, dict):
        raise ValueError("assets_doc must be a mapping/dict.")

    p = _reject_nul_path(path, label="Assets Config")
    _check_no_symlinks_or_loops(p, label="Assets Config")

    clean_doc = _to_json_compatible(_strip_helper_doc_keys(assets_doc))
    _validate_against_schema(clean_doc, "assets.schema.json", "Assets config")
    # Also verify full runtime invariants (valid CIDRs, valid inline decision timestamps)
    AssetContextMatcher(clean_doc)

    rt_yaml = YAML(typ="rt")
    rt_yaml.default_flow_style = False
    rt_yaml.indent(mapping=2, sequence=4, offset=2)

    buf = io.StringIO()
    rt_yaml.dump(clean_doc, buf)
    rendered = buf.getvalue()

    return atomic_write_yaml_bytes(
        p,
        rendered.encode("utf-8"),
        label="Assets Config",
        pfh=pfh,
    )


# ---------------------------------------------------------------------------
# Public API 4 & 5: audit_assets_against_db & render_assets_audit_markdown
# ---------------------------------------------------------------------------


def _assert_run_exists(conn: Any, run_id: str) -> str:
    rid = str(run_id)
    if not rid.strip():
        raise ValueError("run_id must not be empty.")
    row = conn.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [rid]).fetchone()
    if row is None:
        f_row = conn.execute("SELECT 1 FROM findings WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if f_row is None:
            raise ValueError(f"Run '{rid}' does not exist in workspace.")
    return rid


def audit_assets_against_db(
    db: Any,
    run_id: str,
    asset_matcher: Optional[AssetContextMatcher] = None,
) -> Dict[str, Any]:
    """
    Audit asset inventory coverage, shadow assets, unknown exposures, and stale
    rules against a `.vpp.db` run (strictly read-only).
    """
    conn = _get_conn(db)
    rid = _assert_run_exists(conn, run_id)

    cursor = conn.execute(
        _KEV_CTES_SQL
        + """
        SELECT
            a.asset_id,
            a.canonical_key,
            a.hostname,
            a.ip_address,
            a.target_uri,
            a.image_or_repo,
            a.os,
            a.internet_facing,
            a.declared_criticality,
            a.derived_criticality,
            a.owner,
            a.env_tags_json,
            a.inventory_status,
            a.matched_rule_id,
            a.open_ports_json,
            COUNT(f.finding_id) AS finding_count,
            MAX(s.operational_score) AS max_operational_score,
            SUM(
                CASE
                    WHEN (
                        (e_kev.cve_u IS NOT NULL)
                        OR (fc_kev.finding_id IS NOT NULL)
                        OR (s_kev.finding_id IS NOT NULL)
                    ) THEN 1
                    ELSE 0
                END
            ) AS kev_count
        FROM assets a
        LEFT JOIN findings f ON f.run_id = a.run_id AND f.asset_id = a.asset_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN e_kev ON e_kev.cve_u = UPPER(f.primary_cve)
        LEFT JOIN fc_kev ON fc_kev.finding_id = f.finding_id
        LEFT JOIN s_kev ON s_kev.finding_id = f.finding_id
        WHERE a.run_id = ?
        GROUP BY
            a.asset_id,
            a.canonical_key,
            a.hostname,
            a.ip_address,
            a.target_uri,
            a.image_or_repo,
            a.os,
            a.internet_facing,
            a.declared_criticality,
            a.derived_criticality,
            a.owner,
            a.env_tags_json,
            a.inventory_status,
            a.matched_rule_id,
            a.open_ports_json
        ORDER BY kev_count DESC, finding_count DESC, a.asset_id ASC
        """,
        [rid, rid, rid, rid],
    )
    cols = [d[0] for d in cursor.description]
    raw_rows = cursor.fetchall()

    # Load aliases per asset (preserving alias_type) for accurate live re-evaluation
    aliases_by_asset: Dict[str, List[Tuple[str, str]]] = {}
    for aid, atype, aval in conn.execute(
        "SELECT asset_id, alias_type, alias_value FROM asset_aliases WHERE run_id = ? ORDER BY alias_type ASC, alias_value ASC",
        [rid],
    ).fetchall():
        if aid and aval:
            clean_aval = str(aval).strip()
            if clean_aval:
                aliases_by_asset.setdefault(str(aid), []).append(
                    (str(atype or "").strip().lower(), clean_aval)
                )

    rule_hit_counts: Dict[str, int] = {}
    assets: List[Dict[str, Any]] = []
    shadow_assets: List[Dict[str, Any]] = []
    unknown_exposure_assets: List[Dict[str, Any]] = []

    for raw in raw_rows:
        item = dict(zip(cols, raw))
        item["env_tags"] = _json_loads_safe(item.pop("env_tags_json", None), {})
        item["open_ports"] = _json_loads_safe(item.pop("open_ports_json", None), [])
        item["finding_count"] = int(item.get("finding_count") or 0)
        item["kev_count"] = int(item.get("kev_count") or 0)

        if asset_matcher is not None:
            asset_alias_rows = aliases_by_asset.get(str(item["asset_id"]), ())
            cloud_arn: Optional[str] = None
            cloud_resource_id: Optional[str] = None
            cloud_aliases: List[str] = []

            canon_key = _clean_str(item.get("canonical_key"))
            if canon_key and canon_key.startswith("cloud="):
                ck_ident = extract_cloud_resource_identity(canon_key[6:].strip())
                if ck_ident is not None:
                    cloud_arn = ck_ident.canonical_id
                    if ck_ident.resource_id:
                        cloud_resource_id = ck_ident.resource_id
                    cloud_aliases.append(ck_ident.canonical_id)

            for atype, aval in asset_alias_rows:
                if atype == "cloud_account":
                    continue
                if atype == "cloud_arn":
                    if cloud_arn is None:
                        cloud_arn = aval
                    if aval not in cloud_aliases:
                        cloud_aliases.append(aval)
                elif atype == "cloud_resource_id":
                    if cloud_resource_id is None:
                        cloud_resource_id = aval
                    if aval not in cloud_aliases:
                        cloud_aliases.append(aval)
                elif atype == "cloud_alias":
                    parsed_ci = extract_cloud_resource_identity(aval)
                    if parsed_ci is not None and cloud_arn is None:
                        cloud_arn = parsed_ci.canonical_id
                    if aval not in cloud_aliases:
                        cloud_aliases.append(aval)
                elif atype == "rule_alias":
                    parsed_ci = extract_cloud_resource_identity(aval)
                    if parsed_ci is not None and cloud_arn is None:
                        cloud_arn = parsed_ci.canonical_id
                    if aval not in cloud_aliases:
                        cloud_aliases.append(aval)
                else:
                    parsed_ci = extract_cloud_resource_identity(aval)
                    if parsed_ci is not None:
                        if cloud_arn is None:
                            cloud_arn = parsed_ci.canonical_id
                        if aval not in cloud_aliases:
                            cloud_aliases.append(aval)

            if cloud_arn is not None and cloud_resource_id is None:
                parsed_arn = extract_cloud_resource_identity(cloud_arn)
                if parsed_arn is not None and parsed_arn.resource_id:
                    cloud_resource_id = parsed_arn.resource_id

            live_ctx = asset_matcher.resolve(
                ip=item.get("ip_address"),
                hostname=item.get("hostname"),
                target_uri=item.get("target_uri"),
                image_or_repo=item.get("image_or_repo"),
                asset_id=item.get("asset_id"),
                cloud_arn=cloud_arn,
                cloud_resource_id=cloud_resource_id,
                cloud_aliases=cloud_aliases,
            )
            if live_ctx.inventory_status != "matched":
                for atype, alias_val in asset_alias_rows:
                    if atype == "cloud_account":
                        continue
                    if atype == "ip":
                        probe = asset_matcher.resolve(ip=alias_val, cloud_arn=cloud_arn)
                    elif atype == "hostname":
                        probe = asset_matcher.resolve(hostname=alias_val, cloud_arn=cloud_arn)
                    elif atype == "target_uri":
                        probe = asset_matcher.resolve(target_uri=alias_val, cloud_arn=cloud_arn)
                    elif atype == "image_or_repo":
                        probe = asset_matcher.resolve(image_or_repo=alias_val, cloud_arn=cloud_arn)
                    elif atype == "cloud_arn":
                        probe = asset_matcher.resolve(cloud_arn=alias_val, cloud_aliases=[alias_val])
                    elif atype == "cloud_resource_id":
                        probe = asset_matcher.resolve(
                            cloud_arn=cloud_arn,
                            cloud_resource_id=alias_val,
                            cloud_aliases=[alias_val],
                        )
                    elif atype == "cloud_alias":
                        probe_arn = (
                            alias_val
                            if extract_cloud_resource_identity(alias_val) is not None
                            else cloud_arn
                        )
                        probe = asset_matcher.resolve(cloud_arn=probe_arn, cloud_aliases=[alias_val])
                    else:
                        probe_arn = (
                            alias_val
                            if extract_cloud_resource_identity(alias_val) is not None
                            else cloud_arn
                        )
                        probe = asset_matcher.resolve(
                            asset_id=alias_val,
                            cloud_arn=probe_arn,
                            cloud_aliases=[alias_val],
                        )
                    if probe.inventory_status == "matched":
                        live_ctx = probe
                        break

            if live_ctx.inventory_status == "matched" and live_ctx.matched_rule_id:
                item["inventory_status"] = "matched"
                item["matched_rule_id"] = live_ctx.matched_rule_id
                if live_ctx.internet_facing is not None:
                    item["internet_facing"] = live_ctx.internet_facing
                if live_ctx.declared_criticality is not None:
                    item["declared_criticality"] = live_ctx.declared_criticality
                if live_ctx.owner is not None:
                    item["owner"] = live_ctx.owner
                rule_hit_counts[live_ctx.matched_rule_id] = rule_hit_counts.get(live_ctx.matched_rule_id, 0) + 1
            else:
                db_mrid = _clean_str(item.get("matched_rule_id"))
                item["inventory_status"] = "unmatched_shadow"
                item["matched_rule_id"] = None
                if db_mrid:
                    item["selector_drift"] = True
                    item["previous_matched_rule_id"] = db_mrid
        else:
            if item.get("inventory_status") == "matched" and item.get("matched_rule_id"):
                mrid = str(item["matched_rule_id"])
                rule_hit_counts[mrid] = rule_hit_counts.get(mrid, 0) + 1

        item["label"] = _format_asset_target(item)
        assets.append(item)
        if item.get("inventory_status") != "matched":
            shadow_assets.append(item)
        if item.get("internet_facing") is None:
            unknown_exposure_assets.append(item)

    total_assets = len(assets)
    matched_assets = total_assets - len(shadow_assets)
    shadow_assets_count = len(shadow_assets)
    coverage_pct = round((matched_assets / total_assets) * 100.0, 2) if total_assets > 0 else 0.0
    unknown_exposure_count = len(unknown_exposure_assets)

    stale_rules: List[Dict[str, Any]] = []
    if asset_matcher is not None:
        for rule in asset_matcher.rules:
            if rule_hit_counts.get(rule.rule_id, 0) == 0:
                stale_rules.append(
                    {
                        "id": rule.rule_id,
                        "rule_id": rule.rule_id,
                        "owner": rule.owner,
                        "criticality": rule.criticality,
                        "internet_facing": rule.internet_facing,
                        "vpp_source": rule.tags.get("vpp_source"),
                        "cidrs": list(rule.cidrs),
                        "hostnames": list(rule.hostnames),
                        "aliases": list(rule.aliases),
                    }
                )

    return {
        "run_id": rid,
        "total_assets": total_assets,
        "matched_assets": matched_assets,
        "shadow_assets_count": shadow_assets_count,
        "coverage_pct": coverage_pct,
        "unknown_exposure_count": unknown_exposure_count,
        "total_rules": len(asset_matcher.rules) if asset_matcher is not None else 0,
        "stale_rules_count": len(stale_rules),
        "stale_rules": stale_rules,
        "stale_rule_ids": [r["rule_id"] for r in stale_rules],
        "matched_rule_counts": dict(sorted(rule_hit_counts.items())),
        "shadow_assets": shadow_assets,
        "unknown_exposure_assets": unknown_exposure_assets,
        "assets": assets,
    }


def _format_asset_target(asset: Dict[str, Any]) -> str:
    for key in ("hostname", "target_uri", "image_or_repo", "ip_address", "canonical_key"):
        val = asset.get(key)
        if val:
            return str(val)
    return str(asset.get("asset_id") or "unknown")


def _format_exposure_label(value: Any) -> str:
    if value is True:
        return "Internet-Facing"
    if value is False:
        return "Internal"
    return "Unknown"


def render_assets_audit_markdown(audit: Dict[str, Any]) -> str:
    """Render an asset inventory coverage audit dictionary as escaped Markdown."""
    run_id = md_escape(audit.get("run_id") or "unknown")
    total_assets = int(audit.get("total_assets") if audit.get("total_assets") is not None else len(audit.get("assets") or ()))
    matched_assets = int(audit.get("matched_assets") or 0)
    shadow_count = int(audit.get("shadow_assets_count") if audit.get("shadow_assets_count") is not None else len(audit.get("shadow_assets") or ()))
    coverage_pct = float(audit.get("coverage_pct") or 0.0)
    unknown_count = int(audit.get("unknown_exposure_count") if audit.get("unknown_exposure_count") is not None else len(audit.get("unknown_exposure_assets") or ()))
    stale_rules = list(audit.get("stale_rules") or ())
    shadow_assets = list(audit.get("shadow_assets") or ())
    unknown_assets = list(audit.get("unknown_exposure_assets") or ())

    lines: List[str] = [
        f"# Asset Inventory Audit — {run_id}",
        "",
        "## Coverage Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total Assets | {total_assets} |",
        f"| Matched Assets | {matched_assets} |",
        f"| Shadow (Unmatched) Assets | {shadow_count} |",
        f"| Inventory Coverage | {coverage_pct:.2f}% |",
        f"| Unknown Exposure Assets | {unknown_count} |",
        f"| Stale Rules | {len(stale_rules)} |",
        "",
        "## Shadow Assets (Unmatched)",
        "",
    ]

    if shadow_assets:
        lines.extend(
            [
                "| Asset ID | Target | IP Address | Exposure | Findings | KEVs | Open Ports |",
                "| --- | --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for asset in shadow_assets:
            ports = ", ".join(str(p) for p in (asset.get("open_ports") or [])[:16]) or "-"
            lines.append(
                "| "
                + " | ".join(
                    [
                        md_escape(asset.get("asset_id") or "-"),
                        md_escape(_format_asset_target(asset)),
                        md_escape(asset.get("ip_address") or "-"),
                        md_escape(_format_exposure_label(asset.get("internet_facing"))),
                        str(int(asset.get("finding_count") or 0)),
                        str(int(asset.get("kev_count") or 0)),
                        md_escape(ports),
                    ]
                )
                + " |"
            )
    else:
        lines.append("No unmatched shadow assets found for this run.")

    lines.extend(["", "## Unknown Exposure Assets", ""])
    if unknown_assets:
        lines.extend(
            [
                "| Asset ID | Target | IP Address | Inventory Status | Matched Rule | Findings |",
                "| --- | --- | --- | --- | --- | ---: |",
            ]
        )
        for asset in unknown_assets:
            lines.append(
                "| "
                + " | ".join(
                    [
                        md_escape(asset.get("asset_id") or "-"),
                        md_escape(_format_asset_target(asset)),
                        md_escape(asset.get("ip_address") or "-"),
                        md_escape(asset.get("inventory_status") or "-"),
                        md_escape(asset.get("matched_rule_id") or "-"),
                        str(int(asset.get("finding_count") or 0)),
                    ]
                )
                + " |"
            )
    else:
        lines.append("All assets in this run have explicit exposure posture.")

    lines.extend(["", "## Stale Rules (0 Matched Assets)", ""])
    if stale_rules:
        lines.extend(
            [
                "| Rule ID | Source | Owner | Criticality | Exposure | Selectors |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for sr in stale_rules:
            if isinstance(sr, dict):
                rid_val = sr.get("rule_id") or sr.get("id") or "-"
                src_val = sr.get("vpp_source") or "hand-authored"
                owner_val = sr.get("owner") or "-"
                crit_val = sr.get("criticality") or "-"
                exp_val = _format_exposure_label(sr.get("internet_facing"))
                sel_parts = [
                    *(sr.get("hostnames") or ()),
                    *(sr.get("cidrs") or ()),
                    *(sr.get("aliases") or ()),
                ]
                sel_str = ", ".join(str(x) for x in sel_parts[:6]) or "-"
            else:
                rid_val = str(sr)
                src_val = "-"
                owner_val = "-"
                crit_val = "-"
                exp_val = "-"
                sel_str = "-"
            lines.append(
                "| "
                + " | ".join(
                    [
                        md_escape(rid_val),
                        md_escape(src_val),
                        md_escape(owner_val),
                        md_escape(crit_val),
                        md_escape(exp_val),
                        md_escape(sel_str),
                    ]
                )
                + " |"
            )
    else:
        lines.append("No stale rules detected.")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Public API 6: bootstrap_shadow_stubs
# ---------------------------------------------------------------------------


def bootstrap_shadow_stubs(
    db: Any,
    run_id: str,
    *,
    include_matched: bool = False,
) -> Dict[str, Any]:
    """
    Generate schema-valid v2 asset rule stubs from `.vpp.db` assets
    (`inventory_status == 'unmatched_shadow'` by default, or all when
    `include_matched=True`).
    """
    conn = _get_conn(db)
    rid = _assert_run_exists(conn, run_id)

    where_sql = "WHERE run_id = ?" if include_matched else "WHERE run_id = ? AND inventory_status = 'unmatched_shadow'"
    rows = conn.execute(
        f"""
        SELECT
            asset_id, canonical_key, hostname, ip_address, target_uri,
            image_or_repo, internet_facing, declared_criticality, owner,
            env_tags_json, inventory_status
        FROM assets
        {where_sql}
        ORDER BY asset_id ASC
        """,
        [rid],
    ).fetchall()

    aliases_by_asset: Dict[str, List[str]] = {}
    for aid, aval in conn.execute(
        "SELECT asset_id, alias_value FROM asset_aliases WHERE run_id = ? ORDER BY alias_type ASC, alias_value ASC",
        [rid],
    ).fetchall():
        if aid and aval:
            aliases_by_asset.setdefault(str(aid), []).append(str(aval))

    rules: List[Dict[str, Any]] = []
    used_ids_lower: Set[str] = set()

    for row in rows:
        (
            asset_id,
            canonical_key,
            hostname,
            ip_address,
            target_uri,
            image_or_repo,
            internet_facing,
            declared_criticality,
            owner,
            env_tags_json,
            _inventory_status,
        ) = row

        cidrs: List[str] = []
        hostnames: List[str] = []
        uris: List[str] = []
        images: List[str] = []
        aliases: List[str] = []

        if ip_address:
            c = _extract_host_ip_cidr(ip_address)
            if c:
                cidrs.append(c)
        if hostname:
            ip_c = _extract_host_ip_cidr(hostname)
            if ip_c:
                cidrs.append(ip_c)
            else:
                nh = _normalize_hostname_candidate(hostname, allow_glob=False)
                if nh:
                    hostnames.append(nh)
        if target_uri:
            nu = _normalize_uri_candidate(target_uri)
            if nu:
                uris.append(nu)
        if image_or_repo:
            ni = _normalize_image_candidate(image_or_repo)
            if ni:
                images.append(ni)

        for al in aliases_by_asset.get(str(asset_id), ()):
            ca = _clean_str(al)
            if ca and ca not in aliases:
                aliases.append(ca)

        env_raw = _json_loads_safe(env_tags_json, None)
        env_list: List[str] = []
        if isinstance(env_raw, list):
            env_list = _dedup_preserve(_clean_str(x, max_len=64) for x in env_raw)
        elif isinstance(env_raw, dict):
            ev_field = env_raw.get("env") or env_raw.get("env_tags")
            if isinstance(ev_field, list):
                env_list = _dedup_preserve(_clean_str(x, max_len=64) for x in ev_field)

        clean_aid = _sanitize_rule_id(asset_id, prefix="aid") if _clean_str(asset_id) else None
        preferred = (
            (hostnames[0] if hostnames else None)
            or (cidrs[0].split("/", 1)[0] if cidrs else None)
            or clean_aid
            or _clean_str(canonical_key)
        )
        raw_id = f"shadow-{preferred}" if preferred else None
        base_id = _sanitize_rule_id(raw_id, prefix="shadow", fallback_seed=str(asset_id or canonical_key or ""))
        rule_id = _deduplicate_rule_id(base_id, used_ids_lower, str(asset_id or canonical_key or ""))

        stub: Dict[str, Any] = {"id": rule_id}
        if clean_aid:
            stub["asset_id"] = clean_aid
        clean_aliases = _dedup_preserve(aliases)
        clean_cidrs = _dedup_preserve(cidrs)
        clean_hosts = _dedup_preserve(hostnames)
        clean_uris = _dedup_preserve(uris)
        clean_images = _dedup_preserve(images)
        if clean_aliases:
            stub["aliases"] = clean_aliases
        if clean_cidrs:
            stub["cidrs"] = clean_cidrs
        if clean_hosts:
            stub["hostnames"] = clean_hosts
        if clean_uris:
            stub["uris"] = clean_uris
        if clean_images:
            stub["images"] = clean_images

        stub["internet_facing"] = internet_facing if isinstance(internet_facing, bool) else None
        clean_crit = _normalize_criticality(declared_criticality)
        if clean_crit is not None:
            stub["criticality"] = clean_crit
        clean_owner = _clean_str(owner, max_len=256)
        if clean_owner is not None:
            stub["owner"] = clean_owner
        if env_list:
            stub["env"] = env_list
        stub["tags"] = {
            "vpp_source": "bootstrap",
            "vpp_review_required": "true",
        }
        rules.append(stub)

    result = {"version": "v2", "rules": rules}
    _validate_against_schema(result, "assets.schema.json", "Bootstrapped shadow assets config")
    return result


# ---------------------------------------------------------------------------
# Public API 7: promote_shadow_asset_rule
# ---------------------------------------------------------------------------


def _sanitize_and_validate_single_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sanitize ANSI/control characters on a promoted rule while strictly rejecting
    any schema violations (unknown keys, invalid enums, invalid CIDRs, bad IDs).
    """
    if not isinstance(rule, dict):
        raise ValueError("Promoted asset rule must be a mapping/dict.")

    clean_rule: Dict[str, Any] = copy.deepcopy(_to_json_compatible(rule))

    # Strip ANSI/control characters from string fields WITHOUT dropping unknown keys
    # or coercing invalid schema types (so schema validation fails closed!)
    for str_field in ("id", "asset_id", "owner"):
        if str_field in clean_rule and isinstance(clean_rule[str_field], str):
            clean_rule[str_field] = _WS_RE.sub(" ", _strip_ansi_and_control(clean_rule[str_field])).strip()

    if "criticality" in clean_rule and isinstance(clean_rule["criticality"], str):
        clean_rule["criticality"] = _WS_RE.sub(" ", _strip_ansi_and_control(clean_rule["criticality"])).strip().lower()

    if "env" in clean_rule:
        if isinstance(clean_rule["env"], str):
            clean_rule["env"] = _WS_RE.sub(" ", _strip_ansi_and_control(clean_rule["env"])).strip()
        elif isinstance(clean_rule["env"], list):
            clean_rule["env"] = [
                _WS_RE.sub(" ", _strip_ansi_and_control(x)).strip() if isinstance(x, str) else x
                for x in clean_rule["env"]
            ]

    for list_field in ("aliases", "cidrs", "hostnames", "uris", "images", "repos"):
        if list_field in clean_rule and isinstance(clean_rule[list_field], list):
            clean_rule[list_field] = [
                _WS_RE.sub(" ", _strip_ansi_and_control(x)).strip() if isinstance(x, str) else x
                for x in clean_rule[list_field]
            ]

    if "tags" in clean_rule:
        if isinstance(clean_rule["tags"], dict):
            sanitized_tags: Dict[str, Any] = {}
            for k, v in clean_rule["tags"].items():
                sk = _WS_RE.sub(" ", _strip_ansi_and_control(k)).strip() if isinstance(k, str) else k
                sv = _WS_RE.sub(" ", _strip_ansi_and_control(v)).strip() if isinstance(v, str) else v
                if isinstance(sk, str) and not sk:
                    raise ValueError("Asset rule tag key must not be empty after sanitization.")
                if sk in sanitized_tags:
                    raise ValueError(f"Asset rule contains colliding tag key after sanitization: {sk!r}")
                sanitized_tags[sk] = sv
            clean_rule["tags"] = sanitized_tags
    else:
        clean_rule["tags"] = {}

    if isinstance(clean_rule.get("tags"), dict):
        if not str(clean_rule["tags"].get("vpp_source") or "").strip():
            clean_rule["tags"]["vpp_source"] = "gui_promoted"

    # Validate single rule against AssetRule schema
    schema = _load_schema("assets.schema.json")
    rule_schema = {
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": "#/$defs/AssetRule",
    }
    validator = Draft202012Validator(rule_schema)
    try:
        validator.validate(clean_rule)
    except JsonSchemaValidationError as exc:
        err_path = "/".join(str(p) for p in exc.path) if exc.path else "<root>"
        raise ValueError(f"Asset rule schema validation failed at {err_path}: {exc.message}") from exc

    # Validate CIDRs strictly via AssetContextMatcher
    AssetContextMatcher({"version": "v2", "rules": [clean_rule]})
    return clean_rule


def promote_shadow_asset_rule(
    assets_path: Union[Path, str],
    rule: Dict[str, Any],
    *,
    pfh: Optional[Any] = None,
    hold_lock: bool = True,
) -> Dict[str, Any]:
    """
    Safely upsert a validated asset rule into `assets.yaml`, preserving existing
    defaults, inline decisions, and unrelated rules, with symlink/loop rejection,
    fail-closed file locking, and atomic write semantics.
    """
    saved_rule = _sanitize_and_validate_single_rule(rule)

    p = _reject_nul_path(assets_path, label="Assets Config")
    _check_no_symlinks_or_loops(p, label="Assets Config")

    lock_cm = locked_yaml_file(p, label="Assets Config", pfh=pfh) if hold_lock else nullcontext(p)
    with lock_cm as target_p:
        existing_doc: Dict[str, Any] = {"version": "v2", "rules": []}
        if os.path.lexists(str(target_p)):
            raw_bytes = read_regular_yaml_bytes_safe(target_p, label="Assets Config", pfh=pfh)
            try:
                raw_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"Assets config is not valid UTF-8 ({target_p}): {exc}") from exc
            if raw_text.strip():
                loaded = _SAFE_YAML.load(raw_text)
                if loaded is not None:
                    if not isinstance(loaded, dict):
                        raise ValueError("assets.yaml root must be a mapping/object.")
                    existing_doc = _to_json_compatible(loaded)
                    _validate_against_schema(existing_doc, "assets.schema.json", "Assets config")

        if "version" not in existing_doc or existing_doc["version"] is None:
            existing_doc["version"] = "v2"
        if "rules" not in existing_doc or existing_doc["rules"] is None:
            existing_doc["rules"] = []
        if not isinstance(existing_doc["rules"], list):
            raise ValueError("assets.yaml 'rules' field must be a list.")

        rules_list: List[Dict[str, Any]] = list(existing_doc["rules"])
        target_id_lower = str(saved_rule["id"]).strip().lower()
        target_aid_lower = str(saved_rule.get("asset_id") or "").strip().lower()

        replaced = False
        for idx, existing_rule in enumerate(rules_list):
            if not isinstance(existing_rule, dict):
                continue
            ex_id = str(existing_rule.get("id") or "").strip().lower()
            ex_aid = str(existing_rule.get("asset_id") or "").strip().lower()
            if ex_id == target_id_lower or (target_aid_lower and ex_aid and ex_aid == target_aid_lower):
                rules_list[idx] = copy.deepcopy(saved_rule)
                replaced = True
                break
        if not replaced:
            rules_list.append(copy.deepcopy(saved_rule))

        existing_doc["rules"] = rules_list
        write_assets_yaml(target_p, existing_doc, pfh=pfh)

    return saved_rule


__all__ = [
    "SUPPORTED_INVENTORY_SOURCES",
    "audit_assets_against_db",
    "bootstrap_shadow_stubs",
    "compile_inventory_sources",
    "merge_compiled_rules",
    "promote_shadow_asset_rule",
    "render_assets_audit_markdown",
    "write_assets_yaml",
]
