# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Native OpenVEX v0.2.0 and CycloneDX 1.5/1.6 VEX ingestion and fail-closed triage evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, unquote

from vulnparse_pin.core.id import (
    extract_cloud_resource_identity,
    normalize_hostname_value,
    normalize_image_or_repo,
    normalize_ip_value,
    normalize_target_uri,
)
from vulnparse_pin.io.pfhandler import _is_trusted_darwin_root_symlink


VALID_VEX_STATUSES: FrozenSet[str] = frozenset(
    {
        "not_affected",
        "fixed",
        "affected",
        "under_investigation",
    }
)

VALID_VEX_JUSTIFICATIONS: FrozenSet[str] = frozenset(
    {
        "component_not_present",
        "code_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "code_not_reachable",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    }
)

MAX_VEX_FILE_BYTES: int = 32 * 1024 * 1024
MAX_VEX_JSON_DEPTH: int = 128

VEX_CONFLICT_OVERRIDE_REASON_CODE: str = "VEX_CONFLICT_OVERRIDE"
INCOMPLETE_NOT_AFFECTED_NOTE: str = (
    "not_affected statement missing required justification or impact_statement; "
    "treated as non-suppressing advisory."
)

CYCLONEDX_STATE_MAP: Dict[str, str] = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "exploitable": "affected",
    "in_triage": "under_investigation",
}

VEX_STATUS_PRECEDENCE: Dict[str, int] = {
    "affected": 4,
    "under_investigation": 3,
    "not_affected": 2,
    "fixed": 1,
}

_JSON_OUTER_TOKEN_RE = re.compile(r'["\{\}\[\]]')
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_VULN_ID_FROM_URI_RE = re.compile(
    r"(CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|[A-Z]{2,16}-\d{4}-[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_CASE_INSENSITIVE_PURL_TYPES: FrozenSet[str] = frozenset(
    {
        "apk",
        "bitbucket",
        "composer",
        "deb",
        "docker",
        "github",
        "npm",
        "nuget",
        "oci",
        "pypi",
        "rpm",
    }
)
_CDX_ASSET_COMPONENT_TYPES: FrozenSet[str] = frozenset(
    {
        "application",
        "container",
        "device",
        "firmware",
        "machine",
        "operating-system",
        "platform",
    }
)
_OPEN_VEX_ASSET_ID_KEYS: FrozenSet[str] = frozenset(
    {
        "asset",
        "hostname",
        "image",
        "repository",
        "uri",
    }
)


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is not permitted in VEX documents.")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _check_no_symlinks_or_loops(target: Path, *, label: str) -> None:
    """Fail closed if any path segment or the target path is a symlink or symlink loop."""
    if "\x00" in str(target):
        raise ValueError(f"Refusing path containing NUL byte for {label}.")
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


def _assert_json_text_depth_within_limit(text: str, *, max_depth: int, source_name: str) -> None:
    """Iteratively verify JSON container nesting depth <= max_depth before json.loads()."""
    pos = 0
    length = len(text)
    depth = 0
    while pos < length:
        match = _JSON_OUTER_TOKEN_RE.search(text, pos)
        if match is None:
            break
        ch = match.group(0)
        pos = match.end()
        if ch == '"':
            while True:
                quote_idx = text.find('"', pos)
                if quote_idx == -1:
                    return
                bs_count = 0
                scan = quote_idx - 1
                while scan >= pos and text[scan] == "\\":
                    bs_count += 1
                    scan -= 1
                pos = quote_idx + 1
                if bs_count % 2 == 0:
                    break
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                raise ValueError(
                    f"VEX JSON exceeds maximum nesting depth of {max_depth} in {source_name}."
                )
        else:
            depth -= 1


def _assert_parsed_depth_within_limit(root: Any, *, max_depth: int, source_name: str) -> None:
    """Iterative post-parse depth safeguard verifying nested dict/list depth <= max_depth."""
    if not isinstance(root, (dict, list)):
        return
    stack: List[Tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(
                f"VEX JSON exceeds maximum nesting depth of {max_depth} in {source_name}."
            )
        if isinstance(node, dict):
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _optional_clean_str(val: Any, *, field_name: str, source_name: str) -> Optional[str]:
    """Validate an optional string field (None or str), rejecting NUL bytes and stripping whitespace."""
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(
            f"Malformed VEX field '{field_name}' in {source_name}: expected string, got {type(val).__name__}."
        )
    if "\x00" in val:
        raise ValueError(f"Malformed VEX field '{field_name}' in {source_name}: NUL byte is not permitted.")
    cleaned = val.strip()
    return cleaned if cleaned else None


def _clean_vuln_id(raw: Any, *, source_name: str) -> str:
    """Normalize and validate a vulnerability identifier (CVE/GHSA/OSV) fail-closed."""
    if not isinstance(raw, str):
        raise ValueError(
            f"Malformed VEX vulnerability identifier in {source_name}: expected string, got {type(raw).__name__}."
        )
    cleaned = raw.strip()
    if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError(f"Invalid or empty VEX vulnerability identifier in {source_name}.")
    return cleaned.upper()


def _normalize_purl_components(
    purl: Optional[str],
) -> Optional[Tuple[str, str, str, str, Tuple[Tuple[str, str], ...]]]:
    """
    Parse a Package URL (PURL) into canonical
    (type, namespace, name, version, sorted_qualifiers).
    Returns None if not a structurally valid PURL.
    """
    if not isinstance(purl, str):
        return None
    raw = purl.strip()
    if not raw or not raw.lower().startswith("pkg:") or _CONTROL_CHAR_RE.search(raw):
        return None

    body = raw[4:].lstrip("/")
    body = body.split("#", 1)[0]
    qual_raw = ""
    if "?" in body:
        body, qual_raw = body.split("?", 1)

    if "/" not in body:
        return None
    pkg_type_raw, rest = body.split("/", 1)
    pkg_type = pkg_type_raw.strip().lower()
    if not pkg_type or not rest:
        return None

    version = ""
    slash_idx = rest.rfind("/")
    at_idx = rest.rfind("@")
    if at_idx > slash_idx:
        version = unquote(rest[at_idx + 1 :]).strip()
        if not version:
            return None
        rest = rest[:at_idx]

    rest_parts = [unquote(seg).strip() for seg in rest.split("/") if seg.strip()]
    if not rest_parts:
        return None

    name = rest_parts[-1]
    namespace = "/".join(rest_parts[:-1])

    if pkg_type in _CASE_INSENSITIVE_PURL_TYPES:
        namespace = namespace.lower()
        name = name.lower()
    if pkg_type == "pypi":
        name = name.replace("_", "-")

    qualifiers: List[Tuple[str, str]] = []
    if qual_raw:
        for k, v in parse_qsl(qual_raw, keep_blank_values=False):
            k_norm = k.strip().lower()
            v_norm = v.strip()
            if k_norm and v_norm:
                qualifiers.append((k_norm, v_norm))
    qualifiers.sort()

    return (pkg_type, namespace, name, version, tuple(qualifiers))


def normalize_purl_identity(purl: Optional[str]) -> Optional[Tuple[str, str, str, str]]:
    """
    Return canonical (type, namespace, name, version) for a valid PURL, or None.
    Qualifiers and subpaths are ignored so 'pkg:type/[ns/]name@version' matches reliably.
    """
    parsed = _normalize_purl_components(purl)
    if parsed is None:
        return None
    return (parsed[0], parsed[1], parsed[2], parsed[3])


def _purls_match(stmt_purl: str, finding_purl: str) -> bool:
    """
    Match a VEX statement PURL against a finding PURL fail-closed:
    - Exact normalized string equality, OR
    - Canonical (type, namespace, name, version) equality.
    Never matches mismatched versions or unversioned vs versioned PURLs.
    """
    s_raw = stmt_purl.strip()
    f_raw = finding_purl.strip()
    if not s_raw or not f_raw:
        return False

    s_id = normalize_purl_identity(s_raw)
    f_id = normalize_purl_identity(f_raw)
    if s_id is not None and f_id is not None:
        return s_id == f_id
    return s_raw.lower() == f_raw.lower()


def is_container_image_purl(purl: Any) -> bool:
    """Return True when `purl` is a container image PURL (`pkg:oci/`, `pkg://oci/`, `pkg:docker/`, `pkg://docker/`)."""
    if not isinstance(purl, str):
        return False
    raw = purl.strip()
    if not raw.lower().startswith("pkg:"):
        return False
    body = raw[4:].lstrip("/").lower()
    return body.startswith("oci/") or body.startswith("docker/")


def infer_requires_subcomponent_purl(
    source_format: Optional[str],
    product_purls: Sequence[Any],
    asset_selectors: Sequence[Any],
) -> bool:
    """Canonical inference for legacy OpenVEX rows missing `requires_subcomponent_purl`."""
    if str(source_format or "").strip().lower() != "openvex":
        return False
    clean_purls = [p.strip() for p in product_purls if isinstance(p, str) and p.strip()]
    clean_assets = [a.strip() for a in asset_selectors if isinstance(a, str) and a.strip()]
    if not clean_purls or not clean_assets:
        return False
    return any(not is_container_image_purl(p) for p in clean_purls)


def _oci_purl_to_canonical_images(stmt_purl: str) -> Tuple[str, ...]:
    """Extract canonical normalized image references from an OCI/Docker PURL."""
    parsed = _normalize_purl_components(stmt_purl)
    if parsed is None:
        return ()
    pkg_type, namespace, name, version, qualifiers = parsed
    if pkg_type not in ("oci", "docker"):
        return ()

    qual_dict = dict(qualifiers)
    repo_url = qual_dict.get("repository_url")
    tag = qual_dict.get("tag")

    candidates: List[str] = []
    base_refs: List[str] = []
    if repo_url:
        base_refs.append(repo_url)
    elif namespace:
        base_refs.append(f"{namespace}/{name}")
    else:
        base_refs.append(name)

    for base in base_refs:
        if version:
            if ":" in version:
                c = normalize_image_or_repo(f"{base}@{version}")
            else:
                c = normalize_image_or_repo(f"{base}:{version}")
        elif tag:
            c = normalize_image_or_repo(f"{base}:{tag}")
        else:
            c = normalize_image_or_repo(base)
        if c and c not in candidates:
            candidates.append(c)

    return tuple(candidates)


def _oci_purl_matches_image(stmt_purl: str, image_or_repo: str) -> bool:
    """Match an OCI/Docker PURL (e.g. pkg:oci/name@sha256:...?repository_url=...) to an image ref."""
    img_norm = normalize_image_or_repo(image_or_repo)
    if not img_norm:
        return False
    return img_norm in _oci_purl_to_canonical_images(stmt_purl)


def _normalize_scope_forms(raw: Optional[str]) -> FrozenSet[str]:
    """Produce canonical exact-comparison forms for an asset, image, URI, hostname, IP, or cloud ID."""
    if not isinstance(raw, str):
        return frozenset()
    s = raw.strip()
    if not s or _CONTROL_CHAR_RE.search(s):
        return frozenset()

    forms: Set[str] = {s.lower()}

    cloud_ident = extract_cloud_resource_identity(s)
    if cloud_ident is not None:
        forms.add(cloud_ident.canonical_id)
        if cloud_ident.relative_path:
            forms.add(cloud_ident.relative_path)
        return frozenset(forms)

    ip_norm = normalize_ip_value(s)
    if ip_norm:
        forms.add(ip_norm)

    host_norm = normalize_hostname_value(s)
    if host_norm:
        forms.add(host_norm)

    if "://" in s:
        uri_norm = normalize_target_uri(s)
        if uri_norm:
            forms.add(uri_norm)

    if not s.lower().startswith("pkg:"):
        img_norm = normalize_image_or_repo(s)
        if img_norm:
            forms.add(img_norm)

    return frozenset(forms)


def _scope_value_matches_candidates(value: Optional[str], candidates: Sequence[str]) -> bool:
    """Return True if value matches any candidate via exact canonical scope normalization."""
    if not value or not candidates:
        return False
    val_forms = _normalize_scope_forms(value)
    if not val_forms:
        return False
    for cand in candidates:
        cand_forms = _normalize_scope_forms(cand)
        if cand_forms and (val_forms & cand_forms):
            return True
    return False


def _evaluate_suppression_validity(
    *,
    status: str,
    justification: Optional[str],
    impact_statement: Optional[str],
) -> Tuple[bool, Optional[str]]:
    """
    Fail-Closed Justification Rule:
    A 'not_affected' statement is valid_for_suppression ONLY when BOTH a valid canonical
    justification (in VALID_VEX_JUSTIFICATIONS) AND a non-empty impact_statement are present.
    """
    if status != "not_affected":
        return False, None
    has_valid_justification = (
        justification is not None and justification in VALID_VEX_JUSTIFICATIONS
    )
    has_impact_statement = bool(impact_statement and impact_statement.strip())
    if has_valid_justification and has_impact_statement:
        return True, None
    return False, INCOMPLETE_NOT_AFFECTED_NOTE


def _dedup_preserve_order(items: Sequence[str]) -> Tuple[str, ...]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        s = item.strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return tuple(out)


@dataclass(frozen=True)
class VexStatement:
    """Canonical normalized VEX statement parsed from OpenVEX v0.2.0 or CycloneDX 1.5/1.6."""

    statement_id: str
    source_format: str
    document_id: str
    document_sha256: str
    source_file: str
    vuln_id: str
    status: str
    justification: Optional[str]
    impact_statement: Optional[str]
    action_statement: Optional[str]
    timestamp: Optional[str]
    product_purls: Tuple[str, ...]
    product_refs: Tuple[str, ...]
    asset_selectors: Tuple[str, ...]
    author: Optional[str]
    valid_for_suppression: bool
    validation_note: Optional[str]
    requires_subcomponent_purl: bool = False


@dataclass(frozen=True)
class VexEvaluation:
    """Deterministic fail-closed VEX evaluation result for a single vulnerability finding."""

    matched: bool
    effective_status: str
    suppress: bool
    conflict_override: bool
    override_reasons: Tuple[str, ...]
    statement_id: Optional[str]
    document_sha256: Optional[str]
    justification: Optional[str]
    impact_statement: Optional[str]
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "matched": self.matched,
            "effective_status": self.effective_status,
            "suppress": self.suppress,
            "conflict_override": self.conflict_override,
            "override_reasons": list(self.override_reasons),
            "statement_id": self.statement_id,
            "document_sha256": self.document_sha256,
            "justification": self.justification,
            "impact_statement": self.impact_statement,
            "rationale": self.rationale,
        }


def _unmatched_evaluation(rationale: str = "No matching VEX statement.") -> VexEvaluation:
    return VexEvaluation(
        matched=False,
        effective_status="none",
        suppress=False,
        conflict_override=False,
        override_reasons=(),
        statement_id=None,
        document_sha256=None,
        justification=None,
        impact_statement=None,
        rationale=rationale,
    )


def _statement_matches_scope(
    stmt: VexStatement,
    *,
    package_purl: Optional[str],
    image_or_repo: Optional[str],
    asset_key: Optional[str],
) -> bool:
    """
    Verify that a finding matches a statement's product/PURL/image/asset scope fail-closed.
    Empty product constraints on a statement always fail closed as unmatched.
    """
    if not stmt.product_purls and not stmt.product_refs and not stmt.asset_selectors:
        return False

    clean_purl = package_purl.strip() if isinstance(package_purl, str) and package_purl.strip() else None
    clean_img = image_or_repo.strip() if isinstance(image_or_repo, str) and image_or_repo.strip() else None
    clean_asset = asset_key.strip() if isinstance(asset_key, str) and asset_key.strip() else None

    if clean_purl is None and clean_img is None and clean_asset is None:
        return False

    purl_matched = False
    if clean_purl is not None and stmt.product_purls:
        purl_matched = any(_purls_match(sp, clean_purl) for sp in stmt.product_purls)

    oci_img_matched = False
    if clean_purl is None and clean_img is not None and stmt.product_purls:
        oci_img_matched = any(_oci_purl_matches_image(sp, clean_img) for sp in stmt.product_purls)

    asset_matched = False
    if stmt.asset_selectors:
        if clean_img is not None and _scope_value_matches_candidates(clean_img, stmt.asset_selectors):
            asset_matched = True
        if not asset_matched and clean_asset is not None and _scope_value_matches_candidates(clean_asset, stmt.asset_selectors):
            asset_matched = True
        if not asset_matched and clean_purl is not None:
            for oci_img in _oci_purl_to_canonical_images(clean_purl):
                if _scope_value_matches_candidates(oci_img, stmt.asset_selectors):
                    asset_matched = True
                    break

    ref_matched = False
    if stmt.product_refs:
        if clean_purl is not None and any(_purls_match(ref, clean_purl) for ref in stmt.product_refs):
            ref_matched = True
        if not ref_matched and clean_img is not None and _scope_value_matches_candidates(clean_img, stmt.product_refs):
            ref_matched = True
        if not ref_matched and clean_asset is not None and _scope_value_matches_candidates(clean_asset, stmt.product_refs):
            ref_matched = True

    # Fail-closed constraint enforcement:
    # 1. If the statement declares asset_selectors (e.g., container image/host), finding MUST match it.
    if stmt.asset_selectors and not asset_matched:
        return False

    # 2. If the statement scopes OpenVEX subcomponents under a parent product/image, fail closed
    #    unless the finding carries a matching subcomponent package_purl (never suppress parent/image
    #    findings with package_purl=None or package_purl equal to the parent OCI PURL).
    if stmt.requires_subcomponent_purl:
        return clean_purl is not None and purl_matched

    # 3. Whenever the statement declares product_purls (standalone or paired with asset_selectors),
    #    require a matching finding package_purl or matching pkg:oci container image identity;
    #    never fall back to a bare asset_matched/ref_matched hit on a PURL-less finding.
    if stmt.product_purls:
        if clean_purl is not None:
            return purl_matched
        return oci_img_matched

    return asset_matched or ref_matched


def _statement_is_valid_for_suppression(stmt: VexStatement) -> bool:
    """Defense-in-depth check that a statement satisfies fail-closed suppression criteria."""
    if not stmt.valid_for_suppression:
        return False
    valid, _ = _evaluate_suppression_validity(
        status=stmt.status,
        justification=stmt.justification,
        impact_statement=stmt.impact_statement,
    )
    return valid


def _parse_vex_timestamp_sort_key(raw: Optional[str]) -> Tuple[int, float]:
    """
    Parse an ISO-8601 timestamp into UTC epoch seconds `(1, epoch_sec)` for deterministic
    chronological precedence. Missing or unparseable timestamps return sentinel `(0, 0.0)`.
    """
    if not isinstance(raw, str):
        return (0, 0.0)
    cleaned = raw.strip()
    if not cleaned:
        return (0, 0.0)
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return (0, 0.0)
    if dt.tzinfo is None or dt.utcoffset() is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return (1, dt.timestamp())


def _statement_precedence_key(stmt: VexStatement) -> Tuple[int, int, Tuple[int, float], str, str]:
    """
    Deterministic sorting key for multi-statement precedence:
    'affected' (4) > 'under_investigation' (3) > 'not_affected' (2) > 'fixed' (1).
    Within the same status, prefer statements with valid_for_suppression=True, then latest UTC timestamp.
    """
    return (
        VEX_STATUS_PRECEDENCE.get(stmt.status, 0),
        1 if _statement_is_valid_for_suppression(stmt) else 0,
        _parse_vex_timestamp_sort_key(stmt.timestamp),
        stmt.document_sha256,
        stmt.statement_id,
    )


def _normalize_profile_token(profile: Optional[str]) -> str:
    return str(profile or "default").strip().lower().replace("_", "-")


@dataclass(frozen=True)
class VexRegistry:
    """Immutable indexed registry of validated VEX statements and loaded documents."""

    statements: Tuple[VexStatement, ...] = ()
    documents: Tuple[Dict[str, Any], ...] = ()
    aggregate_sha256: str = ""

    def __post_init__(self) -> None:
        by_vuln: Dict[str, List[VexStatement]] = {}
        for stmt in self.statements:
            key = stmt.vuln_id.strip().upper()
            by_vuln.setdefault(key, []).append(stmt)
        frozen_index = {k: tuple(v) for k, v in by_vuln.items()}
        object.__setattr__(self, "_by_vuln_id", frozen_index)

    @property
    def vuln_ids(self) -> FrozenSet[str]:
        by_vuln: Dict[str, Tuple[VexStatement, ...]] = getattr(self, "_by_vuln_id", {})
        return frozenset(by_vuln.keys())

    @property
    def is_empty(self) -> bool:
        return len(self.statements) == 0

    def __len__(self) -> int:
        return len(self.statements)

    def __bool__(self) -> bool:
        return len(self.statements) > 0

    def _evaluate_single_cve_statements(
        self,
        matched_stmts: Sequence[VexStatement],
        *,
        in_kev: bool,
        profile: str,
        would_be_bod_p1: bool,
        detection_mode: Optional[str],
        exploit_evidence: bool,
    ) -> Tuple[VexEvaluation, Optional[VexStatement]]:
        if not matched_stmts:
            return _unmatched_evaluation(), None

        winner = max(matched_stmts, key=_statement_precedence_key)

        if winner.status == "not_affected":
            if not _statement_is_valid_for_suppression(winner):
                return (
                    VexEvaluation(
                        matched=True,
                        effective_status="advisory_incomplete",
                        suppress=False,
                        conflict_override=False,
                        override_reasons=(),
                        statement_id=winner.statement_id,
                        document_sha256=winner.document_sha256,
                        justification=winner.justification,
                        impact_statement=winner.impact_statement,
                        rationale=winner.validation_note or INCOMPLETE_NOT_AFFECTED_NOTE,
                    ),
                    winner,
                )

            override_reasons: List[str] = []
            if bool(in_kev):
                override_reasons.append("cisa_kev_active")
            if _normalize_profile_token(profile) == "bod-26-04" and bool(would_be_bod_p1):
                override_reasons.append("bod_26_04_p1_statutory")
            if str(detection_mode or "").strip().lower() == "active_dast" or bool(exploit_evidence):
                override_reasons.append("active_dast_or_exploit_evidence")

            if override_reasons:
                reasons_tuple = tuple(override_reasons)
                return (
                    VexEvaluation(
                        matched=True,
                        effective_status="conflict_override",
                        suppress=False,
                        conflict_override=True,
                        override_reasons=reasons_tuple,
                        statement_id=winner.statement_id,
                        document_sha256=winner.document_sha256,
                        justification=winner.justification,
                        impact_statement=winner.impact_statement,
                        rationale=(
                            f"{VEX_CONFLICT_OVERRIDE_REASON_CODE}: VEX not_affected statement "
                            f"{winner.statement_id} overridden due to {', '.join(reasons_tuple)}; "
                            "finding remains active."
                        ),
                    ),
                    winner,
                )

            return (
                VexEvaluation(
                    matched=True,
                    effective_status="not_affected",
                    suppress=True,
                    conflict_override=False,
                    override_reasons=(),
                    statement_id=winner.statement_id,
                    document_sha256=winner.document_sha256,
                    justification=winner.justification,
                    impact_statement=winner.impact_statement,
                    rationale=(
                        f"VEX not_affected ({winner.justification}) via {winner.source_format} "
                        f"statement {winner.statement_id}: {winner.impact_statement}"
                    ),
                ),
                winner,
            )

        return (
            VexEvaluation(
                matched=True,
                effective_status=winner.status,
                suppress=False,
                conflict_override=False,
                override_reasons=(),
                statement_id=winner.statement_id,
                document_sha256=winner.document_sha256,
                justification=winner.justification,
                impact_statement=winner.impact_statement,
                rationale=(
                    f"VEX statement {winner.statement_id} ({winner.source_format}) declares "
                    f"status={winner.status}; finding remains active."
                ),
            ),
            winner,
        )

    def evaluate_finding(
        self,
        *,
        cve_ids: Sequence[str],
        package_purl: Optional[str] = None,
        image_or_repo: Optional[str] = None,
        asset_key: Optional[str] = None,
        in_kev: bool = False,
        profile: str = "default",
        would_be_bod_p1: bool = False,
        detection_mode: Optional[str] = None,
        exploit_evidence: bool = False,
    ) -> VexEvaluation:
        """
        Evaluate all matching VEX statements for a finding under conservative precedence
        and statutory/runtime conflict override invariants.

        When a finding carries multiple CVEs, each CVE is evaluated independently:
        suppression (`suppress=True`, `effective_status='not_affected'`) is allowed
        ONLY when every CVE resolves to a valid, non-conflicting `not_affected` statement.
        """
        if not self.statements or not cve_ids:
            return _unmatched_evaluation()

        raw_ids: Sequence[str] = (cve_ids,) if isinstance(cve_ids, str) else cve_ids
        norm_ids: List[str] = []
        seen_ids: Set[str] = set()
        for item in raw_ids:
            if not isinstance(item, str):
                continue
            token = item.strip().upper()
            if token and token not in seen_ids:
                seen_ids.add(token)
                norm_ids.append(token)

        if not norm_ids:
            return _unmatched_evaluation()

        by_vuln: Dict[str, Tuple[VexStatement, ...]] = getattr(self, "_by_vuln_id", {})
        per_cve_results: List[Tuple[str, VexEvaluation, Optional[VexStatement]]] = []
        for vid in norm_ids:
            vid_stmts: List[VexStatement] = []
            seen_stmt_keys: Set[Tuple[str, str]] = set()
            for stmt in by_vuln.get(vid, ()):
                skey = (stmt.document_sha256, stmt.statement_id)
                if skey in seen_stmt_keys:
                    continue
                if _statement_matches_scope(
                    stmt,
                    package_purl=package_purl,
                    image_or_repo=image_or_repo,
                    asset_key=asset_key,
                ):
                    seen_stmt_keys.add(skey)
                    vid_stmts.append(stmt)
            ev_vid, winner_vid = self._evaluate_single_cve_statements(
                vid_stmts,
                in_kev=in_kev,
                profile=profile,
                would_be_bod_p1=would_be_bod_p1,
                detection_mode=detection_mode,
                exploit_evidence=exploit_evidence,
            )
            per_cve_results.append((vid, ev_vid, winner_vid))

        matched_results: List[Tuple[str, VexEvaluation, VexStatement]] = [
            (vid, ev, stmt)
            for vid, ev, stmt in per_cve_results
            if ev.matched and stmt is not None
        ]
        if not matched_results:
            return _unmatched_evaluation()

        if len(norm_ids) == 1:
            return matched_results[0][1]

        # Multi-CVE conservative suppression invariant:
        # Allow suppress=True (effective_status='not_affected') ONLY when EVERY CVE in
        # norm_ids independently resolves to a valid, non-conflicting 'not_affected' statement.
        if len(matched_results) == len(norm_ids) and all(
            ev.suppress and ev.effective_status == "not_affected" and not ev.conflict_override
            for _, ev, _ in matched_results
        ):
            _, _, rep_stmt = max(matched_results, key=lambda item: _statement_precedence_key(item[2]))
            return VexEvaluation(
                matched=True,
                effective_status="not_affected",
                suppress=True,
                conflict_override=False,
                override_reasons=(),
                statement_id=rep_stmt.statement_id,
                document_sha256=rep_stmt.document_sha256,
                justification=rep_stmt.justification,
                impact_statement=rep_stmt.impact_statement,
                rationale=(
                    f"VEX not_affected ({rep_stmt.justification}) across all {len(norm_ids)} CVEs "
                    f"({', '.join(sorted(norm_ids))}) via {rep_stmt.source_format} "
                    f"statement {rep_stmt.statement_id}: {rep_stmt.impact_statement}"
                ),
            )

        # Any CVE with conflict_override must preserve VEX_CONFLICT_OVERRIDE audit signal.
        conflict_entries = [
            (vid, ev, stmt) for vid, ev, stmt in matched_results if ev.conflict_override
        ]
        if conflict_entries:
            _, _, best_stmt = max(
                conflict_entries, key=lambda item: _statement_precedence_key(item[2])
            )
            merged_reasons: List[str] = []
            for _, ev, _ in conflict_entries:
                for reason in ev.override_reasons:
                    if reason not in merged_reasons:
                        merged_reasons.append(reason)
            reasons_tuple = tuple(merged_reasons)
            return VexEvaluation(
                matched=True,
                effective_status="conflict_override",
                suppress=False,
                conflict_override=True,
                override_reasons=reasons_tuple,
                statement_id=best_stmt.statement_id,
                document_sha256=best_stmt.document_sha256,
                justification=best_stmt.justification,
                impact_statement=best_stmt.impact_statement,
                rationale=(
                    f"{VEX_CONFLICT_OVERRIDE_REASON_CODE}: VEX not_affected statement "
                    f"{best_stmt.statement_id} overridden due to {', '.join(reasons_tuple)}; "
                    "finding remains active."
                ),
            )

        # Non-suppressing CVE statuses strictly prevent suppression even if another CVE is not_affected.
        for blocking_status in ("affected", "under_investigation", "advisory_incomplete", "fixed"):
            blockers = [
                (vid, ev, stmt)
                for vid, ev, stmt in matched_results
                if ev.effective_status == blocking_status
            ]
            if blockers:
                best_vid, best_ev, best_stmt = max(
                    blockers, key=lambda item: _statement_precedence_key(item[2])
                )
                return VexEvaluation(
                    matched=True,
                    effective_status=blocking_status,
                    suppress=False,
                    conflict_override=False,
                    override_reasons=(),
                    statement_id=best_stmt.statement_id,
                    document_sha256=best_stmt.document_sha256,
                    justification=best_stmt.justification,
                    impact_statement=best_stmt.impact_statement,
                    rationale=(
                        f"{best_ev.rationale} (Multi-CVE finding requires valid not_affected across "
                        f"all {len(norm_ids)} CVEs; {best_vid} resolved to {blocking_status}.)"
                    ),
                )

        # Remaining case: every matched CVE was validly not_affected, but >= 1 CVE in norm_ids
        # is uncovered by any scope-matched VEX statement -> never suppress.
        uncovered_ids = sorted(vid for vid, ev, _ in per_cve_results if not ev.matched)
        _, _, rep_stmt = max(matched_results, key=lambda item: _statement_precedence_key(item[2]))
        return VexEvaluation(
            matched=True,
            effective_status="advisory_incomplete",
            suppress=False,
            conflict_override=False,
            override_reasons=(),
            statement_id=rep_stmt.statement_id,
            document_sha256=rep_stmt.document_sha256,
            justification=rep_stmt.justification,
            impact_statement=rep_stmt.impact_statement,
            rationale=(
                f"VEX not_affected coverage is incomplete for multi-CVE finding: "
                f"uncovered CVE(s) {', '.join(uncovered_ids)} lack matching not_affected statements "
                f"(partial match via {rep_stmt.statement_id}); finding remains active."
            ),
        )

    def to_db_rows(self, run_id: str) -> List[Dict[str, Any]]:
        """Serialize statements into deterministic row dicts for persistence in `vex_statements`."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string for VexRegistry.to_db_rows().")
        clean_run_id = run_id.strip()
        rows: List[Dict[str, Any]] = []
        for stmt in self.statements:
            rows.append(
                {
                    "run_id": clean_run_id,
                    "statement_id": stmt.statement_id,
                    "source_format": stmt.source_format,
                    "document_id": stmt.document_id,
                    "document_sha256": stmt.document_sha256,
                    "source_file": stmt.source_file,
                    "vuln_id": stmt.vuln_id,
                    "status": stmt.status,
                    "justification": stmt.justification,
                    "impact_statement": stmt.impact_statement,
                    "action_statement": stmt.action_statement,
                    "timestamp": stmt.timestamp,
                    "product_purls_json": _canonical_json(list(stmt.product_purls)),
                    "product_refs_json": _canonical_json(list(stmt.product_refs)),
                    "asset_selectors_json": _canonical_json(list(stmt.asset_selectors)),
                    "author": stmt.author,
                    "valid_for_suppression": bool(stmt.valid_for_suppression),
                    "validation_note": stmt.validation_note,
                    "requires_subcomponent_purl": bool(stmt.requires_subcomponent_purl),
                }
            )
        return rows


def evaluate_vex_for_finding(
    registry: Optional[VexRegistry],
    *,
    cve_ids: Sequence[str],
    package_purl: Optional[str] = None,
    image_or_repo: Optional[str] = None,
    asset_key: Optional[str] = None,
    in_kev: bool = False,
    profile: str = "default",
    would_be_bod_p1: bool = False,
    detection_mode: Optional[str] = None,
    exploit_evidence: bool = False,
) -> VexEvaluation:
    """Convenience wrapper evaluating a finding against an optional VexRegistry."""
    if registry is None or registry.is_empty:
        return _unmatched_evaluation()
    return registry.evaluate_finding(
        cve_ids=cve_ids,
        package_purl=package_purl,
        image_or_repo=image_or_repo,
        asset_key=asset_key,
        in_kev=in_kev,
        profile=profile,
        would_be_bod_p1=would_be_bod_p1,
        detection_mode=detection_mode,
        exploit_evidence=exploit_evidence,
    )


def _is_openvex_document(doc: Mapping[str, Any]) -> bool:
    ctx = doc.get("@context")
    if isinstance(ctx, str):
        return "openvex" in ctx.lower()
    if isinstance(ctx, list):
        return any(isinstance(item, str) and "openvex" in item.lower() for item in ctx)
    return False


def _extract_openvex_vuln_id(raw_vuln: Any, *, source_name: str) -> str:
    if isinstance(raw_vuln, str):
        return _clean_vuln_id(raw_vuln, source_name=source_name)
    if isinstance(raw_vuln, dict):
        aliases = raw_vuln.get("aliases")
        if aliases is not None and not isinstance(aliases, list):
            raise ValueError(
                f"OpenVEX statement 'vulnerability.aliases' must be a list in {source_name}."
            )
        name = _optional_clean_str(raw_vuln.get("name"), field_name="vulnerability.name", source_name=source_name)
        if name:
            return _clean_vuln_id(name, source_name=source_name)
        if isinstance(aliases, list):
            for alias in aliases:
                if isinstance(alias, str) and alias.strip():
                    return _clean_vuln_id(alias, source_name=source_name)
        vuln_uri = _optional_clean_str(raw_vuln.get("@id"), field_name="vulnerability.@id", source_name=source_name)
        if vuln_uri:
            m = _VULN_ID_FROM_URI_RE.search(vuln_uri)
            if m:
                return _clean_vuln_id(m.group(1), source_name=source_name)
            return _clean_vuln_id(vuln_uri, source_name=source_name)
    raise ValueError(f"OpenVEX statement missing valid vulnerability identifier in {source_name}.")


def _collect_openvex_product_scope(
    products: Any,
    *,
    source_name: str,
) -> Tuple[Tuple[str, ...], Tuple[str, ...], Tuple[str, ...], bool]:
    if products is None:
        return (), (), (), False
    if not isinstance(products, list):
        raise ValueError(f"OpenVEX statement 'products' must be a list in {source_name}.")

    purls: List[str] = []
    refs: List[str] = []
    assets: List[str] = []
    requires_subcomponent_purl = False

    def _ingest_component(item: Any, *, is_subcomponent: bool) -> None:
        nonlocal requires_subcomponent_purl
        if isinstance(item, str):
            val = item.strip()
            if not val:
                return
            if val.lower().startswith("pkg:"):
                purls.append(val)
                refs.append(val)
            else:
                refs.append(val)
                if not is_subcomponent:
                    assets.append(val)
            return

        if not isinstance(item, dict):
            raise ValueError(
                f"Malformed OpenVEX product/subcomponent entry in {source_name}: expected object or string."
            )

        subcomponents_raw = item.get("subcomponents") if not is_subcomponent else None
        if not is_subcomponent and subcomponents_raw is not None and not isinstance(subcomponents_raw, list):
            raise ValueError(f"OpenVEX product 'subcomponents' must be a list in {source_name}.")
        has_subcomponents = bool(subcomponents_raw)
        if not is_subcomponent and has_subcomponents:
            requires_subcomponent_purl = True

        pid = _optional_clean_str(item.get("@id"), field_name="products[].@id", source_name=source_name)
        if pid:
            if pid.lower().startswith("pkg:"):
                refs.append(pid)
                if not is_subcomponent and has_subcomponents:
                    oci_imgs = _oci_purl_to_canonical_images(pid)
                    if oci_imgs:
                        assets.extend(oci_imgs)
                    else:
                        assets.append(pid)
                else:
                    purls.append(pid)
            else:
                refs.append(pid)
                if not is_subcomponent:
                    assets.append(pid)

        identifiers = item.get("identifiers")
        if identifiers is not None:
            if not isinstance(identifiers, dict):
                raise ValueError(f"OpenVEX product 'identifiers' must be an object in {source_name}.")
            for id_key, id_val in identifiers.items():
                if not isinstance(id_val, str):
                    continue
                if "\x00" in id_val:
                    raise ValueError(
                        f"OpenVEX product identifier '{id_key}' contains forbidden NUL byte in {source_name}."
                    )
                if not id_val.strip():
                    continue
                k_low = str(id_key).strip().lower()
                v_clean = id_val.strip()
                if k_low == "purl" or v_clean.lower().startswith("pkg:"):
                    refs.append(v_clean)
                    if not is_subcomponent and has_subcomponents:
                        oci_imgs = _oci_purl_to_canonical_images(v_clean)
                        if oci_imgs:
                            assets.extend(oci_imgs)
                        else:
                            assets.append(v_clean)
                    else:
                        purls.append(v_clean)
                else:
                    refs.append(v_clean)
                    if not is_subcomponent and k_low in _OPEN_VEX_ASSET_ID_KEYS:
                        assets.append(v_clean)

        if not is_subcomponent and isinstance(subcomponents_raw, list):
            for sub in subcomponents_raw:
                _ingest_component(sub, is_subcomponent=True)

    for prod in products:
        _ingest_component(prod, is_subcomponent=False)

    return (
        _dedup_preserve_order(purls),
        _dedup_preserve_order(refs),
        _dedup_preserve_order(assets),
        requires_subcomponent_purl,
    )


def _parse_openvex_document(
    doc: Mapping[str, Any],
    *,
    document_sha256: str,
    source_name: str,
) -> Tuple[List[VexStatement], Dict[str, Any]]:
    raw_stmts = doc.get("statements")
    if not isinstance(raw_stmts, list):
        raise ValueError(f"OpenVEX document missing required 'statements' list in {source_name}.")

    document_id = (
        _optional_clean_str(doc.get("@id"), field_name="@id", source_name=source_name)
        or f"openvex:{document_sha256[:16]}"
    )
    doc_author = _optional_clean_str(doc.get("author"), field_name="author", source_name=source_name)
    doc_timestamp = (
        _optional_clean_str(doc.get("last_updated"), field_name="last_updated", source_name=source_name)
        or _optional_clean_str(doc.get("timestamp"), field_name="timestamp", source_name=source_name)
    )

    statements: List[VexStatement] = []
    seen_stmt_ids: Set[str] = set()

    for idx, raw_stmt in enumerate(raw_stmts):
        if not isinstance(raw_stmt, dict):
            raise ValueError(f"OpenVEX statement[{idx}] must be an object in {source_name}.")

        vuln_id = _extract_openvex_vuln_id(raw_stmt.get("vulnerability"), source_name=source_name)

        raw_status = _optional_clean_str(raw_stmt.get("status"), field_name="status", source_name=source_name)
        if not raw_status:
            raise ValueError(f"OpenVEX statement[{idx}] missing required 'status' in {source_name}.")
        status = raw_status.lower()
        if status not in VALID_VEX_STATUSES:
            raise ValueError(
                f"Unsupported OpenVEX status {raw_status!r} in statement[{idx}] of {source_name}."
            )

        raw_just = _optional_clean_str(
            raw_stmt.get("justification"), field_name="justification", source_name=source_name
        )
        justification = raw_just.lower() if raw_just else None
        impact_statement = _optional_clean_str(
            raw_stmt.get("impact_statement"), field_name="impact_statement", source_name=source_name
        )
        action_statement = _optional_clean_str(
            raw_stmt.get("action_statement"), field_name="action_statement", source_name=source_name
        )
        stmt_timestamp = (
            _optional_clean_str(raw_stmt.get("timestamp"), field_name="timestamp", source_name=source_name)
            or doc_timestamp
        )

        product_purls, product_refs, asset_selectors, requires_subcomponent_purl = _collect_openvex_product_scope(
            raw_stmt.get("products"), source_name=source_name
        )

        valid_for_suppression, validation_note = _evaluate_suppression_validity(
            status=status,
            justification=justification,
            impact_statement=impact_statement,
        )

        explicit_id = _optional_clean_str(raw_stmt.get("@id"), field_name="statement.@id", source_name=source_name)
        statement_id = explicit_id or f"vex:openvex:{document_sha256[:12]}:{idx}"
        if statement_id in seen_stmt_ids:
            statement_id = f"{statement_id}#{idx}"
        seen_stmt_ids.add(statement_id)

        statements.append(
            VexStatement(
                statement_id=statement_id,
                source_format="openvex",
                document_id=document_id,
                document_sha256=document_sha256,
                source_file=source_name,
                vuln_id=vuln_id,
                status=status,
                justification=justification,
                impact_statement=impact_statement,
                action_statement=action_statement,
                timestamp=stmt_timestamp,
                product_purls=product_purls,
                product_refs=product_refs,
                asset_selectors=asset_selectors,
                author=doc_author,
                valid_for_suppression=valid_for_suppression,
                validation_note=validation_note,
                requires_subcomponent_purl=requires_subcomponent_purl,
            )
        )

    doc_meta: Dict[str, Any] = {
        "source_format": "openvex",
        "document_id": document_id,
        "document_sha256": document_sha256,
        "source_file": source_name,
        "author": doc_author,
        "timestamp": doc_timestamp,
        "statement_count": len(statements),
    }
    return statements, doc_meta


@dataclass(frozen=True)
class _CdxComponentInfo:
    bom_ref: str
    comp_type: str
    name: Optional[str]
    group: Optional[str]
    version: Optional[str]
    purl: Optional[str]
    cpe: Optional[str]


def _index_cyclonedx_components(doc: Mapping[str, Any], *, source_name: str) -> Dict[str, _CdxComponentInfo]:
    """Iteratively index all CycloneDX metadata.component and components[] entries by bom-ref."""
    index: Dict[str, _CdxComponentInfo] = {}
    worklist: List[Any] = []

    metadata = doc.get("metadata")
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValueError(f"CycloneDX 'metadata' must be an object in {source_name}.")
        root_comp = metadata.get("component")
        if root_comp is not None:
            worklist.append(root_comp)

    top_comps = doc.get("components")
    if top_comps is not None:
        if not isinstance(top_comps, list):
            raise ValueError(f"CycloneDX 'components' must be a list in {source_name}.")
        worklist.extend(top_comps)

    while worklist:
        comp = worklist.pop()
        if not isinstance(comp, dict):
            raise ValueError(f"CycloneDX component entry must be an object in {source_name}.")

        bom_ref = _optional_clean_str(comp.get("bom-ref"), field_name="component.bom-ref", source_name=source_name)
        purl = _optional_clean_str(comp.get("purl"), field_name="component.purl", source_name=source_name)
        cpe = _optional_clean_str(comp.get("cpe"), field_name="component.cpe", source_name=source_name)
        name = _optional_clean_str(comp.get("name"), field_name="component.name", source_name=source_name)
        group = _optional_clean_str(comp.get("group"), field_name="component.group", source_name=source_name)
        version = _optional_clean_str(comp.get("version"), field_name="component.version", source_name=source_name)
        comp_type = (
            _optional_clean_str(comp.get("type"), field_name="component.type", source_name=source_name) or ""
        ).lower()

        if bom_ref:
            index[bom_ref] = _CdxComponentInfo(
                bom_ref=bom_ref,
                comp_type=comp_type,
                name=name,
                group=group,
                version=version,
                purl=purl if (purl and purl.lower().startswith("pkg:")) else None,
                cpe=cpe,
            )

        nested = comp.get("components")
        if nested is not None:
            if not isinstance(nested, list):
                raise ValueError(f"CycloneDX nested 'components' must be a list in {source_name}.")
            worklist.extend(nested)

    return index


def _extract_cyclonedx_author(doc: Mapping[str, Any], *, source_name: str) -> Optional[str]:
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        return None

    authors = metadata.get("authors")
    if isinstance(authors, list):
        for entry in authors:
            if isinstance(entry, dict):
                name = _optional_clean_str(entry.get("name"), field_name="metadata.authors[].name", source_name=source_name)
                if name:
                    return name
                email = _optional_clean_str(entry.get("email"), field_name="metadata.authors[].email", source_name=source_name)
                if email:
                    return email

    for key in ("supplier", "manufacturer"):
        org = metadata.get(key)
        if isinstance(org, dict):
            org_name = _optional_clean_str(org.get("name"), field_name=f"metadata.{key}.name", source_name=source_name)
            if org_name:
                return org_name

    return None


def _attach_version_to_unversioned_purl(purl: str, version: Optional[str]) -> str:
    """Attach component version to a valid unversioned PURL without mutating already-versioned PURLs."""
    if not version or not version.strip():
        return purl
    parsed = normalize_purl_identity(purl)
    if parsed is None or parsed[3]:
        return purl
    # Insert @version before '?' qualifiers or '#' subpath if present.
    split_pos = len(purl)
    for sep in ("?", "#"):
        idx = purl.find(sep)
        if idx != -1 and idx < split_pos:
            split_pos = idx
    return f"{purl[:split_pos]}@{version.strip()}{purl[split_pos:]}"


def _resolve_cyclonedx_asset_selector(comp: _CdxComponentInfo) -> Optional[str]:
    if comp.purl is not None:
        return None
    if comp.comp_type not in _CDX_ASSET_COMPONENT_TYPES or not comp.name:
        return None
    base = comp.name
    if comp.group and "/" not in base:
        base = f"{comp.group.rstrip('/')}/{base}"
    if comp.comp_type == "container" and comp.version:
        if "@" not in base and ":" not in base.rsplit("/", 1)[-1]:
            if ":" in comp.version:
                return f"{base}@{comp.version}"
            return f"{base}:{comp.version}"
    return base


def _collect_cyclonedx_affects_scope(
    affects: Any,
    comp_index: Mapping[str, _CdxComponentInfo],
    *,
    source_name: str,
) -> Tuple[Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]:
    if affects is None:
        return (), (), ()
    if not isinstance(affects, list):
        raise ValueError(f"CycloneDX vulnerability 'affects' must be a list in {source_name}.")

    purls: List[str] = []
    refs: List[str] = []
    assets: List[str] = []

    for aff in affects:
        if not isinstance(aff, dict):
            raise ValueError(f"CycloneDX 'affects' entry must be an object in {source_name}.")
        ref = _optional_clean_str(aff.get("ref"), field_name="affects[].ref", source_name=source_name)
        if not ref:
            continue
        refs.append(ref)
        if ref.lower().startswith("pkg:"):
            purls.append(ref)

        comp = comp_index.get(ref)
        if comp is None and "#" in ref:
            frag = ref.rsplit("#", 1)[-1].strip()
            if frag:
                comp = comp_index.get(frag)

        if comp is not None:
            if comp.purl:
                purls.append(_attach_version_to_unversioned_purl(comp.purl, comp.version))
            if comp.cpe:
                refs.append(comp.cpe)
            selector = _resolve_cyclonedx_asset_selector(comp)
            if selector:
                assets.append(selector)

    return (
        _dedup_preserve_order(purls),
        _dedup_preserve_order(refs),
        _dedup_preserve_order(assets),
    )


def _parse_cyclonedx_document(
    doc: Mapping[str, Any],
    *,
    document_sha256: str,
    source_name: str,
) -> Tuple[List[VexStatement], Dict[str, Any]]:
    raw_vulns = doc.get("vulnerabilities")
    if not isinstance(raw_vulns, list):
        raise ValueError(f"CycloneDX VEX document missing required 'vulnerabilities' list in {source_name}.")

    spec_version = _optional_clean_str(doc.get("specVersion"), field_name="specVersion", source_name=source_name)
    serial_number = _optional_clean_str(doc.get("serialNumber"), field_name="serialNumber", source_name=source_name)
    document_id = serial_number or f"cyclonedx:{document_sha256[:16]}"
    doc_author = _extract_cyclonedx_author(doc, source_name=source_name)
    metadata = doc.get("metadata")
    doc_timestamp = (
        _optional_clean_str(metadata.get("timestamp"), field_name="metadata.timestamp", source_name=source_name)
        if isinstance(metadata, dict)
        else None
    )

    comp_index = _index_cyclonedx_components(doc, source_name=source_name)

    statements: List[VexStatement] = []
    seen_stmt_ids: Set[str] = set()
    analyzed_count = 0

    for idx, vuln in enumerate(raw_vulns):
        if not isinstance(vuln, dict):
            raise ValueError(f"CycloneDX vulnerabilities[{idx}] must be an object in {source_name}.")

        vuln_id = _clean_vuln_id(vuln.get("id"), source_name=source_name)

        analysis = vuln.get("analysis")
        if analysis is None:
            continue
        if not isinstance(analysis, dict):
            raise ValueError(
                f"CycloneDX vulnerabilities[{idx}] ({vuln_id}) 'analysis' must be an object in {source_name}."
            )
        analyzed_count += 1

        raw_state = _optional_clean_str(
            analysis.get("state"), field_name="analysis.state", source_name=source_name
        )
        if not raw_state:
            raise ValueError(
                f"CycloneDX vulnerabilities[{idx}] ({vuln_id}) missing required 'analysis.state' in {source_name}."
            )
        status = CYCLONEDX_STATE_MAP.get(raw_state.lower())
        if status is None:
            raise ValueError(
                f"Unsupported CycloneDX analysis.state {raw_state!r} for {vuln_id} in {source_name}."
            )

        raw_just = _optional_clean_str(
            analysis.get("justification"), field_name="analysis.justification", source_name=source_name
        )
        justification = raw_just.lower() if raw_just else None
        impact_statement = _optional_clean_str(
            analysis.get("detail"), field_name="analysis.detail", source_name=source_name
        )

        action_statement = _optional_clean_str(
            vuln.get("recommendation"), field_name="recommendation", source_name=source_name
        )
        if action_statement is None:
            responses = analysis.get("response")
            if responses is not None:
                if not isinstance(responses, list):
                    raise ValueError(
                        f"CycloneDX analysis.response must be a list for {vuln_id} in {source_name}."
                    )
                clean_resps: List[str] = []
                for resp in responses:
                    clean_r = _optional_clean_str(
                        resp, field_name="analysis.response[]", source_name=source_name
                    )
                    if clean_r:
                        clean_resps.append(clean_r)
                if clean_resps:
                    action_statement = ", ".join(clean_resps)

        stmt_timestamp = (
            _optional_clean_str(analysis.get("lastUpdated"), field_name="analysis.lastUpdated", source_name=source_name)
            or _optional_clean_str(analysis.get("firstIssued"), field_name="analysis.firstIssued", source_name=source_name)
            or _optional_clean_str(vuln.get("updated"), field_name="updated", source_name=source_name)
            or _optional_clean_str(vuln.get("published"), field_name="published", source_name=source_name)
            or doc_timestamp
        )

        product_purls, product_refs, asset_selectors = _collect_cyclonedx_affects_scope(
            vuln.get("affects"), comp_index, source_name=source_name
        )

        valid_for_suppression, validation_note = _evaluate_suppression_validity(
            status=status,
            justification=justification,
            impact_statement=impact_statement,
        )

        explicit_ref = _optional_clean_str(
            vuln.get("bom-ref"), field_name="vulnerability.bom-ref", source_name=source_name
        )
        statement_id = explicit_ref or f"vex:cyclonedx:{document_sha256[:12]}:{idx}"
        if statement_id in seen_stmt_ids:
            statement_id = f"{statement_id}#{idx}"
        seen_stmt_ids.add(statement_id)

        statements.append(
            VexStatement(
                statement_id=statement_id,
                source_format="cyclonedx",
                document_id=document_id,
                document_sha256=document_sha256,
                source_file=source_name,
                vuln_id=vuln_id,
                status=status,
                justification=justification,
                impact_statement=impact_statement,
                action_statement=action_statement,
                timestamp=stmt_timestamp,
                product_purls=product_purls,
                product_refs=product_refs,
                asset_selectors=asset_selectors,
                author=doc_author,
                valid_for_suppression=valid_for_suppression,
                validation_note=validation_note,
            )
        )

    if raw_vulns and analyzed_count == 0:
        raise ValueError(
            f"CycloneDX document contains {len(raw_vulns)} vulnerabilities without any VEX 'analysis' blocks "
            f"in {source_name}."
        )

    doc_meta: Dict[str, Any] = {
        "source_format": "cyclonedx",
        "spec_version": spec_version,
        "document_id": document_id,
        "document_sha256": document_sha256,
        "source_file": source_name,
        "author": doc_author,
        "timestamp": doc_timestamp,
        "statement_count": len(statements),
    }
    return statements, doc_meta


def parse_vex_json_bytes(
    raw_bytes: bytes,
    *,
    source_name: str = "<memory>",
) -> Tuple[List[VexStatement], Dict[str, Any]]:
    """
    Parse raw JSON bytes into normalized VEX statements and document metadata.

    Enforces 32 MiB size cap, nesting depth <= 128, strict finite JSON constants
    (rejecting NaN/Infinity/-Infinity), and fail-closed format detection for
    OpenVEX v0.2.0 and CycloneDX 1.5/1.6 VEX.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise TypeError(f"Expected bytes for VEX payload, got {type(raw_bytes).__name__}.")
    raw = bytes(raw_bytes)
    if not raw:
        raise ValueError(f"VEX document is empty: {source_name}")
    if len(raw) > MAX_VEX_FILE_BYTES:
        raise ValueError(
            f"VEX document exceeds {MAX_VEX_FILE_BYTES} byte limit ({len(raw)} bytes): {source_name}"
        )

    document_sha256 = hashlib.sha256(raw).hexdigest()

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"VEX document is not valid UTF-8 ({source_name}): {exc}") from exc

    if text.startswith("\ufeff"):
        text = text[1:]

    _assert_json_text_depth_within_limit(text, max_depth=MAX_VEX_JSON_DEPTH, source_name=source_name)

    try:
        parsed = json.loads(text, parse_constant=_reject_non_finite_constant)
    except RecursionError as exc:
        raise ValueError(
            f"VEX JSON exceeds maximum nesting depth of {MAX_VEX_JSON_DEPTH} in {source_name}."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in VEX document ({source_name}): {exc}") from exc

    _assert_parsed_depth_within_limit(parsed, max_depth=MAX_VEX_JSON_DEPTH, source_name=source_name)

    if not isinstance(parsed, dict):
        raise ValueError(f"VEX document root must be a JSON object in {source_name}.")

    if _is_openvex_document(parsed):
        return _parse_openvex_document(parsed, document_sha256=document_sha256, source_name=source_name)

    if parsed.get("bomFormat") == "CycloneDX" and "vulnerabilities" in parsed:
        return _parse_cyclonedx_document(parsed, document_sha256=document_sha256, source_name=source_name)

    raise ValueError(
        f"Unrecognized VEX JSON format in {source_name}: expected OpenVEX v0.2.0 "
        "(@context containing 'openvex' + 'statements' list) or CycloneDX 1.5/1.6 VEX "
        "(bomFormat == 'CycloneDX' + 'vulnerabilities' list)."
    )


def _read_vex_file_bytes(path: Path, *, pfh: Optional[Any] = None) -> bytes:
    """Symlink-safe, regular-file-only, 32 MiB bounded reader for VEX files."""
    label = "VEX document"
    _check_no_symlinks_or_loops(path, label=label)

    if not os.path.lexists(str(path)):
        raise FileNotFoundError(f"{label} does not exist: {path}")
    try:
        lst = os.lstat(str(path))
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {path}") from exc
        raise ValueError(f"Could not inspect {label}: {path} ({exc})") from exc

    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular {label}: {path}")
    if lst.st_size > MAX_VEX_FILE_BYTES:
        raise ValueError(
            f"{label} exceeds {MAX_VEX_FILE_BYTES} byte limit ({lst.st_size} bytes): {path}"
        )

    if pfh is not None and hasattr(pfh, "open_for_read"):
        with pfh.open_for_read(path, mode="rb", label=label) as fh:
            if hasattr(fh, "fileno"):
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode):
                    raise ValueError(f"Refusing non-regular {label}: {path}")
                if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
                    raise ValueError(f"{label} changed during open (possible TOCTOU swap): {path}")
                if fst.st_size > MAX_VEX_FILE_BYTES:
                    raise ValueError(
                        f"{label} exceeds {MAX_VEX_FILE_BYTES} byte limit ({fst.st_size} bytes): {path}"
                    )
            raw = fh.read(MAX_VEX_FILE_BYTES + 1)
    else:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(path), open_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink {label}: {path}") from exc
            raise
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular {label}: {path}")
            if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
                raise ValueError(f"{label} changed during open (possible TOCTOU swap): {path}")
            if fst.st_size > MAX_VEX_FILE_BYTES:
                raise ValueError(
                    f"{label} exceeds {MAX_VEX_FILE_BYTES} byte limit ({fst.st_size} bytes): {path}"
                )
            fh = os.fdopen(fd, "rb")
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with fh:
            raw = fh.read(MAX_VEX_FILE_BYTES + 1)

    if len(raw) > MAX_VEX_FILE_BYTES:
        raise ValueError(
            f"{label} exceeds {MAX_VEX_FILE_BYTES} byte limit: {path}"
        )
    return raw


def _compute_aggregate_sha256(documents: Sequence[Mapping[str, Any]]) -> str:
    if not documents:
        return ""
    pairs = sorted(
        (str(doc["source_file"]), str(doc["document_sha256"]))
        for doc in documents
    )
    canonical = _canonical_json(pairs).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def load_vex_files(
    paths: Sequence[Union[Path, str]],
    *,
    pfh: Optional[Any] = None,
) -> VexRegistry:
    """
    Symlink-safely load and validate one or more OpenVEX v0.2.0 or CycloneDX 1.5/1.6
    VEX files into an indexed VexRegistry.
    """
    if isinstance(paths, (str, bytes, Path)):
        raise TypeError("load_vex_files() expects a sequence of file paths, not a single path string.")

    all_statements: List[VexStatement] = []
    all_documents: List[Dict[str, Any]] = []
    seen_doc_keys: Set[Tuple[str, str]] = set()
    seen_global_stmt_ids: Set[str] = set()

    for raw_path in paths:
        if not isinstance(raw_path, (Path, str)) or not str(raw_path).strip():
            raise ValueError(f"Invalid VEX file path: {raw_path!r}")
        p = Path(raw_path)
        raw_bytes = _read_vex_file_bytes(p, pfh=pfh)
        stmts, doc_meta = parse_vex_json_bytes(raw_bytes, source_name=str(p))
        doc_key = (str(doc_meta["source_file"]), str(doc_meta["document_sha256"]))
        if doc_key in seen_doc_keys:
            continue
        seen_doc_keys.add(doc_key)
        all_documents.append(doc_meta)

        for stmt in stmts:
            sid = stmt.statement_id
            if sid in seen_global_stmt_ids:
                candidate = f"{sid}@{stmt.document_sha256[:12]}"
                suffix_n = 2
                while candidate in seen_global_stmt_ids:
                    candidate = f"{sid}@{stmt.document_sha256[:12]}_{suffix_n}"
                    suffix_n += 1
                stmt = VexStatement(
                    statement_id=candidate,
                    source_format=stmt.source_format,
                    document_id=stmt.document_id,
                    document_sha256=stmt.document_sha256,
                    source_file=stmt.source_file,
                    vuln_id=stmt.vuln_id,
                    status=stmt.status,
                    justification=stmt.justification,
                    impact_statement=stmt.impact_statement,
                    action_statement=stmt.action_statement,
                    timestamp=stmt.timestamp,
                    product_purls=stmt.product_purls,
                    product_refs=stmt.product_refs,
                    asset_selectors=stmt.asset_selectors,
                    author=stmt.author,
                    valid_for_suppression=stmt.valid_for_suppression,
                    validation_note=stmt.validation_note,
                    requires_subcomponent_purl=stmt.requires_subcomponent_purl,
                )
            seen_global_stmt_ids.add(stmt.statement_id)
            all_statements.append(stmt)

    agg_sha = _compute_aggregate_sha256(all_documents)
    return VexRegistry(
        statements=tuple(all_statements),
        documents=tuple(all_documents),
        aggregate_sha256=agg_sha,
    )


def _parse_str_tuple_json(raw: Any) -> Tuple[str, ...]:
    """Safely parse a JSON-encoded string list column into a deterministic tuple[str, ...]."""
    if raw is None:
        return ()
    if isinstance(raw, (list, tuple)):
        return _dedup_preserve_order([item for item in raw if isinstance(item, str)])
    if not isinstance(raw, str):
        return ()
    cleaned = raw.strip()
    if not cleaned or cleaned == "[]":
        return ()
    try:
        parsed = json.loads(cleaned, parse_constant=_reject_non_finite_constant)
    except (ValueError, TypeError):
        return ()
    if not isinstance(parsed, list):
        return ()
    return _dedup_preserve_order([item for item in parsed if isinstance(item, str)])


def load_vex_registry_from_db(conn: Any, run_id: str) -> Optional[VexRegistry]:
    """
    Reconstruct an immutable VexRegistry for `run_id` from persisted DuckDB `vex_statements`
    rows (and `runs.vex_sha256` when present). Returns None if the table is absent or has 0 rows.
    """
    raw_conn = getattr(conn, "conn", None)
    db_conn = raw_conn if (raw_conn is not None and hasattr(raw_conn, "execute")) else conn
    if db_conn is None or not hasattr(db_conn, "execute"):
        return None

    if not isinstance(run_id, str) or not run_id.strip():
        return None
    rid = run_id.strip()

    tbl_row = db_conn.execute(
        """
        SELECT COUNT(*)
        FROM information_schema.tables
        WHERE table_schema = current_schema() AND table_name = 'vex_statements'
        """
    ).fetchone()
    if not tbl_row or int(tbl_row[0] or 0) <= 0:
        return None

    req_sub_col_row = db_conn.execute(
        """
        SELECT COUNT(*)
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'vex_statements'
          AND LOWER(column_name) = 'requires_subcomponent_purl'
        """
    ).fetchone()
    has_req_sub_col = bool(req_sub_col_row and int(req_sub_col_row[0] or 0) > 0)
    req_sub_select = ", requires_subcomponent_purl" if has_req_sub_col else ""

    rows = db_conn.execute(
        f"""
        SELECT
            statement_id, source_format, document_id, document_sha256, source_file,
            vuln_id, status, justification, impact_statement, action_statement,
            timestamp, product_purls_json, product_refs_json, asset_selectors_json,
            author, valid_for_suppression, validation_note{req_sub_select}
        FROM vex_statements
        WHERE run_id = ?
        ORDER BY statement_id ASC
        """,
        [rid],
    ).fetchall()
    if not rows:
        return None

    statements: List[VexStatement] = []
    doc_groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for row in rows:
        statement_id = str(row[0] or "").strip()
        source_format = str(row[1] or "").strip().lower()
        document_id = str(row[2] or "").strip()
        document_sha256 = str(row[3] or "").strip()
        source_file = str(row[4] or "").strip()
        vuln_id = str(row[5] or "").strip().upper()
        status = str(row[6] or "").strip().lower()
        justification = (
            str(row[7]).strip().lower() if isinstance(row[7], str) and row[7].strip() else None
        )
        impact_statement = (
            str(row[8]).strip() if isinstance(row[8], str) and row[8].strip() else None
        )
        action_statement = (
            str(row[9]).strip() if isinstance(row[9], str) and row[9].strip() else None
        )
        timestamp = (
            str(row[10]).strip() if isinstance(row[10], str) and row[10].strip() else None
        )
        product_purls = _parse_str_tuple_json(row[11])
        product_refs = _parse_str_tuple_json(row[12])
        asset_selectors = _parse_str_tuple_json(row[13])
        author = str(row[14]).strip() if isinstance(row[14], str) and row[14].strip() else None

        calc_valid, calc_note = _evaluate_suppression_validity(
            status=status,
            justification=justification,
            impact_statement=impact_statement,
        )
        valid_for_suppression = bool(row[15]) and calc_valid
        validation_note = (
            str(row[16]).strip()
            if isinstance(row[16], str) and row[16].strip()
            else calc_note
        )
        if has_req_sub_col:
            requires_subcomponent_purl = bool(row[17])
        else:
            requires_subcomponent_purl = infer_requires_subcomponent_purl(
                source_format, product_purls, asset_selectors
            )

        stmt = VexStatement(
            statement_id=statement_id,
            source_format=source_format,
            document_id=document_id,
            document_sha256=document_sha256,
            source_file=source_file,
            vuln_id=vuln_id,
            status=status,
            justification=justification,
            impact_statement=impact_statement,
            action_statement=action_statement,
            timestamp=timestamp,
            product_purls=product_purls,
            product_refs=product_refs,
            asset_selectors=asset_selectors,
            author=author,
            valid_for_suppression=valid_for_suppression,
            validation_note=validation_note,
            requires_subcomponent_purl=requires_subcomponent_purl,
        )
        statements.append(stmt)

        doc_key = (source_file, document_sha256)
        doc_entry = doc_groups.get(doc_key)
        if doc_entry is None:
            doc_groups[doc_key] = {
                "source_format": source_format,
                "document_id": document_id,
                "document_sha256": document_sha256,
                "source_file": source_file,
                "author": author,
                "timestamp": timestamp,
                "statement_count": 1,
            }
        else:
            doc_entry["statement_count"] = int(doc_entry["statement_count"]) + 1
            if doc_entry["author"] is None and author is not None:
                doc_entry["author"] = author
            if doc_entry["timestamp"] is None and timestamp is not None:
                doc_entry["timestamp"] = timestamp

    documents = tuple(doc_groups.values())
    aggregate_sha256 = ""
    vex_col_row = db_conn.execute(
        """
        SELECT COUNT(*)
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'runs'
          AND LOWER(column_name) = 'vex_sha256'
        """
    ).fetchone()
    if vex_col_row and int(vex_col_row[0] or 0) > 0:
        run_row = db_conn.execute(
            "SELECT vex_sha256 FROM runs WHERE run_id = ?",
            [rid],
        ).fetchone()
        if run_row and isinstance(run_row[0], str) and run_row[0].strip():
            raw_sha = run_row[0].strip()
            aggregate_sha256 = (
                raw_sha[7:].strip() if raw_sha.lower().startswith("sha256:") else raw_sha
            )
    if not aggregate_sha256:
        aggregate_sha256 = _compute_aggregate_sha256(documents)

    return VexRegistry(
        statements=tuple(statements),
        documents=documents,
        aggregate_sha256=aggregate_sha256,
    )


__all__ = [
    "CYCLONEDX_STATE_MAP",
    "INCOMPLETE_NOT_AFFECTED_NOTE",
    "MAX_VEX_FILE_BYTES",
    "MAX_VEX_JSON_DEPTH",
    "VALID_VEX_JUSTIFICATIONS",
    "VALID_VEX_STATUSES",
    "VEX_CONFLICT_OVERRIDE_REASON_CODE",
    "VEX_STATUS_PRECEDENCE",
    "VexEvaluation",
    "VexRegistry",
    "VexStatement",
    "evaluate_vex_for_finding",
    "infer_requires_subcomponent_purl",
    "is_container_image_purl",
    "load_vex_files",
    "load_vex_registry_from_db",
    "normalize_purl_identity",
    "parse_vex_json_bytes",
]
