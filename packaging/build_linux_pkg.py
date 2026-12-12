# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Build relocatable Linux .deb and .rpm packages for VulnParse-Pin via nFPM.

Uses pure Python stdlib only (no third-party runtime dependencies).
"""

from __future__ import annotations

import argparse
import email.parser
import email.policy
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import platform
import posixpath
import re
import shutil
import stat
from string import Template
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGING_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = PACKAGING_DIR / "python_standalone.json"
NFPM_TEMPLATE_PATH = PACKAGING_DIR / "nfpm.yaml.tmpl"

INSTALL_PREFIX = "/opt/vulnparse-pin"
DEFAULT_FORMATS: tuple[str, ...] = ("deb", "rpm")
VALID_FORMATS = frozenset({"deb", "rpm"})
_ARCH_ALIASES: Mapping[str, str] = {
    "amd64": "amd64",
    "x86_64": "amd64",
    "arm64": "arm64",
    "aarch64": "arm64",
}

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_SHA256_LOWER_RE = re.compile(r"^[0-9a-f]{64}\Z")
_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?\Z")
_RELEASE_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}\Z")
_PREFIX_RE = re.compile(r"^/[A-Za-z0-9._/-]+\Z")
_FORBIDDEN_COPYLEFT_RE = re.compile(
    r"(agpl|lgpl|gpl|affero|general\s+public\s+license)",
    re.IGNORECASE,
)
_DIST_NAME_NORM_RE = re.compile(r"[-_.]+")
_PYTHON_BIN_NAME_RE = re.compile(r"^python3(\.[0-9]+)?\Z")
_SHEBANG_PYTHON_RE = re.compile(
    r"^#!\s*(?:/usr/bin/env\s+(?:-S\s+)?|[^\r\n]*?/)?python(?:3(?:\.[0-9]+)?)?(?:\s+(.*))?\Z"
)
_PIP_EXEC_TRAMPOLINE_RE = re.compile(
    r"^#!/bin/sh\r?\n'''exec'\s+[^\r\n]*python[0-9.]*[^\r\n]*\r?\n'\s+'''\r?\n"
)
_HASH_CHUNK_BYTES = 65536


def _import_generate_cli_assets():
    """Import generate_cli_assets cleanly whether invoked as script or module."""
    if str(PACKAGING_DIR) not in sys.path:
        sys.path.insert(0, str(PACKAGING_DIR))
    import generate_cli_assets as gca

    return gca


def _reject_control_chars(value: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} contains forbidden control characters or newlines.")
    return value


def normalize_arch(arch: str) -> str:
    """Normalize supported Linux architectures to nFPM canonical names (amd64 | arm64)."""
    if not isinstance(arch, str):
        raise ValueError(f"Unsupported architecture type: {type(arch).__name__}")
    cleaned = _reject_control_chars(arch, "arch").strip().lower()
    if cleaned != arch.strip().lower() or cleaned not in _ARCH_ALIASES:
        raise ValueError(f"Unsupported Linux architecture {arch!r}; expected amd64/x86_64 or arm64/aarch64.")
    return _ARCH_ALIASES[cleaned]


def validate_version(version: str) -> str:
    """Validate package version strictly against semver-like pattern (fail-closed)."""
    if not isinstance(version, str):
        raise ValueError(f"Version must be a string, got {type(version).__name__}")
    if any(ch in version for ch in ("\n", "\r", "\x00")) or not _VERSION_RE.fullmatch(version):
        raise ValueError(
            f"Invalid version {version!r}; expected X.Y.Z or X.Y.Z[.-]tag matching ^[0-9]+\\.[0-9]+\\.[0-9]+([.-][0-9A-Za-z]+(\\.[0-9A-Za-z]+)*)?$."
        )
    return version


def normalize_nfpm_semver(version: str) -> str:
    """Normalize a validated version to strict SemVer for nFPM (e.g. 2.2.0.rc1 -> 2.2.0-rc1).

    Ensures nFPM with ``version_schema: "semver"`` parses prerelease suffixes cleanly
    and emits RPM ``Version`` with a tilde (e.g. ``2.2.0~rc1``) and zero hyphens.
    """
    valid = validate_version(version)
    match = re.fullmatch(
        r"([0-9]+\.[0-9]+\.[0-9]+)(?:[.-]([0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*))?\Z",
        valid,
    )
    if not match:
        raise ValueError(f"Invalid version for nFPM SemVer normalization: {version!r}")
    base_ver, pre_tag = match.groups()
    if not pre_tag:
        return base_ver
    return f"{base_ver}-{pre_tag}"


def rpm_version_for_semver(version: str) -> str:
    """Return the RPM Version header value for a SemVer release or prerelease (zero hyphens)."""
    semver = normalize_nfpm_semver(version)
    if "-" not in semver:
        return semver
    base_ver, pre_tag = semver.split("-", 1)
    rpm_pre = pre_tag.replace("-", "_")
    return f"{base_ver}~{rpm_pre}"


def validate_release(release: str) -> str:
    """Validate package release number strictly (fail-closed)."""
    if not isinstance(release, str):
        raise ValueError(f"Release must be a string, got {type(release).__name__}")
    if any(ch in release for ch in ("\n", "\r", "\x00")) or not _RELEASE_RE.fullmatch(release):
        raise ValueError(f"Invalid package release {release!r}.")
    return release


def _validate_install_prefix(prefix: str) -> str:
    _reject_control_chars(prefix, "install_prefix")
    if ".." in PurePosixPath(prefix).parts or not _PREFIX_RE.fullmatch(prefix):
        raise ValueError(f"Invalid install prefix: {prefix!r}")
    return prefix.rstrip("/") or "/"


def _validate_https_url(url: str, label: str) -> str:
    _reject_control_chars(url, label)
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"{label} must be a valid https:// URL, got {url!r}")
    return url


def load_pin_manifest(manifest_path: Path | None = None) -> dict[str, Any]:
    """Load and validate packaging/python_standalone.json pin manifest."""
    path = manifest_path or MANIFEST_PATH
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Pin manifest {path} must be a JSON object.")

    for section_name, section in (
        ("targets", data.get("targets")),
        ("nfpm.targets", (data.get("nfpm") or {}).get("targets")),
    ):
        if not isinstance(section, dict):
            raise ValueError(f"Pin manifest missing {section_name} mapping.")
        for arch in ("amd64", "arm64"):
            entry = section.get(arch)
            if not isinstance(entry, dict):
                raise ValueError(f"Pin manifest missing {section_name}.{arch}.")
            _validate_https_url(str(entry.get("url", "")), f"{section_name}.{arch}.url")
            digest = str(entry.get("sha256", ""))
            if not _SHA256_LOWER_RE.fullmatch(digest):
                raise ValueError(
                    f"Pin manifest {section_name}.{arch}.sha256 must be 64 lowercase hex chars, got {digest!r}."
                )
            filename = str(entry.get("filename", ""))
            _reject_control_chars(filename, f"{section_name}.{arch}.filename")
            if "/" in filename or "\\" in filename or ".." in filename:
                raise ValueError(f"Unsafe filename in manifest {section_name}.{arch}: {filename!r}")
    return data


def sha256_file(file_path: str | Path) -> str:
    """Stream-hash file_path with SHA-256 and return lowercase 64-char hex digest."""
    target = Path(file_path)
    if not target.is_file():
        raise FileNotFoundError(f"Artifact not found for SHA-256 verification: {target}")

    digest = hashlib.sha256()
    with target.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def verify_sha256(file_path: str | Path, expected_hex: str) -> str:
    """Stream-hash file_path with SHA-256 and compare in constant time via hmac.compare_digest."""
    if not isinstance(expected_hex, str) or not _SHA256_RE.fullmatch(expected_hex):
        raise ValueError(f"Expected SHA-256 must be 64 hex characters, got {expected_hex!r}")
    expected_lower = expected_hex.lower()
    target = Path(file_path)
    actual = sha256_file(target)
    if not hmac.compare_digest(actual, expected_lower):
        raise ValueError(
            f"SHA-256 verification failed for {target.name}: expected {expected_lower}, got {actual}"
        )
    return actual


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP downgrade redirects when fetching pinned upstream artifacts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_https_url(newurl, "redirect URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _assert_not_symlink(path: Path, label: str) -> os.stat_result | None:
    """Return os.lstat(path) if path exists, raising ValueError fail-closed if it is a symlink."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing pre-existing symlink for {label}: {path}")
    return st


def download_verified_artifact(
    url: str,
    dest_path: Path,
    expected_sha256: str,
    *,
    timeout: int = 120,
) -> Path:
    """Download an HTTPS artifact to a temp file, verify SHA-256, then atomically replace dest_path."""
    _validate_https_url(url, "artifact URL")
    if not _SHA256_RE.fullmatch(expected_sha256):
        raise ValueError(f"Invalid expected SHA-256: {expected_sha256!r}")

    parent_st = _assert_not_symlink(dest_path.parent, "download cache directory")
    if parent_st is not None and not stat.S_ISDIR(parent_st.st_mode):
        raise ValueError(f"Download cache parent is not a directory: {dest_path.parent}")
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    dest_st = _assert_not_symlink(dest_path, "download destination")
    if dest_st is not None:
        if not stat.S_ISREG(dest_st.st_mode):
            raise ValueError(f"Download destination exists and is not a regular file: {dest_path}")
        verify_sha256(dest_path, expected_sha256)
        return dest_path

    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "VulnParse-Pin-Packager/2.1"})
    fd, tmp_name = tempfile.mkstemp(prefix=".download-", suffix=".tmp", dir=str(dest_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out_fh:
            with opener.open(req, timeout=timeout) as resp:
                final_url = resp.geturl()
                _validate_https_url(final_url, "final download URL")
                while True:
                    chunk = resp.read(_HASH_CHUNK_BYTES)
                    if not chunk:
                        break
                    out_fh.write(chunk)
        verify_sha256(tmp_path, expected_sha256)
        _assert_not_symlink(dest_path, "download destination")
        os.replace(tmp_path, dest_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return dest_path


def _validate_archive_member_path(raw_name: str, label: str) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ValueError(f"Rejected tar member with empty or NUL {label}: {raw_name!r}")
    if raw_name.startswith("/") or "\\" in raw_name:
        raise ValueError(f"Rejected tar member with absolute or backslash {label}: {raw_name!r}")
    parts = raw_name.split("/")
    if any(part == ".." for part in parts):
        raise ValueError(f"Rejected tar member with path traversal ('..') in {label}: {raw_name!r}")
    # Strip leading "./" segments without losing safety checks
    norm = posixpath.normpath(raw_name)
    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
        raise ValueError(f"Rejected tar member escaping root in {label}: {raw_name!r}")
    return norm


def _resolve_virtual_path(
    rel_path: str,
    symlinks: Mapping[str, str],
    *,
    max_hops: int = 40,
) -> str:
    """Resolve a relative POSIX path step-by-step against known archive symlinks.

    Detects two-hop symlink escapes (e.g. sub/up -> .. then sub/esc -> up/../outside)
    and symlink cycles before any archive bytes are extracted.
    """
    parts = [p for p in rel_path.split("/") if p and p != "."]
    resolved: list[str] = []
    hops = 0
    idx = 0
    while idx < len(parts):
        part = parts[idx]
        idx += 1
        if part == "..":
            if not resolved:
                raise ValueError(f"Rejected symlink chain escaping destination root: {rel_path!r}")
            resolved.pop()
            continue
        resolved.append(part)
        current = "/".join(resolved)
        if current in symlinks:
            hops += 1
            if hops > max_hops:
                raise ValueError(f"Rejected cyclic or excessively deep symlink chain at {current!r}")
            target_rel = symlinks[current]
            parent_parts = resolved[:-1]
            replacement = [p for p in target_rel.split("/") if p and p != "."]
            # Re-queue symlink target segments plus remaining unresolved path components
            parts = parent_parts + replacement + parts[idx:]
            resolved = []
            idx = 0
    return "/".join(resolved) if resolved else "."


def safe_extract_tar_gz(archive_path: str | Path, dest_dir: str | Path) -> list[Path]:
    """Fail-closed tar.gz extractor rejecting traversal, special devices, and escaping links."""
    archive = Path(archive_path)
    if not archive.is_file():
        raise FileNotFoundError(f"Archive not found: {archive}")
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    dest_root = dest.resolve()

    extracted_paths: list[Path] = []
    with tarfile.open(archive, mode="r:gz") as tf:
        members = tf.getmembers()
        seen_symlinks: dict[str, str] = {}
        validated_members: list[tuple[str, tarfile.TarInfo]] = []
        hardlink_targets: list[tuple[str, str, str]] = []

        # Pass 1: validate every member's type, mode, normalized path, and record ALL symlinks/hardlinks.
        for member in members:
            # 1. Reject special device nodes, FIFOs, and unknown types
            if member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"Rejected special device/FIFO tar member: {member.name!r}")
            if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
                raise ValueError(f"Rejected unsupported tar member type ({member.type!r}): {member.name!r}")

            # 2. Reject setuid/setgid bits
            if member.mode & (stat.S_ISUID | stat.S_ISGID):
                raise ValueError(f"Rejected setuid/setgid tar member: {member.name!r} (mode={oct(member.mode)})")

            # 3. Validate member path strictly
            norm_name = _validate_archive_member_path(member.name, "path")
            if norm_name == ".":
                if not member.isdir():
                    raise ValueError(f"Rejected non-directory root entry: {member.name!r}")
                continue

            target = (dest_root / norm_name).resolve(strict=False)
            if not (target == dest_root or target.is_relative_to(dest_root)):
                raise ValueError(f"Rejected tar member escaping destination root: {member.name!r}")

            # 4. Validate symlink target stays strictly inside dest_root
            if member.issym():
                linkname = member.linkname
                if not linkname or "\x00" in linkname:
                    raise ValueError(f"Rejected symlink with empty or NUL target: {member.name!r}")
                if linkname.startswith("/") or "\\" in linkname:
                    raise ValueError(
                        f"Rejected symlink with absolute or backslash target: {member.name!r} -> {linkname!r}"
                    )
                member_parent = posixpath.dirname(norm_name)
                raw_combined = posixpath.join(member_parent, linkname) if member_parent else linkname
                virtual_target = posixpath.normpath(raw_combined)
                if virtual_target == ".." or virtual_target.startswith("../") or virtual_target.startswith("/"):
                    raise ValueError(
                        f"Rejected symlink escaping destination root: {member.name!r} -> {linkname!r}"
                    )
                seen_symlinks[norm_name] = linkname

            # 5. Validate hardlink target syntax and bounds
            if member.islnk():
                linkname = member.linkname
                norm_link = _validate_archive_member_path(linkname, "hardlink target")
                if norm_link == ".":
                    raise ValueError(f"Rejected hardlink to destination root: {member.name!r}")
                resolved_hard = (dest_root / norm_link).resolve(strict=False)
                if resolved_hard == dest_root or not resolved_hard.is_relative_to(dest_root):
                    raise ValueError(
                        f"Rejected hardlink escaping destination root: {member.name!r} -> {linkname!r}"
                    )
                hardlink_targets.append((norm_name, norm_link, member.name))

            validated_members.append((norm_name, member))
            extracted_paths.append(dest_root / norm_name)

        # Pass 2: validate EVERY member's ancestors and collisions against the COMPLETE archive symlink map
        # (catches out-of-order ancestor symlinks like [sub/dir/file.txt, sub/dir -> ..] fail-closed).
        for norm_name, member in validated_members:
            if not member.issym() and norm_name in seen_symlinks:
                raise ValueError(
                    f"Rejected conflicting tar member sharing path with symlink {norm_name!r}: {member.name!r}"
                )
            ancestor = posixpath.dirname(norm_name)
            while ancestor and ancestor not in (".", "/"):
                if ancestor in seen_symlinks:
                    raise ValueError(
                        f"Rejected tar member traversing through symlink ancestor {ancestor!r}: {member.name!r}"
                    )
                ancestor = posixpath.dirname(ancestor)

        for _, norm_link, raw_member_name in hardlink_targets:
            if norm_link in seen_symlinks:
                raise ValueError(
                    f"Rejected hardlink targeting symlink {norm_link!r}: {raw_member_name!r}"
                )
            hl_anc = posixpath.dirname(norm_link)
            while hl_anc and hl_anc not in (".", "/"):
                if hl_anc in seen_symlinks:
                    raise ValueError(
                        f"Rejected hardlink traversing through symlink ancestor {hl_anc!r}: {raw_member_name!r}"
                    )
                hl_anc = posixpath.dirname(hl_anc)

        # Resolve every symlink chain against the complete archive symlink table (catches 2-hop escapes & cycles).
        for sym_path in seen_symlinks:
            final_virtual = _resolve_virtual_path(sym_path, seen_symlinks)
            resolved_link = (dest_root / final_virtual).resolve(strict=False)
            if not (resolved_link == dest_root or resolved_link.is_relative_to(dest_root)):
                raise ValueError(f"Rejected multi-hop symlink escaping destination root: {sym_path!r}")

        # Extract strictly with PEP 706 filter="data" (never fall back to unfiltered extractall).
        if not hasattr(tarfile, "data_filter"):
            raise RuntimeError("Python tarfile.data_filter (PEP 706) is required for safe tar extraction.")
        tf.extractall(path=dest_root, filter="data")

    return extracted_paths


def _normalize_dist_name(name: str) -> str:
    return _DIST_NAME_NORM_RE.sub("-", name.strip()).lower()


def audit_venv_zero_copyleft(venv_dir: str | Path) -> dict[str, Any]:
    """Audit all .dist-info/METADATA headers in venv_dir for zero copyleft, Apache-2.0 vpp, and textual."""
    venv_path = Path(venv_dir)
    if not venv_path.is_dir():
        raise FileNotFoundError(f"Virtualenv directory does not exist: {venv_path}")
    venv_root = venv_path.resolve()

    metadata_files = sorted(venv_root.rglob("*.dist-info/METADATA"))
    if not metadata_files:
        raise ValueError(f"No .dist-info/METADATA files found inside {venv_root}; refusing blind pass.")

    audited_packages: list[str] = []
    vpp_count = 0
    vpp_apache2 = False
    saw_textual = False

    for meta_path in metadata_files:
        # Reject symlinked METADATA files or symlinked .dist-info / intermediate directories inside venv
        cur_check = meta_path
        while cur_check != venv_root:
            if cur_check.is_symlink():
                raise ValueError(f"Refusing symlinked METADATA path component inside virtualenv: {cur_check}")
            cur_check = cur_check.parent
        resolved_meta = meta_path.resolve()
        if not resolved_meta.is_relative_to(venv_root):
            raise ValueError(f"METADATA file escapes virtualenv root: {meta_path}")

        raw_text = resolved_meta.read_text(encoding="utf-8", errors="strict")
        # Parse RFC 822 / PEP 566 / PEP 639 metadata headers (including folded continuations).
        msg = email.parser.HeaderParser(policy=email.policy.compat32).parsestr(raw_text)

        dist_name = (msg.get("Name") or "").strip() or meta_path.parent.name
        license_expr_values = [v.strip() for v in msg.get_all("License-Expression", []) if v.strip()]
        license_values = [v.strip() for v in msg.get_all("License", []) if v.strip()]

        norm_name = _normalize_dist_name(dist_name)
        audited_packages.append(norm_name)

        # Strictly inspect license-bearing metadata fields (never Provides-Extra/Requires-Dist like format-nongpl).
        for hdr_name in ("License", "License-Expression", "Classifier", "License-File"):
            for hdr_val in msg.get_all(hdr_name, []):
                bad_match = _FORBIDDEN_COPYLEFT_RE.search(hdr_val)
                if bad_match:
                    raise ValueError(
                        f"Forbidden copyleft license token {bad_match.group(0)!r} found in {hdr_name} header "
                        f"of package {dist_name!r} ({meta_path})"
                    )

        if norm_name == "vulnparse-pin":
            vpp_count += 1
            declared_licenses = [*license_expr_values, *license_values]
            if any(lic == "Apache-2.0" for lic in declared_licenses):
                vpp_apache2 = True

        if norm_name == "textual":
            saw_textual = True

    if vpp_count == 0:
        raise ValueError("Bundled virtualenv audit failed: 'vulnparse-pin' distribution metadata not found.")
    if vpp_count > 1:
        raise ValueError(
            f"Bundled virtualenv audit failed: expected exactly 1 'vulnparse-pin' dist-info, found {vpp_count}."
        )
    if not vpp_apache2:
        raise ValueError(
            "Bundled virtualenv audit failed: 'vulnparse-pin' METADATA headers missing Apache-2.0 license declaration."
        )
    if not saw_textual:
        raise ValueError(
            "Bundled virtualenv audit failed: 'textual' ([ui] extra) is not installed in bundled virtualenv."
        )

    return {
        "packages_audited": len(audited_packages),
        "packages": sorted(set(audited_packages)),
        "vulnparse_pin_license": "Apache-2.0",
        "textual_present": True,
    }


def _detect_python_exe_name(venv_dir: Path) -> str:
    """Detect the specific python3.X binary name in sibling python/bin or venv/bin."""
    sibling_py_bin = venv_dir.parent / "python" / "bin"
    for search_dir in (sibling_py_bin, venv_dir / "bin"):
        if not search_dir.is_dir():
            continue
        versioned = sorted(
            p.name
            for p in search_dir.iterdir()
            if _PYTHON_BIN_NAME_RE.fullmatch(p.name) and "." in p.name
        )
        if versioned:
            return versioned[-1]
    return "python3"


def _rewrite_pyvenv_cfg(cfg_path: Path, install_prefix: str, python_exe_name: str) -> None:
    target_home = f"{install_prefix}/python/bin"
    target_exe = f"{install_prefix}/python/bin/{python_exe_name}"
    target_cmd = f"{target_exe} -m venv {install_prefix}/venv"

    new_lines: list[str] = []
    saw_home = False
    saw_system_site = False
    for raw_line in cfg_path.read_text(encoding="utf-8").splitlines():
        if "=" not in raw_line:
            new_lines.append(raw_line)
            continue
        key, _ = raw_line.split("=", 1)
        k_clean = key.strip().lower()
        if k_clean == "home":
            new_lines.append(f"home = {target_home}")
            saw_home = True
        elif k_clean in ("executable", "base-executable"):
            new_lines.append(f"{key.strip()} = {target_exe}")
        elif k_clean in ("base-prefix", "base-exec-prefix"):
            new_lines.append(f"{key.strip()} = {install_prefix}/python")
        elif k_clean == "command":
            new_lines.append(f"command = {target_cmd}")
        elif k_clean == "include-system-site-packages":
            new_lines.append("include-system-site-packages = false")
            saw_system_site = True
        else:
            new_lines.append(raw_line)

    if not saw_home:
        new_lines.insert(0, f"home = {target_home}")
    if not saw_system_site:
        new_lines.append("include-system-site-packages = false")

    cfg_path.write_bytes(("\n".join(new_lines) + "\n").encode("utf-8"))


def _rewrite_script_file(
    script_path: Path,
    install_prefix: str,
    staging_variants: Sequence[str],
    venv_path_variants: Sequence[str],
) -> bool:
    raw = script_path.read_bytes()
    # Never alter ELF binaries or other binary files containing NUL bytes
    if raw.startswith(b"\x7fELF") or b"\x00" in raw[:4096]:
        return False

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False

    original = text
    target_shebang = f"#!{install_prefix}/venv/bin/python3"

    # 1. Rewrite pip's long-path POSIX shell trampoline (used when staging tmpdir > 127 chars)
    if _PIP_EXEC_TRAMPOLINE_RE.match(text):
        text = _PIP_EXEC_TRAMPOLINE_RE.sub(target_shebang + "\n", text, count=1)
    elif text.startswith("#!"):
        first_line, sep, rest = text.partition("\n")
        first_stripped = first_line.rstrip("\r")
        match = _SHEBANG_PYTHON_RE.fullmatch(first_stripped)
        if match:
            extra_flags = (match.group(1) or "").strip()
            rewritten_shebang = f"{target_shebang} {extra_flags}" if extra_flags else target_shebang
            text = rewritten_shebang + sep + rest

    # 2. Rewrite activation scripts / residual staging paths inside venv/bin scripts
    target_venv = f"{install_prefix}/venv"
    for variant in venv_path_variants:
        if variant and variant in text:
            text = text.replace(variant, target_venv)
    for variant in staging_variants:
        if variant and variant in text:
            text = text.replace(variant, install_prefix)

    if text != original:
        mode = stat.S_IMODE(script_path.stat().st_mode)
        script_path.write_bytes(text.encode("utf-8"))
        os.chmod(script_path, mode)
        return True
    return False


def _install_relative_python_symlinks(venv_dir: Path, python_exe_name: str) -> int:
    """Point venv/bin/python* to ../../python/bin/<python_exe_name> via relative symlinks."""
    bin_dir = venv_dir / "bin"
    desired_links: dict[str, str] = {python_exe_name: f"../../python/bin/{python_exe_name}"}
    if python_exe_name != "python3":
        desired_links["python3"] = python_exe_name
    desired_links["python"] = "python3"
    count = 0
    for link_name, rel_target in desired_links.items():
        link_path = bin_dir / link_name
        if link_path.exists() or link_path.is_symlink():
            link_path.unlink()
        link_path.symlink_to(rel_target)
        count += 1
    return count


def rewrite_venv_for_prefix(
    venv_dir: str | Path,
    *,
    install_prefix: str = INSTALL_PREFIX,
    staging_root: str | Path | None = None,
) -> dict[str, int]:
    """Make a staged virtualenv relocatable for install_prefix (/opt/vulnparse-pin).

    Rewrites pyvenv.cfg, converts python* entrypoints to relative symlinks targeting
    ../../python/bin/<python3.X>, rewrites all venv/bin/* Python shebangs and activate
    scripts, and fails closed if any staging_root path leaks remain.
    """
    prefix = _validate_install_prefix(install_prefix)
    venv_path = Path(venv_dir)
    if not venv_path.is_dir():
        raise FileNotFoundError(f"Virtualenv directory does not exist: {venv_path}")

    cfg_path = venv_path / "pyvenv.cfg"
    if not cfg_path.is_file():
        raise FileNotFoundError(f"pyvenv.cfg not found in virtualenv: {cfg_path}")

    bin_dir = venv_path / "bin"
    if not bin_dir.is_dir():
        raise FileNotFoundError(f"venv/bin directory not found in virtualenv: {bin_dir}")

    python_exe_name = _detect_python_exe_name(venv_path)
    _rewrite_pyvenv_cfg(cfg_path, prefix, python_exe_name)

    # Convert python* executables/symlinks in venv/bin to relocatable relative symlinks
    # so $ORIGIN/../lib RPATH inside python-build-standalone resolves cleanly at install_prefix.
    symlinks_rewritten = 0
    sibling_python_bin = venv_path.parent / "python" / "bin"
    if sibling_python_bin.is_dir():
        symlinks_rewritten = _install_relative_python_symlinks(venv_path, python_exe_name)
    else:
        # Standalone venv without sibling python/ dir: still convert any absolute staging symlinks
        for entry in sorted(bin_dir.iterdir()):
            if entry.is_symlink():
                raw_target = os.readlink(entry)
                if raw_target.startswith("/") and (
                    (staging_root is not None and str(staging_root) in raw_target)
                    or str(venv_path.parent) in raw_target
                ):
                    target_name = Path(raw_target).name
                    if _PYTHON_BIN_NAME_RE.fullmatch(target_name):
                        entry.unlink()
                        entry.symlink_to(f"../../python/bin/{target_name}")
                        symlinks_rewritten += 1

    # Gather string variants of staging paths to scrub cleanly from scripts/activate files
    venv_path_variants: list[str] = []
    for p in (venv_path, venv_path.resolve()):
        s = str(p)
        if s not in venv_path_variants:
            venv_path_variants.append(s)

    staging_variants: list[str] = []
    if staging_root is not None:
        stage_p = Path(staging_root)
        stage_opt = stage_p / prefix.lstrip("/")
        for p in (stage_opt, stage_opt.resolve(), stage_p, stage_p.resolve()):
            s = str(p)
            if s not in staging_variants:
                staging_variants.append(s)

    # Sort longest first so more specific prefixes are replaced before shorter prefixes
    venv_path_variants.sort(key=len, reverse=True)
    staging_variants.sort(key=len, reverse=True)

    scripts_rewritten = 0
    for entry in sorted(bin_dir.iterdir()):
        if entry.is_symlink() or not entry.is_file():
            continue
        if _rewrite_script_file(entry, prefix, staging_variants, venv_path_variants):
            scripts_rewritten += 1

    # Fail-closed leakage verification: ensure zero staging_root paths remain in pyvenv.cfg or venv/bin/*
    if staging_root is not None:
        check_needles = {str(Path(staging_root)), str(Path(staging_root).resolve())}
        cfg_content = cfg_path.read_text(encoding="utf-8")
        for needle in check_needles:
            if needle and needle in cfg_content:
                raise ValueError(f"Staging path {needle!r} leaked in {cfg_path}")
        for entry in sorted(bin_dir.iterdir()):
            if entry.is_symlink():
                link_target = os.readlink(entry)
                for needle in check_needles:
                    if needle and needle in link_target:
                        raise ValueError(
                            f"Staging path {needle!r} leaked in symlink {entry} -> {link_target!r}"
                        )
            elif entry.is_file():
                raw = entry.read_bytes()
                if raw.startswith(b"\x7fELF") or b"\x00" in raw[:4096]:
                    continue
                try:
                    content = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                for needle in check_needles:
                    if needle and needle in content:
                        raise ValueError(f"Staging path {needle!r} leaked in script {entry}")

    return {
        "symlinks_rewritten": symlinks_rewritten,
        "scripts_rewritten": scripts_rewritten,
    }


def compress_deterministic_gzip(src_bytes: bytes) -> bytes:
    """Compress bytes deterministically with gzip (mtime=0, compresslevel=9)."""
    if not isinstance(src_bytes, (bytes, bytearray)):
        raise TypeError("compress_deterministic_gzip expects bytes")
    return gzip.compress(bytes(src_bytes), compresslevel=9, mtime=0)


def write_posix_wrapper(path: str | Path, *, install_prefix: str = INSTALL_PREFIX) -> Path:
    """Write a relocatable 0755 POSIX /bin/sh entrypoint wrapper isolated with Python -I."""
    prefix = _validate_install_prefix(install_prefix)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    script = (
        "#!/bin/sh\n"
        "set -eu\n"
        f'exec {prefix}/venv/bin/python3 -I -m vulnparse_pin.main "$@"\n'
    )
    target.write_bytes(script.encode("utf-8"))
    os.chmod(target, 0o755)
    return target


def normalize_tree_permissions(root_dir: str | Path) -> dict[str, int]:
    """Normalize directory/file permissions in root_dir without following symlinks.

    Ensures builds run under restrictive umasks (e.g. 0077) remain world-readable/executable
    for non-root users after root installation:
      - directories: 0o755
      - executable regular files (mode & 0o111): 0o755
      - non-executable regular files: 0o644
      - symlinks: skipped cleanly
    """
    root = Path(root_dir)
    root_st = _assert_not_symlink(root, "permission normalization root")
    if root_st is None or not stat.S_ISDIR(root_st.st_mode):
        raise FileNotFoundError(f"Directory not found for permission normalization: {root}")

    counts = {"dirs": 0, "exec_files": 0, "regular_files": 0, "symlinks_skipped": 0}
    os.chmod(root, 0o755)
    counts["dirs"] += 1

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in dirnames:
            dpath = base / dname
            st = os.lstat(dpath)
            if stat.S_ISLNK(st.st_mode):
                counts["symlinks_skipped"] += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                os.chmod(dpath, 0o755)
                counts["dirs"] += 1
                kept_dirs.append(dname)
        # Prevent os.walk from descending into symlinked directories
        dirnames[:] = kept_dirs

        for fname in filenames:
            fpath = base / fname
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                counts["symlinks_skipped"] += 1
                continue
            if stat.S_ISREG(st.st_mode):
                if stat.S_IMODE(st.st_mode) & 0o111:
                    os.chmod(fpath, 0o755)
                    counts["exec_files"] += 1
                else:
                    os.chmod(fpath, 0o644)
                    counts["regular_files"] += 1

    return counts


def _yaml_quote_path(value: str | Path, label: str) -> str:
    raw = str(value)
    _reject_control_chars(raw, label)
    # JSON double-quoted string is a strict subset of YAML 1.2 double-quoted scalar.
    return json.dumps(raw)


def render_nfpm_config(
    *,
    arch: str,
    version: str,
    stage_opt_dir: str | Path,
    wrapper_vpp: str | Path,
    wrapper_vulnparse_pin: str | Path,
    man_vpp_gz: str | Path,
    man_vulnparse_pin_gz: str | Path,
    bash_completion: str | Path,
    zsh_completion: str | Path,
    fish_completion: str | Path,
    license_path: str | Path,
    notice_path: str | Path,
    release: str = "1",
    template_path: Path | None = None,
) -> str:
    """Render packaging/nfpm.yaml.tmpl safely with JSON/YAML-quoted scalars."""
    norm_arch = normalize_arch(arch)
    valid_ver = normalize_nfpm_semver(version)
    valid_rel = validate_release(release)

    tmpl_path = template_path or NFPM_TEMPLATE_PATH
    template = Template(tmpl_path.read_text(encoding="utf-8"))

    mapping = {
        "ARCH": json.dumps(norm_arch),
        "VERSION": json.dumps(valid_ver),
        "RELEASE": json.dumps(valid_rel),
        "STAGE_OPT_DIR": _yaml_quote_path(stage_opt_dir, "stage_opt_dir"),
        "WRAPPER_VPP": _yaml_quote_path(wrapper_vpp, "wrapper_vpp"),
        "WRAPPER_VULNPARSE_PIN": _yaml_quote_path(wrapper_vulnparse_pin, "wrapper_vulnparse_pin"),
        "MAN_VPP_GZ": _yaml_quote_path(man_vpp_gz, "man_vpp_gz"),
        "MAN_VULNPARSE_PIN_GZ": _yaml_quote_path(man_vulnparse_pin_gz, "man_vulnparse_pin_gz"),
        "BASH_COMPLETION": _yaml_quote_path(bash_completion, "bash_completion"),
        "ZSH_COMPLETION": _yaml_quote_path(zsh_completion, "zsh_completion"),
        "FISH_COMPLETION": _yaml_quote_path(fish_completion, "fish_completion"),
        "LICENSE_PATH": _yaml_quote_path(license_path, "license_path"),
        "NOTICE_PATH": _yaml_quote_path(notice_path, "notice_path"),
    }
    return template.substitute(mapping)


def _strip_pycache(root_dir: Path) -> int:
    removed = 0
    for cache_dir in sorted(root_dir.rglob("__pycache__"), reverse=True):
        if cache_dir.is_dir() and not cache_dir.is_symlink():
            shutil.rmtree(cache_dir)
            removed += 1
    return removed


def _run_checked(cmd: Sequence[str], *, cwd: Path | None = None, env: Mapping[str, str] | None = None) -> None:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        env=dict(env) if env is not None else None,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed with exit code {proc.returncode}: {list(cmd)}")


def build_stage_root(
    *,
    stage_root: Path,
    wheel_path: Path,
    arch: str,
    version: str,
    release: str = "1",
    python_tarball: Path | None = None,
    find_links: Path | None = None,
    no_index: bool = False,
    cache_dir: Path | None = None,
    manifest_path: Path | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Path]:
    """Assemble and audit the complete staging root and rendered nfpm.yaml."""
    norm_arch = normalize_arch(arch)
    valid_ver = validate_version(version)
    valid_rel = validate_release(release)
    manifest = load_pin_manifest(manifest_path)

    wheel = wheel_path.resolve()
    if not wheel.is_file() or wheel.suffix != ".whl":
        raise FileNotFoundError(f"Wheel file not found or invalid (.whl expected): {wheel}")

    if no_index and find_links is None:
        raise ValueError("--no-index requires --find-links <dir> (fail-closed offline build policy).")
    if find_links is not None and not find_links.is_dir():
        raise FileNotFoundError(f"--find-links directory does not exist: {find_links}")

    license_path = (repo_root / "LICENSE").resolve()
    notice_path = (repo_root / "NOTICE").resolve()
    for doc_file in (license_path, notice_path):
        if not doc_file.is_file():
            raise FileNotFoundError(f"Required legal document missing: {doc_file}")

    py_pin = manifest["targets"][norm_arch]
    if python_tarball is not None:
        tarball = python_tarball.resolve()
        verify_sha256(tarball, py_pin["sha256"])
    else:
        dl_dir = (cache_dir or (stage_root / "downloads")).resolve()
        tarball = download_verified_artifact(
            py_pin["url"],
            dl_dir / py_pin["filename"],
            py_pin["sha256"],
        )

    stage_st = _assert_not_symlink(stage_root, "stage_root")
    if stage_st is not None and not stat.S_ISDIR(stage_st.st_mode):
        raise ValueError(f"Staging root exists and is not a directory: {stage_root}")
    stage_root.mkdir(parents=True, exist_ok=True)

    # Validate every path component from stage_root down to opt_dir is never a pre-existing symlink
    cur_comp = stage_root
    for part in PurePosixPath(INSTALL_PREFIX.lstrip("/")).parts:
        cur_comp = cur_comp / part
        comp_st = _assert_not_symlink(cur_comp, "staging prefix component")
        if comp_st is not None and not stat.S_ISDIR(comp_st.st_mode):
            raise ValueError(f"Staging prefix component exists and is not a directory: {cur_comp}")

    opt_dir = cur_comp
    if not opt_dir.resolve(strict=False).is_relative_to(stage_root.resolve()):
        raise ValueError(f"Staging prefix directory escapes stage_root: {opt_dir}")
    if opt_dir.exists() and any(opt_dir.iterdir()):
        raise ValueError(f"Staging prefix directory already exists and is non-empty: {opt_dir}")
    opt_dir.mkdir(parents=True, exist_ok=True)

    # Extract verified python-build-standalone archive safely (top-level 'python/' lands at opt_dir/python)
    safe_extract_tar_gz(tarball, opt_dir)
    bundled_python = opt_dir / "python" / "bin" / "python3"
    if not bundled_python.exists():
        raise FileNotFoundError(
            f"Expected bundled interpreter at {bundled_python} after extracting {tarball.name}"
        )

    venv_dir = opt_dir / "venv"
    venv_env = os.environ.copy()
    py_lib_dir = opt_dir / "python" / "lib"
    if py_lib_dir.is_dir():
        existing_ld = venv_env.get("LD_LIBRARY_PATH", "")
        venv_env["LD_LIBRARY_PATH"] = f"{py_lib_dir}:{existing_ld}" if existing_ld else str(py_lib_dir)
    _run_checked([str(bundled_python), "-m", "venv", "--copies", str(venv_dir)], env=venv_env)

    # Convert venv/bin/python* to relative symlinks immediately so $ORIGIN/../lib RPATH
    # in python-build-standalone resolves cleanly without LD_LIBRARY_PATH during pip install.
    _install_relative_python_symlinks(venv_dir, _detect_python_exe_name(venv_dir))

    req_ui = PACKAGING_DIR / "requirements-ui.txt"
    _assert_not_symlink(req_ui, "requirements-ui.txt")
    if not req_ui.is_file():
        raise FileNotFoundError(f"Required hash-locked UI requirements file missing: {req_ui}")

    wheel_abs = wheel.resolve()
    wheel_sha = sha256_file(wheel_abs)
    req_bundle = stage_root / "linux-pkg-reqs.txt"
    _assert_not_symlink(req_bundle, "temporary linux-pkg-reqs.txt")
    req_bundle_text = (
        f"{req_ui.read_text(encoding='utf-8').rstrip()}\n"
        f"{wheel_abs} --hash=sha256:{wheel_sha}\n"
    )
    req_fd = os.open(
        req_bundle,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(req_fd, "w", encoding="utf-8") as fh:
            fh.write(req_bundle_text)
        os.chmod(req_bundle, 0o600)

        venv_python = venv_dir / "bin" / "python3"
        pip_cmd = [
            str(venv_python),
            "-m",
            "pip",
            "install",
            "--no-cache-dir",
            "--disable-pip-version-check",
            "--require-hashes",
            "--only-binary=:all:",
        ]
        if no_index:
            pip_cmd.append("--no-index")
        if find_links is not None:
            pip_cmd.extend(["--find-links", str(find_links.resolve())])
        pip_cmd.extend(["-r", str(req_bundle)])

        pip_env = os.environ.copy()
        pip_env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        if no_index:
            pip_env["PIP_NO_INDEX"] = "1"
        _run_checked(pip_cmd, env=pip_env)
    finally:
        try:
            req_bundle.unlink(missing_ok=True)
        except OSError:
            pass

    # Fail-closed zero-copyleft + Apache-2.0 + textual audit
    audit_venv_zero_copyleft(venv_dir)

    # Strip __pycache__ for smaller, cleaner deterministic packages
    _strip_pycache(venv_dir)

    # Rewrite venv to be cleanly relocatable at /opt/vulnparse-pin
    rewrite_venv_for_prefix(venv_dir, install_prefix=INSTALL_PREFIX, staging_root=stage_root)

    # Normalize permissions under opt_dir so builds under umask 0077 stay usable by non-root users
    normalize_tree_permissions(opt_dir)

    # Generate CLI man pages & shell completions
    cli_assets_dir = stage_root / "cli_assets"
    gca = _import_generate_cli_assets()
    generated = gca.generate_cli_assets(cli_assets_dir, version=valid_ver)

    # Deterministic gzip compression for man pages
    man_vpp_gz = cli_assets_dir / "vpp.1.gz"
    man_vpp_gz.write_bytes(compress_deterministic_gzip(generated["vpp.1"].read_bytes()))
    man_alias_gz = cli_assets_dir / "vulnparse-pin.1.gz"
    man_alias_gz.write_bytes(compress_deterministic_gzip(generated["vulnparse-pin.1"].read_bytes()))

    # POSIX wrappers
    wrappers_dir = stage_root / "wrappers"
    wrapper_vpp = write_posix_wrapper(wrappers_dir / "vpp", install_prefix=INSTALL_PREFIX)
    wrapper_vulnparse_pin = write_posix_wrapper(
        wrappers_dir / "vulnparse-pin",
        install_prefix=INSTALL_PREFIX,
    )

    nfpm_yaml_path = stage_root / "nfpm.yaml"
    nfpm_yaml = render_nfpm_config(
        arch=norm_arch,
        version=valid_ver,
        release=valid_rel,
        stage_opt_dir=opt_dir,
        wrapper_vpp=wrapper_vpp,
        wrapper_vulnparse_pin=wrapper_vulnparse_pin,
        man_vpp_gz=man_vpp_gz,
        man_vulnparse_pin_gz=man_alias_gz,
        bash_completion=generated["vpp.bash"],
        zsh_completion=generated["_vpp"],
        fish_completion=generated["vpp.fish"],
        license_path=license_path,
        notice_path=notice_path,
    )
    nfpm_yaml_path.write_bytes(nfpm_yaml.encode("utf-8"))

    return {
        "stage_root": stage_root,
        "opt_dir": opt_dir,
        "venv_dir": venv_dir,
        "nfpm_yaml": nfpm_yaml_path,
        "wrapper_vpp": wrapper_vpp,
        "wrapper_vulnparse_pin": wrapper_vulnparse_pin,
        "man_vpp_gz": man_vpp_gz,
        "man_vulnparse_pin_gz": man_alias_gz,
    }


def ensure_nfpm_binary(
    *,
    nfpm_bin: Path | None = None,
    work_dir: Path,
    cache_dir: Path | None = None,
    manifest_path: Path | None = None,
) -> Path:
    """Return an explicit --nfpm-bin or download & SHA-256 verify pinned nfpm for host arch."""
    if nfpm_bin is not None:
        resolved = nfpm_bin.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"--nfpm-bin does not exist: {resolved}")
        return resolved

    host_arch = normalize_arch(platform.machine())
    manifest = load_pin_manifest(manifest_path)
    nfpm_pin = manifest["nfpm"]["targets"][host_arch]
    dl_dir = (cache_dir or (work_dir / "downloads")).resolve()
    tarball = download_verified_artifact(
        nfpm_pin["url"],
        dl_dir / nfpm_pin["filename"],
        nfpm_pin["sha256"],
    )
    extract_dir = work_dir / "nfpm_bin"
    safe_extract_tar_gz(tarball, extract_dir)
    candidate = extract_dir / "nfpm"
    if not candidate.is_file():
        raise FileNotFoundError(f"Expected 'nfpm' binary inside {tarball.name}, not found.")
    os.chmod(candidate, 0o755)
    return candidate


def package_with_nfpm(
    *,
    nfpm_bin: Path,
    nfpm_yaml: Path,
    out_dir: Path,
    formats: Sequence[str] = DEFAULT_FORMATS,
) -> list[Path]:
    """Invoke nfpm to build requested Linux package formats (.deb / .rpm) race-safely."""
    out_dir.mkdir(parents=True, exist_ok=True)
    built: list[Path] = []
    for fmt in formats:
        clean_fmt = fmt.strip().lower()
        if clean_fmt not in VALID_FORMATS:
            raise ValueError(f"Unsupported package format {fmt!r}; expected 'deb' or 'rpm'.")
        # Package into an isolated per-invocation temp dir inside out_dir, then atomically replace
        # into out_dir so concurrent builds sharing --out-dir never race or cross-claim artifacts.
        with tempfile.TemporaryDirectory(
            dir=str(out_dir),
            prefix=f".vpp-nfpm-{clean_fmt}-",
        ) as tmp_pkg_dir:
            tmp_dir_path = Path(tmp_pkg_dir)
            _run_checked([
                str(nfpm_bin),
                "package",
                "-f",
                str(nfpm_yaml),
                "-p",
                clean_fmt,
                "-t",
                str(tmp_dir_path),
            ])
            produced = sorted(
                p
                for p in tmp_dir_path.iterdir()
                if p.suffix == f".{clean_fmt}" and not p.is_symlink() and p.is_file()
            )
            if len(produced) != 1:
                raise RuntimeError(
                    f"Expected exactly 1 .{clean_fmt} artifact from nfpm in {tmp_dir_path}, found {len(produced)}"
                )
            final_path = out_dir / produced[0].name
            _assert_not_symlink(final_path, f"package output .{clean_fmt}")
            os.replace(produced[0], final_path)
            built.append(final_path)
    return built


def _default_version() -> str:
    src_str = str(REPO_ROOT / "src")
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    from vulnparse_pin import __version__

    return __version__


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="build_linux_pkg.py",
        description="Build relocatable universal Linux .deb and .rpm packages for VulnParse-Pin.",
    )
    p.add_argument("--wheel", required=True, type=Path, help="Path to built VulnParse-Pin .whl file.")
    p.add_argument("--arch", required=True, help="Target Linux architecture (amd64/x86_64 or arm64/aarch64).")
    p.add_argument("--out-dir", required=True, type=Path, help="Output directory for .deb/.rpm packages.")
    p.add_argument("--version", default=None, help="Package version (defaults to vulnparse_pin.__version__).")
    p.add_argument("--release", default="1", help="Package release number (default: 1).")
    p.add_argument(
        "--formats",
        default="deb,rpm",
        help="Comma-separated nFPM output formats to build (default: deb,rpm).",
    )
    p.add_argument(
        "--python-tarball",
        default=None,
        type=Path,
        help="Optional local python-build-standalone tarball (always SHA-256 verified).",
    )
    p.add_argument(
        "--nfpm-bin",
        default=None,
        type=Path,
        help="Optional path to pre-installed nfpm binary (otherwise downloaded and SHA-256 verified).",
    )
    p.add_argument(
        "--find-links",
        default=None,
        type=Path,
        help="Optional local wheelhouse directory passed to pip --find-links.",
    )
    p.add_argument(
        "--no-index",
        action="store_true",
        default=False,
        help="Disable PyPI index access (requires --find-links; fail-closed).",
    )
    p.add_argument(
        "--cache-dir",
        default=None,
        type=Path,
        help="Optional persistent download cache directory for SHA-256 verified upstream tarballs.",
    )
    p.add_argument(
        "--stage-dir",
        default=None,
        type=Path,
        help="Optional explicit staging directory (defaults to temporary directory).",
    )
    p.add_argument(
        "--stage-only",
        action="store_true",
        default=False,
        help="Assemble and audit the staging root and nfpm.yaml without invoking nfpm.",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli().parse_args(argv)
    version = validate_version(args.version or _default_version())
    formats = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
    if not formats or any(f not in VALID_FORMATS for f in formats):
        raise SystemExit(f"Invalid --formats value: {args.formats!r} (expected deb and/or rpm)")

    if args.stage_dir is not None:
        stage_root = args.stage_dir.resolve()
        staged = build_stage_root(
            stage_root=stage_root,
            wheel_path=args.wheel,
            arch=args.arch,
            version=version,
            release=args.release,
            python_tarball=args.python_tarball,
            find_links=args.find_links,
            no_index=args.no_index,
            cache_dir=args.cache_dir,
        )
        if not args.stage_only:
            nfpm_bin = ensure_nfpm_binary(
                nfpm_bin=args.nfpm_bin,
                work_dir=stage_root,
                cache_dir=args.cache_dir,
            )
            built = package_with_nfpm(
                nfpm_bin=nfpm_bin,
                nfpm_yaml=staged["nfpm_yaml"],
                out_dir=args.out_dir.resolve(),
                formats=formats,
            )
            for pkg in built:
                print(f"built {pkg}")
        else:
            print(f"staged {staged['nfpm_yaml']}")
        return 0

    with tempfile.TemporaryDirectory(prefix="vpp-linux-pkg-") as tmp_dir:
        stage_root = Path(tmp_dir)
        staged = build_stage_root(
            stage_root=stage_root,
            wheel_path=args.wheel,
            arch=args.arch,
            version=version,
            release=args.release,
            python_tarball=args.python_tarball,
            find_links=args.find_links,
            no_index=args.no_index,
            cache_dir=args.cache_dir,
        )
        if not args.stage_only:
            nfpm_bin = ensure_nfpm_binary(
                nfpm_bin=args.nfpm_bin,
                work_dir=stage_root,
                cache_dir=args.cache_dir,
            )
            built = package_with_nfpm(
                nfpm_bin=nfpm_bin,
                nfpm_yaml=staged["nfpm_yaml"],
                out_dir=args.out_dir.resolve(),
                formats=formats,
            )
            for pkg in built:
                print(f"built {pkg}")
        else:
            print(f"staged {staged['nfpm_yaml']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
