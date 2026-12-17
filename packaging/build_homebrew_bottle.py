# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Build relocatable Homebrew bottles and safely render Formula/vulnparse-pin.rb."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import email.parser
import email.policy
import gzip
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE_PATH = Path(__file__).resolve().parent / "Formula" / "vulnparse-pin.rb.tmpl"

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
HTTPS_URL_RE = re.compile(r"^https://[A-Za-z0-9._~:/?@!$&()+,;=%-]+\Z")
_DIST_NAME_NORM_RE = re.compile(r"[-_.]+")
FORBIDDEN_LICENSE_RE = re.compile(
    r"(agpl|lgpl|gpl|affero|general\s+public\s+license)",
    re.IGNORECASE,
)
UNREPLACED_PLACEHOLDER_RE = re.compile(r"__[A-Z0-9_]+__")

ORDERED_BOTTLE_TAGS: tuple[str, ...] = (
    "arm64_sequoia",
    "arm64_sonoma",
    "x86_64_linux",
    "arm64_linux",
)
ALLOWED_BOTTLE_TAGS: frozenset[str] = frozenset(ORDERED_BOTTLE_TAGS)


def validate_version(version: str) -> str:
    if not version or not VERSION_RE.match(version):
        raise ValueError(f"Invalid semantic version: {version!r}")
    return version


def validate_bottle_tag(tag: str) -> str:
    if tag not in ALLOWED_BOTTLE_TAGS:
        raise ValueError(
            f"Unsupported Homebrew bottle tag {tag!r}; allowed: {list(ORDERED_BOTTLE_TAGS)}"
        )
    return tag


def expected_release_bottle_filename(formula_name: str, version: str, bottle_tag: str) -> str:
    """Return the single-hyphen filename Homebrew Bottle::Filename#url_encode fetches from GitHub Releases."""
    validate_version(version)
    validate_bottle_tag(bottle_tag)
    if formula_name != "vulnparse-pin":
        raise ValueError(f"Unsupported formula_name: {formula_name!r}")
    return f"{formula_name}-{version}.{bottle_tag}.bottle.tar.gz"


def validate_sha256(digest: str, label: str = "sha256") -> str:
    if not digest or not SHA256_RE.match(digest):
        raise ValueError(f"Invalid {label} (expected 64 lowercase hex chars): {digest!r}")
    return digest


def _validate_ruby_safe_string(value: str, label: str) -> str:
    """Reject Ruby string breakout, interpolation, quotes, backslashes, and control chars."""
    if not value:
        raise ValueError(f"{label} must not be empty")
    forbidden_chars = ('"', "'", "\\", "#", "`", "\n", "\r", "\x00", ";")
    for ch in forbidden_chars:
        if ch in value:
            raise ValueError(f"Forbidden Ruby injection character {ch!r} in {label}: {value!r}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(f"Control character forbidden in {label}: {value!r}")
    return value


def validate_sdist_url(url: str) -> str:
    _validate_ruby_safe_string(url, "sdist_url")
    if not HTTPS_URL_RE.match(url):
        raise ValueError(f"sdist_url must be a clean https:// URL without unsafe chars: {url!r}")
    return url


def _normalize_dist_name(name: str) -> str:
    return _DIST_NAME_NORM_RE.sub("-", name.strip()).lower()


def _assert_not_symlink_output(path: Path, label: str) -> None:
    """Fail closed via os.lstat if output file path (including dangling symlinks) is a symlink or non-regular."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ValueError(f"Cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to write to symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Expected regular file path for {label}: {path}")


def _assert_not_symlink_dir_if_exists(path: Path, label: str) -> None:
    """Fail closed via os.lstat if an existing directory path (including dangling symlinks) is a symlink."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ValueError(f"Cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected directory for {label}: {path}")


def audit_libexec_licenses(libexec_dir: Path, *, require_textual: bool = False) -> int:
    """Audit all *.dist-info/METADATA headers inside libexec_dir for zero copyleft and Apache-2.0 vpp."""
    st_lib = os.lstat(libexec_dir)
    if stat.S_ISLNK(st_lib.st_mode) or not stat.S_ISDIR(st_lib.st_mode):
        raise ValueError(f"libexec_dir must be a real non-symlink directory: {libexec_dir}")

    checked = 0
    vpp_count = 0
    vpp_apache2 = False
    saw_textual = False

    for dirpath, dirnames, filenames in os.walk(libexec_dir, followlinks=False):
        current = Path(dirpath)
        for dname in dirnames:
            dpath = current / dname
            if dpath.is_symlink():
                raise ValueError(f"Symlink directory forbidden inside libexec: {dpath}")
        for fname in filenames:
            fpath = current / fname
            if fpath.is_symlink():
                raise ValueError(f"Symlink file forbidden inside libexec: {fpath}")
        if current.name.endswith(".dist-info") and "METADATA" in filenames:
            meta_path = current / "METADATA"
            st = os.lstat(meta_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Invalid METADATA entry inside libexec: {meta_path}")
            try:
                raw = meta_path.read_text(encoding="utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"Undecodable non-UTF-8 METADATA file inside libexec (fail-closed): {meta_path}: {exc}"
                ) from exc
            msg = email.parser.HeaderParser(policy=email.policy.compat32).parsestr(raw)
            for hdr_name in ("License", "License-Expression", "Classifier", "License-File"):
                for hdr_val in msg.get_all(hdr_name, []):
                    if FORBIDDEN_LICENSE_RE.search(hdr_val):
                        raise ValueError(
                            f"Forbidden copyleft license detected in {hdr_name} header of bottle dependency metadata: {meta_path}"
                        )
            dist_name = (msg.get("Name") or "").strip() or current.name
            norm_name = _normalize_dist_name(dist_name)
            if norm_name == "vulnparse-pin":
                vpp_count += 1
                declared = [
                    v.strip()
                    for v in (*msg.get_all("License-Expression", []), *msg.get_all("License", []))
                    if v.strip()
                ]
                if any(lic == "Apache-2.0" for lic in declared):
                    vpp_apache2 = True
            if norm_name == "textual":
                saw_textual = True
            checked += 1

    if checked == 0:
        raise ValueError(
            f"No .dist-info/METADATA files found inside libexec directory {libexec_dir}; refusing blind pass."
        )
    if vpp_count == 0:
        raise ValueError(
            "Bottle libexec audit failed: 'vulnparse-pin' distribution metadata not found."
        )
    if vpp_count > 1:
        raise ValueError(
            f"Bottle libexec audit failed: expected exactly 1 'vulnparse-pin' dist-info, found {vpp_count}."
        )
    if not vpp_apache2:
        raise ValueError(
            "Bottle libexec audit failed: 'vulnparse-pin' METADATA headers missing Apache-2.0 license declaration."
        )
    if require_textual and not saw_textual:
        raise ValueError(
            "Bottle libexec audit failed: 'textual' ([ui] extra) is not installed in bottle libexec."
        )
    return checked


def _posix_wrapper_script(prog_name: str) -> bytes:
    """Return a 0o755 relocatable POSIX sh wrapper for Homebrew bottle bin/<prog>."""
    if prog_name not in ("vpp", "vulnparse-pin"):
        raise ValueError(f"Unexpected wrapper program name: {prog_name!r}")
    script = f"""#!/bin/sh
set -eu

SELF="$0"
while [ -L "$SELF" ]; do
  LINK_DIR="$(CDPATH='' cd -- "$(dirname -- "$SELF")" && pwd -P)"
  LINK_TARGET="$(readlink "$SELF")"
  case "$LINK_TARGET" in
    /*) SELF="$LINK_TARGET" ;;
    *)  SELF="${{LINK_DIR}}/${{LINK_TARGET}}" ;;
  esac
done

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$SELF")" && pwd -P)"
CELLAR_PREFIX="$(CDPATH='' cd -- "${{SCRIPT_DIR}}/.." && pwd -P)"
BREW_PREFIX="$(CDPATH='' cd -- "${{CELLAR_PREFIX}}/../../.." && pwd -P)"

PYTHON_BIN=""
for candidate in \\
  "${{CELLAR_PREFIX}}/libexec/bin/python3.12" \\
  "${{CELLAR_PREFIX}}/libexec/bin/python3" \\
  "${{HOMEBREW_PREFIX:+${{HOMEBREW_PREFIX}}/opt/python@3.12/bin/python3.12}}" \\
  "${{BREW_PREFIX}}/opt/python@3.12/bin/python3.12" \\
  "/opt/homebrew/opt/python@3.12/bin/python3.12" \\
  "/usr/local/opt/python@3.12/bin/python3.12" \\
  "/home/linuxbrew/.linuxbrew/opt/python@3.12/bin/python3.12"
do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    PYTHON_BIN="$candidate"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  if command -v python3.12 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3.12)"
  else
    echo "ERROR: Homebrew python@3.12 interpreter not found for {prog_name}" >&2
    exit 1
  fi
fi

exec "${{PYTHON_BIN}}" -I "${{CELLAR_PREFIX}}/libexec/_vpp_launcher.py" "{prog_name}" "$@"
"""
    return script.encode("utf-8")


def _launcher_script() -> bytes:
    """Small stdlib-only Python entrypoint isolated from ambient PYTHONPATH."""
    code = """# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley
from pathlib import Path
import sys

_LIBEXEC = Path(__file__).resolve().parent
for _candidate in (
    _LIBEXEC / "site-packages",
    _LIBEXEC / "lib" / "python3.12" / "site-packages",
    _LIBEXEC,
):
    if _candidate.is_dir():
        _cand_str = str(_candidate)
        if _cand_str not in sys.path:
            sys.path.insert(0, _cand_str)

if len(sys.argv) < 2:
    raise SystemExit("Missing program name argument")

_prog = sys.argv[1]
sys.argv = [_prog, *sys.argv[2:]]

from vulnparse_pin.main import main

raise SystemExit(main())
"""
    return code.encode("utf-8")


def _resolve_cli_assets_in_dir(base: Path) -> dict[str, Path]:
    """Locate generated man pages and shell completions inside an existing directory."""
    st = os.lstat(base)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"cli_assets_dir must be a real directory: {base}")

    def _find_first(candidates: Sequence[Path], label: str) -> Path:
        for cand in candidates:
            if cand.exists():
                st_c = os.lstat(cand)
                if stat.S_ISLNK(st_c.st_mode) or not stat.S_ISREG(st_c.st_mode):
                    raise ValueError(f"CLI asset {label} must be a regular non-symlink file: {cand}")
                return cand
        raise FileNotFoundError(
            f"Missing required CLI asset {label}; searched {[str(c) for c in candidates]}"
        )

    return {
        "man_vpp": _find_first(
            [base / "vpp.1", base / "man" / "vpp.1", base / "share" / "man" / "man1" / "vpp.1"],
            "vpp.1",
        ),
        "man_vpp_long": _find_first(
            [
                base / "vulnparse-pin.1",
                base / "man" / "vulnparse-pin.1",
                base / "share" / "man" / "man1" / "vulnparse-pin.1",
            ],
            "vulnparse-pin.1",
        ),
        "bash": _find_first(
            [
                base / "vpp.bash",
                base / "completions" / "vpp.bash",
                base / "completions" / "vpp",
                base / "etc" / "bash_completion.d" / "vpp",
            ],
            "bash completion",
        ),
        "zsh": _find_first(
            [
                base / "_vpp",
                base / "completions" / "_vpp",
                base / "share" / "zsh" / "site-functions" / "_vpp",
            ],
            "zsh completion",
        ),
        "fish": _find_first(
            [
                base / "vpp.fish",
                base / "completions" / "vpp.fish",
                base / "share" / "fish" / "vendor_completions.d" / "vpp.fish",
            ],
            "fish completion",
        ),
    }


def _load_cli_assets_bytes(cli_assets_dir: Path | None, version: str) -> dict[str, bytes]:
    """Load required CLI man pages and completion files as bytes (generating lazily if omitted)."""
    if cli_assets_dir is None:
        with tempfile.TemporaryDirectory(prefix="vpp-cli-assets-") as tmp:
            gen_dir = Path(tmp)
            pkg_dir = str(Path(__file__).resolve().parent)
            if pkg_dir not in sys.path:
                sys.path.insert(0, pkg_dir)
            gen_mod = importlib.import_module("generate_cli_assets")
            if hasattr(gen_mod, "generate_cli_assets"):
                gen_mod.generate_cli_assets(gen_dir, version=version)
            elif hasattr(gen_mod, "main"):
                rc = gen_mod.main(["--out-dir", str(gen_dir), "--version", version])
                if rc != 0:
                    raise RuntimeError(f"generate_cli_assets.main failed with rc={rc}")
            else:
                raise RuntimeError("packaging/generate_cli_assets.py exposes no known entrypoint")
            paths = _resolve_cli_assets_in_dir(gen_dir)
            return {k: p.read_bytes() for k, p in paths.items()}

    paths = _resolve_cli_assets_in_dir(cli_assets_dir)
    return {k: p.read_bytes() for k, p in paths.items()}


def _add_bytes_to_tar(
    tf: tarfile.TarFile,
    arcname: str,
    data: bytes,
    *,
    mode: int = 0o644,
) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tf.addfile(info, io.BytesIO(data))


def _build_install_receipt(version: str, bottle_tag: str, *, build_timestamp: int | None = None) -> bytes:
    if build_timestamp is None:
        sde = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        if sde.isdigit():
            ts = int(sde)
        else:
            ts = int(datetime.now(timezone.utc).timestamp())
    else:
        ts = int(build_timestamp)
    receipt = {
        "homebrew_version": "4.4.0",
        "used_options": [],
        "unused_options": [],
        "built_as_bottle": True,
        "poured_from_bottle": False,
        "loaded_from_api": False,
        "installed_as_dependency": False,
        "installed_on_request": True,
        "changed_files": [],
        "time": ts,
        "source_modified_time": 0,
        "stdlib": None,
        "runtime_dependencies": [
            {
                "full_name": "python@3.12",
                "declared_directly": True,
            }
        ],
        "source": {
            "spec": "stable",
            "versions": {
                "stable": version,
                "head": None,
                "version_scheme": 0,
            },
            "tap": "qt-ashley/tap-vpp",
            "bottle_tag": bottle_tag,
        },
    }
    return (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")


def build_bottle_tarball(
    *,
    version: str,
    bottle_tag: str,
    libexec_dir: Path,
    out_dir: Path,
    cli_assets_dir: Path | None = None,
    repo_root: Path = REPO_ROOT,
    formula_name: str = "vulnparse-pin",
    metadata_out: Path | None = None,
    require_textual: bool = False,
) -> dict[str, Any]:
    """Package a deterministic Homebrew bottle .tar.gz and return path + sha256 metadata."""
    validate_version(version)
    validate_bottle_tag(bottle_tag)
    if formula_name != "vulnparse-pin":
        raise ValueError(f"Unsupported formula_name: {formula_name!r}")

    st_lib = os.lstat(libexec_dir)
    if stat.S_ISLNK(st_lib.st_mode) or not stat.S_ISDIR(st_lib.st_mode):
        raise ValueError(f"libexec_dir must be a real non-symlink directory: {libexec_dir}")

    audited_dists = audit_libexec_licenses(libexec_dir, require_textual=require_textual)

    license_path = repo_root / "LICENSE"
    notice_path = repo_root / "NOTICE"
    for req_name, req_path in (("LICENSE", license_path), ("NOTICE", notice_path)):
        st_req = os.lstat(req_path)
        if stat.S_ISLNK(st_req.st_mode) or not stat.S_ISREG(st_req.st_mode):
            raise ValueError(f"Required {req_name} file must be a regular non-symlink file: {req_path}")

    cli_assets = _load_cli_assets_bytes(cli_assets_dir, version)

    _assert_not_symlink_dir_if_exists(out_dir, "out_dir")
    out_dir.mkdir(parents=True, exist_ok=True)

    bottle_filename = expected_release_bottle_filename(formula_name, version, bottle_tag)
    bottle_path = out_dir / bottle_filename
    _assert_not_symlink_output(bottle_path, "bottle_path")
    if metadata_out is not None:
        _assert_not_symlink_dir_if_exists(metadata_out.parent, "metadata_out directory")
        _assert_not_symlink_output(metadata_out, "metadata_out")
    root_prefix = f"{formula_name}/{version}"

    # Collect libexec files deterministically (excluding bytecode caches and symlinks)
    libexec_files: list[tuple[str, Path, int]] = []
    for dirpath, dirnames, filenames in os.walk(libexec_dir, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for dname in dirnames:
            dpath = current / dname
            if dpath.is_symlink():
                raise ValueError(f"Symlink directory forbidden inside libexec: {dpath}")
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            fpath = current / fname
            st_f = os.lstat(fpath)
            if stat.S_ISLNK(st_f.st_mode):
                raise ValueError(f"Symlink file forbidden inside libexec: {fpath}")
            if not stat.S_ISREG(st_f.st_mode):
                raise ValueError(f"Non-regular file forbidden inside libexec: {fpath}")
            rel = fpath.relative_to(libexec_dir).as_posix()
            if rel == "_vpp_launcher.py" or ".." in rel.split("/"):
                raise ValueError(f"Reserved or unsafe relative path inside libexec: {rel!r}")
            mode = 0o755 if (st_f.st_mode & 0o111) else 0o644
            libexec_files.append((f"{root_prefix}/libexec/{rel}", fpath, mode))

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        _add_bytes_to_tar(tf, f"{root_prefix}/bin/vpp", _posix_wrapper_script("vpp"), mode=0o755)
        _add_bytes_to_tar(
            tf,
            f"{root_prefix}/bin/vulnparse-pin",
            _posix_wrapper_script("vulnparse-pin"),
            mode=0o755,
        )
        _add_bytes_to_tar(
            tf,
            f"{root_prefix}/libexec/_vpp_launcher.py",
            _launcher_script(),
            mode=0o644,
        )
        for arcname, fpath, mode in sorted(libexec_files, key=lambda item: item[0]):
            _add_bytes_to_tar(tf, arcname, fpath.read_bytes(), mode=mode)

        _add_bytes_to_tar(tf, f"{root_prefix}/share/man/man1/vpp.1", cli_assets["man_vpp"], mode=0o644)
        _add_bytes_to_tar(
            tf,
            f"{root_prefix}/share/man/man1/vulnparse-pin.1",
            cli_assets["man_vpp_long"],
            mode=0o644,
        )
        _add_bytes_to_tar(tf, f"{root_prefix}/etc/bash_completion.d/vpp", cli_assets["bash"], mode=0o644)
        _add_bytes_to_tar(
            tf,
            f"{root_prefix}/etc/bash_completion.d/vulnparse-pin",
            cli_assets["bash"],
            mode=0o644,
        )
        _add_bytes_to_tar(tf, f"{root_prefix}/share/zsh/site-functions/_vpp", cli_assets["zsh"], mode=0o644)
        _add_bytes_to_tar(
            tf,
            f"{root_prefix}/share/fish/vendor_completions.d/vpp.fish",
            cli_assets["fish"],
            mode=0o644,
        )
        _add_bytes_to_tar(tf, f"{root_prefix}/LICENSE", license_path.read_bytes(), mode=0o644)
        _add_bytes_to_tar(tf, f"{root_prefix}/NOTICE", notice_path.read_bytes(), mode=0o644)
        _add_bytes_to_tar(
            tf,
            f"{root_prefix}/INSTALL_RECEIPT.json",
            _build_install_receipt(version, bottle_tag),
            mode=0o644,
        )

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(tar_buf.getvalue())

    bottle_bytes = gz_buf.getvalue()
    _assert_not_symlink_output(bottle_path, "bottle_path")
    bottle_path.write_bytes(bottle_bytes)
    digest = hashlib.sha256(bottle_bytes).hexdigest()

    result = {
        "formula": formula_name,
        "version": version,
        "tag": bottle_tag,
        "filename": bottle_filename,
        "path": str(bottle_path),
        "sha256": digest,
        "size": len(bottle_bytes),
        "audited_distributions": audited_dists,
    }
    if metadata_out is not None:
        _assert_not_symlink_dir_if_exists(metadata_out.parent, "metadata_out directory")
        _assert_not_symlink_output(metadata_out, "metadata_out")
        metadata_out.parent.mkdir(parents=True, exist_ok=True)
        metadata_out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def render_formula(
    *,
    version: str,
    sdist_url: str,
    sdist_sha256: str,
    bottle_sha256s: Mapping[str, str],
    template_path: Path = DEFAULT_TEMPLATE_PATH,
) -> str:
    """Safely render Formula/vulnparse-pin.rb rejecting any Ruby injection or invalid digests."""
    clean_version = validate_version(version)
    _validate_ruby_safe_string(clean_version, "version")
    clean_url = validate_sdist_url(sdist_url)
    clean_sdist_sha = validate_sha256(sdist_sha256, "sdist_sha256")

    if not bottle_sha256s:
        raise ValueError("At least one bottle SHA-256 entry is required")

    validated_bottles: dict[str, str] = {}
    for tag, digest in bottle_sha256s.items():
        clean_tag = validate_bottle_tag(tag)
        _validate_ruby_safe_string(clean_tag, "bottle_tag")
        clean_digest = validate_sha256(digest, f"bottle_sha256[{clean_tag}]")
        validated_bottles[clean_tag] = clean_digest

    bottle_lines = [
        f'    sha256 cellar: :any_skip_relocation, {tag}: "{validated_bottles[tag]}"'
        for tag in ORDERED_BOTTLE_TAGS
        if tag in validated_bottles
    ]

    st_tpl = os.lstat(template_path)
    if stat.S_ISLNK(st_tpl.st_mode) or not stat.S_ISREG(st_tpl.st_mode):
        raise ValueError(f"Template path must be a regular non-symlink file: {template_path}")

    rendered = template_path.read_text(encoding="utf-8")
    rendered = rendered.replace("__VERSION__", clean_version)
    rendered = rendered.replace("__SDIST_URL__", clean_url)
    rendered = rendered.replace("__SDIST_SHA256__", clean_sdist_sha)
    rendered = rendered.replace("__BOTTLE_SHA256_LINES__", "\n".join(bottle_lines))

    leftover = UNREPLACED_PLACEHOLDER_RE.findall(rendered)
    if leftover:
        raise ValueError(f"Unreplaced template placeholder(s) remaining: {leftover}")

    return rendered


_FORMULA_ROOT_URL_RE = re.compile(r'^\s*root_url\s+"([^"]+)"\s*$', re.MULTILINE)
_FORMULA_BOTTLE_SHA_RE = re.compile(
    r'^\s*sha256\s+cellar:\s+:any_skip_relocation,\s+([a-z0-9_]+):\s+"([0-9a-f]{64})"\s*$',
    re.MULTILINE,
)


def verify_rendered_formula_assets(
    *,
    formula_text: str,
    bottle_dir: Path,
    version: str,
    formula_name: str = "vulnparse-pin",
) -> int:
    """Verify every bottle declared in a rendered formula exists in bottle_dir with single-hyphen GitHub Releases name & matching SHA-256."""
    clean_version = validate_version(version)
    if formula_name != "vulnparse-pin":
        raise ValueError(f"Unsupported formula_name: {formula_name!r}")

    st_dir = os.lstat(bottle_dir)
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise ValueError(f"bottle_dir must be a real non-symlink directory: {bottle_dir}")

    root_match = _FORMULA_ROOT_URL_RE.search(formula_text)
    if not root_match:
        raise ValueError("Rendered formula is missing bottle root_url declaration")
    root_url = root_match.group(1).strip()
    validate_sdist_url(root_url)
    root_host = (urlparse(root_url).hostname or "").lower()
    if root_host == "ghcr.io" or root_host.endswith(".ghcr.io"):
        raise ValueError(
            f"Unexpected GHCR root_url {root_url!r}; single-hyphen GitHub Releases bottle check does not apply"
        )

    matches = _FORMULA_BOTTLE_SHA_RE.findall(formula_text)
    if not matches:
        raise ValueError("Rendered formula contains no bottle sha256 entries to verify")

    seen_tags: set[str] = set()
    for tag, expected_sha in matches:
        clean_tag = validate_bottle_tag(tag)
        if clean_tag in seen_tags:
            raise ValueError(f"Duplicate bottle tag in rendered formula: {clean_tag!r}")
        seen_tags.add(clean_tag)

        legacy_double_hyphen = bottle_dir / f"{formula_name}--{clean_version}.{clean_tag}.bottle.tar.gz"
        if os.path.lexists(legacy_double_hyphen):
            raise ValueError(
                f"Legacy double-hyphen bottle filename {legacy_double_hyphen.name!r} detected in {bottle_dir}; "
                "Homebrew Bottle::Filename#url_encode fetches single-hyphen filenames from GitHub Releases "
                "(double-hyphen assets return HTTP 404)."
            )

        expected_name = expected_release_bottle_filename(formula_name, clean_version, clean_tag)
        bottle_file = bottle_dir / expected_name
        try:
            st_file = os.lstat(bottle_file)
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Expected Homebrew release bottle asset missing from {bottle_dir}: {expected_name}"
            ) from exc
        if stat.S_ISLNK(st_file.st_mode):
            raise ValueError(f"Symlink bottle asset forbidden in {bottle_dir}: {bottle_file}")
        if not stat.S_ISREG(st_file.st_mode):
            raise ValueError(f"Expected regular file for bottle asset in {bottle_dir}: {bottle_file}")

        actual_sha = hashlib.sha256(bottle_file.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(
                f"Bottle SHA-256 mismatch for {expected_name}: expected {expected_sha}, got {actual_sha}"
            )

    return len(seen_tags)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build Homebrew bottles and render Formula/vulnparse-pin.rb."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    b_cmd = sub.add_parser("build", help="Build a Homebrew bottle tarball.")
    b_cmd.add_argument("--version", required=True)
    b_cmd.add_argument("--bottle-tag", required=True)
    b_cmd.add_argument("--libexec-dir", type=Path, required=True)
    b_cmd.add_argument("--out-dir", type=Path, required=True)
    b_cmd.add_argument("--cli-assets-dir", type=Path, default=None)
    b_cmd.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    b_cmd.add_argument("--metadata-out", type=Path, default=None)

    r_cmd = sub.add_parser("render-formula", help="Render Formula/vulnparse-pin.rb from template.")
    r_cmd.add_argument("--version", required=True)
    r_cmd.add_argument("--sdist-url", required=True)
    r_cmd.add_argument("--sdist-sha256", required=True)
    r_cmd.add_argument(
        "--bottle-sha256",
        action="append",
        default=[],
        help="Bottle digest in TAG=SHA256 format (repeatable).",
    )
    r_cmd.add_argument(
        "--bottle-metadata-dir",
        type=Path,
        default=None,
        help="Directory containing bottle-*.json metadata files produced by `build`.",
    )
    r_cmd.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE_PATH)
    r_cmd.add_argument(
        "--verify-bottle-dir",
        type=Path,
        default=None,
        help="Verify rendered formula bottle URLs and SHA-256 digests against built bottle tarballs in this directory.",
    )
    r_cmd.add_argument("--out", type=Path, required=True)

    args = parser.parse_args(argv)

    if args.command == "build":
        res = build_bottle_tarball(
            version=args.version,
            bottle_tag=args.bottle_tag,
            libexec_dir=args.libexec_dir,
            out_dir=args.out_dir,
            cli_assets_dir=args.cli_assets_dir,
            repo_root=args.repo_root,
            metadata_out=args.metadata_out,
            require_textual=True,
        )
        print(f"Built bottle {res['filename']} (sha256={res['sha256']})")
        return 0

    if args.command == "render-formula":
        bottles: dict[str, str] = {}
        if args.bottle_metadata_dir is not None:
            st_md = os.lstat(args.bottle_metadata_dir)
            if stat.S_ISLNK(st_md.st_mode) or not stat.S_ISDIR(st_md.st_mode):
                raise ValueError(f"bottle_metadata_dir must be a real directory: {args.bottle_metadata_dir}")
            for meta_file in sorted(args.bottle_metadata_dir.glob("*.json")):
                st_mf = os.lstat(meta_file)
                if stat.S_ISLNK(st_mf.st_mode) or not stat.S_ISREG(st_mf.st_mode):
                    raise ValueError(f"Symlink metadata file forbidden: {meta_file}")
                payload = json.loads(meta_file.read_text(encoding="utf-8"))
                tag = str(payload["tag"])
                sha = str(payload["sha256"])
                if "filename" in payload:
                    expected_fn = expected_release_bottle_filename("vulnparse-pin", args.version, tag)
                    actual_fn = str(payload["filename"])
                    if actual_fn != expected_fn:
                        raise ValueError(
                            f"Bottle metadata filename mismatch in {meta_file.name}: "
                            f"got {actual_fn!r}, expected single-hyphen GitHub Releases filename {expected_fn!r}"
                        )
                if tag in bottles and bottles[tag] != sha:
                    raise ValueError(f"Conflicting SHA-256 for bottle tag {tag}")
                bottles[tag] = sha

        for item in args.bottle_sha256:
            if "=" not in item:
                raise ValueError(f"Expected TAG=SHA256, got: {item!r}")
            tag, sha = item.split("=", 1)
            bottles[tag.strip()] = sha.strip()

        rendered = render_formula(
            version=args.version,
            sdist_url=args.sdist_url,
            sdist_sha256=args.sdist_sha256,
            bottle_sha256s=bottles,
            template_path=args.template,
        )
        if args.verify_bottle_dir is not None:
            verify_rendered_formula_assets(
                formula_text=rendered,
                bottle_dir=args.verify_bottle_dir,
                version=args.version,
            )
        _assert_not_symlink_dir_if_exists(args.out.parent, "formula output directory")
        _assert_not_symlink_output(args.out, "formula output path")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Rendered Homebrew formula to {args.out}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
