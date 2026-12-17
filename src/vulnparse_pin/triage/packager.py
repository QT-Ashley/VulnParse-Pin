# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Hardened artifact ingestion, TriageEvidenceManifest@1.0 packager, and cryptographic verifier."""

from __future__ import annotations

from datetime import datetime, timezone
import errno
import gzip
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple, Union
import unicodedata
import zipfile
import zlib

from jinja2 import Environment, PackageLoader, select_autoescape

from vulnparse_pin import __version__
from vulnparse_pin.io.pfhandler import PermFileHandler, _UMASK_LOCK
from vulnparse_pin.triage.analyzer import (
    VERDICT_CLEAN,
    VERDICT_INCONCLUSIVE,
    VERDICT_SUSPICIOUS,
    analyze_target_artifacts,
)
from vulnparse_pin.triage.playbook_loader import (
    _reject_hardlinked_regular_file,
    _stat_regular_before_open,
    check_no_symlinks_or_loops,
    load_builtin_playbooks,
    resolve_collector_filename,
    safe_read_regular_bytes,
    validate_playbook,
)
from vulnparse_pin.triage.script_compiler import (
    _safe_atomic_write_bytes,
    compile_triage_plan_kit_blobs,
    make_safe_asset_slug,
)
from vulnparse_pin.utils.prompt_sanitization import sanitize_untrusted_text


TRIAGE_EVIDENCE_SCHEMA_VERSION = "TriageEvidenceManifest@1.0"
TRIAGE_HMAC_ENV = "VP_TRIAGE_HMAC_KEY"

MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_EXTRACTED_BYTES = 1024 * 1024 * 1024
MAX_COMPRESSION_RATIO = 25.0
MAX_ARCHIVE_MEMBERS = 4096
_MAX_SEALED_BUNDLE_FILES = MAX_ARCHIVE_MEMBERS + 64
MIN_RATIO_CHECK_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
_COPY_CHUNK_BYTES = 64 * 1024

VALID_FAIL_ON_MODES: FrozenSet[str] = frozenset({"tamper", "suspicious", "inconclusive"})
VALID_VERDICTS: FrozenSet[str] = frozenset(
    {VERDICT_CLEAN, VERDICT_SUSPICIOUS, VERDICT_INCONCLUSIVE}
)

_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SHA256SUMS_LINE_RE = re.compile(r"\A([0-9a-f]{64})  ([^\r\n\x00]+)\Z")
_SAFE_FLAT_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:")
_HANDOFF_ID_RE = re.compile(r"\Ahof_v1_[0-9a-f]{16}\Z")


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not permitted: {token!r}")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _canonical_manifest_body_bytes(manifest: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "integrity"}
    return _canonical_json_bytes(body)


def _strip_sha256_prefix(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("sha256:"):
        s = s[7:]
    return s


def _normalize_mac_key_bytes(raw_key: Optional[Union[str, bytes]]) -> Optional[bytes]:
    if raw_key is None:
        return None
    if isinstance(raw_key, bytes):
        if not raw_key:
            raise ValueError("HMAC signing key must not be empty.")
        return raw_key
    if isinstance(raw_key, str):
        if not raw_key:
            raise ValueError("HMAC signing key must not be empty.")
        return raw_key.encode("utf-8")
    raise ValueError(f"HMAC signing key must be str or bytes, got {type(raw_key).__name__}.")


def is_triage_evidence_manifest_dict(data: Any) -> bool:
    """Return True iff ``data`` is a dict declaring ``TriageEvidenceManifest@1.0``."""
    return isinstance(data, dict) and data.get("schema_version") == TRIAGE_EVIDENCE_SCHEMA_VERSION


def _validate_manifest_schema(manifest: Dict[str, Any]) -> None:
    """Validate TriageEvidenceManifest@1.0 strictly against canonical JSON Schema."""
    from vulnparse_pin.utils import schema_validate as _sv

    fn = getattr(_sv, "validate_triage_evidence_manifest_schema", None)
    if callable(fn):
        fn(manifest)
    elif not is_triage_evidence_manifest_dict(manifest):
        raise ValueError(
            f"Invalid manifest schema_version {manifest.get('schema_version')!r}; "
            f"expected {TRIAGE_EVIDENCE_SCHEMA_VERSION!r}."
        )


def _validate_archive_member_relpath(raw_name: str, *, allow_empty_dir: bool = False) -> Optional[str]:
    """
    Validate and normalize a relative POSIX member path inside an archive.
    Fails closed on absolute paths, drive letters, backslashes, NUL bytes, or '..' traversal.
    """
    if not isinstance(raw_name, str):
        raise ValueError("Archive member path must be a string.")
    if "\x00" in raw_name:
        raise ValueError("Archive member path contains forbidden NUL byte.")
    if "\\" in raw_name:
        raise ValueError(f"Refusing archive member with backslash path separator: {raw_name!r}")
    if raw_name.startswith("/") or _DRIVE_PREFIX_RE.match(raw_name):
        raise ValueError(f"Refusing absolute archive member path: {raw_name!r}")
    if not allow_empty_dir and raw_name.endswith("/"):
        raise ValueError(f"Refusing regular archive member with trailing slash: {raw_name!r}")

    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if not cleaned or cleaned == ".":
        if allow_empty_dir:
            return None
        raise ValueError(f"Refusing empty archive member path: {raw_name!r}")

    parts = cleaned.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            raise ValueError(f"Refusing unsafe traversal segment in archive member path: {raw_name!r}")
    return "/".join(parts)


def _record_archive_member_collision_free(
    rel: str,
    *,
    is_dir: bool,
    raw_name: str,
    seen_files_cf: Set[str],
    seen_dirs_cf: Set[str],
) -> None:
    """Fail closed on duplicate, NFC/case-colliding, or file-vs-directory colliding archive members."""
    rel_nfc = unicodedata.normalize("NFC", rel)
    parts_cf = rel_nfc.casefold().split("/")
    rel_cf = "/".join(parts_cf)
    ancestor_prefixes = ["/".join(parts_cf[:idx]) for idx in range(1, len(parts_cf))]

    for anc_cf in ancestor_prefixes:
        if anc_cf in seen_files_cf:
            raise ValueError(
                f"Refusing archive member colliding with prior regular file ancestor: {raw_name!r}"
            )

    if is_dir:
        if rel_cf in seen_files_cf:
            raise ValueError(
                f"Refusing directory archive member colliding with prior regular file: {raw_name!r}"
            )
        seen_dirs_cf.add(rel_cf)
        for anc_cf in ancestor_prefixes:
            seen_dirs_cf.add(anc_cf)
        return

    if rel_cf in seen_files_cf:
        raise ValueError(
            f"Refusing duplicate or case-colliding archive file member: {raw_name!r}"
        )
    if rel_cf in seen_dirs_cf:
        raise ValueError(
            f"Refusing regular file archive member colliding with prior directory: {raw_name!r}"
        )
    seen_files_cf.add(rel_cf)
    for anc_cf in ancestor_prefixes:
        seen_dirs_cf.add(anc_cf)


def _make_private_temp_dir(prefix: str) -> Path:
    if os.name == "posix":
        with _UMASK_LOCK:
            prev_umask = os.umask(0o077)
            try:
                tmp = Path(tempfile.mkdtemp(prefix=prefix))
            finally:
                os.umask(prev_umask)
        os.chmod(tmp, 0o700)
        return tmp
    return Path(tempfile.mkdtemp(prefix=prefix))


def _open_regular_archive_fd(archive_path: Path, *, pfh: Optional[PermFileHandler]) -> Tuple[Any, int]:
    """Open archive symlink/hardlink-safely, assert regular file, inode parity, and <= MAX_ARCHIVE_BYTES."""
    check_no_symlinks_or_loops(archive_path, label="archive")
    if pfh is not None:
        expected_st = _stat_regular_before_open(
            archive_path,
            label="archive file",
            forbid_symlinks=True,
        )
        fh = pfh.open_for_read(archive_path, mode="rb", label="triage archive")
        try:
            if not hasattr(fh, "fileno"):
                raise ValueError(f"Unable to verify file descriptor for archive: {archive_path}")
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular archive file: {archive_path}")
            _reject_hardlinked_regular_file(st, archive_path, label="archive file")
            if (st.st_dev, st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
                raise ValueError(
                    f"Concurrent file replacement detected while opening archive: {archive_path}"
                )
            size = int(st.st_size)
            if size > MAX_ARCHIVE_BYTES:
                raise ValueError(f"Archive exceeds {MAX_ARCHIVE_BYTES} byte limit: {archive_path}")
            return fh, size
        except BaseException:
            fh.close()
            raise

    expected_st = _stat_regular_before_open(
        archive_path,
        label="archive file",
        forbid_symlinks=True,
    )

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    st_parent: Optional[os.stat_result] = None
    try:
        if os.name == "posix":
            from vulnparse_pin.storage.db import _dir_fd_supported, open_dir_pinned_nofollow

            parent_fd = open_dir_pinned_nofollow(
                archive_path.parent, label="archive parent", error_cls=ValueError
            )
            st_parent = os.fstat(parent_fd)
            try:
                if _dir_fd_supported(os.open):
                    fd = os.open(archive_path.name, open_flags, dir_fd=parent_fd)
                else:
                    fd = os.open(str(archive_path), open_flags)
            finally:
                os.close(parent_fd)
        else:
            fd = os.open(str(archive_path), open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink archive file: {archive_path}") from exc
        raise ValueError(f"Unable to open archive '{archive_path}': {exc}") from exc
    try:
        if st_parent is not None:
            chk_fd = open_dir_pinned_nofollow(
                archive_path.parent, label="archive parent", error_cls=ValueError
            )
            try:
                st_cur_p = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if (st_cur_p.st_dev, st_cur_p.st_ino) != (st_parent.st_dev, st_parent.st_ino):
                raise ValueError(f"Parent directory changed while opening archive: {archive_path}")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular archive file: {archive_path}")
        _reject_hardlinked_regular_file(st, archive_path, label="archive file")
        if (st.st_dev, st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
            raise ValueError(
                f"Concurrent file replacement detected while opening archive: {archive_path}"
            )
        size = int(st.st_size)
        if size > MAX_ARCHIVE_BYTES:
            raise ValueError(f"Archive exceeds {MAX_ARCHIVE_BYTES} byte limit: {archive_path}")
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb"), size


def _check_decompression_limits(
    *,
    total_extracted: int,
    archive_size: int,
    member_extracted: int = 0,
    member_compressed: int = 0,
) -> None:
    if total_extracted > MAX_EXTRACTED_BYTES:
        raise ValueError(
            f"Archive extraction aborted: decompressed bytes ({total_extracted}) exceed "
            f"maximum limit ({MAX_EXTRACTED_BYTES})."
        )
    if (
        total_extracted > MIN_RATIO_CHECK_BYTES
        and archive_size > 0
        and (float(total_extracted) / float(archive_size)) > MAX_COMPRESSION_RATIO
    ):
        raise ValueError(
            f"Archive rejected: aggregate decompression ratio exceeds {MAX_COMPRESSION_RATIO:.1f}:1 "
            "(potential decompression bomb)."
        )
    if member_extracted > MIN_RATIO_CHECK_BYTES:
        effective_compressed = max(1, int(member_compressed))
        if (float(member_extracted) / float(effective_compressed)) > MAX_COMPRESSION_RATIO:
            raise ValueError(
                f"Archive rejected: member decompression ratio exceeds {MAX_COMPRESSION_RATIO:.1f}:1 "
                "(potential decompression bomb)."
            )


def _extract_tar_archive_safely(
    archive_path: Path,
    dest_dir: Path,
    *,
    pfh: Optional[PermFileHandler],
    max_files: Optional[int] = None,
) -> None:
    file_cap = _MAX_SEALED_BUNDLE_FILES if max_files is None else int(max_files)
    entry_cap = file_cap * 2
    fh, archive_size = _open_regular_archive_fd(archive_path, pfh=pfh)
    resolved_dest = dest_dir.resolve()
    try:
        with fh:
            try:
                tf = tarfile.open(fileobj=fh, mode="r:*")
            except tarfile.TarError as exc:
                raise ValueError(f"Invalid or unreadable tar archive '{archive_path}': {exc}") from exc
            with tf:
                entry_count = 0
                reg_file_count = 0
                total_extracted = 0
                seen_files_cf: Set[str] = set()
                seen_dirs_cf: Set[str] = set()
                file_mode = (
                    int(pfh.file_mode)
                    if pfh is not None and getattr(pfh, "file_mode", None) is not None
                    else 0o600
                )
                open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                for member in tf:
                    entry_count += 1
                    if entry_count > entry_cap:
                        raise ValueError(
                            f"Archive exceeds maximum of {entry_cap} tar entries: {archive_path}"
                        )
                    if (
                        member.issym()
                        or member.islnk()
                        or member.ischr()
                        or member.isblk()
                        or member.isfifo()
                        or member.isdev()
                    ):
                        raise ValueError(
                            f"Refusing unsafe non-regular tar member (symlink/hardlink/device/FIFO): {member.name!r}"
                        )
                    if not (member.isreg() or member.isdir()):
                        raise ValueError(f"Refusing unsupported tar member type: {member.name!r}")

                    rel = _validate_archive_member_relpath(member.name, allow_empty_dir=member.isdir())
                    if rel is None:
                        continue
                    _record_archive_member_collision_free(
                        rel,
                        is_dir=member.isdir(),
                        raw_name=member.name,
                        seen_files_cf=seen_files_cf,
                        seen_dirs_cf=seen_dirs_cf,
                    )
                    out_path = (resolved_dest / Path(*rel.split("/"))).resolve()
                    try:
                        out_path.relative_to(resolved_dest)
                    except ValueError as exc:
                        raise ValueError(
                            f"Refusing tar path escape outside staging directory: {member.name!r}"
                        ) from exc

                    if member.isdir():
                        out_path.mkdir(parents=True, exist_ok=True)
                        continue

                    reg_file_count += 1
                    if reg_file_count > file_cap:
                        raise ValueError(
                            f"Archive exceeds maximum of {file_cap} members: {archive_path}"
                        )

                    if member.size < 0:
                        raise ValueError(f"Refusing negative tar member size: {member.name!r}")
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    src_stream = tf.extractfile(member)
                    if src_stream is None:
                        raise ValueError(f"Unable to read regular tar member: {member.name!r}")
                    with src_stream:
                        try:
                            out_fd = os.open(str(out_path), open_flags, file_mode)
                        except FileExistsError as exc:
                            raise ValueError(
                                f"Refusing duplicate archive member overwrite: {member.name!r}"
                            ) from exc
                        with os.fdopen(out_fd, "wb") as out_fh:
                            while True:
                                chunk = src_stream.read(_COPY_CHUNK_BYTES)
                                if not chunk:
                                    break
                                total_extracted += len(chunk)
                                _check_decompression_limits(
                                    total_extracted=total_extracted,
                                    archive_size=archive_size,
                                )
                                out_fh.write(chunk)
    except ValueError:
        raise
    except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        raise ValueError(f"Failed to extract tar archive '{archive_path}': {exc}") from exc


def _extract_zip_archive_safely(
    archive_path: Path,
    dest_dir: Path,
    *,
    pfh: Optional[PermFileHandler],
    max_files: Optional[int] = None,
) -> None:
    file_cap = _MAX_SEALED_BUNDLE_FILES if max_files is None else int(max_files)
    entry_cap = file_cap * 2
    fh, archive_size = _open_regular_archive_fd(archive_path, pfh=pfh)
    resolved_dest = dest_dir.resolve()
    try:
        with fh:
            try:
                zf = zipfile.ZipFile(fh, "r")
            except zipfile.BadZipFile as exc:
                raise ValueError(f"Invalid zip archive '{archive_path}': {exc}") from exc
            with zf:
                infos = zf.infolist()
                if len(infos) > entry_cap:
                    raise ValueError(
                        f"Archive exceeds maximum of {entry_cap} entries: {archive_path}"
                    )
                reg_file_count = 0
                total_extracted = 0
                seen_files_cf: Set[str] = set()
                seen_dirs_cf: Set[str] = set()
                file_mode = (
                    int(pfh.file_mode)
                    if pfh is not None and getattr(pfh, "file_mode", None) is not None
                    else 0o600
                )
                open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                for info in infos:
                    mode = info.external_attr >> 16
                    mode_is_reg = False
                    mode_is_dir = False
                    if stat.S_IFMT(mode) != 0:
                        if stat.S_ISLNK(mode):
                            raise ValueError(f"Refusing symlink member in zip archive: {info.filename!r}")
                        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                            raise ValueError(
                                f"Refusing special non-regular member in zip archive: {info.filename!r}"
                            )
                        mode_is_reg = stat.S_ISREG(mode)
                        mode_is_dir = stat.S_ISDIR(mode)
                    if mode_is_reg and info.filename.endswith("/"):
                        raise ValueError(
                            f"Refusing regular zip member with trailing slash: {info.filename!r}"
                        )

                    is_dir = info.is_dir() or mode_is_dir
                    rel = _validate_archive_member_relpath(info.filename, allow_empty_dir=is_dir)
                    if rel is None:
                        continue
                    _record_archive_member_collision_free(
                        rel,
                        is_dir=is_dir,
                        raw_name=info.filename,
                        seen_files_cf=seen_files_cf,
                        seen_dirs_cf=seen_dirs_cf,
                    )
                    out_path = (resolved_dest / Path(*rel.split("/"))).resolve()
                    try:
                        out_path.relative_to(resolved_dest)
                    except ValueError as exc:
                        raise ValueError(
                            f"Refusing zip path escape outside staging directory: {info.filename!r}"
                        ) from exc

                    if is_dir or info.filename.endswith("/"):
                        if info.file_size > 0 or (
                            info.compress_type == zipfile.ZIP_STORED and info.compress_size > 0
                        ):
                            raise ValueError(
                                f"Refusing zip directory member with non-empty payload: {info.filename!r}"
                            )
                        with zf.open(info, "r") as dir_probe:
                            if dir_probe.read(1):
                                raise ValueError(
                                    f"Refusing zip directory member with non-empty stream payload: {info.filename!r}"
                                )
                        out_path.mkdir(parents=True, exist_ok=True)
                        continue

                    reg_file_count += 1
                    if reg_file_count > file_cap:
                        raise ValueError(
                            f"Archive exceeds maximum of {file_cap} members: {archive_path}"
                        )

                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    member_extracted = 0
                    with zf.open(info, "r") as src_stream:
                        try:
                            out_fd = os.open(str(out_path), open_flags, file_mode)
                        except FileExistsError as exc:
                            raise ValueError(
                                f"Refusing duplicate archive member overwrite: {info.filename!r}"
                            ) from exc
                        with os.fdopen(out_fd, "wb") as out_fh:
                            while True:
                                chunk = src_stream.read(_COPY_CHUNK_BYTES)
                                if not chunk:
                                    break
                                member_extracted += len(chunk)
                                total_extracted += len(chunk)
                                _check_decompression_limits(
                                    total_extracted=total_extracted,
                                    archive_size=archive_size,
                                    member_extracted=member_extracted,
                                    member_compressed=int(info.compress_size),
                                )
                                out_fh.write(chunk)
    except ValueError:
        raise
    except (OSError, EOFError, zlib.error, zipfile.BadZipFile) as exc:
        raise ValueError(f"Failed to extract zip archive '{archive_path}': {exc}") from exc


def _is_archive_filename(path: Path) -> Optional[str]:
    low = path.name.lower()
    if low.endswith(".tar.gz") or low.endswith(".tgz") or low.endswith(".tar"):
        return "tar"
    if low.endswith(".zip"):
        return "zip"
    return None


def _ingest_directory_tree(
    root_dir: Path,
    *,
    pfh: Optional[PermFileHandler],
) -> Dict[str, Dict[str, Any]]:
    """
    Walk ``root_dir`` without following symlinks, fail closed on any symlink/special file,
    read regular files safely, and return ``{rel_posix_path: {"sha256", "size_bytes", "bytes"}}``.
    """
    check_no_symlinks_or_loops(root_dir, label="artifacts directory")
    if pfh is not None:
        base_dir = pfh.ensure_readable_dir(root_dir, label="artifacts directory")
    else:
        base_dir = root_dir.expanduser()
        try:
            st = os.lstat(base_dir)
        except FileNotFoundError as exc:
            raise ValueError(f"Artifacts source directory does not exist: {base_dir}") from exc
        except OSError as exc:
            raise ValueError(f"Unable to inspect artifacts source '{base_dir}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink artifacts source directory: {base_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Artifacts source path is not a directory: {base_dir}")

    ingested: Dict[str, Dict[str, Any]] = {}
    total_bytes = 0
    file_count = 0

    def _walk(cur_dir: Path, rel_parts: Tuple[str, ...]) -> None:
        nonlocal total_bytes, file_count
        for name in sorted(os.listdir(cur_dir)):
            child = cur_dir / name
            try:
                st = os.lstat(child)
            except OSError as exc:
                raise ValueError(f"Unable to inspect artifact path '{child}': {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink inside artifacts source: {child}")
            if stat.S_ISDIR(st.st_mode):
                _walk(child, (*rel_parts, name))
                continue
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular file inside artifacts source: {child}")
            _reject_hardlinked_regular_file(
                st,
                child,
                label="file inside artifacts source",
            )

            file_count += 1
            if file_count > MAX_ARCHIVE_MEMBERS:
                raise ValueError(f"Artifacts source exceeds maximum of {MAX_ARCHIVE_MEMBERS} files.")
            remaining = MAX_EXTRACTED_BYTES - total_bytes
            raw = safe_read_regular_bytes(
                child,
                max_bytes=max(0, remaining),
                label=f"collected artifact '{name}'",
                pfh=pfh,
            )
            total_bytes += len(raw)
            rel_posix = "/".join((*rel_parts, name))
            ingested[rel_posix] = {
                "rel_path": rel_posix,
                "filename": name,
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": raw,
            }

    _walk(base_dir, ())
    return ingested


def _verify_collection_manifests(
    ingested_files: Dict[str, Dict[str, Any]],
) -> Tuple[
    List[Dict[str, Any]],
    Dict[str, List[Dict[str, Any]]],
    List[Dict[str, Any]],
    Dict[str, Dict[str, Any]],
]:
    """
    Verify every ``collection_manifest.json`` present in ``ingested_files``.
    Returns ``(global_anomalies, anomalies_by_scope_prefix, host_manifest_summaries, entry_meta_by_relpath)``.
    """
    global_anomalies: List[Dict[str, Any]] = []
    by_scope: Dict[str, List[Dict[str, Any]]] = {}
    host_manifests: List[Dict[str, Any]] = []
    entry_meta: Dict[str, Dict[str, Any]] = {}

    for rel_posix, info in sorted(ingested_files.items()):
        if os.path.basename(rel_posix) != "collection_manifest.json":
            continue
        scope_prefix = rel_posix.rsplit("/", 1)[0] if "/" in rel_posix else ""
        scope_list = by_scope.setdefault(scope_prefix, [])

        try:
            text = info["bytes"].decode("utf-8")
            data = json.loads(text, parse_constant=_reject_non_finite_json)
        except Exception as exc:
            anom = {
                "anomaly_type": "collection_manifest_corrupt",
                "artifact_filename": rel_posix,
                "expected_sha256": None,
                "actual_sha256": info["sha256"],
                "detail": f"Unable to parse on-host collection_manifest.json: {exc}",
            }
            scope_list.append(anom)
            global_anomalies.append(anom)
            continue

        if not isinstance(data, dict) or not isinstance(data.get("artifacts"), list):
            anom = {
                "anomaly_type": "collection_manifest_invalid",
                "artifact_filename": rel_posix,
                "expected_sha256": None,
                "actual_sha256": info["sha256"],
                "detail": "collection_manifest.json is missing required 'artifacts' array.",
            }
            scope_list.append(anom)
            global_anomalies.append(anom)
            continue

        host_manifests.append(
            {
                "rel_path": rel_posix,
                "sha256": info["sha256"],
                "asset_slug": str(data.get("asset_slug") or scope_prefix or "host"),
                "platform": str(data.get("platform") or "unknown"),
                "collected_at_utc": str(data.get("collected_at_utc") or ""),
                "artifact_count": len(data["artifacts"]),
            }
        )

        declared_rels: Set[str] = {rel_posix}
        for entry in data["artifacts"]:
            if not isinstance(entry, dict):
                continue
            fname = str(entry.get("filename") or "").strip()
            expected_sha = _strip_sha256_prefix(str(entry.get("sha256") or ""))
            status = str(entry.get("status") or "collected").strip().lower()
            truncated = bool(entry.get("truncated", False))
            if not fname or not _SAFE_FLAT_NAME_RE.fullmatch(fname):
                anom = {
                    "anomaly_type": "collection_manifest_unsafe_filename",
                    "artifact_filename": fname or "<empty>",
                    "expected_sha256": expected_sha or None,
                    "actual_sha256": None,
                    "detail": f"Unsafe artifact filename in {rel_posix}: {fname!r}",
                }
                scope_list.append(anom)
                global_anomalies.append(anom)
                continue

            expected_rel = f"{scope_prefix}/{fname}" if scope_prefix else fname
            if expected_rel in declared_rels:
                anom = {
                    "anomaly_type": "duplicate_declared_artifact",
                    "artifact_filename": expected_rel,
                    "expected_sha256": expected_sha or None,
                    "actual_sha256": None,
                    "detail": f"Duplicate artifact declaration '{expected_rel}' in {rel_posix}.",
                }
                scope_list.append(anom)
                global_anomalies.append(anom)
                if expected_rel in entry_meta:
                    entry_meta[expected_rel]["tampered"] = True
                continue
            declared_rels.add(expected_rel)
            actual_info = ingested_files.get(expected_rel)
            if actual_info is None:
                if status == "collected":
                    anom = {
                        "anomaly_type": "missing_declared_artifact",
                        "artifact_filename": expected_rel,
                        "expected_sha256": expected_sha or None,
                        "actual_sha256": None,
                        "detail": f"Artifact '{expected_rel}' declared in {rel_posix} is missing.",
                    }
                    scope_list.append(anom)
                    global_anomalies.append(anom)
                elif status not in ("", "skipped"):
                    entry_meta[expected_rel] = {
                        "status": status,
                        "truncated": truncated,
                        "tampered": False,
                    }
                continue

            tampered = False
            if expected_sha:
                actual_sha = str(actual_info["sha256"]).lower()
                if not _SHA256_HEX_RE.fullmatch(expected_sha) or not hmac.compare_digest(
                    actual_sha, expected_sha
                ):
                    tampered = True
                    anom = {
                        "anomaly_type": "transit_hash_mismatch",
                        "artifact_filename": expected_rel,
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": (
                            f"On-host SHA-256 mismatch for '{expected_rel}' against {rel_posix} "
                            "(possible artifact tampering in transit)."
                        ),
                    }
                    scope_list.append(anom)
                    global_anomalies.append(anom)

            entry_meta[expected_rel] = {
                "status": status,
                "truncated": truncated,
                "tampered": tampered,
            }

        scope_slash = f"{scope_prefix}/" if scope_prefix else ""
        for cand_rel, cand_info in sorted(ingested_files.items()):
            if scope_prefix and not cand_rel.startswith(scope_slash):
                continue
            if cand_rel in declared_rels:
                continue
            anom = {
                "anomaly_type": "unlisted_artifact",
                "artifact_filename": cand_rel,
                "expected_sha256": None,
                "actual_sha256": cand_info["sha256"],
                "detail": (
                    f"Extra file '{cand_rel}' under manifested scope '{scope_prefix or '.'}' "
                    f"is not declared in {rel_posix}."
                ),
            }
            scope_list.append(anom)
            global_anomalies.append(anom)

    return global_anomalies, by_scope, host_manifests, entry_meta


def _select_target_artifact_subset(
    target: Dict[str, Any],
    ingested_files: Dict[str, Dict[str, Any]],
    anomalies_by_scope: Dict[str, List[Dict[str, Any]]],
    *,
    total_targets: int,
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """Match ingested files to a specific target by per-asset subdirectory or root fallback."""
    slug = make_safe_asset_slug(str(target.get("safe_asset_slug") or target.get("asset_id") or ""))
    raw_asset_id = str(target.get("asset_id") or "")
    candidate_prefixes = [slug]
    if raw_asset_id and raw_asset_id not in candidate_prefixes:
        candidate_prefixes.append(raw_asset_id)

    for prefix in candidate_prefixes:
        prefix_slash = prefix + "/"
        sub_files = {
            rel[len(prefix_slash) :]: info
            for rel, info in sorted(ingested_files.items())
            if rel.startswith(prefix_slash)
        }
        if sub_files:
            by_name: Dict[str, Dict[str, Any]] = {}
            seen_rel_by_base: Dict[str, str] = {}
            for k, v in sorted(sub_files.items()):
                base = os.path.basename(k)
                if base == "collection_manifest.json":
                    continue
                if base in by_name:
                    raise ValueError(
                        f"Ambiguous duplicate artifact basename {base!r} under target prefix "
                        f"{prefix!r}: {seen_rel_by_base[base]!r} vs {k!r}."
                    )
                by_name[base] = v
                seen_rel_by_base[base] = k
            return by_name, list(anomalies_by_scope.get(prefix, []))

    # Multi-target plans MUST isolate artifacts inside per-asset subdirectories
    # (<safe_asset_slug>/ or <asset_id>/); never alias flat root files across assets.
    if total_targets != 1:
        return {}, []

    root_files: Dict[str, Dict[str, Any]] = {}
    for rel, info in sorted(ingested_files.items()):
        if "/" not in rel and rel != "collection_manifest.json":
            root_files[rel] = info
    if root_files:
        for rel in sorted(ingested_files.keys()):
            if "/" in rel:
                base = os.path.basename(rel)
                if base != "collection_manifest.json" and base in root_files:
                    raise ValueError(
                        f"Ambiguous duplicate artifact basename {base!r} in root artifacts directory: "
                        f"{base!r} vs {rel!r}."
                    )
    if not root_files:
        top_dirs = {rel.split("/", 1)[0] for rel in ingested_files.keys() if "/" in rel}
        if len(top_dirs) == 1:
            only_dir = next(iter(top_dirs))
            prefix_slash = only_dir + "/"
            seen_rel_by_base_only: Dict[str, str] = {}
            for rel, info in sorted(ingested_files.items()):
                if rel.startswith(prefix_slash):
                    base = os.path.basename(rel)
                    if base != "collection_manifest.json":
                        if base in root_files:
                            raise ValueError(
                                f"Ambiguous duplicate artifact basename {base!r} under artifact directory "
                                f"{only_dir!r}: {seen_rel_by_base_only[base]!r} vs {rel!r}."
                            )
                        root_files[base] = info
                        seen_rel_by_base_only[base] = rel
            return root_files, list(anomalies_by_scope.get(only_dir, []))

    return root_files, list(anomalies_by_scope.get("", []))


def _md_escape_filter(value: Any) -> str:
    clean, _ = sanitize_untrusted_text(
        str(value if value is not None else ""),
        max_chars=2048,
        escape_markdown_fences=True,
    )
    collapsed = (
        clean.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
        .strip()
    )
    return collapsed.replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")


def _render_triage_reports(manifest_body: Dict[str, Any]) -> Tuple[str, str]:
    """Render ``TRIAGE_REPORT.md`` and ``TRIAGE_REPORT.html`` via Jinja2 templates."""
    md_env = Environment(
        loader=PackageLoader("vulnparse_pin", "reporting/templates"),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    md_env.filters["md_escape"] = _md_escape_filter
    md_text = md_env.get_template("triage_report.md.j2").render(manifest=manifest_body)

    html_env = Environment(
        loader=PackageLoader("vulnparse_pin", "reporting/templates"),
        autoescape=select_autoescape(enabled_extensions=("html", "j2", "xml"), default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    html_text = html_env.get_template("triage_report.html.j2").render(manifest=manifest_body)
    return md_text, html_text


def _build_deterministic_targz_bytes(bundle_files: Dict[str, bytes]) -> bytes:
    """
    Create a bit-for-bit deterministic PAX ``.tar.gz`` archive with sorted POSIX paths,
    ``mtime=0``, ``uid=0``, ``gid=0``, ``uname='root'``, ``gname='root'``, empty
    ``pax_headers``, and normalized POSIX permissions (``0o755`` dirs, ``0o700`` for
    ``scripts/*.sh``, ``0o644`` other regular files).
    """
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.TarFile(
            fileobj=gz,
            mode="w",
            format=tarfile.PAX_FORMAT,
            pax_headers={},
        ) as tf:
            seen_dirs: Set[str] = set()
            for rel_posix in sorted(bundle_files.keys()):
                parts = rel_posix.split("/")
                for depth in range(1, len(parts)):
                    dir_rel = "/".join(parts[:depth])
                    if dir_rel not in seen_dirs:
                        seen_dirs.add(dir_rel)
                        d_info = tarfile.TarInfo(name=dir_rel)
                        d_info.type = tarfile.DIRTYPE
                        d_info.mode = 0o755
                        d_info.mtime = 0
                        d_info.uid = 0
                        d_info.gid = 0
                        d_info.uname = "root"
                        d_info.gname = "root"
                        d_info.pax_headers = {}
                        tf.addfile(d_info)

                payload = bundle_files[rel_posix]
                f_info = tarfile.TarInfo(name=rel_posix)
                f_info.type = tarfile.REGTYPE
                f_info.size = len(payload)
                f_info.mode = (
                    0o700
                    if (rel_posix.startswith("scripts/") and rel_posix.endswith(".sh"))
                    else 0o644
                )
                f_info.mtime = 0
                f_info.uid = 0
                f_info.gid = 0
                f_info.uname = "root"
                f_info.gname = "root"
                f_info.pax_headers = {}
                tf.addfile(f_info, io.BytesIO(payload))
    return buf.getvalue()


def _assert_output_dir_empty_or_absent(out_dir: Path) -> None:
    """Fail closed if output_dir exists and is a symlink, non-directory, or non-empty."""
    check_no_symlinks_or_loops(out_dir, label="triage evidence output directory")
    if not os.path.lexists(str(out_dir)):
        return
    try:
        out_st = os.lstat(out_dir)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(
                f"Refusing symlink loop in triage evidence output directory: {out_dir}"
            ) from exc
        raise ValueError(
            f"Unable to inspect triage evidence output directory '{out_dir}': {exc}"
        ) from exc
    if stat.S_ISLNK(out_st.st_mode):
        raise ValueError(f"Refusing symlink triage evidence output directory: {out_dir}")
    if not stat.S_ISDIR(out_st.st_mode):
        raise ValueError(f"Expected directory for output_dir, found non-directory: {out_dir}")
    try:
        existing_entries = os.listdir(out_dir)
    except OSError as exc:
        raise ValueError(
            f"Unable to list triage evidence output directory '{out_dir}': {exc}"
        ) from exc
    if existing_entries:
        raise ValueError(
            f"Refusing to pack triage evidence into non-empty output directory: {out_dir}"
        )


def pack_triage_evidence(
    *,
    plan: Dict[str, Any],
    artifacts_source: Union[Path, str],
    output_dir: Union[Path, str],
    pfh: Optional[PermFileHandler] = None,
    playbooks: Optional[Dict[str, Dict[str, Any]]] = None,
    archive_path: Optional[Union[Path, str]] = None,
    hash_only_artifacts: bool = False,
    collected_before_patch: bool = True,
    hmac_key: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """
    Ingest collected artifacts (directory, ``.tar.gz``, or ``.zip``), verify on-host
    ``collection_manifest.json`` hashes, run Step 5 offline IOC analysis & Step 6 verdict,
    write a sealed ``TriageEvidenceManifest@1.0`` bundle (plus optional deterministic
    ``.tar.gz``), and return the schema-validated manifest dict.
    """
    if not isinstance(plan, dict) or plan.get("schema_version") != "TriagePlan@1.0":
        raise ValueError("Expected valid TriagePlan@1.0 dictionary.")

    mac_key_bytes = _normalize_mac_key_bytes(hmac_key)

    if not isinstance(artifacts_source, (Path, str)) or not str(artifacts_source).strip():
        raise ValueError("artifacts_source must be a non-empty path.")
    if not isinstance(output_dir, (Path, str)) or not str(output_dir).strip():
        raise ValueError("output_dir must be a non-empty path.")

    src_path = Path(artifacts_source).expanduser()
    out_dir = Path(output_dir).expanduser()
    check_no_symlinks_or_loops(src_path, label="artifacts source")
    _assert_output_dir_empty_or_absent(out_dir)

    resolved_playbooks = load_builtin_playbooks()
    if playbooks:
        for key, pb in playbooks.items():
            validated = validate_playbook(pb, source=str(key))
            resolved_playbooks[validated["playbook_id"]] = validated

    tmp_extract_dir: Optional[Path] = None
    try:
        try:
            src_st = os.lstat(src_path)
        except FileNotFoundError as exc:
            raise ValueError(f"Artifacts source does not exist: {src_path}") from exc
        except OSError as exc:
            raise ValueError(f"Unable to inspect artifacts source '{src_path}': {exc}") from exc

        if stat.S_ISLNK(src_st.st_mode):
            raise ValueError(f"Refusing symlink artifacts source: {src_path}")

        if stat.S_ISDIR(src_st.st_mode):
            ingested_files = _ingest_directory_tree(src_path, pfh=pfh)
        elif stat.S_ISREG(src_st.st_mode):
            _reject_hardlinked_regular_file(src_st, src_path, label="artifacts source")
            arch_kind = _is_archive_filename(src_path)
            if arch_kind is None:
                raise ValueError(
                    f"Unsupported artifacts source file '{src_path.name}'; expected directory, .tar.gz/.tgz, or .zip."
                )
            tmp_extract_dir = _make_private_temp_dir("vpp_triage_ingest_")
            if arch_kind == "tar":
                _extract_tar_archive_safely(
                    src_path,
                    tmp_extract_dir,
                    pfh=pfh,
                    max_files=MAX_ARCHIVE_MEMBERS,
                )
            else:
                _extract_zip_archive_safely(
                    src_path,
                    tmp_extract_dir,
                    pfh=pfh,
                    max_files=MAX_ARCHIVE_MEMBERS,
                )
            ingested_files = _ingest_directory_tree(tmp_extract_dir, pfh=None)
        else:
            raise ValueError(f"Refusing non-regular, non-directory artifacts source: {src_path}")
    finally:
        if tmp_extract_dir is not None and tmp_extract_dir.exists():
            shutil.rmtree(tmp_extract_dir, ignore_errors=True)

    global_tamper_anomalies, anomalies_by_scope, host_manifests, entry_meta = (
        _verify_collection_manifests(ingested_files)
    )

    plan_targets = list(plan.get("targets") or [])
    all_asset_ids: List[str] = []
    all_finding_ids: Set[str] = set()
    all_cves: Set[str] = set()
    all_playbook_ids: Set[str] = set()
    routing_trace_map: Dict[str, Any] = {}

    evidence_artifacts: List[Dict[str, Any]] = []
    hash_only_records: List[Dict[str, Any]] = []
    all_hits: List[Dict[str, Any]] = []
    all_missing_required: List[Dict[str, Any]] = []
    total_rules_evaluated = 0
    target_verdicts: List[str] = []

    for tgt in plan_targets:
        asset_id = str(tgt.get("asset_id") or "")
        pb_id = str(tgt.get("playbook_id") or "")
        pb = resolved_playbooks.get(pb_id)
        if pb is None:
            raise ValueError(f"Playbook '{pb_id}' referenced by plan is not available.")

        all_asset_ids.append(asset_id)
        all_finding_ids.update(str(x) for x in (tgt.get("finding_ids") or []) if x)
        all_cves.update(str(x) for x in (tgt.get("cves") or []) if x)
        all_playbook_ids.add(pb["playbook_id"])
        routing_trace_map[asset_id] = {
            "playbook_id": pb["playbook_id"],
            "archetype_id": pb["archetype_id"],
            "routing_tier": str(tgt.get("routing_tier") or "unknown"),
            **(tgt.get("routing_trace") if isinstance(tgt.get("routing_trace"), dict) else {}),
        }

        tgt_artifacts, tgt_anomalies = _select_target_artifact_subset(
            tgt,
            ingested_files,
            anomalies_by_scope,
            total_targets=len(plan_targets),
        )
        enriched_tgt_artifacts: Dict[str, Dict[str, Any]] = {}
        for fn, raw_info in tgt_artifacts.items():
            orig_rel = str(raw_info.get("rel_path") or fn)
            meta = entry_meta.get(orig_rel, {})
            enriched = dict(raw_info)
            if "status" in meta:
                enriched["collector_status"] = str(meta["status"])
            if "truncated" in meta:
                enriched["truncated"] = bool(meta["truncated"])
            enriched_tgt_artifacts[fn] = enriched

        analysis = analyze_target_artifacts(
            playbook=pb,
            artifact_payloads=enriched_tgt_artifacts,
            tamper_anomalies=tgt_anomalies,
            asset_id=asset_id,
        )
        total_rules_evaluated += int(analysis["rules_evaluated"])
        all_hits.extend(analysis["ioc_hits"])
        all_missing_required.extend(analysis["missing_required_artifacts"])
        target_verdicts.append(analysis["verdict"])

        # Record schema-compliant EvidenceArtifact entries for every Step 2 spec
        for spec in pb["step_2_preserve_and_collect"]:
            art_id = str(spec["artifact_id"])
            fname = resolve_collector_filename(spec)
            req_flag = bool(spec["required"])
            info = tgt_artifacts.get(fname)
            if info is None:
                evidence_artifacts.append(
                    {
                        "artifact_id": art_id,
                        "asset_id": asset_id,
                        "rel_path": None,
                        "sha256": None,
                        "size_bytes": 0,
                        "required": req_flag,
                        "status": "missing",
                    }
                )
            else:
                orig_rel = str(info["rel_path"])
                meta = entry_meta.get(orig_rel, {})
                safe_rel = _validate_archive_member_relpath(orig_rel, allow_empty_dir=False)
                bundle_rel = None if hash_only_artifacts else f"artifacts/{safe_rel}"
                collector_stat = str(meta.get("status") or "").strip().lower()
                if meta.get("tampered"):
                    art_status = "tampered"
                elif hash_only_artifacts:
                    art_status = "hash_only"
                elif collector_stat not in ("", "collected", "skipped"):
                    art_status = "error"
                elif collector_stat == "skipped":
                    art_status = "skipped"
                elif meta.get("truncated"):
                    art_status = "truncated"
                else:
                    art_status = "collected"

                evidence_artifacts.append(
                    {
                        "artifact_id": art_id,
                        "asset_id": asset_id,
                        "rel_path": bundle_rel,
                        "sha256": str(info["sha256"]),
                        "size_bytes": int(info["size_bytes"]),
                        "required": req_flag,
                        "status": art_status,
                    }
                )
                if hash_only_artifacts:
                    hash_only_records.append(
                        {
                            "artifact_id": art_id,
                            "asset_id": asset_id,
                            "filename": fname,
                            "sha256": str(info["sha256"]),
                            "size_bytes": int(info["size_bytes"]),
                        }
                    )

    has_zero_targets = (not plan_targets) or (len(set(all_asset_ids)) == 0)
    if has_zero_targets:
        all_missing_required.append("no_target_assets_in_triage_plan")

    if global_tamper_anomalies or VERDICT_SUSPICIOUS in target_verdicts:
        overall_verdict = VERDICT_SUSPICIOUS
        escalation_required = True
    elif has_zero_targets or VERDICT_INCONCLUSIVE in target_verdicts:
        overall_verdict = VERDICT_INCONCLUSIVE
        escalation_required = False
    else:
        overall_verdict = VERDICT_CLEAN
        escalation_required = False

    # Validate handoff_id format per schema (null or ^hof_v1_[0-9a-f]{16}$)
    raw_handoff_id = plan.get("handoff_id")
    if raw_handoff_id is None and isinstance(plan.get("selector"), dict):
        raw_handoff_id = plan["selector"].get("handoff_id")
    handoff_id_val: Optional[str] = None
    if isinstance(raw_handoff_id, str) and _HANDOFF_ID_RE.fullmatch(raw_handoff_id.strip()):
        handoff_id_val = raw_handoff_id.strip()

    created_ts = str(plan.get("created_at_utc") or "").strip() or _utc_now_z()
    if created_ts.endswith("+00:00"):
        created_ts = created_ts[:-6] + "Z"
    packed_ts = _utc_now_z()

    ws_label_clean, _ = sanitize_untrusted_text(src_path.name or "artifacts", max_chars=128)
    ws_label = ws_label_clean.replace("\n", " ").strip() or "artifacts"

    manifest_body: Dict[str, Any] = {
        "schema_version": TRIAGE_EVIDENCE_SCHEMA_VERSION,
        "triage_id": str(plan.get("triage_id") or ""),
        "run_id": str(plan.get("run_id") or ""),
        "handoff_id": handoff_id_val,
        "created_at_utc": created_ts,
        "packed_at_utc": packed_ts,
        "vpp_version": str(plan.get("vpp_version") or __version__),
        "profile": str(plan.get("profile") or "default"),
        "scope": {
            "asset_ids": sorted(set(all_asset_ids)),
            "finding_ids": sorted(all_finding_ids),
            "cves": sorted(all_cves),
            "playbook_ids": sorted(all_playbook_ids),
            "routing_trace": routing_trace_map,
        },
        "collection_provenance": {
            "workspace_label": ws_label,
            "collected_before_patch": bool(collected_before_patch),
            "host_manifests": host_manifests,
            "hash_only_artifacts": hash_only_records,
        },
        "artifacts": evidence_artifacts,
        "analysis": {
            "rules_evaluated": total_rules_evaluated,
            "hits": all_hits,
            "missing_required_artifacts": all_missing_required,
            "tamper_anomalies": global_tamper_anomalies,
            "verdict": overall_verdict,
            "escalation_required": escalation_required,
        },
    }

    # Build static & report bundle files BEFORE computing SHA256SUMS (non-circular seal)
    report_md, report_html = _render_triage_reports(manifest_body)
    kit_blobs = compile_triage_plan_kit_blobs(plan, playbooks=resolved_playbooks)
    sealed_blobs: Dict[str, bytes] = {}
    blob_modes: Dict[str, int] = {}
    for rel_posix, (blob_bytes, mode) in sorted(kit_blobs.items()):
        if rel_posix == "SHA256SUMS":
            continue
        sealed_blobs[rel_posix] = blob_bytes
        blob_modes[rel_posix] = mode
    sealed_blobs["TRIAGE_REPORT.md"] = report_md.encode("utf-8")
    sealed_blobs["TRIAGE_REPORT.html"] = report_html.encode("utf-8")
    if not hash_only_artifacts:
        for rel_posix, info in sorted(ingested_files.items()):
            safe_rel = _validate_archive_member_relpath(rel_posix, allow_empty_dir=False)
            if safe_rel is not None:
                sealed_blobs[f"artifacts/{safe_rel}"] = info["bytes"]

    sha_lines: List[str] = []
    for rel_posix in sorted(sealed_blobs.keys()):
        digest = hashlib.sha256(sealed_blobs[rel_posix]).hexdigest()
        sha_lines.append(f"{digest}  {rel_posix}")
    sha256sums_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")

    canonical_body = _canonical_json_bytes(manifest_body)
    payload_sha256 = hashlib.sha256(canonical_body).hexdigest()
    sha256sums_sha256 = hashlib.sha256(sha256sums_bytes).hexdigest()

    integrity_blk: Dict[str, Any] = {
        "canonical_alg": "sha256",
        "payload_sha256": payload_sha256,
        "sha256sums_sha256": sha256sums_sha256,
    }
    if mac_key_bytes is not None:
        mac_input = canonical_body + b"\n" + sha256sums_bytes
        mac_hex = hmac.new(mac_key_bytes, mac_input, hashlib.sha256).hexdigest()
        integrity_blk["signature_alg"] = "hmac-sha256"
        integrity_blk["hmac_sha256"] = mac_hex

    sealed_manifest: Dict[str, Any] = {
        **manifest_body,
        "integrity": integrity_blk,
    }
    _validate_manifest_schema(sealed_manifest)

    manifest_bytes = (
        json.dumps(sealed_manifest, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")

    all_output_blobs: Dict[str, bytes] = dict(sealed_blobs)
    all_output_blobs["SHA256SUMS"] = sha256sums_bytes
    all_output_blobs["triage_evidence_manifest.json"] = manifest_bytes

    _assert_output_dir_empty_or_absent(out_dir)

    for rel_posix in sorted(all_output_blobs.keys()):
        dest = out_dir / Path(*rel_posix.split("/"))
        write_mode = (
            0o700
            if (rel_posix.startswith("scripts/") and rel_posix.endswith(".sh"))
            else blob_modes.get(rel_posix, 0o600)
        )
        _safe_atomic_write_bytes(
            dest,
            all_output_blobs[rel_posix],
            pfh=pfh,
            label=f"triage evidence bundle '{rel_posix}'",
            file_mode=write_mode,
        )

    if archive_path is not None:
        if not isinstance(archive_path, (Path, str)) or not str(archive_path).strip():
            raise ValueError("archive_path must be a non-empty path when provided.")
        arch_dest = Path(archive_path).expanduser()
        check_no_symlinks_or_loops(arch_dest, label="triage evidence archive")
        tgz_bytes = _build_deterministic_targz_bytes(all_output_blobs)
        _safe_atomic_write_bytes(
            arch_dest,
            tgz_bytes,
            pfh=pfh,
            label="triage evidence .tar.gz archive",
            file_mode=0o600,
        )

    return sealed_manifest


def _list_bundle_dir_files_safe(
    bundle_dir: Path,
    *,
    pfh: Optional[PermFileHandler],
) -> Set[str]:
    """Enumerate all files inside a sealed bundle directory while failing on symlinks/special files."""
    found: Set[str] = set()
    if pfh is not None:
        bundle_dir = pfh.ensure_readable_dir(bundle_dir, label="triage evidence bundle directory")

    def _walk(cur: Path, rel_parts: Tuple[str, ...]) -> None:
        for name in sorted(os.listdir(cur)):
            child = cur / name
            st = os.lstat(child)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink inside evidence bundle: {child}")
            if stat.S_ISDIR(st.st_mode):
                _walk(child, (*rel_parts, name))
                continue
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular file inside evidence bundle: {child}")
            _reject_hardlinked_regular_file(
                st,
                child,
                label="file inside evidence bundle",
            )
            if len(found) + 1 > _MAX_SEALED_BUNDLE_FILES:
                raise ValueError(
                    f"Evidence bundle directory exceeds maximum of {_MAX_SEALED_BUNDLE_FILES} sealed members."
                )
            found.add("/".join((*rel_parts, name)))

    _walk(bundle_dir, ())
    return found


def _validate_sealed_plan_manifest_parity(
    loaded_plan: Dict[str, Any],
    manifest: Optional[Dict[str, Any]],
) -> List[str]:
    """Validate sealed triage_plan.json schema, IDs, and exact target-scope parity against manifest."""
    plan_errors: List[str] = []
    if loaded_plan.get("schema_version") != "TriagePlan@1.0":
        plan_errors.append(
            f"Sealed triage_plan.json has invalid schema_version "
            f"{loaded_plan.get('schema_version')!r}; expected 'TriagePlan@1.0'."
        )

    raw_targets = loaded_plan.get("targets")
    targets_valid = isinstance(raw_targets, list) and all(isinstance(t, dict) for t in raw_targets)
    if not targets_valid:
        plan_errors.append("Sealed triage_plan.json 'targets' must be a list of objects.")

    if manifest is None:
        return plan_errors

    plan_tid = str(loaded_plan.get("triage_id") or "").strip()
    manifest_tid = str(manifest.get("triage_id") or "").strip()
    if not plan_tid or plan_tid != manifest_tid:
        plan_errors.append(
            f"Sealed triage_plan.json triage_id {plan_tid!r} does not match manifest triage_id {manifest_tid!r}."
        )

    plan_rid = str(loaded_plan.get("run_id") or "").strip()
    manifest_rid = str(manifest.get("run_id") or "").strip()
    if not plan_rid or plan_rid != manifest_rid:
        plan_errors.append(
            f"Sealed triage_plan.json run_id {plan_rid!r} does not match manifest run_id {manifest_rid!r}."
        )

    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        plan_errors.append("Manifest is missing valid 'scope' object for triage_plan.json parity check.")
        return plan_errors

    if not targets_valid:
        return plan_errors

    assert isinstance(raw_targets, list)
    plan_assets: Set[str] = set()
    plan_findings: Set[str] = set()
    plan_cves: Set[str] = set()
    for idx, tgt in enumerate(raw_targets):
        aid = str(tgt.get("asset_id") or "").strip()
        if not aid:
            plan_errors.append(
                f"Sealed triage_plan.json target[{idx}] is missing a non-empty 'asset_id'."
            )
        else:
            plan_assets.add(aid)

        raw_fids = tgt.get("finding_ids")
        if raw_fids is None:
            raw_fids = []
        if not isinstance(raw_fids, list):
            plan_errors.append(
                f"Sealed triage_plan.json target[{idx}] 'finding_ids' must be a list."
            )
        else:
            for item in raw_fids:
                if not isinstance(item, str) or not item.strip():
                    plan_errors.append(
                        f"Sealed triage_plan.json target[{idx}] contains invalid finding_id {item!r}."
                    )
                else:
                    plan_findings.add(item.strip())

        raw_cves = tgt.get("cves")
        if raw_cves is None:
            raw_cves = []
        if not isinstance(raw_cves, list):
            plan_errors.append(
                f"Sealed triage_plan.json target[{idx}] 'cves' must be a list."
            )
        else:
            for item in raw_cves:
                if not isinstance(item, str) or not item.strip():
                    plan_errors.append(
                        f"Sealed triage_plan.json target[{idx}] contains invalid CVE {item!r}."
                    )
                else:
                    plan_cves.add(item.strip().upper())

    raw_m_assets = scope.get("asset_ids")
    raw_m_findings = scope.get("finding_ids")
    raw_m_cves = scope.get("cves")
    if (
        not isinstance(raw_m_assets, list)
        or not isinstance(raw_m_findings, list)
        or not isinstance(raw_m_cves, list)
    ):
        plan_errors.append(
            "Manifest 'scope' fields asset_ids, finding_ids, and cves must all be lists."
        )
        return plan_errors

    manifest_assets = {str(x).strip() for x in raw_m_assets if str(x or "").strip()}
    manifest_findings = {str(x).strip() for x in raw_m_findings if str(x or "").strip()}
    manifest_cves = {str(x).strip().upper() for x in raw_m_cves if str(x or "").strip()}

    if plan_assets != manifest_assets:
        plan_errors.append(
            f"Sealed triage_plan.json asset_ids {sorted(plan_assets)} do not match "
            f"manifest.scope.asset_ids {sorted(manifest_assets)}."
        )
    if plan_findings != manifest_findings:
        plan_errors.append(
            f"Sealed triage_plan.json finding_ids {sorted(plan_findings)} do not match "
            f"manifest.scope.finding_ids {sorted(manifest_findings)}."
        )
    if plan_cves != manifest_cves:
        plan_errors.append(
            f"Sealed triage_plan.json cves {sorted(plan_cves)} do not match "
            f"manifest.scope.cves {sorted(manifest_cves)}."
        )
    return plan_errors


def verify_triage_evidence_bundle(
    target: Union[Path, str],
    *,
    pfh: Optional[PermFileHandler] = None,
    hmac_key: Optional[Union[str, bytes]] = None,
    require_hmac: bool = False,
    fail_on: str = "tamper",
) -> Dict[str, Any]:
    """
    Fail-closed cryptographic verifier for a sealed ``TriageEvidenceManifest@1.0`` bundle
    directory, ``triage_evidence_manifest.json`` file, or ``.tar.gz`` archive.

    Verifies JSON Schema, canonical ``payload_sha256``, ``sha256sums_sha256``, every file
    listed in ``SHA256SUMS`` via ``O_NOFOLLOW``, optional/required HMAC, absence of unsealed
    extra files, and ``fail_on`` policy (``"tamper"`` | ``"suspicious"`` | ``"inconclusive"``).
    """
    fail_on_norm = str(fail_on or "tamper").strip().lower()
    if fail_on_norm not in VALID_FAIL_ON_MODES:
        raise ValueError(
            f"Invalid fail_on mode {fail_on!r}; expected one of {sorted(VALID_FAIL_ON_MODES)}."
        )

    mac_key_bytes = _normalize_mac_key_bytes(hmac_key)

    if not isinstance(target, (Path, str)) or not str(target).strip():
        raise ValueError("Verification target path must be a non-empty path.")
    target_path = Path(target).expanduser()
    check_no_symlinks_or_loops(target_path, label="triage evidence verification target")

    try:
        t_st = os.lstat(target_path)
    except FileNotFoundError as exc:
        raise ValueError(f"Verification target does not exist: {target_path}") from exc
    except OSError as exc:
        raise ValueError(f"Unable to inspect verification target '{target_path}': {exc}") from exc

    if stat.S_ISLNK(t_st.st_mode):
        raise ValueError(f"Refusing symlink verification target: {target_path}")

    tmp_extract_dir: Optional[Path] = None
    effective_pfh = pfh
    manifest_file: Path
    bundle_dir: Path

    try:
        if stat.S_ISDIR(t_st.st_mode):
            bundle_dir = target_path
            manifest_file = bundle_dir / "triage_evidence_manifest.json"
        elif stat.S_ISREG(t_st.st_mode):
            _reject_hardlinked_regular_file(t_st, target_path, label="verification target")
            arch_kind = _is_archive_filename(target_path)
            if arch_kind == "tar":
                tmp_extract_dir = _make_private_temp_dir("vpp_triage_verify_")
                _extract_tar_archive_safely(target_path, tmp_extract_dir, pfh=pfh)
                bundle_dir = tmp_extract_dir
                manifest_file = bundle_dir / "triage_evidence_manifest.json"
                effective_pfh = None
            elif arch_kind == "zip":
                tmp_extract_dir = _make_private_temp_dir("vpp_triage_verify_")
                _extract_zip_archive_safely(target_path, tmp_extract_dir, pfh=pfh)
                bundle_dir = tmp_extract_dir
                manifest_file = bundle_dir / "triage_evidence_manifest.json"
                effective_pfh = None
            else:
                manifest_file = target_path
                bundle_dir = target_path.parent
        else:
            raise ValueError(f"Unsupported verification target file type: {target_path}")

        errors: List[str] = []
        hmac_verified = False
        files_verified = 0
        manifest: Optional[Dict[str, Any]] = None
        parsed_plan: Optional[Dict[str, Any]] = None
        canonical_body = b""
        raw_sums_bytes: Optional[bytes] = None

        # 1. Load & parse triage_evidence_manifest.json
        if not os.path.lexists(str(manifest_file)):
            errors.append(f"Missing triage_evidence_manifest.json in {bundle_dir}")
        else:
            try:
                raw_manifest_bytes = safe_read_regular_bytes(
                    manifest_file,
                    max_bytes=MAX_MANIFEST_BYTES,
                    label="triage_evidence_manifest.json",
                    pfh=effective_pfh,
                )
                loaded = json.loads(
                    raw_manifest_bytes.decode("utf-8"),
                    parse_constant=_reject_non_finite_json,
                )
                if not isinstance(loaded, dict):
                    errors.append("triage_evidence_manifest.json must contain a JSON object.")
                else:
                    manifest = loaded
            except Exception as exc:
                errors.append(f"Malformed triage_evidence_manifest.json: {exc}")

        # 2. Load SHA256SUMS (always required fail-closed; prevents SHA256SUMS deletion bypass)
        sha_sums_path = bundle_dir / "SHA256SUMS"
        if not os.path.lexists(str(sha_sums_path)):
            errors.append(f"Missing required SHA256SUMS file in bundle: {bundle_dir}")
        else:
            try:
                raw_sums_bytes = safe_read_regular_bytes(
                    sha_sums_path,
                    max_bytes=MAX_MANIFEST_BYTES,
                    label="SHA256SUMS",
                    pfh=effective_pfh,
                )
            except Exception as exc:
                errors.append(f"Unable to read SHA256SUMS: {exc}")

        # 3. Validate manifest schema, canonical payload_sha256, sha256sums_sha256, and HMAC
        if manifest is not None:
            try:
                _validate_manifest_schema(manifest)
            except Exception as exc:
                errors.append(f"Manifest schema validation failed: {exc}")

            try:
                canonical_body = _canonical_manifest_body_bytes(manifest)
                expected_sha = hashlib.sha256(canonical_body).hexdigest()
            except Exception as exc:
                canonical_body = b""
                expected_sha = ""
                errors.append(f"Unable to canonicalize manifest body: {exc}")

            integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
            recorded_sha = _strip_sha256_prefix(str(integrity.get("payload_sha256") or ""))
            if expected_sha and (
                not _SHA256_HEX_RE.fullmatch(recorded_sha)
                or not hmac.compare_digest(expected_sha, recorded_sha)
            ):
                errors.append(
                    f"Manifest payload_sha256 mismatch (expected {expected_sha}, recorded {recorded_sha})."
                )

            recorded_sums_sha = _strip_sha256_prefix(str(integrity.get("sha256sums_sha256") or ""))
            if raw_sums_bytes is not None:
                actual_sums_sha = hashlib.sha256(raw_sums_bytes).hexdigest()
                if not _SHA256_HEX_RE.fullmatch(recorded_sums_sha) or not hmac.compare_digest(
                    actual_sums_sha, recorded_sums_sha
                ):
                    errors.append(
                        f"SHA256SUMS digest mismatch (expected {recorded_sums_sha}, actual {actual_sums_sha})."
                    )

            if require_hmac or mac_key_bytes is not None:
                if mac_key_bytes is None:
                    errors.append("HMAC signature verification required, but no signing key was provided.")
                else:
                    sig_alg = integrity.get("signature_alg")
                    recorded_mac = str(integrity.get("hmac_sha256") or "")
                    if sig_alg != "hmac-sha256" or not _SHA256_HEX_RE.fullmatch(recorded_mac):
                        errors.append("Manifest is missing a valid HMAC-SHA256 signature.")
                    elif canonical_body and raw_sums_bytes is not None:
                        mac_input = canonical_body + b"\n" + raw_sums_bytes
                        expected_mac = hmac.new(mac_key_bytes, mac_input, hashlib.sha256).hexdigest()
                        if hmac.compare_digest(expected_mac, recorded_mac):
                            hmac_verified = True
                        else:
                            errors.append("Manifest HMAC-SHA256 signature verification failed.")
                    else:
                        errors.append(
                            "Cannot verify bundle HMAC without canonical manifest and sibling SHA256SUMS."
                        )

        # 4. Verify every file listed in SHA256SUMS via O_NOFOLLOW + cross-check manifest artifacts
        if raw_sums_bytes is not None:
            try:
                sums_text = raw_sums_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                sums_text = ""
                errors.append(f"SHA256SUMS is not valid UTF-8: {exc}")

            listed_hashes: Dict[str, str] = {}
            for lineno, line in enumerate(sums_text.splitlines(), start=1):
                if not line:
                    continue
                m = _SHA256SUMS_LINE_RE.fullmatch(line)
                if not m:
                    errors.append(f"Malformed SHA256SUMS entry at line {lineno}.")
                    continue
                digest_hex, rel_raw = m.group(1), m.group(2)
                try:
                    rel_norm = _validate_archive_member_relpath(rel_raw, allow_empty_dir=False)
                except ValueError as exc:
                    errors.append(f"Unsafe path in SHA256SUMS line {lineno}: {exc}")
                    continue
                if rel_norm is None or rel_norm in ("SHA256SUMS", "triage_evidence_manifest.json"):
                    errors.append(f"Invalid SHA256SUMS target at line {lineno}: {rel_raw!r}")
                    continue
                if rel_norm in listed_hashes:
                    errors.append(f"Duplicate SHA256SUMS entry: {rel_norm}")
                    continue
                if len(listed_hashes) + 1 > _MAX_SEALED_BUNDLE_FILES:
                    raise ValueError(
                        f"Evidence bundle SHA256SUMS exceeds maximum of {_MAX_SEALED_BUNDLE_FILES} members."
                    )
                listed_hashes[rel_norm] = digest_hex

            if "triage_plan.json" not in listed_hashes:
                errors.append("Missing required sealed 'triage_plan.json' in evidence bundle.")
                parsed_plan = None

            total_verified_bytes = 0
            for rel_posix, expected_hex in sorted(listed_hashes.items()):
                fpath = bundle_dir / Path(*rel_posix.split("/"))
                if not os.path.lexists(str(fpath)):
                    errors.append(f"File listed in SHA256SUMS is missing: {rel_posix}")
                    continue
                remaining_budget = MAX_EXTRACTED_BYTES - total_verified_bytes
                if remaining_budget < 0:
                    raise ValueError(
                        f"Evidence bundle verification aborted: cumulative bytes exceed "
                        f"maximum limit ({MAX_EXTRACTED_BYTES})."
                    )
                try:
                    fbytes = safe_read_regular_bytes(
                        fpath,
                        max_bytes=remaining_budget,
                        label=f"bundle file '{rel_posix}'",
                        pfh=effective_pfh,
                    )
                except ValueError as exc:
                    if "byte limit" in str(exc):
                        raise ValueError(
                            f"Evidence bundle verification aborted: cumulative bytes exceed "
                            f"maximum limit ({MAX_EXTRACTED_BYTES}) at '{rel_posix}'."
                        ) from exc
                    errors.append(f"Failed verifying bundle file '{rel_posix}': {exc}")
                    continue
                except Exception as exc:
                    errors.append(f"Failed verifying bundle file '{rel_posix}': {exc}")
                    continue
                total_verified_bytes += len(fbytes)
                if total_verified_bytes > MAX_EXTRACTED_BYTES:
                    raise ValueError(
                        f"Evidence bundle verification aborted: cumulative bytes ({total_verified_bytes}) "
                        f"exceed maximum limit ({MAX_EXTRACTED_BYTES})."
                    )
                actual_hex = hashlib.sha256(fbytes).hexdigest()
                if not hmac.compare_digest(actual_hex, expected_hex):
                    errors.append(
                        f"SHA256SUMS digest mismatch for '{rel_posix}' "
                        f"(expected {expected_hex}, actual {actual_hex})."
                    )
                else:
                    files_verified += 1
                    if rel_posix == "triage_plan.json":
                        if len(fbytes) > MAX_MANIFEST_BYTES:
                            errors.append(
                                f"Sealed triage_plan.json exceeds maximum manifest size ({MAX_MANIFEST_BYTES} bytes)."
                            )
                            parsed_plan = None
                        else:
                            try:
                                loaded_plan = json.loads(
                                    fbytes.decode("utf-8"),
                                    parse_constant=_reject_non_finite_json,
                                )
                            except Exception as exc:
                                errors.append(f"Malformed sealed triage_plan.json: {exc}")
                                loaded_plan = None
                                parsed_plan = None
                            if loaded_plan is not None:
                                if not isinstance(loaded_plan, dict):
                                    errors.append("Sealed triage_plan.json must contain a JSON object.")
                                    parsed_plan = None
                                else:
                                    plan_errors = _validate_sealed_plan_manifest_parity(
                                        loaded_plan, manifest
                                    )
                                    if plan_errors:
                                        errors.extend(plan_errors)
                                        parsed_plan = None
                                    else:
                                        parsed_plan = loaded_plan

            # Cross-check manifest.artifacts archived files against SHA256SUMS
            if manifest is not None and isinstance(manifest.get("artifacts"), list):
                for art in manifest["artifacts"]:
                    if not isinstance(art, dict):
                        continue
                    rel_p = art.get("rel_path")
                    art_sha = _strip_sha256_prefix(str(art.get("sha256") or ""))
                    if rel_p and art.get("status") in ("collected", "truncated", "tampered", "error", "skipped"):
                        listed_sha = listed_hashes.get(str(rel_p))
                        if listed_sha is None:
                            errors.append(
                                f"Manifest artifact '{rel_p}' is missing from SHA256SUMS."
                            )
                        elif art_sha and not hmac.compare_digest(listed_sha, art_sha):
                            errors.append(
                                f"Manifest artifact digest disagrees with SHA256SUMS for '{rel_p}'."
                            )

            # Reject unexpected/unsealed extra files inside bundle directory
            try:
                actual_files = _list_bundle_dir_files_safe(bundle_dir, pfh=effective_pfh)
                if "triage_plan.json" not in actual_files:
                    missing_plan_err = "Missing required sealed 'triage_plan.json' in evidence bundle."
                    if missing_plan_err not in errors:
                        errors.append(missing_plan_err)
                    parsed_plan = None
                expected_all = set(listed_hashes.keys()) | {
                    "SHA256SUMS",
                    "triage_evidence_manifest.json",
                }
                for extra in sorted(actual_files - expected_all):
                    errors.append(f"Unexpected unsealed file in evidence bundle: {extra}")
            except Exception as exc:
                errors.append(f"Failed enumerating bundle directory files: {exc}")

        integrity_ok = len(errors) == 0
        analysis_blk = (
            manifest.get("analysis")
            if isinstance(manifest, dict) and isinstance(manifest.get("analysis"), dict)
            else {}
        )
        verdict = str(analysis_blk.get("verdict")) if analysis_blk.get("verdict") else None

        failure_reason: Optional[str] = None
        if not integrity_ok:
            passed = False
            failure_reason = "tamper"
        elif fail_on_norm == "suspicious" and verdict == VERDICT_SUSPICIOUS:
            passed = False
            failure_reason = "suspicious"
        elif fail_on_norm == "inconclusive" and verdict in (
            VERDICT_SUSPICIOUS,
            VERDICT_INCONCLUSIVE,
        ):
            passed = False
            failure_reason = "suspicious" if verdict == VERDICT_SUSPICIOUS else "inconclusive"
        else:
            passed = True

        return {
            "verified": bool(passed),
            "integrity_ok": bool(integrity_ok),
            "hmac_verified": bool(hmac_verified),
            "verdict": verdict,
            "overall_verdict": verdict,
            "fail_on": fail_on_norm,
            "failure_reason": failure_reason,
            "triage_id": manifest.get("triage_id") if isinstance(manifest, dict) else None,
            "run_id": manifest.get("run_id") if isinstance(manifest, dict) else None,
            "files_verified": files_verified,
            "errors": errors,
            "manifest": manifest,
            "plan": parsed_plan if integrity_ok else None,
        }
    finally:
        if tmp_extract_dir is not None and tmp_extract_dir.exists():
            shutil.rmtree(tmp_extract_dir, ignore_errors=True)


__all__ = [
    "MAX_ARCHIVE_BYTES",
    "MAX_ARCHIVE_MEMBERS",
    "MAX_COMPRESSION_RATIO",
    "MAX_EXTRACTED_BYTES",
    "TRIAGE_EVIDENCE_SCHEMA_VERSION",
    "TRIAGE_HMAC_ENV",
    "VALID_FAIL_ON_MODES",
    "VALID_VERDICTS",
    "is_triage_evidence_manifest_dict",
    "pack_triage_evidence",
    "verify_triage_evidence_bundle",
]
