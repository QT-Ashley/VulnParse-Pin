# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import contextmanager
import errno
from importlib import resources
import inspect
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

import duckdb

from vulnparse_pin.io.pfhandler import _UMASK_LOCK, _is_trusted_darwin_root_symlink

_ORIG_OS_OPEN = os.open


_DUCKDB_MEMORY_LIMIT_RE = re.compile(
    r"\A(?:[1-9][0-9]{0,5}(?:\.[0-9]{1,2})?|0\.[0-9]{1,2})(?:[KMGT]i?B|B)\Z",
    re.IGNORECASE,
)
_DUCKDB_THREADS_RE = re.compile(r"\A[1-9][0-9]{0,2}\Z")
_MAX_DUCKDB_THREADS = 256
_TEMP_DIR_FORBIDDEN_CHARS = frozenset("'\";`") | {chr(c) for c in range(0x00, 0x20)} | {chr(0x7F)}


def _validate_duckdb_memory_limit(raw: Any, *, source: str) -> str:
    """Validate a DuckDB memory_limit string against a strict allowlist (fail closed)."""
    if not isinstance(raw, str):
        raise ValueError(
            f"Invalid DuckDB memory_limit from {source}: expected string (e.g. '4GB', '512MB'), "
            f"got {type(raw).__name__}."
        )
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise ValueError(
            f"Invalid DuckDB memory_limit from {source}: control characters are not permitted."
        )
    cleaned = raw.strip(" \t")
    if not cleaned or not _DUCKDB_MEMORY_LIMIT_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid DuckDB memory_limit {raw!r} from {source}: expected positive size with unit "
            "such as '512MB', '4GiB', or '12GB'."
        )
    num_match = re.match(r"\A([0-9]+(?:\.[0-9]+)?)", cleaned)
    if num_match is None or float(num_match.group(1)) <= 0.0:
        raise ValueError(
            f"Invalid DuckDB memory_limit {raw!r} from {source}: limit must be greater than zero."
        )
    return cleaned


def _validate_duckdb_threads(raw: Any, *, source: str) -> int:
    """Validate a DuckDB threads count strictly within 1..256 (fail closed)."""
    if isinstance(raw, bool):
        raise ValueError(
            f"Invalid DuckDB threads {raw!r} from {source}: expected integer in 1..{_MAX_DUCKDB_THREADS}."
        )
    if isinstance(raw, int):
        if raw < 1 or raw > _MAX_DUCKDB_THREADS:
            raise ValueError(
                f"Invalid DuckDB threads {raw!r} from {source}: expected integer in 1..{_MAX_DUCKDB_THREADS}."
            )
        return raw
    if isinstance(raw, str):
        if any(ch in raw for ch in ("\x00", "\r", "\n")):
            raise ValueError(
                f"Invalid DuckDB threads from {source}: control characters are not permitted."
            )
        cleaned = raw.strip(" \t")
        if not cleaned or not _DUCKDB_THREADS_RE.fullmatch(cleaned):
            raise ValueError(
                f"Invalid DuckDB threads {raw!r} from {source}: expected integer in 1..{_MAX_DUCKDB_THREADS}."
            )
        val = int(cleaned)
        if val < 1 or val > _MAX_DUCKDB_THREADS:
            raise ValueError(
                f"Invalid DuckDB threads {raw!r} from {source}: expected integer in 1..{_MAX_DUCKDB_THREADS}."
            )
        return val
    raise ValueError(
        f"Invalid DuckDB threads from {source}: expected integer in 1..{_MAX_DUCKDB_THREADS}, "
        f"got {type(raw).__name__}."
    )


def _validate_duckdb_temp_directory_path(raw: Union[Path, str]) -> Path:
    """Validate a DuckDB temp_directory path (fail closed, no filesystem side effects)."""
    if not isinstance(raw, (Path, str)):
        raise ValueError(
            f"Invalid DuckDB temp_directory: expected Path or str, got {type(raw).__name__}."
        )
    raw_str = str(raw)
    if not raw_str.strip():
        raise ValueError("Invalid DuckDB temp_directory: path must not be empty.")
    if any(ch in _TEMP_DIR_FORBIDDEN_CHARS for ch in raw_str):
        raise ValueError(
            f"Invalid DuckDB temp_directory {raw_str!r}: forbidden quote, semicolon, or control character."
        )
    target = Path(raw_str).expanduser()
    if not target.is_absolute():
        target = Path(os.getcwd()) / target
    expanded_str = str(target)
    if any(ch in _TEMP_DIR_FORBIDDEN_CHARS for ch in expanded_str):
        raise ValueError(
            f"Invalid DuckDB temp_directory {expanded_str!r}: forbidden quote, semicolon, or control character."
        )
    _check_no_symlinks_or_loops(target, label="DuckDB temp directory")
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return target
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in DuckDB temp directory: {target}") from exc
        raise ValueError(f"Could not inspect DuckDB temp directory: {target}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink DuckDB temp directory: {target}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected directory for DuckDB temp directory: {target}")
    return target


def _prepare_duckdb_temp_directory(target: Path) -> Path:
    """Create and harden a validated DuckDB temp_directory with 0o700 POSIX permissions."""
    prepared = ensure_safe_dir_non_pfh(target, label="DuckDB temp directory", dir_mode=0o700)
    _check_no_symlinks_or_loops(prepared, label="DuckDB temp directory")
    st = os.lstat(prepared)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink DuckDB temp directory: {prepared}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected directory for DuckDB temp directory: {prepared}")
    if os.name == "posix":
        os.chmod(prepared, 0o700)
    return prepared


def _resolve_duckdb_pragmas(
    *,
    memory_limit: Optional[str],
    temp_directory: Optional[Union[Path, str]],
    threads: Optional[int],
) -> Tuple[Optional[str], Optional[Path], Optional[int]]:
    """Resolve and strictly validate DuckDB resource pragmas from kwargs or environment."""
    eff_memory: Optional[str] = None
    if memory_limit is not None:
        eff_memory = _validate_duckdb_memory_limit(memory_limit, source="memory_limit argument")
    else:
        env_mem = os.environ.get("VPP_DUCKDB_MEMORY_LIMIT")
        if env_mem is not None and env_mem != "":
            eff_memory = _validate_duckdb_memory_limit(env_mem, source="VPP_DUCKDB_MEMORY_LIMIT")

    eff_threads: Optional[int] = None
    if threads is not None:
        eff_threads = _validate_duckdb_threads(threads, source="threads argument")
    else:
        env_threads = os.environ.get("VPP_DUCKDB_THREADS")
        if env_threads is not None and env_threads != "":
            eff_threads = _validate_duckdb_threads(env_threads, source="VPP_DUCKDB_THREADS")

    eff_temp_dir: Optional[Path] = None
    if temp_directory is not None:
        eff_temp_dir = _validate_duckdb_temp_directory_path(temp_directory)

    return eff_memory, eff_temp_dir, eff_threads


def _reject_hardlinked_regular_file(st: os.stat_result, path: Path, *, label: str) -> None:
    """Fail closed on POSIX regular files with st_nlink > 1 (never rejects directories)."""
    if (
        os.name == "posix"
        and stat.S_ISREG(st.st_mode)
        and int(getattr(st, "st_nlink", 1)) > 1
    ):
        raise ValueError(
            f"Refusing hardlinked regular file for {label} (st_nlink={st.st_nlink}): {path}"
        )


def _regular_file_size_fail_closed(path: Path, *, label: str) -> int:
    """Return file size in bytes (0 if absent), failing closed on symlinks or non-regular files."""
    _check_no_symlinks_or_loops(path, label=label)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return 0
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {path}") from exc
        raise ValueError(f"Could not inspect {label}: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file for {label}: {path}")
    _reject_hardlinked_regular_file(st, path, label=label)
    return int(st.st_size)


def _check_no_symlinks_or_loops(target: Path, *, label: str) -> None:
    """Fail closed if any path segment or the target path is a symlink/loop."""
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


def _validate_duckdb_paths(path: Path) -> None:
    """Validate DuckDB workspace path, ancestors, and WAL/temp sidecars against symlinks."""
    _check_no_symlinks_or_loops(path, label="DuckDB workspace path")
    for suffix, label in ((".wal", "DuckDB WAL sidecar"), (".tmp", "DuckDB temp sidecar")):
        sidecar = Path(f"{path}{suffix}")
        try:
            st = os.lstat(sidecar)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop in {label}: {sidecar}") from exc
            raise ValueError(f"Could not inspect {label}: {sidecar}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink {label}: {sidecar}")


def _chmod_0600_if_exists(path: Path) -> None:
    """Enforce owner-only 0o600 POSIX permissions on an existing regular DB/WAL file."""
    if os.name != "posix":
        return
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink DuckDB artifact: {path}")
    if stat.S_ISREG(st.st_mode):
        os.chmod(path, 0o600)


def _validate_posix_mode(mode: int, *, label: str) -> int:
    """Validate an explicit POSIX file/directory permission mode within 0o000..0o777."""
    if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0 or mode > 0o777:
        raise ValueError(f"Invalid POSIX {label} {mode!r}; expected 0o000..0o777.")
    return mode


def _dir_fd_supported(fn: Any) -> bool:
    if fn in os.supports_dir_fd:
        return True
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "dir_fd" in params


def _lstat_supports_dir_fd(lstat_fn: Any) -> bool:
    return _dir_fd_supported(lstat_fn)


def _replace_supports_dir_fd(replace_fn: Any) -> bool:
    if replace_fn in os.supports_dir_fd:
        return True
    try:
        params = inspect.signature(replace_fn).parameters
    except (TypeError, ValueError):
        return False
    if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()):
        return True
    return "src_dir_fd" in params and "dst_dir_fd" in params


def _resolve_open_parent_dir_db(parent: Path, *, label: str) -> Path:
    st_p = os.lstat(str(parent))
    if stat.S_ISLNK(st_p.st_mode):
        darwin_p = _is_trusted_darwin_root_symlink(parent, st_p)
        if darwin_p is None:
            raise ValueError(f"Refusing symlink parent directory for {label}: {parent}")
        return darwin_p
    if not stat.S_ISDIR(st_p.st_mode):
        raise ValueError(f"Refusing non-directory parent for {label}: {parent}")
    return parent


def _open_darwin_trusted_root_fd(darwin_p: Path, dir_flags: int) -> int:
    """Open a trusted macOS root symlink target (e.g. /private/var) segment-by-segment."""
    sub_fd = _ORIG_OS_OPEN(os.sep, dir_flags)
    try:
        for dseg in darwin_p.parts[1:]:
            if not dseg or dseg in (".", ".."):
                continue
            n_fd = _ORIG_OS_OPEN(dseg, dir_flags, dir_fd=sub_fd)
            os.close(sub_fd)
            sub_fd = n_fd
    except BaseException:
        try:
            os.close(sub_fd)
        except OSError:
            pass
        raise
    return sub_fd


def open_dir_pinned_nofollow(
    dir_path: Union[Path, str],
    *,
    label: str = "directory",
    error_cls: type[Exception] = ValueError,
) -> int:
    """
    Open ``dir_path`` via segment-by-segment ``O_RDONLY | O_DIRECTORY | O_NOFOLLOW`` ``dir_fd``
    traversal from ``/`` (honoring trusted macOS root symlinks ``/tmp``, ``/var``, ``/etc``
    only at root depth 0), eliminating any ancestor-symlink TOCTOU window between symlink
    validation and ``os.open``.
    """
    raw = Path(dir_path).expanduser()
    try:
        _check_no_symlinks_or_loops(raw, label=label)
    except ValueError as exc:
        if error_cls is ValueError:
            raise
        raise error_cls(str(exc)) from exc

    abs_p = Path(os.path.normpath(os.path.abspath(str(raw))))
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if (
        os.name != "posix"
        or not hasattr(os, "O_DIRECTORY")
        or not _dir_fd_supported(_ORIG_OS_OPEN)
    ):
        try:
            open_parent = _resolve_open_parent_dir_db(abs_p, label=label)
        except ValueError as exc:
            if error_cls is ValueError:
                raise
            raise error_cls(str(exc)) from exc
        try:
            return _ORIG_OS_OPEN(str(open_parent), dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise error_cls(
                    f"Refusing symlink or non-directory in {label}: {abs_p}"
                ) from exc
            raise

    parts = abs_p.parts
    if not parts or parts[0] != os.sep:
        raise error_cls(f"Expected absolute POSIX path for {label}: {abs_p}")

    cur_fd = _ORIG_OS_OPEN(os.sep, dir_flags)
    try:
        for idx, seg in enumerate(parts[1:]):
            if not seg or seg in (".", ".."):
                continue
            try:
                next_fd = _ORIG_OS_OPEN(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR) and idx == 0:
                    top_path = Path(os.sep) / seg
                    st_top = os.lstat(str(top_path))
                    darwin_p = _is_trusted_darwin_root_symlink(top_path, st_top)
                    if darwin_p is not None:
                        next_fd = _open_darwin_trusted_root_fd(darwin_p, dir_flags)
                    elif stat.S_ISLNK(st_top.st_mode):
                        raise error_cls(
                            f"Refusing symlink directory in {label}: {top_path}"
                        ) from exc
                    else:
                        raise error_cls(
                            f"Refusing symlink or non-directory segment '{seg}' in {label}: {abs_p}"
                        ) from exc
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise error_cls(
                        f"Refusing symlink or non-directory segment '{seg}' in {label}: {abs_p}"
                    ) from exc
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
        raise
    return cur_fd


def mkdir_parents_pinned(
    dir_path: Union[Path, str],
    *,
    mode: Optional[int] = 0o700,
    label: str = "directory",
    created_out: Optional[List[Path]] = None,
    error_cls: type[Exception] = ValueError,
) -> Path:
    """
    Create missing directory segments one by one via ``O_DIRECTORY | O_NOFOLLOW`` ``dir_fd``
    traversal so an attacker cannot swap an intermediate segment to a symlink mid-creation.
    When ``created_out`` is provided, appends each segment truly created by this call in
    shallowest-to-deepest order as soon as ``os.mkdir`` succeeds.
    """
    dmode: Optional[int] = _validate_posix_mode(mode, label="dir_mode") if mode is not None else None
    raw = Path(dir_path).expanduser()
    abs_p = Path(os.path.normpath(os.path.abspath(str(raw))))
    try:
        _check_no_symlinks_or_loops(abs_p, label=label)
    except ValueError as exc:
        if error_cls is ValueError:
            raise
        raise error_cls(str(exc)) from exc
    if (
        os.name != "posix"
        or not _dir_fd_supported(os.mkdir)
        or not _dir_fd_supported(_ORIG_OS_OPEN)
        or not hasattr(os, "O_DIRECTORY")
    ):
        if not abs_p.exists():
            missing_non_posix: List[Path] = []
            probe = abs_p
            while not os.path.lexists(str(probe)):
                missing_non_posix.append(probe)
                if probe.parent == probe:
                    break
                probe = probe.parent
            for seg_path in reversed(missing_non_posix):
                try:
                    if dmode is not None and os.name == "posix":
                        with _UMASK_LOCK:
                            old_umask = os.umask(0o777 & ~dmode)
                            try:
                                os.mkdir(str(seg_path), dmode)
                            finally:
                                os.umask(old_umask)
                    elif dmode is not None:
                        os.mkdir(seg_path, dmode)
                    else:
                        os.mkdir(seg_path)
                    if created_out is not None:
                        created_out.append(seg_path)
                except FileExistsError:
                    pass
        try:
            _check_no_symlinks_or_loops(abs_p, label=label)
        except ValueError as exc:
            if error_cls is ValueError:
                raise
            raise error_cls(str(exc)) from exc
        if not abs_p.is_dir():
            raise error_cls(f"Expected directory for {label}, found non-directory: {abs_p}")
        return abs_p

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    parts = abs_p.parts
    if not parts or parts[0] != os.sep:
        raise error_cls(f"Expected absolute POSIX path for {label}: {abs_p}")

    cur_fd = _ORIG_OS_OPEN(os.sep, dir_flags)
    cur_path = Path(os.sep)
    try:
        for idx, seg in enumerate(parts[1:]):
            if not seg or seg in (".", ".."):
                continue
            cur_path = cur_path / seg
            try:
                next_fd = _ORIG_OS_OPEN(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                created_here = False
                if dmode is not None:
                    with _UMASK_LOCK:
                        old_umask = os.umask(0o777 & ~dmode)
                        try:
                            try:
                                os.mkdir(seg, dmode, dir_fd=cur_fd)
                                created_here = True
                            except FileExistsError:
                                pass
                        finally:
                            os.umask(old_umask)
                else:
                    try:
                        os.mkdir(seg, 0o777, dir_fd=cur_fd)
                        created_here = True
                    except FileExistsError:
                        pass
                if created_here and created_out is not None:
                    created_out.append(cur_path)
                try:
                    next_fd = _ORIG_OS_OPEN(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise error_cls(
                            f"Refusing symlink or non-directory segment '{seg}' in {label}: {abs_p}"
                        ) from exc
                    raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR) and idx == 0:
                    top_path = Path(os.sep) / seg
                    st_top = os.lstat(str(top_path))
                    darwin_p = _is_trusted_darwin_root_symlink(top_path, st_top)
                    if darwin_p is not None:
                        next_fd = _open_darwin_trusted_root_fd(darwin_p, dir_flags)
                    elif stat.S_ISLNK(st_top.st_mode):
                        raise error_cls(
                            f"Refusing symlink directory in {label}: {top_path}"
                        ) from exc
                    else:
                        raise error_cls(
                            f"Refusing symlink or non-directory segment '{seg}' in {label}: {abs_p}"
                        ) from exc
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise error_cls(
                        f"Refusing symlink or non-directory segment '{seg}' in {label}: {abs_p}"
                    ) from exc
                else:
                    raise
            os.close(cur_fd)
            cur_fd = next_fd
    finally:
        if cur_fd >= 0:
            try:
                os.close(cur_fd)
            except OSError:
                pass
    try:
        _check_no_symlinks_or_loops(abs_p, label=label)
    except ValueError as exc:
        if error_cls is ValueError:
            raise
        raise error_cls(str(exc)) from exc
    return abs_p


def ensure_safe_dir_non_pfh(
    dir_path: Union[Path, str],
    *,
    label: str = "output directory",
    dir_mode: int = 0o700,
) -> Path:
    """Validate all ancestors for symlinks/loops and create a directory with restricted POSIX perms."""
    dmode = _validate_posix_mode(dir_mode, label="dir_mode")
    target = Path(dir_path).expanduser()
    _check_no_symlinks_or_loops(target, label=label)
    if target.exists() and not target.is_dir():
        raise ValueError(f"Expected directory for {label}, found non-directory: {target}")
    if not target.exists():
        mkdir_parents_pinned(target, mode=dmode, label=label)
    _check_no_symlinks_or_loops(target, label=label)
    if not target.is_dir():
        raise ValueError(f"Expected directory for {label}, found non-directory: {target}")
    return target


@contextmanager
def open_for_write_non_pfh(
    target_path: Union[Path, str],
    *,
    label: str = "output file",
    encoding: str = "utf-8",
    newline: Optional[str] = None,
    file_mode: int = 0o600,
    dir_mode: int = 0o700,
) -> Iterator[Any]:
    """
    Safely write a file without PFH: validate all ancestors against symlinks/loops,
    create missing parents via per-segment ``dir_fd`` traversal under restricted dir umask,
    pin parent ``dir_fd`` (``O_DIRECTORY | O_NOFOLLOW``), verify ``(st_dev, st_ino)`` parent
    identity and ``dir_fd`` target invariants before ``dir_fd``-pinned ``os.replace``, and
    clean up FDs/temp files on ``BaseException`` (including ``KeyboardInterrupt``).
    """
    dmode = _validate_posix_mode(dir_mode, label="dir_mode")
    fmode = _validate_posix_mode(file_mode, label="file_mode")
    target = Path(target_path).expanduser()
    _check_no_symlinks_or_loops(target, label=label)
    ensure_safe_dir_non_pfh(target.parent, label=f"{label} parent directory", dir_mode=dmode)
    _check_no_symlinks_or_loops(target, label=label)

    if os.path.lexists(str(target)):
        try:
            st = os.lstat(target)
        except OSError as exc:
            raise ValueError(f"Could not inspect {label}: {target}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink {label}: {target}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file for {label}: {target}")
        _reject_hardlinked_regular_file(st, target, label=label)

    open_parent = (
        _resolve_open_parent_dir_db(target.parent, label=label)
        if os.name == "posix"
        else target.parent
    )
    tmp_name = f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = open_parent / tmp_name
    replace_target = open_parent / target.name
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    parent_dir_fd = -1
    if os.name == "posix":
        parent_dir_fd = open_dir_pinned_nofollow(target.parent, label=label, error_cls=ValueError)

    fd = -1
    fh: Any = None
    tmp_created = False
    tmp_unlink = True
    try:
        parent_st_orig = os.fstat(parent_dir_fd) if parent_dir_fd >= 0 else None
        if os.name == "posix":
            with _UMASK_LOCK:
                old_umask = os.umask(0o777 & ~fmode)
                try:
                    if parent_dir_fd >= 0 and _dir_fd_supported(os.open):
                        fd = os.open(tmp_name, open_flags, fmode, dir_fd=parent_dir_fd)
                    else:
                        fd = os.open(str(tmp_path), open_flags, fmode)
                finally:
                    os.umask(old_umask)
        else:
            fd = os.open(str(tmp_path), open_flags, fmode)
        tmp_created = True
        fst_tmp = os.fstat(fd)
        if not stat.S_ISREG(fst_tmp.st_mode):
            raise ValueError(f"Refusing non-regular temp file for {label}: {tmp_path}")
        _reject_hardlinked_regular_file(fst_tmp, tmp_path, label=f"{label} staging file")
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, fmode)
        fh = os.fdopen(fd, "w", encoding=encoding, newline=newline)
        fd = -1
        yield fh
        fh.flush()
        if hasattr(fh, "fileno"):
            os.fsync(fh.fileno())
        fh.close()
        fh = None

        _check_no_symlinks_or_loops(target, label=label)
        if parent_st_orig is not None:
            chk_fd = open_dir_pinned_nofollow(target.parent, label=label, error_cls=ValueError)
            try:
                st_cur_parent = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if not stat.S_ISDIR(st_cur_parent.st_mode):
                raise ValueError(f"Refusing symlink or non-directory parent for {label}: {open_parent}")
            if (st_cur_parent.st_dev, st_cur_parent.st_ino) != (parent_st_orig.st_dev, parent_st_orig.st_ino):
                raise ValueError(
                    f"Refusing atomic replace because parent directory changed mid-write for {label}: {open_parent}"
                )
        st_final: Optional[os.stat_result] = None
        if parent_dir_fd >= 0 and _lstat_supports_dir_fd(os.lstat):
            try:
                st_final = os.lstat(target.name, dir_fd=parent_dir_fd)
            except FileNotFoundError:
                st_final = None
        elif os.path.lexists(str(replace_target)):
            st_final = os.lstat(replace_target)
        if st_final is not None:
            if stat.S_ISLNK(st_final.st_mode):
                raise ValueError(f"Refusing symlink {label}: {target}")
            if not stat.S_ISREG(st_final.st_mode):
                raise ValueError(f"Refusing non-regular file for {label}: {target}")
            _reject_hardlinked_regular_file(st_final, target, label=label)
        if parent_dir_fd >= 0 and _replace_supports_dir_fd(os.replace):
            os.replace(tmp_name, target.name, src_dir_fd=parent_dir_fd, dst_dir_fd=parent_dir_fd)
        else:
            os.replace(tmp_path, replace_target)
        tmp_unlink = False
        if parent_dir_fd >= 0:
            try:
                os.fsync(parent_dir_fd)
            except OSError:
                pass
    except BaseException:
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass
            fh = None
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = -1
        if tmp_created and tmp_unlink:
            if parent_dir_fd >= 0 and _dir_fd_supported(os.unlink):
                try:
                    os.unlink(tmp_name, dir_fd=parent_dir_fd)
                except OSError:
                    pass
            elif os.path.lexists(str(tmp_path)):
                try:
                    os.unlink(str(tmp_path))
                except OSError:
                    pass
        raise
    finally:
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if parent_dir_fd >= 0:
            try:
                os.close(parent_dir_fd)
            except OSError:
                pass


def _stat_regular_snapshot_file(
    path: Path,
    *,
    label: str,
    allow_missing: bool,
) -> Optional[Tuple[int, int, int, int]]:
    """Inspect a snapshot source path via lstat, rejecting symlinks and non-regular files."""
    _check_no_symlinks_or_loops(path, label=label)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {path}") from exc
        raise
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file for {label}: {path}")
    _reject_hardlinked_regular_file(st, path, label=label)
    mtime_ns = st.st_mtime_ns if st.st_mtime_ns is not None else int(st.st_mtime * 1_000_000_000)
    return (st.st_dev, st.st_ino, st.st_size, mtime_ns)


def _unlink_snapshot_artifact_best_effort(path: Path) -> None:
    """Best-effort unlink of a snapshot artifact (never unlinking symlinks, non-regulars, or hardlinks)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return
    if os.name == "posix" and int(getattr(st, "st_nlink", 1)) > 1:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _assert_safe_snapshot_destination(dst: Path, *, label: str) -> None:
    """Reject pre-existing symlink, non-regular, or POSIX hardlinked regular snapshot destination."""
    _check_no_symlinks_or_loops(dst, label=f"{label} snapshot destination")
    if not os.path.lexists(str(dst)):
        return
    try:
        lst_dst = os.lstat(dst)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(
                f"Refusing symlink loop in {label} snapshot destination: {dst}"
            ) from exc
        raise
    if stat.S_ISLNK(lst_dst.st_mode):
        raise ValueError(f"Refusing symlink {label} snapshot destination: {dst}")
    if not stat.S_ISREG(lst_dst.st_mode):
        raise ValueError(f"Refusing non-regular file for {label} snapshot destination: {dst}")
    _reject_hardlinked_regular_file(lst_dst, dst, label=f"{label} snapshot destination")


def _copy_snapshot_file_0600(
    src: Path,
    dst: Path,
    *,
    label: str,
    pfh: Optional[Any],
    expected_dev_ino: Tuple[int, int],
    allow_missing_src: bool,
) -> Optional[int]:
    """
    Atomically copy a single regular snapshot file into `dst` via an exclusive sibling temp
    file (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0o600`), `os.fsync`, and `os.replace`.
    Returns copied byte count, or `None` when a retryable concurrent source change
    (inode rotation or WAL disappearance) is detected.
    """
    _assert_safe_snapshot_destination(dst, label=label)

    src_fh: Any = None
    src_fd = -1
    dst_fh: Any = None
    dst_fd = -1
    tmp_dst: Optional[Path] = None
    created_tmp = False
    try:
        if pfh is not None:
            try:
                src_fh = pfh.open_for_read(src, mode="rb", label=label, log=False)
            except Exception as exc:
                # Re-check symlinks first so symlink swaps always fail closed as ValueError.
                _check_no_symlinks_or_loops(src, label=label)
                if allow_missing_src and (
                    isinstance(exc, FileNotFoundError)
                    or isinstance(exc.__cause__, FileNotFoundError)
                    or (not os.path.lexists(str(src)) and "does not exist" in str(exc).lower())
                ):
                    return None
                raise
            if hasattr(src_fh, "fileno"):
                fst_src = os.fstat(src_fh.fileno())
                if not stat.S_ISREG(fst_src.st_mode):
                    raise ValueError(f"Refusing non-regular file for {label}: {src}")
                _reject_hardlinked_regular_file(fst_src, src, label=label)
                if (fst_src.st_dev, fst_src.st_ino) != expected_dev_ino:
                    _stat_regular_snapshot_file(src, label=label, allow_missing=allow_missing_src)
                    return None
        else:
            open_read_flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0)
            )
            src_parent_fd = -1
            src_parent_st_pre: Optional[os.stat_result] = None
            try:
                if os.name == "posix":
                    try:
                        pin_src_fd = open_dir_pinned_nofollow(
                            src.parent, label=f"{label} parent", error_cls=ValueError
                        )
                    except FileNotFoundError:
                        if allow_missing_src:
                            return None
                        raise
                    if _dir_fd_supported(os.open):
                        src_parent_fd = pin_src_fd
                        src_parent_st_pre = os.fstat(src_parent_fd)
                    else:
                        try:
                            src_parent_st_pre = os.fstat(pin_src_fd)
                        finally:
                            os.close(pin_src_fd)
                try:
                    if src_parent_fd >= 0 and _dir_fd_supported(os.open):
                        src_fd = os.open(src.name, open_read_flags, dir_fd=src_parent_fd)
                    else:
                        src_fd = os.open(str(src), open_read_flags)
                except FileNotFoundError:
                    if allow_missing_src:
                        return None
                    raise
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError(f"Refusing symlink {label}: {src}") from exc
                    if exc.errno == getattr(errno, "ENXIO", -1):
                        raise ValueError(f"Refusing non-regular file for {label}: {src}") from exc
                    raise
            finally:
                if src_parent_fd >= 0:
                    try:
                        os.close(src_parent_fd)
                    except OSError:
                        pass
            fst_src = os.fstat(src_fd)
            if not stat.S_ISREG(fst_src.st_mode):
                raise ValueError(f"Refusing non-regular file for {label}: {src}")
            _reject_hardlinked_regular_file(fst_src, src, label=label)
            if src_parent_st_pre is not None:
                chk_src_fd = open_dir_pinned_nofollow(
                    src.parent, label=f"{label} parent", error_cls=ValueError
                )
                try:
                    src_parent_st_post = os.fstat(chk_src_fd)
                finally:
                    os.close(chk_src_fd)
                if (src_parent_st_post.st_dev, src_parent_st_post.st_ino) != (
                    src_parent_st_pre.st_dev,
                    src_parent_st_pre.st_ino,
                ):
                    raise ValueError(
                        f"Concurrent parent directory replacement detected while reading {label}: {src}"
                    )
            if (fst_src.st_dev, fst_src.st_ino) != expected_dev_ino:
                _stat_regular_snapshot_file(src, label=label, allow_missing=allow_missing_src)
                return None
            src_fh = os.fdopen(src_fd, "rb")
            src_fd = -1

        open_parent = (
            _resolve_open_parent_dir_db(dst.parent, label=f"{label} snapshot")
            if os.name == "posix"
            else dst.parent
        )
        tmp_name = f".{dst.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        tmp_dst = open_parent / tmp_name
        replace_dst = open_parent / dst.name
        open_write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        parent_dir_fd = -1
        parent_st_orig: Optional[os.stat_result] = None
        if os.name == "posix":
            pin_fd = open_dir_pinned_nofollow(
                dst.parent, label=f"{label} snapshot", error_cls=ValueError
            )
            if _dir_fd_supported(os.open):
                parent_dir_fd = pin_fd
                parent_st_orig = os.fstat(parent_dir_fd)
            else:
                try:
                    parent_st_orig = os.fstat(pin_fd)
                finally:
                    os.close(pin_fd)
        try:
            try:
                if os.name == "posix":
                    with _UMASK_LOCK:
                        prev_umask = os.umask(0o177)
                        try:
                            if parent_dir_fd >= 0 and _dir_fd_supported(os.open):
                                dst_fd = os.open(tmp_name, open_write_flags, 0o600, dir_fd=parent_dir_fd)
                            else:
                                dst_fd = os.open(str(tmp_dst), open_write_flags, 0o600)
                        finally:
                            os.umask(prev_umask)
                else:
                    dst_fd = os.open(str(tmp_dst), open_write_flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(
                        f"Refusing symlink {label} snapshot destination: {tmp_dst}"
                    ) from exc
                raise
            created_tmp = True
            fst_dst = os.fstat(dst_fd)
            if not stat.S_ISREG(fst_dst.st_mode):
                raise ValueError(
                    f"Refusing non-regular file for {label} snapshot staging file: {tmp_dst}"
                )
            _reject_hardlinked_regular_file(fst_dst, tmp_dst, label=f"{label} snapshot staging file")
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(dst_fd, 0o600)

            dst_fh = os.fdopen(dst_fd, "wb")
            dst_fd = -1

            bytes_copied = 0
            while True:
                chunk = src_fh.read(1024 * 1024)
                if not chunk:
                    break
                dst_fh.write(chunk)
                bytes_copied += len(chunk)
            dst_fh.flush()
            os.fsync(dst_fh.fileno())
            dst_fh.close()
            dst_fh = None

            _assert_safe_snapshot_destination(dst, label=label)
            if parent_st_orig is not None:
                chk_fd = open_dir_pinned_nofollow(
                    dst.parent, label=f"{label} snapshot", error_cls=ValueError
                )
                try:
                    st_cur_parent = os.fstat(chk_fd)
                finally:
                    os.close(chk_fd)
                if not stat.S_ISDIR(st_cur_parent.st_mode):
                    raise ValueError(
                        f"Refusing symlink or non-directory parent for {label} snapshot: {open_parent}"
                    )
                if (st_cur_parent.st_dev, st_cur_parent.st_ino) != (
                    parent_st_orig.st_dev,
                    parent_st_orig.st_ino,
                ):
                    raise ValueError(
                        f"Refusing atomic replace because parent directory changed mid-write for "
                        f"{label} snapshot: {open_parent}"
                    )
            st_pre_dst: Optional[os.stat_result] = None
            if parent_dir_fd >= 0 and _lstat_supports_dir_fd(os.lstat):
                try:
                    st_pre_dst = os.lstat(dst.name, dir_fd=parent_dir_fd)
                except FileNotFoundError:
                    st_pre_dst = None
            elif os.path.lexists(str(replace_dst)):
                st_pre_dst = os.lstat(replace_dst)
            if st_pre_dst is not None:
                if stat.S_ISLNK(st_pre_dst.st_mode) or not stat.S_ISREG(st_pre_dst.st_mode):
                    raise ValueError(f"Refusing non-regular or symlink {label} snapshot destination: {dst}")
                _reject_hardlinked_regular_file(st_pre_dst, dst, label=f"{label} snapshot destination")
            if parent_dir_fd >= 0 and _replace_supports_dir_fd(os.replace):
                os.replace(tmp_name, dst.name, src_dir_fd=parent_dir_fd, dst_dir_fd=parent_dir_fd)
            else:
                os.replace(tmp_dst, replace_dst)
            created_tmp = False
            if parent_dir_fd >= 0:
                try:
                    os.fsync(parent_dir_fd)
                except OSError:
                    pass
            return bytes_copied
        except BaseException:
            if dst_fh is not None:
                try:
                    dst_fh.close()
                except Exception:
                    pass
                dst_fh = None
            if dst_fd >= 0:
                try:
                    os.close(dst_fd)
                except OSError:
                    pass
                dst_fd = -1
            if created_tmp:
                if parent_dir_fd >= 0 and _dir_fd_supported(os.unlink):
                    try:
                        os.unlink(tmp_name, dir_fd=parent_dir_fd)
                    except OSError:
                        pass
                elif tmp_dst is not None:
                    _unlink_snapshot_artifact_best_effort(tmp_dst)
                created_tmp = False
            raise
        finally:
            if parent_dir_fd >= 0:
                try:
                    os.close(parent_dir_fd)
                except OSError:
                    pass
    except BaseException:
        if dst_fh is not None:
            try:
                dst_fh.close()
            except Exception:
                pass
            dst_fh = None
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass
            dst_fd = -1
        if created_tmp and tmp_dst is not None:
            _unlink_snapshot_artifact_best_effort(tmp_dst)
        raise
    finally:
        if dst_fh is not None:
            try:
                dst_fh.close()
            except Exception:
                pass
        if dst_fd >= 0:
            try:
                os.close(dst_fd)
            except OSError:
                pass
        if src_fh is not None:
            try:
                src_fh.close()
            except Exception:
                pass
        if src_fd >= 0:
            try:
                os.close(src_fd)
            except OSError:
                pass


def copy_readonly_duckdb_snapshot(
    src_db: Union[Path, str],
    dst_db: Union[Path, str],
    *,
    pfh: Optional[Any] = None,
    max_attempts: int = 3,
) -> Path:
    """
    Capture a consistent, zero-source-write copy of a DuckDB database (and optional
    `.wal` sidecar) into `dst_db` with mode 0o600, rejecting symlinks/non-regular files
    and retrying on concurrent source mutation.
    """
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError(f"max_attempts must be a positive integer, got {max_attempts!r}.")

    src_path = Path(src_db).expanduser()
    dst_path = Path(dst_db).expanduser()
    src_wal = Path(f"{src_path}.wal")
    dst_wal = Path(f"{dst_path}.wal")

    # Validate source paths before creating destination directories or files.
    _check_no_symlinks_or_loops(src_path, label="DuckDB workspace path")
    _check_no_symlinks_or_loops(src_wal, label="DuckDB WAL sidecar")
    try:
        _stat_regular_snapshot_file(src_path, label="DuckDB workspace path", allow_missing=False)
    except FileNotFoundError:
        if pfh is not None:
            pfh.ensure_readable_file(src_path, label="DuckDB Workspace", log=False)
        raise
    if pfh is not None:
        pfh.ensure_readable_file(src_path, label="DuckDB Workspace", log=False)

    _check_no_symlinks_or_loops(dst_path, label="DuckDB snapshot destination")
    _check_no_symlinks_or_loops(dst_wal, label="DuckDB WAL snapshot destination")
    ensure_safe_dir_non_pfh(dst_path.parent, label="DuckDB snapshot destination directory")
    _assert_safe_snapshot_destination(dst_path, label="DuckDB Workspace")
    _assert_safe_snapshot_destination(dst_wal, label="DuckDB WAL sidecar")

    try:
        for _attempt in range(max_attempts):
            db_before = _stat_regular_snapshot_file(
                src_path,
                label="DuckDB workspace path",
                allow_missing=False,
            )
            assert db_before is not None
            wal_before = _stat_regular_snapshot_file(
                src_wal,
                label="DuckDB WAL sidecar",
                allow_missing=True,
            )

            db_bytes = _copy_snapshot_file_0600(
                src_path,
                dst_path,
                label="DuckDB Workspace",
                pfh=pfh,
                expected_dev_ino=(db_before[0], db_before[1]),
                allow_missing_src=False,
            )
            if db_bytes is None or db_bytes != db_before[2]:
                _unlink_snapshot_artifact_best_effort(dst_path)
                _unlink_snapshot_artifact_best_effort(dst_wal)
                continue

            if wal_before is not None:
                wal_bytes = _copy_snapshot_file_0600(
                    src_wal,
                    dst_wal,
                    label="DuckDB WAL sidecar",
                    pfh=pfh,
                    expected_dev_ino=(wal_before[0], wal_before[1]),
                    allow_missing_src=True,
                )
                if wal_bytes is None or wal_bytes != wal_before[2]:
                    _unlink_snapshot_artifact_best_effort(dst_path)
                    _unlink_snapshot_artifact_best_effort(dst_wal)
                    continue
            else:
                _unlink_snapshot_artifact_best_effort(dst_wal)

            db_after = _stat_regular_snapshot_file(
                src_path,
                label="DuckDB workspace path",
                allow_missing=False,
            )
            wal_after = _stat_regular_snapshot_file(
                src_wal,
                label="DuckDB WAL sidecar",
                allow_missing=True,
            )
            if db_after == db_before and wal_after == wal_before:
                return dst_path

            _unlink_snapshot_artifact_best_effort(dst_path)
            _unlink_snapshot_artifact_best_effort(dst_wal)
    except BaseException:
        _unlink_snapshot_artifact_best_effort(dst_path)
        _unlink_snapshot_artifact_best_effort(dst_wal)
        raise

    _unlink_snapshot_artifact_best_effort(dst_path)
    _unlink_snapshot_artifact_best_effort(dst_wal)
    raise RuntimeError(
        f"Failed to capture a consistent read-only DuckDB snapshot of '{src_path}' "
        f"after {max_attempts} attempts due to concurrent mutation."
    )


def _load_schema_sql() -> str:
    return resources.files("vulnparse_pin.storage").joinpath("schema.sql").read_text(encoding="utf-8")


class VppDatabase:
    """
    DuckDB-backed local workspace (.vpp.db) for VulnParse-Pin v2.0.0.
    Supports context-manager lifecycle, explicit .close(), POSIX 0o600 creation perms,
    and fast columnar bulk operations.
    """

    def __init__(
        self,
        db_path: Union[Path, str],
        *,
        read_only: bool = False,
        memory_limit: Optional[str] = None,
        temp_directory: Optional[Union[Path, str]] = None,
        threads: Optional[int] = None,
    ) -> None:
        self.read_only = bool(read_only)
        self._closed = False
        self._in_tx = False

        eff_memory, eff_temp_dir, eff_threads = _resolve_duckdb_pragmas(
            memory_limit=memory_limit,
            temp_directory=temp_directory,
            threads=threads,
        )
        self.memory_limit: Optional[str] = eff_memory
        self.temp_directory: Optional[Path] = eff_temp_dir
        self.threads: Optional[int] = eff_threads

        if str(db_path).strip() == ":memory:":
            if self.read_only:
                raise ValueError("Cannot open an uninitialized ':memory:' DuckDB workspace with read_only=True.")
            if self.temp_directory is not None:
                self.temp_directory = _prepare_duckdb_temp_directory(self.temp_directory)
            self.db_path: Union[Path, str] = ":memory:"
            self._conn = duckdb.connect(":memory:")
            try:
                self._apply_resource_pragmas()
                self.initialize_schema()
            except BaseException:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._closed = True
                raise
            return

        path = Path(db_path).expanduser()
        _validate_duckdb_paths(path)
        if not self.read_only:
            ensure_safe_dir_non_pfh(path.parent, label="DuckDB workspace parent directory")
            _validate_duckdb_paths(path)

        try:
            st = os.lstat(path)
            is_new = False
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink DuckDB workspace path: {path}")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Expected regular file for DuckDB workspace path: {path}")
        except FileNotFoundError:
            is_new = True

        if self.read_only and is_new:
            raise FileNotFoundError(f"DuckDB workspace does not exist: {path}")

        if self.temp_directory is not None:
            self.temp_directory = _prepare_duckdb_temp_directory(self.temp_directory)

        self.db_path = path
        if os.name == "posix" and not self.read_only:
            # Restrict umask during connect so new .db/.wal files are born 0o600 without a race window.
            with _UMASK_LOCK:
                prev_umask = os.umask(0o177)
                try:
                    self._conn = duckdb.connect(str(path), read_only=self.read_only)
                finally:
                    os.umask(prev_umask)
        else:
            self._conn = duckdb.connect(str(path), read_only=self.read_only)

        try:
            self._apply_resource_pragmas()
            if not self.read_only:
                _chmod_0600_if_exists(path)
                _chmod_0600_if_exists(Path(f"{path}.wal"))
                self.initialize_schema()
                _chmod_0600_if_exists(path)
                _chmod_0600_if_exists(Path(f"{path}.wal"))
        except BaseException:
            try:
                with self._private_umask_if_writable():
                    self._conn.close()
            except Exception:
                pass
            self._closed = True
            raise

    def _apply_resource_pragmas(self) -> None:
        """Apply strictly validated DuckDB memory_limit, threads, and temp_directory settings."""
        if self.memory_limit is not None:
            self._conn.execute(f"SET memory_limit = '{self.memory_limit}'")
        if self.threads is not None:
            self._conn.execute(f"SET threads = {self.threads}")
        if self.temp_directory is not None:
            safe_dir_str = str(self.temp_directory)
            if any(ch in _TEMP_DIR_FORBIDDEN_CHARS for ch in safe_dir_str):
                raise ValueError(f"Invalid DuckDB temp_directory {safe_dir_str!r}: forbidden character.")
            self._conn.execute(f"SET temp_directory = '{safe_dir_str}'")

    def checkpoint(self) -> Dict[str, int]:
        """
        Flush and compact the DuckDB WAL into the main `.vpp.db` file on writable file-backed
        workspaces while enforcing symlink safety and 0o600 POSIX permissions.
        Safely no-ops without mutating on `:memory:` or `read_only=True` connections.
        """
        conn = self.conn
        if not isinstance(self.db_path, Path):
            return {
                "db_bytes_before": 0,
                "wal_bytes_before": 0,
                "db_bytes_after": 0,
                "wal_bytes_after": 0,
            }

        wal_path = Path(f"{self.db_path}.wal")
        _validate_duckdb_paths(self.db_path)
        db_bytes_before = _regular_file_size_fail_closed(self.db_path, label="DuckDB workspace path")
        wal_bytes_before = _regular_file_size_fail_closed(wal_path, label="DuckDB WAL sidecar")

        if self.read_only:
            return {
                "db_bytes_before": db_bytes_before,
                "wal_bytes_before": wal_bytes_before,
                "db_bytes_after": db_bytes_before,
                "wal_bytes_after": wal_bytes_before,
            }

        if self._in_tx:
            raise RuntimeError("Cannot run VppDatabase.checkpoint() inside an active transaction.")

        try:
            with self._private_umask_if_writable():
                conn.execute("CHECKPOINT")
        finally:
            _validate_duckdb_paths(self.db_path)
            _chmod_0600_if_exists(self.db_path)
            _chmod_0600_if_exists(wal_path)

        db_bytes_after = _regular_file_size_fail_closed(self.db_path, label="DuckDB workspace path")
        wal_bytes_after = _regular_file_size_fail_closed(wal_path, label="DuckDB WAL sidecar")
        return {
            "db_bytes_before": db_bytes_before,
            "wal_bytes_before": wal_bytes_before,
            "db_bytes_after": db_bytes_after,
            "wal_bytes_after": wal_bytes_after,
        }

    @property
    def conn(self) -> duckdb.DuckDBPyConnection:
        if self._closed:
            raise RuntimeError("VppDatabase connection is already closed.")
        return self._conn

    @property
    def is_closed(self) -> bool:
        return self._closed

    def initialize_schema(self) -> None:
        from vulnparse_pin.storage.repositories import ensure_v21_schema

        ddl = _load_schema_sql()
        self.conn.execute(ddl)
        ensure_v21_schema(self)

    def execute(self, query: str, parameters: Optional[Sequence[Any]] = None) -> duckdb.DuckDBPyConnection:
        if parameters is None:
            return self.conn.execute(query)
        return self.conn.execute(query, parameters)

    @contextmanager
    def _private_umask_if_writable(self) -> Iterator[None]:
        """Temporarily enforce 0o177 umask under `_UMASK_LOCK` for writable file-backed DB operations."""
        if os.name == "posix" and isinstance(self.db_path, Path) and not self.read_only:
            with _UMASK_LOCK:
                prev_umask = os.umask(0o177)
                try:
                    yield
                finally:
                    os.umask(prev_umask)
        else:
            yield

    @contextmanager
    def transaction(self) -> Iterator[duckdb.DuckDBPyConnection]:
        if self._in_tx:
            raise RuntimeError("Nested VppDatabase.transaction() is not supported.")
        conn = self.conn
        with self._private_umask_if_writable():
            conn.execute("BEGIN TRANSACTION")
        self._in_tx = True
        try:
            try:
                yield conn
            except BaseException:
                try:
                    with self._private_umask_if_writable():
                        conn.execute("ROLLBACK")
                except Exception:
                    pass
                if isinstance(self.db_path, Path) and not self.read_only:
                    try:
                        _chmod_0600_if_exists(self.db_path)
                        _chmod_0600_if_exists(Path(f"{self.db_path}.wal"))
                    except OSError:
                        pass
                raise
            else:
                try:
                    with self._private_umask_if_writable():
                        conn.execute("COMMIT")
                except BaseException:
                    try:
                        with self._private_umask_if_writable():
                            conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    if isinstance(self.db_path, Path) and not self.read_only:
                        try:
                            _chmod_0600_if_exists(self.db_path)
                            _chmod_0600_if_exists(Path(f"{self.db_path}.wal"))
                        except OSError:
                            pass
                    raise
                if isinstance(self.db_path, Path) and not self.read_only:
                    _chmod_0600_if_exists(self.db_path)
                    _chmod_0600_if_exists(Path(f"{self.db_path}.wal"))
        finally:
            self._in_tx = False

    def close(self) -> None:
        if not self._closed:
            try:
                with self._private_umask_if_writable():
                    self._conn.close()
            finally:
                self._closed = True
                self._in_tx = False
                if isinstance(self.db_path, Path) and not self.read_only:
                    try:
                        _chmod_0600_if_exists(self.db_path)
                        _chmod_0600_if_exists(Path(f"{self.db_path}.wal"))
                    except OSError:
                        pass

    def __enter__(self) -> "VppDatabase":
        if self._closed:
            raise RuntimeError("Cannot enter closed VppDatabase.")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Convenience wrappers delegating to storage.repositories
    # ------------------------------------------------------------------

    def ensure_run(self, run_id: str, **kwargs: Any) -> None:
        from vulnparse_pin.storage.repositories import ensure_run

        ensure_run(self, run_id, **kwargs)

    def ingest_normalized_batches(
        self,
        run_id: str,
        batches: Iterable[Sequence[Dict[str, Any]]] | Sequence[Dict[str, Any]],
        asset_matcher: Optional[Any] = None,
    ) -> Dict[str, Any]:
        from vulnparse_pin.storage.repositories import ingest_normalized_batches

        return ingest_normalized_batches(self, run_id, batches, asset_matcher=asset_matcher)

    def query_findings_page(
        self,
        run_id: str,
        priority_tier: Optional[str] = None,
        sla_bucket: Optional[str] = None,
        scoring_track: Optional[str] = None,
        in_kev: Optional[bool] = None,
        pre_kev: Optional[bool] = None,
        inventory_status: Optional[str] = None,
        decision_status: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        from vulnparse_pin.storage.repositories import query_findings_page

        return query_findings_page(
            self,
            run_id,
            priority_tier=priority_tier,
            sla_bucket=sla_bucket,
            scoring_track=scoring_track,
            in_kev=in_kev,
            pre_kev=pre_kev,
            inventory_status=inventory_status,
            decision_status=decision_status,
            search=search,
            limit=limit,
            offset=offset,
        )

    def query_remediation_actions(
        self,
        run_id: str,
        *,
        action_type: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        from vulnparse_pin.storage.repositories import query_remediation_actions

        return query_remediation_actions(
            self,
            run_id,
            action_type=action_type,
            limit=limit,
            offset=offset,
        )

    def get_finding_detail(self, run_id: str, finding_id: str) -> Optional[Dict[str, Any]]:
        from vulnparse_pin.storage.repositories import get_finding_detail

        return get_finding_detail(self, run_id, finding_id)

    def get_run_summary_counts(self, run_id: str) -> Dict[str, Any]:
        from vulnparse_pin.storage.repositories import get_run_summary_counts

        return get_run_summary_counts(self, run_id)

    def get_shadow_assets(self, run_id: str) -> List[Dict[str, Any]]:
        from vulnparse_pin.storage.repositories import get_shadow_assets

        return get_shadow_assets(self, run_id)

    def list_runs(self) -> List[Dict[str, Any]]:
        from vulnparse_pin.storage.repositories import list_runs

        return list_runs(self)

    def save_triage_run(
        self,
        *,
        run_id: str,
        plan: Dict[str, Any],
        bundle_path: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        from vulnparse_pin.storage.repositories import save_triage_run

        return save_triage_run(
            self,
            run_id=run_id,
            plan=plan,
            bundle_path=bundle_path,
            metadata=metadata,
        )

    def update_triage_run_evidence(
        self,
        *,
        run_id: str,
        triage_id: str,
        manifest: Dict[str, Any],
        status: str = "PACKED",
        bundle_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        from vulnparse_pin.storage.repositories import update_triage_run_evidence

        return update_triage_run_evidence(
            self,
            run_id=run_id,
            triage_id=triage_id,
            manifest=manifest,
            status=status,
            bundle_path=bundle_path,
        )

    def get_triage_run(
        self,
        *,
        triage_id: str,
        run_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        from vulnparse_pin.storage.repositories import get_triage_run

        return get_triage_run(self, triage_id=triage_id, run_id=run_id)

    def list_triage_runs(
        self,
        *,
        run_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        from vulnparse_pin.storage.repositories import list_triage_runs

        return list_triage_runs(self, run_id=run_id, limit=limit)
