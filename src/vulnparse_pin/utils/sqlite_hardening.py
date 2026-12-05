# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import contextlib
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any, Iterator, Optional, Union

from vulnparse_pin.io.pfhandler import _UMASK_LOCK


@contextlib.contextmanager
def open_sqlite_connection(
    db_path: Union[str, Path],
    *,
    secure_create: bool = False,
) -> Iterator[sqlite3.Connection]:
    """
    Open a SQLite connection cleanly, optionally holding `_UMASK_LOCK` with `0o177`
    so newly created `.sqlite3` files are born `0o600` without a permissive window.
    """
    target = str(db_path)
    if secure_create and os.name == "posix":
        with _UMASK_LOCK:
            prev_umask = os.umask(0o177)
            try:
                conn = sqlite3.connect(target)
            finally:
                os.umask(prev_umask)
    else:
        conn = sqlite3.connect(target)
    try:
        yield conn
    finally:
        conn.close()


def assert_sqlite_regular_non_symlink(path: Union[str, Path], *, label: str) -> None:
    """Reject symlinked or non-regular SQLite index or signature files even before chmod/open."""
    raw = str(path)
    if not os.path.lexists(raw):
        return
    try:
        st = os.lstat(raw)
    except OSError as exc:
        raise PermissionError(f"{label} permission check failed: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink {label}: {raw}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular {label}: {raw}")


def harden_sqlite_permissions(
    pfh: Any,
    sqlite_path: Union[str, Path],
    *,
    label: str,
    file_mode: Union[int, str] = 0o600,
    check_writable: bool = True,
) -> None:
    """
    Inspect `os.lstat` BEFORE calling `os.chmod` so symlinks, non-regular files, and
    pre-existing world-writable (`S_IWOTH`) files fail closed without masking tamper.
    """
    raw = str(sqlite_path)
    if isinstance(file_mode, bool):
        raise PermissionError(f"Invalid SQLite file mode for {label}: {file_mode!r}")
    try:
        mode_val = int(file_mode, 8) if isinstance(file_mode, str) else int(file_mode)
    except (TypeError, ValueError) as exc:
        raise PermissionError(f"Invalid SQLite file mode for {label}: {file_mode!r}") from exc
    if mode_val < 0 or mode_val > 0o777:
        raise PermissionError(f"Invalid SQLite file mode for {label}: {oct(mode_val)} (expected 0o000..0o777).")

    if os.name == "nt":
        assert_sqlite_regular_non_symlink(raw, label=label)
        pfh.ensure_readable_file(raw, label=label)
        if check_writable and not os.access(raw, os.W_OK):
            raise PermissionError(f"{label} is not writable on Windows.")
        return

    try:
        st = os.lstat(raw)
    except OSError as exc:
        raise PermissionError(f"{label} permission check failed: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink {label}: {raw}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular {label}: {raw}")
    if bool(st.st_mode & stat.S_IWOTH):
        raise PermissionError(f"{label} is world-writable; refusing to continue.")

    pfh.ensure_readable_file(raw, label=label)
    if check_writable and not os.access(raw, os.W_OK):
        raise PermissionError(f"{label} is not writable: {raw}")
    try:
        os.chmod(raw, mode_val)
    except OSError as exc:
        raise PermissionError(f"{label} chmod failed: {exc}") from exc


def inspect_sqlite_sig_safe(sig_path: Optional[str], *, label: str) -> bool:
    """
    Inspect signature file via `os.lstat` before opening. Raises `PermissionError` on
    symlink or non-regular signature files; returns False if missing or world-writable.
    """
    if not sig_path or not os.path.lexists(sig_path):
        return False
    try:
        st = os.lstat(sig_path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink {label}: {sig_path}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular {label}: {sig_path}")
    if os.name != "nt" and bool(st.st_mode & stat.S_IWOTH):
        return False
    return True
