# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import errno
import os
import stat
import sys
import threading
from pathlib import Path
from typing import IO, Literal, Optional, Any, Union


_UMASK_LOCK = threading.Lock()
_DARWIN_ROOT_SYMLINK_TARGETS: dict[str, tuple[str, str]] = {
    "/var": ("private/var", "/private/var"),
    "/tmp": ("private/tmp", "/private/tmp"),
    "/etc": ("private/etc", "/private/etc"),
}


def _is_trusted_darwin_root_symlink(cur: Path, st: os.stat_result) -> Optional[Path]:
    """
    Recognize macOS's three immutable Signed System Volume root symlinks
    (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`)
    strictly when running on Darwin, owned by root (uid 0), and resolving
    to a root-owned non-symlink directory under `/private`.
    """
    if sys.platform != "darwin" or not stat.S_ISLNK(st.st_mode):
        return None
    expected = _DARWIN_ROOT_SYMLINK_TARGETS.get(cur.as_posix())
    if expected is None or getattr(st, "st_uid", -1) != 0:
        return None
    expected_rel, expected_abs = expected
    try:
        link_target = os.readlink(cur)
        if link_target not in (expected_rel, expected_abs):
            return None
        target_path = Path(expected_abs)
        target_st = os.lstat(target_path)
    except OSError:
        return None
    if (
        stat.S_ISLNK(target_st.st_mode)
        or not stat.S_ISDIR(target_st.st_mode)
        or getattr(target_st, "st_uid", -1) != 0
    ):
        return None
    return target_path

class FilePathError(RuntimeError):
    """Raised when a path is invalid, missing, or structurally unsafe."""

class FilePermissionError(RuntimeError):
    """Raised when a path exists but is not accessible with the request perms."""

PathLike = Union[str, Path]

class PermFileHandler:
    """
    Centralized, secure-by-default path + file handler.

    Responsibilities:
        - Normalize and sanitize paths
        - Produce log-safe path strings
        - Validate read/write perms
    """

    def __init__(
        self,
        logger: Any,
        *,
        root_dir: Optional[PathLike] = None,
        allowed_roots: Optional[list[PathLike]] = None,
        max_log_path_chars: int = 80,
        hide_home: bool = True,
        forbid_symlinks_read: bool = False,
        forbid_symlinks_write: bool = True,
        enforce_roots_on_read: bool = False,
        enforce_roots_on_write: bool = True,
        file_mode: Optional[int] = None,
        dir_mode: Optional[int] = None,
    ) -> None:
        """
        :param logger: Logging instance
        :param root_dir: Optional 'anchor' dir to relativize paths for logging.
        :param allowed_roots: Optional, List of acceptable roots to allow read/write operations.
        :param hide_name: If True, replaces user's home dir with '~' in log strings.
        :param forbid_symlinks: IF True, rejects paths that are symlinks.
        :param enforce_roots_on_read: If True, enforces read operations to occur only within acceptable roots.
        :param enforce_roots_on_dir: If True, enforces write operations to occur only within acceptable roots.
        :param file_mode: *POSIX* Applies file level permissions to file path.
        :param dir_mode: *POSIX* Applies directory level permissions to file path.
        """
        self.logger = logger
        self.root_dir = (
            self._resolve_safe(Path(root_dir).expanduser(), label="root_dir")
            if root_dir is not None
            else None
        )
        self.allowed_roots: list[Path] = []

        if self.root_dir is not None:
            self.allowed_roots.append(self.root_dir)

        if allowed_roots:
            for r in allowed_roots:
                resolved = self._resolve_safe(Path(r).expanduser(), label="allowed_root")
                if resolved not in self.allowed_roots:
                    self.allowed_roots.append(resolved)

        self.max_log_path_chars = max_log_path_chars
        self.hide_home = hide_home
        self.forbid_symlinks_read = forbid_symlinks_read
        self.forbid_symlinks_write = forbid_symlinks_write
        self.enforce_roots_on_read = enforce_roots_on_read
        self.enforce_roots_on_write = enforce_roots_on_write

        # For POSIX System only
        if file_mode is not None and (
            isinstance(file_mode, bool) or not isinstance(file_mode, int) or file_mode < 0 or file_mode > 0o777
        ):
            raise ValueError(f"Invalid POSIX file_mode {file_mode!r}; expected 0o000..0o777.")
        if dir_mode is not None and (
            isinstance(dir_mode, bool) or not isinstance(dir_mode, int) or dir_mode < 0 or dir_mode > 0o777
        ):
            raise ValueError(f"Invalid POSIX dir_mode {dir_mode!r}; expected 0o000..0o777.")
        self.file_mode = file_mode
        self.dir_mode = dir_mode

        try:
            self._home = Path.home().resolve()
        except Exception as e:
            self._home = None
            self.logger.exception(f"[PermFileHandler] Unable to resolve home path. Reason: {e}")

    # -------------------------
    # Public Formatting helpers
    # -------------------------

    @staticmethod
    def _reject_nul_bytes(path: PathLike, label: str = "path") -> None:
        if "\x00" in str(path):
            raise FilePathError(f"{label.capitalize()} contains forbidden NUL byte.")

    @staticmethod
    def _resolve_safe(path: Path, *, strict: bool = False, label: str = "path") -> Path:
        try:
            return path.resolve(strict=strict)
        except RuntimeError as exc:
            raise FilePathError(f"{label.capitalize()} contains a symlink loop: {path}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FilePathError(f"{label.capitalize()} contains a symlink loop: {path}") from exc
            raise FilePathError(f"{label.capitalize()} could not be resolved safely: {path} ({exc})") from exc

    def normalize(self, path: PathLike) -> Path:
        """
        Normalize any input into a resolved Path.
        """
        self._reject_nul_bytes(path, label="path")
        if isinstance(path, Path):
            p = path
        else:
            p = Path(path)

        expanded = p.expanduser()
        try:
            return expanded.resolve()
        except RuntimeError as exc:
            raise FilePathError(f"Path contains a symlink loop: {expanded}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FilePathError(f"Path contains a symlink loop: {expanded}") from exc
            return expanded
        except Exception:
            # Fallback
            return expanded

    def relativize(self, path: Path) -> Path:
        """
        Relativize to root_dir if possible, otherwise return as-is.
        """
        if self.root_dir is None:
            return path

        try:
            return path.relative_to(self.root_dir)
        except ValueError:
            return path

    def format_for_log(self, path: PathLike, *, relativize: bool = True) -> str:
        """
        Produce a log-safe representation of a path:
            - Optionally relativized to root_dir
            - Optionally home-masked
            - Trucated to max_log_path_chars
        """

        try:
            p = self.normalize(path)
        except (FilePathError, RuntimeError, OSError):
            raw_p = path if isinstance(path, Path) else Path(str(path))
            try:
                p = raw_p.expanduser()
            except Exception:
                p = raw_p

        if relativize:
            p = self.relativize(p)

        path_str = str(p)

        if self.hide_home and self._home is not None:
            home_str = str(self._home)
            sep = getattr(os, "sep", "/")
            if path_str == home_str:
                path_str = "~"
            elif path_str.startswith(home_str + sep):
                path_str = "~" + path_str[len(home_str) :]

        return self._truncate_middle(path_str, self.max_log_path_chars)

    def add_allowed_root(self, path: PathLike) -> Path:
        """Dynamically extend the jail with another allowed root."""
        p = self.normalize(path)
        if p not in self.allowed_roots:
            self.allowed_roots.append(p)
            self.logger.debug(
                "Added allowed root: %s",
                self.format_for_log(p, relativize=False)
            )
        return p

    def allow_workspace_root(self, root: PathLike) -> Path:
        """
        Validate and authorize a user-specified workspace root directory.

        Ensures the root path and its raw ancestor segments contain no symlinks,
        that the root exists and is a directory, and that it resolves safely
        before adding it to ``self.allowed_roots``.
        """
        if root is None or (isinstance(root, str) and not root.strip()):
            raise FilePathError("Workspace root path must not be empty.")
        self._reject_nul_bytes(root, label="Workspace root")

        raw = self._to_unresolved_abs_path(root)
        self._inspect_raw_symlinks(raw, label="Workspace root", op="workspace", raise_on_error=True)

        try:
            st = os.lstat(raw)
        except FileNotFoundError as exc:
            raise FilePathError(f"Workspace root does not exist: {raw}") from exc
        except OSError as exc:
            raise FilePathError(f"Workspace root could not be inspected: {raw} ({exc})") from exc

        if stat.S_ISLNK(st.st_mode):
            darwin_target = _is_trusted_darwin_root_symlink(raw, st)
            if darwin_target is None:
                raise FilePathError(f"Workspace root is a forbidden symlink: {raw}")
            raw = darwin_target
            try:
                st = os.lstat(raw)
            except OSError as exc:
                raise FilePathError(f"Workspace root could not be inspected: {raw} ({exc})") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise FilePathError(f"Workspace root is not a directory: {raw}")

        try:
            resolved = raw.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise FilePathError(f"Workspace root could not be resolved safely: {raw} ({exc})") from exc

        if not resolved.is_dir():
            raise FilePathError(f"Workspace root is not a directory: {resolved}")

        if resolved not in self.allowed_roots:
            self.allowed_roots.append(resolved)
            self.logger.debug(
                "Added workspace root: %s",
                self.format_for_log(resolved, relativize=False),
            )
        return resolved

    def describe_policy(self) -> str:
        """
        Return human-readable desc of the current path policy.
        Used when --debug-path-policy flag is set.
        """
        roots = ", ".join(str(r) for r in self.allowed_roots) or "<none>"
        file_mode_str = oct(self.file_mode) if self.file_mode is not None else "None"
        dir_mode_str = oct(self.dir_mode) if self.dir_mode is not None else "None"
        return (
            "Path policy:\n"
            f"  Allowed roots               : {roots}\n"
            f"  Enforce on read             : {self.enforce_roots_on_read}\n"
            f"  Enforce on write            : {self.enforce_roots_on_write}\n"
            f"  Forbid symlinks on Read     : {self.forbid_symlinks_read}\n"
            f"  Forbid symlinks on Write    : {self.forbid_symlinks_write}\n"
            f"  POSIX file mode             : {file_mode_str}\n"
            f"  POSIX dir mode              : {dir_mode_str}\n"
        )

    # -------------------------
    # Permission Checks
    # -------------------------

    def ensure_readable_file(self, path: PathLike, *, label: str = "file", log: bool = True) -> Path:
        """
        Ensure path points to a readable regular file.
        """
        self._assert_not_forbidden_symlink(path, label, op="read")

        p = self.normalize(path)

        if self.enforce_roots_on_read:
            self._assert_within_roots(p, label)
            self._assert_parent_within_roots(p, label)

        self._assert_not_forbidden_symlink(p, label, op="read")

        if not p.exists():
            raise FilePathError(f"{label.capitalize()} does not exists: {self.format_for_log(p)}")

        if self.forbid_symlinks_read and p.is_symlink():
            raise FilePathError(f"{label.capitalize()} is a forbidden symlink: {self.format_for_log(p)}")

        if not p.is_file():
            raise FilePathError(f"{label.capitalize()} is not a file: {self.format_for_log(p)}")

        if not os.access(p, os.R_OK):
            raise FilePermissionError(f"{label.capitalize()} is not readable: {self.format_for_log(p)}")

        if log:
            self.logger.debug(
                "Validated readable %s: %s",
                label,
                self.format_for_log(p),
            )

        return p

    def ensure_readable_dir(self, path: PathLike, *, label: str = "directory", log: bool = True) -> Path:
        """
        Ensure path points to a readable directory.
        """
        self._assert_not_forbidden_symlink(path, label, op="read")

        p = self.normalize(path)

        if self.enforce_roots_on_read:
            self._assert_within_roots(p, label)

        self._assert_not_forbidden_symlink(p, label, op="read")

        if not p.exists():
            raise FilePathError(f"{label.capitalize()} does not exist: {self.format_for_log(p)}")

        if self.forbid_symlinks_read and p.is_symlink():
            raise FilePathError(f"{label.capitalize()} is a forbidden symlink: {self.format_for_log(p)}")

        if not p.is_dir():
            raise FilePathError(f"{label.capitalize()} is not a directory: {self.format_for_log(p)}")

        if not os.access(p, os.R_OK | os.X_OK):
            raise FilePermissionError(f"{label.capitalize()} is not accessible: {self.format_for_log(p)}")

        if log:
            self.logger.debug(
                "Validated readable %s: %s",
                label,
                self.format_for_log(p),
            )

        return p

    def ensure_writable_file(self,
                             path: PathLike,
                             *,
                             label: str = "output file",
                             create_parents: bool = True,
                             overwrite: bool = True,
                             log: bool = True) -> Path:
        """
        Ensure safe write to given file path.
            - Validates parent dir exists (or create)
            - Validates dir is writable
            - Optionally blocks overwriting existing files
        """
        self._assert_not_forbidden_symlink(path, label, op="write")

        p = self.normalize(path)

        if self.enforce_roots_on_write:
            self._assert_within_roots(p, label)
            self._assert_parent_within_roots(p, label)

        parent = p.parent

        self._assert_not_forbidden_symlink(parent, f"{label} parent directory", op="write")


        if not parent.exists():
            if create_parents:
                try:
                    from vulnparse_pin.storage.db import mkdir_parents_pinned

                    dir_mode = getattr(self, "dir_mode", None)
                    dmode = int(dir_mode) if (os.name == "posix" and dir_mode is not None) else None
                    mkdir_parents_pinned(
                        parent,
                        mode=dmode,
                        label=f"{label} parent directory",
                        error_cls=FilePathError,
                    )
                    self._apply_dir_mode(parent)
                except Exception as exc:
                    raise FilePathError(
                        f"Failed to create parent directory for {label}: "
                        f"{self.format_for_log(parent)} ({exc})"
                    ) from exc
            else:
                raise FilePathError(f"Parent directory does not exist for {label}: {self.format_for_log(parent)}")

        if self.forbid_symlinks_write and parent.is_symlink():
            raise FilePathError(f"Parent directory is a forbidden symlink for {label}: {self.format_for_log(parent)}")

        if not os.access(parent, os.W_OK | os.X_OK):
            raise FilePermissionError(f"Parent directory is not writable for {label}: {self.format_for_log(parent)}")

        def _lstat_write_target(target_path: Path) -> Optional[os.stat_result]:
            try:
                return os.lstat(target_path)
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise FilePathError(
                    f"Unable to inspect {label}: {self.format_for_log(target_path)} ({exc})"
                ) from exc

        raw_unresolved = self._to_unresolved_abs_path(path)
        seen_targets: set[str] = set()
        for cand_p in (p, raw_unresolved):
            key = str(cand_p)
            if key in seen_targets:
                continue
            seen_targets.add(key)
            st_cand = _lstat_write_target(cand_p)
            if st_cand is None:
                continue
            if not overwrite:
                raise FilePathError(
                    f"{label.capitalize()} already exists and overwrite=False: {self.format_for_log(cand_p)}"
                )
            if stat.S_ISLNK(st_cand.st_mode):
                if self.forbid_symlinks_write:
                    raise FilePathError(
                        f"{label.capitalize()} is a forbidden symlink: {self.format_for_log(cand_p)}"
                    )
                try:
                    st_resolved = os.stat(cand_p)
                except FileNotFoundError:
                    st_resolved = None
                except OSError as exc:
                    raise FilePathError(
                        f"Unable to inspect symlink target for {label}: {self.format_for_log(cand_p)} ({exc})"
                    ) from exc
                if st_resolved is not None:
                    if not stat.S_ISREG(st_resolved.st_mode):
                        raise FilePathError(
                            f"{label.capitalize()} is not a regular file: {self.format_for_log(cand_p)}"
                        )
                    if int(getattr(st_resolved, "st_nlink", 1)) > 1:
                        raise FilePathError(
                            f"Refusing to overwrite hardlinked {label} (nlink={st_resolved.st_nlink}): "
                            f"{self.format_for_log(cand_p)}"
                        )
            else:
                if not stat.S_ISREG(st_cand.st_mode):
                    raise FilePathError(
                        f"{label.capitalize()} is not a regular file: {self.format_for_log(cand_p)}"
                    )
                if int(getattr(st_cand, "st_nlink", 1)) > 1:
                    raise FilePathError(
                        f"Refusing to overwrite hardlinked {label} (nlink={st_cand.st_nlink}): "
                        f"{self.format_for_log(cand_p)}"
                    )

        if log:
            self.logger.debug("Validated writable %s: %s",
                                   label,
                                   self.format_for_log(p))

        return p

    # -------------------------
    # Safe open managers
    # -------------------------

    def open_for_read(self, path: PathLike, mode: str = "r", encoding: Optional[str] = "utf-8", *, label: str = "file", log: bool = True) -> IO[Any]:
        """
        Safe wrapper around open() for reading.
        """
        if not isinstance(mode, str) or any(c in mode for c in ("w", "a", "x", "+")) or "r" not in mode:
            raise ValueError("open_for_read() must not be used with write/append/create mode.")

        p = self.ensure_readable_file(path, label=label, log=log)

        def _safe_read_opener(fpath: str, flags: int) -> int:
            open_flags = flags | getattr(os, "O_NONBLOCK", 0)
            if self.forbid_symlinks_read:
                open_flags |= getattr(os, "O_NOFOLLOW", 0)
                from vulnparse_pin.storage.db import _dir_fd_supported, open_dir_pinned_nofollow

                fp_obj = Path(fpath)
                parent_fd = open_dir_pinned_nofollow(
                    fp_obj.parent, label=f"{label} parent", error_cls=FilePathError
                )
                st_parent = os.fstat(parent_fd)
                try:
                    if _dir_fd_supported(os.open):
                        fd = os.open(fp_obj.name, open_flags, dir_fd=parent_fd)
                    else:
                        fd = os.open(fpath, open_flags)
                finally:
                    os.close(parent_fd)
                try:
                    chk_fd = open_dir_pinned_nofollow(
                        fp_obj.parent, label=f"{label} parent", error_cls=FilePathError
                    )
                    try:
                        st_cur = os.fstat(chk_fd)
                    finally:
                        os.close(chk_fd)
                    if (st_cur.st_dev, st_cur.st_ino) != (st_parent.st_dev, st_parent.st_ino):
                        raise FilePathError(
                            f"Refusing {label}: parent directory changed during open: {self.format_for_log(p)}"
                        )
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise FilePathError(f"{label.capitalize()} is not a regular file: {self.format_for_log(p)}")
                except BaseException:
                    os.close(fd)
                    raise
                return fd
            fd = os.open(fpath, open_flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise FilePathError(f"{label.capitalize()} is not a regular file: {self.format_for_log(p)}")
            except BaseException:
                os.close(fd)
                raise
            return fd

        try:
            if os.name == "posix":
                if 'b' in mode:
                    return open(p, mode, opener=_safe_read_opener)
                return open(p, mode, encoding=encoding, opener=_safe_read_opener)
            if 'b' in mode:
                return p.open(mode)
            return p.open(mode, encoding=encoding)
        except FilePathError:
            raise
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise FilePathError(f"{label.capitalize()} is a forbidden symlink: {self.format_for_log(p)}") from e
            raise FilePermissionError(f"Failed to open {label} for reading: {self.format_for_log(p)} ({e})\n"
                                      f" Resolved path: {p}\n"
                                      f" Underlying error:") from e
        except Exception as e:
            raise FilePermissionError(f"Failed to open {label} for reading: {self.format_for_log(p)} ({e})\n"
                                      f" Resolved path: {p}\n"
                                      f" Underlying error:") from e

    def open_for_write(self, path: PathLike, mode: str = 'w', encoding: Optional[str] = "utf-8", *, label: str = "output file", create_parents: bool = True, overwrite: bool = True, newline: Optional[str] = None) -> IO[Any]:
        """
        Safe wrapper around open() writing.
        """
        if "r" in mode and "+" not in mode:
            raise ValueError("open_for_write() must not be used with pure read modes.")

        p = self.ensure_writable_file(path, label=label, create_parents=create_parents, overwrite=overwrite, log=True)
        fmode_val = getattr(self, "file_mode", None)

        def _safe_write_opener(fpath: str, flags: int) -> int:
            o_trunc = getattr(os, "O_TRUNC", 0)
            o_nonblock = getattr(os, "O_NONBLOCK", 0)
            want_trunc = bool(flags & o_trunc)
            open_flags = (flags & ~o_trunc) | o_nonblock
            if not overwrite:
                open_flags |= getattr(os, "O_CREAT", 0) | getattr(os, "O_EXCL", 0)
            create_mode = int(fmode_val) if fmode_val is not None else 0o666

            from vulnparse_pin.storage.db import _dir_fd_supported, open_dir_pinned_nofollow

            fp_obj = Path(fpath)
            st_parent: Optional[os.stat_result] = None
            if self.forbid_symlinks_write:
                open_flags |= getattr(os, "O_NOFOLLOW", 0)
                parent_fd = open_dir_pinned_nofollow(
                    fp_obj.parent, label=f"{label} parent", error_cls=FilePathError
                )
                st_parent = os.fstat(parent_fd)
                try:
                    if _dir_fd_supported(os.open):
                        fd = os.open(fp_obj.name, open_flags, create_mode, dir_fd=parent_fd)
                    else:
                        fd = os.open(fpath, open_flags, create_mode)
                finally:
                    os.close(parent_fd)
            else:
                if _dir_fd_supported(os.open):
                    real_parent = os.path.realpath(str(fp_obj.parent))
                    parent_fd = os.open(real_parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    st_parent = os.fstat(parent_fd)
                    try:
                        fd = os.open(fp_obj.name, open_flags, create_mode, dir_fd=parent_fd)
                    finally:
                        os.close(parent_fd)
                else:
                    fd = os.open(fpath, open_flags, create_mode)

            try:
                if st_parent is not None:
                    if self.forbid_symlinks_write:
                        chk_fd = open_dir_pinned_nofollow(
                            fp_obj.parent, label=f"{label} parent", error_cls=FilePathError
                        )
                    else:
                        chk_fd = os.open(
                            os.path.realpath(str(fp_obj.parent)),
                            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                        )
                    try:
                        st_cur = os.fstat(chk_fd)
                    finally:
                        os.close(chk_fd)
                    if (st_cur.st_dev, st_cur.st_ino) != (st_parent.st_dev, st_parent.st_ino):
                        raise FilePathError(
                            f"Refusing {label}: parent directory changed during open: {self.format_for_log(p)}"
                        )
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise FilePathError(f"{label.capitalize()} is not a regular file: {self.format_for_log(p)}")
                if int(getattr(st, "st_nlink", 1)) > 1:
                    raise FilePathError(
                        f"Refusing hardlinked {label} (st_nlink={st.st_nlink}): {self.format_for_log(p)}"
                    )
                if os.name == "posix" and o_nonblock:
                    import fcntl

                    cur_fl = fcntl.fcntl(fd, fcntl.F_GETFL)
                    if cur_fl & o_nonblock:
                        fcntl.fcntl(fd, fcntl.F_SETFL, cur_fl & ~o_nonblock)
                if want_trunc:
                    os.ftruncate(fd, 0)
                if fmode_val is not None:
                    try:
                        os.fchmod(fd, int(fmode_val))
                    except PermissionError:
                        self.logger.warning(
                            "Failed to apply file mode %o to %s",
                            int(fmode_val),
                            self.format_for_log(p),
                        )
            except BaseException:
                os.close(fd)
                raise
            return fd

        try:
            if os.name == "posix":
                if fmode_val is not None:
                    fmode = int(fmode_val)
                    with _UMASK_LOCK:
                        old_umask = os.umask(0o777 & ~fmode)
                        try:
                            if "b" in mode:
                                fh = open(p, mode, opener=_safe_write_opener)
                            else:
                                fh = open(p, mode, encoding=encoding, newline=newline, opener=_safe_write_opener)
                        finally:
                            os.umask(old_umask)
                else:
                    if "b" in mode:
                        fh = open(p, mode, opener=_safe_write_opener)
                    else:
                        fh = open(p, mode, encoding=encoding, newline=newline, opener=_safe_write_opener)
            else:
                if "b" in mode:
                    fh = p.open(mode)
                else:
                    fh = p.open(mode, encoding=encoding, newline=newline)
        except FilePathError:
            raise
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise FilePathError(f"{label.capitalize()} is a forbidden symlink: {self.format_for_log(p)}") from e
            if e.errno == errno.ENXIO:
                raise FilePathError(f"{label.capitalize()} is a non-regular special file/FIFO: {self.format_for_log(p)}") from e
            if e.errno == errno.EEXIST:
                raise FilePathError(f"{label.capitalize()} already exists and overwrite=False: {self.format_for_log(p)}") from e
            if e.errno == errno.EISDIR:
                raise FilePathError(f"{label.capitalize()} is a directory, not a regular file: {self.format_for_log(p)}") from e
            raise FilePermissionError(
                f"Failed to open {label} for writing: {self.format_for_log(p)} ({e})"
            ) from e
        except Exception as e:
            raise FilePermissionError(
                f"Failed to open {label} for writing: {self.format_for_log(p)} ({e})"
            ) from e

        if os.name != "posix":
            self._apply_file_mode(p)
        return fh

    # -------------------------
    # Helpers
    # -------------------------

    @staticmethod
    def _truncate_middle(s: str, max_len: int) -> str:
        """
        Truncate a string in the middle, preserving start + end.

        Ex:
            "/very/long/path/to/file.json" -> "/very/lo...file.json"
        """

        if max_len <= 0 or len(s) <= max_len:
            return s

        # Roughly split
        head_len = max(0, max_len // 3)
        tail_len = max(0, max_len - head_len - 3)
        if head_len + tail_len + 3 > max_len:
            tail_len = max_len - head_len - 3

        return f"{s[:head_len]}...{s[-tail_len:]}"

    def _assert_within_roots(self, p: Path, label: str) -> None:
        """
        Ensure path is under one of the allowed roots; raise if not.
        """
        if not self.allowed_roots:
            return

        for root in self.allowed_roots:
            try:
                p.relative_to(root)
                return
            except ValueError:
                continue

        roots_str = ", ".join(str(r) for r in self.allowed_roots) or "<none>"

        # Raise if it's outside all allowed roots
        raise FilePathError(
            f"{label.capitalize()} is outside allowed directories: "
            f"{self.format_for_log(p, relativize=False)}"
            f"  Resolved Path : {p}\n"
            f"  Allowed roots : {roots_str}"
        )

    def _assert_parent_within_roots(self, p: Path, label: str) -> None:
        """
       Ensure parent dir of p is also within allowed_roots.
        """
        parent = p.parent
        self._assert_within_roots(parent, f"{label} parent directory")

    @staticmethod
    def _to_unresolved_abs_path(path: PathLike) -> Path:
        if "\x00" in str(path):
            raise FilePathError("Path contains forbidden NUL byte.")
        raw = path if isinstance(path, Path) else Path(path)
        raw = raw.expanduser()
        if not raw.is_absolute():
            raw = Path(os.getcwd()) / raw
        return raw

    def _inspect_raw_symlinks(
        self,
        raw_path: Path,
        *,
        label: str,
        op: str,
        raise_on_error: bool,
    ) -> None:
        anchor = Path(raw_path.anchor) if raw_path.anchor else Path("/")
        parts = raw_path.parts[1:] if raw_path.anchor else raw_path.parts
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
                    raise FilePathError(
                        f"{label} contains a symlink loop for {op}.\n"
                        f" Component : {cur}"
                    ) from exc
                if raise_on_error:
                    raise FilePathError(f"{label} could not be validated for symlinks: {cur}") from exc
                self.logger.debug("Could not validate symlink status for %s (%s): %s", cur, label, exc)
                continue

            if stat.S_ISLNK(st.st_mode):
                darwin_target = _is_trusted_darwin_root_symlink(cur, st)
                if darwin_target is not None:
                    cur = darwin_target
                    continue
                try:
                    link_target = os.readlink(cur)
                except OSError:
                    link_target = self.format_for_log(cur, relativize=False)
                raise FilePathError(
                    f"{label} contains a forbidden symlink for {op}.\n"
                    f" Component           : {self.format_for_log(cur, relativize=False)}\n"
                    f" Forbidden component : {link_target}"
                )

    def _assert_not_forbidden_symlink(self, p: PathLike, label: str, op: Literal["read", "write"]) -> None:
        forbid = self.forbid_symlinks_read if op == "read" else self.forbid_symlinks_write
        if not forbid:
            return

        raw = self._to_unresolved_abs_path(p)
        self._inspect_raw_symlinks(raw, label=label, op=op, raise_on_error=(op == "write"))

    def _apply_file_mode(self, p: Path) -> None:
        if self.file_mode is None:
            return
        if os.name != "posix":
            return

        try:
            os.chmod(p, self.file_mode)
        except PermissionError:
            self.logger.warning(
                "Failed to apply file mode %o to %s",
                self.file_mode,
                self.format_for_log(p),
            )

    def _apply_dir_mode(self, p: Path) -> None:
        if self.dir_mode is None:
            return
        if os.name != "posix":
            return

        try:
            os.chmod(p, self.dir_mode)
        except PermissionError:
            self.logger.warning(
                "Failed to apply dir mode %o to %s",
                self.dir_mode,
                self.format_for_log(p),
            )
