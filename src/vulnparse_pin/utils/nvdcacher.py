# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations
import contextlib
import errno
import gzip
import json
from datetime import datetime, timezone, timedelta
import math
from pathlib import Path
import re
import io
import secrets
import threading
import concurrent.futures, os
import sqlite3
import hashlib
import hmac
import stat
from typing import Any, Dict, Iterator, List, TYPE_CHECKING, Optional, Set, Tuple
try:
    import fcntl
except ImportError:
    fcntl = None
from vulnparse_pin.io.pfhandler import _UMASK_LOCK, _is_trusted_darwin_root_symlink
from vulnparse_pin.utils.cvss_utils import compute_cvss_base_score, detect_cvss_exact_version
from vulnparse_pin.utils.feed_cache import BoundedDecompressStream, MAX_DECOMPRESSED_FEED_BYTES
from vulnparse_pin.utils.sqlite_hardening import (
    assert_no_sqlite_journal_sidecars,
    assert_sqlite_regular_non_symlink,
    harden_sqlite_permissions,
    inspect_sqlite_sig_safe,
    open_sqlite_connection,
)

try:
    import ijson
except ImportError as exc:
    ijson = None
    print(f"ijson dependency is missing; for runtime optimization, install ijson 'pip install ijson': {exc}")

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext

_YEAR_KEY_RE = re.compile(r"^nvd\.year\.(\d{4})$")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_SQLITE_CHUNK_SIZE = 900
_NVD_CVSS_TIERS: Tuple[Tuple[str, str], ...] = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)
_NVD_RECORD_MIGRATIONS: Tuple[Tuple[str, str], ...] = (
    ("cvss_version", "TEXT"),
    ("cvss_provenance", "TEXT"),
    ("source_identifier", "TEXT"),
)

def _check_nvd_sqlite_no_symlinks(path: Any, *, label: str) -> None:
    """Fail closed with PermissionError if any segment or target of `path` is a symlink or loop."""
    raw_str = str(path)
    if "\x00" in raw_str:
        raise PermissionError(f"Refusing path containing NUL byte for {label}.")
    target = Path(raw_str).expanduser()
    if not target.is_absolute():
        target = Path(os.getcwd()) / target

    anchor = Path(target.anchor) if target.anchor else Path("/")
    parts = target.parts[1:] if target.anchor else target.parts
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
                raise PermissionError(f"Refusing symlink loop in {label}: {cur}") from exc
            raise PermissionError(f"Could not inspect {label} for symlinks: {cur}") from exc
        if stat.S_ISLNK(st.st_mode):
            darwin_target = _is_trusted_darwin_root_symlink(cur, st)
            if darwin_target is not None:
                cur = darwin_target
                continue
            raise PermissionError(f"Refusing symlink {label}: {cur}")


def _is_nvd_ro_mount_error(exc: BaseException) -> bool:
    """Return True strictly for read-only filesystem/permission errors (never symlink/world-writable/sidecar)."""
    msg = str(exc).lower()
    if any(k in msg for k in ("symlink", "non-regular", "world-writable", "not readable", "sidecar")):
        return False
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (errno.EROFS, errno.EACCES, errno.EPERM):
        return True
    cause = getattr(exc, "__cause__", None)
    if isinstance(cause, OSError) and getattr(cause, "errno", None) in (errno.EROFS, errno.EACCES, errno.EPERM):
        return True
    if isinstance(exc, sqlite3.OperationalError) and "readonly" in msg:
        return True
    return False


class NVDFeedCache:
    '''
    Feed-based NVD Cache.
    - Pulls feed list + TTL policy from config.yaml
    - Uses FeedCacheManager for caching/integrity/refresh/offline
    - Parses cached raw .json.gz feeds into in-memory lookup for O(1) enrichment
    '''

    def __init__(self, ctx: "RunContext") -> None:
        self.ctx = ctx
        self.lookup: Dict[str, Dict[str, Any]] = {}
        self.target_cves: Optional[Set[str]] = None  # CVEs to index (if filtering)
        # re-entrant lock to protect lookup and SQLite/signature operations when parsing in parallel
        self._lock = threading.RLock()
        self._sqlite_enabled = False
        self._sqlite_read_only = False
        self._sqlite_path: Optional[str] = None
        self._sqlite_sig_path: Optional[str] = None
        self._sqlite_lock_path: Optional[str] = None
        self._proc_lock_depth = 0
        self._proc_lock_exclusive = False
        self._proc_lock_fd: Optional[int] = None
        self._init_sqlite_index()

    def _sqlite_open_lock_fd(self, *, exclusive: bool) -> Optional[int]:
        if not self._sqlite_lock_path:
            return None
        lock_path = Path(self._sqlite_lock_path)
        _check_nvd_sqlite_no_symlinks(lock_path, label="NVD SQLite Lockfile")

        nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
        nonblock_flag = getattr(os, "O_NONBLOCK", 0)
        rw_flags = os.O_CREAT | os.O_RDWR | nofollow_flag | nonblock_flag
        ro_flags = os.O_RDONLY | nofollow_flag | nonblock_flag

        def _open_rw_0600() -> int:
            if os.name == "posix":
                with _UMASK_LOCK:
                    prev_umask = os.umask(0o177)
                    try:
                        return os.open(str(lock_path), rw_flags, 0o600)
                    finally:
                        os.umask(prev_umask)
            return os.open(str(lock_path), rw_flags, 0o600)

        def _validate_open_fd(fd_num: int, *, tighten_mode: bool) -> int:
            try:
                fst = os.fstat(fd_num)
                if not stat.S_ISREG(fst.st_mode):
                    raise PermissionError(f"Refusing non-regular NVD SQLite Lockfile: {lock_path}")
                if tighten_mode and os.name == "posix" and hasattr(os, "fchmod"):
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(fd_num, 0o600)
            except BaseException:
                try:
                    os.close(fd_num)
                except OSError:
                    pass
                raise
            return fd_num

        if exclusive:
            if self._sqlite_read_only:
                raise PermissionError("NVD SQLite Index is read-only; refusing exclusive write lock.")
            try:
                fd = _open_rw_0600()
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PermissionError(f"Refusing symlink NVD SQLite Lockfile: {lock_path}") from exc
                if exc.errno == errno.EISDIR:
                    raise PermissionError(f"Refusing non-regular NVD SQLite Lockfile: {lock_path}") from exc
                raise PermissionError(f"Unable to open NVD SQLite Lockfile: {exc}") from exc
            return _validate_open_fd(fd, tighten_mode=True)

        # Shared lock path: open existing lockfile read-only first
        try:
            fd = os.open(str(lock_path), ro_flags)
            return _validate_open_fd(fd, tighten_mode=False)
        except FileNotFoundError:
            pass
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"Refusing symlink NVD SQLite Lockfile: {lock_path}") from exc
            if exc.errno == errno.EISDIR:
                raise PermissionError(f"Refusing non-regular NVD SQLite Lockfile: {lock_path}") from exc
            raise PermissionError(f"Unable to open NVD SQLite Lockfile: {exc}") from exc

        if self._sqlite_read_only:
            return None
        parent_dir = lock_path.parent
        if os.path.lexists(str(parent_dir)) and not os.access(str(parent_dir), os.W_OK):
            return None

        try:
            fd = _open_rw_0600()
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"Refusing symlink NVD SQLite Lockfile: {lock_path}") from exc
            if exc.errno == errno.EISDIR:
                raise PermissionError(f"Refusing non-regular NVD SQLite Lockfile: {lock_path}") from exc
            if exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM):
                try:
                    fd = os.open(str(lock_path), ro_flags)
                    return _validate_open_fd(fd, tighten_mode=False)
                except FileNotFoundError:
                    return None
                except OSError as ro_exc:
                    if ro_exc.errno == errno.ELOOP:
                        raise PermissionError(f"Refusing symlink NVD SQLite Lockfile: {lock_path}") from ro_exc
                    if ro_exc.errno == errno.EISDIR:
                        raise PermissionError(f"Refusing non-regular NVD SQLite Lockfile: {lock_path}") from ro_exc
                    if ro_exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM):
                        return None
                    raise PermissionError(f"Unable to open NVD SQLite Lockfile: {ro_exc}") from ro_exc
            raise PermissionError(f"Unable to open NVD SQLite Lockfile: {exc}") from exc
        return _validate_open_fd(fd, tighten_mode=True)

    @contextlib.contextmanager
    def _sqlite_process_lock(self, *, exclusive: bool) -> Iterator[None]:
        """Reentrant per-instance and cross-process `fcntl.flock` lock on `nvd_cache.sqlite3.lock`."""
        with self._lock:
            if self._proc_lock_depth > 0:
                if exclusive and not self._proc_lock_exclusive:
                    raise RuntimeError("Cannot upgrade shared NVD SQLite lock to exclusive reentrantly.")
                self._proc_lock_depth += 1
                try:
                    yield
                finally:
                    self._proc_lock_depth -= 1
                return

            if self._sqlite_path:
                _check_nvd_sqlite_no_symlinks(self._sqlite_path, label="NVD SQLite Index")
            if self._sqlite_sig_path:
                _check_nvd_sqlite_no_symlinks(self._sqlite_sig_path, label="NVD SQLite Signature")
            if self._sqlite_lock_path:
                _check_nvd_sqlite_no_symlinks(self._sqlite_lock_path, label="NVD SQLite Lockfile")

            if fcntl is None or not self._sqlite_lock_path:
                if self._sqlite_lock_path and os.path.lexists(self._sqlite_lock_path):
                    assert_sqlite_regular_non_symlink(self._sqlite_lock_path, label="NVD SQLite Lockfile")
                self._proc_lock_depth = 1
                self._proc_lock_exclusive = bool(exclusive)
                self._proc_lock_fd = None
                try:
                    yield
                finally:
                    self._proc_lock_depth = 0
                    self._proc_lock_exclusive = False
                    self._proc_lock_fd = None
                return

            fd = self._sqlite_open_lock_fd(exclusive=exclusive)
            try:
                if fd is not None:
                    lock_op = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
                    fcntl.flock(fd, lock_op)
            except BaseException:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise

            self._proc_lock_depth = 1
            self._proc_lock_exclusive = bool(exclusive)
            self._proc_lock_fd = fd
            try:
                yield
            finally:
                unlock_err: Optional[OSError] = None
                try:
                    if fd is not None:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        except OSError as exc:
                            unlock_err = exc
                finally:
                    self._proc_lock_depth = 0
                    self._proc_lock_exclusive = False
                    self._proc_lock_fd = None
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                if unlock_err is not None:
                    raise unlock_err

    @contextlib.contextmanager
    def _open_sqlite_safe(self, *, read_only: bool, secure_create: bool = False) -> Iterator[sqlite3.Connection]:
        """Open NVD SQLite via symlink-checked helper, using `?mode=ro` (`uri=True`) for reads."""
        if not self._sqlite_path:
            raise PermissionError("NVD SQLite Index path is not initialized.")
        _check_nvd_sqlite_no_symlinks(self._sqlite_path, label="NVD SQLite Index")
        assert_sqlite_regular_non_symlink(self._sqlite_path, label="NVD SQLite Index")
        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label="NVD SQLite Index",
            symlink_checker=_check_nvd_sqlite_no_symlinks,
        )
        pol = self._sqlite_security_policy()
        if os.name != "nt" and os.path.lexists(self._sqlite_path):
            st = os.lstat(self._sqlite_path)
            if pol["enforce_permissions"] and bool(st.st_mode & stat.S_IWOTH):
                raise PermissionError("NVD SQLite Index is world-writable; refusing to continue.")
            if (st.st_mode & 0o444) == 0:
                raise PermissionError(f"NVD SQLite Index is not readable: {self._sqlite_path}")

        if read_only:
            ro_uri = f"{Path(os.path.abspath(self._sqlite_path)).as_uri()}?mode=ro"
            conn = sqlite3.connect(ro_uri, uri=True)
            try:
                conn.execute("PRAGMA query_only = ON")
                yield conn
            finally:
                conn.close()
            return

        if self._sqlite_read_only:
            raise PermissionError("NVD SQLite Index is read-only; refusing write connection.")
        with open_sqlite_connection(self._sqlite_path, secure_create=secure_create) as conn:
            yield conn

    def _sqlite_secret(self) -> Optional[bytes]:
        """Optional secret for HMAC signing (recommended in production)."""
        raw = os.getenv("VP_SQLITE_HMAC_KEY")
        if not raw:
            return None
        return raw.encode("utf-8")

    def _sqlite_security_policy(self) -> Dict[str, Any]:
        services = getattr(self.ctx, "services", None)
        cfg = getattr(services, "global_config", None)
        if not isinstance(cfg, dict):
            cfg = getattr(self.ctx, "config", {}) or {}
        nvd = _cfg_get(cfg, ["feed_cache", "feeds", "nvd"], {}) or {}
        return {
            "enforce_permissions": _cfg_bool(cfg, ["feed_cache", "feeds", "nvd", "sqlite_enforce_permissions"], True),
            "max_age_hours": _cfg_int(cfg, ["feed_cache", "feeds", "nvd", "sqlite_max_age_hours"], 24 * 14),
            "max_rows": _cfg_int(cfg, ["feed_cache", "feeds", "nvd", "sqlite_max_rows"], 500000),
            "file_mode": str(nvd.get("sqlite_file_mode", "0o600")),
        }

    def _sqlite_harden_permissions(self) -> None:
        if not self._sqlite_path:
            return
        if self._sqlite_read_only:
            raise PermissionError("NVD SQLite Index is read-only; refusing chmod.")
        _check_nvd_sqlite_no_symlinks(self._sqlite_path, label="NVD SQLite Index")
        assert_sqlite_regular_non_symlink(self._sqlite_path, label="NVD SQLite Index")
        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label="NVD SQLite Index",
            symlink_checker=_check_nvd_sqlite_no_symlinks,
        )
        pol = self._sqlite_security_policy()
        if not pol["enforce_permissions"]:
            return
        harden_sqlite_permissions(
            self.ctx.pfh,
            self._sqlite_path,
            label="NVD SQLite Index",
            file_mode=pol["file_mode"],
            check_writable=True,
        )

    def _sqlite_prune(self) -> None:
        if not self._sqlite_enabled or not self._sqlite_path:
            return
        if self._sqlite_read_only:
            raise PermissionError("NVD SQLite Index is read-only; refusing prune.")
        pol = self._sqlite_security_policy()
        max_age_hours = max(int(pol["max_age_hours"]), 0)
        max_rows = max(int(pol["max_rows"]), 0)

        with self._sqlite_process_lock(exclusive=True):
            try:
                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                    with conn:
                        if max_age_hours > 0:
                            cutoff = (datetime.now(timezone.utc) - timedelta(hours=max_age_hours)).isoformat().replace("+00:00", "Z")
                            conn.execute(
                                "DELETE FROM nvd_records WHERE updated_at < ?",
                                (cutoff,),
                            )

                        if max_rows > 0:
                            row_count = conn.execute("SELECT COUNT(*) FROM nvd_records").fetchone()[0]
                            if row_count > max_rows:
                                trim = row_count - max_rows
                                conn.execute(
                                    """
                                    DELETE FROM nvd_records
                                    WHERE cve_id IN (
                                        SELECT cve_id FROM nvd_records
                                        ORDER BY COALESCE(updated_at, '') ASC
                                        LIMIT ?
                                    )
                                    """,
                                    (trim,),
                                )
            except PermissionError:
                raise
            except (OSError, sqlite3.DatabaseError, ValueError, TypeError) as exc:
                self.ctx.logger.warning(
                    "NVD SQLite prune failed; continuing without prune: %s",
                    exc,
                    extra={"vp_label": "NVD Optimization"},
                )

    def _sqlite_compute_digest(self) -> Optional[str]:
        if not self._sqlite_path:
            return None
        _check_nvd_sqlite_no_symlinks(self._sqlite_path, label="NVD SQLite Index")
        assert_sqlite_regular_non_symlink(self._sqlite_path, label="NVD SQLite Index")
        digest = hashlib.sha256()
        with self.ctx.pfh.open_for_read(self._sqlite_path, mode="rb", label="NVD SQLite Index", log=False) as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _sqlite_write_signature(self) -> None:
        if not self._sqlite_enabled or not self._sqlite_path or not self._sqlite_sig_path:
            return
        if self._sqlite_read_only:
            raise PermissionError("NVD SQLite Index is read-only; refusing signature write.")

        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label="NVD SQLite Index",
            symlink_checker=_check_nvd_sqlite_no_symlinks,
        )
        digest = self._sqlite_compute_digest()
        if not digest:
            return

        sig_mode = "sha256"
        sig_value = digest
        secret = self._sqlite_secret()
        if secret is not None:
            sig_mode = "hmac-sha256"
            sig_value = hmac.new(secret, digest.encode("utf-8"), hashlib.sha256).hexdigest()

        payload = {
            "mode": sig_mode,
            "signature": sig_value,
            "digest": digest,
            "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "schema": 1,
        }

        _check_nvd_sqlite_no_symlinks(self._sqlite_sig_path, label="NVD SQLite Signature")
        assert_sqlite_regular_non_symlink(self._sqlite_sig_path, label="NVD SQLite Signature")
        sig_path = Path(
            self.ctx.pfh.ensure_writable_file(
                self._sqlite_sig_path,
                label="NVD SQLite Signature",
                create_parents=True,
                overwrite=True,
            )
        )
        _check_nvd_sqlite_no_symlinks(sig_path, label="NVD SQLite Signature")
        assert_sqlite_regular_non_symlink(sig_path, label="NVD SQLite Signature")
        serialized = json.dumps(payload, indent=2, allow_nan=False)
        if os.name == "posix":
            tmp_path = sig_path.with_name(f".{sig_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
            _check_nvd_sqlite_no_symlinks(tmp_path, label="NVD SQLite Signature Temp")
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                open_flags |= os.O_NOFOLLOW
            fd = os.open(str(tmp_path), open_flags, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Refusing non-regular NVD SQLite Signature temp file: {tmp_path}")
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    fd = -1
                    f.write(serialized)
                    f.flush()
                os.replace(str(tmp_path), str(sig_path))
            except BaseException:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    os.unlink(str(tmp_path))
                except OSError:
                    pass
                raise
        else:
            with self.ctx.pfh.open_for_write(sig_path, mode="w", encoding="utf-8", label="NVD SQLite Signature") as f:
                f.write(serialized)

    def _sqlite_verify_signature(self) -> bool:
        """Verify index signature integrity; returns False when missing, downgraded, or tampered."""
        if not self._sqlite_enabled or not self._sqlite_path:
            return False

        _check_nvd_sqlite_no_symlinks(self._sqlite_path, label="NVD SQLite Index")
        assert_sqlite_regular_non_symlink(self._sqlite_path, label="NVD SQLite Index")
        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label="NVD SQLite Index",
            symlink_checker=_check_nvd_sqlite_no_symlinks,
        )
        pol = self._sqlite_security_policy()
        if os.name != "nt" and os.path.lexists(self._sqlite_path):
            st_db = os.lstat(self._sqlite_path)
            if pol["enforce_permissions"] and bool(st_db.st_mode & stat.S_IWOTH):
                raise PermissionError("NVD SQLite Index is world-writable; refusing to continue.")
            if (st_db.st_mode & 0o444) == 0:
                raise PermissionError(f"NVD SQLite Index is not readable: {self._sqlite_path}")
        if self._sqlite_sig_path:
            _check_nvd_sqlite_no_symlinks(self._sqlite_sig_path, label="NVD SQLite Signature")
        if not inspect_sqlite_sig_safe(self._sqlite_sig_path, label="NVD SQLite Signature"):
            return False

        try:
            with self.ctx.pfh.open_for_read(self._sqlite_sig_path, mode="r", encoding="utf-8", label="NVD SQLite Signature", log=False) as f:
                payload = json.load(f)
            if not isinstance(payload, dict):
                return False

            mode = str(payload.get("mode", "")).strip()
            expected_sig = str(payload.get("signature", ""))
            expected_digest = str(payload.get("digest", ""))
            current_digest = self._sqlite_compute_digest()
            if not current_digest:
                return False

            if not hmac.compare_digest(expected_digest, current_digest):
                return False

            secret = self._sqlite_secret()
            if secret is not None and mode != "hmac-sha256":
                return False

            if mode == "hmac-sha256":
                if secret is None:
                    return False
                current_sig = hmac.new(secret, current_digest.encode("utf-8"), hashlib.sha256).hexdigest()
            elif mode == "sha256":
                current_sig = current_digest
            else:
                return False

            return hmac.compare_digest(expected_sig, current_sig)
        except PermissionError as exc:
            msg = str(exc).lower()
            if any(k in msg for k in ("symlink", "non-regular", "world-writable", "not readable", "sidecar")):
                raise
            return False
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return False

    @staticmethod
    def _ensure_nvd_schema(conn: sqlite3.Connection) -> bool:
        """Create/migrate nvd_records table cleanly; returns True if schema changed."""
        changed = False
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS nvd_records (
                cve_id TEXT PRIMARY KEY,
                description TEXT,
                cvss_score REAL,
                cvss_vector TEXT,
                cvss_version TEXT,
                cvss_provenance TEXT,
                source_identifier TEXT,
                published TEXT,
                last_modified TEXT,
                updated_at TEXT
            )
            """
        )
        existing_cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(nvd_records)").fetchall()
            if len(row) > 1
        }
        for col_name, col_type in _NVD_RECORD_MIGRATIONS:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE nvd_records ADD COLUMN {col_name} {col_type}")
                changed = True
        conn.execute("CREATE INDEX IF NOT EXISTS idx_nvd_updated_at ON nvd_records(updated_at)")
        return changed

    def _sqlite_quarantine_and_reset(self) -> None:
        """Quarantine tampered files safely (rejecting symlinked parent/dest) and reinitialize a clean SQLite index."""
        if self._sqlite_read_only:
            raise PermissionError("NVD SQLite Index is read-only; refusing quarantine or reset.")
        with self._sqlite_process_lock(exclusive=True):
            if self._sqlite_path:
                assert_no_sqlite_journal_sidecars(
                    self._sqlite_path,
                    label="NVD SQLite Index",
                    symlink_checker=_check_nvd_sqlite_no_symlinks,
                )
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            suffix = f"{ts}.{os.getpid()}.{secrets.token_hex(6)}"
            for src_path, lbl in (
                (self._sqlite_path, "NVD SQLite Index"),
                (self._sqlite_sig_path, "NVD SQLite Signature"),
            ):
                if not src_path or not os.path.lexists(src_path):
                    continue
                parent_dir = Path(src_path).parent
                _check_nvd_sqlite_no_symlinks(parent_dir, label=f"{lbl} Parent Directory")
                _check_nvd_sqlite_no_symlinks(src_path, label=lbl)
                assert_sqlite_regular_non_symlink(src_path, label=lbl)
                dst_path = f"{src_path}.tampered.{suffix}"
                _check_nvd_sqlite_no_symlinks(dst_path, label=f"{lbl} Quarantine Destination")
                if os.path.lexists(dst_path):
                    assert_sqlite_regular_non_symlink(dst_path, label=f"{lbl} Quarantine Destination")
                try:
                    os.replace(src_path, dst_path)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise PermissionError(f"{lbl} quarantine move failed: {exc}") from exc

            if not self._sqlite_path:
                return

            with self._open_sqlite_safe(read_only=False, secure_create=True) as conn:
                with conn:
                    self._ensure_nvd_schema(conn)

            self._sqlite_harden_permissions()
            self._sqlite_write_signature()

    def _sqlite_quarantine_if_invalid_unlocked(self) -> None:
        """Called outside shared lock when a read detects invalid signature on a writable cache."""
        with self._sqlite_process_lock(exclusive=True):
            if not self._sqlite_verify_signature():
                self._sqlite_quarantine_and_reset()

    def _verify_existing_sqlite_readonly(self, db_path: Path, sig_path: str) -> None:
        """Verify an existing signed NVD SQLite cache on a read-only mount without any writes, chmod, or prune."""
        self._sqlite_read_only = True
        with self._sqlite_process_lock(exclusive=False):
            _check_nvd_sqlite_no_symlinks(db_path, label="NVD SQLite Index")
            _check_nvd_sqlite_no_symlinks(sig_path, label="NVD SQLite Signature")
            assert_sqlite_regular_non_symlink(db_path, label="NVD SQLite Index")
            assert_sqlite_regular_non_symlink(sig_path, label="NVD SQLite Signature")
            assert_no_sqlite_journal_sidecars(
                db_path,
                label="NVD SQLite Index",
                symlink_checker=_check_nvd_sqlite_no_symlinks,
            )
            if not self._sqlite_verify_signature():
                self._sqlite_enabled = False
                self._sqlite_path = None
                self._sqlite_sig_path = None
                self._sqlite_lock_path = None
                raise PermissionError(
                    "NVD SQLite Index signature verification failed on read-only cache; refusing unverified data."
                )
            try:
                with self._open_sqlite_safe(read_only=True) as conn:
                    row = conn.execute("PRAGMA quick_check").fetchone()
                    if not row or str(row[0]).lower() != "ok":
                        raise sqlite3.DatabaseError("PRAGMA quick_check failed")
            except (OSError, sqlite3.DatabaseError) as exc:
                self._sqlite_enabled = False
                self._sqlite_path = None
                self._sqlite_sig_path = None
                self._sqlite_lock_path = None
                raise PermissionError(
                    f"NVD SQLite Index integrity check failed on read-only cache: {exc}"
                ) from exc

    def _is_valid_cve_id(self, cve_id: str) -> bool:
        if not isinstance(cve_id, str):
            return False
        return _CVE_ID_RE.match(cve_id.strip()) is not None

    def _filter_valid_cves(self, target_cves: Optional[Set[str]]) -> Optional[Set[str]]:
        if target_cves is None:
            return None
        out: Set[str] = set()
        for raw in target_cves:
            if not isinstance(raw, str):
                continue
            cand = raw.strip().upper()
            if self._is_valid_cve_id(cand):
                out.add(cand)
        return out

    def _init_sqlite_index(self) -> None:
        """Initialize optional SQLite index for warm-run acceleration (with verified RO mount support)."""
        try:
            paths = getattr(self.ctx, "paths", None)
            cache_dir = getattr(paths, "cache_dir", None) if paths else None
            if not cache_dir or not isinstance(cache_dir, (str, os.PathLike)):
                return

            db_path = Path(cache_dir) / "nvd_cache.sqlite3"
            sig_path = f"{db_path}.sig.json"
            lock_path = f"{db_path}.lock"
            _check_nvd_sqlite_no_symlinks(db_path, label="NVD SQLite Index")
            _check_nvd_sqlite_no_symlinks(sig_path, label="NVD SQLite Signature")
            _check_nvd_sqlite_no_symlinks(lock_path, label="NVD SQLite Lockfile")
            assert_sqlite_regular_non_symlink(db_path, label="NVD SQLite Index")
            assert_sqlite_regular_non_symlink(sig_path, label="NVD SQLite Signature")
            assert_sqlite_regular_non_symlink(lock_path, label="NVD SQLite Lockfile")
            db_existed = os.path.lexists(str(db_path))

            if db_existed:
                pol = self._sqlite_security_policy()
                if os.name != "nt":
                    st_db = os.lstat(str(db_path))
                    if stat.S_ISLNK(st_db.st_mode):
                        raise PermissionError(f"Refusing symlink NVD SQLite Index: {db_path}")
                    if not stat.S_ISREG(st_db.st_mode):
                        raise PermissionError(f"Refusing non-regular NVD SQLite Index: {db_path}")
                    if pol["enforce_permissions"] and bool(st_db.st_mode & stat.S_IWOTH):
                        raise PermissionError("NVD SQLite Index is world-writable; refusing to continue.")
                    if (st_db.st_mode & 0o444) == 0:
                        raise PermissionError(f"NVD SQLite Index is not readable: {db_path}")
                self.ctx.pfh.ensure_readable_file(db_path, label="NVD SQLite Index")
                is_ro = (not os.access(db_path, os.W_OK)) or (not os.access(db_path.parent, os.W_OK))
                if not is_ro and os.name == "posix":
                    try:
                        st_dir = os.lstat(str(db_path.parent))
                        if (st_db.st_mode & 0o222) == 0 or (st_dir.st_mode & 0o222) == 0:
                            is_ro = True
                    except OSError:
                        is_ro = True
                self._sqlite_enabled = True
                self._sqlite_path = str(db_path)
                self._sqlite_sig_path = sig_path
                self._sqlite_lock_path = lock_path
                self._sqlite_read_only = is_ro

                if is_ro:
                    self._verify_existing_sqlite_readonly(db_path, sig_path)
                    self.ctx.logger.debug(
                        "NVD SQLite index enabled (read-only) at %s",
                        self.ctx.pfh.format_for_log(db_path),
                        extra={"vp_label": "NVD Optimization"},
                    )
                    return

                try:
                    with self._sqlite_process_lock(exclusive=True):
                        assert_no_sqlite_journal_sidecars(
                            db_path,
                            label="NVD SQLite Index",
                            symlink_checker=_check_nvd_sqlite_no_symlinks,
                        )
                        self._sqlite_harden_permissions()
                        if not self._sqlite_verify_signature():
                            self.ctx.logger.warning(
                                "NVD SQLite signature verification failed; quarantining and rebuilding index.",
                                extra={"vp_label": "NVD Optimization"},
                            )
                            self._sqlite_quarantine_and_reset()
                        else:
                            try:
                                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                                    with conn:
                                        self._ensure_nvd_schema(conn)
                                        ic_row = conn.execute("PRAGMA integrity_check").fetchone()
                                        if not ic_row or str(ic_row[0]).lower() != "ok":
                                            raise sqlite3.DatabaseError("PRAGMA integrity_check failed")
                            except sqlite3.DatabaseError as db_exc:
                                if _is_nvd_ro_mount_error(db_exc):
                                    raise
                                self._sqlite_enabled = False
                                self._sqlite_path = None
                                self._sqlite_sig_path = None
                                self._sqlite_lock_path = None
                                raise PermissionError(
                                    f"NVD SQLite Index integrity check failed despite matching signature: {db_exc}"
                                ) from db_exc
                        self._sqlite_harden_permissions()
                        self._sqlite_prune()
                        self._sqlite_write_signature()
                except (PermissionError, OSError, sqlite3.OperationalError) as rw_exc:
                    if _is_nvd_ro_mount_error(rw_exc):
                        self._verify_existing_sqlite_readonly(db_path, sig_path)
                        self.ctx.logger.debug(
                            "NVD SQLite index enabled (read-only fallback) at %s",
                            self.ctx.pfh.format_for_log(db_path),
                            extra={"vp_label": "NVD Optimization"},
                        )
                        return
                    raise

                self.ctx.logger.debug(
                    "NVD SQLite index enabled at %s",
                    self.ctx.pfh.format_for_log(db_path),
                    extra={"vp_label": "NVD Optimization"},
                )
                return

            db_path = Path(
                self.ctx.pfh.ensure_writable_file(
                    db_path,
                    label="NVD SQLite Index",
                    create_parents=True,
                    overwrite=False,
                )
            )
            _check_nvd_sqlite_no_symlinks(db_path, label="NVD SQLite Index")
            self._sqlite_enabled = True
            self._sqlite_read_only = False
            self._sqlite_path = str(db_path)
            self._sqlite_sig_path = sig_path
            self._sqlite_lock_path = lock_path

            with self._sqlite_process_lock(exclusive=True):
                assert_no_sqlite_journal_sidecars(
                    db_path,
                    label="NVD SQLite Index",
                    symlink_checker=_check_nvd_sqlite_no_symlinks,
                )
                with self._open_sqlite_safe(read_only=False, secure_create=True) as conn:
                    with conn:
                        self._ensure_nvd_schema(conn)
                        conn.execute("PRAGMA integrity_check")
                self._sqlite_harden_permissions()
                self._sqlite_prune()
                self._sqlite_write_signature()

            self.ctx.logger.debug(
                "NVD SQLite index enabled at %s",
                self.ctx.pfh.format_for_log(db_path),
                extra={"vp_label": "NVD Optimization"},
            )
        except PermissionError:
            raise
        except (OSError, sqlite3.DatabaseError, ValueError, TypeError, AttributeError) as exc:
            self._sqlite_enabled = False
            self._sqlite_read_only = False
            self._sqlite_path = None
            self._sqlite_sig_path = None
            self._sqlite_lock_path = None
            self.ctx.logger.warning(
                "NVD SQLite index disabled (init failed): %s",
                exc,
                extra={"vp_label": "NVD Optimization"},
            )

    def _sqlite_hydrate_targets(self, target_cves: Set[str]) -> Set[str]:
        """Hydrate in-memory lookup from SQLite and return unresolved valid target CVEs."""
        valid_targets = self._filter_valid_cves(target_cves) or set()
        if not valid_targets:
            return set()

        need_quarantine = False
        unresolved = set(valid_targets)
        with self._sqlite_process_lock(exclusive=False):
            if not self._sqlite_enabled or not self._sqlite_path:
                return set(valid_targets)

            if not self._sqlite_verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        "NVD SQLite Index signature verification failed on read-only cache; refusing unverified data."
                    )
                self.ctx.logger.warning(
                    "NVD SQLite signature verification failed during hydrate; rebuilding local index.",
                    extra={"vp_label": "NVD Optimization"},
                )
                need_quarantine = True
            else:
                try:
                    all_rows: List[Tuple[Any, ...]] = []
                    batch = sorted(valid_targets)
                    with self._open_sqlite_safe(read_only=True) as conn:
                        for i in range(0, len(batch), _SQLITE_CHUNK_SIZE):
                            chunk = batch[i:i + _SQLITE_CHUNK_SIZE]
                            placeholders = ",".join("?" for _ in chunk)
                            sql = (
                                "SELECT cve_id, description, cvss_score, cvss_vector, "
                                "cvss_version, cvss_provenance, source_identifier, published, last_modified "
                                f"FROM nvd_records WHERE cve_id IN ({placeholders})"
                            )
                            all_rows.extend(conn.execute(sql, tuple(chunk)).fetchall())

                    for row in all_rows:
                        (
                            cve_id,
                            description,
                            cvss_score,
                            cvss_vector,
                            cvss_version,
                            cvss_provenance,
                            source_identifier,
                            published,
                            last_modified,
                        ) = row
                        self.lookup[cve_id] = {
                            "id": cve_id,
                            "description": description or "",
                            "cvss_score": cvss_score,
                            "cvss_vector": cvss_vector,
                            "cvss_version": cvss_version,
                            "cvss_provenance": cvss_provenance,
                            "source_identifier": source_identifier,
                            "published": published,
                            "last_modified": last_modified,
                        }
                        unresolved.discard(cve_id)

                    if all_rows:
                        self.ctx.logger.debug(
                            "NVD SQLite warm-hit: hydrated=%d unresolved=%d",
                            len(all_rows),
                            len(unresolved),
                            extra={"vp_label": "NVD Optimization"},
                        )
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError, ValueError, TypeError) as exc:
                    self.ctx.logger.warning(
                        "NVD SQLite hydrate failed; continuing with feed parse: %s",
                        exc,
                        extra={"vp_label": "NVD Optimization"},
                    )
        if need_quarantine:
            self._sqlite_quarantine_if_invalid_unlocked()
            return set(valid_targets)
        return unresolved

    def _sqlite_upsert(self, records: List[Dict[str, Any]]) -> None:
        """Persist parsed records to SQLite index in batch."""
        if not records:
            return
        if self._sqlite_read_only:
            raise PermissionError("NVD SQLite Index is read-only; refusing write.")

        with self._sqlite_process_lock(exclusive=True):
            if not self._sqlite_enabled or not self._sqlite_path:
                return

            if not self._sqlite_verify_signature():
                self.ctx.logger.warning(
                    "NVD SQLite signature verification failed during upsert; rebuilding local index.",
                    extra={"vp_label": "NVD Optimization"},
                )
                self._sqlite_quarantine_and_reset()

            now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            payload = [
                (
                    r.get("id"),
                    r.get("description", ""),
                    r.get("cvss_score"),
                    r.get("cvss_vector"),
                    r.get("cvss_version"),
                    r.get("cvss_provenance"),
                    r.get("source_identifier"),
                    r.get("published"),
                    r.get("last_modified"),
                    now_utc,
                )
                for r in records
                if r.get("id")
            ]

            if not payload:
                return

            try:
                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                    with conn:
                        conn.executemany(
                            """
                            INSERT INTO nvd_records (
                                cve_id, description, cvss_score, cvss_vector,
                                cvss_version, cvss_provenance, source_identifier,
                                published, last_modified, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(cve_id) DO UPDATE SET
                                description=excluded.description,
                                cvss_score=excluded.cvss_score,
                                cvss_vector=excluded.cvss_vector,
                                cvss_version=excluded.cvss_version,
                                cvss_provenance=excluded.cvss_provenance,
                                source_identifier=excluded.source_identifier,
                                published=excluded.published,
                                last_modified=excluded.last_modified,
                                updated_at=excluded.updated_at
                            """,
                            payload,
                        )
                self._sqlite_prune()
                self._sqlite_write_signature()
            except PermissionError:
                raise
            except (OSError, sqlite3.DatabaseError, ValueError, TypeError) as exc:
                self.ctx.logger.warning(
                    "NVD SQLite upsert failed; in-memory index remains available: %s",
                    exc,
                    extra={"vp_label": "NVD Optimization"},
                )

    def _sqlite_get_one(self, cve_id: str) -> Optional[Dict[str, Any]]:
        if not self._is_valid_cve_id(cve_id):
            return None
        normalized = cve_id.strip().upper()
        need_quarantine = False
        result: Optional[Dict[str, Any]] = None
        with self._sqlite_process_lock(exclusive=False):
            if not self._sqlite_enabled or not self._sqlite_path:
                return None
            if not self._sqlite_verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        "NVD SQLite Index signature verification failed on read-only cache; refusing unverified data."
                    )
                self.ctx.logger.warning(
                    "NVD SQLite signature verification failed during lookup; rebuilding local index.",
                    extra={"vp_label": "NVD Optimization"},
                )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        row = conn.execute(
                            "SELECT cve_id, description, cvss_score, cvss_vector, "
                            "cvss_version, cvss_provenance, source_identifier, published, last_modified "
                            "FROM nvd_records WHERE cve_id = ?",
                            (normalized,),
                        ).fetchone()

                    if row:
                        cve, desc, cvss, vector, ver, prov, src_id, pub, mod = row
                        result = {
                            "id": cve,
                            "description": desc or "",
                            "cvss_score": cvss,
                            "cvss_vector": vector,
                            "cvss_version": ver,
                            "cvss_provenance": prov,
                            "source_identifier": src_id,
                            "published": pub,
                            "last_modified": mod,
                        }
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError, ValueError, TypeError):
                    return None
        if need_quarantine:
            self._sqlite_quarantine_if_invalid_unlocked()
            return None
        return result

    def refresh(self, *, config: dict, feed_cache, refresh_cache: bool, offline: bool, years: Optional[Set[int]] = None, include_modified: bool = True, target_cves: Optional[Set[str]] = None) -> None:
        feeds = nvd_feed_plan(config)

        if not feeds:
            self.ctx.logger.print_info("NVD disabled via config.")
            return

        if years is not None:
            feeds = self._filter_feeds_by_years(feeds, years, include_modified=include_modified)
            policy = nvd_policy_from_config(config)
            existing_keys = {str(f.get("key", "")) for f in feeds}
            for year_val in sorted(years):
                year_key = f"nvd.year.{year_val}"
                if year_key not in existing_keys:
                    feeds.append(
                        {
                            "key": year_key,
                            "fname": f"{year_val}.json.gz",
                            "ttl_hours": policy["ttl_yearly"],
                        }
                    )
                    existing_keys.add(year_key)
            if not feeds:
                self.ctx.logger.info("Enabled, but no feeds selected by plan; skipping...", extra={"vp_label": "NVD Feed Loader"})
                return

        missing: List[str] = []
        effective_targets = target_cves if target_cves is not None else self.target_cves
        valid_targets = self._filter_valid_cves(effective_targets)
        if effective_targets is not None:
            if not valid_targets:
                self.target_cves = set()
                self.ctx.logger.debug(
                    "NVD refresh skipped: target_cves contained no valid CVE IDs.",
                    extra={"vp_label": "NVD Optimization"},
                )
                return
            unresolved = self._sqlite_hydrate_targets(valid_targets)
            if not unresolved:
                self.target_cves = set()
                self.ctx.logger.debug(
                    "NVD refresh short-circuited: all target CVEs resolved from SQLite.",
                    extra={"vp_label": "NVD Optimization"},
                )
                return
            self.target_cves = unresolved
            self.ctx.logger.debug(
                f"NVD index filtered to {len(unresolved)} unresolved valid CVEs from scan",
                extra={"vp_label": "NVD Optimization"}
            )
        else:
            self.target_cves = None

        # first resolve all feed paths so that we can handle missing ones
        resolved_paths: List[str] = []
        for f in feeds:
            try:
                path = feed_cache.resolve_nvd_feed(
                    key=f["key"],
                    ttl_hours=int(f["ttl_hours"]),
                    refresh_cache=refresh_cache,
                    offline=offline,
                )
            except FileNotFoundError:
                missing.append(f["fname"])
                continue
            resolved_paths.append(path)

        # parse each path; use threads when there is more than one to reduce wall time
        if resolved_paths:
            if len(resolved_paths) > 1:
                max_workers = min(len(resolved_paths), os.cpu_count() or 1)
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                    futures = {pool.submit(self._parse_feed, p): p for p in resolved_paths}
                    for fut in concurrent.futures.as_completed(futures):
                        # propagate exceptions
                        fut.result()
            else:
                self._parse_feed(resolved_paths[0])

        if offline and missing:
            self.ctx.logger.warning(
                f"Offline mode: {len(missing)} feed(s) missing: {', '.join(missing)}."
            )
    # NOTE(perf): NVD feed parse builds in-mem O(1) index at startup.
    # Uses ijson streaming to parse one CVE at a time (no full load into RAM).
    # With target_cves filtering, only parses CVEs needed by the scan.
    def _parse_feed(self, path: str) -> None:
        """Parse NVD 2.0 feed into lookup dict with streaming and optional CVE filtering."""
        ctx = self.ctx
        parsed_count = 0
        skipped_count = 0
        sqlite_batch: List[Dict[str, Any]] = []

        # Determine if this feed is year-specific so we can fast-skip
        year = None
        path_str = str(path)
        m = re.search(r"(?:year\.|[/\\]|^)(\d{4})\.json\.gz$", path_str)
        if m:
            try:
                year = int(m.group(1))
            except ValueError:
                year = None

        # Compute remaining targets for this feed (used for early termination)
        target_set = self._filter_valid_cves(self.target_cves)
        remaining: Optional[Set[str]] = None
        if target_set is not None:
            if not target_set:
                return
            if year is not None:
                prefix = f"CVE-{year}-"
                remaining = {c for c in target_set if c.startswith(prefix)}
                if not remaining:
                    # nothing to index in this year's file
                    ctx.logger.debug(
                        f"Skipping {year} feed; no CVEs from scan match this year.",
                        extra={"vp_label": "NVD Optimization"}
                    )
                    return
            else:
                # modified feed: we need to look for any remaining CVEs
                remaining = set(target_set)

        # open_for_read already validates path; suppress redundant log message
        with ctx.pfh.open_for_read(path, mode="rb", label="NVD Feed (.json.gz)", log=False) as raw:
            # Open gzip in binary mode with bounded decompression limit
            with gzip.open(raw, mode="rb") as gz:
                f = BoundedDecompressStream(
                    gz,
                    max_bytes=MAX_DECOMPRESSED_FEED_BYTES,
                    label=f"NVD Feed ({os.path.basename(path_str)})",
                )
                # Use ijson for streaming if available, fallback to json.load
                if ijson is not None:
                    vulnerabilities = ijson.items(f, "vulnerabilities.item")
                else:
                    text_f = io.TextIOWrapper(f, encoding="utf-8")
                    data = json.load(text_f)
                    vulnerabilities = data.get("vulnerabilities", [])

                # Parse pertinent information from feeds.
                for item in vulnerabilities:
                    cve = (item or {}).get("cve", {}) or {}
                    raw_cve_id = cve.get("id")
                    if not raw_cve_id:
                        continue
                    cve_id = str(raw_cve_id).strip().upper()

                    # Early exit: skip if filtering and CVE not in target set
                    if target_set is not None and cve_id not in target_set:
                        skipped_count += 1
                    else:
                        parsed_count += 1

                        # Description (prefer English)
                        desc = ""
                        descs = cve.get("descriptions") or []
                        if descs:
                            en_desc = next(
                                (
                                    (d or {}).get("value")
                                    for d in descs
                                    if isinstance(d, dict) and str(d.get("lang", "")).lower() == "en"
                                ),
                                None,
                            )
                            desc = en_desc if en_desc is not None else ((descs[0] or {}).get("value", "") or "")
                        # Published/lastMod
                        published = cve.get("published")
                        last_mod = cve.get("lastModified")
                        cve_source_identifier = str(cve.get("sourceIdentifier") or "").strip() or None
                        # CVSS Metrics (v4.0 > v3.1 > v3.0 > v2.0 with NVD vs CNA provenance)
                        metrics = cve.get("metrics", {}) or {}
                        cvss, vector, cvss_version, cvss_provenance, metric_source = self._choose_cvss(
                            metrics,
                            default_source_identifier=cve_source_identifier,
                        )

                        # Create O(1) Lookup (thread-safe)
                        record = {
                            "id": cve_id,
                            "description": desc,
                            "cvss_score": cvss,
                            "cvss_vector": vector,
                            "cvss_version": cvss_version,
                            "cvss_provenance": cvss_provenance,
                            "source_identifier": metric_source or cve_source_identifier,
                            "published": published,
                            "last_modified": last_mod,
                        }

                        with self._lock:
                            self.lookup[cve_id] = record

                        sqlite_batch.append(record)

                        if remaining is not None and cve_id in remaining:
                            remaining.remove(cve_id)
                            if not remaining:
                                ctx.logger.debug(
                                    f"Early termination: all target CVEs for {'year ' + str(year) if year else 'modified feed'} indexed after {parsed_count + skipped_count} items",
                                    extra={"vp_label": "NVD Optimization"}
                                )
                                break

        # Log parse statistics
        if target_set is not None and skipped_count > 0:
            ctx.logger.debug(
                f"NVD parse: indexed {parsed_count} CVEs, skipped {skipped_count} (not in scan)",
                extra={"vp_label": "NVD Optimization"}
            )

        if sqlite_batch:
            self._sqlite_upsert(sqlite_batch)

    @staticmethod
    def _parse_valid_score(raw: Any) -> Optional[float]:
        if raw is None or isinstance(raw, bool):
            return None
        try:
            val = float(raw)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(val) or val < 0.0 or val > 10.0:
            return None
        return val

    @staticmethod
    def _metric_rank(
        m: Dict[str, Any],
        *,
        tier_idx: int = 0,
        default_source_identifier: Optional[str] = None,
    ) -> Tuple[int, int, int]:
        m_type = str(m.get("type") or "").strip().lower()
        m_source = str(m.get("source") or default_source_identifier or "").strip().lower()
        is_nvd_src = "nvd@nist.gov" in m_source
        is_primary = m_type == "primary"
        if is_primary and is_nvd_src:
            prov_rank = 0
        elif is_nvd_src:
            prov_rank = 1
        else:
            prov_rank = 2
        type_rank = 0 if is_primary else 1
        return (prov_rank, tier_idx, type_rank)

    @classmethod
    def _pick_metric_from_tier(cls, metrics_list: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Within a CVSS version tier, prefer NVD Primary, then NVD Secondary, then CNA Primary, then Secondary."""
        candidates = [m for m in (metrics_list or []) if isinstance(m, dict) and isinstance(m.get("cvssData"), dict)]
        if not candidates:
            return None
        return min(candidates, key=lambda m: cls._metric_rank(m))

    def _choose_cvss(
        self,
        metrics: Any,
        *,
        default_source_identifier: Optional[str] = None,
    ) -> Tuple[Optional[float], Optional[str], Optional[str], Optional[str], Optional[str]]:
        """
        Select CVSS enforcing NVD > CNA across all CVSS version tiers
        (cvssMetricV40 > cvssMetricV31 > cvssMetricV30 > cvssMetricV2 within each provenance tier).
        Returns (score, vector, cvss_version, cvss_provenance, source_identifier).
        """
        chosen: Optional[Dict[str, Any]] = None
        tier_version: Optional[str] = None

        if isinstance(metrics, dict):
            ranked_candidates: List[Tuple[Tuple[int, int, int], int, Optional[str], Dict[str, Any]]] = []
            seq = 0
            for tier_idx, (key, version_str) in enumerate(_NVD_CVSS_TIERS):
                tier_list = metrics.get(key)
                if not isinstance(tier_list, list):
                    continue
                for m in tier_list:
                    if not isinstance(m, dict) or not isinstance(m.get("cvssData"), dict):
                        continue
                    data = m["cvssData"]
                    raw_vec = data.get("vectorString")
                    has_vec = isinstance(raw_vec, str) and bool(raw_vec.strip())
                    has_score = self._parse_valid_score(data.get("baseScore")) is not None
                    if not has_vec and not has_score:
                        continue
                    rank = self._metric_rank(
                        m,
                        tier_idx=tier_idx,
                        default_source_identifier=default_source_identifier,
                    )
                    ranked_candidates.append((rank, seq, version_str, m))
                    seq += 1
            if ranked_candidates:
                _, _, tier_version, chosen = min(ranked_candidates, key=lambda item: (item[0], item[1]))
        elif isinstance(metrics, list) and metrics:
            chosen = self._pick_metric_from_tier(metrics)

        if not chosen or not isinstance(chosen.get("cvssData"), dict):
            return None, None, None, None, default_source_identifier

        data = chosen["cvssData"]
        vector = data.get("vectorString")
        if isinstance(vector, str):
            vector = vector.strip() or None
        else:
            vector = None

        score = self._parse_valid_score(data.get("baseScore"))
        if score is None and vector:
            score = compute_cvss_base_score(vector)

        if score is None and not vector:
            return None, None, None, None, default_source_identifier

        cvss_version = tier_version
        if cvss_version is None and vector:
            cvss_version = detect_cvss_exact_version(vector)
        if cvss_version is None and data.get("version") is not None:
            cvss_version = str(data.get("version")).strip() or None

        m_type = str(chosen.get("type") or "").strip()
        m_source = str(chosen.get("source") or default_source_identifier or "").strip()
        provenance = "NVD" if (m_type.lower() == "primary" and "nvd@nist.gov" in m_source.lower()) else "CNA"
        source_id = m_source or default_source_identifier
        return score, vector, cvss_version, provenance, source_id

    def get(self, cve_id: str) -> dict[str, Any]:
        """Lookup CVE from cache.
        Always return a normalized dict with expected keys, even if the CVE is missing
        (values default to None and found=False).
        """
        default_record: Dict[str, Any] = {
            "id": cve_id,
            "description": "",
            "cvss_score": None,
            "cvss_vector": None,
            "cvss_version": None,
            "cvss_provenance": None,
            "source_identifier": None,
            "published": None,
            "last_modified": None,
            "found": False,
        }

        if not isinstance(cve_id, str) or not cve_id.strip():
            return default_record

        normalized = cve_id.strip().upper()
        with self._lock:
            record = self.lookup.get(cve_id) or self.lookup.get(normalized)
            if not record:
                sqlite_record = self._sqlite_get_one(normalized)
                if sqlite_record:
                    self.lookup[normalized] = sqlite_record
                    record = sqlite_record
        if not record:
            return default_record

        merged = {**default_record, **record}
        merged["found"] = True
        return merged

    def _filter_feeds_by_years(self, feeds: List[Dict], years: Set[int], *, include_modified: bool) -> List[Dict]:
        output: List[Dict] = []
        for f in feeds:
            key = str(f.get("key", ""))

            if key == "nvd.modified":
                if include_modified:
                    output.append(f)
                continue

            m = _YEAR_KEY_RE.match(key)
            if m and int(m.group(1)) in years:
                output.append(f)

        return output

def _cfg_get(config: Dict[str, Any], path: List[str], default = None):
    cur = config
    for k in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
        if cur is None:
            return default
    return cur

def _cfg_int(config: Dict[str, Any], path: List[str], default: int) -> int:
    v = _cfg_get(config, path, default)
    try:
        return int(v)
    except Exception:
        return default

def _cfg_bool(config: Dict[str, Any], path: List[str], default: bool) -> bool:
    v = _cfg_get(config, path, default)
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "y", "on")
    return default

def nvd_policy_from_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Pulls NVD policy config values from the config.
    Prefers centralized keys under feed_cache.feeds.nvd, with legacy fallbacks.
    """
    enabled = _cfg_bool(
        config,
        ["feed_cache", "feeds", "nvd", "enabled"],
        _cfg_bool(config, ["feed_cache", "nvd", "enabled"], True),
    )

    ttl_default = _cfg_int(config, ["feed_cache", "defaults", "ttl_hours"], 24)

    ttl_yearly = _cfg_int(
        config,
        ["feed_cache", "feeds", "nvd", "ttl_yearly"],
        _cfg_int(
            config,
            ["feed_cache", "nvd", "ttl_yearly"],
            _cfg_int(config, ["feed_cache", "ttl_hours", "nvd_yearly"], ttl_default),
        ),
    )

    legacy_modified = _cfg_get(config, ["feed_cache", "ttl_hours", "nvd_modified"], None)
    if legacy_modified is None:
        legacy_modified = _cfg_get(config, ["feed_cache", "ttl_hours", "mvd_modified"], None)
    ttl_modified = _cfg_int(
        config,
        ["feed_cache", "feeds", "nvd", "ttl_modified"],
        _cfg_int(
            config,
            ["feed_cache", "nvd", "ttl_modified"],
            int(legacy_modified) if legacy_modified is not None else min(2, ttl_default),
        ),
    )


    now_year = datetime.now(timezone.utc).year
    start_year = _cfg_int(
        config,
        ["feed_cache", "feeds", "nvd", "start_year"],
        _cfg_int(config, ["feed_cache", "nvd", "start_year"], now_year),
    )
    end_year = _cfg_int(
        config,
        ["feed_cache", "feeds", "nvd", "end_year"],
        _cfg_int(config, ["feed_cache", "nvd", "end_year"], now_year),
    )


    if start_year > end_year:
        start_year, end_year = end_year, start_year
    if end_year > now_year:
        end_year = now_year

    return {
        "enabled": enabled,
        "ttl_default": ttl_default,
        "ttl_yearly": ttl_yearly,
        "ttl_modified": ttl_modified,
        "start_year": start_year,
        "end_year": end_year,
        "sqlite_enforce_permissions": _cfg_bool(config, ["feed_cache", "feeds", "nvd", "sqlite_enforce_permissions"], True),
        "sqlite_max_age_hours": _cfg_int(config, ["feed_cache", "feeds", "nvd", "sqlite_max_age_hours"], 24 * 14),
        "sqlite_max_rows": _cfg_int(config, ["feed_cache", "feeds", "nvd", "sqlite_max_rows"], 500000),
    }

def nvd_feed_plan(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Returns the NVD Feed plan based off the YAML config parameters.

    :param config: Global config YAML
    :type config: Dict[str, Any]
    :return: A list of nvd feed params based on YAML config.
    :rtype: List[Dict[str, Any]]
    """
    p = nvd_policy_from_config(config)
    if not p["enabled"]:
        return []

    feeds = [{
        "key": "nvd.modified",
        "fname": "modified.json.gz",
        "ttl_hours": p["ttl_modified"],
    }]

    for y in range(p["start_year"], p["end_year"] + 1):
        feeds.append({
            "key": f"nvd.year.{y}",
            "fname": f"{y}.json.gz",
            "ttl_hours": p["ttl_yearly"],
        })

    return feeds
