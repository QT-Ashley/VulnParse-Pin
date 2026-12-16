# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

import contextlib
import errno
import hashlib
import hmac
from io import BytesIO
import math
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Mapping, Optional, Set, Tuple
import gzip
import csv
import re
import os
import json
import requests
try:
    import fcntl
except ImportError:
    fcntl = None
from vulnparse_pin.io.pfhandler import _UMASK_LOCK, _is_trusted_darwin_root_symlink
from vulnparse_pin.utils.logger import SEVERITY_COLOR, EnrichmentMissLogger, colorize
from vulnparse_pin.utils.enrichment_stats import stats
from vulnparse_pin.utils.cve_selector import select_authoritative_cve
from vulnparse_pin.utils.feed_cache import BoundedDecompressStream, stream_https_get_bytes
from vulnparse_pin.utils.ghsa_enrichment import _normalize_ecosystem, parse_purl
from vulnparse_pin.utils.sqlite_hardening import (
    assert_no_sqlite_journal_sidecars,
    assert_sqlite_regular_non_symlink,
    harden_sqlite_permissions,
    inspect_sqlite_sig_safe,
    open_sqlite_connection,
)
from vulnparse_pin.utils.cvss_utils import (
    compute_cvss_base_score,
    detect_cvss_exact_version,
    detect_cvss_version,
    is_valid_cvss_vector,
    parse_cvss_vector,
)
from vulnparse_pin.core.classes.dataclass import Finding, RunContext, ScanResult
from vulnparse_pin import UA

# ------------- Globals -----------------

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
PKG_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.+-]{3,}")
MAX_REMOTE_FEED_BYTES = 200 * 1024 * 1024
MAX_DECOMPRESSED_FEED_BYTES = 2 * 1024 * 1024 * 1024
_SQLITE_CHUNK_SIZE = 900

DEFAULT_ENRICHMENT_CONFIDENCE_POLICY = {
    "model_version": "v1",
    "max_score": 100,
    "base_scanner": 35,
    "weights": {
        "nvd": 25,
        "kev": 15,
        "epss": 10,
        "exploitdb": 10,
        "ghsa": 15,
        "osv": 10,
    },
    "ghsa_signals": {
        "advisory_confidence_bonus": 3,
        "max_advisory_confidence_bonus": 9,
        "exploit_signal_on_high_severity": False,
        "exploit_signal_confidence_bonus": 5,
    },
}

# ----------------------------------------


def _get_stats(ctx: Optional[RunContext]):
    services = getattr(ctx, "services", None) if ctx is not None else None
    run_stats = getattr(services, "enrichment_stats", None) if services is not None else None
    return run_stats if run_stats is not None else stats


def _is_valid_cve_id(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return CVE_RE.match(value.strip()) is not None


def _filter_valid_cves(cves: Optional[Set[str]]) -> Optional[Set[str]]:
    if cves is None:
        return None
    out: Set[str] = set()
    for raw in cves:
        if isinstance(raw, str):
            cand = raw.strip().upper()
            if _is_valid_cve_id(cand):
                out.add(cand)
    return out

def _is_https_url(url: str) -> bool:
    return str(url).strip().lower().startswith("https://")


def _response_content_length(resp: requests.Response) -> Optional[int]:
    raw = resp.headers.get("Content-Length")
    if not raw:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _assert_response_within_size_limit(resp: requests.Response, *, max_bytes: int, label: str) -> None:
    content_len = _response_content_length(resp)
    if content_len is not None and content_len > max_bytes:
        raise RuntimeError(
            f"{label} response exceeds configured size limit. "
            f"Content-Length={content_len} bytes, limit={max_bytes} bytes."
        )


def _assert_https_redirect_target(resp: requests.Response, *, label: str) -> None:
    final_url = str(getattr(resp, "url", "") or "")
    if final_url and not _is_https_url(final_url):
        raise RuntimeError(f"{label} request redirected to non-HTTPS URL: {final_url}")

#'''TODO: def enrich_with_shodan(ip_address):
#    Query Shodan with API Key
#    parse results: open ports, services, vulns, org
#    return {
#         "open_ports": [22, 80, 443],
#         "services": ["SSH", "HTTP", "HTTPS"],
#         "org": Example.org,
#         "shodan_tag": ["ics", "vpn"]
#    }
#    '''


def normalize_ransomware_flag(value: Any) -> bool:
    """Strictly normalize KEV ransomware flags without Python's bool('false') -> True footgun."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "known", "1", "yes"}


_normalize_ransomware_flag = normalize_ransomware_flag


def _read_bounded_local_bytes(stream: Any, *, max_bytes: int, label: str) -> bytes:
    """Read a local binary stream in bounded chunks, failing closed with ValueError if > max_bytes."""
    try:
        st_size = os.fstat(stream.fileno()).st_size
    except (AttributeError, OSError, ValueError, TypeError):
        st_size = None
    if st_size is not None and st_size > max_bytes:
        raise ValueError(
            f"{label} exceeds configured size limit. "
            f"Size={st_size} bytes, limit={max_bytes} bytes."
        )
    chunks: List[bytes] = []
    total = 0
    while True:
        to_read = min(1024 * 1024, (max_bytes - total) + 1)
        chunk = stream.read(to_read)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(
                f"{label} exceeds configured size limit. "
                f"Read={total} bytes, limit={max_bytes} bytes."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _check_sqlite_no_symlinks(path: Any, *, label: str) -> None:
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


def _is_ro_mount_error(exc: BaseException) -> bool:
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


class _SignedSQLiteFeedCache:
    """
    Shared tamper-evident SQLite cache base enforcing 0o600 permissions,
    world-writable rejection, cross-process `fcntl.flock` synchronization,
    verified read-only mount support, HMAC/SHA-256 .sig.json verification,
    and symlink-safe quarantine-on-tamper reset.
    """

    def __init__(
        self,
        ctx: Optional[RunContext],
        *,
        db_filename: str,
        label: str,
        force_read_only: bool = False,
    ) -> None:
        self.ctx = ctx
        self._label = label
        self._force_read_only = bool(force_read_only)
        self._lock = threading.RLock()
        self._sqlite_enabled = False
        self._sqlite_read_only = False
        self._sqlite_path: Optional[str] = None
        self._sqlite_sig_path: Optional[str] = None
        self._sqlite_lock_path: Optional[str] = None
        self._proc_lock_depth = 0
        self._proc_lock_exclusive = False
        self._proc_lock_fd: Optional[int] = None
        self._init_db(db_filename)

    def _sqlite_secret(self) -> Optional[bytes]:
        raw = os.getenv("VP_SQLITE_HMAC_KEY")
        return raw.encode("utf-8") if raw else None

    def _create_schema(self, conn: sqlite3.Connection) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _open_lock_fd(self, *, exclusive: bool) -> Optional[int]:
        if not self._sqlite_lock_path:
            return None
        lock_path = Path(self._sqlite_lock_path)
        _check_sqlite_no_symlinks(lock_path, label=f"{self._label} Lockfile")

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
                    raise PermissionError(f"Refusing non-regular {self._label} Lockfile: {lock_path}")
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
                raise PermissionError(f"{self._label} is read-only; refusing exclusive write lock.")
            try:
                fd = _open_rw_0600()
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PermissionError(f"Refusing symlink {self._label} Lockfile: {lock_path}") from exc
                if exc.errno == errno.EISDIR:
                    raise PermissionError(f"Refusing non-regular {self._label} Lockfile: {lock_path}") from exc
                raise PermissionError(f"Unable to open {self._label} Lockfile: {exc}") from exc
            return _validate_open_fd(fd, tighten_mode=True)

        # Shared lock path: open existing lockfile read-only first
        try:
            fd = os.open(str(lock_path), ro_flags)
            return _validate_open_fd(fd, tighten_mode=False)
        except FileNotFoundError:
            pass
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(f"Refusing symlink {self._label} Lockfile: {lock_path}") from exc
            if exc.errno == errno.EISDIR:
                raise PermissionError(f"Refusing non-regular {self._label} Lockfile: {lock_path}") from exc
            raise PermissionError(f"Unable to open {self._label} Lockfile: {exc}") from exc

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
                raise PermissionError(f"Refusing symlink {self._label} Lockfile: {lock_path}") from exc
            if exc.errno == errno.EISDIR:
                raise PermissionError(f"Refusing non-regular {self._label} Lockfile: {lock_path}") from exc
            if exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM):
                try:
                    fd = os.open(str(lock_path), ro_flags)
                    return _validate_open_fd(fd, tighten_mode=False)
                except FileNotFoundError:
                    return None
                except OSError as ro_exc:
                    if ro_exc.errno == errno.ELOOP:
                        raise PermissionError(f"Refusing symlink {self._label} Lockfile: {lock_path}") from ro_exc
                    if ro_exc.errno == errno.EISDIR:
                        raise PermissionError(f"Refusing non-regular {self._label} Lockfile: {lock_path}") from ro_exc
                    if ro_exc.errno in (errno.EACCES, errno.EROFS, errno.EPERM):
                        return None
                    raise PermissionError(f"Unable to open {self._label} Lockfile: {ro_exc}") from ro_exc
            raise PermissionError(f"Unable to open {self._label} Lockfile: {exc}") from exc
        return _validate_open_fd(fd, tighten_mode=True)

    @contextlib.contextmanager
    def _process_lock(self, *, exclusive: bool) -> Iterator[None]:
        """Reentrant per-instance and cross-process `fcntl.flock` lock on `<db_path>.lock`."""
        with self._lock:
            if self._proc_lock_depth > 0:
                if exclusive and not self._proc_lock_exclusive:
                    raise RuntimeError(f"Cannot upgrade shared {self._label} lock to exclusive reentrantly.")
                self._proc_lock_depth += 1
                try:
                    yield
                finally:
                    self._proc_lock_depth -= 1
                return

            if self._sqlite_path:
                _check_sqlite_no_symlinks(self._sqlite_path, label=self._label)
            if self._sqlite_sig_path:
                _check_sqlite_no_symlinks(self._sqlite_sig_path, label=f"{self._label} Signature")
            if self._sqlite_lock_path:
                _check_sqlite_no_symlinks(self._sqlite_lock_path, label=f"{self._label} Lockfile")

            if fcntl is None or not self._sqlite_lock_path:
                if self._sqlite_lock_path and os.path.lexists(self._sqlite_lock_path):
                    assert_sqlite_regular_non_symlink(self._sqlite_lock_path, label=f"{self._label} Lockfile")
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

            fd = self._open_lock_fd(exclusive=exclusive)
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
        """Open SQLite via symlink-checked helper, using `?mode=ro` (`uri=True`) for reads."""
        if not self._sqlite_path:
            raise PermissionError(f"{self._label} path is not initialized.")
        _check_sqlite_no_symlinks(self._sqlite_path, label=self._label)
        assert_sqlite_regular_non_symlink(self._sqlite_path, label=self._label)
        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label=self._label,
            symlink_checker=_check_sqlite_no_symlinks,
        )
        if os.name != "nt" and os.path.lexists(self._sqlite_path):
            st = os.lstat(self._sqlite_path)
            if bool(st.st_mode & stat.S_IWOTH):
                raise PermissionError(f"{self._label} is world-writable; refusing to continue.")
            if (st.st_mode & 0o444) == 0:
                raise PermissionError(f"{self._label} is not readable: {self._sqlite_path}")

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
            raise PermissionError(f"{self._label} is read-only; refusing write connection.")
        with open_sqlite_connection(self._sqlite_path, secure_create=secure_create) as conn:
            yield conn

    def _harden_permissions(self) -> None:
        if not self._sqlite_path:
            return
        if self._sqlite_read_only:
            raise PermissionError(f"{self._label} is read-only; refusing chmod.")
        _check_sqlite_no_symlinks(self._sqlite_path, label=self._label)
        harden_sqlite_permissions(
            self.ctx.pfh,
            self._sqlite_path,
            label=self._label,
            file_mode=0o600,
            check_writable=True,
        )

    def _compute_digest(self) -> Optional[str]:
        if not self._sqlite_path:
            return None
        _check_sqlite_no_symlinks(self._sqlite_path, label=self._label)
        assert_sqlite_regular_non_symlink(self._sqlite_path, label=self._label)
        digest = hashlib.sha256()
        with self.ctx.pfh.open_for_read(self._sqlite_path, mode="rb", label=self._label, log=False) as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _write_signature(self) -> None:
        if not self._sqlite_enabled or not self._sqlite_path or not self._sqlite_sig_path:
            return
        if self._sqlite_read_only:
            raise PermissionError(f"{self._label} is read-only; refusing signature write.")
        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label=self._label,
            symlink_checker=_check_sqlite_no_symlinks,
        )
        digest = self._compute_digest()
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
        _check_sqlite_no_symlinks(self._sqlite_sig_path, label=f"{self._label} Signature")
        assert_sqlite_regular_non_symlink(self._sqlite_sig_path, label=f"{self._label} Signature")
        sig_path = Path(
            self.ctx.pfh.ensure_writable_file(
                self._sqlite_sig_path,
                label=f"{self._label} Signature",
                create_parents=True,
                overwrite=True,
            )
        )
        _check_sqlite_no_symlinks(sig_path, label=f"{self._label} Signature")
        assert_sqlite_regular_non_symlink(sig_path, label=f"{self._label} Signature")
        serialized = json.dumps(payload, indent=2, allow_nan=False)
        if os.name == "posix":
            tmp_path = sig_path.with_name(f".{sig_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
            _check_sqlite_no_symlinks(tmp_path, label=f"{self._label} Signature Temp")
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                open_flags |= os.O_NOFOLLOW
            fd = os.open(str(tmp_path), open_flags, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Refusing non-regular {self._label} Signature temp file: {tmp_path}")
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
            with self.ctx.pfh.open_for_write(
                sig_path,
                mode="w",
                encoding="utf-8",
                label=f"{self._label} Signature",
            ) as f:
                f.write(serialized)

    def _verify_signature(self) -> bool:
        if not self._sqlite_enabled or not self._sqlite_path:
            return False
        _check_sqlite_no_symlinks(self._sqlite_path, label=self._label)
        assert_sqlite_regular_non_symlink(self._sqlite_path, label=self._label)
        assert_no_sqlite_journal_sidecars(
            self._sqlite_path,
            label=self._label,
            symlink_checker=_check_sqlite_no_symlinks,
        )
        if os.name != "nt" and os.path.lexists(self._sqlite_path):
            st_db = os.lstat(self._sqlite_path)
            if bool(st_db.st_mode & stat.S_IWOTH):
                raise PermissionError(f"{self._label} is world-writable; refusing to continue.")
            if (st_db.st_mode & 0o444) == 0:
                raise PermissionError(f"{self._label} is not readable: {self._sqlite_path}")
        if self._sqlite_sig_path:
            _check_sqlite_no_symlinks(self._sqlite_sig_path, label=f"{self._label} Signature")
        if not inspect_sqlite_sig_safe(self._sqlite_sig_path, label=f"{self._label} Signature"):
            return False
        try:
            with self.ctx.pfh.open_for_read(
                self._sqlite_sig_path,
                mode="r",
                encoding="utf-8",
                label=f"{self._label} Signature",
                log=False,
            ) as f:
                payload = json.load(f)
            if not isinstance(payload, dict):
                return False
            mode = str(payload.get("mode", "")).strip()
            expected_sig = str(payload.get("signature", ""))
            expected_digest = str(payload.get("digest", ""))
            current_digest = self._compute_digest()
            if not current_digest or not hmac.compare_digest(expected_digest, current_digest):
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

    def _quarantine_and_reset(self) -> None:
        if self._sqlite_read_only:
            raise PermissionError(f"{self._label} is read-only; refusing quarantine or reset.")
        with self._process_lock(exclusive=True):
            if self._sqlite_path:
                assert_no_sqlite_journal_sidecars(
                    self._sqlite_path,
                    label=self._label,
                    symlink_checker=_check_sqlite_no_symlinks,
                )
            ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            suffix = f"{ts}.{os.getpid()}.{secrets.token_hex(6)}"
            for src_path, lbl in (
                (self._sqlite_path, self._label),
                (self._sqlite_sig_path, f"{self._label} Signature"),
            ):
                if not src_path or not os.path.lexists(src_path):
                    continue
                parent_dir = Path(src_path).parent
                _check_sqlite_no_symlinks(parent_dir, label=f"{lbl} Parent Directory")
                _check_sqlite_no_symlinks(src_path, label=lbl)
                assert_sqlite_regular_non_symlink(src_path, label=lbl)
                dst_path = f"{src_path}.tampered.{suffix}"
                _check_sqlite_no_symlinks(dst_path, label=f"{lbl} Quarantine Destination")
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
                    self._create_schema(conn)
            self._harden_permissions()
            self._write_signature()

    def _quarantine_if_invalid_unlocked(self) -> None:
        """Called outside shared lock when a read detects invalid signature on a writable cache."""
        with self._process_lock(exclusive=True):
            if not self._verify_signature():
                self._quarantine_and_reset()

    def _verify_existing_readonly(self, db_path: Path, sig_path: str) -> None:
        """Verify an existing signed SQLite cache on a read-only mount without any writes or chmod."""
        self._sqlite_read_only = True
        with self._process_lock(exclusive=False):
            _check_sqlite_no_symlinks(db_path, label=self._label)
            _check_sqlite_no_symlinks(sig_path, label=f"{self._label} Signature")
            assert_sqlite_regular_non_symlink(db_path, label=self._label)
            assert_sqlite_regular_non_symlink(sig_path, label=f"{self._label} Signature")
            assert_no_sqlite_journal_sidecars(
                db_path,
                label=self._label,
                symlink_checker=_check_sqlite_no_symlinks,
            )
            if not self._verify_signature():
                self._sqlite_enabled = False
                self._sqlite_path = None
                self._sqlite_sig_path = None
                self._sqlite_lock_path = None
                raise PermissionError(
                    f"{self._label} signature verification failed on read-only cache; refusing unverified data."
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
                raise PermissionError(f"{self._label} integrity check failed on read-only cache: {exc}") from exc

    def _init_db(self, db_filename: str) -> None:
        try:
            paths = getattr(self.ctx, "paths", None)
            cache_dir = getattr(paths, "cache_dir", None) if paths else None
            if not cache_dir or not isinstance(cache_dir, (str, os.PathLike)):
                return
            db_path = Path(cache_dir) / db_filename
            sig_path = f"{db_path}.sig.json"
            lock_path = f"{db_path}.lock"
            _check_sqlite_no_symlinks(db_path, label=self._label)
            _check_sqlite_no_symlinks(sig_path, label=f"{self._label} Signature")
            _check_sqlite_no_symlinks(lock_path, label=f"{self._label} Lockfile")
            assert_sqlite_regular_non_symlink(db_path, label=self._label)
            assert_sqlite_regular_non_symlink(sig_path, label=f"{self._label} Signature")
            assert_sqlite_regular_non_symlink(lock_path, label=f"{self._label} Lockfile")
            db_existed = os.path.lexists(str(db_path))

            if db_existed:
                if os.name != "nt":
                    st_db = os.lstat(str(db_path))
                    if stat.S_ISLNK(st_db.st_mode):
                        raise PermissionError(f"Refusing symlink {self._label}: {db_path}")
                    if not stat.S_ISREG(st_db.st_mode):
                        raise PermissionError(f"Refusing non-regular {self._label}: {db_path}")
                    if bool(st_db.st_mode & stat.S_IWOTH):
                        raise PermissionError(f"{self._label} is world-writable; refusing to continue.")
                    if (st_db.st_mode & 0o444) == 0:
                        raise PermissionError(f"{self._label} is not readable: {db_path}")
                self.ctx.pfh.ensure_readable_file(db_path, label=self._label)
                is_ro = (
                    self._force_read_only
                    or (not os.access(db_path, os.W_OK))
                    or (not os.access(db_path.parent, os.W_OK))
                )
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
                    self._verify_existing_readonly(db_path, sig_path)
                    return

                try:
                    with self._process_lock(exclusive=True):
                        assert_no_sqlite_journal_sidecars(
                            db_path,
                            label=self._label,
                            symlink_checker=_check_sqlite_no_symlinks,
                        )
                        self._harden_permissions()
                        if not self._verify_signature():
                            if getattr(self.ctx, "logger", None) is not None:
                                self.ctx.logger.warning(f"{self._label} signature failed; quarantining and rebuilding.")
                            self._quarantine_and_reset()
                        else:
                            try:
                                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                                    with conn:
                                        self._create_schema(conn)
                                        ic_row = conn.execute("PRAGMA integrity_check").fetchone()
                                        if not ic_row or str(ic_row[0]).lower() != "ok":
                                            raise sqlite3.DatabaseError("PRAGMA integrity_check failed")
                            except sqlite3.DatabaseError as db_exc:
                                if _is_ro_mount_error(db_exc):
                                    raise
                                self._sqlite_enabled = False
                                self._sqlite_path = None
                                self._sqlite_sig_path = None
                                self._sqlite_lock_path = None
                                raise PermissionError(
                                    f"{self._label} integrity check failed despite matching signature: {db_exc}"
                                ) from db_exc
                            self._harden_permissions()
                            self._write_signature()
                except (PermissionError, OSError, sqlite3.OperationalError) as rw_exc:
                    if _is_ro_mount_error(rw_exc):
                        self._verify_existing_readonly(db_path, sig_path)
                        return
                    raise
                return

            if self._force_read_only:
                assert_no_sqlite_journal_sidecars(
                    db_path,
                    label=self._label,
                    symlink_checker=_check_sqlite_no_symlinks,
                )
                self._sqlite_read_only = True
                return

            db_path = Path(
                self.ctx.pfh.ensure_writable_file(
                    db_path,
                    label=self._label,
                    create_parents=True,
                    overwrite=False,
                )
            )
            _check_sqlite_no_symlinks(db_path, label=self._label)
            self._sqlite_enabled = True
            self._sqlite_read_only = False
            self._sqlite_path = str(db_path)
            self._sqlite_sig_path = sig_path
            self._sqlite_lock_path = lock_path

            with self._process_lock(exclusive=True):
                assert_no_sqlite_journal_sidecars(
                    db_path,
                    label=self._label,
                    symlink_checker=_check_sqlite_no_symlinks,
                )
                with self._open_sqlite_safe(read_only=False, secure_create=True) as conn:
                    with conn:
                        self._create_schema(conn)
                        conn.execute("PRAGMA integrity_check")
                self._harden_permissions()
                self._write_signature()
        except PermissionError:
            raise
        except (OSError, sqlite3.DatabaseError, ValueError, TypeError, AttributeError) as exc:
            self._sqlite_enabled = False
            self._sqlite_read_only = False
            self._sqlite_path = None
            self._sqlite_sig_path = None
            self._sqlite_lock_path = None
            if getattr(self.ctx, "logger", None) is not None:
                self.ctx.logger.debug(f"{self._label} disabled: {exc}")


class EPSSLookup(dict):
    """
    Backward-compatible dict[str, float] mapping CVE -> epss_score,
    carrying EPSS v5 percentile and model/date metadata.
    """

    def __init__(
        self,
        scores: Optional[Dict[str, float]] = None,
        *,
        percentiles: Optional[Dict[str, Optional[float]]] = None,
        records: Optional[Dict[str, Dict[str, Any]]] = None,
        model_version: Optional[str] = None,
        score_date: Optional[str] = None,
        source_sha256: Optional[str] = None,
    ) -> None:
        super().__init__(scores or {})
        self.percentiles: Dict[str, Optional[float]] = dict(percentiles or {})
        self.records: Dict[str, Dict[str, Any]] = dict(records or {})
        self.model_version = model_version
        self.score_date = score_date
        self.source_sha256 = source_sha256

    def get_percentile(self, cve_id: str) -> Optional[float]:
        return self.percentiles.get(str(cve_id).strip().upper())

    def get_record(self, cve_id: str) -> Optional[Dict[str, Any]]:
        return self.records.get(str(cve_id).strip().upper())

    @property
    def metadata(self) -> Dict[str, Optional[str]]:
        return {
            "model_version": self.model_version,
            "score_date": self.score_date,
            "source_sha256": self.source_sha256,
        }


class EPSSFeedCache(_SignedSQLiteFeedCache):
    """Signed SQLite-backed cache for EPSS v5 probabilities, percentiles, and model metadata."""

    def __init__(self, ctx: Optional[RunContext], *, read_only: bool = False) -> None:
        super().__init__(
            ctx,
            db_filename="epss_cache.sqlite3",
            label="EPSS SQLite Index",
            force_read_only=read_only,
        )

    @staticmethod
    def _normalize_score_date(score_date: Optional[str]) -> str:
        raw = str(score_date or "").strip()
        if len(raw) >= 10 and raw[4] == "-" and raw[7] == "-":
            return raw[:10]
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def _create_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS epss_records (
                cve_id TEXT PRIMARY KEY,
                epss_score REAL,
                epss_percentile REAL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS epss_meta (
                key TEXT PRIMARY KEY,
                value TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS epss_history (
                cve_id TEXT NOT NULL,
                score_date TEXT NOT NULL,
                epss_score REAL NOT NULL,
                epss_percentile REAL,
                PRIMARY KEY (cve_id, score_date)
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_epss_history_date ON epss_history(score_date)")

    def get_meta(self) -> Dict[str, str]:
        if not self._sqlite_enabled or not self._sqlite_path:
            return {}
        need_quarantine = False
        result: Dict[str, str] = {}
        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        rows = conn.execute("SELECT key, value FROM epss_meta").fetchall()
                    result = {str(k): str(v) for k, v in rows if k is not None and v is not None}
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError):
                    return {}
        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return {}
        return result

    def is_warm_for_sha(self, expected_sha256: str) -> bool:
        if not self._sqlite_enabled or not self._sqlite_path or not expected_sha256:
            return False
        need_quarantine = False
        is_warm = False
        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        meta_rows = conn.execute("SELECT key, value FROM epss_meta").fetchall()
                        meta = {str(k): str(v) for k, v in meta_rows if k is not None and v is not None}
                        if meta.get("source_sha256") == expected_sha256:
                            cnt = conn.execute("SELECT COUNT(*) FROM epss_records").fetchone()[0]
                            is_warm = cnt > 0
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError):
                    return False
        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return False
        return is_warm

    def _record_history_tx(
        self,
        conn: sqlite3.Connection,
        rows: List[Tuple[str, float, Optional[float]]],
        *,
        score_date: Optional[str],
        max_days: int = 90,
    ) -> None:
        if not rows:
            return
        day_key = self._normalize_score_date(score_date)
        hist_rows = [(cve_id, day_key, float(score), pct) for cve_id, score, pct in rows]
        conn.executemany(
            "INSERT OR REPLACE INTO epss_history (cve_id, score_date, epss_score, epss_percentile) VALUES (?, ?, ?, ?)",
            hist_rows,
        )
        keep_days = max(1, int(max_days))
        conn.execute(
            """
            DELETE FROM epss_history
            WHERE score_date NOT IN (
                SELECT DISTINCT score_date FROM epss_history ORDER BY score_date DESC LIMIT ?
            )
            """,
            (keep_days,),
        )

    def record_snapshot(
        self,
        rows: List[Tuple[str, float, Optional[float]]],
        *,
        score_date: Optional[str],
        max_days: int = 90,
    ) -> None:
        """Append or update an EPSS history snapshot for `score_date` and re-sign SQLite cache."""
        if not self._sqlite_enabled or not self._sqlite_path:
            return
        if self._sqlite_read_only:
            raise PermissionError(f"{self._label} is read-only; refusing snapshot write.")
        with self._process_lock(exclusive=True):
            if not self._verify_signature():
                self._quarantine_and_reset()
            try:
                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                    with conn:
                        self._create_schema(conn)
                        self._record_history_tx(conn, rows, score_date=score_date, max_days=max_days)
                self._harden_permissions()
                self._write_signature()
            except PermissionError:
                raise
            except (OSError, sqlite3.DatabaseError) as exc:
                if getattr(self.ctx, "logger", None) is not None:
                    self.ctx.logger.warning(f"EPSS history snapshot write failed: {exc}")

    def query_history(
        self,
        target_cves: Optional[Set[str]] = None,
    ) -> Dict[str, List[Tuple[str, float, Optional[float]]]]:
        """Return chronological (score_date, epss_score, epss_percentile) history per CVE."""
        if not self._sqlite_enabled or not self._sqlite_path:
            return {}
        need_quarantine = False
        history: Dict[str, List[Tuple[str, float, Optional[float]]]] = {}
        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        if target_cves is None:
                            fetched = conn.execute(
                                "SELECT cve_id, score_date, epss_score, epss_percentile FROM epss_history ORDER BY cve_id ASC, score_date ASC"
                            ).fetchall()
                        else:
                            valid_targets = sorted(_filter_valid_cves(target_cves) or set())
                            fetched = []
                            for i in range(0, len(valid_targets), _SQLITE_CHUNK_SIZE):
                                chunk = valid_targets[i:i + _SQLITE_CHUNK_SIZE]
                                placeholders = ",".join("?" for _ in chunk)
                                fetched.extend(
                                    conn.execute(
                                        f"SELECT cve_id, score_date, epss_score, epss_percentile FROM epss_history WHERE cve_id IN ({placeholders}) ORDER BY score_date ASC",
                                        tuple(chunk),
                                    ).fetchall()
                                )
                    for cve_id, score_date, epss_score, epss_percentile in fetched:
                        score_val = _parse_bounded_prob(epss_score, allow_percent=False)
                        if score_val is None or not score_date:
                            continue
                        pct_val = _parse_bounded_prob(epss_percentile, allow_percent=True)
                        history.setdefault(str(cve_id).upper(), []).append((str(score_date), score_val, pct_val))
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError) as exc:
                    if getattr(self.ctx, "logger", None) is not None:
                        self.ctx.logger.warning(f"EPSS history query failed: {exc}")
        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return {}
        return history

    def rebuild_from_rows(
        self,
        rows: List[Tuple[str, float, Optional[float]]],
        *,
        model_version: Optional[str],
        score_date: Optional[str],
        source_sha256: Optional[str],
    ) -> None:
        if not self._sqlite_enabled or not self._sqlite_path:
            return
        if self._sqlite_read_only:
            raise PermissionError(f"{self._label} is read-only; refusing rebuild.")
        with self._process_lock(exclusive=True):
            if not self._verify_signature():
                self._quarantine_and_reset()
            now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            meta_rows = [
                ("model_version", model_version or ""),
                ("score_date", score_date or ""),
                ("source_sha256", source_sha256 or ""),
                ("updated_at", now_utc),
            ]
            try:
                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                    with conn:
                        conn.execute("DELETE FROM epss_records")
                        conn.execute("DELETE FROM epss_meta")
                        if rows:
                            conn.executemany(
                                "INSERT OR REPLACE INTO epss_records (cve_id, epss_score, epss_percentile) VALUES (?, ?, ?)",
                                rows,
                            )
                            self._record_history_tx(conn, rows, score_date=score_date)
                        conn.executemany(
                            "INSERT OR REPLACE INTO epss_meta (key, value) VALUES (?, ?)",
                            meta_rows,
                        )
                self._harden_permissions()
                self._write_signature()
            except PermissionError:
                raise
            except (OSError, sqlite3.DatabaseError) as exc:
                if getattr(self.ctx, "logger", None) is not None:
                    self.ctx.logger.warning(f"EPSS SQLite index write failed: {exc}")

    def query_cves(self, target_cves: Optional[Set[str]] = None) -> EPSSLookup:
        if not self._sqlite_enabled or not self._sqlite_path:
            return EPSSLookup()
        need_quarantine = False
        model_version: Optional[str] = None
        score_date: Optional[str] = None
        source_sha256: Optional[str] = None
        scores: Dict[str, float] = {}
        percentiles: Dict[str, Optional[float]] = {}
        records: Dict[str, Dict[str, Any]] = {}

        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        meta_rows = conn.execute("SELECT key, value FROM epss_meta").fetchall()
                        meta = {str(k): str(v) for k, v in meta_rows if k is not None and v is not None}
                        model_version = meta.get("model_version") or None
                        score_date = meta.get("score_date") or None
                        source_sha256 = meta.get("source_sha256") or None
                        if target_cves is None:
                            fetched = conn.execute(
                                "SELECT cve_id, epss_score, epss_percentile FROM epss_records"
                            ).fetchall()
                        else:
                            valid_targets = sorted(_filter_valid_cves(target_cves) or set())
                            fetched = []
                            for i in range(0, len(valid_targets), _SQLITE_CHUNK_SIZE):
                                chunk = valid_targets[i:i + _SQLITE_CHUNK_SIZE]
                                placeholders = ",".join("?" for _ in chunk)
                                sql = (
                                    "SELECT cve_id, epss_score, epss_percentile "
                                    f"FROM epss_records WHERE cve_id IN ({placeholders})"
                                )
                                fetched.extend(conn.execute(sql, tuple(chunk)).fetchall())

                    for cve_id, epss_score, epss_percentile in fetched:
                        score_val = _parse_bounded_prob(epss_score, allow_percent=False)
                        if score_val is None:
                            continue
                        pct_val = _parse_bounded_prob(epss_percentile, allow_percent=True)
                        scores[cve_id] = score_val
                        percentiles[cve_id] = pct_val
                        records[cve_id] = {
                            "cve_id": cve_id,
                            "epss_score": score_val,
                            "epss_percentile": pct_val,
                            "model_version": model_version,
                            "score_date": score_date,
                        }
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError) as exc:
                    if getattr(self.ctx, "logger", None) is not None:
                        self.ctx.logger.warning(f"EPSS SQLite query failed: {exc}")

        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return EPSSLookup()

        return EPSSLookup(
            scores,
            percentiles=percentiles,
            records=records,
            model_version=model_version,
            score_date=score_date,
            source_sha256=source_sha256,
        )


def _parse_epss_comment_metadata(line: str) -> Dict[str, str]:
    """Parse FIRST EPSS comment header line like '#model_version:v2025.03.14,score_date:2026-01-01T00:00:00+0000'."""
    meta: Dict[str, str] = {}
    cleaned = line.lstrip("\ufeff").strip()
    if not cleaned.startswith("#"):
        return meta
    body = cleaned[1:].strip()
    for part in re.split(r"[,;]", body):
        token = part.strip()
        if ":" not in token:
            continue
        k, v = token.split(":", 1)
        key_norm = k.strip().lower()
        val_norm = v.strip()
        if key_norm and val_norm:
            meta[key_norm] = val_norm
    return meta


def _parse_bounded_prob(raw: Any, *, allow_percent: bool = False) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        val = float(text)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val) or val < 0.0:
        return None
    if val > 1.0:
        if allow_percent and val <= 100.0:
            return val / 100.0
        return None
    return val


def _parse_epss_csv_stream(
    text_stream: Any,
    *,
    target_cves: Optional[Set[str]] = None,
) -> Tuple[EPSSLookup, List[Tuple[str, float, Optional[float]]]]:
    """
    Parse EPSS CSV stream extracting model_version, score_date, epss, and percentile.
    Returns (filtered EPSSLookup, full row list for SQLite indexing).
    """
    model_version: Optional[str] = None
    score_date: Optional[str] = None
    header_line: Optional[str] = None

    for raw_line in text_stream:
        line = raw_line.lstrip("\ufeff")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            meta = _parse_epss_comment_metadata(stripped)
            model_version = meta.get("model_version") or model_version
            score_date = meta.get("score_date") or score_date
            continue
        header_line = line
        break

    if header_line is None:
        return EPSSLookup(model_version=model_version, score_date=score_date), []

    import itertools
    normalized_header = [col.strip().lower() for col in next(csv.reader([header_line]))]
    reader = csv.DictReader(itertools.chain([",".join(normalized_header)], text_stream))

    valid_targets = _filter_valid_cves(target_cves)
    all_rows: List[Tuple[str, float, Optional[float]]] = []
    scores: Dict[str, float] = {}
    percentiles: Dict[str, Optional[float]] = {}
    records: Dict[str, Dict[str, Any]] = {}

    for row in reader:
        cve = (row.get("cve") or "").strip().upper()
        if not cve:
            continue
        epss_val = _parse_bounded_prob(row.get("epss") or row.get("epss_score") or row.get("score"))
        if epss_val is None:
            continue
        pct_val = _parse_bounded_prob(row.get("percentile") or row.get("epss_percentile"), allow_percent=True)
        all_rows.append((cve, epss_val, pct_val))

        if valid_targets is not None and cve not in valid_targets:
            continue
        scores[cve] = epss_val
        percentiles[cve] = pct_val
        records[cve] = {
            "cve_id": cve,
            "epss_score": epss_val,
            "epss_percentile": pct_val,
            "model_version": model_version,
            "score_date": score_date,
        }

    return (
        EPSSLookup(
            scores,
            percentiles=percentiles,
            records=records,
            model_version=model_version,
            score_date=score_date,
        ),
        all_rows,
    )


def load_epss(
    ctx: RunContext,
    *,
    path_url: str,
    force_refresh: bool,
    allow_regen: bool,
    timeout: int = 7,
    user_agent: Optional[str] = UA,
    target_cves: Optional[Set[str]] = None,
) -> EPSSLookup:
    """
    Load EPSS v5 data (probability + percentile + model_version + score_date)
    from a CSV file or HTTPS URL, backed by a signed 0o600 SQLite cache.
    """
    key = "epss"
    fc = ctx.services.feed_cache
    cache_path, _, _ = fc.resolve(key)
    path_url_str = str(path_url)
    epss_db = EPSSFeedCache(ctx)

    def _parse_and_index(feed_path: Path, source_sha: Optional[str] = None) -> EPSSLookup:
        if source_sha is None:
            try:
                source_sha = fc.compute_checksum(key)
            except Exception:
                source_sha = None
        if (not force_refresh) and source_sha and epss_db.is_warm_for_sha(source_sha):
            return epss_db.query_cves(target_cves)
        with ctx.pfh.open_for_read(feed_path, "r", label="EPSS Cache (.csv)") as f:
            lookup, all_rows = _parse_epss_csv_stream(f, target_cves=target_cves)
        if source_sha is None:
            try:
                source_sha = hashlib.sha256(feed_path.read_bytes()).hexdigest()
            except OSError:
                source_sha = None
        lookup.source_sha256 = source_sha
        epss_db.rebuild_from_rows(
            all_rows,
            model_version=lookup.model_version,
            score_date=lookup.score_date,
            source_sha256=source_sha,
        )
        return lookup

    # ----------------------------
    # Online Mode
    # ----------------------------
    if _is_https_url(path_url_str):
        if (not force_refresh) and cache_path.exists() and fc.is_fresh(key):
            ctx.logger.print_info("Using cached EPSS (TTL valid).", label="EPSS Loader")
            fc.ensure_feed_checksum(key, allow_regen=allow_regen)
            fc.print_cache_metadata(key)
            return _parse_and_index(cache_path)

        ctx.logger.print_info(f"Fetching EPSS from {path_url} (streamed).", label="EPSS Loader")
        headers = {"User-Agent": user_agent}

        try:
            fc.write_atomic_stream_gunzip(
                key,
                source_url=path_url_str,
                mode="Online",
                validated=False,
                checksum_src="Local",
                timeout=timeout,
                headers=headers,
                extra_meta={
                    "content_encoding": "gzip",
                    "stored_as": "csv",
                    "source_type": "url",
                },
                max_response_bytes=MAX_REMOTE_FEED_BYTES,
                enforce_https_redirect=True,
            )

            fc.ensure_feed_checksum(key, allow_regen=True)
            fc.print_cache_metadata(key)
            # Force SQLite rebuild after online refresh
            with ctx.pfh.open_for_read(cache_path, "r", label="EPSS Cache (.csv)") as f:
                lookup, all_rows = _parse_epss_csv_stream(f, target_cves=target_cves)
            source_sha = fc.compute_checksum(key)
            lookup.source_sha256 = source_sha
            epss_db.rebuild_from_rows(
                all_rows,
                model_version=lookup.model_version,
                score_date=lookup.score_date,
                source_sha256=source_sha,
            )
            return lookup
        except RuntimeError:
            raise
        except Exception as e:
            ctx.logger.exception("EPSS update failed %s", e)

            if cache_path.exists():
                ctx.logger.print_warning("Falling back to existing cached EPSS.", label="EPSS Loader")
                fc.ensure_feed_checksum(key, allow_regen=allow_regen)
                return _parse_and_index(cache_path)
            return EPSSLookup()

    # ----------------------------
    # Local/Offline Mode
    # ----------------------------
    src_path = Path(path_url_str)
    if src_path.exists():
        ctx.logger.print_info(f"Importing local EPSS source {ctx.pfh.format_for_log(src_path)}", label="EPSS Loader")

        is_gz = src_path.suffix.lower().endswith(".gz")
        raw_limit = MAX_REMOTE_FEED_BYTES if is_gz else MAX_DECOMPRESSED_FEED_BYTES
        raw_chunks: List[bytes] = []
        raw_total = 0
        with ctx.pfh.open_for_read(src_path, mode="rb", label="Local EPSS Source") as r:
            try:
                st_size = os.fstat(r.fileno()).st_size
            except (AttributeError, OSError, ValueError):
                st_size = None
            if st_size is not None and st_size > raw_limit:
                raise RuntimeError(
                    f"Local EPSS source exceeds configured size limit. "
                    f"Size={st_size} bytes, limit={raw_limit} bytes."
                )
            while True:
                to_read = min(1024 * 1024, (raw_limit - raw_total) + 1)
                chunk = r.read(to_read)
                if not chunk:
                    break
                raw_total += len(chunk)
                if raw_total > raw_limit:
                    raise RuntimeError(
                        f"Local EPSS source exceeds configured size limit. "
                        f"Read={raw_total} bytes, limit={raw_limit} bytes."
                    )
                raw_chunks.append(chunk)
        raw = b"".join(raw_chunks)

        if is_gz:
            try:
                chunks = []
                total_decomp = 0
                with gzip.GzipFile(fileobj=BytesIO(raw), mode="rb") as gz:
                    while True:
                        read_sz = min(1024 * 1024, (MAX_DECOMPRESSED_FEED_BYTES - total_decomp) + 1)
                        c = gz.read(read_sz)
                        if not c:
                            break
                        total_decomp += len(c)
                        if total_decomp > MAX_DECOMPRESSED_FEED_BYTES:
                            raise RuntimeError("Local EPSS .gz exceeds 2 GiB safety limit.")
                        chunks.append(c)
                raw_csv = b"".join(chunks)
                content_encoding = "gzip"
            except RuntimeError:
                raise
            except Exception as e:
                raise RuntimeError(f"Failed to decompress local EPSS .gz file: {e}") from e
        else:
            raw_csv = raw
            content_encoding = "none"

        local_digest = hashlib.sha256(raw_csv).hexdigest()
        is_managed_cache = False
        try:
            if cache_path.exists() and os.path.samefile(src_path, cache_path):
                is_managed_cache = True
        except OSError:
            is_managed_cache = False

        if is_managed_cache:
            fc.ensure_feed_checksum("epss", allow_regen=allow_regen)
            if (not force_refresh) and epss_db.is_warm_for_sha(local_digest):
                ctx.logger.print_info("Local EPSS matches cache & SQLite index; warm-hit.", label="EPSS Loader")
                return epss_db.query_cves(target_cves)
            return _parse_and_index(cache_path, source_sha=local_digest)

        try:
            if (not force_refresh) and cache_path.exists():
                cache_digest = fc.compute_checksum(key)
                if cache_digest == local_digest and fc.load_meta(key):
                    fc.ensure_feed_checksum(key, allow_regen=allow_regen)
                    if epss_db.is_warm_for_sha(local_digest):
                        ctx.logger.print_info("Local EPSS matches cache & SQLite index; warm-hit.", label="EPSS Loader")
                        return epss_db.query_cves(target_cves)
                    ctx.logger.print_info("Local EPSS matches cache; skipping import.", label="EPSS Loader")
                    return _parse_and_index(cache_path, source_sha=local_digest)
        except RuntimeError:
            raise
        except Exception:
            pass

        fc.write_atomic(
            key,
            raw_csv,
            source_url=f"file://{src_path.as_posix()}",
            mode="Offline-Import",
            validated=False,
            checksum_src="Local",
            extra_meta={
                "content_encoding": content_encoding,
                "stored_as": "csv",
                "source_type": "local",
            },
        )
        fc.ensure_feed_checksum(key, allow_regen=True)
        fc.print_cache_metadata(key)
        with ctx.pfh.open_for_read(cache_path, "r", label="EPSS Cache (.csv)") as f:
            lookup, all_rows = _parse_epss_csv_stream(f, target_cves=target_cves)
        lookup.source_sha256 = local_digest
        epss_db.rebuild_from_rows(
            all_rows,
            model_version=lookup.model_version,
            score_date=lookup.score_date,
            source_sha256=local_digest,
        )
        return lookup

    raise FileNotFoundError(f"EPSS Source not found or invalid: {ctx.pfh.format_for_log(path_url)}")


class KEVLookup(dict):
    """
    Backward-compatible dict[str, bool] mapping CVE -> True,
    carrying full CISA KEV metadata per CVE.
    """

    def __init__(
        self,
        flags: Optional[Dict[str, bool]] = None,
        *,
        records: Optional[Dict[str, Dict[str, Any]]] = None,
        catalog_version: Optional[str] = None,
        date_released: Optional[str] = None,
        source_sha256: Optional[str] = None,
    ) -> None:
        super().__init__(flags or {})
        self.records: Dict[str, Dict[str, Any]] = dict(records or {})
        self.catalog_version = catalog_version
        self.date_released = date_released
        self.source_sha256 = source_sha256

    def get_record(self, cve_id: str) -> Optional[Dict[str, Any]]:
        return self.records.get(str(cve_id).strip().upper())


class KEVFeedCache(_SignedSQLiteFeedCache):
    """Signed SQLite-backed cache for CISA KEV catalog metadata."""

    def __init__(self, ctx: Optional[RunContext]) -> None:
        super().__init__(ctx, db_filename="kev_cache.sqlite3", label="KEV SQLite Index")

    def _create_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kev_records (
                cve_id TEXT PRIMARY KEY,
                date_added TEXT,
                due_date TEXT,
                known_ransomware INTEGER NOT NULL DEFAULT 0,
                required_action TEXT,
                vulnerability_name TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS kev_meta (
                key TEXT PRIMARY KEY,
                value TEXT
            )
            """
        )

    def get_meta(self) -> Dict[str, str]:
        if not self._sqlite_enabled or not self._sqlite_path:
            return {}
        need_quarantine = False
        result: Dict[str, str] = {}
        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        rows = conn.execute("SELECT key, value FROM kev_meta").fetchall()
                    result = {str(k): str(v) for k, v in rows if k is not None and v is not None}
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError):
                    return {}
        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return {}
        return result

    def is_warm_for_sha(self, expected_sha256: str) -> bool:
        if not self._sqlite_enabled or not self._sqlite_path or not expected_sha256:
            return False
        need_quarantine = False
        is_warm = False
        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        meta_rows = conn.execute("SELECT key, value FROM kev_meta").fetchall()
                        meta = {str(k): str(v) for k, v in meta_rows if k is not None and v is not None}
                        if meta.get("source_sha256") == expected_sha256:
                            cnt = conn.execute("SELECT COUNT(*) FROM kev_records").fetchone()[0]
                            is_warm = cnt > 0
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError):
                    return False
        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return False
        return is_warm

    def rebuild_from_records(
        self,
        records_list: List[Dict[str, Any]],
        *,
        catalog_version: Optional[str],
        date_released: Optional[str],
        source_sha256: Optional[str],
    ) -> None:
        if not self._sqlite_enabled or not self._sqlite_path:
            return
        if self._sqlite_read_only:
            raise PermissionError(f"{self._label} is read-only; refusing rebuild.")
        with self._process_lock(exclusive=True):
            if not self._verify_signature():
                self._quarantine_and_reset()
            now_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            payload = [
                (
                    rec["cve_id"],
                    rec.get("date_added"),
                    rec.get("due_date"),
                    1 if normalize_ransomware_flag(rec.get("known_ransomware")) else 0,
                    rec.get("required_action"),
                    rec.get("vulnerability_name"),
                )
                for rec in records_list
                if rec.get("cve_id")
            ]
            meta_rows = [
                ("catalog_version", catalog_version or ""),
                ("date_released", date_released or ""),
                ("source_sha256", source_sha256 or ""),
                ("updated_at", now_utc),
            ]
            try:
                with self._open_sqlite_safe(read_only=False, secure_create=False) as conn:
                    with conn:
                        conn.execute("DELETE FROM kev_records")
                        conn.execute("DELETE FROM kev_meta")
                        if payload:
                            conn.executemany(
                                """
                                INSERT OR REPLACE INTO kev_records (
                                    cve_id, date_added, due_date, known_ransomware, required_action, vulnerability_name
                                ) VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                payload,
                            )
                        conn.executemany(
                            "INSERT OR REPLACE INTO kev_meta (key, value) VALUES (?, ?)",
                            meta_rows,
                        )
                self._harden_permissions()
                self._write_signature()
            except PermissionError:
                raise
            except (OSError, sqlite3.DatabaseError) as exc:
                if getattr(self.ctx, "logger", None) is not None:
                    self.ctx.logger.warning(f"KEV SQLite index write failed: {exc}")

    def query_cves(self, target_cves: Optional[Set[str]] = None) -> KEVLookup:
        if not self._sqlite_enabled or not self._sqlite_path:
            return KEVLookup()
        need_quarantine = False
        catalog_version: Optional[str] = None
        date_released: Optional[str] = None
        source_sha256: Optional[str] = None
        flags: Dict[str, bool] = {}
        records: Dict[str, Dict[str, Any]] = {}

        with self._process_lock(exclusive=False):
            if not self._verify_signature():
                if self._sqlite_read_only:
                    raise PermissionError(
                        f"{self._label} signature verification failed on read-only cache; refusing unverified data."
                    )
                need_quarantine = True
            else:
                try:
                    with self._open_sqlite_safe(read_only=True) as conn:
                        meta_rows = conn.execute("SELECT key, value FROM kev_meta").fetchall()
                        meta = {str(k): str(v) for k, v in meta_rows if k is not None and v is not None}
                        catalog_version = meta.get("catalog_version") or None
                        date_released = meta.get("date_released") or None
                        source_sha256 = meta.get("source_sha256") or None
                        if target_cves is None:
                            fetched = conn.execute(
                                "SELECT cve_id, date_added, due_date, known_ransomware, required_action, vulnerability_name FROM kev_records"
                            ).fetchall()
                        else:
                            valid_targets = sorted(_filter_valid_cves(target_cves) or set())
                            fetched = []
                            for i in range(0, len(valid_targets), _SQLITE_CHUNK_SIZE):
                                chunk = valid_targets[i:i + _SQLITE_CHUNK_SIZE]
                                placeholders = ",".join("?" for _ in chunk)
                                sql = (
                                    "SELECT cve_id, date_added, due_date, known_ransomware, required_action, vulnerability_name "
                                    f"FROM kev_records WHERE cve_id IN ({placeholders})"
                                )
                                fetched.extend(conn.execute(sql, tuple(chunk)).fetchall())

                    for cve_id, date_added, due_date, known_ransomware, required_action, vuln_name in fetched:
                        flags[cve_id] = True
                        records[cve_id] = {
                            "cve_id": cve_id,
                            "date_added": date_added,
                            "due_date": due_date,
                            "known_ransomware": normalize_ransomware_flag(known_ransomware),
                            "required_action": required_action,
                            "vulnerability_name": vuln_name,
                        }
                except PermissionError:
                    raise
                except (OSError, sqlite3.DatabaseError) as exc:
                    if getattr(self.ctx, "logger", None) is not None:
                        self.ctx.logger.warning(f"KEV SQLite query failed: {exc}")

        if need_quarantine:
            self._quarantine_if_invalid_unlocked()
            return KEVLookup()

        return KEVLookup(
            flags,
            records=records,
            catalog_version=catalog_version,
            date_released=date_released,
            source_sha256=source_sha256,
        )


def _parse_kev_payload(
    data: Dict[str, Any],
    *,
    target_cves: Optional[Set[str]] = None,
) -> Tuple[KEVLookup, List[Dict[str, Any]]]:
    catalog_version = str(data.get("catalogVersion") or "").strip() or None
    date_released = str(data.get("dateReleased") or "").strip() or None
    valid_targets = _filter_valid_cves(target_cves)

    flags: Dict[str, bool] = {}
    records: Dict[str, Dict[str, Any]] = {}
    all_records: List[Dict[str, Any]] = []

    for entry in data.get("vulnerabilities", []) or []:
        if not isinstance(entry, dict):
            continue
        raw_cve = entry.get("cveID") or entry.get("CVE") or entry.get("cve_id")
        if not raw_cve:
            continue
        cve_id = str(raw_cve).strip().upper()
        rec = {
            "cve_id": cve_id,
            "date_added": entry.get("dateAdded") or entry.get("date_added"),
            "due_date": entry.get("dueDate") or entry.get("due_date"),
            "known_ransomware": _normalize_ransomware_flag(
                entry.get("knownRansomwareCampaignUse")
                if "knownRansomwareCampaignUse" in entry
                else entry.get("known_ransomware")
            ),
            "required_action": entry.get("requiredAction") or entry.get("required_action"),
            "vulnerability_name": entry.get("vulnerabilityName") or entry.get("vulnerability_name"),
        }
        all_records.append(rec)
        if valid_targets is not None and cve_id not in valid_targets:
            continue
        flags[cve_id] = True
        records[cve_id] = rec

    return (
        KEVLookup(
            flags,
            records=records,
            catalog_version=catalog_version,
            date_released=date_released,
        ),
        all_records,
    )


def load_kev(
    ctx: RunContext,
    path_url: str,
    *,
    force_refresh: bool,
    allow_regen: bool,
    timeout: int = 7,
    user_agent: Optional[str] = UA,
    target_cves: Optional[Set[str]] = None,
) -> KEVLookup:
    """
    Load CISA KEV data (flag + full metadata) from JSON/HTTPS into a
    backward-compatible KEVLookup backed by a signed 0o600 SQLite cache.
    """
    key = "kev"
    fc = ctx.services.feed_cache
    path_url_str = str(path_url)
    kev_db = KEVFeedCache(ctx)

    def _read_json(feed_path: Path) -> Dict[str, Any]:
        if str(feed_path).endswith(".gz"):
            import io as _io
            with ctx.pfh.open_for_read(feed_path, mode="rb", label="KEV Feed (.gz)") as rb:
                with gzip.open(rb, mode="rb") as gz:
                    bounded = BoundedDecompressStream(
                        gz,
                        max_bytes=MAX_DECOMPRESSED_FEED_BYTES,
                        label="KEV Feed (.gz)",
                    )
                    with _io.TextIOWrapper(bounded, encoding="utf-8") as f:
                        return json.load(f)
        with ctx.pfh.open_for_read(feed_path, mode="rb", label="KEV Feed (.json)") as rb:
            raw_json = _read_bounded_local_bytes(
                rb,
                max_bytes=min(MAX_REMOTE_FEED_BYTES, MAX_DECOMPRESSED_FEED_BYTES),
                label="KEV Feed (.json)",
            )
        return json.loads(raw_json.decode("utf-8"))

    def _parse_and_index(feed_path: Path, source_sha: Optional[str] = None) -> KEVLookup:
        if source_sha is None:
            try:
                source_sha = fc.compute_checksum(key)
            except Exception:
                source_sha = None
        if (not force_refresh) and source_sha and kev_db.is_warm_for_sha(source_sha):
            return kev_db.query_cves(target_cves)
        data = _read_json(feed_path)
        lookup, all_records = _parse_kev_payload(data, target_cves=target_cves)
        lookup.source_sha256 = source_sha
        kev_db.rebuild_from_records(
            all_records,
            catalog_version=lookup.catalog_version,
            date_released=lookup.date_released,
            source_sha256=source_sha,
        )
        return lookup

    # ----------------------------
    # Online Mode (URL)
    # ----------------------------
    if _is_https_url(path_url_str):
        data_path, _, _ = fc.resolve(key)

        if (not force_refresh) and data_path.exists() and fc.is_fresh(key):
            ctx.logger.print_info("Using cached CISA KEV feed (TTL Valid).", label="KEV Loader")
            fc.ensure_feed_checksum(key, allow_regen=allow_regen)
            fc.print_cache_metadata(key)
            lookup = _parse_and_index(data_path)
            ctx.logger.print_success(f"Loaded KEV data from {ctx.pfh.format_for_log(data_path)}")
            return lookup

        ctx.logger.print_info(f"Downloading CISA KEV feed from {path_url_str}...", label="KEV Loader")
        headers = {"User-Agent": user_agent}

        try:
            raw = stream_https_get_bytes(
                path_url_str,
                max_bytes=MAX_REMOTE_FEED_BYTES,
                timeout=timeout,
                headers=headers,
                label="KEV",
                requests_get=requests.get,
            )
        except RuntimeError:
            raise
        except requests.RequestException as e:
            ctx.logger.exception(f"KEV Loader Failed to retrieve KEV feed: {e}")
            if data_path.exists():
                ctx.logger.print_warning("Upstream fetch failed; attempting fallback to local cache.", label="KEV Loader")
                try:
                    fc.ensure_feed_checksum(key, allow_regen=allow_regen)
                    lookup = _parse_and_index(data_path)
                    ctx.logger.print_warning("Using fallback cached KEV.")
                    return lookup
                except Exception as e2:
                    raise RuntimeError(f"KEV upstream fetch failed and cache fallback failed: {e2}") from e
            return KEVLookup()

        fc.write_atomic(
            key,
            raw,
            source_url=path_url_str,
            mode="Online",
            validated=False,
            checksum_src="Local",
        )
        fc.ensure_feed_checksum(key, allow_regen=True)
        fc.update_cache_meta(key)
        fc.print_cache_metadata(key)

        data_path, _, _ = fc.resolve(key)
        data = _read_json(data_path)
        source_sha = fc.compute_checksum(key)
        lookup, all_records = _parse_kev_payload(data, target_cves=target_cves)
        lookup.source_sha256 = source_sha
        kev_db.rebuild_from_records(
            all_records,
            catalog_version=lookup.catalog_version,
            date_released=lookup.date_released,
            source_sha256=source_sha,
        )
        ctx.logger.print_success(f"Loaded KEV data from {ctx.pfh.format_for_log(data_path)}", label="KEV Loader")
        return lookup

    # -----------------------------
    # Offline / LOCAL
    # -----------------------------
    if os.path.exists(path_url_str):
        try:
            feed_path = ctx.pfh.ensure_readable_file(path_url_str, label="Local KEV Cache")
        except Exception as e:
            raise FileNotFoundError(f"Local KEV file not readable: {ctx.pfh.format_for_log(path_url_str)}") from e

        if feed_path.suffix.lower() == ".gz":
            raise RuntimeError(
                "Local KEV file is .gz, but cache target is kev_cache.json. "
                "Unzip the JSON KEV file or change cache filename to .json.gz."
            )

        with ctx.pfh.open_for_read(feed_path, "rb", label="Local KEV Cache") as r:
            raw = _read_bounded_local_bytes(
                r,
                max_bytes=min(MAX_REMOTE_FEED_BYTES, MAX_DECOMPRESSED_FEED_BYTES),
                label="Local KEV Cache",
            )

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as e:
            raise RuntimeError(f"Local KEV file is not valid JSON: {ctx.pfh.format_for_log(feed_path)} Trace = {e}") from e

        if not isinstance(parsed, dict):
            raise RuntimeError("Local KEV JSON must be an object at top-level.")

        cache_path, _, _ = fc.resolve("kev")
        local_digest = hashlib.sha256(raw).hexdigest()

        is_managed_cache = False
        try:
            if cache_path.exists() and os.path.samefile(feed_path, cache_path):
                is_managed_cache = True
        except OSError:
            is_managed_cache = False

        if is_managed_cache:
            fc.ensure_feed_checksum("kev", allow_regen=allow_regen)
            if (not force_refresh) and kev_db.is_warm_for_sha(local_digest):
                ctx.logger.print_info("Local KEV matches cache & SQLite index; warm-hit.")
                return kev_db.query_cves(target_cves)
            return _parse_and_index(cache_path, source_sha=local_digest)

        try:
            if (not force_refresh) and cache_path.exists():
                cache_digest = fc.compute_checksum("kev")
                if cache_digest == local_digest and fc.load_meta("kev"):
                    fc.ensure_feed_checksum("kev", allow_regen=allow_regen)
                    if kev_db.is_warm_for_sha(local_digest):
                        ctx.logger.print_info("Local KEV matches cache & SQLite index; warm-hit.")
                        return kev_db.query_cves(target_cves)
                    ctx.logger.print_info("Local KEV matches existing cache; skipping re-import.")
                    return _parse_and_index(cache_path, source_sha=local_digest)
        except RuntimeError:
            raise
        except Exception:
            pass

        fc.write_atomic(
            "kev",
            raw,
            source_url=f"file://{feed_path.as_posix()}",
            mode="Offline-Import",
            validated=False,
            checksum_src="Local",
        )
        fc.ensure_feed_checksum("kev", allow_regen=allow_regen)
        fc.print_cache_metadata("kev")

        data_path, _, _ = fc.resolve("kev")
        data = _read_json(data_path)
        lookup, all_records = _parse_kev_payload(data, target_cves=target_cves)
        lookup.source_sha256 = local_digest
        kev_db.rebuild_from_records(
            all_records,
            catalog_version=lookup.catalog_version,
            date_released=lookup.date_released,
            source_sha256=local_digest,
        )
        ctx.logger.print_success(f"Loaded KEV data from local file {ctx.pfh.format_for_log(data_path)}")
        return lookup

    raise FileNotFoundError(f"File or URL not found: {path_url_str}")
def calculate_risk_score(cvss_score: float, exploit_available: bool, cisa_kev: bool, epss_score: float, score_config: dict):
    weights = score_config["weights"]
    risk_cap = score_config["risk_cap"]

    raw_risk_score = cvss_score

    # Add enrichment weights based on config

    if exploit_available:
        raw_risk_score += weights["exploit_available"]
    if cisa_kev:
        raw_risk_score += weights["cisa_kev"]
    if epss_score >= 0.8:
        raw_risk_score += weights["epss_score_high"]
    elif epss_score >= 0.5:
        raw_risk_score += weights["epss_score_medium"]

    # Cap raw risk at configured max
    if raw_risk_score > risk_cap["max_raw_risk_score"]:
        raw_risk_score = risk_cap["max_raw_risk_score"]

    # Derived capped 0-10 operational risk score
    risk_score = min(raw_risk_score, risk_cap["max_operational_risk_score"])

    # Determine risk band
    risk_band = determine_risk_band(raw_risk_score)

    return raw_risk_score, risk_score, risk_band

def determine_risk_band(raw_risk_score):
    if raw_risk_score >= 10:
        return "Critical+"
    elif raw_risk_score >= 8:
        return "High"
    elif raw_risk_score >= 5:
        return "Medium"
    elif raw_risk_score >= 3:
        return "Low"
    else:
        return "Informational"


def update_enrichment_status(finding):
    extra_sources = set(getattr(finding, "enrichment_sources", []) or []) - {"scanner"}
    if finding.exploit_available or (finding.epss_score is not None) or finding.cisa_kev or bool(extra_sources):
        finding.enriched = True
    else:
        finding.enriched = False


def _normalize_confidence_policy(policy: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = {
        "model_version": DEFAULT_ENRICHMENT_CONFIDENCE_POLICY["model_version"],
        "max_score": int(DEFAULT_ENRICHMENT_CONFIDENCE_POLICY["max_score"]),
        "base_scanner": int(DEFAULT_ENRICHMENT_CONFIDENCE_POLICY["base_scanner"]),
        "weights": dict(DEFAULT_ENRICHMENT_CONFIDENCE_POLICY["weights"]),
        "ghsa_signals": dict(DEFAULT_ENRICHMENT_CONFIDENCE_POLICY["ghsa_signals"]),
    }

    if not isinstance(policy, dict):
        return merged

    model_version = policy.get("model_version")
    if isinstance(model_version, str) and model_version.strip():
        merged["model_version"] = model_version.strip()

    max_score = policy.get("max_score")
    if isinstance(max_score, int) and not isinstance(max_score, bool):
        merged["max_score"] = max(0, min(100, max_score))

    base_scanner = policy.get("base_scanner")
    if isinstance(base_scanner, int) and not isinstance(base_scanner, bool):
        merged["base_scanner"] = max(0, min(100, base_scanner))

    weights = policy.get("weights")
    if isinstance(weights, dict):
        for key in ("nvd", "kev", "epss", "exploitdb", "ghsa", "osv"):
            val = weights.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                merged["weights"][key] = max(0, min(100, val))

    ghsa_signals = policy.get("ghsa_signals")
    if isinstance(ghsa_signals, dict):
        for key in ("advisory_confidence_bonus", "max_advisory_confidence_bonus", "exploit_signal_confidence_bonus"):
            val = ghsa_signals.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                merged["ghsa_signals"][key] = max(0, min(100, val))
        exploit_signal = ghsa_signals.get("exploit_signal_on_high_severity")
        if isinstance(exploit_signal, bool):
            merged["ghsa_signals"]["exploit_signal_on_high_severity"] = exploit_signal

    return merged


def _ghsa_high_severity_exploit_signal(advisories: List[Dict[str, Any]]) -> bool:
    for advisory in advisories:
        if not isinstance(advisory, dict):
            continue
        if advisory.get("withdrawn_at"):
            continue
        severity = advisory.get("severity")
        if not isinstance(severity, str):
            database_specific = advisory.get("database_specific")
            if isinstance(database_specific, dict):
                severity = database_specific.get("severity")
        if isinstance(severity, str) and severity.strip().upper() in {"HIGH", "CRITICAL"}:
            return True
    return False


def _ghsa_max_severity(advisories: List[Dict[str, Any]]) -> Optional[str]:
    ranks = {
        "LOW": 1,
        "MODERATE": 2,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
    }
    best: Optional[str] = None
    best_rank = -1

    for advisory in advisories:
        if not isinstance(advisory, dict):
            continue
        severity = advisory.get("severity")
        if not isinstance(severity, str):
            database_specific = advisory.get("database_specific")
            if isinstance(database_specific, dict):
                severity = database_specific.get("severity")
        if not isinstance(severity, str):
            continue
        normalized = severity.strip().upper()
        rank = ranks.get(normalized, 0)
        if rank > best_rank:
            best_rank = rank
            best = normalized

    return best


def _coerce_policy_int(val: Any, default: int) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    return default


def _score_confidence_from_sources(
    sources: List[str],
    policy: Dict[str, Any],
    *,
    ghsa_advisory_count: int = 0,
    ghsa_exploit_signal: bool = False,
) -> tuple[int, Dict[str, int]]:
    evidence: Dict[str, int] = {}
    total = 0

    if "scanner" in sources:
        base = _coerce_policy_int(policy.get("base_scanner"), int(DEFAULT_ENRICHMENT_CONFIDENCE_POLICY["base_scanner"]))
        evidence["base_scanner"] = base
        total += base

    weights = policy.get("weights", {})
    for src in ("nvd", "kev", "epss", "exploitdb", "ghsa", "osv"):
        if src in sources:
            weight = _coerce_policy_int(weights.get(src), 0) if isinstance(weights, dict) else 0
            evidence[src] = weight
            total += weight

    ghsa_signals = policy.get("ghsa_signals", {})
    if "ghsa" in sources and ghsa_advisory_count > 0 and isinstance(ghsa_signals, dict):
        bonus_each = _coerce_policy_int(ghsa_signals.get("advisory_confidence_bonus"), 0)
        bonus_cap = _coerce_policy_int(ghsa_signals.get("max_advisory_confidence_bonus"), 0)
        ghsa_bonus = max(0, min(bonus_cap, ghsa_advisory_count * max(0, bonus_each)))
        if ghsa_bonus > 0:
            evidence["ghsa_bonus"] = ghsa_bonus
            total += ghsa_bonus

    if ghsa_exploit_signal and isinstance(ghsa_signals, dict):
        exploit_bonus = max(0, _coerce_policy_int(ghsa_signals.get("exploit_signal_confidence_bonus"), 0))
        if exploit_bonus > 0:
            evidence["ghsa_exploit_signal"] = exploit_bonus
            total += exploit_bonus

    max_score = _coerce_policy_int(policy.get("max_score"), 100)
    final_score = min(max_score, max(0, total))
    evidence["max_score"] = max_score
    evidence["final"] = final_score
    return final_score, evidence


def _apply_enrichment_metadata(
    finding: Finding,
    *,
    nvd_hit: bool,
    ghsa_hit: bool,
    ghsa_advisory_count: int,
    ghsa_exploit_signal: bool,
    confidence_policy: Dict[str, Any],
    osv_hit: bool = False,
    verified_exploit: Optional[bool] = None,
) -> None:
    sources: set[str] = set()

    # Scanner is the baseline signal when parser-derived finding context exists.
    if getattr(finding, "vuln_id", None) or getattr(finding, "title", None):
        sources.add("scanner")

    if getattr(finding, "cisa_kev", False):
        sources.add("kev")
    if getattr(finding, "epss_score", None) is not None:
        sources.add("epss")
    is_verified_exploit = (
        bool(verified_exploit)
        if verified_exploit is not None
        else (
            bool(getattr(finding, "verified_exploit", False))
            or bool(getattr(finding, "exploit_references", None))
        )
    )
    if is_verified_exploit:
        sources.add("exploitdb")
    if nvd_hit:
        sources.add("nvd")
    if ghsa_hit:
        sources.add("ghsa")
    if osv_hit:
        sources.add("osv")

    sorted_sources = sorted(sources)
    finding.enrichment_sources = sorted_sources
    score, evidence = _score_confidence_from_sources(
        sorted_sources,
        confidence_policy,
        ghsa_advisory_count=ghsa_advisory_count,
        ghsa_exploit_signal=ghsa_exploit_signal,
    )
    finding.confidence = score
    finding.confidence_evidence = evidence


def _merge_ghsa_references(finding: Finding, advisories: List[Dict[str, Any]]) -> None:
    existing = list(getattr(finding, "references", []) or [])
    out: List[str] = [str(r) for r in existing if isinstance(r, str)]

    for advisory in advisories:
        if not isinstance(advisory, dict):
            continue

        primary_ref = advisory.get("html_url") or advisory.get("url")
        if isinstance(primary_ref, str) and primary_ref:
            out.append(primary_ref)

        for ref in advisory.get("references", []) or []:
            if isinstance(ref, str) and ref:
                out.append(ref)
            elif isinstance(ref, dict):
                ref_url = ref.get("url")
                if isinstance(ref_url, str) and ref_url:
                    out.append(ref_url)

    # Preserve order while deduping.
    finding.references = list(dict.fromkeys(out))


def _extract_package_tokens_for_finding(finding: Finding) -> set[str]:
    fields = [
        finding.title or "",
        finding.description or "",
        finding.solution or "",
        finding.detection_plugin or "",
        finding.plugin_output or "",
        getattr(finding, "package_purl", None) or "",
    ]
    text = "\n".join(fields)
    return {tok.lower() for tok in PKG_TOKEN_RE.findall(text)}

def prefer_vector(vectors):
    order = {"CVSS:3.1": 1, "CVSS:3.0": 2, "CVSS:2.0": 3}
    def rank(v):
        for prefix, score in order.items():
            if v.startswith(prefix):
                return score
        return 99
    return sorted(vectors, key=rank)[0]

def log_finding_summary(logger, finding: Finding):
    severity = finding.risk_band
    sev_label = colorize(severity, SEVERITY_COLOR.get(severity, "white")) # type: ignore
    msg = (
        f"[RiskCalc] "
        f"{sev_label} "
        f"Asset={finding.asset_id}; "
        f"Finding={finding.title}; "
        f"CVE={getattr(finding, 'enrichment_source_cve', None) or 'SENTINEL(No_CVE_Listed)'}; "
        f"Score={(getattr(finding, 'risk_score', None))}; "
        f"Band={getattr(finding, 'risk_band', 'N/A')}; "
        f"Triage={getattr(finding, 'triage_priority', 'N/A')}; "
        f"KEV={bool(getattr(finding, 'cisa_kev', False))}; "
        f"Exploit={bool(getattr(finding, 'exploit_available', False))}"
    )
    logger.debug(msg)

_CVSS_VERSION_RANK = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}


def _parse_valid_cvss_score(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val) or val < 0.0 or val > 10.0:
        return None
    return val


def _extract_advisory_cvss(advisories: Optional[List[Dict[str, Any]]]) -> Tuple[Optional[float], Optional[str], Optional[str]]:
    """
    Extract best (score, vector, cvss_version) from GHSA/OSV advisory dicts,
    computing base score via clean-room cvss_utils whenever a vector exists without score.
    """
    if not advisories:
        return None, None, None

    best_rank = (99, 1)
    best: Tuple[Optional[float], Optional[str], Optional[str]] = (None, None, None)

    def _consider(vector: Optional[str], score_raw: Any) -> None:
        nonlocal best_rank, best
        vec = vector.strip() if isinstance(vector, str) and vector.strip() else None
        score: Optional[float] = _parse_valid_cvss_score(score_raw)
        ver: Optional[str] = None
        if vec and is_valid_cvss_vector(vec):
            ver = detect_cvss_exact_version(vec)
            computed = compute_cvss_base_score(vec)
            if computed is not None:
                score = computed
        elif vec is not None:
            vec = None

        if vec is None and score is None:
            return

        rank = (_CVSS_VERSION_RANK.get(ver or "", 50), 0 if vec else 1)
        if rank < best_rank:
            best_rank = rank
            best = (score, vec, ver)

    for adv in advisories:
        if not isinstance(adv, dict) or adv.get("withdrawn_at"):
            continue
        sev = adv.get("severity")
        if isinstance(sev, list):
            for entry in sev:
                if isinstance(entry, dict):
                    _consider(entry.get("score"), None)
        cvss_sevs = adv.get("cvss_severities")
        if isinstance(cvss_sevs, dict):
            for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                item = cvss_sevs.get(key)
                if isinstance(item, dict):
                    _consider(item.get("vector_string") or item.get("vectorString"), item.get("score"))
        cvss_obj = adv.get("cvss")
        if isinstance(cvss_obj, dict):
            cvss_score_raw = cvss_obj.get("score") if cvss_obj.get("score") is not None else cvss_obj.get("baseScore")
            _consider(cvss_obj.get("vector_string") or cvss_obj.get("vectorString"), cvss_score_raw)
        _consider(adv.get("cvss_vector"), adv.get("cvss_score"))
        db_spec = adv.get("database_specific")
        if isinstance(db_spec, dict) and isinstance(db_spec.get("cvss"), dict):
            db_cvss = db_spec["cvss"]
            db_score_raw = db_cvss.get("score") if db_cvss.get("score") is not None else db_cvss.get("baseScore")
            _consider(db_cvss.get("vectorString") or db_cvss.get("vector_string"), db_score_raw)

    return best


def _extract_advisory_cve_ids(advisory: Any) -> Set[str]:
    """Extract all normalized valid CVE-* identifiers referenced by a GHSA/OSV advisory."""
    if not isinstance(advisory, Mapping):
        return set()
    out: Set[str] = set()
    candidates: List[Any] = []
    for key in ("cve", "cve_id", "id", "cves", "aliases", "related", "upstream"):
        vals = advisory.get(key)
        if isinstance(vals, str):
            candidates.append(vals)
        elif isinstance(vals, (list, tuple, set)):
            candidates.extend(vals)
    for item in candidates:
        if isinstance(item, str):
            norm = item.strip().upper()
            if norm.startswith("CVE-") and _is_valid_cve_id(norm):
                out.add(norm)
    return out


def _extract_advisory_ecosystems(advisory: Any, *, target_pkg: Optional[str] = None) -> Set[str]:
    """
    Extract normalized ecosystems declared by a GHSA/OSV advisory.
    When `target_pkg` is supplied and `affected` lists package-specific ecosystems,
    prefer ecosystems matching `target_pkg` (falling back to all declared ecosystems if none match).
    """
    if not isinstance(advisory, Mapping):
        return set()
    pkg_target = str(target_pkg or "").strip().lower()
    matched_ecos: Set[str] = set()
    all_ecos: Set[str] = set()

    top_eco = _normalize_ecosystem(advisory.get("ecosystem"))
    top_pkg = str(advisory.get("package_name") or "").strip().lower()
    if top_eco:
        all_ecos.add(top_eco)
        if not pkg_target or not top_pkg or top_pkg == pkg_target:
            matched_ecos.add(top_eco)

    affected = advisory.get("affected")
    if isinstance(affected, list):
        for item in affected:
            if not isinstance(item, dict):
                continue
            package = item.get("package")
            if not isinstance(package, dict):
                continue
            eco = _normalize_ecosystem(package.get("ecosystem"))
            name = str(package.get("name") or "").strip().lower()
            purl = package.get("purl")
            p_eco: Optional[str] = None
            p_name: Optional[str] = None
            if isinstance(purl, str) and purl.strip():
                p_eco, p_name = parse_purl(purl)
            eff_eco = p_eco or eco
            if eff_eco:
                all_ecos.add(eff_eco)
                if not pkg_target or name == pkg_target or p_name == pkg_target:
                    matched_ecos.add(eff_eco)

    return matched_ecos if matched_ecos else all_ecos


def _advisory_matches_ecosystem(advisory: Any, *, ecosystem: str, target_pkg: Optional[str] = None) -> bool:
    """
    Return True if `advisory` is compatible with the requested non-empty `ecosystem`.
    Rejects any advisory declaring a different ecosystem; permits legacy ecosystem-less
    advisory dicts that declare no ecosystem metadata at all.
    """
    declared = _extract_advisory_ecosystems(advisory, target_pkg=target_pkg)
    if not declared:
        return True
    return ecosystem in declared


def _extract_advisory_ids(advisories: Optional[List[Dict[str, Any]]]) -> List[str]:
    out: List[str] = []
    for adv in advisories or []:
        if not isinstance(adv, dict):
            continue
        aid = adv.get("id") or adv.get("ghsa_id") or adv.get("osv_id")
        if isinstance(aid, str) and aid.strip():
            out.append(aid.strip())
    return list(dict.fromkeys(out))


def resolve_cvss_with_provenance(
    ctx: Optional["RunContext"],
    *,
    scanner_vector: Optional[str] = None,
    scanner_score: Optional[float] = None,
    auth_cve: Optional[str] = None,
    nvd_record: Optional[Dict[str, Any]] = None,
    nvd_cache: Optional[Any] = None,
    ghsa_advisories: Optional[List[Dict[str, Any]]] = None,
    osv_advisories: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Unified CVSS resolver enforcing precedence:
    NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing.
    Computes base scores via clean-room cvss_utils whenever a vector exists without a score.
    """
    has_real_cve = bool(auth_cve and not str(auth_cve).startswith("SENTINEL:") and _is_valid_cve_id(str(auth_cve)))

    if nvd_record is None and nvd_cache is not None and has_real_cve:
        nvd_record = nvd_cache.get(str(auth_cve).strip().upper())

    # 1 & 2. NVD vs CNA
    if isinstance(nvd_record, dict) and nvd_record.get("found", True) is not False:
        nvd_vec = nvd_record.get("cvss_vector")
        nvd_score_raw = nvd_record.get("cvss_score")
        raw_prov = str(nvd_record.get("cvss_provenance") or "").strip()
        if raw_prov in ("NVD", "CNA"):
            prov = raw_prov
        else:
            src_id = str(nvd_record.get("source_identifier") or "").lower()
            prov = "CNA" if (src_id and "nvd@nist.gov" not in src_id) else "NVD"

        if isinstance(nvd_vec, str) and is_valid_cvss_vector(nvd_vec.strip()):
            vec_clean = nvd_vec.strip()
            score_val = compute_cvss_base_score(vec_clean)
            if score_val is None:
                score_val = _parse_valid_cvss_score(nvd_score_raw)
            ver = nvd_record.get("cvss_version") or detect_cvss_exact_version(vec_clean)
            return {
                "cvss_vector": vec_clean,
                "resolved_vector": vec_clean,
                "cvss_score": score_val,
                "cvss_provenance": prov,
                "cvss_version": ver,
                "cvss_source": "nvd_vector" if prov == "NVD" else "cna_vector",
            }
        score_val = _parse_valid_cvss_score(nvd_score_raw)
        if score_val is not None:
            return {
                "cvss_vector": f"SENTINEL:ScoreOnly:{score_val}",
                "resolved_vector": None,
                "cvss_score": score_val,
                "cvss_provenance": prov,
                "cvss_version": nvd_record.get("cvss_version"),
                "cvss_source": "nvd_score" if prov == "NVD" else "cna_score",
            }

    # 3. GHSA
    ghsa_score, ghsa_vec, ghsa_ver = _extract_advisory_cvss(ghsa_advisories)
    if ghsa_vec or ghsa_score is not None:
        return {
            "cvss_vector": ghsa_vec or f"SENTINEL:ScoreOnly:{ghsa_score}",
            "resolved_vector": ghsa_vec,
            "cvss_score": ghsa_score,
            "cvss_provenance": "GHSA",
            "cvss_version": ghsa_ver,
            "cvss_source": "ghsa_vector" if ghsa_vec else "ghsa_score",
        }

    # 4. OSV
    osv_score, osv_vec, osv_ver = _extract_advisory_cvss(osv_advisories)
    if osv_vec or osv_score is not None:
        return {
            "cvss_vector": osv_vec or f"SENTINEL:ScoreOnly:{osv_score}",
            "resolved_vector": osv_vec,
            "cvss_score": osv_score,
            "cvss_provenance": "OSV",
            "cvss_version": osv_ver,
            "cvss_source": "osv_vector" if osv_vec else "osv_score",
        }

    # 5. Scanner-Supplied
    if isinstance(scanner_vector, str) and is_valid_cvss_vector(scanner_vector.strip()):
        vec_clean = scanner_vector.strip()
        score_val = compute_cvss_base_score(vec_clean)
        if score_val is None:
            score_val = _parse_valid_cvss_score(scanner_score)
        ver = detect_cvss_exact_version(vec_clean)
        return {
            "cvss_vector": vec_clean,
            "resolved_vector": vec_clean,
            "cvss_score": score_val,
            "cvss_provenance": "Scanner-Supplied",
            "cvss_version": ver,
            "cvss_source": "scanner_vector",
        }
    score_val = _parse_valid_cvss_score(scanner_score)
    if score_val is not None:
        return {
            "cvss_vector": f"SENTINEL:ScoreOnly:{score_val}",
            "resolved_vector": None,
            "cvss_score": score_val,
            "cvss_provenance": "Scanner-Supplied",
            "cvss_version": None,
            "cvss_source": "scanner_score",
        }

    # 6. Missing
    return {
        "cvss_vector": "SENTINEL:Attempted_NotFound" if has_real_cve else "SENTINEL:NoCVE",
        "resolved_vector": None,
        "cvss_score": None,
        "cvss_provenance": "Missing",
        "cvss_version": None,
        "cvss_source": None,
    }


def resolve_cvss_vector(
    ctx: "RunContext",
    scanner_vector: Optional[str],
    auth_cve: Optional[str],
    nvd_cache: Any,
    current_score: float = 0.0,
    *,
    ghsa_advisories: Optional[List[Dict[str, Any]]] = None,
    osv_advisories: Optional[List[Dict[str, Any]]] = None,
    scanner_score: Optional[float] = None,
) -> Tuple[str, float]:
    """
    Resolve a CVSS vector & base score using unified precedence:
    NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing.
    """
    run_stats = _get_stats(ctx)

    if not auth_cve or str(auth_cve).startswith("SENTINEL:"):
        run_stats.cvss_no_cve_skipped += 1
        if run_stats.cvss_no_cve_skipped <= 3 and getattr(ctx, "logger", None) is not None:
            ctx.logger.warning("[CVSSVector] Skipping CVSS resolution because no real CVE is associated with this finding.")
        return "SENTINEL:NoCVE", current_score

    effective_scanner_score = _parse_valid_cvss_score(scanner_score)
    if effective_scanner_score is None:
        parsed_cur = _parse_valid_cvss_score(current_score)
        if parsed_cur is not None and parsed_cur > 0.0:
            effective_scanner_score = parsed_cur

    resolved = resolve_cvss_with_provenance(
        ctx,
        scanner_vector=scanner_vector,
        scanner_score=effective_scanner_score,
        auth_cve=auth_cve,
        nvd_cache=nvd_cache,
        ghsa_advisories=ghsa_advisories,
        osv_advisories=osv_advisories,
    )

    prov = resolved["cvss_provenance"]
    ver = resolved["cvss_version"]
    vec = resolved["cvss_vector"]
    score = resolved["cvss_score"]

    if prov in ("NVD", "CNA"):
        if str(vec).startswith("SENTINEL:ScoreOnly:"):
            run_stats.cvss_score_only += 1
        else:
            run_stats.cvss_nvd_fallback += 1
    elif prov == "Scanner-Supplied":
        if ver in ("3.0", "3.1", "4.0"):
            run_stats.cvss_scanner_v3_used += 1
        elif ver == "2.0":
            run_stats.cvss_scanner_v2_used += 1
        else:
            run_stats.cvss_score_only += 1
    elif prov == "Missing":
        run_stats.cvss_not_found += 1

    return vec, (score if score is not None else current_score)


def enrich_scan_results(
    ctx: "RunContext",
    results: ScanResult,
    kev_data: Optional[Dict[str, Any]] = None,
    epss_data: Optional[Dict[str, Any]] = None,
    ghsa_data: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    ghsa_package_data: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    offline_mode: bool = False,
    nvd_cache: Optional[Any] = None,
    confidence_policy: Optional[Dict[str, Any]] = None,
    osv_data: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    osv_package_data: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> None:  # type: ignore
    """
    Enrich the findings in a ScanResult object with EPSS v5 (prob + percentile),
    CISA KEV metadata, NVD/CNA/GHSA/OSV CVSS provenance, and verified Exploit-DB
    availability (strictly decoupled from CISA KEV and heuristic text mentions).
    """
    run_stats = _get_stats(ctx)
    miss_logger = EnrichmentMissLogger(ctx)
    normalized_confidence_policy = _normalize_confidence_policy(confidence_policy)
    ghsa_signal_policy = normalized_confidence_policy.get("ghsa_signals", {})

    baseline_risk_count = 0

    kev_lookup: Dict[str, bool] = {}
    kev_records: Dict[str, Dict[str, Any]] = {}
    raw_kev_records = getattr(kev_data, "records", None)
    if isinstance(raw_kev_records, dict):
        for cve, rec in raw_kev_records.items():
            c_up = str(cve).strip().upper()
            kev_lookup[c_up] = True
            if isinstance(rec, dict):
                kev_records[c_up] = rec
    for cve, val in (kev_data or {}).items():
        c_up = str(cve).strip().upper()
        if isinstance(val, dict):
            kev_lookup[c_up] = True
            kev_records.setdefault(c_up, val)
        else:
            kev_lookup[c_up] = bool(val)

    epss_lookup: Dict[str, float] = {}
    epss_percentiles: Dict[str, Optional[float]] = {}
    epss_records_map: Dict[str, Dict[str, Any]] = {}
    epss_model_version: Optional[str] = getattr(epss_data, "model_version", None)
    epss_date: Optional[str] = getattr(epss_data, "score_date", None)

    raw_epss_pcts = getattr(epss_data, "percentiles", None)
    if isinstance(raw_epss_pcts, dict):
        for cve, pct in raw_epss_pcts.items():
            pct_val = _parse_bounded_prob(pct, allow_percent=True)
            if pct_val is not None:
                epss_percentiles[str(cve).strip().upper()] = pct_val
    raw_epss_recs = getattr(epss_data, "records", None)
    if isinstance(raw_epss_recs, dict):
        for cve, rec in raw_epss_recs.items():
            if isinstance(rec, dict):
                epss_records_map[str(cve).strip().upper()] = rec

    for cve, score in (epss_data or {}).items():
        c_up = str(cve).strip().upper()
        if isinstance(score, dict):
            s_raw = score.get("epss_score") if score.get("epss_score") is not None else score.get("epss")
            s_val = _parse_bounded_prob(s_raw, allow_percent=False)
            if s_val is None:
                continue
            epss_lookup[c_up] = s_val
            pct = score.get("epss_percentile") if score.get("epss_percentile") is not None else score.get("percentile")
            pct_val = _parse_bounded_prob(pct, allow_percent=True)
            if pct_val is not None:
                epss_percentiles[c_up] = pct_val
            epss_records_map.setdefault(c_up, score)
        else:
            s_val = _parse_bounded_prob(score, allow_percent=False)
            if s_val is not None:
                epss_lookup[c_up] = s_val

    nvd_get = getattr(nvd_cache, "get", None) if nvd_cache is not None else None
    ghsa_lookup: Dict[str, List[Dict[str, Any]]] = {}
    for cve, advisories in (ghsa_data or {}).items():
        key = str(cve).upper().strip()
        if key and isinstance(advisories, list):
            ghsa_lookup[key] = advisories

    ghsa_pkg_lookup: Dict[str, List[Dict[str, Any]]] = {}
    ghsa_eco_pkg_lookup: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    ghsa_all_pkg_lookup: Dict[str, List[Dict[str, Any]]] = {}
    for package_key, advisories in (ghsa_package_data or {}).items():
        if not isinstance(advisories, list):
            continue
        valid_advs = [a for a in advisories if isinstance(a, dict)]
        if not valid_advs:
            continue
        if isinstance(package_key, tuple) and len(package_key) == 2:
            eco_k = _normalize_ecosystem(package_key[0])
            pkg_k = str(package_key[1]).strip().lower()
            if eco_k and pkg_k:
                ghsa_eco_pkg_lookup.setdefault((eco_k, pkg_k), []).extend(valid_advs)
                ghsa_all_pkg_lookup.setdefault(pkg_k, []).extend(valid_advs)
            elif pkg_k:
                ghsa_pkg_lookup.setdefault(pkg_k, []).extend(valid_advs)
                ghsa_all_pkg_lookup.setdefault(pkg_k, []).extend(valid_advs)
        else:
            key = str(package_key).strip().lower()
            if key:
                ghsa_pkg_lookup.setdefault(key, []).extend(valid_advs)
                ghsa_all_pkg_lookup.setdefault(key, []).extend(valid_advs)

    osv_lookup: Dict[str, List[Dict[str, Any]]] = {}
    for cve, advisories in (osv_data or {}).items():
        key = str(cve).upper().strip()
        if key and isinstance(advisories, list):
            osv_lookup[key] = advisories

    osv_pkg_lookup: Dict[str, List[Dict[str, Any]]] = {}
    osv_eco_pkg_lookup: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    osv_all_pkg_lookup: Dict[str, List[Dict[str, Any]]] = {}
    for package_key, advisories in (osv_package_data or {}).items():
        if not isinstance(advisories, list):
            continue
        valid_advs = [a for a in advisories if isinstance(a, dict)]
        if not valid_advs:
            continue
        if isinstance(package_key, tuple) and len(package_key) == 2:
            eco_k = _normalize_ecosystem(package_key[0])
            pkg_k = str(package_key[1]).strip().lower()
            if eco_k and pkg_k:
                osv_eco_pkg_lookup.setdefault((eco_k, pkg_k), []).extend(valid_advs)
                osv_all_pkg_lookup.setdefault(pkg_k, []).extend(valid_advs)
            elif pkg_k:
                osv_pkg_lookup.setdefault(pkg_k, []).extend(valid_advs)
                osv_all_pkg_lookup.setdefault(pkg_k, []).extend(valid_advs)
        else:
            key = str(package_key).strip().lower()
            if key:
                osv_pkg_lookup.setdefault(key, []).extend(valid_advs)
                osv_all_pkg_lookup.setdefault(key, []).extend(valid_advs)

    nvd_record_cache: Dict[str, Any] = {}
    no_record = object()

    finding_counter = 0

    for asset in results.assets:
        for finding in asset.findings:
            finding_counter += 1
            scanner_cvss_score = getattr(finding, "cvss_score", None)
            scanner_cvss_vector = getattr(finding, "cvss_vector", None)
            heuristic_mention = bool(getattr(finding, "heuristic_exploit_mention", False))
            preexisting_verified = bool(getattr(finding, "verified_exploit", False)) or (
                bool(getattr(finding, "exploit_available", False)) and not heuristic_mention
            )
            all_exploit_refs = getattr(finding, "exploit_references", None) or []
            raw_verified_cves = getattr(finding, "verified_exploit_cves", None)
            verified_exploit_cves: Set[str] = {
                str(c).upper().strip()
                for c in (raw_verified_cves or ())
                if isinstance(c, str) and c.strip()
            }
            ref_cves: Set[str] = {
                str(ref.get("cve", "")).upper().strip()
                for ref in all_exploit_refs
                if isinstance(ref, dict) and str(ref.get("cve", "")).strip()
            }
            has_cve_scoped_exploit_evidence = bool(verified_exploit_cves) or bool(ref_cves)

            enrichment_attempted = False
            any_kev_hit = False
            any_epss_hit = False
            any_nvd_hit = False
            any_ghsa_hit = False
            any_osv_hit = False
            ghsa_advisory_count = 0
            ghsa_exploit_signal = False
            enrichment_map: Dict[str, Dict[str, Any]] = {}
            cve_analysis: List[Dict[str, Any]] = []

            cves: List[str] = []
            for raw_cve in getattr(finding, "cves", []) or []:
                cve_upper = str(raw_cve).upper().strip()
                if CVE_RE.match(cve_upper):
                    cves.append(cve_upper)

            if cves:
                enrichment_attempted = True
                run_stats.total_cves += len(cves)
                unique_cve_count = len(set(cves))

                for cve in cves:
                    exploit_refs = [
                        ref
                        for ref in all_exploit_refs
                        if isinstance(ref, dict) and str(ref.get("cve", "")).upper().strip() == cve
                    ]
                    if exploit_refs or cve in verified_exploit_cves:
                        cve_verified_exploit = True
                    elif preexisting_verified and (unique_cve_count == 1 or not has_cve_scoped_exploit_evidence):
                        cve_verified_exploit = True
                    else:
                        cve_verified_exploit = False

                    kev_hit = kev_lookup.get(cve, False)
                    kev_rec = kev_records.get(cve, {}) if kev_hit else {}
                    if kev_hit:
                        run_stats.kev_hits += 1
                        any_kev_hit = True
                    else:
                        miss_logger.log_miss(cve, cisa_kev=False, epss_score=None)

                    epss_score = epss_lookup.get(cve)
                    epss_pct = epss_percentiles.get(cve)
                    epss_rec = epss_records_map.get(cve, {})
                    cve_epss_mv = epss_rec.get("model_version") or epss_model_version
                    cve_epss_dt = epss_rec.get("score_date") or epss_date
                    if epss_score is None:
                        run_stats.epss_misses += 1
                        miss_logger.log_miss(cve, cisa_kev=kev_hit, epss_score=None)
                    else:
                        any_epss_hit = True

                    ghsa_advisories = ghsa_lookup.get(cve, [])
                    ghsa_hit = len(ghsa_advisories) > 0
                    if ghsa_hit:
                        any_ghsa_hit = True
                        ghsa_advisory_count += len(ghsa_advisories)
                        ghsa_exploit_signal = ghsa_exploit_signal or _ghsa_high_severity_exploit_signal(ghsa_advisories)

                    osv_advisories = osv_lookup.get(cve, [])
                    osv_hit = len(osv_advisories) > 0
                    if osv_hit:
                        any_osv_hit = True

                    record = None
                    if nvd_get is not None:
                        record = nvd_record_cache.get(cve, no_record)
                        if record is no_record:
                            record = nvd_get(cve)
                            nvd_record_cache[cve] = record
                        if isinstance(record, dict) and record.get("found", True) is not False and (
                            record.get("cvss_vector") or _parse_valid_cvss_score(record.get("cvss_score")) is not None
                        ):
                            any_nvd_hit = True

                    resolved_cvss = resolve_cvss_with_provenance(
                        ctx,
                        scanner_vector=scanner_cvss_vector,
                        scanner_score=scanner_cvss_score,
                        auth_cve=cve,
                        nvd_record=record if (record and record is not no_record) else None,
                        ghsa_advisories=ghsa_advisories,
                        osv_advisories=osv_advisories,
                    )

                    nvd_summary = None
                    nvd_published = None
                    nvd_last_modified = None
                    if record and record is not no_record and record.get("found", True) is not False:
                        nvd_summary = record.get("description")
                        nvd_published = record.get("published")
                        nvd_last_modified = record.get("last_modified")

                    cve_analysis.append({
                        "cve_id": cve,
                        "scanner_cvss_score": scanner_cvss_score,
                        "scanner_cvss_vector": scanner_cvss_vector,
                        "resolved_cvss_score": resolved_cvss["cvss_score"],
                        "resolved_cvss_vector": resolved_cvss["resolved_vector"],
                        "cvss_version": resolved_cvss["cvss_version"],
                        "cvss_provenance": resolved_cvss["cvss_provenance"],
                        "cvss_source": resolved_cvss["cvss_source"],
                        "summary": nvd_summary,
                        "published": nvd_published,
                        "last_modified": nvd_last_modified,
                        "epss_score": epss_score,
                        "epss_percentile": epss_pct,
                        "epss_model_version": cve_epss_mv,
                        "epss_date": cve_epss_dt,
                        "cisa_kev": kev_hit,
                        "kev_date_added": kev_rec.get("date_added") if kev_hit else None,
                        "kev_due_date": kev_rec.get("due_date") if kev_hit else None,
                        "kev_ransomware": normalize_ransomware_flag(kev_rec.get("known_ransomware")) if kev_hit else False,
                        "kev_required_action": kev_rec.get("required_action") if kev_hit else None,
                        "kev_vulnerability_name": kev_rec.get("vulnerability_name") if kev_hit else None,
                        "exploit_available": cve_verified_exploit,
                        "verified_exploit": cve_verified_exploit,
                        "heuristic_exploit_mention": heuristic_mention,
                        "exploit_reference_count": len(exploit_refs),
                        "ghsa_advisory_count": len(ghsa_advisories),
                        "ghsa_max_severity": _ghsa_max_severity(ghsa_advisories),
                        "ghsa_match_type": "cve" if ghsa_hit else None,
                        "ghsa_ids": _extract_advisory_ids(ghsa_advisories),
                        "osv_advisory_count": len(osv_advisories),
                        "osv_ids": _extract_advisory_ids(osv_advisories),
                        "selected_for_display": False,
                    })

                    enrichment_map[cve] = {
                        "epss_score": epss_score,
                        "epss_percentile": epss_pct,
                        "cisa_kev": kev_hit,
                        "exploit_available": cve_verified_exploit,
                        "cvss_score": resolved_cvss["cvss_score"],
                        "cvss_vector": resolved_cvss["resolved_vector"],
                        "cvss_provenance": resolved_cvss["cvss_provenance"],
                        "cvss_version": resolved_cvss["cvss_version"],
                        "ghsa_advisories": ghsa_advisories,
                        "osv_advisories": osv_advisories,
                        "resolved_cvss": resolved_cvss,
                    }

                finding.cve_analysis = cve_analysis
                authoritative_cve = select_authoritative_cve(cves, enrichment_map)
                if authoritative_cve:
                    for entry in finding.cve_analysis:
                        if isinstance(entry, dict) and entry.get("cve_id") == authoritative_cve:
                            entry["selected_for_display"] = True
                    best = enrichment_map[authoritative_cve]
                    epss_c = best.get("epss_score")
                    finding.epss_score = epss_c if epss_c is not None else None
                    finding.epss_percentile = best.get("epss_percentile")
                    finding.cisa_kev = bool(best.get("cisa_kev", False) or any(v.get("cisa_kev", False) for v in enrichment_map.values()))

                    auth_ghsa = best.get("ghsa_advisories", []) or []
                    auth_osv = best.get("osv_advisories", []) or []
                    finding.cvss_vector, resolved_score = resolve_cvss_vector(
                        ctx,
                        scanner_vector=scanner_cvss_vector,
                        auth_cve=authoritative_cve,
                        nvd_cache=nvd_cache,
                        current_score=scanner_cvss_score if scanner_cvss_score is not None else 0.0,
                        ghsa_advisories=auth_ghsa,
                        osv_advisories=auth_osv,
                        scanner_score=scanner_cvss_score,
                    )
                    auth_cvss = best.get("resolved_cvss", {})
                    finding.cvss_score = auth_cvss.get("cvss_score") if auth_cvss.get("cvss_score") is not None else (
                        resolved_score if auth_cvss.get("cvss_provenance") != "Missing" else scanner_cvss_score
                    )
                    finding.cvss_provenance = auth_cvss.get("cvss_provenance", "Missing")
                    finding.cvss_version = auth_cvss.get("cvss_version")

                    # Keep CISA KEV, Exploit-DB verified exploits, and heuristic text mentions strictly independent.
                    exploit_flag = any(v.get("exploit_available", False) for v in enrichment_map.values())
                    finding.verified_exploit = bool(getattr(finding, "exploit_references", None)) or exploit_flag
                    finding.exploit_available = finding.verified_exploit
                    finding.enrichment_source_cve = authoritative_cve

                    if auth_ghsa:
                        _merge_ghsa_references(finding, auth_ghsa)
                        if (
                            bool(ghsa_signal_policy.get("exploit_signal_on_high_severity", False))
                            and ghsa_exploit_signal
                        ):
                            finding.exploit_available = True
                    if auth_osv:
                        _merge_ghsa_references(finding, auth_osv)
            else:
                non_cve_cvss = resolve_cvss_with_provenance(
                    ctx,
                    scanner_vector=scanner_cvss_vector,
                    scanner_score=scanner_cvss_score,
                    auth_cve=None,
                )
                finding.cvss_provenance = non_cve_cvss["cvss_provenance"]
                finding.cvss_version = non_cve_cvss["cvss_version"]
                finding.verified_exploit = preexisting_verified
                finding.exploit_available = preexisting_verified

            finding_cve_set: Set[str] = set(cves)
            purl_raw = getattr(finding, "package_purl", None)
            purl_eco, purl_pkg = parse_purl(purl_raw) if isinstance(purl_raw, str) and purl_raw.strip() else (None, None)
            explicit_eco = _normalize_ecosystem(
                getattr(finding, "ecosystem", None) or getattr(finding, "package_ecosystem", None)
            )
            effective_eco = purl_eco or explicit_eco

            def _match_package_advisories(
                pkg_lookup: Dict[str, List[Dict[str, Any]]],
                eco_pkg_lookup: Dict[Tuple[str, str], List[Dict[str, Any]]],
                all_pkg_lookup: Dict[str, List[Dict[str, Any]]],
                *,
                id_keys: Tuple[str, ...],
            ) -> List[Dict[str, Any]]:
                out_matched: List[Dict[str, Any]] = []
                seen: Set[str] = set()

                def _consider(advisory: Dict[str, Any], *, target_pkg: Optional[str], enforce_eco: bool) -> None:
                    if enforce_eco and effective_eco:
                        if not _advisory_matches_ecosystem(advisory, ecosystem=effective_eco, target_pkg=target_pkg):
                            return
                    if finding_cve_set and not (_extract_advisory_cve_ids(advisory) & finding_cve_set):
                        return
                    aid = ""
                    for k_id in id_keys:
                        val = advisory.get(k_id)
                        if val:
                            aid = str(val)
                            break
                    if aid and aid in seen:
                        return
                    if aid:
                        seen.add(aid)
                    out_matched.append(advisory)

                if purl_eco:
                    if not purl_pkg:
                        return out_matched
                    for advisory in eco_pkg_lookup.get((purl_eco, purl_pkg), []):
                        _consider(advisory, target_pkg=purl_pkg, enforce_eco=False)
                    for advisory in pkg_lookup.get(purl_pkg, []):
                        _consider(advisory, target_pkg=purl_pkg, enforce_eco=True)
                    return out_matched

                tokens = sorted(_extract_package_tokens_for_finding(finding))
                if effective_eco:
                    for token in tokens:
                        for advisory in eco_pkg_lookup.get((effective_eco, token), []):
                            _consider(advisory, target_pkg=token, enforce_eco=False)
                        for advisory in pkg_lookup.get(token, []):
                            _consider(advisory, target_pkg=token, enforce_eco=True)
                    return out_matched

                for token in tokens:
                    for advisory in all_pkg_lookup.get(token, []):
                        _consider(advisory, target_pkg=token, enforce_eco=False)
                return out_matched

            if (not any_ghsa_hit) and (ghsa_pkg_lookup or ghsa_eco_pkg_lookup):
                matched = _match_package_advisories(
                    ghsa_pkg_lookup,
                    ghsa_eco_pkg_lookup,
                    ghsa_all_pkg_lookup,
                    id_keys=("id", "ghsa_id"),
                )
                if matched:
                    enrichment_attempted = True
                    any_ghsa_hit = True
                    ghsa_advisory_count += len(matched)
                    ghsa_exploit_signal = ghsa_exploit_signal or _ghsa_high_severity_exploit_signal(matched)
                    _merge_ghsa_references(finding, matched)
                    if (
                        bool(ghsa_signal_policy.get("exploit_signal_on_high_severity", False))
                        and ghsa_exploit_signal
                    ):
                        finding.exploit_available = True

            if (not any_osv_hit) and (osv_pkg_lookup or osv_eco_pkg_lookup):
                osv_matched = _match_package_advisories(
                    osv_pkg_lookup,
                    osv_eco_pkg_lookup,
                    osv_all_pkg_lookup,
                    id_keys=("id", "osv_id"),
                )
                if osv_matched:
                    enrichment_attempted = True
                    any_osv_hit = True
                    _merge_ghsa_references(finding, osv_matched)

            if finding.cvss_vector and not str(finding.cvss_vector).startswith("SENTINEL:"):
                run_stats.cvss_vectors_assigned += 1
                run_stats.cvss_vectors_validated += 1

            cvss = finding.cvss_score if finding.cvss_score is not None else -1.0
            if cvss == 0.0 and (finding.exploit_available or finding.severity in ["Critical", "High"]):
                baseline_risk_count += 1

            finding.raw_risk_score = None
            finding.risk_score = None
            finding.risk_band = None

            finding.enriched = (
                any_nvd_hit
                or any_ghsa_hit
                or any_osv_hit
                or (
                    enrichment_attempted
                    and (
                        any_kev_hit
                        or any_epss_hit
                        or bool(getattr(finding, "verified_exploit", False))
                        or bool(finding.exploit_available)
                    )
                )
            )

            _apply_enrichment_metadata(
                finding,
                nvd_hit=any_nvd_hit,
                ghsa_hit=any_ghsa_hit,
                ghsa_advisory_count=ghsa_advisory_count,
                ghsa_exploit_signal=ghsa_exploit_signal,
                confidence_policy=normalized_confidence_policy,
                osv_hit=any_osv_hit,
                verified_exploit=bool(getattr(finding, "verified_exploit", False)),
            )

            if finding_counter <= 20 or finding_counter % 100000 == 0:
                log_finding_summary(ctx.logger, finding)

        asset.avg_risk_score = None

    print("="*25 + "[Enrichment Summary]" + "="*25)
    ctx.logger.print_info(f"   Total CVEs Processed : {run_stats.total_cves:,}")
    ctx.logger.print_info(f"   Total CISA KEV Hits : {run_stats.kev_hits:,}")
    ctx.logger.print_info(f"   Total CVSS Vectors Assigned : {run_stats.cvss_vectors_assigned:,}")
    ctx.logger.print_info(f"   Total CVSS Vectors Validated : {run_stats.cvss_vectors_validated:,}")
    ctx.logger.print_info(f"   Total EPSS Misses : {run_stats.epss_misses:,}")
    ctx.logger.print_info(f"   Total Findings Rx Baseline Risk Adjustment: {baseline_risk_count:,}")

    total_cvss_resolutions = (
        run_stats.cvss_scanner_v3_used + run_stats.cvss_scanner_v2_used +
        run_stats.cvss_nvd_fallback + run_stats.cvss_score_only +
        run_stats.cvss_not_found + run_stats.cvss_no_cve_skipped
    )
    if total_cvss_resolutions > 0:
        ctx.logger.print_info("   CVSSVector Resolution Summary:")
        ctx.logger.print_info(f"      Scanner V3: {run_stats.cvss_scanner_v3_used:,} | Scanner V2: {run_stats.cvss_scanner_v2_used:,}")
        ctx.logger.print_info(f"      NVD Fallback: {run_stats.cvss_nvd_fallback:,} | Score Only: {run_stats.cvss_score_only:,}")
        ctx.logger.print_info(f"      Not Found: {run_stats.cvss_not_found:,} | No CVE: {run_stats.cvss_no_cve_skipped:,}")
        if run_stats.cvss_parse_errors > 0:
            ctx.logger.print_info(f"      Parse Errors: {run_stats.cvss_parse_errors:,} (check ERROR logs)")

    print("="*25 + "[Enrichment Summary End]" + "="*25)

    miss_logger.write_log()
