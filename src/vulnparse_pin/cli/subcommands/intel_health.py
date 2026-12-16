# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import Any, Dict, Optional, Set
from urllib.parse import quote as _url_quote

from vulnparse_pin.cli.args import parse_nvd_years_spec
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.utils.feed_cache import FeedCacheManager

_ALLOWED_SQLITE_TABLES = frozenset(
    {"nvd_records", "epss_records", "kev_records", "ghsa_cve_index", "osv_advisories"}
)

_INTEL_FEED_SQLITE_MAP: Dict[str, str] = {
    "nvd": "nvd_cache.sqlite3",
    "epss": "epss_cache.sqlite3",
    "kev": "kev_cache.sqlite3",
    "ghsa": "ghsa_cache.sqlite3",
    "osv": "osv_cache.sqlite3",
}

_INTEL_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


def _open_regular_ro_stream(path: Path) -> Any:
    """Open a regular file read-only without blocking on FIFOs or following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file refused: {path}")
        if os.name == "posix" and (st.st_mode & 0o444) == 0:
            raise PermissionError(f"File is not readable: {path}")
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _compute_file_sha256_ro(path: Path, pfh: Any = None) -> str:
    open_ro_fn = _cmd_attr("_open_regular_ro_stream", _open_regular_ro_stream)
    digest = sha256()
    if pfh is not None and hasattr(pfh, "open_for_read"):
        with pfh.open_for_read(path, mode="rb", label="SQLite Index", log=False) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    else:
        with open_ro_fn(path) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def _verify_sqlite_sig_ro(db_path: Path, sig_path: Path, pfh: Any = None) -> str:
    """Strictly read-only SQLite signature, FIFO/symlink, permission, and quick_check verification."""
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    open_ro_fn = _cmd_attr("_open_regular_ro_stream", _open_regular_ro_stream)
    compute_sha_fn = _cmd_attr("_compute_file_sha256_ro", _compute_file_sha256_ro)
    try:
        check_sym_fn(db_path, label="SQLite Index")
        for suffix in (".sig.json", "-wal", "-shm", "-journal"):
            sidecar = Path(f"{db_path}{suffix}")
            if os.path.lexists(str(sidecar)):
                check_sym_fn(sidecar, label=f"SQLite sidecar ({suffix})")
    except ValueError:
        return "symlink"

    try:
        st_db = os.lstat(db_path)
    except OSError:
        return "tampered"
    if stat.S_ISLNK(st_db.st_mode):
        return "symlink"
    if not stat.S_ISREG(st_db.st_mode):
        return "non-regular"
    if os.name == "posix":
        if bool(st_db.st_mode & stat.S_IWOTH):
            return "world-writable"
        if (st_db.st_mode & 0o444) == 0:
            return "unreadable"

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if os.path.lexists(str(sidecar)):
            try:
                st_sc = os.lstat(sidecar)
            except OSError:
                return "tampered"
            if stat.S_ISLNK(st_sc.st_mode):
                return "symlink"
            if not stat.S_ISREG(st_sc.st_mode):
                return "non-regular"
            if os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
                return "world-writable"
            return "unexpected-sidecar"

    if not os.path.lexists(str(sig_path)):
        return "no-signature"

    try:
        st_sig = os.lstat(sig_path)
    except OSError:
        return "tampered"
    if stat.S_ISLNK(st_sig.st_mode):
        return "symlink"
    if not stat.S_ISREG(st_sig.st_mode):
        return "non-regular"
    if os.name == "posix":
        if bool(st_sig.st_mode & stat.S_IWOTH):
            return "world-writable"
        if (st_sig.st_mode & 0o444) == 0:
            return "unreadable"

    try:
        if pfh is not None and hasattr(pfh, "open_for_read"):
            with pfh.open_for_read(sig_path, mode="r", encoding="utf-8", label="SQLite Signature", log=False) as fh:
                payload = json.load(fh)
        else:
            with open_ro_fn(sig_path) as fh:
                payload = json.loads(fh.read().decode("utf-8"))
        if not isinstance(payload, dict):
            return "tampered"

        mode = str(payload.get("mode", "sha256"))
        expected_sig = str(payload.get("signature", ""))
        expected_digest = str(payload.get("digest", ""))
        current_digest = compute_sha_fn(db_path, pfh=pfh)
        if not current_digest or not hmac.compare_digest(expected_digest, current_digest):
            return "tampered"

        secret_raw = os.getenv("VP_SQLITE_HMAC_KEY")
        if secret_raw:
            if mode != "hmac-sha256":
                return "tampered"
            expected_hmac = hmac.new(
                secret_raw.encode("utf-8"), current_digest.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            sig_ok = hmac.compare_digest(expected_sig, expected_hmac)
        else:
            if mode == "hmac-sha256":
                return "tampered"
            sig_ok = mode == "sha256" and hmac.compare_digest(expected_sig, current_digest)
        if not sig_ok:
            return "tampered"

        abs_db = os.path.abspath(str(db_path))
        if os.name == "nt":
            ro_uri = f"{Path(abs_db).as_uri()}?mode=ro"
        else:
            ro_uri = f"file:{_url_quote(abs_db)}?mode=ro"
        conn = sqlite3.connect(ro_uri, uri=True)
        try:
            conn.execute("PRAGMA query_only = ON")
            qc_row = conn.execute("PRAGMA quick_check").fetchone()
            if not qc_row or str(qc_row[0]).lower() != "ok":
                return "corrupt"
        finally:
            conn.close()
        return "valid"
    except (PermissionError, FilePermissionError, FilePathError) as exc:
        msg_l = str(exc).lower()
        if "symlink" in msg_l:
            return "symlink"
        if "not readable" in msg_l or "unreadable" in msg_l:
            return "unreadable"
        return "world-writable"
    except sqlite3.DatabaseError:
        return "corrupt"
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        if "non-regular" in str(exc).lower():
            return "non-regular"
        return "tampered"


def _verify_sqlite_caches_fail_closed(
    paths: AppPaths,
    *,
    skip_dbs: Optional[Set[str]] = None,
    allow_stale_sig: bool = False,
) -> None:
    """Verify existing threat-intel SQLite caches read-only and fail closed before runtime init."""
    verify_sig_fn = _cmd_attr("_verify_sqlite_sig_ro", _verify_sqlite_sig_ro)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    skipped = set(skip_dbs or ())
    _hard_fail_states = frozenset(
        {"symlink", "non-regular", "world-writable", "unreadable", "unexpected-sidecar"}
    )
    for sq_name in (
        "nvd_cache.sqlite3",
        "kev_cache.sqlite3",
        "epss_cache.sqlite3",
        "ghsa_cache.sqlite3",
        "osv_cache.sqlite3",
    ):
        if sq_name in skipped:
            continue
        sq_path = paths.cache_dir / sq_name
        if os.path.lexists(str(sq_path)):
            health = verify_sig_fn(sq_path, Path(f"{sq_path}.sig.json"))
            if health != "valid":
                if allow_stale_sig and health not in _hard_fail_states:
                    continue
                raise VppError(
                    f"Threat-intel SQLite cache integrity check failed for '{sq_name}': {health}",
                    exit_code=1,
                )
            continue
        for sfx in ("-wal", "-shm", "-journal"):
            sc = Path(f"{sq_path}{sfx}")
            if not os.path.lexists(str(sc)):
                continue
            try:
                check_sym_fn(sc, label=f"SQLite sidecar ({sfx})")
                st_sc = os.lstat(sc)
            except (ValueError, OSError):
                raise VppError(
                    f"Threat-intel SQLite cache integrity check failed for '{sq_name}': symlink",
                    exit_code=1,
                )
            if stat.S_ISLNK(st_sc.st_mode):
                reason = "symlink"
            elif not stat.S_ISREG(st_sc.st_mode):
                reason = "non-regular"
            elif os.name == "posix" and bool(st_sc.st_mode & stat.S_IWOTH):
                reason = "world-writable"
            else:
                reason = "unexpected-sidecar"
            raise VppError(
                f"Threat-intel SQLite cache integrity check failed for '{sq_name}': {reason}",
                exit_code=1,
            )

    if "vulncheck_euvd_cache.sqlite3" not in skipped:
        from vulnparse_pin.utils.vulncheck_euvd import DEFAULT_CACHE_FILENAME, VulnCheckEuvdCache

        vc_path = paths.cache_dir / DEFAULT_CACHE_FILENAME
        has_vc_or_sidecar = (
            os.path.lexists(str(vc_path))
            or os.path.lexists(f"{vc_path}.sig.json")
            or any(os.path.lexists(f"{vc_path}{sfx}") for sfx in ("-wal", "-shm", "-journal"))
        )
        if has_vc_or_sidecar:
            try:
                VulnCheckEuvdCache(cache_dir=paths.cache_dir, create_if_missing=False)
            except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(
                    f"Local VulnCheck/EUVD SQLite cache integrity or load failure ({vc_path}): {exc}",
                    exit_code=1,
                ) from exc


def _inspect_sqlite_health(
    db_path: Path, table_name: str, *, sig_fn: Any = None, pfh: Any = None
) -> Dict[str, Any]:
    if table_name not in _ALLOWED_SQLITE_TABLES:
        raise ValueError(f"Unsupported SQLite table name: {table_name}")

    verify_sig_fn = _cmd_attr("_verify_sqlite_sig_ro", _verify_sqlite_sig_ro)
    sig_path = Path(f"{db_path}.sig.json")
    try:
        st_db = os.lstat(db_path)
    except FileNotFoundError:
        return {"present": False, "health": "missing", "rows": 0, "path": str(db_path)}
    except OSError:
        return {"present": True, "health": "error", "rows": 0, "path": str(db_path)}

    if stat.S_ISLNK(st_db.st_mode):
        return {"present": True, "health": "symlink", "rows": 0, "path": str(db_path)}

    if callable(sig_fn):
        if not os.path.lexists(str(sig_path)):
            health = "no-signature"
        else:
            try:
                health = "valid" if sig_fn() else "tampered"
            except PermissionError:
                health = "world-writable"
            except Exception:
                health = "error"
    else:
        health = verify_sig_fn(db_path, sig_path, pfh=pfh)

    rows = 0
    if health == "valid":
        try:
            abs_db = os.path.abspath(str(db_path))
            if os.name == "nt":
                ro_uri = f"{Path(abs_db).as_uri()}?mode=ro"
            else:
                ro_uri = f"file:{_url_quote(abs_db)}?mode=ro"
            with closing(sqlite3.connect(ro_uri, uri=True)) as conn:
                conn.execute("PRAGMA query_only = ON")
                rows = int(conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0])
        except Exception:
            health = "corrupt"

    return {
        "present": True,
        "health": health,
        "rows": rows,
        "path": str(db_path),
        "updated_at": datetime.fromtimestamp(st_db.st_mtime, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
    }


def _check_feed_health(fc: FeedCacheManager, key: str) -> Dict[str, Any]:
    data_path, sha_path, _ = fc.resolve(key)
    if not os.path.lexists(str(data_path)):
        return {
            "present": False,
            "fresh": False,
            "health": "missing",
            "last_updated": None,
            "path": str(data_path),
        }
    if os.path.islink(str(data_path)) or (sha_path and os.path.islink(str(sha_path))):
        return {
            "present": True,
            "fresh": False,
            "health": "symlink",
            "last_updated": None,
            "path": str(data_path),
        }
    meta = fc.load_meta(key) or {}
    fresh = fc.is_fresh(key)
    had_sha_before = bool(sha_path and os.path.lexists(str(sha_path)))
    health = "valid"
    try:
        if hasattr(fc, "verify_feed_checksum_ro"):
            fc.verify_feed_checksum_ro(key)
        else:
            fc.ensure_feed_checksum(key, allow_regen=False)
    except PermissionError:
        health = "world-writable"
    except Exception as exc:
        if "symlink" in str(exc).lower():
            health = "symlink"
        else:
            health = "tampered" if had_sha_before else "missing-checksum"
    return {
        "present": True,
        "fresh": fresh,
        "health": health,
        "last_updated": meta.get("last_updated") or meta.get("created_at"),
        "path": str(data_path),
    }


def _parse_nvd_years(raw_years: Optional[str]) -> Optional[Set[int]]:
    """Parse --years (single year, range, or comma list) into a validated set of ints."""
    if raw_years is None:
        return None
    try:
        return parse_nvd_years_spec(raw_years)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=2) from exc


def _inspect_vulncheck_euvd_cache_status(
    cache_dir: Path,
    *,
    pfh: Optional[PermFileHandler] = None,
) -> Dict[str, Any]:
    """Read-only integrity and metadata inspection for VulnCheckEuvdCache (never creates files)."""
    from vulnparse_pin.utils.vulncheck_euvd import DEFAULT_CACHE_FILENAME, VulnCheckEuvdCache

    db_path = cache_dir / DEFAULT_CACHE_FILENAME
    sig_path = Path(f"{db_path}.sig.json")
    sidecar_paths = [Path(f"{db_path}{sfx}") for sfx in ("-wal", "-shm", "-journal")]
    has_orphan_sidecar = os.path.lexists(str(sig_path)) or any(
        os.path.lexists(str(sc)) for sc in sidecar_paths
    )
    if not os.path.lexists(str(db_path)) and not has_orphan_sidecar:
        return {
            "present": False,
            "path": str(db_path),
            "health": "missing",
            "rows": 0,
            "vulncheck_kev_count": 0,
            "euvd_count": 0,
            "euvd_exploited_count": 0,
        }
    try:
        if (
            db_path.is_symlink()
            or (os.path.lexists(str(sig_path)) and sig_path.is_symlink())
            or any(os.path.lexists(str(sc)) and sc.is_symlink() for sc in sidecar_paths)
        ):
            return {
                "present": True,
                "path": str(db_path),
                "health": "symlink",
                "rows": 0,
                "vulncheck_kev_count": 0,
                "euvd_count": 0,
                "euvd_exploited_count": 0,
            }
        cache = VulnCheckEuvdCache(cache_dir=cache_dir, pfh=pfh, create_if_missing=False)
        meta = cache.metadata()
        vc_rows = int(meta.get("vulncheck_kev_count") or 0)
        euvd_rows = int(meta.get("euvd_count") or 0)
        out = dict(meta)
        out["present"] = True
        out["path"] = str(db_path)
        out["health"] = "valid"
        out["rows"] = vc_rows + euvd_rows
        return out
    except (FilePathError, FilePermissionError, PermissionError, OSError, ValueError) as exc:
        msg_l = str(exc).lower()
        if "unreadable" in msg_l or "not readable" in msg_l:
            health = "unreadable"
        elif "journal/wal sidecar" in msg_l or "unexpected sqlite journal" in msg_l:
            health = "unexpected-sidecar"
        elif "world-writable" in msg_l or "group" in msg_l or "permission" in msg_l:
            health = "world-writable"
        elif "symlink" in msg_l:
            health = "symlink"
        elif "missing" in msg_l and "signature" in msg_l:
            health = "no-signature"
        elif any(k in msg_l for k in ("signature", "digest", "hmac", "mismatch", "tamper", "corrupt", "orphan")):
            health = "tampered"
        else:
            health = "error"
        return {
            "present": True,
            "path": str(db_path),
            "health": health,
            "rows": 0,
            "vulncheck_kev_count": 0,
            "euvd_count": 0,
            "euvd_exploited_count": 0,
            "error": str(exc),
        }
