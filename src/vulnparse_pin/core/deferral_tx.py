# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Shared transactional governance deferral executor for MCP, GUI, and TUI."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
import hmac
import inspect
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable, ContextManager, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    DecisionsRegistry,
    _prepare_decision_entry,
    _resolve_directory_decision_target,
    atomic_write_yaml_bytes,
    compute_yaml_target_sha256,
    locked_yaml_target,
    merge_decisions_registries,
    read_regular_yaml_bytes_safe,
    safe_unlink_lockfile_if_unheld,
    upsert_decision,
    upsert_decision_in_directory,
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import RuntimeConfigBundle
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.core.handoff import (
    _cleanup_missing_dirs,
    _collect_missing_dirs,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    open_dir_pinned_nofollow,
)
from vulnparse_pin.storage.repositories import _table_columns, _table_exists, list_runs

DEFERRAL_SNAPSHOT_TABLES: Tuple[str, ...] = (
    "triage_decisions",
    "remediation_actions",
    "remediation_action_findings",
    "ledger_events",
    "vex_statements",
)

_ALLOWED_SNAPSHOT_TABLES = frozenset(
    {
        "assets",
        "findings",
        "scores",
        "triage_decisions",
        "triage_runs",
        "remediation_actions",
        "remediation_action_findings",
        "remediation_handoffs",
        "ledger_events",
        "vex_statements",
    }
)
_ALLOWED_RUN_COLUMNS = frozenset(
    {"decisions_sha256", "assets_sha256", "manifest_digest", "vex_sha256"}
)
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")


class DeferralOccConflictError(ValueError):
    """Raised when an optimistic concurrency check (`expected_decisions_sha256`) fails."""

    def __init__(
        self,
        message: str,
        *,
        expected_sha256: Optional[str] = None,
        current_sha256: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.expected_sha256 = expected_sha256
        self.current_sha256 = current_sha256


def _normalize_occ_sha256_hex(raw: Any, *, field_name: str = "expected_decisions_sha256") -> str:
    """Validate and normalize an optional `sha256:`-prefixed SHA-256 digest to 64 lowercase hex chars."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"'{field_name}' must be a non-empty SHA-256 string when provided.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"'{field_name}' contains forbidden control characters.")
    cleaned = raw.strip()
    if cleaned.lower().startswith("sha256:"):
        cleaned = cleaned[7:]
    cleaned_low = cleaned.lower()
    if not _SHA256_HEX_RE.fullmatch(cleaned_low):
        raise ValueError(
            f"'{field_name}' must be a 64-character hex SHA-256 digest (optional 'sha256:' prefix)."
        )
    return cleaned_low


@dataclass(frozen=True)
class TableSnapshot:
    """In-memory snapshot of all rows for a single run_id in a DuckDB table."""

    table_name: str
    columns: Tuple[str, ...]
    rows: Tuple[Tuple[Any, ...], ...]
    existed_before: bool = True


@dataclass(frozen=True)
class DbRunSnapshot:
    """Pre-mutation snapshot of DuckDB run metadata and per-run tables for rollback."""

    run_id: str
    run_col_updates: Optional[Tuple[Tuple[str, ...], Tuple[Any, ...]]]
    table_snapshots: Tuple[TableSnapshot, ...]


@dataclass
class DeferralTxRequest:
    """Parameters and injectable hooks for an atomic YAML + DuckDB deferral transaction."""

    decisions_path: Path
    entry: Dict[str, Any]
    decisions_pfh: PermFileHandler
    ctx_pfh: Optional[PermFileHandler] = None
    db_opener: Optional[Callable[[], ContextManager[Any]]] = None
    requested_run_id: Optional[str] = None
    bundle: Optional[RuntimeConfigBundle] = None
    paths: Optional[AppPaths] = None
    profile_override: Optional[str] = None
    inline_decisions: Optional[DecisionsRegistry] = None
    inline_decisions_loader: Optional[Callable[[], Optional[DecisionsRegistry]]] = None
    logger: Optional[Any] = None
    label: str = "Decisions Config"
    ledger_component: str = "Triage"
    ledger_event_type: str = "DECISION_UPSERT"
    ledger_reason_text: Optional[Union[str, Callable[[Dict[str, Any]], str]]] = None
    ledger_evidence_builder: Optional[Callable[[Dict[str, Any], str], Dict[str, Any]]] = None
    lock_fn: Optional[Callable[..., ContextManager[Path]]] = None
    upsert_fn: Optional[Callable[..., Dict[str, Any]]] = None
    ledger_append_fn: Optional[Callable[[Any, str, Any], int]] = None
    db_record_fn: Optional[Callable[[Any, str, Path, Any, Dict[str, Any]], int]] = None
    triage_pass_cls: Optional[Any] = None
    remediation_pass_cls: Optional[Any] = None
    skip_passes_if_no_findings: bool = True
    expected_decisions_sha256: Optional[str] = None


@dataclass(frozen=True)
class DeferralTxResult:
    """Outcome of a completed transactional deferral update."""

    decision: Dict[str, Any]
    decisions_path: Path
    decisions_sha256: str
    run_id: Optional[str]
    ledger_event_type: str
    ledger_events_appended: int = 0
    matched_findings_count: int = 0
    effective_statuses: Dict[str, int] = field(default_factory=dict)
    written_fragment_path: Optional[Path] = None


def _lock_fn_accepts_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg_name:
            return True
    return False


def _lock_fn_accepts_is_dir(fn: Callable[..., Any]) -> bool:
    return _lock_fn_accepts_kwarg(fn, "is_dir")


@contextmanager
def acquire_decisions_lock(
    path: Union[Path, str],
    *,
    label: str = "Decisions Config",
    pfh: Optional[PermFileHandler] = None,
    lock_fn: Optional[Callable[..., ContextManager[Path]]] = None,
    is_dir: Optional[bool] = None,
    unlink_if_created_on_error: bool = False,
) -> Iterator[Path]:
    """Acquire an exclusive, fail-closed file/directory lock for `decisions.yaml` or `decisions.d/` routed through PFH."""
    if path is None:
        raise ValueError(f"{label} path must not be None.")
    raw_str = str(path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"{label} path must be a non-empty string without NUL bytes.")
    raw_path = Path(raw_str).expanduser()
    _check_no_symlinks_or_loops(raw_path, label=label)
    if is_dir is None:
        resolved_is_dir = False
        if os.path.lexists(str(raw_path)):
            st_raw = os.lstat(raw_path)
            if stat.S_ISLNK(st_raw.st_mode):
                raise FilePathError(f"Refusing symlink {label}: {raw_path}")
            if stat.S_ISDIR(st_raw.st_mode):
                resolved_is_dir = True
            elif not stat.S_ISREG(st_raw.st_mode):
                raise FilePathError(f"Refusing non-regular file for {label}: {raw_path}")
        elif raw_path.name.endswith(".d"):
            resolved_is_dir = True
    else:
        resolved_is_dir = bool(is_dir)
    active_lock = lock_fn if lock_fn is not None else locked_yaml_target
    call_kwargs: Dict[str, Any] = {"label": label, "pfh": pfh}
    if lock_fn is None or _lock_fn_accepts_is_dir(active_lock):
        call_kwargs["is_dir"] = resolved_is_dir
    if lock_fn is None or _lock_fn_accepts_kwarg(active_lock, "unlink_if_created_on_error"):
        call_kwargs["unlink_if_created_on_error"] = unlink_if_created_on_error
    with active_lock(path, **call_kwargs) as locked_path:
        yield Path(locked_path)


def compute_file_sha256_pfh(
    pfh: PermFileHandler,
    path: Path,
    *,
    label: str = "Decisions Config",
) -> str:
    """Compute `sha256:<hex>` of a single file (exact bytes) or overlay directory (canonical fragment manifest)."""
    return compute_yaml_target_sha256(path, label=label, pfh=pfh, prefixed=True)


def _validate_sql_ident(name: str, *, allowed: Optional[frozenset[str]] = None) -> str:
    if not isinstance(name, str) or not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    if allowed is not None and name not in allowed:
        raise ValueError(f"Disallowed SQL identifier: {name!r}")
    return name


def _safe_unlink_non_symlink(
    path: Path,
    *,
    pfh: Optional[PermFileHandler],
    label: str,
) -> None:
    """Unlink a newly created file only after PFH + `os.lstat` / `fstatat` confirm non-symlink regular file."""
    if path is None:
        raise ValueError(f"{label} path must not be None.")
    raw_path = Path(path)
    if not os.path.lexists(str(raw_path)):
        return

    _check_no_symlinks_or_loops(raw_path, label=label)
    if pfh is not None:
        raw_path = Path(
            pfh.ensure_writable_file(
                raw_path,
                label=label,
                create_parents=False,
                overwrite=True,
                log=False,
            )
        )

    st = os.lstat(raw_path)
    if stat.S_ISLNK(st.st_mode):
        raise FilePathError(f"Refusing to unlink symlink during rollback for {label}: {raw_path}")
    if not stat.S_ISREG(st.st_mode):
        raise FilePathError(f"Refusing to unlink non-regular file during rollback for {label}: {raw_path}")
    if os.name == "posix" and stat.S_ISREG(st.st_mode) and int(getattr(st, "st_nlink", 1)) > 1:
        raise FilePathError(
            f"Refusing to unlink hardlinked regular file during rollback for {label} "
            f"(st_nlink={st.st_nlink}): {raw_path}"
        )

    if (
        os.name == "posix"
        and _dir_fd_supported(os.lstat)
        and _dir_fd_supported(os.unlink)
    ):
        dir_fd = open_dir_pinned_nofollow(
            raw_path.parent, label=f"{label} parent", error_cls=FilePathError
        )
        try:
            st_at = os.lstat(raw_path.name, dir_fd=dir_fd)
            if stat.S_ISLNK(st_at.st_mode):
                raise FilePathError(f"Refusing to unlink symlink during rollback for {label}: {raw_path}")
            if not stat.S_ISREG(st_at.st_mode):
                raise FilePathError(
                    f"Refusing to unlink non-regular file during rollback for {label}: {raw_path}"
                )
            if (st_at.st_dev, st_at.st_ino) != (st.st_dev, st.st_ino):
                raise FilePathError(
                    f"Concurrent file replacement detected before rollback unlink for {label}: {raw_path}"
                )
            if int(getattr(st_at, "st_nlink", 1)) > 1:
                raise FilePathError(
                    f"Refusing to unlink hardlinked regular file during rollback for {label} "
                    f"(st_nlink={st_at.st_nlink}): {raw_path}"
                )
            os.unlink(raw_path.name, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        return

    # Non-POSIX fallback: re-verify lstat right before unlink
    st_again = os.lstat(raw_path)
    if stat.S_ISLNK(st_again.st_mode):
        raise FilePathError(f"Refusing to unlink symlink during rollback for {label}: {raw_path}")
    if not stat.S_ISREG(st_again.st_mode):
        raise FilePathError(f"Refusing to unlink non-regular file during rollback for {label}: {raw_path}")
    if (st_again.st_dev, st_again.st_ino) != (st.st_dev, st.st_ino):
        raise FilePathError(
            f"Concurrent file replacement detected before rollback unlink for {label}: {raw_path}"
        )
    if os.name == "posix" and int(getattr(st_again, "st_nlink", 1)) > 1:
        raise FilePathError(
            f"Refusing to unlink hardlinked regular file during rollback for {label} "
            f"(st_nlink={st_again.st_nlink}): {raw_path}"
        )
    os.unlink(raw_path)


def _capture_parent_dir_identity(path: Path) -> Optional[Tuple[int, int]]:
    if os.name != "posix":
        return None
    try:
        st_p = os.lstat(str(path.parent))
    except OSError:
        return None
    if stat.S_ISLNK(st_p.st_mode):
        from vulnparse_pin.io.pfhandler import _is_trusted_darwin_root_symlink

        darwin_p = _is_trusted_darwin_root_symlink(path.parent, st_p)
        if darwin_p is None:
            return None
        try:
            st_p = os.lstat(str(darwin_p))
        except OSError:
            return None
    if not stat.S_ISDIR(st_p.st_mode):
        return None
    return (int(st_p.st_dev), int(st_p.st_ino))


def _parent_identity_matches(path: Path, expected_parent_identity: Optional[Tuple[int, int]]) -> bool:
    if expected_parent_identity is None:
        return True
    cur_ident = _capture_parent_dir_identity(path)
    return cur_ident == expected_parent_identity


def rollback_yaml_file_safely(
    path: Path,
    *,
    existed_before: bool,
    orig_bytes: Optional[bytes],
    pfh: Optional[PermFileHandler],
    label: str = "Decisions Config",
    expected_parent_identity: Optional[Tuple[int, int]] = None,
) -> None:
    """Atomically restore pre-existing YAML bytes or safely remove a newly created non-symlink file."""
    if not _parent_identity_matches(path, expected_parent_identity):
        raise FilePathError(
            f"Refusing rollback because parent directory changed for {label}: {path.parent}"
        )
    if existed_before:
        if orig_bytes is None:
            raise RuntimeError(f"Cannot roll back pre-existing {label}: original byte snapshot is missing.")
        atomic_write_yaml_bytes(
            path,
            orig_bytes,
            label=label,
            pfh=pfh,
        )
        return
    _safe_unlink_non_symlink(path, pfh=pfh, label=label)


def snapshot_db_run_state(
    db: Any,
    target_run_id: str,
    *,
    run_columns: Sequence[str] = ("decisions_sha256", "manifest_digest", "vex_sha256"),
    tables: Sequence[str] = DEFERRAL_SNAPSHOT_TABLES,
) -> DbRunSnapshot:
    """Capture an in-memory snapshot of `runs` metadata and per-run DuckDB tables."""
    valid_run_cols = tuple(_validate_sql_ident(col, allowed=_ALLOWED_RUN_COLUMNS) for col in run_columns)
    run_col_updates: Optional[Tuple[Tuple[str, ...], Tuple[Any, ...]]] = None
    if valid_run_cols:
        existing_run_cols = _table_columns(db.conn, "runs") if _table_exists(db.conn, "runs") else set()
        select_cols = tuple(col for col in valid_run_cols if col in existing_run_cols)
        if select_cols:
            col_sql = ", ".join(select_cols)
            snap_row = db.execute(
                f"SELECT {col_sql} FROM runs WHERE run_id = ?",
                [target_run_id],
            ).fetchone()
            if snap_row is not None:
                run_col_updates = (select_cols, tuple(snap_row))

    table_snaps: List[TableSnapshot] = []
    for raw_tbl in tables:
        tbl = _validate_sql_ident(raw_tbl, allowed=_ALLOWED_SNAPSHOT_TABLES)
        if _table_exists(db.conn, tbl):
            cur = db.execute(f"SELECT * FROM {tbl} WHERE run_id = ?", [target_run_id])
            cols = tuple(_validate_sql_ident(d[0]) for d in (cur.description or ()))
            rows = tuple(tuple(r) for r in cur.fetchall())
            table_snaps.append(TableSnapshot(table_name=tbl, columns=cols, rows=rows, existed_before=True))
        else:
            table_snaps.append(TableSnapshot(table_name=tbl, columns=(), rows=(), existed_before=False))

    return DbRunSnapshot(
        run_id=target_run_id,
        run_col_updates=run_col_updates,
        table_snapshots=tuple(table_snaps),
    )


def restore_db_run_snapshot(db: Any, snapshot: DbRunSnapshot) -> None:
    """Atomically restore snapshotted DuckDB run metadata and per-run tables inside one transaction."""
    with db.transaction():
        # Delete in reverse dependency order (e.g. child remediation_action_findings before remediation_actions)
        for snap in reversed(snapshot.table_snapshots):
            tbl = _validate_sql_ident(snap.table_name, allowed=_ALLOWED_SNAPSHOT_TABLES)
            if _table_exists(db.conn, tbl):
                db.execute(f"DELETE FROM {tbl} WHERE run_id = ?", [snapshot.run_id])

        # Re-insert in forward order
        for snap in snapshot.table_snapshots:
            tbl = _validate_sql_ident(snap.table_name, allowed=_ALLOWED_SNAPSHOT_TABLES)
            if snap.existed_before and snap.columns and snap.rows and _table_exists(db.conn, tbl):
                cols = tuple(_validate_sql_ident(c) for c in snap.columns)
                qmarks = ", ".join(["?"] * len(cols))
                col_list = ", ".join(cols)
                db.conn.executemany(
                    f"INSERT INTO {tbl} ({col_list}) VALUES ({qmarks})",
                    list(snap.rows),
                )

        if snapshot.run_col_updates is not None:
            upd_cols, upd_vals = snapshot.run_col_updates
            if upd_cols:
                valid_cols = tuple(_validate_sql_ident(c, allowed=_ALLOWED_RUN_COLUMNS) for c in upd_cols)
                existing_run_cols = _table_columns(db.conn, "runs") if _table_exists(db.conn, "runs") else set()
                filtered_pairs = [
                    (col, val) for col, val in zip(valid_cols, upd_vals) if col in existing_run_cols
                ]
                if filtered_pairs:
                    set_clause = ", ".join(f"{col} = ?" for col, _ in filtered_pairs)
                    db.execute(
                        f"UPDATE runs SET {set_clause} WHERE run_id = ?",
                        [*[val for _, val in filtered_pairs], snapshot.run_id],
                    )


def restore_db_run_snapshot_from_path(
    db_cls: Any,
    db_path: Path,
    snapshot: Optional[DbRunSnapshot],
) -> None:
    """Open ``db_path`` read-write and restore ``snapshot`` inside one transaction."""
    if snapshot is None:
        return
    with db_cls(db_path, read_only=False) as rb_db:
        restore_db_run_snapshot(rb_db, snapshot)


def _resolve_run_id_in_tx(
    runs: List[Dict[str, Any]],
    requested_run_id: Optional[str],
) -> Tuple[str, Dict[str, Any]]:
    if not runs:
        raise ValueError("No runs recorded in DuckDB workspace.")
    if requested_run_id is not None and str(requested_run_id).strip():
        target = str(requested_run_id).strip()
        for run in runs:
            if run.get("run_id") == target:
                return target, run
        raise ValueError(f"Run '{target}' does not exist in workspace.")
    selected = next((r for r in runs if int(r.get("finding_count") or 0) > 0), runs[0])
    return str(selected["run_id"]), selected


def _resolve_inline_decisions(request: DeferralTxRequest) -> Optional[DecisionsRegistry]:
    if request.inline_decisions is not None:
        return request.inline_decisions
    if callable(request.inline_decisions_loader):
        return request.inline_decisions_loader()
    return None


@contextmanager
def _cleanup_new_lock_and_dirs_on_error(
    target_path: Path,
    *,
    is_dir: bool,
    label: str,
    unlink_lock_after_release: bool = False,
) -> Iterator[None]:
    """Capture missing parent dirs (and optional post-release lock cleanup for custom lock_fn); never swallow security errors."""
    raw_p = Path(str(target_path)).expanduser()
    missing_dirs = _collect_missing_dirs(raw_p if is_dir else raw_p.parent)
    lock_path = (raw_p / ".vpp.lock") if is_dir else (raw_p.parent / f".{raw_p.name}.lock")
    lock_existed_before = os.path.lexists(str(lock_path))
    try:
        yield
    except BaseException as orig_exc:
        cleanup_errs: List[str] = []
        if unlink_lock_after_release and not lock_existed_before and os.path.lexists(str(lock_path)):
            try:
                safe_unlink_lockfile_if_unheld(lock_path, label=label)
            except Exception as exc:
                cleanup_errs.append(f"lockfile rollback failed: {exc}")
        try:
            _cleanup_missing_dirs(missing_dirs)
        except Exception as dir_exc:
            cleanup_errs.append(f"directory rollback failed: {dir_exc}")
        if cleanup_errs:
            raise RuntimeError(
                f"Operation failed ({orig_exc}); {'; '.join(cleanup_errs)}"
            ) from orig_exc
        raise


def execute_transactional_deferral(request: DeferralTxRequest) -> DeferralTxResult:
    """
    Execute an atomic, lock-protected deferral update across `decisions.yaml` (or `decisions.d/`) and DuckDB.

    Invariants:
    - Acquires exclusive lock (`acquire_decisions_lock`) and confines all file I/O through `PermFileHandler`.
    - Enforces optimistic concurrency (`expected_decisions_sha256`) inside the exclusive lock BEFORE any write.
    - Captures pre-mutation YAML bytes (for single file or the exact target fragment in `decisions.d/`) and
      DuckDB run snapshots BEFORE calling the upserter.
    - Executes upsert, full merged `DecisionsRegistry.from_file` validation, inline `assets.yaml`/`assets.d/`
      merge, `TriageDecisionPass`, `RemediationPass`, `runs` metadata update, and hash-chained ledger append
      INSIDE the rollback `try` scope.
    - On any failure, atomically restores DuckDB and the mutated YAML file/fragment (or safely unlinks newly
      created files only after PFH + `os.lstat` regular non-symlink verification).
    - Never swallows rollback failures: raises `RuntimeError` chaining both original and rollback errors.
    """
    expected_hex: Optional[str] = None
    expected_prefixed: Optional[str] = None
    if request.expected_decisions_sha256 is not None:
        expected_hex = _normalize_occ_sha256_hex(
            request.expected_decisions_sha256,
            field_name="expected_decisions_sha256",
        )
        expected_prefixed = f"sha256:{expected_hex}"

    decisions_pfh = request.decisions_pfh
    ctx_pfh = request.ctx_pfh if request.ctx_pfh is not None else decisions_pfh
    label = request.label or "Decisions Config"
    triage_pass_cls = request.triage_pass_cls if request.triage_pass_cls is not None else TriageDecisionPass
    remediation_pass_cls = (
        request.remediation_pass_cls if request.remediation_pass_cls is not None else RemediationPass
    )
    ledger_append_fn = (
        request.ledger_append_fn
        if request.ledger_append_fn is not None
        else _append_rechained_ledger_events_to_db
    )
    logger = request.logger if request.logger is not None else ctx_pfh.logger

    raw_dec_path = Path(str(request.decisions_path)).expanduser()
    resolved_is_dir = False
    if os.path.lexists(str(raw_dec_path)):
        st_init = os.lstat(raw_dec_path)
        if not stat.S_ISLNK(st_init.st_mode) and stat.S_ISDIR(st_init.st_mode):
            resolved_is_dir = True
    elif raw_dec_path.name.endswith(".d"):
        resolved_is_dir = True

    if expected_hex is not None and not os.path.lexists(str(raw_dec_path)):
        raise DeferralOccConflictError(
            f"Optimistic concurrency conflict on {label}: expected {expected_prefixed}, "
            "current on-disk digest is absent.",
            expected_sha256=expected_prefixed,
            current_sha256=None,
        )

    custom_lock_lacks_inlock_unlink = (
        request.lock_fn is not None
        and not _lock_fn_accepts_kwarg(request.lock_fn, "unlink_if_created_on_error")
    )
    outer_cleanup_ctx: ContextManager[Any] = (
        _cleanup_new_lock_and_dirs_on_error(
            raw_dec_path,
            is_dir=resolved_is_dir,
            label=label,
            unlink_lock_after_release=True,
        )
        if custom_lock_lacks_inlock_unlink
        else nullcontext()
    )
    with (
        outer_cleanup_ctx,
        acquire_decisions_lock(
            request.decisions_path,
            label=label,
            pfh=decisions_pfh,
            lock_fn=request.lock_fn,
            unlink_if_created_on_error=True,
        ) as locked_decisions,
    ):
        target_is_dir = False
        if os.path.lexists(str(locked_decisions)):
            st_target = os.lstat(locked_decisions)
            if stat.S_ISLNK(st_target.st_mode):
                raise FilePathError(f"Refusing symlink {label}: {locked_decisions}")
            if stat.S_ISDIR(st_target.st_mode):
                target_is_dir = True
            elif not stat.S_ISREG(st_target.st_mode):
                raise FilePathError(f"Refusing non-regular file for {label}: {locked_decisions}")

        if expected_hex is not None:
            current_prefixed: Optional[str] = None
            if target_is_dir or os.path.lexists(str(locked_decisions)):
                current_prefixed = compute_file_sha256_pfh(decisions_pfh, locked_decisions, label=label)
            current_hex = current_prefixed[7:].lower() if current_prefixed else None
            if current_hex is None or not hmac.compare_digest(expected_hex, current_hex):
                raise DeferralOccConflictError(
                    f"Optimistic concurrency conflict on {label}: expected {expected_prefixed}, "
                    f"current on-disk digest is {current_prefixed or 'absent'}.",
                    expected_sha256=expected_prefixed,
                    current_sha256=current_prefixed,
                )

        if target_is_dir:
            prepared_entry = _prepare_decision_entry(request.entry, generate_id_if_omitted=True)
            rollback_target, _ = _resolve_directory_decision_target(
                locked_decisions,
                prepared_entry["id"],
                pfh=decisions_pfh,
            )
        else:
            rollback_target = locked_decisions

        existed_before = os.path.lexists(str(rollback_target))
        orig_parent_identity = _capture_parent_dir_identity(rollback_target)
        orig_bytes: Optional[bytes] = None
        if existed_before:
            orig_bytes = read_regular_yaml_bytes_safe(
                rollback_target,
                label=label,
                pfh=decisions_pfh,
            )

        def _perform_upsert() -> Tuple[Dict[str, Any], Optional[Path]]:
            if target_is_dir:
                if request.upsert_fn is None or request.upsert_fn is upsert_decision:
                    frag_path, saved_entry = upsert_decision_in_directory(
                        locked_decisions,
                        request.entry,
                        pfh=decisions_pfh,
                        hold_lock=False,
                    )
                    return saved_entry, frag_path
                custom_res = request.upsert_fn(
                    rollback_target,
                    request.entry,
                    pfh=decisions_pfh,
                    hold_lock=False,
                )
                if isinstance(custom_res, tuple) and len(custom_res) == 2 and isinstance(custom_res[1], dict):
                    return custom_res[1], Path(custom_res[0])
                return custom_res, rollback_target
            active_upsert = request.upsert_fn if request.upsert_fn is not None else upsert_decision
            return active_upsert(locked_decisions, request.entry, pfh=decisions_pfh, hold_lock=False), None

        inline_decisions = _resolve_inline_decisions(request)

        if request.db_opener is None:
            yaml_mutated = False
            try:
                saved, written_fragment_path = _perform_upsert()
                yaml_mutated = True
                _, decisions_sha256 = DecisionsRegistry.from_file_with_sha256(
                    locked_decisions,
                    pfh=decisions_pfh,
                    prefixed=True,
                )
            except BaseException as orig_exc:
                if yaml_mutated or _parent_identity_matches(rollback_target, orig_parent_identity):
                    try:
                        rollback_yaml_file_safely(
                            rollback_target,
                            existed_before=existed_before,
                            orig_bytes=orig_bytes,
                            pfh=decisions_pfh,
                            label=label,
                            expected_parent_identity=orig_parent_identity,
                        )
                    except Exception as yaml_rb_exc:
                        raise RuntimeError(
                            f"Deferral failed ({orig_exc}) and rollback encountered error(s): "
                            f"{rollback_target.name} rollback failed: {yaml_rb_exc}"
                        ) from orig_exc
                raise

            return DeferralTxResult(
                decision=saved,
                decisions_path=locked_decisions,
                decisions_sha256=decisions_sha256,
                run_id=None,
                ledger_event_type=request.ledger_event_type,
                ledger_events_appended=0,
                matched_findings_count=0,
                effective_statuses={},
                written_fragment_path=written_fragment_path,
            )

        target_run_id: Optional[str] = None
        db_snapshot: Optional[DbRunSnapshot] = None
        ledger_appended = 0
        matched_findings_count = 0
        effective_statuses: Dict[str, int] = {}
        written_fragment_path: Optional[Path] = None
        yaml_mutated = False
        rolled_back = False

        try:
            with request.db_opener() as db:
                runs = list_runs(db)
                run_meta: Dict[str, Any] = {}
                if runs:
                    target_run_id, run_meta = _resolve_run_id_in_tx(runs, request.requested_run_id)
                elif request.requested_run_id is not None and str(request.requested_run_id).strip():
                    raise ValueError(f"Run '{request.requested_run_id}' does not exist in workspace.")

                if runs and target_run_id is not None:
                    db_snapshot = snapshot_db_run_state(db, target_run_id)

                try:
                    saved, written_fragment_path = _perform_upsert()
                    yaml_mutated = True
                    file_reg, decisions_sha256 = DecisionsRegistry.from_file_with_sha256(
                        locked_decisions,
                        pfh=decisions_pfh,
                        prefixed=True,
                    )
                    eff_reg = merge_decisions_registries(file_reg, inline_decisions) or file_reg

                    if runs and target_run_id is not None:
                        if request.bundle is None or request.paths is None:
                            raise RuntimeError(
                                "RuntimeConfigBundle and AppPaths are required when updating a DuckDB run."
                            )
                        effective_profile = (
                            request.profile_override
                            or run_meta.get("profile")
                            or getattr(request.bundle.triage_policy, "default_profile", None)
                            or "default"
                        )
                        ledger = LedgerService()
                        services = Services(
                            db=db,
                            run_id=target_run_id,
                            decisions_registry=eff_reg,
                            ledger=ledger,
                        )
                        ctx = RunContext(
                            paths=request.paths,
                            pfh=ctx_pfh,
                            logger=logger,
                            services=services,
                            db=db,
                            run_id=target_run_id,
                            decisions_registry=eff_reg,
                        )

                        if request.db_record_fn is None:
                            with db.transaction():
                                db.execute(
                                    "UPDATE runs SET decisions_sha256 = ?, manifest_digest = NULL WHERE run_id = ?",
                                    [decisions_sha256, target_run_id],
                                )

                        f_count_row = db.execute(
                            "SELECT COUNT(*) FROM findings WHERE run_id = ?",
                            [target_run_id],
                        ).fetchone()
                        f_count = int((f_count_row[0] if f_count_row else 0) or 0)
                        if f_count > 0 or not request.skip_passes_if_no_findings:
                            triage_pass_cls(
                                request.bundle.triage_policy,
                                profile=effective_profile,
                                decisions_registry=eff_reg,
                            ).run(ctx)
                            remediation_pass_cls().run(ctx)

                        if request.db_record_fn is not None:
                            ledger_appended = int(
                                request.db_record_fn(db, target_run_id, locked_decisions, ctx, saved) or 0
                            )
                        else:
                            if callable(request.ledger_reason_text):
                                reason_text = request.ledger_reason_text(saved)
                            elif isinstance(request.ledger_reason_text, str) and request.ledger_reason_text:
                                reason_text = request.ledger_reason_text
                            else:
                                asset_label = saved.get("asset_pattern") or saved.get("asset_id") or ""
                                reason_text = (
                                    f"{request.ledger_component} recorded {saved['status']} decision '{saved['id']}' for "
                                    f"{saved['cve_or_rule_id']} on '{asset_label}' "
                                    f"(owner={saved.get('owner')})."
                                )

                            if callable(request.ledger_evidence_builder):
                                evidence = request.ledger_evidence_builder(saved, decisions_sha256)
                            else:
                                evidence = {
                                    "decision_id": saved["id"],
                                    "status": saved["status"],
                                    "cve_or_rule_id": saved["cve_or_rule_id"],
                                    "asset_pattern": saved.get("asset_pattern"),
                                    "owner": saved.get("owner"),
                                    "expires_at": saved.get("expires_at"),
                                    "assumptions": saved.get("assumptions"),
                                    "decisions_sha256": decisions_sha256,
                                }

                            ledger.append_event(
                                component=request.ledger_component,
                                event_type=request.ledger_event_type,
                                subject_ref=f"decision:{saved['id']}",
                                reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                reason_text=reason_text,
                                evidence=evidence,
                            )
                            ledger_appended = int(ledger_append_fn(db, target_run_id, ctx) or 0)

                        if _table_exists(db.conn, "triage_decisions"):
                            stat_rows = db.execute(
                                """
                                SELECT LOWER(TRIM(COALESCE(decision_status, 'active'))), COUNT(*)
                                FROM triage_decisions
                                WHERE run_id = ? AND decision_id = ?
                                GROUP BY 1
                                """,
                                [target_run_id, saved["id"]],
                            ).fetchall()
                            for st_name, st_cnt in stat_rows:
                                c_val = int(st_cnt or 0)
                                effective_statuses[str(st_name)] = c_val
                                matched_findings_count += c_val
                except BaseException as orig_exc:
                    rollback_errors: List[str] = []
                    if db_snapshot is not None:
                        try:
                            restore_db_run_snapshot(db, db_snapshot)
                        except Exception as db_rb_exc:
                            rollback_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                    if yaml_mutated or _parent_identity_matches(rollback_target, orig_parent_identity):
                        try:
                            rollback_yaml_file_safely(
                                rollback_target,
                                existed_before=existed_before,
                                orig_bytes=orig_bytes,
                                pfh=decisions_pfh,
                                label=label,
                                expected_parent_identity=orig_parent_identity,
                            )
                        except Exception as yaml_rb_exc:
                            rollback_errors.append(f"{rollback_target.name} rollback failed: {yaml_rb_exc}")
                    rolled_back = True
                    if rollback_errors:
                        raise RuntimeError(
                            f"Deferral failed ({orig_exc}) and rollback encountered error(s): "
                            f"{'; '.join(rollback_errors)}"
                        ) from orig_exc
                    raise
        except BaseException as close_exc:
            if not rolled_back and (db_snapshot is not None or yaml_mutated):
                close_rb_errors: List[str] = []
                if db_snapshot is not None:
                    try:
                        with request.db_opener() as rb_db:
                            restore_db_run_snapshot(rb_db, db_snapshot)
                    except Exception as db_rb_exc:
                        close_rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                if yaml_mutated or _parent_identity_matches(rollback_target, orig_parent_identity):
                    try:
                        rollback_yaml_file_safely(
                            rollback_target,
                            existed_before=existed_before,
                            orig_bytes=orig_bytes,
                            pfh=decisions_pfh,
                            label=label,
                            expected_parent_identity=orig_parent_identity,
                        )
                    except Exception as yaml_rb_exc:
                        close_rb_errors.append(f"{rollback_target.name} rollback failed: {yaml_rb_exc}")
                if close_rb_errors:
                    raise RuntimeError(
                        f"Deferral DB close failed ({close_exc}) and rollback encountered error(s): "
                        f"{'; '.join(close_rb_errors)}"
                    ) from close_exc
            raise

        return DeferralTxResult(
            decision=saved,
            decisions_path=locked_decisions,
            decisions_sha256=decisions_sha256,
            run_id=target_run_id,
            ledger_event_type=request.ledger_event_type,
            ledger_events_appended=ledger_appended,
            matched_findings_count=matched_findings_count,
            effective_statuses=effective_statuses,
            written_fragment_path=written_fragment_path,
        )


__all__ = [
    "DEFERRAL_SNAPSHOT_TABLES",
    "DbRunSnapshot",
    "DeferralOccConflictError",
    "DeferralTxRequest",
    "DeferralTxResult",
    "TableSnapshot",
    "acquire_decisions_lock",
    "compute_file_sha256_pfh",
    "execute_transactional_deferral",
    "restore_db_run_snapshot",
    "rollback_yaml_file_safely",
    "snapshot_db_run_state",
]
