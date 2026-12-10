# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Shared transactional governance deferral executor for MCP, GUI, and TUI."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable, ContextManager, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    DecisionsRegistry,
    atomic_write_yaml_bytes,
    locked_yaml_file,
    merge_decisions_registries,
    upsert_decision,
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import RuntimeConfigBundle
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import _table_exists, list_runs

DEFERRAL_SNAPSHOT_TABLES: Tuple[str, ...] = (
    "triage_decisions",
    "remediation_actions",
    "remediation_action_findings",
    "ledger_events",
)

_ALLOWED_SNAPSHOT_TABLES = frozenset(
    {
        "assets",
        "scores",
        "triage_decisions",
        "remediation_actions",
        "remediation_action_findings",
        "ledger_events",
    }
)
_ALLOWED_RUN_COLUMNS = frozenset({"decisions_sha256", "assets_sha256", "manifest_digest"})
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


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


@contextmanager
def acquire_decisions_lock(
    path: Union[Path, str],
    *,
    label: str = "Decisions Config",
    pfh: Optional[PermFileHandler] = None,
    lock_fn: Optional[Callable[..., ContextManager[Path]]] = None,
) -> Iterator[Path]:
    """Acquire an exclusive, fail-closed file lock for `decisions.yaml` routed through PFH."""
    if path is None:
        raise ValueError(f"{label} path must not be None.")
    raw_str = str(path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"{label} path must be a non-empty string without NUL bytes.")
    raw_path = Path(raw_str).expanduser()
    _check_no_symlinks_or_loops(raw_path, label=label)
    active_lock = lock_fn if lock_fn is not None else locked_yaml_file
    with active_lock(path, label=label, pfh=pfh) as locked_path:
        yield Path(locked_path)


def compute_file_sha256_pfh(
    pfh: PermFileHandler,
    path: Path,
    *,
    label: str = "Decisions Config",
) -> str:
    """Compute `sha256:<hex>` of a file via `PermFileHandler.open_for_read`."""
    digest = sha256()
    with pfh.open_for_read(path, mode="rb", label=label, log=False) as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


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

    if (
        os.name == "posix"
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.unlink in os.supports_dir_fd
    ):
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.open(str(raw_path.parent), dir_flags)
        try:
            st_at = os.stat(raw_path.name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISLNK(st_at.st_mode):
                raise FilePathError(f"Refusing to unlink symlink during rollback for {label}: {raw_path}")
            if not stat.S_ISREG(st_at.st_mode):
                raise FilePathError(
                    f"Refusing to unlink non-regular file during rollback for {label}: {raw_path}"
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
    os.unlink(raw_path)


def rollback_yaml_file_safely(
    path: Path,
    *,
    existed_before: bool,
    orig_bytes: Optional[bytes],
    pfh: Optional[PermFileHandler],
    label: str = "Decisions Config",
) -> None:
    """Atomically restore pre-existing YAML bytes or safely remove a newly created non-symlink file."""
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
    run_columns: Sequence[str] = ("decisions_sha256", "manifest_digest"),
    tables: Sequence[str] = DEFERRAL_SNAPSHOT_TABLES,
) -> DbRunSnapshot:
    """Capture an in-memory snapshot of `runs` metadata and per-run DuckDB tables."""
    valid_run_cols = tuple(_validate_sql_ident(col, allowed=_ALLOWED_RUN_COLUMNS) for col in run_columns)
    run_col_updates: Optional[Tuple[Tuple[str, ...], Tuple[Any, ...]]] = None
    if valid_run_cols:
        col_sql = ", ".join(valid_run_cols)
        snap_row = db.execute(
            f"SELECT {col_sql} FROM runs WHERE run_id = ?",
            [target_run_id],
        ).fetchone()
        if snap_row is not None:
            run_col_updates = (valid_run_cols, tuple(snap_row))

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
                set_clause = ", ".join(f"{col} = ?" for col in valid_cols)
                db.execute(
                    f"UPDATE runs SET {set_clause} WHERE run_id = ?",
                    [*upd_vals, snapshot.run_id],
                )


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


def execute_transactional_deferral(request: DeferralTxRequest) -> DeferralTxResult:
    """
    Execute an atomic, lock-protected deferral update across `decisions.yaml` and DuckDB.

    Invariants:
    - Acquires exclusive lock (`acquire_decisions_lock`) and confines all file I/O through `PermFileHandler`.
    - Captures pre-mutation YAML bytes and DuckDB run snapshots BEFORE calling `upsert_decision`.
    - Executes `upsert_decision`, inline `assets.yaml` merge, `TriageDecisionPass`, `RemediationPass`,
      `runs` metadata update, and hash-chained ledger append INSIDE the rollback `try` scope.
    - On any failure, atomically restores DuckDB and `decisions.yaml` (or safely unlinks newly created
      files only after PFH + `os.lstat` regular non-symlink verification).
    - Never swallows rollback failures: raises `RuntimeError` chaining both original and rollback errors.
    """
    decisions_pfh = request.decisions_pfh
    ctx_pfh = request.ctx_pfh if request.ctx_pfh is not None else decisions_pfh
    label = request.label or "Decisions Config"
    upsert_fn = request.upsert_fn if request.upsert_fn is not None else upsert_decision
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

    with acquire_decisions_lock(
        request.decisions_path,
        label=label,
        pfh=decisions_pfh,
        lock_fn=request.lock_fn,
    ) as locked_decisions:
        existed_before = os.path.lexists(str(locked_decisions))
        orig_bytes: Optional[bytes] = None
        if existed_before:
            with decisions_pfh.open_for_read(locked_decisions, mode="rb", label=label, log=False) as fh:
                orig_bytes = fh.read()

        inline_decisions = _resolve_inline_decisions(request)

        if request.db_opener is None:
            try:
                saved = upsert_fn(locked_decisions, request.entry, pfh=decisions_pfh, hold_lock=False)
                DecisionsRegistry.from_file(locked_decisions, pfh=decisions_pfh)
                decisions_sha256 = compute_file_sha256_pfh(decisions_pfh, locked_decisions, label=label)
            except Exception as orig_exc:
                try:
                    rollback_yaml_file_safely(
                        locked_decisions,
                        existed_before=existed_before,
                        orig_bytes=orig_bytes,
                        pfh=decisions_pfh,
                        label=label,
                    )
                except Exception as yaml_rb_exc:
                    raise RuntimeError(
                        f"Deferral failed ({orig_exc}) and rollback encountered error(s): "
                        f"decisions.yaml rollback failed: {yaml_rb_exc}"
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
            )

        with request.db_opener() as db:
            runs = list_runs(db)
            target_run_id: Optional[str] = None
            run_meta: Dict[str, Any] = {}
            if runs:
                target_run_id, run_meta = _resolve_run_id_in_tx(runs, request.requested_run_id)
            elif request.requested_run_id is not None and str(request.requested_run_id).strip():
                raise ValueError(f"Run '{request.requested_run_id}' does not exist in workspace.")

            db_snapshot: Optional[DbRunSnapshot] = None
            if runs and target_run_id is not None:
                db_snapshot = snapshot_db_run_state(db, target_run_id)

            ledger_appended = 0
            matched_findings_count = 0
            effective_statuses: Dict[str, int] = {}

            try:
                saved = upsert_fn(locked_decisions, request.entry, pfh=decisions_pfh, hold_lock=False)
                file_reg = DecisionsRegistry.from_file(locked_decisions, pfh=decisions_pfh)
                eff_reg = merge_decisions_registries(file_reg, inline_decisions) or file_reg
                decisions_sha256 = compute_file_sha256_pfh(decisions_pfh, locked_decisions, label=label)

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
                            reason_text = (
                                f"{request.ledger_component} recorded {saved['status']} decision '{saved['id']}' for "
                                f"{saved['cve_or_rule_id']} on '{saved['asset_pattern']}' "
                                f"(owner={saved.get('owner')})."
                            )

                        if callable(request.ledger_evidence_builder):
                            evidence = request.ledger_evidence_builder(saved, decisions_sha256)
                        else:
                            evidence = {
                                "decision_id": saved["id"],
                                "status": saved["status"],
                                "cve_or_rule_id": saved["cve_or_rule_id"],
                                "asset_pattern": saved["asset_pattern"],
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
            except Exception as orig_exc:
                rollback_errors: List[str] = []
                if db_snapshot is not None:
                    try:
                        restore_db_run_snapshot(db, db_snapshot)
                    except Exception as db_rb_exc:
                        rollback_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                try:
                    rollback_yaml_file_safely(
                        locked_decisions,
                        existed_before=existed_before,
                        orig_bytes=orig_bytes,
                        pfh=decisions_pfh,
                        label=label,
                    )
                except Exception as yaml_rb_exc:
                    rollback_errors.append(f"decisions.yaml rollback failed: {yaml_rb_exc}")
                if rollback_errors:
                    raise RuntimeError(
                        f"Deferral failed ({orig_exc}) and rollback encountered error(s): "
                        f"{'; '.join(rollback_errors)}"
                    ) from orig_exc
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
        )


__all__ = [
    "DEFERRAL_SNAPSHOT_TABLES",
    "DbRunSnapshot",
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
