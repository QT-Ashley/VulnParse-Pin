# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""CLI subcommand #14: ``vpp triage {plan,pack,verify}`` for BOD 26-04 3-Day Forensic Triage."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import duckdb

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import authorize_output_dir
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _is_db_path_writable,
)
from vulnparse_pin.cli.subcommands.triage_pack_verify_cmd import (
    _load_custom_playbooks,
    _record_triage_evidence_to_db,
    _resolve_triage_mac_bytes,
    _run_triage_pack,
    _sanitize_path_segment,
)
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import (
    restore_db_run_snapshot,
    restore_db_run_snapshot_from_path,
    snapshot_db_run_state,
)
from vulnparse_pin.core.handoff import (
    _cleanup_shared_missing_dirs,
    _collect_missing_dirs,
    _snapshot_existing_regular_bytes,
    assert_dir_write_targets_within_snapshot_cap,
    restore_preexisting_regular_file_strict,
    rollback_pack_fs_target_strict,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    _table_exists,
    list_runs,
    save_triage_run,
)
from vulnparse_pin.triage import (
    build_triage_plan,
    verify_triage_evidence_bundle,
    write_triage_plan_kit,
)
from vulnparse_pin.triage.playbook_loader import safe_read_regular_bytes

_MAX_HANDOFF_JSON_BYTES = 16 * 1024 * 1024
_MAX_PLAN_JSON_BYTES = 16 * 1024 * 1024


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token}")


def _load_plan_for_pack(
    plan_ref: str,
    *,
    db_arg: Optional[str],
    pfh: Any,
    auth_db_fn: Any,
    db_cls: Any,
    triage_id_re: Any,
    get_triage_run_fn: Any,
) -> Dict[str, Any]:
    ref_str = str(plan_ref).strip()
    cand = Path(ref_str).expanduser()
    if os.path.lexists(str(cand)):
        try:
            raw_bytes = safe_read_regular_bytes(
                cand,
                max_bytes=_MAX_PLAN_JSON_BYTES,
                label="triage_plan.json",
                pfh=pfh,
            )
            parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_non_finite_json)
        except Exception as exc:
            raise VppError(f"Failed to read --plan file '{cand}': {exc}", exit_code=1) from exc
        if not isinstance(parsed, dict):
            raise VppError(f"--plan file '{cand}' must contain a JSON object.", exit_code=1)
        return parsed

    if triage_id_re.fullmatch(ref_str):
        if not db_arg:
            raise VppError(
                f"--plan '{ref_str}' looks like a triage_id; pass --db <workspace.vpp.db> to resolve it.",
                exit_code=2,
            )
        ro_db_path = auth_db_fn(pfh, db_arg, read_only=True)
        get_tr_fn = _cmd_attr("get_triage_run", get_triage_run_fn)
        try:
            with db_cls(ro_db_path, read_only=True) as ro_db:
                row = get_tr_fn(ro_db, triage_id=ref_str)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to load triage_id '{ref_str}' from '{ro_db_path}': {exc}", exit_code=1) from exc
        if row is None or not isinstance(row.get("plan"), dict):
            raise VppError(f"Triage plan '{ref_str}' not found in DuckDB '{ro_db_path}'.", exit_code=1)
        return dict(row["plan"])

    raise VppError(f"--plan target does not exist and is not a valid triage_id: {ref_str}", exit_code=1)


def _validate_triage_backfill_targets(
    rw_db: Any,
    *,
    run_id: str,
    triage_id: str,
    plan: Dict[str, Any],
    manifest: Dict[str, Any],
) -> None:
    """Validate run_id and every (asset_id, finding_id) target exist in DuckDB before CLI backfill."""
    plan_run_id = str(plan.get("run_id") or "").strip()
    plan_tid = str(plan.get("triage_id") or "").strip()
    if plan_run_id != run_id or plan_tid != triage_id:
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            f"sealed plan metadata (triage_id={plan_tid!r}, run_id={plan_run_id!r}) disagrees with manifest.",
            exit_code=1,
        )
    run_row = rw_db.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [run_id]).fetchone()
    if run_row is None:
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}': run_id '{run_id}' does not exist in DuckDB.",
            exit_code=1,
        )
    raw_targets = plan.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): sealed plan has no targets.",
            exit_code=1,
        )
    target_pairs: Set[Tuple[str, str]] = set()
    plan_aids: Set[str] = set()
    plan_fids: Set[str] = set()
    for tgt in raw_targets:
        if not isinstance(tgt, dict):
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}': malformed target entry in sealed plan.",
                exit_code=1,
            )
        aid = str(tgt.get("asset_id") or "").strip()
        fids = [str(f).strip() for f in (tgt.get("finding_ids") or ()) if str(f or "").strip()]
        if not aid or not fids:
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}': target is missing asset_id or finding_ids.",
                exit_code=1,
            )
        plan_aids.add(aid)
        for fid in fids:
            plan_fids.add(fid)
            target_pairs.add((aid, fid))

    if plan.get("target_asset_ids") is not None:
        raw_top_aids = plan.get("target_asset_ids")
        if not isinstance(raw_top_aids, list) or {
            str(a).strip() for a in raw_top_aids if str(a or "").strip()
        } != plan_aids:
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
                "plan target_asset_ids disagree with plan targets.",
                exit_code=1,
            )
    if plan.get("target_finding_ids") is not None:
        raw_top_fids = plan.get("target_finding_ids")
        if not isinstance(raw_top_fids, list) or {
            str(f).strip() for f in raw_top_fids if str(f or "").strip()
        } != plan_fids:
            raise VppError(
                f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
                "plan target_finding_ids disagree with plan targets.",
                exit_code=1,
            )

    scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
    scope_aids = {str(a).strip() for a in (scope.get("asset_ids") or ()) if str(a or "").strip()}
    scope_fids = {str(f).strip() for f in (scope.get("finding_ids") or ()) if str(f or "").strip()}
    if (scope_aids and scope_aids != plan_aids) or (scope_fids and scope_fids != plan_fids):
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            "manifest scope asset_ids/finding_ids disagree with sealed plan targets.",
            exit_code=1,
        )

    found_pairs: Set[Tuple[str, str]] = set()
    unique_fids = sorted(plan_fids)
    for off in range(0, len(unique_fids), 500):
        chunk = unique_fids[off : off + 500]
        ph = ", ".join("?" for _ in chunk)
        for r_fid, r_aid in rw_db.execute(
            f"SELECT finding_id, asset_id FROM findings WHERE run_id = ? AND finding_id IN ({ph})",
            [run_id, *chunk],
        ).fetchall():
            found_pairs.add((str(r_aid or "").strip(), str(r_fid or "").strip()))
    missing_pairs = sorted(target_pairs - found_pairs)
    if missing_pairs:
        sample = ", ".join(f"{a}:{f}" for a, f in missing_pairs[:5])
        raise VppError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            f"{len(missing_pairs)} target (asset_id, finding_id) pair(s) absent from DuckDB findings ({sample}).",
            exit_code=1,
        )


def _prevalidate_emit_decision_target(
    emit_target: Any,
    *,
    runtime: Any,
    pfh: Any,
    db_arg: Optional[str],
    check_sym_fn: Any,
    assert_frag_fn: Any,
    authorize_write: bool = True,
) -> Tuple[Path, bool, List[Any], List[Any], Optional[Path]]:
    from vulnparse_pin.core.assets_context import prevalidate_emit_decision_target

    try:
        return prevalidate_emit_decision_target(
            emit_target, runtime=runtime, pfh=pfh, db_arg=db_arg,
            check_sym_fn=check_sym_fn, assert_frag_fn=assert_frag_fn, authorize_write=authorize_write,
        )
    except VppError:
        raise
    except (OSError, ValueError, FilePathError, FilePermissionError) as exc:
        raise VppError(f"Invalid --emit-decision-fragment target: {exc}", exit_code=1) from exc


def _snapshot_pack_fs_target(
    raw_path: Path,
    *,
    is_dir: bool,
    label: str,
    track_lock: bool = False,
    allow_oversized_identity_only: bool = True,
) -> Dict[str, Any]:
    """Capture pre-mutation filesystem state for a directory or regular file without following symlinks."""
    from vulnparse_pin.storage.db import _check_no_symlinks_or_loops

    abs_p = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
    root = Path(os.path.normpath(str(abs_p)))
    try:
        _check_no_symlinks_or_loops(root, label=label)
    except ValueError as exc:
        raise FilePathError(str(exc)) from exc
    try:
        st_root: Optional[os.stat_result] = os.lstat(str(root))
    except FileNotFoundError:
        st_root = None
    except OSError as exc:
        raise FilePathError(f"Could not inspect {label}: {root} ({exc})") from exc
    if st_root is not None:
        if stat.S_ISLNK(st_root.st_mode):
            raise FilePathError(f"Refusing symlink {label}: {root}")
        if is_dir and not stat.S_ISDIR(st_root.st_mode):
            raise FilePathError(f"Refusing non-directory {label}: {root}")
        if (not is_dir) and not stat.S_ISREG(st_root.st_mode):
            raise FilePathError(f"Refusing non-regular file for {label}: {root}")

    pre_dirs: Set[Path] = set()
    pre_files: Set[Path] = set()
    pre_bytes: Dict[Path, Tuple[Optional[bytes], int]] = {}
    pre_identities: Dict[Path, Tuple[int, int, int, int]] = {}
    if is_dir:
        missing_dirs = _collect_missing_dirs(root)
        if st_root is not None:
            def _raise_walk_err(exc: OSError) -> None:
                raise FilePathError(f"Could not inspect {label} directory: {exc}") from exc

            for dirpath, dnames, fnames in os.walk(root, followlinks=False, onerror=_raise_walk_err):
                dp = Path(dirpath)
                for dn in dnames:
                    cand_d = dp / dn
                    try:
                        st_d = os.lstat(str(cand_d))
                    except OSError as exc:
                        raise FilePathError(f"Could not inspect subdirectory in {label}: {cand_d} ({exc})") from exc
                    if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                        raise FilePathError(f"Refusing symlink or non-directory subdirectory in {label}: {cand_d}")
                    pre_dirs.add(cand_d)
                for fn in fnames:
                    cand_f = dp / fn
                    try:
                        st_f = os.lstat(str(cand_f))
                    except OSError as exc:
                        raise FilePathError(f"Could not inspect file in {label}: {cand_f} ({exc})") from exc
                    if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                        raise FilePathError(f"Refusing symlink or non-regular file in {label}: {cand_f}")
                    pre_files.add(cand_f)
                    _, orig_b = _snapshot_existing_regular_bytes(cand_f, allow_oversized_identity_only=True)
                    pre_bytes[cand_f] = (orig_b, stat.S_IMODE(st_f.st_mode))
                    if orig_b is None:
                        pre_identities[cand_f] = (st_f.st_dev, st_f.st_ino, st_f.st_size, st_f.st_mtime_ns)
    else:
        missing_dirs = _collect_missing_dirs(root.parent)
        if st_root is not None:
            pre_files.add(root)
            _, orig_b = _snapshot_existing_regular_bytes(
                root, allow_oversized_identity_only=allow_oversized_identity_only
            )
            pre_bytes[root] = (orig_b, stat.S_IMODE(st_root.st_mode))
            if orig_b is None:
                pre_identities[root] = (st_root.st_dev, st_root.st_ino, st_root.st_size, st_root.st_mtime_ns)

    lock_path = ((root / ".vpp.lock") if is_dir else (root.parent / f".{root.name}.lock")) if track_lock else None
    lock_existed = bool(lock_path is not None and os.path.lexists(str(lock_path)))
    return {
        "skip": False, "root": root, "is_dir": is_dir, "label": label,
        "missing_dirs": missing_dirs, "pre_dirs": pre_dirs, "pre_files": pre_files,
        "pre_bytes": pre_bytes, "pre_identities": pre_identities,
        "lock_path": lock_path, "lock_existed": lock_existed,
    }


def _restore_preexisting_regular_file(
    orig_path: Path,
    orig_b: Optional[bytes],
    orig_mode: int,
    orig_ident: Optional[Tuple[int, int, int, int]],
    label: str,
) -> None:
    """Restore a pre-existing regular file fail-closed via shared handoff rollback helper."""
    restore_preexisting_regular_file_strict(orig_path, orig_b, orig_mode, orig_ident, label)


def _rollback_pack_fs_target(
    snap: Optional[Dict[str, Any]],
    *,
    defer_dir_cleanup: bool = False,
) -> None:
    """Strict symlink/FIFO/hardlink-rejecting rollback for snapshotted file or directory targets."""
    rollback_pack_fs_target_strict(snap, defer_dir_cleanup=defer_dir_cleanup)


def _capture_pack_db_snapshot(db_path: Path, run_id: str, *, db_cls: Any) -> Any:
    """Capture a read-only DuckDB snapshot of triage_runs and ledger_events for rollback."""
    with db_cls(db_path, read_only=True) as ro_db:
        return snapshot_db_run_state(
            ro_db,
            run_id,
            run_columns=(),
            tables=("triage_runs", "ledger_events"),
        )


def _rollback_pack_transaction(
    *,
    fs_snaps: Sequence[Optional[Dict[str, Any]]],
    db_path: Optional[Path],
    db_snapshot: Any,
    pfh: Any,
    auth_db_fn: Any,
    db_cls: Any,
    orig_exc: BaseException,
) -> None:
    """Atomically roll back packed bundle outputs, partial fragments, and DuckDB triage_runs/ledger_events."""
    rb_errors: List[str] = []
    shared_dir_lists: List[Sequence[Path]] = []
    for snap in fs_snaps:
        try:
            _rollback_pack_fs_target(snap, defer_dir_cleanup=True)
            if snap and not snap.get("skip") and snap.get("missing_dirs"):
                shared_dir_lists.append(snap["missing_dirs"])
        except Exception as fs_exc:
            rb_errors.append(f"Filesystem rollback failed: {fs_exc}")
    if shared_dir_lists:
        try:
            _cleanup_shared_missing_dirs(shared_dir_lists)
        except Exception as dir_exc:
            rb_errors.append(f"Directory rollback failed: {dir_exc}")
    if db_path is not None and db_snapshot is not None:
        try:
            rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
            with db_cls(rw_db_path, read_only=False) as rw_db:
                restore_db_run_snapshot(rw_db, db_snapshot)
        except Exception as db_exc:
            rb_errors.append(f"DuckDB rollback failed: {db_exc}")
    if rb_errors:
        raise RuntimeError(
            f"Triage pack failed ({orig_exc}) and rollback encountered error(s): {'; '.join(rb_errors)}"
        ) from orig_exc


def _resolve_latest_run_id(db: Any, requested_run_id: Optional[str]) -> str:
    if requested_run_id is not None and str(requested_run_id).strip():
        rid = str(requested_run_id).strip()
        row = db.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if row is None:
            raise VppError(f"Run '{rid}' not found in DuckDB workspace.", exit_code=1)
        return rid
    runs = list_runs(db)
    if not runs:
        raise VppError(
            "No runs found in DuckDB workspace. Run 'vpp scan' first.",
            exit_code=1,
        )
    return str(runs[0]["run_id"])


def _resolve_handoff_arg(raw_handoff: Optional[str], pfh: Any) -> Optional[Any]:
    if not raw_handoff:
        return None
    text = str(raw_handoff).strip()
    cand = Path(text).expanduser()
    if os.path.lexists(str(cand)):
        try:
            raw_bytes = safe_read_regular_bytes(
                cand,
                max_bytes=_MAX_HANDOFF_JSON_BYTES,
                label="handoff JSON file",
                pfh=pfh,
            )
            parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_non_finite_json)
        except Exception as exc:
            raise VppError(f"Failed to read --handoff file '{cand}': {exc}", exit_code=1) from exc
        if not isinstance(parsed, dict):
            raise VppError(f"--handoff file '{cand}' must contain a JSON object.", exit_code=1)
        return parsed
    return text


def _record_triage_plan_to_db(
    *,
    db_path: Path,
    run_id: str,
    plan: Dict[str, Any],
    bundle_dir: Path,
    written_files: Dict[str, str],
    pfh: Any,
) -> bool:
    is_writable_fn = _cmd_attr("_is_db_path_writable", _is_db_path_writable)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    table_exists_fn = _cmd_attr("_table_exists", _table_exists)
    save_tr_fn = _cmd_attr("save_triage_run", save_triage_run)
    append_ledger_fn = _cmd_attr("_append_rechained_ledger_events_to_db", _append_rechained_ledger_events_to_db)

    triage_id = str(plan.get("triage_id") or "")
    if not is_writable_fn(db_path):
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording triage plan '{triage_id}'.",
            file=sys.stderr,
        )
        return False

    db_snapshot: Any = None
    rolled_back = False
    try:
        rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
        try:
            with db_cls(rw_db_path, read_only=False) as rw_db:
                db_snapshot = snapshot_db_run_state(
                    rw_db, run_id, run_columns=(), tables=("triage_runs", "ledger_events")
                )
                try:
                    save_tr_fn(
                        rw_db,
                        run_id=run_id,
                        plan=plan,
                        bundle_path=str(bundle_dir),
                        metadata={
                            "source": "cli_triage_plan",
                            "written_files": sorted(written_files.keys()),
                        },
                    )
                    ledger = LedgerService()
                    summary = plan.get("summary") or {}
                    ledger.append_event(
                        component="CLI",
                        event_type="TRIAGE_PLAN_CREATED",
                        subject_ref=f"triage:{triage_id}",
                        reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                        reason_text=(
                            f"CLI generated BOD 26-04 TriagePlan@1.0 '{triage_id}' for run '{run_id}' "
                            f"({int(summary.get('target_count') or 0)} asset target(s), "
                            f"{int(summary.get('finding_count') or 0)} finding(s))."
                        ),
                        evidence={
                            "triage_id": triage_id,
                            "run_id": run_id,
                            "plan_sha256": plan.get("plan_sha256"),
                            "status": plan.get("status"),
                            "target_count": int(summary.get("target_count") or 0),
                            "finding_count": int(summary.get("finding_count") or 0),
                            "playbook_ids": list(plan.get("playbook_ids") or []),
                            "bundle_dir": str(bundle_dir),
                        },
                    )
                    ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                    append_ledger_fn(rw_db, run_id, ledger_ctx)
                except BaseException as orig_exc:
                    try:
                        restore_db_run_snapshot(rw_db, db_snapshot)
                        rolled_back = True
                    except Exception as rb_exc:
                        raise RuntimeError(
                            f"Triage plan DB record failed ({orig_exc}) and DuckDB rollback failed: {rb_exc}"
                        ) from orig_exc
                    raise
        except BaseException as close_exc:
            if db_snapshot is not None and not rolled_back:
                try:
                    restore_db_run_snapshot_from_path(db_cls, rw_db_path, db_snapshot)
                except Exception as rb_exc:
                    raise RuntimeError(
                        f"Triage plan DB close failed ({close_exc}) and DuckDB rollback failed: {rb_exc}"
                    ) from close_exc
            raise
        return True
    except PermissionError:
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording triage plan '{triage_id}'.",
            file=sys.stderr,
        )
        return False
    except VppError:
        raise
    except duckdb.IOException as exc:
        low_msg = str(exc).lower()
        if "read-only" in low_msg or "permission" in low_msg:
            print(
                f"[WARN] DuckDB workspace is read-only; skipped recording triage plan '{triage_id}'.",
                file=sys.stderr,
            )
            return False
        raise VppError(f"Failed to record triage plan '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to record triage plan '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc


def _run_triage_plan(args: Any, runtime: Any) -> int:
    pfh = runtime.pfh
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    build_plan_fn = _cmd_attr("build_triage_plan", build_triage_plan)
    write_kit_fn = _cmd_attr("write_triage_plan_kit", write_triage_plan_kit)

    db_path = auth_db_fn(pfh, args.db, read_only=True)
    custom_playbooks = _load_custom_playbooks(getattr(args, "playbook_dir", None), pfh)
    handoff_arg = _resolve_handoff_arg(getattr(args, "handoff", None), pfh)

    try:
        with db_cls(db_path, read_only=True) as ro_db:
            run_id = _resolve_latest_run_id(ro_db, getattr(args, "run_id", None))
            plan = build_plan_fn(
                ro_db,
                run_id=run_id,
                strict_4factor=bool(getattr(args, "strict_4factor", False)),
                include_14day=bool(getattr(args, "include_14day", False)),
                cves=getattr(args, "cves", None),
                asset_ids=getattr(args, "assets", None),
                handoff_id_or_payload=handoff_arg,
                custom_playbooks=custom_playbooks,
                collection_workspace=getattr(args, "collection_workspace", None),
                min_free_mb=int(getattr(args, "min_free_mb", 512)),
                max_artifact_mb=int(getattr(args, "max_artifact_mb", 64)),
                max_bundle_mb=int(getattr(args, "max_bundle_mb", 256)),
                ml_mode=str(getattr(args, "ml_mode", "active")),
                allow_handoff_file_fallback=False,
                pfh=pfh,
            )
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError, FilePathError, FilePermissionError) as exc:
        raise VppError(f"Failed to build triage plan: {exc}", exit_code=1) from exc

    raw_out_dir = getattr(args, "output_dir", None) or f"vpp_triage_plan_{_sanitize_path_segment(run_id)}"
    plan_fs_snap: Optional[Dict[str, Any]] = None
    try:
        plan_fs_snap = _snapshot_pack_fs_target(
            Path(raw_out_dir).expanduser(), is_dir=True, label="Triage plan output directory"
        )
        from vulnparse_pin.triage import compile_triage_plan_kit_blobs

        assert_dir_write_targets_within_snapshot_cap(
            plan_fs_snap,
            compile_triage_plan_kit_blobs(plan, playbooks=custom_playbooks).keys(),
            label="Triage plan output directory",
        )
        out_dir = auth_dir_fn(pfh, Path(raw_out_dir).expanduser(), label="Triage plan output directory")
        written = write_kit_fn(plan, out_dir, pfh=pfh, playbooks=custom_playbooks)
    except BaseException as exc:
        if plan_fs_snap is not None:
            try:
                _rollback_pack_fs_target(plan_fs_snap)
            except Exception as rb_exc:
                raise VppError(
                    f"Failed to write triage plan kit ({exc}) and kit rollback failed: {rb_exc}",
                    exit_code=1,
                ) from exc
        if isinstance(exc, VppError):
            raise
        if isinstance(exc, (OSError, ValueError, FilePathError, FilePermissionError)):
            raise VppError(f"Failed to write triage plan kit: {exc}", exit_code=1) from exc
        raise

    recorded = False
    if not bool(getattr(args, "no_record", False)):
        try:
            recorded = _record_triage_plan_to_db(
                db_path=db_path, run_id=run_id, plan=plan, bundle_dir=out_dir, written_files=written, pfh=pfh
            )
        except BaseException as rec_exc:
            try:
                _rollback_pack_fs_target(plan_fs_snap)
            except Exception as fs_rb_exc:
                raise VppError(
                    f"Failed to record triage plan ({rec_exc}) and kit rollback failed: {fs_rb_exc}", exit_code=1
                ) from rec_exc
            raise

    summary = plan.get("summary") or {}
    print(
        f"[OK] TriagePlan@1.0 generated: triage_id={plan['triage_id']} run_id={run_id} "
        f"targets={int(summary.get('target_count') or 0)} "
        f"findings={int(summary.get('finding_count') or 0)} "
        f"status={plan.get('status')} output_dir={out_dir} recorded_in_db={recorded}"
    )
    return 0


def _run_triage_verify(args: Any, runtime: Any) -> int:
    pfh = runtime.pfh
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    verify_fn = _cmd_attr("verify_triage_evidence_bundle", verify_triage_evidence_bundle)

    require_hmac = bool(getattr(args, "require_hmac", False))
    fail_on = str(getattr(args, "fail_on", "tamper") or "tamper").strip().lower()
    mac_bytes = _resolve_triage_mac_bytes(
        getattr(args, "triage_hmac_env", None),
        require=False,
        default_env_if_unset=True,
    )

    target_path = Path(args.target).expanduser()
    try:
        result = verify_fn(
            target_path,
            pfh=pfh,
            hmac_key=mac_bytes,
            require_hmac=require_hmac,
            fail_on=fail_on,
        )
    except (OSError, ValueError, FilePathError, FilePermissionError) as exc:
        print(f"[FAIL] Triage evidence verification failed: {target_path}: {exc}", file=sys.stderr)
        return 1

    integrity_ok = bool(result.get("integrity_ok"))
    verified = bool(result.get("verified"))
    verdict = str(result.get("verdict") or "")
    triage_id = str(result.get("triage_id") or "")
    run_id = str(result.get("run_id") or "")

    if not integrity_ok:
        errs = "; ".join(str(e) for e in (result.get("errors") or [])) or "integrity check failed"
        print(
            f"[FAIL] TriageEvidenceManifest integrity check failed: {target_path}: {errs}",
            file=sys.stderr,
        )
        return 1

    if not verified:
        reason = str(result.get("failure_reason") or fail_on)
        print(
            f"[GATE] TriageEvidenceManifest policy gate failed (--fail-on {fail_on}): "
            f"triage_id={triage_id} verdict={verdict} reason={reason}",
            file=sys.stderr,
        )
        return 2

    db_arg = getattr(args, "db", None)
    manifest_obj = result.get("manifest") if isinstance(result.get("manifest"), dict) else None
    plan_obj = result.get("plan") if isinstance(result.get("plan"), dict) else None
    if db_arg is not None:
        if manifest_obj is None or not triage_id or not run_id:
            raise VppError(
                f"Refusing to record verified triage evidence in '{db_arg}': "
                "verified bundle is missing manifest, triage_id, or run_id.",
                exit_code=1,
            )
        db_path = auth_db_fn(pfh, db_arg, read_only=True)
        recorded = _record_triage_evidence_to_db(
            db_path=db_path,
            run_id=run_id,
            triage_id=triage_id,
            plan=plan_obj,
            manifest=manifest_obj,
            status="VERIFIED",
            event_type="TRIAGE_EVIDENCE_VERIFIED",
            bundle_path=str(target_path),
            pfh=pfh,
            require_existing_digest_match=True,
            hmac_verified=bool(result.get("hmac_verified")),
        )
        if not recorded:
            raise VppError(
                f"Failed to record VERIFIED triage evidence for '{triage_id}' (run '{run_id}') "
                f"in DuckDB '{db_path}': database is read-only or triage plan could not be backfilled.",
                exit_code=1,
            )

    print(
        f"[OK] TriageEvidenceManifest verified: {target_path} "
        f"(triage_id={triage_id}, run_id={run_id}, verdict={verdict}, "
        f"files={int(result.get('files_verified') or 0)}, hmac={bool(result.get('hmac_verified'))})"
    )
    return 0


def run_triage_command(args: Any) -> int:
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    args._quiet_banner = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0

    action = str(getattr(args, "triage_action", "") or "").strip().lower()
    if action == "plan":
        return _run_triage_plan(args, runtime)
    if action == "pack":
        return _run_triage_pack(args, runtime)
    if action == "verify":
        return _run_triage_verify(args, runtime)
    raise VppError(f"Unsupported triage subcommand: {action!r}", exit_code=2)


__all__ = [
    "_resolve_triage_mac_bytes",
    "_run_triage_pack",
    "_run_triage_plan",
    "_run_triage_verify",
    "run_triage_command",
]
