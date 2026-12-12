# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""RemediationHandoff@1.0 and Agent-PR bundle MCP tool handler mixin."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import stat
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import restore_db_run_snapshot, snapshot_db_run_state
from vulnparse_pin.core.handoff import (
    _BUNDLE_FILENAMES,
    HANDOFF_GOALS,
    _atomic_restore_bytes,
    _cleanup_missing_dirs,
    _collect_missing_dirs,
    _safe_unlink_regular_file,
    _snapshot_existing_regular_bytes,
    build_remediation_handoff,
    write_agent_pr_bundle,
)
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _parse_bounded_int,
    _resolve_hmac_env_value,
    _resolve_run_id,
    _tool_result,
)
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import _table_exists, save_remediation_handoff
from vulnparse_pin.utils.prompt_sanitization import frame_untrusted_payload


class McpHandoffHandlersMixin:
    """Mixin implementing ``vpp_create_handoff`` and handoff target pre-validation."""

    def _prevalidate_handoff_write_targets(
        self,
        raw_output_path: Any,
        raw_bundle_dir: Any,
    ) -> Tuple[Optional[Path], Optional[Path]]:
        """Validate optional output_path and bundle_dir against PFH jail before creating directories or writing DB."""
        norm_out: Optional[Path] = None
        if raw_output_path is not None:
            if not isinstance(raw_output_path, str) or not raw_output_path.strip():
                raise ValueError("'output_path' must be a non-empty path string.")
            out_str = raw_output_path.strip()
            if "\x00" in out_str:
                raise ValueError("'output_path' contains forbidden NUL byte.")
            raw_out = self._anchor_mcp_path(out_str)
            _check_no_symlinks_or_loops(raw_out, label="Remediation Handoff JSON")
            self.pfh._assert_not_forbidden_symlink(raw_out, "Remediation Handoff JSON", op="write")
            norm_out = self.pfh.normalize(raw_out)
            if self.pfh.enforce_roots_on_write:
                self.pfh._assert_within_roots(norm_out, "Remediation Handoff JSON")
                self.pfh._assert_parent_within_roots(norm_out, "Remediation Handoff JSON")
            if os.path.lexists(str(norm_out)) and norm_out.is_dir():
                raise FilePathError(f"Remediation Handoff JSON target is a directory: {norm_out.name}")
            self._assert_export_target_not_protected(norm_out)

        norm_bdir: Optional[Path] = None
        if raw_bundle_dir is not None:
            if not isinstance(raw_bundle_dir, str) or not raw_bundle_dir.strip():
                raise ValueError("'bundle_dir' must be a non-empty directory path string.")
            bdir_str = raw_bundle_dir.strip()
            if "\x00" in bdir_str:
                raise ValueError("'bundle_dir' contains forbidden NUL byte.")
            raw_bdir = self._anchor_mcp_path(bdir_str)
            _check_no_symlinks_or_loops(raw_bdir, label="Agent PR bundle directory")
            self.pfh._assert_not_forbidden_symlink(raw_bdir, "Agent PR bundle directory", op="write")
            norm_bdir = self.pfh.normalize(raw_bdir)
            if self.pfh.enforce_roots_on_write:
                self.pfh._assert_within_roots(norm_bdir, "Agent PR bundle directory")
            if os.path.lexists(str(norm_bdir)) and not norm_bdir.is_dir():
                raise FilePathError(
                    f"Agent PR bundle directory path exists and is not a directory: {norm_bdir.name}"
                )
            for fname in ("handoff.json", "PR_BRIEF.md", "CHECKLIST.md", "SHA256SUMS"):
                cand = norm_bdir / fname
                _check_no_symlinks_or_loops(cand, label=f"Agent PR bundle {fname}")
                self.pfh._assert_not_forbidden_symlink(cand, f"Agent PR bundle {fname}", op="write")
                if self.pfh.enforce_roots_on_write:
                    self.pfh._assert_within_roots(cand, f"Agent PR bundle {fname}")
                self._assert_export_target_not_protected(cand)

        return norm_out, norm_bdir

    def _handle_create_handoff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        with self._exec_lock:
            req_run = args.get("run_id")
            if req_run is not None and (not isinstance(req_run, str) or not req_run.strip()):
                raise ValueError("'run_id' must be a non-empty string when provided.")

            raw_action_ids = args.get("action_ids")
            parsed_action_ids: Optional[List[str]] = None
            if raw_action_ids is not None:
                if (
                    not isinstance(raw_action_ids, list)
                    or not raw_action_ids
                    or not all(isinstance(x, str) and x.strip() for x in raw_action_ids)
                ):
                    raise ValueError("'action_ids' must be a non-empty list of action ID strings.")
                if len(raw_action_ids) > 500:
                    raise ValueError("'action_ids' must contain at most 500 items.")
                parsed_action_ids = [x.strip() for x in raw_action_ids]

            raw_goal = args.get("goal")
            parsed_goal: Optional[str] = None
            if raw_goal is not None:
                if not isinstance(raw_goal, str) or raw_goal.strip().lower() not in HANDOFF_GOALS:
                    raise ValueError(
                        f"Unsupported goal '{raw_goal}'. Allowed: {', '.join(sorted(HANDOFF_GOALS))}."
                    )
                parsed_goal = raw_goal.strip().lower()

            raw_top_n = args.get("top_n")
            parsed_top_n: Optional[int] = None
            if raw_top_n is not None:
                parsed_top_n = _parse_bounded_int(raw_top_n, field_name="top_n", default=1, low=1, high=500)

            raw_target_pct = args.get("target_risk_pct")
            parsed_target_pct: Optional[float] = None
            if raw_target_pct is not None:
                if parsed_goal != "risk-pct":
                    raise ValueError("'target_risk_pct' requires goal='risk-pct'.")
                if isinstance(raw_target_pct, bool):
                    raise ValueError("'target_risk_pct' must be a finite number in (0, 100].")
                try:
                    pct_val = float(raw_target_pct)
                except (TypeError, ValueError) as exc:
                    raise ValueError("'target_risk_pct' must be a finite number in (0, 100].") from exc
                if not math.isfinite(pct_val) or pct_val <= 0.0 or pct_val > 100.0:
                    raise ValueError("'target_risk_pct' must be > 0 and <= 100.")
                parsed_target_pct = pct_val

            raw_record = args.get("record_in_db", True)
            if not isinstance(raw_record, bool):
                raise ValueError("'record_in_db' must be a boolean.")
            record_in_db = raw_record

            signing_val = _resolve_hmac_env_value(args.get("hmac_env"), field_name="hmac_env")
            norm_out, norm_bdir = self._prevalidate_handoff_write_targets(
                args.get("output_path"),
                args.get("bundle_dir"),
            )

            build_handoff_fn = _tools_attr("build_remediation_handoff", build_remediation_handoff)
            write_bundle_fn = _tools_attr("write_agent_pr_bundle", write_agent_pr_bundle)
            save_handoff_fn = _tools_attr("save_remediation_handoff", save_remediation_handoff)
            snapshot_db_fn = _tools_attr("snapshot_db_run_state", snapshot_db_run_state)
            restore_db_fn = _tools_attr("restore_db_run_snapshot", restore_db_run_snapshot)
            ledger_append_fn = _tools_attr(
                "_append_rechained_ledger_events_to_db",
                _append_rechained_ledger_events_to_db,
            )

            table_exists_fn = _tools_attr("_table_exists", _table_exists)
            db_ctx = self._open_db_rw() if record_in_db else self._open_db_ro()
            written_paths: Dict[str, str] = {}
            ledger_events_appended = 0
            with db_ctx as db:
                run_id, _, _ = _resolve_run_id(db, req_run)
                handoff = build_handoff_fn(
                    db,
                    run_id=run_id,
                    action_ids=parsed_action_ids,
                    goal=parsed_goal,
                    top_n=parsed_top_n,
                    target_risk_pct=parsed_target_pct,
                    hmac_key=signing_val,
                )

                handoff_id = str(handoff["handoff_id"])
                integrity = handoff.get("integrity") if isinstance(handoff.get("integrity"), dict) else {}
                payload_sha256 = str(integrity.get("payload_sha256") or "")
                is_signed = "hmac_sha256" in integrity

                planned_written_paths: Dict[str, str] = {}
                if norm_out is not None:
                    planned_written_paths["output_path"] = str(norm_out)
                if norm_bdir is not None:
                    for fname in _BUNDLE_FILENAMES:
                        planned_written_paths[fname] = str(norm_bdir / fname)

                out_existed_before = False
                out_orig_bytes: Optional[bytes] = None
                out_missing_dirs: List[Path] = []
                if norm_out is not None:
                    out_existed_before, out_orig_bytes = _snapshot_existing_regular_bytes(norm_out)
                    out_missing_dirs = _collect_missing_dirs(norm_out.parent)

                bdir_missing_dirs: List[Path] = []
                preexisting_bundle_files: Dict[str, Optional[bytes]] = {}
                if norm_bdir is not None:
                    bdir_missing_dirs = _collect_missing_dirs(norm_bdir)
                    if norm_bdir.is_dir():
                        for fname in _BUNDLE_FILENAMES:
                            existed, orig_bytes = _snapshot_existing_regular_bytes(norm_bdir / fname)
                            if existed:
                                preexisting_bundle_files[fname] = orig_bytes

                db_snapshot = None
                prev_handoff_row: Optional[Tuple[Tuple[str, ...], Tuple[Any, ...]]] = None
                if record_in_db:
                    db_snapshot = snapshot_db_fn(
                        db,
                        run_id,
                        run_columns=(),
                        tables=("ledger_events",),
                    )
                    if table_exists_fn(db.conn, "remediation_handoffs"):
                        cur_prev = db.execute(
                            "SELECT * FROM remediation_handoffs WHERE run_id = ? AND handoff_id = ?",
                            [run_id, handoff_id],
                        )
                        row_prev = cur_prev.fetchone()
                        if row_prev is not None and cur_prev.description:
                            prev_handoff_row = (
                                tuple(str(d[0]) for d in cur_prev.description),
                                tuple(row_prev),
                            )

                fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
                out_written_path: Optional[Path] = None
                try:
                    if record_in_db:
                        bundle_record_path = (
                            str(norm_bdir)
                            if norm_bdir is not None
                            else planned_written_paths.get("output_path")
                        )
                        save_handoff_fn(
                            db,
                            handoff,
                            bundle_path=bundle_record_path,
                            metadata={
                                "source": "mcp",
                                "signed": is_signed,
                                "written_paths": dict(planned_written_paths),
                            },
                        )
                        ledger = LedgerService()
                        impact = handoff.get("projected_impact") or {}
                        ledger.append_event(
                            component="MCP",
                            event_type="REMEDIATION_HANDOFF_CREATED",
                            subject_ref=f"handoff:{handoff_id}",
                            reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                            reason_text=(
                                f"MCP created RemediationHandoff@1.0 '{handoff_id}' for run '{run_id}' "
                                f"({len(handoff.get('actions') or [])} action(s), "
                                f"{int(impact.get('findings_closed') or 0)} expected closed finding(s))."
                            ),
                            evidence={
                                "handoff_id": handoff_id,
                                "run_id": run_id,
                                "schema_version": handoff.get("schema_version"),
                                "payload_sha256": payload_sha256,
                                "signed": is_signed,
                                "action_ids": [a["action_id"] for a in (handoff.get("actions") or [])],
                                "projected_findings_closed": int(impact.get("findings_closed") or 0),
                                "projected_risk_reduced": float(impact.get("risk_reduced") or 0.0),
                                "written_paths": dict(planned_written_paths),
                            },
                        )
                        ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                        ledger_events_appended = int(
                            ledger_append_fn(db, run_id, ledger_ctx) or 0
                        )

                    if norm_out is not None:
                        handoff_text = (
                            json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
                        )
                        checked_out = self._atomic_write_text_pfh(
                            norm_out,
                            handoff_text,
                            label="Remediation Handoff JSON",
                        )
                        out_written_path = checked_out
                        written_paths["output_path"] = str(checked_out)

                    if norm_bdir is not None:
                        bundle_written = write_bundle_fn(
                            handoff,
                            norm_bdir,
                            pfh=self.pfh,
                            db_hint=str(self.config.db_path.name),
                        )
                        for fname, fpath in bundle_written.items():
                            written_paths[fname] = str(fpath)
                except Exception as orig_exc:
                    rb_errors: List[str] = []
                    if norm_bdir is not None:
                        try:
                            for fname in reversed(_BUNDLE_FILENAMES):
                                fpath = norm_bdir / fname
                                if fname in preexisting_bundle_files:
                                    orig_b = preexisting_bundle_files[fname]
                                    if orig_b is not None:
                                        needs_restore = not os.path.lexists(str(fpath))
                                        if not needs_restore:
                                            st_cur = os.lstat(str(fpath))
                                            if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISREG(st_cur.st_mode):
                                                raise ValueError(
                                                    f"Refusing to restore non-regular or symlink bundle file: {fpath.name}"
                                                )
                                            needs_restore = fpath.read_bytes() != orig_b
                                        if needs_restore:
                                            _atomic_restore_bytes(
                                                fpath,
                                                orig_b,
                                                fmode=fmode,
                                                label=f"Agent PR bundle {fname}",
                                            )
                                elif os.path.lexists(str(fpath)):
                                    _safe_unlink_regular_file(fpath, label=f"Agent PR bundle {fname}")
                            _cleanup_missing_dirs(bdir_missing_dirs)
                        except Exception as bdir_rb_exc:
                            rb_errors.append(f"Bundle rollback failed: {bdir_rb_exc}")
                    if norm_out is not None and (
                        out_written_path is not None or (not out_existed_before and os.path.lexists(str(norm_out)))
                    ):
                        try:
                            target_out = out_written_path or norm_out
                            if out_existed_before:
                                if out_orig_bytes is not None:
                                    _atomic_restore_bytes(
                                        target_out,
                                        out_orig_bytes,
                                        fmode=fmode,
                                        label="Remediation Handoff JSON",
                                    )
                            else:
                                _safe_unlink_regular_file(target_out, label="Remediation Handoff JSON")
                            _cleanup_missing_dirs(out_missing_dirs)
                        except Exception as out_rb_exc:
                            rb_errors.append(f"Output file rollback failed: {out_rb_exc}")
                    elif norm_out is not None:
                        _cleanup_missing_dirs(out_missing_dirs)
                    if record_in_db and db_snapshot is not None:
                        def _restore_handoff_row_in_tx() -> None:
                            if not table_exists_fn(db.conn, "remediation_handoffs"):
                                return
                            db.execute(
                                "DELETE FROM remediation_handoffs WHERE run_id = ? AND handoff_id = ?",
                                [run_id, handoff_id],
                            )
                            if prev_handoff_row is not None:
                                p_cols, p_vals = prev_handoff_row
                                if not all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", c) for c in p_cols):
                                    raise ValueError("Unsafe column identifier during handoff rollback.")
                                qmarks = ", ".join(["?"] * len(p_cols))
                                col_list = ", ".join(p_cols)
                                db.execute(
                                    f"INSERT INTO remediation_handoffs ({col_list}) VALUES ({qmarks})",
                                    list(p_vals),
                                )

                        try:
                            if restore_db_fn is restore_db_run_snapshot:
                                with db.transaction():
                                    for tbl_snap in reversed(db_snapshot.table_snapshots):
                                        if tbl_snap.table_name != "ledger_events":
                                            raise ValueError(
                                                f"Unexpected snapshot table during handoff rollback: {tbl_snap.table_name!r}"
                                            )
                                        if table_exists_fn(db.conn, tbl_snap.table_name):
                                            db.execute(
                                                "DELETE FROM ledger_events WHERE run_id = ?",
                                                [db_snapshot.run_id],
                                            )
                                    for tbl_snap in db_snapshot.table_snapshots:
                                        if (
                                            tbl_snap.existed_before
                                            and tbl_snap.columns
                                            and tbl_snap.rows
                                            and table_exists_fn(db.conn, tbl_snap.table_name)
                                        ):
                                            if not all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", c) for c in tbl_snap.columns):
                                                raise ValueError("Unsafe column identifier during ledger rollback.")
                                            qmarks = ", ".join(["?"] * len(tbl_snap.columns))
                                            col_list = ", ".join(tbl_snap.columns)
                                            db.conn.executemany(
                                                f"INSERT INTO ledger_events ({col_list}) VALUES ({qmarks})",
                                                list(tbl_snap.rows),
                                            )
                                    _restore_handoff_row_in_tx()
                            else:
                                restore_db_fn(db, db_snapshot)
                                with db.transaction():
                                    _restore_handoff_row_in_tx()
                        except Exception as db_rb_exc:
                            rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                    if rb_errors:
                        raise RuntimeError(
                            f"Handoff creation failed ({orig_exc}) and rollback encountered error(s): "
                            f"{'; '.join(rb_errors)}"
                        ) from orig_exc
                    raise

            structured: Dict[str, Any] = {
                "handoff_id": handoff_id,
                "run_id": run_id,
                "payload_sha256": payload_sha256,
                "signed": is_signed,
                "handoff": handoff,
                "written_paths": written_paths,
                "recorded_in_db": record_in_db,
                "ledger_events_appended": ledger_events_appended,
            }
            if record_in_db:
                structured["ledger_event_type"] = "REMEDIATION_HANDOFF_CREATED"

            impact = handoff.get("projected_impact") or {}
            return _tool_result(
                f"Created handoff '{handoff_id}' for run '{run_id}' "
                f"({len(handoff.get('actions') or [])} action(s), "
                f"{int(impact.get('findings_closed') or 0)} findings targeted, "
                f"sha256={payload_sha256[:16]}..., recorded_in_db={record_in_db}).",
                frame_untrusted_payload(structured),
            )
