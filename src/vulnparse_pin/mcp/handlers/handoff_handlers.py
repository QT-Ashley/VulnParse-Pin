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
from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import restore_db_run_snapshot, snapshot_db_run_state
from vulnparse_pin.core.handoff import (
    _BUNDLE_FILENAMES,
    HANDOFF_GOALS,
    _atomic_restore_bytes,
    _cleanup_shared_missing_dirs,
    _collect_missing_dirs,
    _safe_unlink_regular_file,
    _snapshot_existing_regular_bytes,
    build_remediation_handoff,
    regular_file_matches_snapshot_strict,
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
from vulnparse_pin.mcp.handlers.defer_export_handlers import _assert_not_hardlinked_regular_path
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
            norm_out = self._prevalidate_writable_target_no_mkdir(raw_out, label="Remediation Handoff JSON")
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
            validate_uncreated_ancestor(
                norm_bdir,
                label="Agent PR bundle directory",
                require_write=True,
                forbid_symlinks=self.pfh.forbid_symlinks_write,
                is_dir_target=True,
            )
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
                _assert_not_hardlinked_regular_path(cand, label=f"Agent PR bundle {fname}")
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
            self._prevalidate_db_run(req_run, require_runs=True)
            db_ctx = self._open_db_rw() if record_in_db else self._open_db_ro()
            written_paths: Dict[str, str] = {}
            ledger_events_appended = 0
            out_existed_before = False
            out_orig_bytes: Optional[bytes] = None
            out_missing_dirs: List[Path] = []
            bdir_missing_dirs: List[Path] = []
            preexisting_bundle_files: Dict[str, Optional[bytes]] = {}
            fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
            out_written_path: Optional[Path] = None
            db_snapshot = None
            mutated = False
            rolled_back = False

            def _rollback_handoff_fs(rb_errors: List[str]) -> None:
                if norm_bdir is not None:
                    for fname in reversed(_BUNDLE_FILENAMES):
                        fpath = norm_bdir / fname
                        try:
                            if fname in preexisting_bundle_files:
                                orig_b = preexisting_bundle_files[fname]
                                if orig_b is not None and not regular_file_matches_snapshot_strict(
                                    fpath, orig_b, label=f"Agent PR bundle {fname}"
                                ):
                                    _atomic_restore_bytes(
                                        fpath, orig_b, fmode=fmode, label=f"Agent PR bundle {fname}"
                                    )
                            elif os.path.lexists(str(fpath)):
                                _safe_unlink_regular_file(fpath, label=f"Agent PR bundle {fname}")
                        except Exception as bdir_rb_exc:
                            rb_errors.append(f"Bundle rollback failed ({fname}): {bdir_rb_exc}")
                if norm_out is not None:
                    try:
                        target_out = out_written_path or norm_out
                        if out_existed_before:
                            if out_orig_bytes is not None and not regular_file_matches_snapshot_strict(
                                target_out, out_orig_bytes, label="Remediation Handoff JSON"
                            ):
                                _atomic_restore_bytes(
                                    target_out, out_orig_bytes, fmode=fmode, label="Remediation Handoff JSON"
                                )
                        elif os.path.lexists(str(target_out)):
                            _safe_unlink_regular_file(target_out, label="Remediation Handoff JSON")
                    except Exception as out_rb_exc:
                        rb_errors.append(f"Output file rollback failed: {out_rb_exc}")
                try:
                    _cleanup_shared_missing_dirs(
                        (
                            bdir_missing_dirs if norm_bdir is not None else (),
                            out_missing_dirs if norm_out is not None else (),
                        )
                    )
                except Exception as dir_rb_exc:
                    rb_errors.append(f"Output directory rollback failed: {dir_rb_exc}")

            try:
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

                    if norm_out is not None:
                        out_existed_before, out_orig_bytes = _snapshot_existing_regular_bytes(norm_out)
                        out_missing_dirs = _collect_missing_dirs(norm_out.parent)

                    if norm_bdir is not None:
                        bdir_missing_dirs = _collect_missing_dirs(norm_bdir)
                        if norm_bdir.is_dir():
                            for fname in _BUNDLE_FILENAMES:
                                existed, orig_bytes = _snapshot_existing_regular_bytes(norm_bdir / fname)
                                if existed:
                                    preexisting_bundle_files[fname] = orig_bytes

                    if record_in_db:
                        db_snapshot = snapshot_db_fn(
                            db,
                            run_id,
                            run_columns=(),
                            tables=("remediation_handoffs", "ledger_events"),
                        )

                    try:
                        mutated = True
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
                    except BaseException as orig_exc:
                        rb_errors: List[str] = []
                        _rollback_handoff_fs(rb_errors)
                        if record_in_db and db_snapshot is not None:
                            try:
                                restore_db_fn(db, db_snapshot)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        rolled_back = True
                        if rb_errors:
                            raise RuntimeError(
                                f"Handoff creation failed ({orig_exc}) and rollback encountered error(s): "
                                f"{'; '.join(rb_errors)}"
                            ) from orig_exc
                        raise
            except BaseException as close_exc:
                if mutated and not rolled_back:
                    close_rb_errors: List[str] = []
                    _rollback_handoff_fs(close_rb_errors)
                    if record_in_db and db_snapshot is not None:
                        try:
                            with self._open_db_rw() as rb_db:
                                restore_db_fn(rb_db, db_snapshot)
                        except Exception as db_rb_exc:
                            close_rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                    if close_rb_errors:
                        raise RuntimeError(
                            f"Handoff DB close failed ({close_exc}) and rollback encountered error(s): "
                            f"{'; '.join(close_rb_errors)}"
                        ) from close_exc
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
