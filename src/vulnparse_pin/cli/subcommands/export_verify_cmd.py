# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import duckdb
from jinja2 import TemplateError

from vulnparse_pin.app.bootstrap import build_pfh, initialize_runtime
from vulnparse_pin.app.output import (
    _append_rechained_ledger_events_to_db,
    invoke_duckdb_csv_export,
    invoke_duckdb_json_export,
    rollback_safe_export_target,
    write_text_via_pfh,
)
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir,
    authorize_output_path,
    authorize_uncreated_output_path,
    authorize_uncreated_overlay_dir,
    build_run_log,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _is_db_path_writable,
    _load_assets_target,
    _load_decisions_target,
    _resolve_cli_handoff_signing_value,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import DecisionsRegistry, merge_decisions_registries
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_validator import validate_webhook_https_url
from vulnparse_pin.core.deferral_tx import (
    restore_db_run_snapshot,
    restore_db_run_snapshot_from_path,
    snapshot_db_run_state,
)
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.core.handoff import (
    assert_dir_write_targets_within_snapshot_cap,
    build_remediation_handoff,
    dispatch_handoff_webhook,
    rollback_pack_fs_target_strict,
    write_agent_pr_bundle,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import _table_exists, list_runs, save_remediation_handoff
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    is_triage_evidence_manifest_dict,
    verify_triage_evidence_bundle,
)
from vulnparse_pin.triage.packager import MAX_MANIFEST_BYTES
from vulnparse_pin.utils.logger import LoggerWrapper

_VERIFY_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def run_export_command(args: Any) -> int:
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    resolve_sig_fn = _cmd_attr("_resolve_cli_handoff_signing_value", _resolve_cli_handoff_signing_value)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    build_handoff_fn = _cmd_attr("build_remediation_handoff", build_remediation_handoff)
    write_text_fn = _cmd_attr("write_text_via_pfh", write_text_via_pfh)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    write_bundle_fn = _cmd_attr("write_agent_pr_bundle", write_agent_pr_bundle)
    is_writable_fn = _cmd_attr("_is_db_path_writable", _is_db_path_writable)
    save_handoff_fn = _cmd_attr("save_remediation_handoff", save_remediation_handoff)
    append_ledger_fn = _cmd_attr("_append_rechained_ledger_events_to_db", _append_rechained_ledger_events_to_db)
    dispatch_wh_fn = _cmd_attr("dispatch_handoff_webhook", dispatch_handoff_webhook)
    diff_engine_cls = _cmd_attr("DiffEngine", DiffEngine)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    invoke_csv_fn = _cmd_attr("invoke_duckdb_csv_export", invoke_duckdb_csv_export)
    invoke_json_fn = _cmd_attr("invoke_duckdb_json_export", invoke_duckdb_json_export)
    merge_dec_fn = _cmd_attr("merge_decisions_registries", merge_decisions_registries)
    validate_wh_url_fn = _cmd_attr("validate_webhook_https_url", validate_webhook_https_url)
    table_exists_fn = _cmd_attr("_table_exists", _table_exists)

    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_path = auth_db_fn(pfh, args.db, read_only=True)

    cfg_yaml = runtime.cfg_yaml if isinstance(runtime.cfg_yaml, dict) else {}
    cfg_decisions_blk = cfg_yaml.get("decisions") if isinstance(cfg_yaml.get("decisions"), dict) else {}
    cfg_assets_blk = cfg_yaml.get("assets") if isinstance(cfg_yaml.get("assets"), dict) else {}
    cli_decisions_arg = getattr(args, "decisions", None)
    cli_assets_arg = getattr(args, "assets", None)
    cfg_decisions_path = cfg_decisions_blk.get("path") if cfg_decisions_blk else None
    cfg_assets_path = cfg_assets_blk.get("path") if cfg_assets_blk else None

    decisions_reg: Optional[DecisionsRegistry] = None
    raw_dec_candidate = cli_decisions_arg
    if raw_dec_candidate is None and isinstance(cfg_decisions_path, str) and cfg_decisions_path.strip():
        expanded_dec = Path(cfg_decisions_path.strip()).expanduser()
        if os.path.lexists(str(expanded_dec)):
            raw_dec_candidate = expanded_dec
    if raw_dec_candidate is not None:
        decisions_reg, _ = load_decisions_fn(pfh, raw_dec_candidate)

    raw_assets_candidate = cli_assets_arg
    if raw_assets_candidate is None and isinstance(cfg_assets_path, str) and cfg_assets_path.strip():
        expanded_assets = Path(cfg_assets_path.strip()).expanduser()
        if os.path.lexists(str(expanded_assets)):
            raw_assets_candidate = expanded_assets
    if raw_assets_candidate is not None:
        asset_matcher, _ = load_assets_fn(pfh, raw_assets_candidate)
        if asset_matcher.inline_decisions:
            decisions_reg = merge_dec_fn(decisions_reg, asset_matcher.inline_decisions_registry())

    fmt = str(args.format)
    out_arg = getattr(args, "output", None)

    if fmt in ("handoff-json", "agent-pr-bundle"):
        webhook_url_raw = getattr(args, "webhook_url", None)
        webhook_url = (
            str(webhook_url_raw).strip()
            if webhook_url_raw is not None and str(webhook_url_raw).strip()
            else None
        )
        if webhook_url is not None:
            if bool(getattr(args, "offline", False)):
                raise VppError("Refusing to dispatch handoff webhook in --offline mode.", exit_code=2)
            try:
                webhook_url = validate_wh_url_fn(webhook_url)
            except ValueError as exc:
                raise VppError(f"Invalid --webhook-url: {exc}", exit_code=2) from exc

        signing_val = resolve_sig_fn(args)
        raw_action_ids = getattr(args, "action_id", None) or []
        action_ids: List[str] = []
        for raw_aid in raw_action_ids:
            aid = str(raw_aid or "").strip()
            if not aid or "\x00" in aid:
                raise VppError("--action-id must not be empty or whitespace.", exit_code=2)
            action_ids.append(aid)
        goal = getattr(args, "goal", None)
        top_n = getattr(args, "top", None)
        target_risk_pct = getattr(args, "target_risk_pct", None)
        no_record_handoff = bool(getattr(args, "no_record_handoff", False))

        try:
            with db_cls(db_path, read_only=True) as db:
                runs = list_runs_fn(db)
                if not runs:
                    raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
                run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
                if not any(r["run_id"] == run_id for r in runs):
                    raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)
                handoff = build_handoff_fn(
                    db,
                    run_id=run_id,
                    action_ids=action_ids or None,
                    goal=goal,
                    top_n=top_n,
                    target_risk_pct=target_risk_pct,
                    hmac_key=signing_val,
                )
        except VppError:
            raise
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to build remediation handoff: {exc}", exit_code=1) from exc

        handoff_id = str(handoff["handoff_id"])
        integrity = handoff.get("integrity") if isinstance(handoff.get("integrity"), dict) else {}
        payload_sha256 = str(integrity.get("payload_sha256") or "")
        is_signed = "hmac_sha256" in integrity
        bundle_record_path: Optional[str] = None
        written_files: Dict[str, str] = {}
        status_stream = sys.stdout

        export_fs_snap: Optional[Dict[str, Any]] = None
        from vulnparse_pin.cli.subcommands.triage_cmd import _snapshot_pack_fs_target

        try:
            if fmt == "handoff-json":
                handoff_text = (
                    json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
                )
                if out_arg:
                    raw_out = Path(out_arg).expanduser()
                    export_fs_snap = _snapshot_pack_fs_target(
                        raw_out, is_dir=False, label="Remediation Handoff JSON", allow_oversized_identity_only=False
                    )
                    norm_out = authorize_uncreated_output_path(pfh, raw_out, label="Remediation Handoff JSON")
                    written_file = write_text_fn(pfh, norm_out, handoff_text, label="Remediation Handoff JSON")
                    bundle_record_path = str(written_file)
                    written_files["handoff.json"] = str(written_file)
                else:
                    print(handoff_text, end="")
                    status_stream = sys.stderr
            else:
                bundle_target = Path(out_arg or f"vpp_handoff_{run_id}").expanduser()
                export_fs_snap = _snapshot_pack_fs_target(bundle_target, is_dir=True, label="Agent PR Bundle Directory")
                assert_dir_write_targets_within_snapshot_cap(
                    export_fs_snap, ("handoff.json", "PR_BRIEF.md", "CHECKLIST.md", "SHA256SUMS"), label="Agent PR Bundle Directory"
                )
                bundle_dir = authorize_uncreated_overlay_dir(pfh, bundle_target, label="Agent PR Bundle Directory")
                bundle_written = write_bundle_fn(
                    handoff,
                    bundle_dir,
                    pfh=pfh,
                    db_hint=str(db_path),
                )
                bundle_record_path = str(bundle_dir)
                for fname, fpath in bundle_written.items():
                    written_files[fname] = str(fpath)
        except BaseException as exc:
            try:
                rollback_pack_fs_target_strict(export_fs_snap)
            except Exception as rb_exc:
                raise VppError(f"Failed to write '{fmt}' export ({exc}) and rollback failed: {rb_exc}", exit_code=1) from exc
            if isinstance(exc, VppError):
                raise
            if isinstance(exc, (FilePathError, FilePermissionError, ValueError, OSError)):
                raise VppError(f"Failed to write '{fmt}' export: {exc}", exit_code=1) from exc
            raise

        recorded_in_db = False
        if not no_record_handoff:
            if is_writable_fn(db_path):
                db_snapshot: Any = None
                rolled_back = False
                try:
                    rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
                    try:
                        with db_cls(rw_db_path, read_only=False) as rw_db:
                            db_snapshot = snapshot_db_run_state(
                                rw_db, run_id, run_columns=(), tables=("remediation_handoffs", "ledger_events")
                            )
                            try:
                                save_handoff_fn(
                                    rw_db,
                                    handoff,
                                    bundle_path=bundle_record_path,
                                    metadata={
                                        "source": "cli_export",
                                        "format": fmt,
                                        "signed": is_signed,
                                        "written_paths": dict(written_files),
                                    },
                                )
                                ledger = LedgerService()
                                impact = handoff.get("projected_impact") or {}
                                ledger.append_event(
                                    component="CLI",
                                    event_type="REMEDIATION_HANDOFF_CREATED",
                                    subject_ref=f"handoff:{handoff_id}",
                                    reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                    reason_text=(
                                        f"CLI exported RemediationHandoff@1.0 '{handoff_id}' ({fmt}) for run '{run_id}' "
                                        f"({len(handoff.get('actions') or [])} action(s), "
                                        f"{int(impact.get('findings_closed') or 0)} expected closed finding(s))."
                                    ),
                                    evidence={
                                        "handoff_id": handoff_id,
                                        "run_id": run_id,
                                        "format": fmt,
                                        "schema_version": handoff.get("schema_version"),
                                        "payload_sha256": payload_sha256,
                                        "signed": is_signed,
                                        "action_ids": [a["action_id"] for a in (handoff.get("actions") or [])],
                                        "projected_findings_closed": int(impact.get("findings_closed") or 0),
                                        "projected_risk_reduced": float(impact.get("risk_reduced") or 0.0),
                                        "written_paths": dict(written_files),
                                    },
                                )
                                ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                                append_ledger_fn(rw_db, run_id, ledger_ctx)
                            except BaseException as orig_exc:
                                try:
                                    restore_db_run_snapshot(rw_db, db_snapshot)
                                    rolled_back = True
                                except Exception as db_rb_exc:
                                    raise RuntimeError(
                                        f"Handoff DB record failed ({orig_exc}) and DuckDB rollback failed: {db_rb_exc}"
                                    ) from orig_exc
                                raise
                    except BaseException as close_exc:
                        if db_snapshot is not None and not rolled_back:
                            try:
                                restore_db_run_snapshot_from_path(db_cls, rw_db_path, db_snapshot)
                            except Exception as db_rb_exc:
                                raise RuntimeError(
                                    f"Handoff DB close failed ({close_exc}) and DuckDB rollback failed: {db_rb_exc}"
                                ) from close_exc
                        raise
                    recorded_in_db = True
                except PermissionError:
                    print(
                        f"[WARN] DuckDB workspace is read-only; skipped recording handoff '{handoff_id}'.",
                        file=sys.stderr,
                    )
                except BaseException as exc:
                    if isinstance(exc, duckdb.IOException) and any(
                        tok in str(exc).lower() for tok in ("read-only", "permission")
                    ):
                        print(
                            f"[WARN] DuckDB workspace is read-only; skipped recording handoff '{handoff_id}'.",
                            file=sys.stderr,
                        )
                    else:
                        try:
                            rollback_pack_fs_target_strict(export_fs_snap)
                        except Exception as fs_rb_exc:
                            raise VppError(
                                f"Failed to record handoff '{handoff_id}' ({exc}) and export rollback failed: {fs_rb_exc}",
                                exit_code=1,
                            ) from exc
                        if isinstance(exc, VppError):
                            raise
                        if isinstance(exc, (duckdb.Error, OSError, ValueError)):
                            raise VppError(f"Failed to record handoff '{handoff_id}' in DuckDB: {exc}", exit_code=1) from exc
                        raise
            else:
                print(
                    f"[WARN] DuckDB workspace is read-only; skipped recording handoff '{handoff_id}'.",
                    file=sys.stderr,
                )

        if webhook_url is not None:
            try:
                delivery = dispatch_wh_fn(
                    handoff,
                    webhook_url=webhook_url,
                    hmac_key=signing_val,
                )
            except Exception as exc:
                raise VppError(f"Handoff webhook delivery failed: {exc}", exit_code=1) from exc
            print(
                f"[OK] Dispatched handoff webhook -> {delivery['endpoint']} "
                f"(HTTP {delivery['status_code']}, signed={delivery['signed']})",
                file=status_stream,
            )

        if fmt == "handoff-json" and out_arg:
            print(
                f"[OK] Exported {fmt} ({handoff_id}, sha256={payload_sha256[:16]}..., "
                f"recorded={recorded_in_db}): {written_files['handoff.json']}",
                file=status_stream,
            )
        elif fmt == "agent-pr-bundle":
            print(
                f"[OK] Exported {fmt} ({handoff_id}, sha256={payload_sha256[:16]}..., "
                f"recorded={recorded_in_db}): {bundle_record_path}",
                file=status_stream,
            )
        return 0

    try:
        db_ctx = db_cls(db_path, read_only=True)
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    with db_ctx as db:
        try:
            runs = list_runs_fn(db)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to query DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
        if not runs:
            raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
        run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
        if not any(r["run_id"] == run_id for r in runs):
            raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)

        diff_report = None
        if len(runs) >= 2:
            try:
                diff_report = diff_engine_cls(db, decisions_registry=decisions_reg).compare(target_run_id=run_id)
            except NoBaselineRunError:
                diff_report = None

        template_dir = getattr(args, "template_dir", None)
        finding_id = getattr(args, "finding_id", None)

        if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html"):
            from vulnparse_pin.reporting import renderer as _renderer

            try:
                if fmt == "dossier-md":
                    content = _renderer.render_dossier_markdown(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=template_dir
                    )
                elif fmt == "dossier-html":
                    content = _renderer.render_dossier_html(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=template_dir
                    )
                elif fmt == "roadmap-md":
                    content = _renderer.render_executive_roadmap_markdown(
                        db, run_id, diff_report=diff_report, template_dir=template_dir
                    )
                else:
                    content = _renderer.render_executive_roadmap_html(
                        db, run_id, diff_report=diff_report, template_dir=template_dir
                    )
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render '{fmt}' export: {exc}", exit_code=1) from exc

            if out_arg:
                written = write_text_fn(pfh, Path(out_arg), content, label=f"Export ({fmt})")
                print(f"[OK] Exported {fmt}: {written}")
            else:
                print(content)
            return 0

        if fmt in ("remediation-json", "remediation-md", "simulator-html"):
            from vulnparse_pin.reporting.renderer import (
                render_remediation_json,
                render_remediation_markdown,
                render_simulator_html,
            )

            try:
                if fmt == "remediation-json":
                    content = render_remediation_json(db, run_id)
                elif fmt == "remediation-md":
                    content = render_remediation_markdown(db, run_id)
                else:
                    content = render_simulator_html(db, run_id)
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render '{fmt}' export: {exc}", exit_code=1) from exc

            if out_arg:
                written = write_text_fn(pfh, Path(out_arg), content, label=f"Export ({fmt})")
                print(f"[OK] Exported {fmt}: {written}")
            else:
                print(content)
            return 0

        if fmt == "csv":
            csv_sanitization = not bool(getattr(args, "no_csv_sanitize", False))
            if not csv_sanitization and not bool(getattr(args, "confirm_unsafe_csv", False)):
                msg = (
                    "Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv "
                    "(spreadsheet formula injection protection)."
                )
                raise VppError(msg, exit_code=2)
            from vulnparse_pin.utils import csv_exporter as _csv_exp

            with rollback_safe_export_target(
                pfh, out_arg or f"vpp_{run_id}.csv", label="CSV Export File", auth_out_fn=auth_out_fn
            ) as target:
                invoke_csv_fn(
                    _csv_exp.export_duckdb_csv,
                    db,
                    run_id,
                    target,
                    profile=args.csv_profile,
                    pfh=pfh,
                    csv_sanitization=csv_sanitization,
                )
            print(f"[OK] Exported csv: {target}")
            return 0

        if fmt == "json":
            from vulnparse_pin.utils import reportgen as _reportgen

            with rollback_safe_export_target(
                pfh, out_arg or f"vpp_{run_id}.json", label="JSON Export File", auth_out_fn=auth_out_fn
            ) as target:
                invoke_json_fn(
                    _reportgen.export_duckdb_json,
                    db,
                    run_id,
                    target,
                    presentation=args.overlay_mode,
                    pfh=pfh,
                    pretty_print=bool(getattr(args, "pretty_print", False)),
                )
            print(f"[OK] Exported json: {target}")
            return 0

    raise VppError(f"Unsupported export format: {args.format}", exit_code=2)


def _build_verify_pfh(args: Any) -> PermFileHandler:
    import logging

    build_pfh_fn = _cmd_attr("build_pfh", build_pfh)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    build_run_log_fn = _cmd_attr("build_run_log", build_run_log)
    logger_cls = _cmd_attr("LoggerWrapper", LoggerWrapper)
    paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
    log_level = str(getattr(args, "log_level", "INFO") or "INFO").upper()
    silent_logger = logging.getLogger("vulnparse_pin.verify")
    if not silent_logger.handlers:
        silent_logger.addHandler(logging.NullHandler())
    silent_logger.propagate = False
    silent_logger.setLevel(getattr(logging, log_level, logging.INFO))

    pfh = build_pfh_fn(paths, silent_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(f"\n[Path Policy]\n{pfh.describe_policy()}", file=sys.stderr)
        return pfh

    raw_log_file = getattr(args, "log_file", None)
    custom_log_requested = bool(
        raw_log_file
        and str(raw_log_file).strip()
        and str(raw_log_file).strip() != "vulnparse_pin.log"
    )
    if custom_log_requested:
        paths.ensure_dirs()
        run_log_name = build_run_log_fn(str(raw_log_file).strip())
        run_log_path = pfh.ensure_writable_file(
            paths.log_dir / Path(run_log_name).name,
            label="Verify Log File",
            create_parents=True,
            overwrite=True,
        )
        pfh.logger = logger_cls(str(run_log_path), log_level=log_level)

    return pfh


def _resolve_manifest_output_path(
    raw_path: Any,
    *,
    key: str,
    manifest_dir: Optional[Path],
    check_symlinks: bool,
    pfh: Optional[PermFileHandler],
    rel_path: Optional[str] = None,
) -> Path:
    from vulnparse_pin.utils.runmanifest import _resolve_output_artifact_path

    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    candidate = _resolve_output_artifact_path(
        str(raw_path),
        rel_path=rel_path,
        base_dir=manifest_dir,
        allow_relocated=True,
        allow_external=False,
    )

    if check_symlinks:
        check_sym_fn(candidate, label=f"output artifact '{key}'")
    if pfh is not None:
        candidate = Path(pfh.ensure_readable_file(candidate, label=f"output artifact '{key}'"))
    if not candidate.is_file():
        raise ValueError(f"Listed output artifact '{key}' is missing: {candidate}")
    return candidate


def _verify_listed_manifest_outputs(
    manifest: Dict[str, Any],
    rm_module: Any,
    *,
    pfh: Optional[PermFileHandler] = None,
    manifest_dir: Optional[Path] = None,
) -> None:
    """Verify non-null manifest output files exist on disk and match recorded SHA-256 hashes."""
    resolve_out_fn = _cmd_attr("_resolve_manifest_output_path", _resolve_manifest_output_path)
    verify_outputs_fn = getattr(rm_module, "verify_runmanifest_outputs", None)
    if callable(verify_outputs_fn):
        verify_outputs_fn(manifest, base_dir=manifest_dir, pfh=pfh)
        return

    outputs = manifest.get("outputs") or {}
    outputs_rel = manifest.get("outputs_rel") or {}
    output_hashes = manifest.get("output_hashes") or manifest.get("outputs_sha256") or {}
    if not isinstance(outputs, dict):
        return
    if not isinstance(outputs_rel, dict):
        raise ValueError("RunManifest validation failed: outputs_rel must be an object.")

    check_symlinks = True if pfh is None else bool(getattr(pfh, "forbid_symlinks_read", True))
    file_sha_fn = getattr(rm_module, "_file_sha256", None)
    checked_paths: Dict[str, Path] = {}
    for key, raw_path in outputs.items():
        if not raw_path:
            continue
        checked_paths[str(key)] = resolve_out_fn(
            raw_path,
            key=str(key),
            manifest_dir=manifest_dir,
            check_symlinks=check_symlinks,
            pfh=pfh,
            rel_path=str(outputs_rel[key]) if outputs_rel.get(key) else None,
        )

    if isinstance(output_hashes, dict):
        for key, expected_hash in output_hashes.items():
            if not expected_hash:
                continue
            out_path = checked_paths.get(str(key))
            if out_path is None:
                raw_path = outputs.get(key)
                if not raw_path:
                    raise ValueError(f"Output hash recorded for missing output key '{key}'.")
                out_path = resolve_out_fn(
                    raw_path,
                    key=str(key),
                    manifest_dir=manifest_dir,
                    check_symlinks=check_symlinks,
                    pfh=pfh,
                    rel_path=str(outputs_rel[key]) if outputs_rel.get(key) else None,
                )
            actual_hash = file_sha_fn(out_path) if callable(file_sha_fn) else None
            if not actual_hash or not hmac.compare_digest(str(expected_hash), str(actual_hash)):
                raise ValueError(
                    f"Output artifact '{key}' digest mismatch: expected {expected_hash}, got {actual_hash}"
                )


def _looks_like_triage_archive(path: Path) -> bool:
    low = path.name.lower()
    return low.endswith((".tar.gz", ".tgz", ".tar", ".zip"))


def _peek_is_triage_manifest_json(path: Path, pfh: PermFileHandler) -> bool:
    try:
        with pfh.open_for_read(path, mode="rb", label="Manifest file") as fh:
            raw = fh.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            return False
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return False
    return isinstance(parsed, dict) and is_triage_evidence_manifest_dict(parsed)


def run_verify_command(args: Any) -> int:
    import vulnparse_pin.utils.runmanifest as _rm

    build_verify_fn = _cmd_attr("_build_verify_pfh", _build_verify_pfh)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    verify_outputs_fn = _cmd_attr("_verify_listed_manifest_outputs", _verify_listed_manifest_outputs)
    verify_triage_fn = _cmd_attr("verify_triage_evidence_bundle", verify_triage_evidence_bundle)

    if bool(getattr(args, "debug_path_policy", False)):
        build_verify_fn(args)
        return 0

    verify_path = Path(args.runmanifest)
    verify_fn = getattr(_rm, "verify_runmanifest", None) or getattr(_rm, "verify_runmanifest_file")
    try:
        pfh = build_verify_fn(args)
        if getattr(pfh, "forbid_symlinks_read", True):
            check_sym_fn(verify_path, label="RunManifest file")

        delegate_triage = False
        if os.path.lexists(str(verify_path)):
            st_target = os.lstat(verify_path)
            if stat.S_ISDIR(st_target.st_mode):
                if os.path.lexists(str(verify_path / "triage_evidence_manifest.json")):
                    delegate_triage = True
                else:
                    raise ValueError(
                        f"Directory does not contain triage_evidence_manifest.json: {verify_path}"
                    )
            elif stat.S_ISREG(st_target.st_mode) and _looks_like_triage_archive(verify_path):
                delegate_triage = True

        if not delegate_triage:
            readable_verify_path = Path(pfh.ensure_readable_file(verify_path, label="RunManifest file"))
            if _peek_is_triage_manifest_json(readable_verify_path, pfh):
                delegate_triage = True
        else:
            readable_verify_path = verify_path

        if delegate_triage:
            require_hmac = bool(getattr(args, "require_hmac", False))
            triage_hmac_env = getattr(args, "triage_hmac_env", None)
            mac_bytes: Optional[bytes] = None
            if triage_hmac_env is not None:
                mac_env_name = str(triage_hmac_env).strip()
                if not mac_env_name or not _VERIFY_ENV_NAME_RE.fullmatch(mac_env_name):
                    raise ValueError("--triage-hmac-env must be a valid environment variable name.")
                raw_mac = os.environ.get(mac_env_name)
                if not raw_mac or not raw_mac.strip():
                    raise ValueError(
                        f"Environment variable '{mac_env_name}' referenced by --triage-hmac-env is unset or empty."
                    )
                mac_bytes = raw_mac.encode("utf-8")
            else:
                raw_mac = os.environ.get(TRIAGE_HMAC_ENV)
                if raw_mac and raw_mac.strip():
                    mac_bytes = raw_mac.encode("utf-8")
            res = verify_triage_fn(
                readable_verify_path,
                pfh=pfh,
                hmac_key=mac_bytes,
                require_hmac=require_hmac,
                fail_on="tamper",
            )
            if bool(res.get("verified")) and bool(res.get("integrity_ok")):
                print(
                    f"[OK] TriageEvidenceManifest verified: {verify_path} "
                    f"(triage_id={res.get('triage_id')}, verdict={res.get('verdict')}, "
                    f"files={res.get('files_verified')}, hmac={res.get('hmac_verified')})"
                )
                return 0
            err_msg = "; ".join(str(e) for e in (res.get("errors") or [])) or str(
                res.get("failure_reason") or "verification failed"
            )
            print(
                f"[FAIL] TriageEvidenceManifest verification failed: {verify_path}: {err_msg}",
                file=sys.stderr,
            )
            return 1

        try:
            manifest = verify_fn(readable_verify_path, pfh=pfh)
        except TypeError:
            try:
                manifest = verify_fn(readable_verify_path)
            except TypeError:
                manifest = _rm.verify_runmanifest_file(readable_verify_path, pfh=pfh)
        verify_outputs_fn(
            manifest, _rm, pfh=pfh, manifest_dir=readable_verify_path.parent
        )
        entry_count = manifest.get("decision_ledger", {}).get("entry_count", 0)
        print(f"[OK] RunManifest verified: {verify_path} (entries={entry_count})")
        return 0
    except (ValueError, OSError, FilePathError, FilePermissionError) as exc:
        print(f"[FAIL] RunManifest verification failed: {verify_path}: {exc}", file=sys.stderr)
        return 1
