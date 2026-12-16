# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
from typing import Any, List, Optional, Set

import duckdb
from jinja2 import TemplateError

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.app.output import write_text_via_pfh
from vulnparse_pin.app.runtime_helpers import authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.diff_re_enrich import _run_diff_re_enrich
from vulnparse_pin.cli.subcommands.intel_health import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.shared import (
    _HANDOFF_ID_RE,
    _apply_ml_mode_override,
    _apply_ml_mode_to_ctx,
    _authorize_existing_db_path,
    _build_v2_ctx,
    _call_v2_duckdb_pipeline,
    _evaluate_fail_gate_compat,
    _load_assets_target,
    _load_decisions_target,
    _resolve_cli_handoff_signing_value,
    _stream_files_to_db,
)
from vulnparse_pin.cli.subcommands.source_loader import _collect_run_cves_and_purls, _load_duckdb_sources
from vulnparse_pin.cli.subcommands.source_validation import _prevalidate_duckdb_source_args
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import merge_decisions_registries
from vulnparse_pin.core.diff_engine import DiffEngine, evaluate_fail_gate
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.prompt_sanitization import sanitize_untrusted_text


def _validate_cli_path(raw: Any, flag_name: str, *, required: bool = True) -> Optional[str]:
    """Validate a raw CLI path value before Path(...) conversion; reject None/empty/whitespace/NUL."""
    if raw is None:
        if required:
            raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
        return None
    raw_str = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
    return raw_str.strip()


def run_diff_command(args: Any) -> int:
    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    resolve_sig_fn = _cmd_attr("_resolve_cli_handoff_signing_value", _resolve_cli_handoff_signing_value)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    prevalidate_src_fn = _cmd_attr("_prevalidate_duckdb_source_args", _prevalidate_duckdb_source_args)
    apply_ml_fn = _cmd_attr("_apply_ml_mode_override", _apply_ml_mode_override)
    apply_ml_ctx_fn = _cmd_attr("_apply_ml_mode_to_ctx", _apply_ml_mode_to_ctx)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    ensure_run_fn = _cmd_attr("ensure_run", ensure_run)
    stream_files_fn = _cmd_attr("_stream_files_to_db", _stream_files_to_db)
    load_sources_fn = _cmd_attr("_load_duckdb_sources", _load_duckdb_sources)
    collect_cves_fn = _cmd_attr("_collect_run_cves_and_purls", _collect_run_cves_and_purls)
    populate_fn = _cmd_attr("populate_enrichment_snapshots", populate_enrichment_snapshots)
    build_ctx_fn = _cmd_attr("_build_v2_ctx", _build_v2_ctx)
    call_pipe_fn = _cmd_attr("_call_v2_duckdb_pipeline", _call_v2_duckdb_pipeline)
    diff_engine_cls = _cmd_attr("DiffEngine", DiffEngine)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    write_text_fn = _cmd_attr("write_text_via_pfh", write_text_via_pfh)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    eval_gate_fn = _cmd_attr("evaluate_fail_gate", evaluate_fail_gate)
    eval_gate_compat_fn = _cmd_attr("_evaluate_fail_gate_compat", _evaluate_fail_gate_compat)
    merge_dec_fn = _cmd_attr("merge_decisions_registries", merge_decisions_registries)
    sanitize_fn = _cmd_attr("sanitize_untrusted_text", sanitize_untrusted_text)

    args._quiet_banner = True
    args._read_only_bootstrap = True
    re_enrich = bool(getattr(args, "re_enrich", False))

    base_pre = getattr(args, "base", None) or getattr(args, "base_opt", None)
    target_pre = getattr(args, "target", None) or getattr(args, "target_opt", None)

    def _pre_exists_as_file_or_symlink(raw_val: Optional[str]) -> bool:
        if not raw_val or "\x00" in str(raw_val):
            return False
        try:
            st = os.lstat(raw_val)
            return stat.S_ISLNK(st.st_mode) or stat.S_ISREG(st.st_mode)
        except (OSError, ValueError):
            return False

    is_file_pair_pre = _pre_exists_as_file_or_symlink(base_pre) and _pre_exists_as_file_or_symlink(target_pre)

    if not bool(getattr(args, "debug_path_policy", False)):
        pre_paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
        allow_stale_sig = bool(getattr(args, "allow_regen", False)) or bool(
            getattr(args, "refresh_cache", False)
        )
        if re_enrich:
            verify_caches_fn(pre_paths, allow_stale_sig=allow_stale_sig)
        elif is_file_pair_pre:
            skip_dbs_pre: Set[str] = set()
            if bool(getattr(args, "no_nvd", False)):
                skip_dbs_pre.add("nvd_cache.sqlite3")
            if bool(getattr(args, "no_kev", False)):
                skip_dbs_pre.add("kev_cache.sqlite3")
            if bool(getattr(args, "no_epss", False)):
                skip_dbs_pre.add("epss_cache.sqlite3")
            verify_caches_fn(
                pre_paths,
                skip_dbs=skip_dbs_pre,
                allow_stale_sig=allow_stale_sig,
            )
        elif not bool(getattr(args, "no_nvd", False)):
            verify_caches_fn(
                pre_paths,
                skip_dbs={
                    "kev_cache.sqlite3",
                    "epss_cache.sqlite3",
                    "ghsa_cache.sqlite3",
                    "osv_cache.sqlite3",
                    "vulncheck_euvd_cache.sqlite3",
                },
                allow_stale_sig=allow_stale_sig,
            )

    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    ctx = runtime.ctx
    pfh = runtime.pfh

    if re_enrich:
        for feed_key in ("kev", "epss", "exploit_db"):
            data_path, _, _ = runtime.feed_cache.resolve(feed_key)
            if os.path.lexists(str(data_path)):
                try:
                    runtime.feed_cache.ensure_feed_checksum(feed_key, allow_regen=False)
                except Exception as exc:
                    raise VppError(
                        f"Threat-intel feed cache integrity check failed for '{feed_key}': {exc}",
                        exit_code=1,
                    ) from exc

    raw_base_arg = getattr(args, "base", None)
    if raw_base_arg is None:
        raw_base_arg = getattr(args, "base_opt", None)
    raw_target_arg = getattr(args, "target", None)
    if raw_target_arg is None:
        raw_target_arg = getattr(args, "target_opt", None)
    base_arg = _validate_cli_path(raw_base_arg, "--base", required=False)
    target_arg = _validate_cli_path(raw_target_arg, "--target", required=False)
    decisions_arg = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=False)
    assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)
    output_pr_comment_arg = _validate_cli_path(
        getattr(args, "output_pr_comment", None), "--output-pr-comment", required=False
    )
    output_md_arg = _validate_cli_path(getattr(args, "output_md", None), "--output-md", required=False)
    output_json_arg = _validate_cli_path(getattr(args, "output_json", None), "--output-json", required=False)
    template_dir = _validate_cli_path(getattr(args, "template_dir", None), "--template-dir", required=False)
    verify_handoffs_raw = getattr(args, "verify_handoff", None)
    verify_handoffs: Optional[List[str]] = None
    if verify_handoffs_raw is not None:
        verify_handoffs = []
        for raw_ref in verify_handoffs_raw:
            ref = str(raw_ref or "").strip()
            if not ref or "\x00" in ref:
                raise VppError("--verify-handoff requires a non-empty handoff ID or file path.", exit_code=2)
            if _HANDOFF_ID_RE.fullmatch(ref) and not os.path.lexists(ref):
                verify_handoffs.append(ref)
            else:
                try:
                    checked_hf = pfh.ensure_readable_file(ref, label="Remediation Handoff")
                except (FilePathError, FilePermissionError, ValueError, OSError) as exc:
                    raise VppError(f"Invalid --verify-handoff file '{ref}': {exc}", exit_code=1) from exc
                verify_handoffs.append(str(checked_hf))
    handoff_signing_val = resolve_sig_fn(args)

    decisions_sha: Optional[str] = None
    decisions_reg = None
    if decisions_arg is not None:
        decisions_reg, decisions_sha = load_decisions_fn(pfh, decisions_arg)

    def _is_file_or_symlink(raw_val: Optional[str]) -> bool:
        if not raw_val:
            return False
        if "\x00" in str(raw_val):
            raise VppError("Invalid path argument: contains NUL byte.", exit_code=2)
        try:
            st = os.lstat(raw_val)
        except (OSError, ValueError):
            return False
        if stat.S_ISLNK(st.st_mode):
            pfh.ensure_readable_file(raw_val, label="Diff Input")
            return True
        return stat.S_ISREG(st.st_mode)

    base_is_file = _is_file_or_symlink(base_arg)
    target_is_file = _is_file_or_symlink(target_arg)
    if base_arg is not None and target_arg is not None and (base_is_file != target_is_file):
        raise VppError(
            f"Cannot diff a scan file with a missing path or run ID ('{base_arg}' vs '{target_arg}'). "
            "Provide two existing scan files or two run IDs.",
            exit_code=2,
        )

    is_file_pair = base_is_file and target_is_file
    if is_file_pair and re_enrich:
        raise VppError(
            "--re-enrich cannot be combined with scan file paths; pass run IDs from --db instead.",
            exit_code=2,
        )

    if is_file_pair:
        prevalidate_src_fn(ctx, args, runtime)
        eff_bundle, eff_ml_mode = apply_ml_fn(runtime.config_bundle, args)
        diff_ctx = apply_ml_ctx_fn(ctx, eff_bundle)
        diff_profile = getattr(args, "profile", None) or "default"
        asset_matcher = None
        if assets_arg is not None:
            asset_matcher, _ = load_assets_fn(pfh, assets_arg)
            if asset_matcher.inline_decisions:
                decisions_reg = merge_dec_fn(decisions_reg, asset_matcher.inline_decisions_registry())
        with db_cls(":memory:") as db:
            base_id = "diff-base"
            target_id = "diff-target"
            now_dt = datetime.now(timezone.utc)
            base_dt = now_dt - timedelta(seconds=5)
            for rid, fpath, ts in ((base_id, Path(base_arg), base_dt), (target_id, Path(target_arg), now_dt)):
                ensure_run_fn(
                    db,
                    rid,
                    created_at_utc=ts.isoformat().replace("+00:00", "Z"),
                    vpp_version=__version__,
                    profile=diff_profile,
                    input_files=[str(fpath)],
                    overwrite=True,
                )
                stream_files_fn(diff_ctx, runtime.detector, db, rid, [fpath], asset_matcher=asset_matcher)
                sources = load_sources_fn(diff_ctx, db, rid, args, runtime)
                sources["ml_policy"] = getattr(eff_bundle, "ml_policy", None)
                cves, purls = collect_cves_fn(db, rid)
                populate_fn(db, rid, diff_ctx, sources, target_cves=cves, target_purls=purls)
                v2_ctx = build_ctx_fn(
                    diff_ctx, db=db, run_id=rid, asset_matcher=asset_matcher, decisions_registry=decisions_reg
                )
                call_pipe_fn(
                    v2_ctx,
                    bundle=eff_bundle,
                    profile=diff_profile,
                    decisions_registry=decisions_reg,
                    now_utc=ts,
                    ml_mode=eff_ml_mode,
                )
            try:
                report = diff_engine_cls(db, decisions_registry=decisions_reg).compare(
                    base_id,
                    target_id,
                    persist=False,
                    verify_handoffs=verify_handoffs,
                    handoff_hmac_key=handoff_signing_val,
                    auto_verify_recorded_handoffs=(not bool(verify_handoffs)),
                    pfh=pfh,
                )
            except (ValueError, FilePathError, FilePermissionError, OSError, duckdb.Error) as exc:
                raise VppError(str(exc), exit_code=1) from exc
    elif re_enrich:
        _validate_cli_path(getattr(args, "db", None), "--db", required=True)
        report = _run_diff_re_enrich(
            args=args,
            runtime=runtime,
            ctx=ctx,
            pfh=pfh,
            base_arg=base_arg,
            target_arg=target_arg,
            decisions_reg=decisions_reg,
            decisions_sha=decisions_sha,
            verify_handoffs=verify_handoffs,
            handoff_signing_val=handoff_signing_val,
        )
    else:
        db_str = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
        assert db_str is not None
        db_path = auth_db_fn(pfh, db_str, read_only=False)
        try:
            db_ctx = db_cls(db_path)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
        with db_ctx as db:
            try:
                report = diff_engine_cls(db, decisions_registry=decisions_reg).compare(
                    base_arg,
                    target_arg,
                    persist=True,
                    verify_handoffs=verify_handoffs,
                    handoff_hmac_key=handoff_signing_val,
                    auto_verify_recorded_handoffs=(not bool(verify_handoffs)),
                    pfh=pfh,
                )
            except (ValueError, FilePathError, FilePermissionError, OSError, duckdb.Error) as exc:
                raise VppError(str(exc), exit_code=1) from exc

    sm = report.summary
    print(f"VPP Diff: {report.base_run_id} -> {report.target_run_id}")
    print(f"  Newly Introduced High Risk : {sm.newly_introduced_high_risk} (all new: {sm.newly_introduced_all})")
    print(f"  Threat Intel Escalated     : {sm.threat_intel_escalated}")
    print(
        f"  Verified Remediated        : {sm.verified_remediated} "
        f"(patched={sm.verified_remediated_confirmed}, asset_missing={sm.verified_remediated_asset_missing})"
    )
    print(f"  Invalidated Assumptions    : {sm.invalidated_assumptions}")
    print(
        f"  Shadow Assets Delta        : +{sm.shadow_assets_new} new / -{sm.shadow_assets_resolved} resolved"
    )
    fail_on_norm = str(getattr(args, "fail_on", "none") or "none").strip().lower()
    if (
        report.handoff_verifications
        or fail_on_norm in ("handoff-unverified", "triage-unverified")
    ):
        print(
            f"  Handoff Verifications      : {sm.handoffs_verified} checked "
            f"(closed={sm.handoffs_closed}, unverified={sm.handoffs_unverified})"
        )
        for hv in report.handoff_verifications:
            clean_source, _ = sanitize_fn(hv.source, max_chars=200)
            clean_summary, _ = sanitize_fn(hv.summary, max_chars=300)
            triage_status = getattr(hv, "forensic_triage_status", "NOT_REQUIRED")
            print(
                f"    - [{hv.status}] {hv.handoff_id} ({clean_source}): "
                f"closed={len(hv.closed_finding_ids)}/{hv.expected_findings_count}, "
                f"remaining={len(hv.remaining_finding_ids)}, "
                f"new_p1_or_kev={len(hv.new_p1_or_kev_finding_ids)}, "
                f"forensic_triage={triage_status} — {clean_summary}"
            )
        if fail_on_norm == "triage-unverified" or getattr(sm, "unverified_3day_triage_count", 0) > 0:
            print(
                f"  Unverified 3-Day Triage    : {int(getattr(sm, 'unverified_3day_triage_count', 0) or 0)}"
            )

    if output_pr_comment_arg is not None or output_md_arg is not None or output_json_arg is not None:
        from vulnparse_pin.app.output import (
            rollback_safe_export_target,
            rollback_safe_multi_export_session,
        )

        with rollback_safe_multi_export_session(pfh) as exp_session:
            if output_pr_comment_arg is not None:
                from vulnparse_pin.reporting import renderer as _renderer

                exp_session.prepare_file(output_pr_comment_arg, label="PR Diff Comment")
                try:
                    pr_md = _renderer.render_diff_pr_comment(report, template_dir=template_dir)
                except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
                    raise VppError(f"Failed to render PR diff comment: {exc}", exit_code=1) from exc
                write_text_fn(pfh, Path(output_pr_comment_arg), pr_md, label="PR Diff Comment")

            if output_md_arg is not None:
                from vulnparse_pin.reporting import renderer as _renderer

                exp_session.prepare_file(output_md_arg, label="Markdown Diff Report")
                try:
                    diff_md = _renderer.render_diff_pr_comment(report, template_dir=template_dir)
                except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
                    raise VppError(f"Failed to render Markdown diff report: {exc}", exit_code=1) from exc
                write_text_fn(pfh, Path(output_md_arg), diff_md, label="Markdown Diff Report")

            if output_json_arg is not None:
                exp_session.prepare_file(output_json_arg, label="JSON Diff Report")
                diff_json_text = json.dumps(report.to_dict(), indent=2, allow_nan=False) + "\n"
                with rollback_safe_export_target(
                    pfh, output_json_arg, label="JSON Diff Report", auth_out_fn=auth_out_fn
                ) as out_json:
                    with pfh.open_for_write(out_json, mode="w", encoding="utf-8", label="JSON Diff Report") as fh:
                        fh.write(diff_json_text)

    fail_on_val = getattr(args, "fail_on", "none")
    try:
        return eval_gate_fn(report, fail_on_val)
    except ValueError as exc:
        if str(fail_on_val).strip().lower() == "pre-kev":
            return eval_gate_compat_fn(report, fail_on_val)
        raise VppError(str(exc), exit_code=2) from exc
