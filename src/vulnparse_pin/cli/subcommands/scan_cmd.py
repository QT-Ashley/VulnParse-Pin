# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Set
from uuid import uuid4

import duckdb
from jinja2 import TemplateError

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.app.output import export_v2_outputs, validate_webhook_runtime_config
from vulnparse_pin.app.runtime_helpers import authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_health import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.shared import (
    _apply_ml_mode_override,
    _apply_ml_mode_to_ctx,
    _build_v2_ctx,
    _call_v2_duckdb_pipeline,
    _flush_ledger_to_db,
    _has_url_scheme,
    _is_http_url,
    _load_assets_target,
    _load_decisions_target,
    _print_v2_summary,
    _stream_file_sha256,
    _stream_files_to_db,
)
from vulnparse_pin.cli.subcommands.source_loader import _collect_run_cves_and_purls, _load_duckdb_sources
from vulnparse_pin.cli.subcommands.source_validation import _prevalidate_duckdb_source_args
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry, merge_decisions_registries
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import delete_run, ensure_run


def run_scan_command(args: Any) -> int:
    # Enforce unsafe CSV guard immediately before bootstrapping directories/logs
    if getattr(args, "no_csv_sanitize", False) and not getattr(args, "confirm_unsafe_csv", False):
        raise VppError(
            "Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv.",
            exit_code=2,
        )

    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    validate_wh_fn = _cmd_attr("validate_webhook_runtime_config", validate_webhook_runtime_config)
    prevalidate_src_fn = _cmd_attr("_prevalidate_duckdb_source_args", _prevalidate_duckdb_source_args)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    validate_db_fn = _cmd_attr("_validate_duckdb_paths", _validate_duckdb_paths)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    merge_dec_fn = _cmd_attr("merge_decisions_registries", merge_decisions_registries)
    sha256_fn = _cmd_attr("_stream_file_sha256", _stream_file_sha256)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    ensure_run_fn = _cmd_attr("ensure_run", ensure_run)
    stream_files_fn = _cmd_attr("_stream_files_to_db", _stream_files_to_db)
    apply_ml_fn = _cmd_attr("_apply_ml_mode_override", _apply_ml_mode_override)
    apply_ml_ctx_fn = _cmd_attr("_apply_ml_mode_to_ctx", _apply_ml_mode_to_ctx)
    load_sources_fn = _cmd_attr("_load_duckdb_sources", _load_duckdb_sources)
    collect_cves_fn = _cmd_attr("_collect_run_cves_and_purls", _collect_run_cves_and_purls)
    populate_fn = _cmd_attr("populate_enrichment_snapshots", populate_enrichment_snapshots)
    build_ctx_fn = _cmd_attr("_build_v2_ctx", _build_v2_ctx)
    call_pipe_fn = _cmd_attr("_call_v2_duckdb_pipeline", _call_v2_duckdb_pipeline)
    flush_ledger_fn = _cmd_attr("_flush_ledger_to_db", _flush_ledger_to_db)
    diff_engine_cls = _cmd_attr("DiffEngine", DiffEngine)
    delete_run_fn = _cmd_attr("delete_run", delete_run)
    export_v2_fn = _cmd_attr("export_v2_outputs", export_v2_outputs)
    print_summary_fn = _cmd_attr("_print_v2_summary", _print_v2_summary)

    if not bool(getattr(args, "debug_path_policy", False)):
        pre_paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
        skip_dbs: Set[str] = set()
        if bool(getattr(args, "no_nvd", False)):
            skip_dbs.add("nvd_cache.sqlite3")
        if bool(getattr(args, "no_kev", False)):
            skip_dbs.add("kev_cache.sqlite3")
        if bool(getattr(args, "no_epss", False)):
            skip_dbs.add("epss_cache.sqlite3")
        allow_stale_sig = bool(getattr(args, "allow_regen", False)) or bool(
            getattr(args, "refresh_cache", False)
        )
        verify_caches_fn(
            pre_paths,
            skip_dbs=skip_dbs,
            allow_stale_sig=allow_stale_sig,
        )

    runtime = init_rt_fn(args)
    if runtime.debug_path_policy_only:
        return 0

    ctx = runtime.ctx
    pfh = runtime.pfh
    validate_wh_fn(ctx)
    prevalidate_src_fn(ctx, args, runtime)

    db_path = auth_out_fn(pfh, args.db, label="DuckDB Workspace")
    try:
        validate_db_fn(db_path)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    asset_matcher: Optional[AssetContextMatcher] = None
    assets_sha: Optional[str] = None
    if getattr(args, "assets", None):
        asset_matcher, assets_sha = load_assets_fn(pfh, args.assets)

    decisions_reg: Optional[DecisionsRegistry] = None
    decisions_sha: Optional[str] = None
    if getattr(args, "decisions", None):
        decisions_reg, decisions_sha = load_decisions_fn(pfh, args.decisions)
    if asset_matcher is not None and asset_matcher.inline_decisions:
        decisions_reg = merge_dec_fn(decisions_reg, asset_matcher.inline_decisions_registry())

    vex_reg: Optional[Any] = None
    vex_sha: Optional[str] = None
    raw_vex_arg = getattr(args, "vex", None)
    if raw_vex_arg:
        from vulnparse_pin.core.vex import load_vex_files

        raw_vex_list = [raw_vex_arg] if isinstance(raw_vex_arg, (str, Path)) else list(raw_vex_arg)
        vex_paths: List[Path] = []
        for raw_vp in raw_vex_list:
            vp_s = str(raw_vp or "").strip()
            if not vp_s or "\x00" in vp_s:
                raise VppError("--vex path must not be empty or whitespace.", exit_code=2)
            if _is_http_url(vp_s) or _has_url_scheme(vp_s):
                raise VppError(
                    f"--vex expects a local file path, not a URL: {vp_s}",
                    exit_code=2,
                )
            try:
                ctx.pfh.ensure_readable_file(vp_s, label="VEX Document")
            except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(f"Invalid VEX file '{vp_s}': {exc}", exit_code=1) from exc
            # Pass the un-resolved path so load_vex_files() enforces its defense-in-depth
            # symlink rejection even when --allow-symlinks-read is enabled.
            vex_paths.append(Path(vp_s).expanduser())
        try:
            vex_reg = load_vex_files(vex_paths, pfh=pfh)
        except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Invalid VEX document(s): {exc}", exit_code=1) from exc
        raw_vex_agg = str(getattr(vex_reg, "aggregate_sha256", "") or "").strip()
        if raw_vex_agg:
            vex_sha = raw_vex_agg if raw_vex_agg.startswith("sha256:") else f"sha256:{raw_vex_agg}"

    run_id = getattr(args, "run_id", None) or (
        f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
    )
    config_hashes = {
        "config_yaml_sha256": sha256_fn(runtime.cfg_yaml_path),
        "scoring_json_sha256": sha256_fn(runtime.cfg_score_path),
        "tn_triage_json_sha256": sha256_fn(runtime.cfg_topn_path),
        "assets_sha256": assets_sha,
        "decisions_sha256": decisions_sha,
        "vex_sha256": vex_sha,
    }

    try:
        db_ctx = db_cls(db_path)
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    with db_ctx as db:
        baseline_id = getattr(args, "baseline_run_id", None)
        if baseline_id:
            if db.execute("SELECT 1 FROM runs WHERE run_id = ?", [baseline_id]).fetchone() is None:
                raise VppError(f"Baseline run '{baseline_id}' does not exist in {db_path}.", exit_code=1)

        had_existing_run = db.execute("SELECT 1 FROM runs WHERE run_id = ?", [run_id]).fetchone() is not None
        diff_report = None
        try:
            ensure_run_fn(
                db,
                run_id,
                vpp_version=__version__,
                profile=args.profile,
                config_sha256=config_hashes["config_yaml_sha256"],
                assets_sha256=assets_sha,
                decisions_sha256=decisions_sha,
                vex_sha256=vex_sha,
                input_files=[str(p) for p in args.input_files],
                baseline_run_id=baseline_id,
                overwrite=bool(getattr(args, "run_id", None)),
            )

            stream_files_fn(
                ctx,
                runtime.detector,
                db,
                run_id,
                args.input_files,
                asset_matcher=asset_matcher,
                allow_large=bool(getattr(args, "allow_large", False)),
                allow_degraded_input=bool(getattr(args, "allow_degraded_input", True)),
                strict_ingestion=bool(getattr(args, "strict_ingestion", False))
                or bool(getattr(args, "strict_schema", False)),
                min_ingestion_confidence=float(getattr(args, "min_ingestion_confidence", 0.0) or 0.0),
                show_ingestion_summary=bool(getattr(args, "show_ingestion_summary", False)),
            )

            eff_bundle, eff_ml_mode = apply_ml_fn(runtime.config_bundle, args)
            ctx = apply_ml_ctx_fn(ctx, eff_bundle)
            sources = load_sources_fn(ctx, db, run_id, args, runtime)
            target_cves, target_purls = collect_cves_fn(db, run_id)
            populate_fn(
                db,
                run_id,
                ctx,
                sources,
                target_cves=target_cves,
                target_purls=target_purls,
            )

            v2_ctx = build_ctx_fn(
                ctx,
                db=db,
                run_id=run_id,
                asset_matcher=asset_matcher,
                decisions_registry=decisions_reg,
                vex_registry=vex_reg,
            )
            call_pipe_fn(
                v2_ctx,
                bundle=eff_bundle,
                profile=args.profile,
                nmap_path=str(args.nmap_ctx) if getattr(args, "nmap_ctx", None) else None,
                decisions_registry=decisions_reg,
                vex_registry=vex_reg,
                ml_mode=eff_ml_mode,
            )
            flush_ledger_fn(db, run_id, v2_ctx)

            if baseline_id:
                try:
                    diff_report = diff_engine_cls(db, decisions_registry=decisions_reg).compare(
                        baseline_id, run_id, persist=True
                    )
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
        except Exception:
            if not had_existing_run:
                try:
                    delete_run_fn(db, run_id)
                except Exception:
                    pass
            raise

        try:
            written = export_v2_fn(
                ctx=v2_ctx,
                db=db,
                run_id=run_id,
                args=args,
                diff_report=diff_report,
                config_hashes=config_hashes,
            )
        except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Failed to export scan outputs: {exc}", exit_code=1) from exc
        print_summary_fn(
            db,
            run_id,
            profile=args.profile,
            diff_report=diff_report,
            outputs=written,
            db_path=db_path,
        )
    return 0
