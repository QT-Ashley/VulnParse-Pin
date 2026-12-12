# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from importlib import resources
import inspect
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from typing import Any, Dict

from jinja2 import TemplateError

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import build_pfh
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.app.output import write_text_via_pfh
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir,
    authorize_output_path,
    build_feed_cache_policy,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _apply_ml_mode_override,
    _build_v2_ctx,
    _call_v2_duckdb_pipeline,
    _flush_ledger_to_db,
    _print_v2_summary,
    _stream_file_sha256,
    _stream_files_to_db,
)
from vulnparse_pin.cli.subcommands.source_loader import _collect_run_cves_and_purls
from vulnparse_pin.cli.subcommands.source_validation import _load_local_nvd_into_cache
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import FeedSpec, RunContext, Services
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache


def run_demo_command(args: Any) -> int:
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    config_src_cls = _cmd_attr("ConfigSource", ConfigSource)
    config_val_cls = _cmd_attr("ConfigValidator", ConfigValidator)
    config_proj_cls = _cmd_attr("ConfigProjector", ConfigProjector)
    asset_matcher_cls = _cmd_attr("AssetContextMatcher", AssetContextMatcher)
    decisions_reg_cls = _cmd_attr("DecisionsRegistry", DecisionsRegistry)
    build_pfh_fn = _cmd_attr("build_pfh", build_pfh)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    validate_db_fn = _cmd_attr("_validate_duckdb_paths", _validate_duckdb_paths)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    apply_ml_fn = _cmd_attr("_apply_ml_mode_override", _apply_ml_mode_override)
    fc_cls = _cmd_attr("FeedCacheManager", FeedCacheManager)
    nvd_cls = _cmd_attr("NVDFeedCache", NVDFeedCache)
    detector_cls = _cmd_attr("SchemaDetector", SchemaDetector)
    sha256_fn = _cmd_attr("_stream_file_sha256", _stream_file_sha256)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    ensure_run_fn = _cmd_attr("ensure_run", ensure_run)
    stream_files_fn = _cmd_attr("_stream_files_to_db", _stream_files_to_db)
    collect_cves_fn = _cmd_attr("_collect_run_cves_and_purls", _collect_run_cves_and_purls)
    load_nvd_fn = _cmd_attr("_load_local_nvd_into_cache", _load_local_nvd_into_cache)
    populate_fn = _cmd_attr("populate_enrichment_snapshots", populate_enrichment_snapshots)
    build_ctx_fn = _cmd_attr("_build_v2_ctx", _build_v2_ctx)
    call_pipe_fn = _cmd_attr("_call_v2_duckdb_pipeline", _call_v2_duckdb_pipeline)
    flush_ledger_fn = _cmd_attr("_flush_ledger_to_db", _flush_ledger_to_db)
    diff_engine_cls = _cmd_attr("DiffEngine", DiffEngine)
    write_text_fn = _cmd_attr("write_text_via_pfh", write_text_via_pfh)
    print_summary_fn = _cmd_attr("_print_v2_summary", _print_v2_summary)
    logger_cls = _cmd_attr("LoggerWrapper", LoggerWrapper)
    pfh_cls = _cmd_attr("PermFileHandler", PermFileHandler)
    build_feed_pol_fn = _cmd_attr("build_feed_cache_policy", build_feed_cache_policy)

    if bool(getattr(args, "debug_path_policy", False)):
        import logging

        paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
        demo_logger = logging.getLogger("vulnparse_pin.demo.cli")
        if not demo_logger.handlers:
            demo_logger.addHandler(logging.NullHandler())
        demo_logger.propagate = False
        pfh = build_pfh_fn(paths, demo_logger, args)
        print(f"\n[Path Policy]\n{pfh.describe_policy()}", file=sys.stderr)
        return 0

    from vulnparse_pin.reporting import renderer as _renderer
    from vulnparse_pin.utils import runmanifest as _rm
    from vulnparse_pin.utils.enricher import load_epss, load_kev
    from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource

    with ExitStack() as stack:
        demo_root = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        temp_work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vpp-demo-")))

        # Isolated AppPaths inside temp_work so demo never touches user cache or makes network calls
        cache_dir = temp_work / "cache"
        iso_paths = app_paths_cls(
            portable=True,
            base_dir=temp_work,
            config_dir=temp_work / "config",
            data_dir=temp_work,
            cache_dir=cache_dir,
            log_dir=temp_work / "logs",
            output_dir=temp_work / "outputs",
            nvd_dir=cache_dir / "nvd",
            nvd_feeds_dir=cache_dir / "nvd" / "feeds",
            kev_dir=cache_dir / "kev",
            epss_dir=cache_dir / "epss",
            exploitdb_dir=cache_dir / "exploit_db",
        )
        files = config_src_cls.ensure_files(iso_paths)

        bootstrap_log = iso_paths.log_dir / "demo.log"
        logger = logger_cls(str(bootstrap_log), log_level=str(getattr(args, "log_level", "INFO") or "INFO"))
        pfh = build_pfh_fn(iso_paths, logger, args)

        if bool(getattr(args, "debug_path_policy", False)):
            logger.print_info(f"\n{pfh.describe_policy()}", label="Path Policy")
            return 0

        db_path = auth_out_fn(pfh, args.db, label="Demo DuckDB Workspace")
        try:
            validate_db_fn(db_path)
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(db_path)):
            db_path.unlink()
        wal_path = Path(f"{db_path}.wal")
        if os.path.lexists(str(wal_path)):
            wal_path.unlink()

        out_dir = auth_dir_fn(pfh, args.output_dir, label="Demo Output Directory")

        init_ctx = RunContext(paths=iso_paths, pfh=pfh, logger=logger, services=None)
        payloads = config_src_cls.read_payloads(init_ctx, files)
        validation = config_val_cls.validate(init_ctx, payloads)
        bundle = config_proj_cls.project(validation)
        eff_bundle, eff_ml_mode = apply_ml_fn(bundle, args)
        cfg_yaml = eff_bundle.global_config
        feed_policy = build_feed_pol_fn(cfg_yaml)
        feed_specs = {
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        }
        feed_cache = fc_cls.from_ctx(init_ctx, specs=feed_specs, policy=feed_policy)
        nvd_cache = nvd_cls(init_ctx)
        detector = detector_cls(PARSER_SPECS)

        def _make_run_ctx() -> RunContext:
            svc = Services(
                feed_cache=feed_cache,
                nvd_cache=nvd_cache,
                scoring_config=bundle.scoring_policy.to_v1_policy(),
                topn_config=None,
                ledger=LedgerService(),
                runmanifest_mode="compact",
                global_config=cfg_yaml,
            )
            return RunContext(paths=iso_paths, pfh=pfh, logger=logger, services=svc)

        demo_root_path = Path(demo_root)
        try:
            check_sym_fn(demo_root_path, label="Packaged Demo Fixtures")
            if pfh.enforce_roots_on_read:
                pfh.allow_workspace_root(demo_root_path)
        except (ValueError, FilePathError) as exc:
            raise VppError(str(exc), exit_code=1) from exc

        assets_path = demo_root_path / "assets.yaml"
        decisions_path = demo_root_path / "decisions.yaml"
        asset_matcher, demo_assets_sha256 = asset_matcher_cls.from_file_with_sha256(
            assets_path, pfh=pfh, prefixed=True
        )
        decisions_reg, demo_decisions_sha256 = decisions_reg_cls.from_file_with_sha256(
            decisions_path, pfh=pfh, prefixed=True
        )

        config_hashes = {
            "config_yaml_sha256": sha256_fn(files.global_yaml),
            "scoring_json_sha256": sha256_fn(files.scoring_json),
            "tn_triage_json_sha256": sha256_fn(files.topn_json),
            "assets_sha256": demo_assets_sha256,
            "decisions_sha256": demo_decisions_sha256,
        }

        intel_dir = demo_root / "intel_snapshot"
        now_dt = datetime.now(timezone.utc)
        base_dt = now_dt - timedelta(days=7)

        with db_cls(db_path) as db:
            # 1. Baseline run (prior state before CVE-2024-3094 entered KEV and before Log4Shell/Nuclei/Shadow assets)
            base_run_id = "demo-baseline"
            ctx_base = _make_run_ctx()
            ensure_run_fn(
                db,
                base_run_id,
                created_at_utc=base_dt.isoformat().replace("+00:00", "Z"),
                vpp_version=__version__,
                profile=args.profile,
                config_sha256=config_hashes["config_yaml_sha256"],
                assets_sha256=config_hashes["assets_sha256"],
                decisions_sha256=config_hashes["decisions_sha256"],
                input_files=["demo_baseline.nessus"],
                overwrite=True,
            )
            stream_files_fn(
                ctx_base,
                detector,
                db,
                base_run_id,
                [demo_root / "demo_baseline.nessus"],
                asset_matcher=asset_matcher,
            )
            base_cves, base_purls = collect_cves_fn(db, base_run_id)
            load_nvd_fn(ctx_base, nvd_cache, intel_dir / "nvd.json", target_cves=base_cves)
            base_sources = {
                "nvd_cache": nvd_cache,
                "nvd_status": "Offline (Demo Baseline Snapshot)",
                "kev_data": {},
                "epss_data": {
                    "CVE-2024-3094": {"epss_score": 0.005, "epss_percentile": 0.52},
                    "CVE-2023-38545": {"epss_score": 0.0021, "epss_percentile": 0.42},
                    "CVE-2023-4863": {"epss_score": 0.015, "epss_percentile": 0.72},
                },
                "exploit_data": {},
                "sources": {
                    "nvd": "Offline (Demo Baseline Snapshot)",
                    "kev": False,
                    "epss": True,
                    "epss_model_version": "v2025.03.14",
                    "epss_score_date": "2026-10-25",
                },
            }
            populate_fn(
                db, base_run_id, ctx_base, base_sources, target_cves=base_cves, target_purls=base_purls
            )
            v2_base_ctx = build_ctx_fn(
                ctx_base, db=db, run_id=base_run_id, asset_matcher=asset_matcher, decisions_registry=decisions_reg
            )
            call_pipe_fn(
                v2_base_ctx,
                bundle=eff_bundle,
                profile=args.profile,
                decisions_registry=decisions_reg,
                now_utc=base_dt,
                ml_mode=eff_ml_mode,
            )
            flush_ledger_fn(db, base_run_id, v2_base_ctx)

            # 2. Current multi-scanner run (Nessus + Trivy SARIF + Nuclei JSONL + Semgrep SARIF + Nmap)
            curr_run_id = "demo-current"
            ctx_curr = _make_run_ctx()
            demo_scan_files = [
                demo_root / "demo.nessus",
                demo_root / "demo_trivy.sarif",
                demo_root / "demo_nuclei.jsonl",
                demo_root / "demo_semgrep.sarif",
            ]
            ensure_run_fn(
                db,
                curr_run_id,
                created_at_utc=now_dt.isoformat().replace("+00:00", "Z"),
                vpp_version=__version__,
                profile=args.profile,
                config_sha256=config_hashes["config_yaml_sha256"],
                assets_sha256=config_hashes["assets_sha256"],
                decisions_sha256=config_hashes["decisions_sha256"],
                input_files=[p.name for p in demo_scan_files],
                baseline_run_id=base_run_id,
                overwrite=True,
            )
            stream_files_fn(
                ctx_curr,
                detector,
                db,
                curr_run_id,
                demo_scan_files,
                asset_matcher=asset_matcher,
            )
            curr_cves, curr_purls = collect_cves_fn(db, curr_run_id)
            load_nvd_fn(ctx_curr, nvd_cache, intel_dir / "nvd.json", target_cves=curr_cves)
            kev_data = load_kev(
                ctx_curr, str(intel_dir / "kev.json"), force_refresh=True, allow_regen=True, target_cves=curr_cves
            )
            epss_data = load_epss(
                ctx_curr,
                path_url=str(intel_dir / "epss.csv"),
                force_refresh=True,
                allow_regen=True,
                target_cves=curr_cves,
            )
            exploit_data = load_exploit_data(
                ctx_curr, source=str(intel_dir / "exploitdb.csv"), force_refresh=True, allow_regen=True
            )
            ghsa_src = GHSAEnrichmentSource(ctx_curr)
            ghsa_src.load_offline(
                db_path=str(intel_dir / "ghsa"),
                target_cves=curr_cves,
                target_purls=curr_purls or None,
                force_reindex=True,
            )
            curr_sources = {
                "nvd_cache": nvd_cache,
                "nvd_status": "Offline (Demo Intel Snapshot)",
                "kev_data": kev_data,
                "epss_data": epss_data,
                "exploit_data": exploit_data,
                "ghsa_source": ghsa_src,
                "sources": {
                    "nvd": "Offline (Demo Intel Snapshot)",
                    "kev": True,
                    "kev_catalog_version": getattr(kev_data, "catalog_version", None),
                    "kev_date_released": getattr(kev_data, "date_released", None),
                    "kev_sha256": getattr(kev_data, "source_sha256", None),
                    "epss": True,
                    "epss_model_version": getattr(epss_data, "model_version", None),
                    "epss_score_date": getattr(epss_data, "score_date", None),
                    "epss_sha256": getattr(epss_data, "source_sha256", None),
                    "exploitdb": True,
                    "ghsa": True,
                    "osv": False,
                },
            }
            populate_fn(
                db, curr_run_id, ctx_curr, curr_sources, target_cves=curr_cves, target_purls=curr_purls
            )
            v2_curr_ctx = build_ctx_fn(
                ctx_curr, db=db, run_id=curr_run_id, asset_matcher=asset_matcher, decisions_registry=decisions_reg
            )
            call_pipe_fn(
                v2_curr_ctx,
                bundle=eff_bundle,
                profile=args.profile,
                nmap_path=str(demo_root / "demo_nmap.xml"),
                decisions_registry=decisions_reg,
                now_utc=now_dt,
                ml_mode=eff_ml_mode,
            )
            flush_ledger_fn(db, curr_run_id, v2_curr_ctx)

            diff_report = diff_engine_cls(
                db, decisions_registry=decisions_reg, now_utc=now_dt
            ).compare(base_run_id, curr_run_id, persist=True)

            template_dir = getattr(args, "template_dir", None)
            try:
                dossier_paths = _renderer.export_dossier_bundle(
                    db,
                    curr_run_id,
                    out_dir,
                    diff_report=diff_report,
                    template_dir=template_dir,
                    pfh=pfh,
                )
                roadmap_html = _renderer.render_executive_roadmap_html(
                    db,
                    curr_run_id,
                    diff_report=diff_report,
                    template_dir=template_dir,
                )
                simulator_html = _renderer.render_simulator_html(db, curr_run_id)
            except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(f"Failed to render demo report templates: {exc}", exit_code=1) from exc
            roadmap_path = write_text_fn(
                pfh, out_dir / "executive_roadmap.html", roadmap_html, label="Executive Roadmap HTML"
            )
            simulator_path = write_text_fn(
                pfh,
                out_dir / "remediation_simulator.html",
                simulator_html,
                label="Interactive Remediation Simulator HTML",
            )

            rm_path = auth_out_fn(pfh, out_dir / "runmanifest.json", label="Demo RunManifest")
            outputs_meta = {
                "json": None,
                "csv": None,
                "executive_markdown": str(dossier_paths["markdown"]),
                "technical_markdown": str(dossier_paths["markdown"]),
                "dossier_html": str(dossier_paths["html"]),
                "executive_roadmap_html": str(roadmap_path),
            }
            build_rm_db = getattr(_rm, "build_runmanifest_from_db", None)
            if callable(build_rm_db):
                rm_kwargs: Dict[str, Any] = {
                    "config_hashes": config_hashes,
                    "outputs": outputs_meta,
                    "mode": "compact",
                }
                try:
                    if "manifest_dir" in inspect.signature(build_rm_db).parameters:
                        rm_kwargs["manifest_dir"] = rm_path.parent
                except (TypeError, ValueError):
                    pass
                manifest = build_rm_db(
                    db,
                    curr_run_id,
                    **rm_kwargs,
                )
                _rm.write_runmanifest(v2_curr_ctx, manifest, rm_path)
                digest = (manifest.get("verification") or {}).get("manifest_digest")
                if digest:
                    db.execute("UPDATE runs SET manifest_digest = ? WHERE run_id = ?", [digest, curr_run_id])
            else:
                rm_path = None

            print_summary_fn(
                db,
                curr_run_id,
                profile=args.profile,
                diff_report=diff_report,
                outputs={
                    "dossier_md": Path(dossier_paths["markdown"]),
                    "dossier_html": Path(dossier_paths["html"]),
                    "roadmap_html": roadmap_path,
                    "simulator_html": simulator_path,
                    "runmanifest": rm_path,
                },
                db_path=db_path,
            )

    if bool(getattr(args, "gui", False)):
        from vulnparse_pin.cli.subcommands.surfaces_cmd import run_gui_command

        gui_fn = _cmd_attr("run_gui_command", run_gui_command)
        gui_args = SimpleNamespace(
            db=str(db_path),
            run_id="demo-current",
            host="127.0.0.1",
            port=8787,
            no_open=not sys.stdout.isatty(),
            allow_write=False,
            auth_token_env=None,
            allowed_hosts=None,
            assets=None,
            decisions=None,
            workspace_root=str(db_path.resolve().parent),
            template_dir=getattr(args, "template_dir", None),
            portable=getattr(args, "portable", None),
            forbid_symlinks_read=getattr(args, "forbid_symlinks_read", True),
            forbid_symlinks_write=getattr(args, "forbid_symlinks_write", True),
            enforce_root_read=getattr(args, "enforce_root_read", False),
            enforce_root_write=getattr(args, "enforce_root_write", True),
            file_mode=getattr(args, "file_mode", 0o600),
            dir_mode=getattr(args, "dir_mode", 0o700),
            debug_path_policy=False,
            log_level=getattr(args, "log_level", "INFO"),
            log_file=getattr(args, "log_file", "vulnparse_pin.log"),
        )
        return gui_fn(gui_args)

    if not bool(getattr(args, "no_ui", False)) and sys.stdout.isatty():
        import logging

        try:
            import textual
            _ = textual
            from vulnparse_pin.ui.app import VppApp
        except ImportError:
            print('Interactive TUI skipped (optional dependency missing). Install with: pip install "vulnparse-pin[ui]"')
            return 0
        demo_ui_logger = logging.getLogger("vulnparse_pin.demo.ui")
        if not demo_ui_logger.handlers:
            demo_ui_logger.addHandler(logging.NullHandler())
        demo_ui_logger.propagate = False
        demo_ui_roots = [out_dir.resolve(), db_path.resolve().parent]
        demo_ui_pfh = pfh_cls(
            logger=demo_ui_logger,
            root_dir=demo_ui_roots[0],
            allowed_roots=list(dict.fromkeys(demo_ui_roots)),
            max_log_path_chars=80,
            hide_home=True,
            forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
            forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
            enforce_roots_on_read=bool(getattr(args, "enforce_root_read", False)),
            enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
            file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
            dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
        )
        demo_ui_paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
        app = VppApp(
            db_path=db_path,
            run_id="demo-current",
            output_dir=out_dir,
            template_dir=getattr(args, "template_dir", None),
            pfh=demo_ui_pfh,
            config_bundle=eff_bundle,
            app_paths=demo_ui_paths,
        )
        app.run()
        if getattr(app, "_exception", None) is not None:
            raise VppError(f"TUI error: {app._exception}", exit_code=1)

    return 0
