# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Scan-and-diff MCP tool handler mixin."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Optional
from uuid import uuid4

from vulnparse_pin import __version__
from vulnparse_pin.core.assets_context import AssetContextMatcher
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import _ALLOWED_PROFILES, _tool_result
from vulnparse_pin.storage.repositories import delete_run, ensure_run, get_run_summary_counts
from vulnparse_pin.utils.prompt_sanitization import frame_untrusted_payload


class McpScanHandlersMixin:
    """Mixin implementing the opt-in write ``vpp_scan_and_diff`` handler."""

    def _handle_scan_and_diff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        from vulnparse_pin.app.bootstrap import initialize_runtime
        from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
        from vulnparse_pin.cli.commands import (
            _build_v2_ctx,
            _collect_run_cves_and_purls,
            _flush_ledger_to_db,
            _load_duckdb_sources,
            _stream_file_sha256,
            _stream_files_to_db,
            _verify_sqlite_caches_fail_closed,
        )
        from vulnparse_pin.core.passes import run_v2_duckdb_pipeline

        raw_inputs = args.get("inputs")
        if (
            not isinstance(raw_inputs, list)
            or not raw_inputs
            or not all(isinstance(x, str) and x.strip() for x in raw_inputs)
        ):
            raise ValueError("'inputs' must be a non-empty list of scan file paths.")
        if any("\x00" in item for item in raw_inputs):
            raise ValueError("'inputs' contains forbidden NUL byte.")
        profile = str(args.get("profile") or "default").strip().lower()
        if profile not in _ALLOWED_PROFILES:
            raise ValueError(f"Unsupported profile '{profile}'. Allowed: default, bod-26-04.")

        active_bundle, active_paths = self._resolve_active_config_bundle_and_paths()
        _verify_sqlite_caches_fail_closed(active_paths)

        input_paths = [
            self.pfh.ensure_readable_file(self._anchor_mcp_path(item.strip()), label="Scan Input File")
            for item in raw_inputs
        ]
        nmap_arg = args.get("nmap_path")
        nmap_checked: Optional[Path] = None
        if nmap_arg is not None:
            if not isinstance(nmap_arg, str):
                raise ValueError("'nmap_path' must be a path string.")
            if "\x00" in nmap_arg:
                raise ValueError("'nmap_path' contains forbidden NUL byte.")
            if nmap_arg.strip():
                anchored_nmap = self._anchor_mcp_path(nmap_arg.strip())
                nmap_checked = self.pfh.ensure_readable_file(anchored_nmap, label="Nmap XML")
                if nmap_checked.suffix.lower() != ".xml":
                    raise ValueError("Nmap adapter source must be an .xml file.")

        baseline_id = args.get("baseline_run_id")
        if baseline_id is not None:
            baseline_id = str(baseline_id).strip() or None
        if baseline_id:
            self._prevalidate_db_run(baseline_id, require_runs=True)

        asset_matcher_cls = _tools_attr("AssetContextMatcher", AssetContextMatcher)
        asset_matcher: Optional[AssetContextMatcher] = None
        assets_sha: Optional[str] = None
        raw_assets_scan = self._resolve_existing_assets_path()
        if raw_assets_scan is not None:
            assets_pfh = self._pfh_for_assets(raw_assets_scan)
            asset_matcher, assets_sha = asset_matcher_cls.from_file_with_sha256(
                raw_assets_scan, pfh=assets_pfh, prefixed=True
            )

        decisions_reg, decisions_sha = self._load_effective_decisions_registry_with_sha256(
            asset_matcher=asset_matcher
        )

        runtime_args = SimpleNamespace(
            portable=active_paths.portable,
            log_level="WARNING",
            log_file="vulnparse_pin.log",
            forbid_symlinks_read=self.pfh.forbid_symlinks_read,
            forbid_symlinks_write=self.pfh.forbid_symlinks_write,
            enforce_root_read=self.pfh.enforce_roots_on_read,
            enforce_root_write=self.pfh.enforce_roots_on_write,
            file_mode=self.pfh.file_mode,
            dir_mode=self.pfh.dir_mode,
            debug_path_policy=False,
            no_nvd=False,
            no_kev=False,
            no_epss=False,
            no_exploit=False,
            offline=True,
            kev_source="offline",
            epss_source="offline",
            exploit_source="offline",
            kev_feed=None,
            epss_feed=None,
            nvd_source=None,
            exploit_db=None,
            ghsa=None,
            ghsa_budget=None,
            osv=None,
            nmap_ctx=nmap_checked,
            refresh_cache=False,
            allow_regen=False,
            runmanifest_mode="compact",
            webhook_endpoint=None,
            webhook_oal_filter=None,
            _quiet_banner=True,
        )
        runtime = initialize_runtime(runtime_args, quiet_banner=True, paths_override=active_paths)
        for root in self.pfh.allowed_roots:
            runtime.pfh.allow_workspace_root(root)

        active_cfg_yaml = active_paths.config_dir / "config.yaml"
        config_sha = _stream_file_sha256(
            active_cfg_yaml if os.path.lexists(str(active_cfg_yaml)) else runtime.cfg_yaml_path
        )

        ensure_run_fn = _tools_attr("ensure_run", ensure_run)
        delete_run_fn = _tools_attr("delete_run", delete_run)
        get_summary_fn = _tools_attr("get_run_summary_counts", get_run_summary_counts)
        diff_engine_cls = _tools_attr("DiffEngine", DiffEngine)

        run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
        diff_dict: Optional[Dict[str, Any]] = None
        with self._open_db_rw() as db:
            if baseline_id and db.execute("SELECT 1 FROM runs WHERE run_id = ?", [baseline_id]).fetchone() is None:
                raise ValueError(f"Baseline run '{baseline_id}' does not exist in workspace.")
            ensure_run_fn(
                db,
                run_id,
                vpp_version=__version__,
                profile=profile,
                config_sha256=config_sha,
                assets_sha256=assets_sha,
                decisions_sha256=decisions_sha,
                input_files=[str(p) for p in input_paths],
                baseline_run_id=baseline_id,
                overwrite=False,
            )
            try:
                _stream_files_to_db(
                    runtime.ctx,
                    runtime.detector,
                    db,
                    run_id,
                    input_paths,
                    asset_matcher=asset_matcher,
                )
                sources = _load_duckdb_sources(runtime.ctx, db, run_id, runtime_args, runtime)
                cves, purls = _collect_run_cves_and_purls(db, run_id)
                populate_enrichment_snapshots(
                    db,
                    run_id,
                    runtime.ctx,
                    sources,
                    target_cves=cves,
                    target_purls=purls,
                )
                v2_ctx = _build_v2_ctx(
                    runtime.ctx,
                    db=db,
                    run_id=run_id,
                    asset_matcher=asset_matcher,
                    decisions_registry=decisions_reg,
                )
                run_v2_duckdb_pipeline(
                    v2_ctx,
                    bundle=active_bundle,
                    profile=profile,
                    nmap_path=str(nmap_checked) if nmap_checked else None,
                    decisions_registry=decisions_reg,
                )
                _flush_ledger_to_db(db, run_id, v2_ctx)
                if baseline_id:
                    diff_report = diff_engine_cls(db, decisions_registry=decisions_reg).compare(
                        baseline_id, run_id, persist=True
                    )
                    diff_dict = diff_report.to_dict()
                summary = get_summary_fn(db, run_id)
            except Exception:
                try:
                    delete_run_fn(db, run_id)
                except Exception:
                    pass
                raise

        structured = {
            "run_id": run_id,
            "profile": profile,
            "summary": summary,
            "diff": diff_dict,
        }
        return _tool_result(
            f"Completed scan run '{run_id}' ({summary['total_findings']} findings).",
            frame_untrusted_payload(structured),
        )
