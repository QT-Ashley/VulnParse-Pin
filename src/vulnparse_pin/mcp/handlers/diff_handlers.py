# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Diff-and-drift MCP tool handler mixin."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional
from uuid import uuid4

from vulnparse_pin.core.classes.dataclass import FeedSpec, RunContext, Services
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _ALLOWED_FAIL_ON,
    _HANDOFF_ID_RE,
    _SilentFeedLogger,
    _build_silent_mcp_logger,
    _evaluate_fail_gate_compat,
    _resolve_hmac_env_value,
    _tool_result,
)
from vulnparse_pin.mcp.handlers.diff_re_enrich import (
    load_offline_re_enrich_sources,
    reconcile_post_enrichment_snapshots,
)
from vulnparse_pin.storage.db import (
    VppDatabase,
    _validate_duckdb_paths,
    copy_readonly_duckdb_snapshot,
)
from vulnparse_pin.storage.repositories import _table_columns, _table_exists
from vulnparse_pin.utils.prompt_sanitization import frame_untrusted_payload


class McpDiffHandlersMixin:
    """Mixin implementing ``vpp_diff_and_drift`` and handoff reference validation."""

    def _validate_verify_handoffs_arg(self, raw_refs: Any) -> Optional[List[str]]:
        if raw_refs is None:
            return None
        if not isinstance(raw_refs, list):
            raise ValueError("'verify_handoffs' must be an array of handoff IDs or file paths.")
        if len(raw_refs) > 100:
            raise ValueError("'verify_handoffs' must contain at most 100 entries.")
        validated: List[str] = []
        for item in raw_refs:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("'verify_handoffs' entries must be non-empty strings.")
            ref = item.strip()
            if "\x00" in ref:
                raise ValueError("Handoff reference contains forbidden NUL byte.")
            anchored = self._anchor_mcp_path(ref)
            if _HANDOFF_ID_RE.fullmatch(ref) and not os.path.lexists(str(anchored)) and not os.path.lexists(ref):
                validated.append(ref)
            else:
                checked = self.pfh.ensure_readable_file(anchored, label="Remediation Handoff")
                validated.append(str(checked))
        return validated

    def _handle_diff_and_drift(self, args: Dict[str, Any]) -> Dict[str, Any]:
        base_run_id = args.get("base_run_id")
        target_run_id = args.get("target_run_id")
        raw_re_enrich = args.get("re_enrich", False)
        if not isinstance(raw_re_enrich, bool):
            raise ValueError("'re_enrich' must be a boolean.")
        re_enrich = raw_re_enrich
        fail_on = args.get("fail_on")
        if fail_on is not None and str(fail_on).strip().lower() not in _ALLOWED_FAIL_ON:
            raise ValueError(f"Unsupported fail_on '{fail_on}'.")
        parsed_verify_handoffs = self._validate_verify_handoffs_arg(args.get("verify_handoffs"))
        if "auto_verify_recorded_handoffs" in args:
            raw_auto_verify = args["auto_verify_recorded_handoffs"]
            if not isinstance(raw_auto_verify, bool):
                raise ValueError("'auto_verify_recorded_handoffs' must be a boolean.")
            auto_verify_recorded = raw_auto_verify
        else:
            auto_verify_recorded = not bool(parsed_verify_handoffs)
        resolved_signing_val = _resolve_hmac_env_value(args.get("hmac_env"), field_name="hmac_env")

        eff_reg, decisions_sha = self._load_effective_decisions_registry_with_sha256()
        diff_engine_cls = _tools_attr("DiffEngine", DiffEngine)

        if re_enrich:
            from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
            from vulnparse_pin.app.runtime_helpers import build_feed_cache_policy
            from vulnparse_pin.cli.commands import (
                _collect_run_cves_and_purls,
                _re_evaluate_stored_triage_assumptions,
                _verify_sqlite_caches_fail_closed,
            )
            from vulnparse_pin.core.diff_engine import (
                clone_run_for_re_enrichment,
                resolve_re_enrich_run_ids,
            )
            from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
            from vulnparse_pin.utils.feed_cache import FeedCacheManager

            bundle, paths = self._resolve_active_config_bundle_and_paths()
            _verify_sqlite_caches_fail_closed(paths)

            raw_db = self.config.db_path.expanduser()
            validate_duckdb_fn = _tools_attr("_validate_duckdb_paths", _validate_duckdb_paths)
            copy_snapshot_fn = _tools_attr("copy_readonly_duckdb_snapshot", copy_readonly_duckdb_snapshot)
            vpp_db_cls = _tools_attr("VppDatabase", VppDatabase)
            table_cols_fn = _tools_attr("_table_columns", _table_columns)
            table_exists_fn = _tools_attr("_table_exists", _table_exists)

            validate_duckdb_fn(raw_db)
            db_checked = self._db_pfh.ensure_readable_file(raw_db, label="DuckDB Workspace", log=False)
            with tempfile.TemporaryDirectory(prefix="vpp-mcp-diff-") as tmp_str:
                tmp_dir = Path(tmp_str)
                tmp_db = tmp_dir / db_checked.name
                snap_db = copy_snapshot_fn(db_checked, tmp_db, pfh=self._db_pfh)

                with vpp_db_cls(snap_db, read_only=False) as db:
                    base_id, target_src_id = resolve_re_enrich_run_ids(db, base_run_id, target_run_id)
                    runs_cols = table_cols_fn(db.conn, "runs") if table_exists_fn(db.conn, "runs") else set()
                    if "intel_metadata_json" in runs_cols and "profile" in runs_cols:
                        stored_row = db.execute(
                            "SELECT profile, intel_metadata_json FROM runs WHERE run_id = ?",
                            [target_src_id],
                        ).fetchone()
                    elif "profile" in runs_cols:
                        stored_row = db.execute(
                            "SELECT profile, NULL FROM runs WHERE run_id = ?",
                            [target_src_id],
                        ).fetchone()
                    else:
                        stored_row = None
                    stored_profile = str(stored_row[0]) if (stored_row and stored_row[0]) else None
                    try:
                        stored_intel_meta = json.loads(stored_row[1]) if (stored_row and stored_row[1]) else {}
                    except Exception:
                        stored_intel_meta = {}
                    if not isinstance(stored_intel_meta, dict):
                        stored_intel_meta = {}
                    effective_profile = stored_profile or "default"

                    snap_cols = table_cols_fn(db.conn, "enrichment_snapshots")
                    base_snap_cols = (
                        "cve_id",
                        "cvss_score",
                        "cvss_vector",
                        "cvss_version",
                        "cvss_provenance",
                        "epss_score",
                        "epss_percentile",
                        "in_kev",
                        "kev_date_added",
                        "kev_due_date",
                        "kev_ransomware",
                        "kev_required_action",
                        "verified_exploit",
                        "exploit_refs_json",
                        "ghsa_ids_json",
                        "osv_ids_json",
                    )
                    select_snap_cols = [c for c in base_snap_cols if c in snap_cols]
                    for opt_col in (
                        "epss_date",
                        "epss_model_version",
                        "pre_kev_flag",
                        "pre_kev_score",
                        "pre_kev_prob",
                        "pre_kev_model_version",
                        "pre_kev_reasons_json",
                        "epss_delta_7d",
                        "epss_delta_30d",
                        "epss_slope",
                        "in_vulncheck_kev",
                        "vulncheck_ransomware",
                        "euvd_id",
                        "euvd_exploited",
                        "euvd_score",
                    ):
                        if opt_col in snap_cols:
                            select_snap_cols.append(opt_col)

                    stored_snaps: List[Dict[str, Any]] = []
                    if table_exists_fn(db.conn, "enrichment_snapshots") and "cve_id" in snap_cols:
                        cur_snaps = db.execute(
                            f"SELECT {', '.join(select_snap_cols)} FROM enrichment_snapshots WHERE run_id = ?",
                            [target_src_id],
                        )
                        snap_col_names = [d[0] for d in cur_snaps.description]
                        stored_snaps = [dict(zip(snap_col_names, r)) for r in cur_snaps.fetchall()]

                    re_id = f"{target_src_id}__mcp_re_enriched_{uuid4().hex[:8]}"
                    clone_run_for_re_enrichment(
                        db,
                        target_src_id,
                        re_id,
                        baseline_run_id=base_id,
                        decisions_sha256=decisions_sha,
                        profile=effective_profile,
                    )

                    cves, purls = _collect_run_cves_and_purls(db, re_id)
                    for (pcve,) in db.execute(
                        "SELECT DISTINCT primary_cve FROM findings WHERE run_id = ? AND primary_cve IS NOT NULL",
                        [re_id],
                    ).fetchall():
                        if isinstance(pcve, str) and pcve.strip():
                            cves.add(pcve.strip().upper())
                    for snap in stored_snaps:
                        scve = snap.get("cve_id")
                        if isinstance(scve, str) and scve.strip():
                            cves.add(scve.strip().upper())

                    feed_logger = _SilentFeedLogger()
                    feed_specs = {
                        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
                        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
                        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
                    }
                    feed_policy = build_feed_cache_policy(bundle.global_config)
                    cache_roots = list(
                        dict.fromkeys(
                            [paths.cache_dir.expanduser().resolve(), paths.nvd_feeds_dir.expanduser().resolve()]
                        )
                    )
                    cache_pfh = PermFileHandler(
                        logger=_build_silent_mcp_logger(),
                        root_dir=cache_roots[0],
                        allowed_roots=cache_roots,
                        max_log_path_chars=80,
                        hide_home=True,
                        forbid_symlinks_read=self.config.forbid_symlinks_read,
                        forbid_symlinks_write=True,
                        enforce_roots_on_read=True,
                        enforce_roots_on_write=True,
                        file_mode=self.pfh.file_mode,
                        dir_mode=self.pfh.dir_mode,
                    )
                    feed_cache = FeedCacheManager(
                        cache_dir=paths.cache_dir,
                        pfh=cache_pfh,
                        logger=feed_logger,
                        specs=feed_specs,
                        policy=feed_policy,
                        nvd_feeds_dir=paths.nvd_feeds_dir,
                    )
                    services = Services(
                        db=db,
                        run_id=re_id,
                        decisions_registry=eff_reg,
                        ledger=LedgerService(),
                        feed_cache=feed_cache,
                        global_config=bundle.global_config,
                    )
                    v2_ctx = RunContext(
                        paths=paths,
                        pfh=cache_pfh,
                        logger=feed_logger,
                        services=services,
                        db=db,
                        run_id=re_id,
                        decisions_registry=eff_reg,
                    )

                    sources, epss_local_present = load_offline_re_enrich_sources(
                        paths=paths,
                        bundle=bundle,
                        cache_pfh=cache_pfh,
                        feed_cache=feed_cache,
                        v2_ctx=v2_ctx,
                        cves=cves,
                        stored_snaps=stored_snaps,
                        stored_intel_meta=stored_intel_meta,
                    )

                    populate_enrichment_snapshots(
                        db,
                        re_id,
                        v2_ctx,
                        sources,
                        target_cves=cves,
                        target_purls=purls,
                    )

                    ml_pol = getattr(bundle, "ml_policy", None)
                    eff_ml_mode = getattr(ml_pol, "mode", None) if ml_pol is not None else None
                    if eff_ml_mode is None and isinstance(getattr(bundle, "global_config", None), dict):
                        ml_cfg = bundle.global_config.get("ml")
                        if isinstance(ml_cfg, dict):
                            eff_ml_mode = ml_cfg.get("mode")
                    ml_enabled = str(eff_ml_mode or "").strip().lower() != "off"

                    reconcile_post_enrichment_snapshots(
                        db,
                        re_id,
                        stored_snaps,
                        epss_local_present=epss_local_present,
                        ml_enabled=ml_enabled,
                    )

                    run_v2_duckdb_pipeline(
                        v2_ctx,
                        bundle=bundle,
                        profile=effective_profile,
                        decisions_registry=eff_reg,
                    )
                    if eff_reg is None:
                        _re_evaluate_stored_triage_assumptions(
                            db,
                            target_src_id,
                            re_id,
                            ledger=getattr(getattr(v2_ctx, "services", None), "ledger", None),
                        )
                    report = diff_engine_cls(db, decisions_registry=eff_reg).compare(
                        base_id,
                        re_id,
                        persist=False,
                        verify_handoffs=parsed_verify_handoffs,
                        handoff_hmac_key=resolved_signing_val,
                        auto_verify_recorded_handoffs=auto_verify_recorded,
                        pfh=self.pfh,
                    )
        else:
            with self._open_db_ro() as db:
                report = diff_engine_cls(db, decisions_registry=eff_reg).compare(
                    base_run_id,
                    target_run_id,
                    persist=False,
                    verify_handoffs=parsed_verify_handoffs,
                    handoff_hmac_key=resolved_signing_val,
                    auto_verify_recorded_handoffs=auto_verify_recorded,
                    pfh=self.pfh,
                )

        eval_compat_fn = _tools_attr("_evaluate_fail_gate_compat", _evaluate_fail_gate_compat)
        gate_rc = eval_compat_fn(report, fail_on)
        payload = report.to_dict()
        payload["fail_on"] = fail_on or "none"
        payload["gate_exit_code"] = gate_rc
        payload["gate_triggered"] = gate_rc != 0
        sm = report.summary
        handoff_note = (
            f", handoffs={sm.handoffs_closed}/{sm.handoffs_verified} verified"
            if sm.handoffs_verified > 0
            else ""
        )
        return _tool_result(
            f"Diff {report.base_run_id} -> {report.target_run_id}: "
            f"+{sm.newly_introduced_high_risk} high-risk, {sm.threat_intel_escalated} escalated, "
            f"{sm.verified_remediated} remediated, {sm.invalidated_assumptions} invalidated"
            f"{handoff_note} (gate_triggered={gate_rc != 0}).",
            frame_untrusted_payload(payload),
        )
