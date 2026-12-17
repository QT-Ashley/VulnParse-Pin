# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import write_text_via_pfh
from vulnparse_pin.app.runtime_helpers import authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _load_assets_target,
)
from vulnparse_pin.core.assets_context import AssetContextMatcher
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import list_runs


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


def run_assets_command(args: Any) -> int:
    from io import StringIO
    from ruamel.yaml import YAML
    from vulnparse_pin.core.inventory_compiler import (
        audit_assets_against_db,
        bootstrap_shadow_stubs,
        compile_inventory_sources,
        merge_compiled_rules,
        render_assets_audit_markdown,
        write_assets_yaml,
    )

    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    write_text_fn = _cmd_attr("write_text_via_pfh", write_text_via_pfh)

    args._quiet_banner = True
    action = str(getattr(args, "action", "") or "").strip().lower()
    if action == "audit":
        args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    json_output = bool(getattr(args, "json_output", False))
    out_arg = _validate_cli_path(getattr(args, "output", None), "--output", required=False)
    out_md_arg = _validate_cli_path(getattr(args, "output_md", None), "--output-md", required=False)
    merge_arg = _validate_cli_path(getattr(args, "merge", None), "--merge", required=False)
    assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)

    if action == "compile":
        col_map: Dict[str, str] = {}
        for item in getattr(args, "column_map", None) or []:
            k, v = str(item).split("=", 1)
            col_map[k.strip().lower()] = v.strip()

        checked_inputs: List[Path] = []
        for inp in getattr(args, "inputs", None) or []:
            inp_str = _validate_cli_path(inp, "input path", required=True)
            assert inp_str is not None
            # Raw inventory export sources are unconditionally fail-closed on symlinks
            # (matching inventory_compiler._read_bytes_safe Pillar 4 invariant).
            try:
                check_sym_fn(Path(inp_str).expanduser(), label="Inventory Export")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
            checked_inputs.append(pfh.ensure_readable_file(inp_str, label="Inventory Export"))
        try:
            compiled = compile_inventory_sources(
                checked_inputs,
                source=str(getattr(args, "source", "auto") or "auto"),
                column_map=col_map or None,
                include_inactive=bool(getattr(args, "include_inactive", False)),
                default_private_exposure=getattr(args, "default_private_exposure", None),
                pfh=pfh,
            )
        except Exception as exc:
            raise VppError(f"Failed to compile inventory sources: {exc}", exit_code=1) from exc

        stats = dict(compiled.get("stats") or {})
        out_doc: Dict[str, Any] = {"version": "v2", "rules": list(compiled.get("rules") or [])}
        merge_stats: Optional[Dict[str, int]] = None
        if merge_arg is not None:
            if getattr(pfh, "forbid_symlinks_read", True):
                try:
                    check_sym_fn(Path(merge_arg).expanduser(), label="Existing Assets Config")
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
            merge_file = pfh.ensure_readable_file(merge_arg, label="Existing Assets Config")
            try:
                safe_y = YAML(typ="safe", pure=True)
                with pfh.open_for_read(merge_file, mode="r", encoding="utf-8", label="Existing Assets Config") as fh:
                    existing_doc = safe_y.load(fh.read()) or {}
                if not isinstance(existing_doc, dict):
                    raise ValueError("Existing assets.yaml root must be a mapping/object.")
                out_doc, merge_stats = merge_compiled_rules(
                    existing_doc,
                    out_doc["rules"],
                    overwrite_pinned=bool(getattr(args, "overwrite_pinned", False)),
                )
            except Exception as exc:
                raise VppError(f"Failed to merge compiled rules with '{merge_arg}': {exc}", exit_code=1) from exc

        if out_arg is not None:
            out_path = auth_out_fn(pfh, out_arg, label="Compiled Assets YAML")
            try:
                written = write_assets_yaml(out_path, out_doc, pfh=pfh)
            except Exception as exc:
                raise VppError(f"Failed to write compiled assets.yaml: {exc}", exit_code=1) from exc
            if json_output:
                print(
                    json.dumps(
                        {
                            "action": "compile",
                            "output_path": str(written),
                            "rule_count": len(out_doc.get("rules") or []),
                            "stats": stats,
                            "merge_stats": merge_stats,
                        },
                        indent=2,
                        allow_nan=False,
                    )
                )
            else:
                print(
                    f"[OK] Compiled {len(out_doc.get('rules') or [])} asset rule(s) -> {written}"
                    + (
                        f" (merge: +{merge_stats['added']} added, ~{merge_stats['updated']} updated)"
                        if merge_stats
                        else ""
                    )
                )
            return 0

        if json_output:
            print(
                json.dumps(
                    {
                        "action": "compile",
                        "assets": out_doc,
                        "stats": stats,
                        "merge_stats": merge_stats,
                    },
                    indent=2,
                    allow_nan=False,
                )
            )
            return 0

        y_out = YAML()
        y_out.indent(mapping=2, sequence=4, offset=2)
        buf = StringIO()
        y_out.dump(out_doc, buf)
        print(buf.getvalue(), end="")
        return 0

    if action == "audit":
        db_str = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
        assert db_str is not None
        db_path = auth_db_fn(pfh, db_str, read_only=True)
        asset_matcher: Optional[AssetContextMatcher] = None
        if assets_arg is not None:
            asset_matcher, _ = load_assets_fn(pfh, assets_arg)

        try:
            with db_cls(db_path, read_only=True) as db:
                runs = list_runs_fn(db)
                if not runs:
                    raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
                run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
                if not any(r["run_id"] == run_id for r in runs):
                    raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)
                audit = audit_assets_against_db(db, run_id, asset_matcher=asset_matcher)
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Assets audit failed: {exc}", exit_code=1) from exc

        if out_md_arg is not None:
            md_text = render_assets_audit_markdown(audit)
            written_md = write_text_fn(pfh, Path(out_md_arg), md_text, label="Assets Audit Markdown")
            if not json_output:
                print(f"[OK] Wrote assets audit report: {written_md}")

        if json_output:
            print(json.dumps(audit, indent=2, allow_nan=False))
        else:
            print(f"VPP Assets Audit ({audit['run_id']}):")
            print(
                f"  Assets: {audit['total_assets']} total | {audit['matched_assets']} matched | "
                f"{audit['shadow_assets_count']} unmatched shadow ({audit['coverage_pct']:.1f}% coverage)"
            )
            print(
                f"  Unknown Exposure (internet_facing=null): {audit['unknown_exposure_count']} | "
                f"Stale assets.yaml Rules: {audit['stale_rules_count']}"
            )
            for sa in audit.get("shadow_assets", [])[:10]:
                print(
                    f"    [SHADOW] {sa.get('label') or sa.get('asset_id')} "
                    f"(findings={sa.get('finding_count', 0)}, kev={sa.get('kev_count', 0)})"
                )
            for sr in audit.get("stale_rules", [])[:10]:
                print(f"    [STALE RULE] {sr.get('rule_id')} (owner={sr.get('owner') or 'unassigned'})")

        fail_on = str(getattr(args, "fail_on", "none") or "none").strip().lower()
        if fail_on == "shadow" and int(audit.get("shadow_assets_count") or 0) > 0:
            return 2
        if fail_on == "stale-rules" and int(audit.get("stale_rules_count") or 0) > 0:
            return 2
        if fail_on == "any" and (
            int(audit.get("shadow_assets_count") or 0) > 0 or int(audit.get("stale_rules_count") or 0) > 0
        ):
            return 2
        return 0

    if action == "bootstrap":
        db_str = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
        assert db_str is not None
        db_path = auth_db_fn(pfh, db_str, read_only=True)
        try:
            with db_cls(db_path, read_only=True) as db:
                runs = list_runs_fn(db)
                if not runs:
                    raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
                run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
                if not any(r["run_id"] == run_id for r in runs):
                    raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)
                out_doc = bootstrap_shadow_stubs(
                    db, run_id, include_matched=bool(getattr(args, "all_assets", False))
                )
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Assets bootstrap failed: {exc}", exit_code=1) from exc

        merge_stats = None
        if merge_arg is not None:
            if getattr(pfh, "forbid_symlinks_read", True):
                try:
                    check_sym_fn(Path(merge_arg).expanduser(), label="Existing Assets Config")
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
            merge_file = pfh.ensure_readable_file(merge_arg, label="Existing Assets Config")
            try:
                safe_y = YAML(typ="safe", pure=True)
                with pfh.open_for_read(merge_file, mode="r", encoding="utf-8", label="Existing Assets Config") as fh:
                    existing_doc = safe_y.load(fh.read()) or {}
                out_doc, merge_stats = merge_compiled_rules(
                    existing_doc,
                    out_doc.get("rules") or [],
                    overwrite_pinned=bool(getattr(args, "overwrite_pinned", False)),
                )
            except Exception as exc:
                raise VppError(f"Failed to merge bootstrapped stubs with '{merge_arg}': {exc}", exit_code=1) from exc

        if out_arg is not None:
            out_path = auth_out_fn(pfh, out_arg, label="Bootstrapped Assets YAML")
            written = write_assets_yaml(out_path, out_doc, pfh=pfh)
            if json_output:
                print(
                    json.dumps(
                        {
                            "action": "bootstrap",
                            "output_path": str(written),
                            "rule_count": len(out_doc.get("rules") or []),
                            "merge_stats": merge_stats,
                        },
                        indent=2,
                        allow_nan=False,
                    )
                )
            else:
                print(f"[OK] Bootstrapped {len(out_doc.get('rules') or [])} reviewable asset stub(s) -> {written}")
            return 0

        if json_output:
            print(
                json.dumps(
                    {"action": "bootstrap", "assets": out_doc, "merge_stats": merge_stats},
                    indent=2,
                    allow_nan=False,
                )
            )
            return 0

        y_out = YAML()
        y_out.indent(mapping=2, sequence=4, offset=2)
        buf = StringIO()
        y_out.dump(out_doc, buf)
        print(buf.getvalue(), end="")
        return 0

    raise VppError(f"Unsupported assets action: {action}", exit_code=2)


def run_simulate_command(args: Any) -> int:
    from vulnparse_pin.core.passes.Remediation.remediation_pass import simulate_remediation
    from vulnparse_pin.reporting.renderer import render_simulation_markdown, render_simulator_html

    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    write_text_fn = _cmd_attr("write_text_via_pfh", write_text_via_pfh)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)

    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_str = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
    assert db_str is not None
    out_html_arg = _validate_cli_path(getattr(args, "output_html", None), "--output-html", required=False)
    out_md_arg = _validate_cli_path(getattr(args, "output_md", None), "--output-md", required=False)
    out_json_arg = _validate_cli_path(getattr(args, "output_json", None), "--output-json", required=False)
    db_path = auth_db_fn(pfh, db_str, read_only=True)
    action_ids = [str(x).strip() for x in (getattr(args, "action_id", None) or []) if str(x).strip()]
    top_n = getattr(args, "top", None)
    action_types = [str(x).strip() for x in (getattr(args, "action_type", None) or []) if str(x).strip()]
    target_filter = getattr(args, "target", None)
    goal = getattr(args, "goal", None)
    target_risk_pct = getattr(args, "target_risk_pct", None)

    if not action_ids and top_n is None and not action_types and not target_filter and not goal:
        top_n = 3

    try:
        with db_cls(db_path, read_only=True) as db:
            runs = list_runs_fn(db)
            if not runs:
                raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
            run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
            if not any(r["run_id"] == run_id for r in runs):
                raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)

            sim = simulate_remediation(
                db,
                run_id,
                action_ids=action_ids or None,
                top_n=top_n,
                action_types=action_types or None,
                target_filter=target_filter,
                goal=goal,
                target_risk_pct=target_risk_pct,
            )

            sim_html: Optional[str] = None
            if out_html_arg is not None:
                sim_html = render_simulator_html(db, run_id)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Remediation simulation failed: {exc}", exit_code=1) from exc

    if out_html_arg is not None or out_md_arg is not None or out_json_arg is not None:
        from vulnparse_pin.app.output import (
            rollback_safe_export_target,
            rollback_safe_multi_export_session,
        )

        written_html: Optional[Path] = None
        written_md: Optional[Path] = None
        written_json: Optional[Path] = None
        with rollback_safe_multi_export_session(pfh) as exp_session:
            if out_html_arg is not None:
                assert sim_html is not None
                exp_session.prepare_file(out_html_arg, label="Interactive Simulator HTML")
                written_html = write_text_fn(
                    pfh, Path(out_html_arg), sim_html, label="Interactive Simulator HTML"
                )
            if out_md_arg is not None:
                exp_session.prepare_file(out_md_arg, label="Simulation QBR Markdown")
                md_text = render_simulation_markdown(sim)
                written_md = write_text_fn(pfh, Path(out_md_arg), md_text, label="Simulation QBR Markdown")
            if out_json_arg is not None:
                exp_session.prepare_file(out_json_arg, label="Simulation JSON")
                sim_json_text = json.dumps(sim, indent=2, sort_keys=True, allow_nan=False) + "\n"
                with rollback_safe_export_target(
                    pfh, out_json_arg, label="Simulation JSON", auth_out_fn=auth_out_fn
                ) as out_json:
                    with pfh.open_for_write(out_json, mode="w", encoding="utf-8", label="Simulation JSON") as fh:
                        fh.write(sim_json_text)
                written_json = out_json
        if not getattr(args, "json_output", False):
            if written_html is not None:
                print(f"[OK] Exported simulator-html: {written_html}")
            if written_md is not None:
                print(f"[OK] Exported simulation Markdown: {written_md}")
            if written_json is not None:
                print(f"[OK] Exported simulation JSON: {written_json}")

    if getattr(args, "json_output", False):
        print(json.dumps(sim, indent=2, sort_keys=True, allow_nan=False))
        return 0

    before = sim.get("before") or {}
    after = sim.get("after") or {}
    delta = sim.get("delta") or {}
    selected = sim.get("selected_actions") or []
    print(f"VPP Counterfactual Remediation Simulation ({sim['run_id']}):")
    print(f"  Selected Actions : {len(selected)}")
    print(
        f"  Operational Risk : {before.get('total_operational_risk', 0.0):.2f} -> "
        f"{after.get('total_operational_risk', 0.0):.2f} "
        f"(-{delta.get('total_operational_risk', 0.0):.2f} / -{sim.get('risk_reduction_pct', 0.0):.2f}%)"
    )
    print(
        f"  Active Findings  : {before.get('finding_count', 0)} -> {after.get('finding_count', 0)} "
        f"(-{delta.get('finding_count', 0)})"
    )
    print(
        f"  KEV / P1 / PreKEV: "
        f"KEV {before.get('kev_count', 0)}->{after.get('kev_count', 0)} | "
        f"P1 {before.get('p1_count', 0)}->{after.get('p1_count', 0)} | "
        f"Pre-KEV {before.get('pre_kev_count', 0)}->{after.get('pre_kev_count', 0)}"
    )
    if sim.get("goal_summary"):
        gs = sim["goal_summary"]
        print(f"  Goal             : {gs.get('goal')} (met={gs.get('goal_met')}, selected={gs.get('selected_count')})")
    for act in selected[:10]:
        print(
            f"    #{act.get('rank')} [{act.get('action_id')}] ({act.get('action_type')}) "
            f"{act.get('title')} (-{float(act.get('operational_risk_reduced') or 0.0):.2f} risk, "
            f"{act.get('finding_count', 0)} findings)"
        )
    unresolved_kevs = sim.get("unresolved_kevs") or []
    if unresolved_kevs:
        print(f"  [ALERT] Remaining Unresolved KEVs ({len(unresolved_kevs)}): {', '.join(unresolved_kevs[:10])}")
    return 0
