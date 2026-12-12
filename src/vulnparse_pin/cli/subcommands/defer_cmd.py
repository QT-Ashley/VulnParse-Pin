# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional

import duckdb

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import record_deferral_db_update as _record_deferral_db_update
from vulnparse_pin.app.runtime_helpers import authorize_output_dir, authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_health import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    assert_fragment_target_not_protected,
    locked_yaml_file,
    make_deterministic_decision_id,
    render_decision_fragment_yaml,
    upsert_decision,
    validate_safe_fragment_id,
    write_decision_fragment,
)
from vulnparse_pin.core.deferral_tx import (
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
)
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops


def run_defer_command(args: Any) -> int:
    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    assert_frag_fn = _cmd_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
    make_dec_id_fn = _cmd_attr("make_deterministic_decision_id", make_deterministic_decision_id)
    render_frag_fn = _cmd_attr("render_decision_fragment_yaml", render_decision_fragment_yaml)
    validate_frag_fn = _cmd_attr("validate_safe_fragment_id", validate_safe_fragment_id)
    write_frag_fn = _cmd_attr("write_decision_fragment", write_decision_fragment)
    lock_yaml_fn = _cmd_attr("locked_yaml_file", locked_yaml_file)
    upsert_dec_fn = _cmd_attr("upsert_decision", upsert_decision)
    exec_tx_fn = _cmd_attr("execute_transactional_deferral", execute_transactional_deferral)
    record_deferral_db_update = _cmd_attr("record_deferral_db_update", _record_deferral_db_update)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    triage_cls = _cmd_attr("TriageDecisionPass", TriageDecisionPass)
    remediation_cls = _cmd_attr("RemediationPass", RemediationPass)

    args._quiet_banner = True
    if not bool(getattr(args, "debug_path_policy", False)) and not bool(getattr(args, "no_nvd", False)):
        pre_paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
        verify_caches_fn(
            pre_paths,
            skip_dbs={
                "kev_cache.sqlite3",
                "epss_cache.sqlite3",
                "ghsa_cache.sqlite3",
                "osv_cache.sqlite3",
                "vulncheck_euvd_cache.sqlite3",
            },
        )
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    raw_output_fragment = getattr(args, "output_fragment", None)
    output_fragment: Optional[str] = None
    if raw_output_fragment is not None:
        output_fragment = str(raw_output_fragment).strip()
        if not output_fragment or "\x00" in output_fragment:
            raise VppError("--output-fragment must be a non-empty path without NUL bytes.", exit_code=2)

    raw_fragment_dir = getattr(args, "fragment_dir", None)
    fragment_dir: Optional[str] = None
    if raw_fragment_dir is not None:
        fragment_dir = str(raw_fragment_dir).strip()
        if not fragment_dir or "\x00" in fragment_dir:
            raise VppError("--fragment-dir must be a non-empty directory path without NUL bytes.", exit_code=2)

    if output_fragment is not None and fragment_dir is not None:
        raise VppError("--output-fragment and --fragment-dir are mutually exclusive.", exit_code=2)

    expected_sha256 = getattr(args, "expected_sha256", None)
    is_fragment_export = output_fragment is not None or fragment_dir is not None
    if is_fragment_export:
        if getattr(args, "db", None):
            raise VppError(
                "--output-fragment/--fragment-dir is a zero-DB-write GitOps export and cannot be combined "
                "with --db; pass --decisions <decisions.d/> --db <workspace.db> to update both.",
                exit_code=2,
            )
        if expected_sha256 is not None:
            raise VppError(
                "--expected-sha256 cannot be combined with --output-fragment/--fragment-dir because "
                "fragment export does not mutate --decisions.",
                exit_code=2,
            )

    dec_id = getattr(args, "decision_id", None) or make_dec_id_fn(
        args.cve_or_rule_id, args.asset_pattern
    )

    entry: Dict[str, Any] = {
        "id": dec_id,
        "asset_pattern": str(args.asset_pattern),
        "cve_or_rule_id": str(args.cve_or_rule_id),
        "status": str(args.status),
        "rationale": str(args.rationale),
        "owner": str(args.owner),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }
    if getattr(args, "expires_at", None):
        entry["expires_at"] = str(args.expires_at)

    assumptions: Dict[str, Any] = {}
    if getattr(args, "in_kev", None) is not None:
        assumptions["in_kev"] = bool(args.in_kev)
    if getattr(args, "max_epss", None) is not None:
        assumptions["max_epss"] = float(args.max_epss)
    if getattr(args, "max_epss_percentile", None) is not None:
        assumptions["max_epss_percentile"] = float(args.max_epss_percentile)
    if getattr(args, "internet_facing", None) is not None:
        assumptions["internet_facing"] = bool(args.internet_facing)
    if getattr(args, "max_cvss", None) is not None:
        assumptions["max_cvss"] = float(args.max_cvss)
    if assumptions:
        entry["assumptions"] = assumptions

    if is_fragment_export:
        try:
            # Validate decision entry & fragment ID BEFORE creating or authorizing any output directories
            normalized_preview, _ = render_frag_fn(entry)
            safe_frag_id: Optional[str] = None
            if fragment_dir is not None:
                safe_frag_id = validate_frag_fn(normalized_preview["id"])

            protected_paths: List[Any] = [
                getattr(args, "db", None),
                getattr(args, "assets", None),
                runtime.cfg_yaml_path,
                runtime.cfg_score_path,
                runtime.cfg_topn_path,
            ]
            raw_dec_arg = getattr(args, "decisions", None)
            if raw_dec_arg is not None and str(raw_dec_arg).strip():
                dec_probe = Path(str(raw_dec_arg)).expanduser()
                if not (os.path.lexists(str(dec_probe)) and stat.S_ISDIR(os.lstat(dec_probe).st_mode)):
                    protected_paths.append(dec_probe)

            protected_dirs: List[Any] = [
                Path.cwd() / "assets.d",
                runtime.paths.config_dir / "assets.d",
            ]
            raw_assets_arg = getattr(args, "assets", None)
            if raw_assets_arg is not None and str(raw_assets_arg).strip():
                ap_probe = Path(str(raw_assets_arg)).expanduser()
                if os.path.lexists(str(ap_probe)) and stat.S_ISDIR(os.lstat(ap_probe).st_mode):
                    protected_dirs.append(ap_probe)
            if raw_dec_arg is not None and str(raw_dec_arg).strip():
                protected_dirs.append(Path(str(raw_dec_arg)).expanduser().parent / "assets.d")

            def _cli_fragment_base_dir(cand: Path) -> Optional[Path]:
                cand_abs = cand.expanduser().resolve(strict=False)
                pfh_root = getattr(pfh, "root_dir", None)
                if pfh_root is not None:
                    root_abs = Path(pfh_root).expanduser().resolve(strict=False)
                    if cand_abs.is_relative_to(root_abs):
                        return root_abs
                return None

            def _cli_protected_dirs_for(cand: Path) -> List[Any]:
                cand_abs = cand.expanduser().resolve(strict=False)
                dirs: List[Any] = list(protected_dirs)
                for anc in (cand_abs, *cand_abs.parents):
                    if anc.name.lower() == "assets.d":
                        dirs.append(anc)
                        break
                sib_assets_d = cand_abs.parent / "assets.d"
                if sib_assets_d not in dirs:
                    dirs.append(sib_assets_d)
                return dirs

            if output_fragment is not None:
                raw_frag = Path(output_fragment).expanduser()
                check_sym_fn(raw_frag, label="Decision Fragment")
                if os.path.lexists(str(raw_frag)):
                    st_frag = os.lstat(raw_frag)
                    if stat.S_ISDIR(st_frag.st_mode):
                        raise ValueError(
                            f"--output-fragment target is a directory, not a file: {raw_frag}. "
                            "Use --fragment-dir for directories."
                        )
                    if not stat.S_ISREG(st_frag.st_mode):
                        raise ValueError(f"--output-fragment target is not a regular file: {raw_frag}")
                assert_frag_fn(
                    raw_frag,
                    label="Decision Fragment",
                    protected_paths=protected_paths,
                    protected_dirs=_cli_protected_dirs_for(raw_frag),
                    base_dir=_cli_fragment_base_dir(raw_frag),
                    allow_dir_target=False,
                )
                frag_target = auth_out_fn(pfh, raw_frag, label="Decision Fragment")
                written_path, saved, frag_hex = write_frag_fn(
                    frag_target,
                    entry,
                    pfh=pfh,
                    overwrite=True,
                )
            else:
                assert fragment_dir is not None
                assert safe_frag_id is not None
                raw_dir = Path(fragment_dir).expanduser()
                check_sym_fn(raw_dir, label="Decision Fragment Directory")
                if os.path.lexists(str(raw_dir)) and not stat.S_ISDIR(os.lstat(raw_dir).st_mode):
                    raise ValueError(f"--fragment-dir target exists and is not a directory: {raw_dir}")
                assert_frag_fn(
                    raw_dir,
                    label="Decision Fragment Directory",
                    protected_paths=protected_paths,
                    protected_dirs=_cli_protected_dirs_for(raw_dir),
                    base_dir=_cli_fragment_base_dir(raw_dir),
                    allow_dir_target=True,
                )
                planned_frag = raw_dir / f"{safe_frag_id}.yaml"
                assert_frag_fn(
                    planned_frag,
                    label="Decision Fragment",
                    protected_paths=protected_paths,
                    protected_dirs=_cli_protected_dirs_for(planned_frag),
                    base_dir=_cli_fragment_base_dir(planned_frag),
                    allow_dir_target=False,
                )
                auth_dir = auth_dir_fn(pfh, raw_dir, label="Decision Fragment Directory")
                written_path, saved, frag_hex = write_frag_fn(
                    None,
                    entry,
                    fragment_dir=auth_dir,
                    pfh=pfh,
                    overwrite=True,
                )
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Failed to write GitOps decision fragment: {exc}", exit_code=1) from exc

        print(
            f"[OK] Wrote GitOps decision fragment '{saved['id']}' ({saved['status']}) -> "
            f"{written_path} (sha256:{frag_hex})"
        )
        return 0

    db_path: Optional[Path] = None
    if getattr(args, "db", None):
        db_path = auth_db_fn(pfh, args.db, read_only=False)
        try:
            with db_cls(db_path) as _probe_db:
                pass
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    raw_decisions = Path(str(args.decisions)).expanduser()
    try:
        check_sym_fn(raw_decisions, label="Decisions Config")
        if os.path.lexists(str(raw_decisions)):
            st_dec = os.lstat(raw_decisions)
            if stat.S_ISDIR(st_dec.st_mode):
                decisions_target = auth_dir_fn(pfh, raw_decisions, label="Decisions Config")
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_target = auth_out_fn(pfh, raw_decisions, label="Decisions Config")
            else:
                raise ValueError(f"Refusing non-regular file for Decisions Config: {raw_decisions}")
        else:
            decisions_target = auth_out_fn(pfh, raw_decisions, label="Decisions Config")
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid decisions config '{args.decisions}': {exc}", exit_code=1) from exc

    requested_run_id = getattr(args, "run_id", None)
    try:
        tx_result = exec_tx_fn(
            DeferralTxRequest(
                decisions_path=decisions_target,
                entry=entry,
                decisions_pfh=pfh,
                ctx_pfh=pfh,
                db_opener=(lambda: db_cls(db_path, read_only=False)) if db_path is not None else None,
                requested_run_id=requested_run_id if db_path is not None else None,
                bundle=runtime.config_bundle,
                paths=runtime.paths,
                logger=runtime.logger,
                label="Decisions Config",
                ledger_component="Triage",
                ledger_event_type="DECISION_UPSERT",
                lock_fn=lock_yaml_fn,
                upsert_fn=upsert_dec_fn,
                db_record_fn=record_deferral_db_update,
                triage_pass_cls=triage_cls,
                remediation_pass_cls=remediation_cls,
                skip_passes_if_no_findings=False,
                expected_decisions_sha256=expected_sha256,
            )
        )
    except DeferralOccConflictError as exc:
        raise VppError(
            f"Optimistic concurrency conflict on '{decisions_target}': {exc}",
            exit_code=1,
        ) from exc
    except VppError:
        raise
    except Exception as exc:
        if db_path is not None:
            raise VppError(
                f"Failed to refresh triage decisions in '{db_path}': {exc}",
                exit_code=1,
            ) from exc
        raise VppError(f"Failed to upsert decision: {exc}", exit_code=1) from exc

    saved = tx_result.decision
    refreshed_run_id = tx_result.run_id
    dest_display = tx_result.written_fragment_path or decisions_target

    print(
        f"[OK] Upserted decision '{saved['id']}' ({saved['status']}) for "
        f"{saved['cve_or_rule_id']} on '{saved['asset_pattern']}' -> {dest_display} "
        f"({tx_result.decisions_sha256})"
    )
    if refreshed_run_id is not None:
        print(f"[OK] Refreshed triage decisions and remediation actions for run '{refreshed_run_id}' in {db_path}")
    return 0
