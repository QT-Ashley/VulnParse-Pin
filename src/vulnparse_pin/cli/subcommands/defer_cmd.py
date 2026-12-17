# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Optional, Set

import duckdb

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.output import record_deferral_db_update as _record_deferral_db_update
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir,
    authorize_output_path,
    authorize_uncreated_output_path,
    authorize_uncreated_overlay_dir,
    validate_uncreated_ancestor,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_health import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    assert_decision_target_not_protected,
    assert_fragment_target_not_protected,
    collect_cfg_yaml_protected_targets,
    load_cfg_yaml_protected_targets_from_dir,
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
from vulnparse_pin.storage.repositories import _table_exists, list_runs
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    VERDICT_CLEAN,
    verify_triage_evidence_bundle,
)

_DEFER_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z", re.IGNORECASE)
_DEFER_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def _collect_db_scope_identifiers(
    *,
    db_arg: Any,
    manifest_run_id: str,
    scope_asset_ids: List[str],
    scope_finding_ids: List[str],
    pfh: Any,
    requested_run_id: Any = None,
) -> tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    """Collect per-asset identifiers (lowercased) and per-finding non-CVE rule IDs from optional DB."""
    db_assets_by_aid: Dict[str, Set[str]] = {}
    db_rules_by_fid: Dict[str, Set[str]] = {}
    if db_arg is None or not manifest_run_id:
        return db_assets_by_aid, db_rules_by_fid
    raw_db = _validate_cli_path(db_arg, "--db", required=False)
    if raw_db is None:
        return db_assets_by_aid, db_rules_by_fid
    cand_db = Path(raw_db).expanduser()
    if not os.path.lexists(str(cand_db)):
        if bool(str(requested_run_id or "").strip()) or raw_db != ".vpp.db":
            raise VppError(
                f"DuckDB workspace '{cand_db}' specified for triage scope attestation does not exist.",
                exit_code=2,
            )
        return db_assets_by_aid, db_rules_by_fid
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    try:
        ro_db_path = auth_db_fn(pfh, cand_db, read_only=True)
        with db_cls(ro_db_path, read_only=True) as ro_db:
            if scope_asset_ids and _table_exists(ro_db.conn, "assets"):
                for off in range(0, len(scope_asset_ids), 500):
                    chunk = scope_asset_ids[off : off + 500]
                    ph = ", ".join("?" for _ in chunk)
                    for row in ro_db.execute(
                        f"SELECT asset_id, hostname, ip_address, canonical_key FROM assets WHERE run_id = ? AND asset_id IN ({ph})",
                        [manifest_run_id, *chunk],
                    ).fetchall():
                        aid_s = str(row[0] or "").strip()
                        if not aid_s:
                            continue
                        bucket = db_assets_by_aid.setdefault(aid_s, set())
                        for val in row:
                            s = str(val or "").strip()
                            if s:
                                bucket.add(s.lower())
            if scope_finding_ids and _table_exists(ro_db.conn, "findings"):
                for off in range(0, len(scope_finding_ids), 500):
                    chunk = scope_finding_ids[off : off + 500]
                    ph = ", ".join("?" for _ in chunk)
                    for fid_v, pcve_v in ro_db.execute(
                        f"SELECT finding_id, primary_cve FROM findings WHERE run_id = ? AND finding_id IN ({ph})",
                        [manifest_run_id, *chunk],
                    ).fetchall():
                        fid_s = str(fid_v or "").strip()
                        if not fid_s:
                            continue
                        bucket = db_rules_by_fid.setdefault(fid_s, {fid_s})
                        pcve_s = str(pcve_v or "").strip()
                        if pcve_s:
                            bucket.add(pcve_s)
            if scope_finding_ids and _table_exists(ro_db.conn, "finding_evidence"):
                for off in range(0, len(scope_finding_ids), 500):
                    chunk = scope_finding_ids[off : off + 500]
                    ph = ", ".join("?" for _ in chunk)
                    for fid_v, sig_v in ro_db.execute(
                        f"SELECT DISTINCT finding_id, scanner_sig FROM finding_evidence WHERE run_id = ? AND finding_id IN ({ph}) AND scanner_sig IS NOT NULL",
                        [manifest_run_id, *chunk],
                    ).fetchall():
                        fid_s = str(fid_v or "").strip()
                        sig_s = str(sig_v or "").strip()
                        if fid_s and sig_s:
                            db_rules_by_fid.setdefault(fid_s, {fid_s}).add(sig_s)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(
            f"Failed to query DuckDB '{cand_db}' for triage scope attestation: {exc}",
            exit_code=2,
        ) from exc
    return db_assets_by_aid, db_rules_by_fid


def _validate_cli_path(raw: Any, flag_name: str, *, required: bool = True) -> Optional[str]:
    """Validate a raw CLI path string before Path(...) conversion; reject None/empty/whitespace/NUL."""
    if raw is None:
        if required:
            raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
        return None
    raw_str = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
    return raw_str.strip()


def _validate_uncreated_target_before_occ(
    pfh: Any,
    raw_path: Path,
    *,
    label: str,
    is_dir: bool,
) -> None:
    """Validate symlinks and writable nearest existing ancestor without creating directories."""
    unresolved = (
        pfh._to_unresolved_abs_path(raw_path)
        if hasattr(pfh, "_to_unresolved_abs_path")
        else (raw_path if raw_path.is_absolute() else Path(os.getcwd()) / raw_path)
    )
    if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
        pfh._inspect_raw_symlinks(unresolved, label=label, op="write", raise_on_error=True)
    try:
        validate_uncreated_ancestor(
            unresolved,
            label=label,
            require_write=True,
            forbid_symlinks=getattr(pfh, "forbid_symlinks_write", True),
            is_dir_target=is_dir,
        )
    except Exception as exc:
        raise ValueError(str(exc)) from exc


def run_defer_command(args: Any) -> int:
    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_uncreated_out_fn = _cmd_attr("authorize_uncreated_output_path", authorize_uncreated_output_path)
    auth_uncreated_dir_fn = _cmd_attr("authorize_uncreated_overlay_dir", authorize_uncreated_overlay_dir)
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
    verify_triage_fn = _cmd_attr("verify_triage_evidence_bundle", verify_triage_evidence_bundle)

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

    output_fragment = _validate_cli_path(
        getattr(args, "output_fragment", None), "--output-fragment", required=False
    )
    fragment_dir = _validate_cli_path(
        getattr(args, "fragment_dir", None), "--fragment-dir", required=False
    )
    db_arg = _validate_cli_path(getattr(args, "db", None), "--db", required=False)
    triage_manifest_arg = _validate_cli_path(
        getattr(args, "triage_manifest", None), "--triage-manifest", required=False
    )

    if output_fragment is not None and fragment_dir is not None:
        raise VppError("--output-fragment and --fragment-dir are mutually exclusive.", exit_code=2)

    expected_sha256 = getattr(args, "expected_sha256", None)
    is_fragment_export = output_fragment is not None or fragment_dir is not None
    if is_fragment_export:
        if db_arg is not None:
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
    raw_asset_id = getattr(args, "asset_id", None)
    pinned_asset_id: Optional[str] = None
    if raw_asset_id is not None and str(raw_asset_id).strip():
        pinned_asset_id = str(raw_asset_id).strip()
        entry["asset_id"] = pinned_asset_id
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

    require_hmac = bool(getattr(args, "require_hmac", False))
    triage_hmac_env = getattr(args, "triage_hmac_env", None)
    if triage_manifest_arg is None and (require_hmac or triage_hmac_env is not None):
        raise VppError(
            "--require-hmac and --triage-hmac-env on 'vpp defer' require --triage-manifest.",
            exit_code=2,
        )

    if triage_manifest_arg is not None:
        tm_path = Path(triage_manifest_arg).expanduser()
        mac_bytes: Optional[bytes] = None
        if triage_hmac_env is not None:
            mac_env_name = str(triage_hmac_env).strip()
            if not mac_env_name or not _DEFER_ENV_NAME_RE.fullmatch(mac_env_name):
                raise VppError("--triage-hmac-env must be a valid environment variable name.", exit_code=2)
            raw_mac = os.environ.get(mac_env_name)
            if not raw_mac or not raw_mac.strip():
                raise VppError(
                    f"Environment variable '{mac_env_name}' referenced by --triage-hmac-env is unset or empty.",
                    exit_code=2,
                )
            mac_bytes = raw_mac.encode("utf-8")
        else:
            env_mac_val = os.environ.get(TRIAGE_HMAC_ENV)
            if env_mac_val and env_mac_val.strip():
                mac_bytes = env_mac_val.encode("utf-8")
        try:
            vres = verify_triage_fn(
                tm_path,
                pfh=pfh,
                hmac_key=mac_bytes,
                require_hmac=require_hmac,
                fail_on="suspicious",
            )
        except Exception as exc:
            raise VppError(
                f"--triage-manifest verification failed for '{tm_path}': {exc}",
                exit_code=2,
            ) from exc
        if not bool(vres.get("integrity_ok")):
            err_detail = "; ".join(str(e) for e in (vres.get("errors") or [])) or "integrity check failed"
            raise VppError(
                f"Refusing tampered or invalid --triage-manifest '{tm_path}': {err_detail}",
                exit_code=2,
            )
        verdict_val = str(vres.get("verdict") or "").strip()
        if verdict_val != VERDICT_CLEAN:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': verdict is '{verdict_val or 'UNKNOWN'}' "
                f"(must be {VERDICT_CLEAN} to authorize BOD 26-04 deferral/waiver).",
                exit_code=2,
            )
        manifest_obj = vres.get("manifest") if isinstance(vres.get("manifest"), dict) else {}
        scope_obj = manifest_obj.get("scope") if isinstance(manifest_obj.get("scope"), dict) else {}
        scope_asset_ids = [
            str(a).strip() for a in (scope_obj.get("asset_ids") or []) if str(a or "").strip()
        ]
        scope_finding_ids = [
            str(f).strip() for f in (scope_obj.get("finding_ids") or []) if str(f or "").strip()
        ]
        if not scope_asset_ids:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': manifest scope.asset_ids is empty.",
                exit_code=2,
            )
        plan_obj = vres.get("plan")
        if not isinstance(plan_obj, dict):
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': verified bundle is missing a sealed triage_plan.json.",
                exit_code=2,
            )
        manifest_run_id = str(vres.get("run_id") or manifest_obj.get("run_id") or "").strip()
        db_assets_by_aid, db_rules_by_fid = _collect_db_scope_identifiers(
            db_arg=getattr(args, "db", None),
            manifest_run_id=manifest_run_id,
            scope_asset_ids=scope_asset_ids,
            scope_finding_ids=scope_finding_ids,
            pfh=pfh,
            requested_run_id=getattr(args, "run_id", None),
        )
        raw_asset_pat = str(args.asset_pattern or "").strip()
        if pinned_asset_id is not None and pinned_asset_id not in scope_asset_ids:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': --asset-id '{pinned_asset_id}' "
                "is not covered by manifest scope.asset_ids.",
                exit_code=2,
            )
        if pinned_asset_id is None and any(ch in raw_asset_pat for ch in "*?["):
            raise VppError(
                f"Refusing wildcard --asset '{raw_asset_pat}' with --triage-manifest '{tm_path}': "
                "pass --asset-id explicitly to pin a verified manifest asset.",
                exit_code=2,
            )

        cve_target = str(args.cve_or_rule_id or "").strip()
        is_cve_target = bool(_DEFER_CVE_RE.fullmatch(cve_target))
        scope_cves_upper = {str(c).strip().upper() for c in (scope_obj.get("cves") or ()) if str(c or "").strip()}
        scope_fids_set = set(scope_finding_ids)
        plan_targets = [t for t in (plan_obj.get("targets") or ()) if isinstance(t, dict)]
        if not plan_targets:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': sealed triage_plan.json contains no verified targets.",
                exit_code=2,
            )

        matched_asset_any = False
        matched_pair = False
        for tgt in plan_targets:
            t_aid = str(tgt.get("asset_id") or "").strip()
            if not t_aid or t_aid not in scope_asset_ids:
                continue
            if pinned_asset_id is not None:
                asset_ok = t_aid == pinned_asset_id
            else:
                t_idents: Set[str] = {t_aid.lower()} | db_assets_by_aid.get(t_aid, set())
                for k in ("asset_id", "hostname", "ip_address", "safe_asset_slug"):
                    v = str(tgt.get(k) or "").strip()
                    if v:
                        t_idents.add(v.lower())
                asset_ok = bool(raw_asset_pat) and raw_asset_pat.lower() in t_idents
            if not asset_ok:
                continue
            matched_asset_any = True
            if is_cve_target:
                t_cves = {str(c).strip().upper() for c in (tgt.get("cves") or ()) if str(c or "").strip()}
                id_ok = cve_target.upper() in t_cves and cve_target.upper() in scope_cves_upper
            else:
                t_fids = {
                    f for f in (str(x).strip() for x in (tgt.get("finding_ids") or ()))
                    if f and f in scope_fids_set
                }
                t_rules: Set[str] = set(t_fids)
                for fid_k in t_fids:
                    t_rules.update(db_rules_by_fid.get(fid_k, ()))
                id_ok = bool(cve_target) and cve_target in t_rules
            if id_ok:
                matched_pair = True
                break
        if not matched_asset_any:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': asset '{pinned_asset_id or raw_asset_pat}' "
                "does not match any verified target in the sealed triage plan.",
                exit_code=2,
            )
        if not matched_pair:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': identifier '{cve_target}' "
                f"is not paired with asset '{pinned_asset_id or raw_asset_pat}' in the sealed triage plan.",
                exit_code=2,
            )

        integrity_obj = manifest_obj.get("integrity") if isinstance(manifest_obj.get("integrity"), dict) else {}
        payload_sha = str(integrity_obj.get("payload_sha256") or "").strip()
        triage_id_val = str(vres.get("triage_id") or manifest_obj.get("triage_id") or "").strip()
        if not triage_id_val or not payload_sha:
            raise VppError(
                f"Refusing --triage-manifest '{tm_path}': missing triage_id or integrity.payload_sha256.",
                exit_code=2,
            )
        entry["forensic_evidence"] = {
            "triage_id": triage_id_val,
            "manifest_sha256": payload_sha,
            "verdict": verdict_val,
            "verified_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "bundle_ref": str(tm_path)[:512],
        }

    if is_fragment_export:
        try:
            # Validate decision entry & fragment ID BEFORE creating or authorizing any output directories
            normalized_preview, _ = render_frag_fn(entry)
            safe_frag_id: Optional[str] = None
            if fragment_dir is not None:
                safe_frag_id = validate_frag_fn(normalized_preview["id"])

            dec_arg_opt = _validate_cli_path(
                getattr(args, "decisions", None), "--decisions", required=False
            )
            assets_arg_opt = _validate_cli_path(
                getattr(args, "assets", None), "--assets", required=False
            )

            protected_paths: List[Any] = [
                db_arg,
                assets_arg_opt,
                runtime.cfg_yaml_path,
                runtime.cfg_score_path,
                runtime.cfg_topn_path,
            ]
            if dec_arg_opt is not None:
                dec_probe = Path(dec_arg_opt).expanduser()
                dec_is_dir_probe = (
                    (os.path.lexists(str(dec_probe)) and stat.S_ISDIR(os.lstat(dec_probe).st_mode))
                    or (not os.path.lexists(str(dec_probe)) and dec_probe.name.endswith(".d"))
                )
                if not dec_is_dir_probe:
                    protected_paths.append(dec_probe)

            protected_dirs: List[Any] = [
                Path.cwd() / "assets.d",
                runtime.paths.config_dir / "assets.d",
            ]
            if assets_arg_opt is not None:
                ap_probe = Path(assets_arg_opt).expanduser()
                ap_is_dir_probe = (
                    (os.path.lexists(str(ap_probe)) and stat.S_ISDIR(os.lstat(ap_probe).st_mode))
                    or (not os.path.lexists(str(ap_probe)) and ap_probe.name.endswith(".d"))
                )
                if ap_is_dir_probe:
                    protected_dirs.append(ap_probe)
            if dec_arg_opt is not None:
                protected_dirs.append(Path(dec_arg_opt).expanduser().parent / "assets.d")
            cfg_yaml_p = getattr(runtime, "cfg_yaml_path", None)
            cfg_anchors = (
                Path.cwd(),
                Path(cfg_yaml_p).expanduser().resolve(strict=False).parent if cfg_yaml_p is not None else None,
                runtime.paths.config_dir,
                getattr(pfh, "root_dir", None),
            )
            cfg_p_paths, cfg_p_dirs, _ = collect_cfg_yaml_protected_targets(
                getattr(runtime, "cfg_yaml", None), anchor_bases=cfg_anchors
            )
            protected_paths.extend(cfg_p_paths)
            protected_dirs.extend(cfg_p_dirs)
            disk_p_paths, disk_p_dirs, _ = load_cfg_yaml_protected_targets_from_dir(
                search_dirs=(
                    Path.cwd(),
                    Path(db_arg).expanduser().parent if db_arg else None,
                    getattr(pfh, "root_dir", None),
                ),
                anchor_bases=cfg_anchors,
                skip_paths=(cfg_yaml_p,) if isinstance(getattr(runtime, "cfg_yaml", None), dict) and cfg_yaml_p else (),
            )
            protected_paths.extend(disk_p_paths)
            protected_dirs.extend(disk_p_dirs)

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
                frag_target = (
                    auth_out_fn(pfh, raw_frag, label="Decision Fragment")
                    if os.path.lexists(str(raw_frag))
                    else auth_uncreated_out_fn(pfh, raw_frag, label="Decision Fragment")
                )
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
                auth_dir = (
                    auth_dir_fn(pfh, raw_dir, label="Decision Fragment Directory")
                    if os.path.lexists(str(raw_dir))
                    else auth_uncreated_dir_fn(pfh, raw_dir, label="Decision Fragment Directory")
                )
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

    dec_str = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=True)
    assert dec_str is not None

    requested_run_id = getattr(args, "run_id", None)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    db_path: Optional[Path] = None
    if db_arg is not None:
        db_path = auth_db_fn(pfh, db_arg, read_only=False)
        try:
            with db_cls(db_path, read_only=True) as _probe_db:
                req_run_clean = str(requested_run_id).strip() if requested_run_id is not None else ""
                if req_run_clean:
                    probe_runs = list_runs_fn(_probe_db)
                    if not any(r.get("run_id") == req_run_clean for r in probe_runs):
                        raise VppError(
                            f"Run '{req_run_clean}' does not exist in workspace.",
                            exit_code=1,
                        )
        except VppError:
            raise
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    raw_decisions = Path(dec_str).expanduser()
    try:
        check_sym_fn(raw_decisions, label="Decisions Config")
        assert_decision_target_not_protected(
            raw_decisions, label="Decisions Config", allow_dir_target=True, db_path=db_path, config_dirs=(runtime.paths.config_dir,)
        )
        if os.path.lexists(str(raw_decisions)):
            st_dec = os.lstat(raw_decisions)
            if stat.S_ISDIR(st_dec.st_mode):
                decisions_target = auth_dir_fn(pfh, raw_decisions, label="Decisions Config")
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_target = auth_out_fn(pfh, raw_decisions, label="Decisions Config")
            else:
                raise ValueError(f"Refusing non-regular file for Decisions Config: {raw_decisions}")
        elif raw_decisions.name.endswith(".d"):
            if expected_sha256 is not None:
                _validate_uncreated_target_before_occ(
                    pfh, raw_decisions, label="Decisions Config", is_dir=True
                )
                raise VppError(
                    f"Optimistic concurrency conflict on '{raw_decisions}': expected {expected_sha256}, "
                    "current on-disk digest is absent.",
                    exit_code=1,
                )
            decisions_target = auth_uncreated_dir_fn(pfh, raw_decisions, label="Decisions Config")
        else:
            if expected_sha256 is not None:
                _validate_uncreated_target_before_occ(
                    pfh, raw_decisions, label="Decisions Config", is_dir=False
                )
                raise VppError(
                    f"Optimistic concurrency conflict on '{raw_decisions}': expected {expected_sha256}, "
                    "current on-disk digest is absent.",
                    exit_code=1,
                )
            decisions_target = auth_uncreated_out_fn(pfh, raw_decisions, label="Decisions Config")
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid decisions config '{args.decisions}': {exc}", exit_code=1) from exc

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
