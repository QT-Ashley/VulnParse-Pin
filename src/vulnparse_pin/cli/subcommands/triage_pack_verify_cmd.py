# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""CLI subcommand #14 pack & verify workflows for ``vpp triage {pack,verify}``."""

from __future__ import annotations

from datetime import datetime, timezone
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

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import authorize_output_dir, authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _is_db_path_writable,
)
from vulnparse_pin.core.assets_context import (
    assert_fragment_target_not_protected,
    make_deterministic_decision_id,
    upsert_decision,
    validate_safe_fragment_id,
    write_decision_fragment,
)
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import (
    restore_db_run_snapshot,
    restore_db_run_snapshot_from_path,
    snapshot_db_run_state,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import (
    _table_exists,
    get_triage_run,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    VERDICT_CLEAN,
    VERDICT_INCONCLUSIVE,
    VERDICT_SUSPICIOUS,
    load_playbooks_from_dir,
    pack_triage_evidence,
    verify_triage_evidence_bundle,
)

_TRIAGE_ID_RE = re.compile(r"\Atrg_v1_[0-9a-f]{16}\Z")
_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def _sanitize_path_segment(raw: str, fallback: str = "run") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "").strip()).strip("._-")
    return cleaned[:96] if cleaned else fallback


def _resolve_triage_mac_bytes(
    env_var_name: Optional[str],
    *,
    require: bool = False,
    default_env_if_unset: bool = False,
) -> Optional[bytes]:
    """Resolve optional HMAC-SHA256 signing/verification bytes from an environment variable."""
    if env_var_name is not None:
        cleaned_name = str(env_var_name).strip()
        if not cleaned_name or not _ENV_NAME_RE.fullmatch(cleaned_name):
            raise VppError(
                "--triage-hmac-env must be a valid environment variable name.",
                exit_code=2,
            )
        raw_val = os.environ.get(cleaned_name)
        if not raw_val or not raw_val.strip():
            raise VppError(
                f"Environment variable '{cleaned_name}' referenced by --triage-hmac-env is unset or empty.",
                exit_code=2,
            )
        return raw_val.encode("utf-8")

    if require:
        raw_val = os.environ.get(TRIAGE_HMAC_ENV)
        if not raw_val or not raw_val.strip():
            raise VppError(
                f"--require-hmac requires signing credential in {TRIAGE_HMAC_ENV} or --triage-hmac-env.",
                exit_code=2,
            )
        return raw_val.encode("utf-8")

    if default_env_if_unset:
        raw_val = os.environ.get(TRIAGE_HMAC_ENV)
        if raw_val and raw_val.strip():
            return raw_val.encode("utf-8")

    return None


def _load_custom_playbooks(playbook_dir: Optional[str], pfh: Any) -> Optional[Dict[str, Dict[str, Any]]]:
    if not playbook_dir:
        return None
    load_pb_fn = _cmd_attr("load_playbooks_from_dir", load_playbooks_from_dir)
    try:
        return load_pb_fn(Path(playbook_dir).expanduser(), pfh=pfh)
    except Exception as exc:
        raise VppError(f"Failed to load custom playbooks from '{playbook_dir}': {exc}", exit_code=1) from exc


def _normalize_digest_hex(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip().lower()
    if s.startswith("sha256:"):
        s = s[7:].strip()
    return s


def _record_triage_evidence_to_db(
    *,
    db_path: Path,
    run_id: str,
    triage_id: str,
    plan: Optional[Dict[str, Any]],
    manifest: Dict[str, Any],
    status: str,
    event_type: str,
    bundle_path: Optional[str],
    pfh: Any,
    require_existing_digest_match: bool = False,
    hmac_verified: bool = False,
) -> bool:
    is_writable_fn = _cmd_attr("_is_db_path_writable", _is_db_path_writable)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    get_tr_fn = _cmd_attr("get_triage_run", get_triage_run)
    save_tr_fn = _cmd_attr("save_triage_run", save_triage_run)
    update_tr_fn = _cmd_attr("update_triage_run_evidence", update_triage_run_evidence)
    append_ledger_fn = _cmd_attr("_append_rechained_ledger_events_to_db", _append_rechained_ledger_events_to_db)

    if not is_writable_fn(db_path):
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording {event_type} for '{triage_id}'.",
            file=sys.stderr,
        )
        return False

    status_u = str(status or "").strip().upper()
    db_snapshot: Any = None
    mutated_in_db = False
    rolled_back = False
    try:
        rw_db_path = auth_db_fn(pfh, db_path, read_only=False)
        try:
            with db_cls(rw_db_path, read_only=False) as rw_db:
                db_snapshot = snapshot_db_run_state(
                    rw_db, run_id, run_columns=(), tables=("triage_runs", "ledger_events")
                )
                incoming_integrity = (
                    manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
                )
                existing = get_tr_fn(rw_db, triage_id=triage_id, run_id=run_id)
                if existing is None:
                    if plan is None:
                        print(
                            f"[WARN] Triage run '{triage_id}' (run '{run_id}') not found in DuckDB; "
                            f"skipped {event_type} update.",
                            file=sys.stderr,
                        )
                        return False
                    if status_u == "VERIFIED" and incoming_integrity.get("signature_alg") == "hmac-sha256" and not hmac_verified:
                        raise VppError(
                            f"Refusing to record VERIFIED status for HMAC-signed triage run '{triage_id}' "
                            f"(run '{run_id}') without verifying its HMAC signature.",
                            exit_code=1,
                        )
                    from vulnparse_pin.cli.subcommands.triage_cmd import _validate_triage_backfill_targets

                    _validate_triage_backfill_targets(
                        rw_db,
                        run_id=run_id,
                        triage_id=triage_id,
                        plan=plan,
                        manifest=manifest,
                    )
                else:
                    if status_u == "VERIFIED" and not isinstance(plan, dict):
                        raise VppError(
                            f"Refusing to record VERIFIED status for triage run '{triage_id}' "
                            f"(run '{run_id}'): verified bundle is missing sealed triage_plan.json.",
                            exit_code=1,
                        )
                    stored_assets = {str(x).strip() for x in (existing.get("target_asset_ids") or []) if str(x or "").strip()}
                    stored_findings = {str(x).strip() for x in (existing.get("target_finding_ids") or []) if str(x or "").strip()}
                    incoming_scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
                    incoming_assets = {str(x).strip() for x in (incoming_scope.get("asset_ids") or []) if str(x or "").strip()}
                    incoming_findings = {str(x).strip() for x in (incoming_scope.get("finding_ids") or []) if str(x or "").strip()}
                    if incoming_assets != stored_assets or incoming_findings != stored_findings:
                        raise VppError(
                            f"Refusing to update triage run '{triage_id}' (run '{run_id}'): "
                            "manifest scope asset_ids/finding_ids do not match stored triage plan scope.",
                            exit_code=1,
                        )
                    existing_status = str(existing.get("status") or "").strip().upper()
                    if status_u == "PACKED" and existing_status in ("PACKED", "VERIFIED"):
                        raise VppError(
                            f"Refusing to overwrite already-{existing_status} triage run '{triage_id}' "
                            f"(run '{run_id}'): generate a new triage plan for subsequent collection waves.",
                            exit_code=1,
                        )
                    if require_existing_digest_match or status_u == "VERIFIED":
                        stored_sha = _normalize_digest_hex(existing.get("manifest_sha256"))
                        incoming_sha = _normalize_digest_hex(incoming_integrity.get("payload_sha256"))
                        if stored_sha and (not incoming_sha or not hmac.compare_digest(stored_sha, incoming_sha)):
                            raise VppError(
                                f"Refusing to overwrite already-packed triage run '{triage_id}' "
                                f"(run '{run_id}'): verified manifest payload_sha256 disagrees with stored manifest_sha256.",
                                exit_code=1,
                            )
                        existing_manifest = existing.get("manifest") if isinstance(existing.get("manifest"), dict) else {}
                        existing_integrity = existing_manifest.get("integrity") if isinstance(existing_manifest.get("integrity"), dict) else {}
                        if existing_integrity.get("signature_alg") == "hmac-sha256" and incoming_integrity.get("signature_alg") != "hmac-sha256":
                            raise VppError(
                                f"Refusing to overwrite signed triage run '{triage_id}' (run '{run_id}') with an unsigned manifest.",
                                exit_code=1,
                            )
                        if existing_integrity.get("signature_alg") == "hmac-sha256" or incoming_integrity.get("signature_alg") == "hmac-sha256":
                            if not hmac_verified:
                                raise VppError(
                                    f"Refusing to record VERIFIED status for HMAC-signed triage run '{triage_id}' "
                                    f"(run '{run_id}') without verifying its HMAC signature.",
                                    exit_code=1,
                                )
                            existing_mac = _normalize_digest_hex(existing_integrity.get("hmac_sha256"))
                            incoming_mac = _normalize_digest_hex(incoming_integrity.get("hmac_sha256"))
                            if existing_mac and (not incoming_mac or not hmac.compare_digest(existing_mac, incoming_mac)):
                                raise VppError(
                                    f"Refusing to overwrite signed triage run '{triage_id}' (run '{run_id}'): HMAC digest mismatch.",
                                    exit_code=1,
                                )

                try:
                    mutated_in_db = True
                    if existing is None:
                        save_tr_fn(
                            rw_db,
                            run_id=run_id,
                            plan=plan,
                            bundle_path=bundle_path,
                            metadata={
                                "source": "cli_triage_verify_backfill" if status_u == "VERIFIED" else "cli_triage_pack_backfill"
                            },
                        )
                    update_tr_fn(
                        rw_db,
                        run_id=run_id,
                        triage_id=triage_id,
                        manifest=manifest,
                        status=status,
                        bundle_path=bundle_path,
                    )

                    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
                    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
                    verdict = str(analysis.get("verdict") or "")
                    hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []

                    ledger = LedgerService()
                    ledger.append_event(
                        component="CLI",
                        event_type=event_type,
                        subject_ref=f"triage:{triage_id}",
                        reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                        reason_text=(
                            f"CLI recorded {event_type} for triage '{triage_id}' (run '{run_id}', "
                            f"status={status}, verdict={verdict or 'UNKNOWN'}, hits={len(hits)})."
                        ),
                        evidence={
                            "triage_id": triage_id,
                            "run_id": run_id,
                            "status": status,
                            "verdict": verdict,
                            "ioc_hit_count": len(hits),
                            "manifest_sha256": integrity.get("payload_sha256"),
                            "bundle_path": bundle_path,
                        },
                    )
                    ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                    append_ledger_fn(rw_db, run_id, ledger_ctx)
                except BaseException as orig_exc:
                    try:
                        restore_db_run_snapshot(rw_db, db_snapshot)
                        rolled_back = True
                    except Exception as rb_exc:
                        raise RuntimeError(
                            f"Triage DB update failed ({orig_exc}) and DuckDB rollback failed: {rb_exc}"
                        ) from orig_exc
                    raise
        except BaseException as close_exc:
            if mutated_in_db and db_snapshot is not None and not rolled_back:
                try:
                    restore_db_run_snapshot_from_path(db_cls, rw_db_path, db_snapshot)
                except Exception as rb_exc:
                    raise RuntimeError(
                        f"Triage DB close failed ({close_exc}) and DuckDB rollback failed: {rb_exc}"
                    ) from close_exc
            raise
        return True
    except PermissionError:
        print(
            f"[WARN] DuckDB workspace is read-only; skipped recording {event_type} for '{triage_id}'.",
            file=sys.stderr,
        )
        return False
    except VppError:
        raise
    except duckdb.IOException as exc:
        low_msg = str(exc).lower()
        if "read-only" in low_msg or "permission" in low_msg:
            print(
                f"[WARN] DuckDB workspace is read-only; skipped recording {event_type} for '{triage_id}'.",
                file=sys.stderr,
            )
            return False
        raise VppError(f"Failed to update triage run '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to update triage run '{triage_id}' in DuckDB: {exc}", exit_code=1) from exc


def _build_decision_entries_from_clean_bundle(
    *,
    plan: Dict[str, Any],
    manifest: Dict[str, Any],
    bundle_ref: str,
    decision_status: str,
    decision_owner: Optional[str],
    decision_rationale: Optional[str],
    decision_expires_at: Optional[str],
) -> List[Dict[str, Any]]:
    triage_id = str(manifest.get("triage_id") or plan.get("triage_id") or "").strip()
    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
    payload_sha256 = str(integrity.get("payload_sha256") or "").strip()
    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
    verdict = str(analysis.get("verdict") or "").strip()

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat().replace("+00:00", "Z")
    today_iso = now_dt.strftime("%Y-%m-%d")

    owner_val = str(decision_owner).strip() if decision_owner and str(decision_owner).strip() else "secops-triage"
    rationale_val = (
        str(decision_rationale).strip()
        if decision_rationale and str(decision_rationale).strip()
        else f"Verified BOD 26-04 forensic triage {triage_id} ({verdict})."
    )
    forensic_ev: Dict[str, Any] = {
        "triage_id": triage_id,
        "manifest_sha256": payload_sha256,
        "verdict": verdict,
        "verified_at_utc": now_iso,
        "bundle_ref": str(bundle_ref)[:512],
    }

    entries: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    for tgt in plan.get("targets") or []:
        if not isinstance(tgt, dict):
            continue
        asset_id = str(tgt.get("asset_id") or "").strip() or None
        asset_pat = str(tgt.get("hostname") or tgt.get("ip_address") or asset_id or "").strip()
        if not asset_pat:
            raise VppError(
                "Refusing to emit wildcard decision fragment: triage target is missing asset_id, hostname, and ip_address.",
                exit_code=2,
            )
        cves = [str(c).strip() for c in (tgt.get("cves") or []) if str(c or "").strip()]
        if not cves:
            fallback_ids = [str(f).strip() for f in (tgt.get("finding_ids") or []) if str(f or "").strip()]
            cves = fallback_ids[:1] if fallback_ids else []
        for vuln_id in cves:
            selector_key = asset_id or asset_pat
            dec_id = make_deterministic_decision_id(vuln_id, selector_key)
            if dec_id in seen_ids:
                continue
            seen_ids.add(dec_id)
            entry: Dict[str, Any] = {
                "id": dec_id,
                "asset_pattern": asset_pat,
                "cve_or_rule_id": vuln_id,
                "status": decision_status,
                "rationale": rationale_val,
                "owner": owner_val,
                "created_at": today_iso,
                "forensic_evidence": dict(forensic_ev),
            }
            if asset_id:
                entry["asset_id"] = asset_id
            if decision_expires_at:
                entry["expires_at"] = str(decision_expires_at).strip()
            entries.append(entry)

    return entries


def _emit_decision_fragments_fail_closed(
    *,
    emit_target: str,
    entries: List[Dict[str, Any]],
    runtime: Any,
    pfh: Any,
    db_arg: Optional[str],
) -> List[Path]:
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    assert_frag_fn = _cmd_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    validate_frag_fn = _cmd_attr("validate_safe_fragment_id", validate_safe_fragment_id)
    write_frag_fn = _cmd_attr("write_decision_fragment", write_decision_fragment)
    upsert_dec_fn = _cmd_attr("upsert_decision", upsert_decision)

    from vulnparse_pin.cli.subcommands.triage_cmd import _prevalidate_emit_decision_target

    if not entries:
        raise VppError(
            "Cannot emit decision fragment: triage plan contains no targeted assets/CVEs.",
            exit_code=2,
        )

    raw_target, is_dir_target, protected_paths, protected_dirs, base_dir = (
        _prevalidate_emit_decision_target(
            emit_target,
            runtime=runtime,
            pfh=pfh,
            db_arg=db_arg,
            check_sym_fn=check_sym_fn,
            assert_frag_fn=assert_frag_fn,
            authorize_write=False,
        )
    )

    written_paths: List[Path] = []
    if is_dir_target:
        for entry in entries:
            safe_id = validate_frag_fn(entry["id"])
            assert_frag_fn(
                raw_target / f"{safe_id}.yaml",
                label="Decision Fragment",
                protected_paths=protected_paths,
                protected_dirs=protected_dirs,
                base_dir=base_dir,
                allow_dir_target=False,
            )
        auth_dir = auth_dir_fn(pfh, raw_target, label="Decision Fragment Directory")
        for entry in entries:
            wpath, _, _ = write_frag_fn(
                None,
                entry,
                fragment_dir=auth_dir,
                pfh=pfh,
                overwrite=True,
            )
            written_paths.append(Path(wpath))
    else:
        auth_file = auth_out_fn(pfh, raw_target, label="Decision Fragment")
        if len(entries) == 1:
            wpath, _, _ = write_frag_fn(auth_file, entries[0], pfh=pfh, overwrite=True)
            written_paths.append(Path(wpath))
        else:
            for entry in entries:
                upsert_dec_fn(auth_file, entry, pfh=pfh)
            written_paths.append(Path(auth_file))

    return written_paths


def _run_triage_pack(args: Any, runtime: Any) -> int:
    pfh = runtime.pfh
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    pack_fn = _cmd_attr("pack_triage_evidence", pack_triage_evidence)

    from vulnparse_pin.cli.subcommands.triage_cmd import (
        _capture_pack_db_snapshot,
        _load_plan_for_pack,
        _prevalidate_emit_decision_target,
        _rollback_pack_transaction,
        _snapshot_pack_fs_target,
    )

    db_arg = getattr(args, "db", None)
    plan = _load_plan_for_pack(
        args.plan,
        db_arg=db_arg,
        pfh=pfh,
        auth_db_fn=auth_db_fn,
        db_cls=db_cls,
        triage_id_re=_TRIAGE_ID_RE,
        get_triage_run_fn=get_triage_run,
    )
    triage_id = str(plan.get("triage_id") or "").strip()
    run_id = str(plan.get("run_id") or "").strip()
    if not triage_id or not run_id:
        raise VppError("Loaded triage plan is missing required 'triage_id' or 'run_id'.", exit_code=1)

    if db_arg is not None:
        ro_db_path = auth_db_fn(pfh, db_arg, read_only=True)
        get_tr_fn = _cmd_attr("get_triage_run", get_triage_run)
        with db_cls(ro_db_path, read_only=True) as ro_db:
            pre_row = get_tr_fn(ro_db, triage_id=triage_id, run_id=run_id)
        if pre_row is not None:
            pre_status = str(pre_row.get("status") or "").strip().upper()
            if pre_status in ("PACKED", "VERIFIED"):
                raise VppError(
                    f"Refusing to overwrite already-{pre_status} triage run '{triage_id}' "
                    f"(run '{run_id}'): generate a new triage plan for subsequent collection waves.",
                    exit_code=1,
                )

    custom_playbooks = _load_custom_playbooks(getattr(args, "playbook_dir", None), pfh)
    mac_bytes = _resolve_triage_mac_bytes(
        getattr(args, "triage_hmac_env", None),
        require=False,
        default_env_if_unset=True,
    )

    emit_target = getattr(args, "emit_decision_fragment", None)
    emit_snap: Optional[Dict[str, Any]] = None
    if emit_target is not None:
        check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
        assert_frag_fn = _cmd_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
        raw_emit, emit_is_dir, _, _, _ = _prevalidate_emit_decision_target(
            emit_target,
            runtime=runtime,
            pfh=pfh,
            db_arg=db_arg,
            check_sym_fn=check_sym_fn,
            assert_frag_fn=assert_frag_fn,
            authorize_write=True,
        )
        try:
            emit_snap = _snapshot_pack_fs_target(
                raw_emit,
                is_dir=emit_is_dir,
                label="Decision Fragment Target",
                track_lock=True,
                allow_oversized_identity_only=bool(emit_is_dir),
            )
        except (OSError, ValueError, FilePathError, FilePermissionError) as exc:
            raise VppError(f"Invalid --emit-decision-fragment target: {exc}", exit_code=1) from exc

    raw_out_dir = getattr(args, "output_dir", None) or f"vpp_triage_evidence_{_sanitize_path_segment(triage_id)}"
    raw_archive = getattr(args, "archive", None)
    raw_out_path = Path(raw_out_dir).expanduser()
    raw_archive_path = Path(raw_archive).expanduser() if raw_archive is not None else None
    out_snap: Optional[Dict[str, Any]] = None
    archive_snap: Optional[Dict[str, Any]] = None
    try:
        from vulnparse_pin.core.handoff import assert_dir_write_targets_within_snapshot_cap

        out_snap = _snapshot_pack_fs_target(raw_out_path, is_dir=True, label="Triage evidence output directory")
        assert_dir_write_targets_within_snapshot_cap(
            out_snap,
            (
                "triage_evidence_manifest.json",
                "TRIAGE_REPORT.md",
                "TRIAGE_REPORT.html",
                "SHA256SUMS",
                "triage_plan.json",
            ),
            label="Triage evidence output directory",
        )
        archive_snap = (
            _snapshot_pack_fs_target(
                raw_archive_path,
                is_dir=False,
                label="Triage evidence archive",
                allow_oversized_identity_only=False,
            )
            if raw_archive_path is not None
            else None
        )
        out_dir = auth_dir_fn(pfh, raw_out_path, label="Triage evidence output directory")
        archive_path: Optional[Path] = (
            auth_out_fn(pfh, raw_archive_path, label="Triage evidence archive")
            if raw_archive_path is not None
            else None
        )
        manifest = pack_fn(
            plan=plan,
            artifacts_source=Path(args.artifacts_dir).expanduser(),
            output_dir=out_dir,
            pfh=pfh,
            playbooks=custom_playbooks,
            archive_path=archive_path,
            hash_only_artifacts=bool(getattr(args, "hash_only_artifacts", False)),
            collected_before_patch=bool(getattr(args, "collected_before_patch", True)),
            hmac_key=mac_bytes,
        )
    except BaseException as exc:
        active_snaps = tuple(s for s in (archive_snap, out_snap) if s is not None)
        if active_snaps:
            _rollback_pack_transaction(
                fs_snaps=active_snaps, db_path=None, db_snapshot=None,
                pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=exc,
            )
        if isinstance(exc, VppError):
            raise
        if isinstance(exc, (OSError, ValueError, FilePathError, FilePermissionError)):
            raise VppError(f"Failed to pack triage evidence bundle: {exc}", exit_code=1) from exc
        raise

    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
    verdict = str(analysis.get("verdict") or "").strip()
    hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []
    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}

    if emit_target is not None and verdict != VERDICT_CLEAN:
        refusal_exc = VppError(
            f"Refusing --emit-decision-fragment: forensic verdict is '{verdict or 'UNKNOWN'}' "
            f"(must be {VERDICT_CLEAN} to emit BOD 26-04 decision fragments).",
            exit_code=2,
        )
        _rollback_pack_transaction(
            fs_snaps=(archive_snap, out_snap), db_path=None, db_snapshot=None,
            pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=refusal_exc,
        )
        raise refusal_exc

    recorded = False
    db_path: Optional[Path] = None
    db_snapshot: Any = None
    if db_arg is not None:
        db_mutated_candidate = False
        try:
            db_path = auth_db_fn(pfh, db_arg, read_only=True)
            db_snapshot = _capture_pack_db_snapshot(db_path, run_id, db_cls=db_cls)
            db_mutated_candidate = True
            recorded = _record_triage_evidence_to_db(
                db_path=db_path, run_id=run_id, triage_id=triage_id, plan=plan, manifest=manifest,
                status="PACKED", event_type="TRIAGE_EVIDENCE_PACKED",
                bundle_path=str(archive_path or out_dir), pfh=pfh,
            )
            if not recorded:
                db_mutated_candidate = False
                raise VppError(
                    f"Failed to record PACKED triage evidence for '{triage_id}' (run '{run_id}') "
                    f"in DuckDB '{db_path}': database is read-only or not writable.",
                    exit_code=1,
                )
        except BaseException as exc:
            _rollback_pack_transaction(
                fs_snaps=(archive_snap, out_snap),
                db_path=db_path if db_mutated_candidate else None,
                db_snapshot=db_snapshot if db_mutated_candidate else None,
                pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=exc,
            )
            raise

    emitted_paths: List[Path] = []
    if emit_target is not None:
        try:
            entries = _build_decision_entries_from_clean_bundle(
                plan=plan, manifest=manifest, bundle_ref=str(archive_path or out_dir),
                decision_status=str(getattr(args, "decision_status", "deferred")),
                decision_owner=getattr(args, "decision_owner", None),
                decision_rationale=getattr(args, "decision_rationale", None),
                decision_expires_at=getattr(args, "decision_expires_at", None),
            )
            emitted_paths = _emit_decision_fragments_fail_closed(
                emit_target=emit_target, entries=entries, runtime=runtime, pfh=pfh, db_arg=db_arg,
            )
        except BaseException as exc:
            _rollback_pack_transaction(
                fs_snaps=(emit_snap, archive_snap, out_snap),
                db_path=db_path if recorded else None,
                db_snapshot=db_snapshot if recorded else None,
                pfh=pfh, auth_db_fn=auth_db_fn, db_cls=db_cls, orig_exc=exc,
            )
            if isinstance(exc, VppError):
                raise
            if isinstance(exc, (OSError, ValueError, FilePathError, FilePermissionError)):
                raise VppError(f"Failed to emit decision fragment: {exc}", exit_code=1) from exc
            raise

    print(
        f"[OK] TriageEvidenceManifest@1.0 packed: triage_id={triage_id} run_id={run_id} "
        f"verdict={verdict} ioc_hits={len(hits)} payload_sha256={integrity.get('payload_sha256')} "
        f"output_dir={out_dir} recorded_in_db={recorded}"
    )
    if emitted_paths:
        print(
            f"[OK] Emitted {len(emitted_paths)} decision fragment file(s): "
            f"{', '.join(str(p) for p in emitted_paths)}"
        )

    fail_on = str(getattr(args, "fail_on", "none") or "none").strip().lower()
    if fail_on == "suspicious" and verdict == VERDICT_SUSPICIOUS:
        print(
            f"[GATE] --fail-on suspicious triggered: verdict={verdict} (triage_id={triage_id})",
            file=sys.stderr,
        )
        return 2
    if fail_on == "inconclusive" and verdict in (VERDICT_SUSPICIOUS, VERDICT_INCONCLUSIVE):
        print(
            f"[GATE] --fail-on inconclusive triggered: verdict={verdict} (triage_id={triage_id})",
            file=sys.stderr,
        )
        return 2
    return 0


__all__ = [
    "_load_custom_playbooks",
    "_record_triage_evidence_to_db",
    "_resolve_triage_mac_bytes",
    "_run_triage_pack",
    "_sanitize_path_segment",
]
