# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict, is_dataclass
import inspect
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import duckdb

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.runtime_helpers import authorize_output_dir, authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import _authorize_existing_db_path
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import get_run_summary_counts, list_runs

_ML_BUILTIN_ACI_ALIASES = frozenset({"aci", "aci_v3", "aci_v3_core", "aci@3.0"})
_ML_BUILTIN_PRE_KEV_ALIASES = frozenset({"pre_kev", "pre-kev", "pre_kev_v1", "pre_kev_v1_core", "pre_kev@1.0"})
_ML_BUILTIN_ALIASES = _ML_BUILTIN_ACI_ALIASES | _ML_BUILTIN_PRE_KEV_ALIASES


def _invoke_ml_fn(fn: Any, **candidates: Any) -> Any:
    try:
        sig_params = inspect.signature(fn).parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
        if accepts_var_kw:
            return fn(**{k: v for k, v in candidates.items() if v is not None})
        filtered = {k: v for k, v in candidates.items() if k in sig_params and v is not None}
        return fn(**filtered)
    except (TypeError, ValueError):
        return fn()


def _reject_corpus_nan_constant(val: str) -> Any:
    raise ValueError(f"Invalid non-finite JSON constant '{val}' in ML corpus.")


def _load_ml_corpus_records(pfh: PermFileHandler, corpus_path: Optional[Path]) -> List[Dict[str, Any]]:
    if corpus_path is None:
        return []
    with pfh.open_for_read(corpus_path, mode="r", encoding="utf-8", label="ML Corpus") as fh:
        raw = fh.read().strip()
    if not raw:
        return []
    if corpus_path.suffix.lower() in (".jsonl", ".ndjson") or (raw.startswith("{") and "\n{" in raw):
        records: List[Dict[str, Any]] = []
        for ln in raw.splitlines():
            s = ln.strip()
            if s:
                obj = json.loads(s, parse_constant=_reject_corpus_nan_constant)
                if not isinstance(obj, dict):
                    raise ValueError("JSONL ML corpus lines must be JSON objects.")
                records.append(obj)
        return records
    parsed = json.loads(raw, parse_constant=_reject_corpus_nan_constant)
    if isinstance(parsed, list):
        return [r for r in parsed if isinstance(r, dict)]
    if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
        return [r for r in parsed["records"] if isinstance(r, dict)]
    raise ValueError("ML corpus JSON must be a list of objects or {'records': [...]}.")


def _inspect_ml_workspace_summary(
    pfh: PermFileHandler,
    raw_db: Any,
    requested_run_id: Optional[str],
) -> Dict[str, Any]:
    from vulnparse_pin.storage.repositories import _table_columns, _table_exists
    from vulnparse_pin.utils.runmanifest import _resolve_ml_governance_from_db

    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    get_counts_fn = _cmd_attr("get_run_summary_counts", get_run_summary_counts)

    db_path = auth_db_fn(pfh, raw_db, read_only=True)
    try:
        with db_cls(db_path, read_only=True) as db:
            runs = list_runs_fn(db)
            req_rid = (
                str(requested_run_id).strip()
                if requested_run_id is not None and str(requested_run_id).strip()
                else None
            )
            if req_rid is not None:
                if not any(str(r["run_id"]) == req_rid for r in runs):
                    raise VppError(f"Run '{req_rid}' does not exist in {db_path}.", exit_code=1)
                target_run_id = req_rid
            elif runs:
                target_run_id = str(runs[0]["run_id"])
            else:
                return {
                    "db_path": str(db_path),
                    "run_id": None,
                    "ml_governance": None,
                    "aci_signals_count": 0,
                    "pre_kev_alert_count": 0,
                }

            run_row = db.execute(
                "SELECT intel_metadata_json FROM runs WHERE run_id = ?",
                [target_run_id],
            ).fetchone()
            intel_meta: Dict[str, Any] = {}
            if run_row and run_row[0]:
                try:
                    parsed_meta = json.loads(str(run_row[0]))
                    if isinstance(parsed_meta, dict):
                        intel_meta = parsed_meta
                except Exception:
                    intel_meta = {}

            ml_governance: Optional[Dict[str, Any]]
            try:
                ml_governance = _resolve_ml_governance_from_db(db.conn, target_run_id, intel_meta)
            except Exception as exc:
                ml_governance = {"error": str(exc)}

            aci_signals_count = 0
            if _table_exists(db.conn, "aci_signals"):
                aci_row = db.execute(
                    "SELECT COUNT(*) FROM aci_signals WHERE run_id = ?",
                    [target_run_id],
                ).fetchone()
                aci_signals_count = int(aci_row[0] or 0) if aci_row else 0

            summary_counts = get_counts_fn(db, target_run_id)
            pre_kev_alert_count = int(summary_counts.get("pre_kev_findings") or 0)
            if pre_kev_alert_count == 0 and int(summary_counts.get("total_findings") or 0) == 0:
                if "pre_kev_flag" in _table_columns(db.conn, "enrichment_snapshots"):
                    pk_snap = db.execute(
                        "SELECT COUNT(*) FROM enrichment_snapshots WHERE run_id = ? AND COALESCE(pre_kev_flag, FALSE)",
                        [target_run_id],
                    ).fetchone()
                    pre_kev_alert_count = int(pk_snap[0] or 0) if pk_snap else 0

            return {
                "db_path": str(db_path),
                "run_id": target_run_id,
                "ml_governance": ml_governance,
                "aci_signals_count": aci_signals_count,
                "pre_kev_alert_count": pre_kev_alert_count,
            }
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to inspect DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc


def run_ml_command(args: Any) -> int:
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    invoke_fn = _cmd_attr("_invoke_ml_fn", _invoke_ml_fn)
    load_corpus_fn = _cmd_attr("_load_ml_corpus_records", _load_ml_corpus_records)
    inspect_ws_fn = _cmd_attr("_inspect_ml_workspace_summary", _inspect_ml_workspace_summary)

    args._quiet_banner = True
    action = str(getattr(args, "action", "status") or "status").strip().lower()
    if action == "status":
        args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0

    try:
        import vulnparse_pin.ml as _ml_mod
        from vulnparse_pin.ml import (
            calibrate_ml_model,
            evaluate_ml_corpus,
            get_ml_status,
            train_ml_model,
        )
    except ImportError as exc:
        raise VppError(f"VulnParse-Pin ML module is unavailable: {exc}", exit_code=1) from exc

    def _get_load_signed_model() -> Any:
        fn = getattr(_ml_mod, "load_signed_model", None)
        if callable(fn):
            return fn
        from vulnparse_pin.ml.registry import load_signed_model as _reg_load

        return _reg_load

    def _get_discover_signed_models() -> Any:
        fn = getattr(_ml_mod, "discover_signed_models_in_dir", None)
        if callable(fn):
            return fn
        from vulnparse_pin.ml.registry import discover_signed_models_in_dir as _reg_discover

        return _reg_discover

    action = str(getattr(args, "action", "status") or "status").strip().lower()
    pfh = runtime.pfh
    corpus_arg_raw = getattr(args, "corpus", None)
    corpus_arg = str(corpus_arg_raw).strip() if corpus_arg_raw is not None else ""
    is_shipped_corpus = corpus_arg.lower() == "shipped"
    corpus_path = (
        pfh.ensure_readable_file(corpus_arg, label="ML Corpus")
        if (corpus_arg and not is_shipped_corpus)
        else None
    )
    out_arg = getattr(args, "output", None)
    out_path = auth_out_fn(pfh, out_arg, label="ML Output") if out_arg else None
    model_dir_arg = getattr(args, "model_dir", None)
    model_arg = str(getattr(args, "model", "aci") or "aci").strip()
    model_arg_lower = model_arg.lower()
    provider_arg = str(getattr(args, "provider", "auto") or "auto").strip()
    task_arg = str(getattr(args, "task", "pre_kev_breakout") or "pre_kev_breakout").strip()

    def _load_records_for_task(task_hint: str) -> List[Dict[str, Any]]:
        if is_shipped_corpus:
            resolver_fn = getattr(_ml_mod, "resolve_corpus_records", None)
            if callable(resolver_fn):
                return list(resolver_fn("shipped", task=task_hint, pfh=pfh))
            from vulnparse_pin.ml.corpus import resolve_corpus_records as _corpus_resolve

            return _corpus_resolve("shipped", task=task_hint, pfh=pfh)
        return load_corpus_fn(pfh, corpus_path)

    def _resolve_custom_model(raw_model: str, model_dir_path: Optional[Path]) -> tuple[Path, Any, str]:
        candidate = Path(raw_model).expanduser()
        if model_dir_path is not None and not candidate.is_absolute() and not os.path.lexists(str(candidate)):
            in_dir = model_dir_path / candidate
            if os.path.lexists(str(in_dir)):
                candidate = in_dir
        readable = Path(pfh.ensure_readable_file(candidate, label="ML Model Artifact"))
        loader = _get_load_signed_model()
        loaded_art = loader(readable, provider=provider_arg)
        art_task = str(getattr(loaded_art, "task", "") or "").strip()
        if art_task == "aci_capabilities":
            inferred_model = "aci"
        elif art_task == "pre_kev_breakout":
            inferred_model = "pre_kev"
        else:
            raise VppError(
                f"Unsupported ML model task '{art_task}' in artifact '{readable}'.",
                exit_code=1,
            )
        return readable, loaded_art, inferred_model

    try:
        if action == "status":
            result = invoke_fn(
                get_ml_status,
                config_or_policy=runtime.config_bundle,
                ctx=runtime.ctx,
                provider=provider_arg,
            )
            if isinstance(result, dict):
                result = dict(result)
                if model_dir_arg:
                    model_dir_path = Path(pfh.ensure_readable_dir(model_dir_arg, label="ML Model Directory"))
                    discover_fn = _get_discover_signed_models()
                    result["model_dir"] = str(model_dir_path)
                    result["model_dir_artifacts"] = discover_fn(
                        model_dir_path,
                        provider=provider_arg,
                        pfh=pfh,
                    )

                raw_db_arg = getattr(args, "db", None)
                run_id_arg = getattr(args, "run_id", None)
                db_explicit = bool(raw_db_arg is not None and str(raw_db_arg) != ".vpp.db")
                run_id_explicit = bool(run_id_arg is not None and str(run_id_arg).strip())
                db_lexists = bool(raw_db_arg) and os.path.lexists(str(raw_db_arg))
                if db_explicit or run_id_explicit or db_lexists:
                    result["workspace_summary"] = inspect_ws_fn(
                        pfh,
                        raw_db_arg or ".vpp.db",
                        run_id_arg,
                    )
        elif action == "eval":
            if not corpus_arg:
                raise VppError("'vpp ml eval' requires --corpus PATH (or --corpus shipped).", exit_code=2)
            model_dir_path = (
                Path(pfh.ensure_readable_dir(model_dir_arg, label="ML Model Directory"))
                if model_dir_arg
                else None
            )
            if model_arg_lower in _ML_BUILTIN_ALIASES:
                eval_model = "aci" if model_arg_lower in _ML_BUILTIN_ACI_ALIASES else "pre_kev"
                records = _load_records_for_task(eval_model)
                result = invoke_fn(
                    evaluate_ml_corpus,
                    corpus=records,
                    model=eval_model,
                    provider=provider_arg,
                )
            else:
                custom_path, _, inferred_model = _resolve_custom_model(model_arg, model_dir_path)
                records = _load_records_for_task(inferred_model)
                result = invoke_fn(
                    evaluate_ml_corpus,
                    corpus=records,
                    model=inferred_model,
                    model_path=custom_path,
                    provider=provider_arg,
                )
        elif action == "calibrate":
            if not corpus_arg:
                raise VppError("'vpp ml calibrate' requires --corpus PATH (or --corpus shipped).", exit_code=2)
            model_dir_path: Optional[Path] = None
            if model_dir_arg:
                model_dir_path = (
                    auth_dir_fn(pfh, model_dir_arg, label="ML Model Directory")
                    if out_path is None
                    else Path(pfh.ensure_readable_dir(model_dir_arg, label="ML Model Directory"))
                )
            if model_arg_lower in _ML_BUILTIN_ALIASES:
                cal_task = "aci" if model_arg_lower in _ML_BUILTIN_ACI_ALIASES else "pre_kev"
                cal_target: Any = "aci_v3_core" if cal_task == "aci" else "pre_kev_v1_core"
                cal_stem = str(cal_target)
            else:
                custom_path, loaded_art, cal_task = _resolve_custom_model(model_arg, model_dir_path)
                cal_target = custom_path
                cal_stem = str(getattr(loaded_art, "model_id", None) or custom_path.stem)
            records = _load_records_for_task(cal_task)
            if out_path is None and model_dir_path is not None:
                out_path = auth_out_fn(
                    pfh,
                    model_dir_path / f"{cal_stem}_calibrated.json",
                    label="ML Output",
                )
            result = calibrate_ml_model(
                cal_target,
                records,
                output_path=out_path,
                provider=provider_arg,
            )
        elif action == "train":
            if not corpus_arg:
                raise VppError("'vpp ml train' requires --corpus PATH (or --corpus shipped).", exit_code=2)
            if model_dir_arg:
                model_dir_path = auth_dir_fn(pfh, model_dir_arg, label="ML Model Directory")
                if out_path is None:
                    default_fname = (
                        "aci_v3_custom.json"
                        if task_arg == "aci_capabilities"
                        else "pre_kev_v1_custom.json"
                    )
                    out_path = auth_out_fn(
                        pfh,
                        model_dir_path / default_fname,
                        label="ML Output",
                    )
            records = _load_records_for_task(task_arg)
            result = train_ml_model(
                records,
                task=task_arg,
                output_path=out_path,
            )
        else:
            raise VppError(f"Unsupported ml action: {action}", exit_code=2)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"ML '{action}' failed: {exc}", exit_code=1) from exc

    payload = asdict(result) if is_dataclass(result) else result
    if isinstance(payload, dict) and "payload" in payload and out_path is None:
        payload = {k: v for k, v in payload.items() if k != "payload"}
    if getattr(args, "json_output", False):
        print(json.dumps(payload, indent=2, default=str, allow_nan=False))
    else:
        if isinstance(payload, dict):
            print(f"VulnParse-Pin ML ({action}):")
            for k, v in payload.items():
                if action == "status" and k == "shipped_corpus" and isinstance(v, dict):
                    if v.get("verified"):
                        tot_b = v.get("total_bytes")
                        bud_b = v.get("budget_bytes")
                        mode_s = v.get("mode") or "unknown"
                        sv = v.get("schema_version")
                        print(
                            f"  - shipped_corpus: verified=True mode={mode_s} "
                            f"bytes={tot_b}/{bud_b} schema=v{sv}"
                        )
                        tasks_map = v.get("tasks")
                        if isinstance(tasks_map, dict):
                            for tname, tinfo in sorted(tasks_map.items()):
                                if isinstance(tinfo, dict):
                                    rcnt = tinfo.get("record_count", 0)
                                    tsha = str(tinfo.get("sha256") or "")[:16]
                                    print(f"    * {tname}: records={rcnt} sha256={tsha}...")
                    else:
                        print(f"  - shipped_corpus: verified=False error={v.get('error', 'unknown')}")
                else:
                    print(f"  - {k}: {v}")
        else:
            print(payload)
    return 0
