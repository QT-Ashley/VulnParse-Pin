# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict, is_dataclass, replace
from hashlib import sha256
import inspect
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, Optional, Sequence

from vulnparse_pin import __version__
from vulnparse_pin.app.io_resolution import (
    has_url_scheme as _has_url_scheme,
    is_http_url as _is_http_url,
)
from vulnparse_pin.app.runtime_helpers import authorize_output_path
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.diff_engine import evaluate_fail_gate
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.storage.db import VppDatabase, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import (
    get_run_summary_counts,
    get_shadow_assets,
    insert_ledger_events,
)

KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_FEED = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
_CVE_RE = re.compile(r"^CVE-(\d{4})-\d{4,}$", re.IGNORECASE)
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HANDOFF_ID_RE = re.compile(r"^hof_v1_[0-9a-f]{16}$")
DEFAULT_HANDOFF_HMAC_ENV = "VP_HANDOFF_HMAC_KEY"
_ALLOWED_FAIL_ON = frozenset(
    {"none", "p1", "p2", "kev", "pre-kev", "stale-assumption", "handoff-unverified", "triage-unverified"}
)

__all__ = [
    "KEV_FEED",
    "EPSS_FEED",
    "_CVE_RE",
    "_ENV_VAR_NAME_RE",
    "_HANDOFF_ID_RE",
    "DEFAULT_HANDOFF_HMAC_ENV",
    "_ALLOWED_FAIL_ON",
    "_has_url_scheme",
    "_is_http_url",
    "_evaluate_fail_gate_compat",
    "_resolve_cli_handoff_signing_value",
    "_is_db_path_writable",
    "_is_path_target_writable",
    "_normalize_ransomware_flag",
    "_stream_file_sha256",
    "_load_assets_target",
    "_load_decisions_target",
    "_select_nvd_en_description",
    "_build_v2_ctx",
    "_flush_ledger_to_db",
    "_instantiate_parser",
    "_stream_files_to_db",
    "_authorize_existing_db_path",
    "_print_v2_summary",
    "_apply_ml_mode_override",
    "_apply_ml_mode_to_ctx",
    "_call_v2_duckdb_pipeline",
]


def _evaluate_fail_gate_compat(report: Any, fail_on: Optional[str]) -> int:
    """Evaluate diff fail-on gates locally without importing vulnparse_pin.mcp."""
    if fail_on is None:
        return 0
    mode = str(fail_on).strip().lower()
    if mode not in _ALLOWED_FAIL_ON:
        raise ValueError(
            f"Unknown fail_on '{fail_on}'. Expected one of: {', '.join(sorted(_ALLOWED_FAIL_ON))}"
        )
    eval_gate_fn = _cmd_attr("evaluate_fail_gate", evaluate_fail_gate)
    try:
        return int(eval_gate_fn(report, mode))
    except ValueError:
        if mode == "pre-kev":
            esc = getattr(report, "threat_intel_escalated", []) or []
            new_hi = getattr(report, "newly_introduced_high_risk", []) or []
            if any(
                bool(getattr(i, "pre_kev_flag", False) or getattr(i, "target_pre_kev_flag", False))
                for i in esc
            ):
                return 2
            if any(bool(getattr(i, "pre_kev_flag", False)) for i in new_hi):
                return 2
            return 0
        raise


def _resolve_cli_handoff_signing_value(args: Any) -> Optional[str]:
    """Resolve optional handoff HMAC signing material from explicit --handoff-hmac-env or default env."""
    explicit_env = getattr(args, "handoff_hmac_env", None)
    if explicit_env is not None:
        env_name = str(explicit_env).strip()
        if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
            raise VppError("--handoff-hmac-env must be a valid environment variable name.", exit_code=2)
        val = os.environ.get(env_name, "")
        if not val:
            raise VppError(
                f"Handoff signing environment variable '{env_name}' is not set or empty.",
                exit_code=2,
            )
        return val
    default_val = os.environ.get(DEFAULT_HANDOFF_HMAC_ENV, "")
    return default_val if default_val else None


def _is_db_path_writable(db_path: Path) -> bool:
    """Return True only when db_path and its parent directory are genuinely writable (POSIX root-safe)."""
    if not os.access(db_path, os.W_OK) or not os.access(db_path.parent, os.W_OK):
        return False
    if os.name == "posix":
        try:
            st_db = os.lstat(db_path)
            if (st_db.st_mode & 0o222) == 0:
                return False
            st_dir = os.lstat(db_path.parent)
            if (st_dir.st_mode & 0o222) == 0:
                return False
        except OSError:
            return False
    return True


def _is_path_target_writable(target_path: Path, *, is_dir: bool) -> bool:
    """Return True when a file or directory target is genuinely writable (POSIX root-safe)."""
    if not is_dir:
        return _cmd_attr("_is_db_path_writable", _is_db_path_writable)(target_path)
    if not os.access(target_path, os.W_OK | os.X_OK):
        return False
    if os.name == "posix":
        try:
            st_dir = os.lstat(target_path)
            if (st_dir.st_mode & 0o222) == 0:
                return False
        except OSError:
            return False
    return True


def _normalize_ransomware_flag(val: Any) -> bool:
    """Delegate ransomware boolean/string normalization to canonical enricher helper."""
    from vulnparse_pin.utils.enricher import normalize_ransomware_flag

    return normalize_ransomware_flag(val)


def _stream_file_sha256(path: Path) -> str:
    h = sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def _load_assets_target(
    pfh: Any,
    raw_path: Any,
    *,
    read_only: bool = True,
) -> tuple[AssetContextMatcher, str]:
    """Validate and load an assets.yaml file or assets.d/ overlay directory with its SHA-256 digest."""
    if raw_path is None or not str(raw_path).strip():
        raise VppError("Assets config path must not be empty.", exit_code=1)
    unresolved = Path(str(raw_path)).expanduser()
    target = unresolved
    # Preserve the v2.1.2 contract for read-only single-file --assets when the operator
    # explicitly passes --allow-symlinks-read: resolve only single regular files via PFH,
    # while keeping assets.d/ overlay directories and writable targets unconditionally
    # symlink-forbidden fail-closed.
    if read_only and pfh is not None and not getattr(pfh, "forbid_symlinks_read", True):
        try:
            resolved_stat = os.stat(unresolved)
        except OSError:
            resolved_stat = None
        if resolved_stat is not None and stat.S_ISREG(resolved_stat.st_mode):
            try:
                target = Path(pfh.ensure_readable_file(unresolved, label="Assets Config"))
            except VppError:
                raise
            except Exception as exc:
                raise VppError(f"Invalid assets config '{raw_path}': {exc}", exit_code=1) from exc
    matcher_cls = _cmd_attr("AssetContextMatcher", AssetContextMatcher)
    try:
        matcher, digest = matcher_cls.from_file_with_sha256(target, pfh=pfh, prefixed=True)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid assets config '{raw_path}': {exc}", exit_code=1) from exc
    return matcher, digest


def _load_decisions_target(pfh: Any, raw_path: Any) -> tuple[DecisionsRegistry, str]:
    """Validate and load a decisions.yaml file or decisions.d/ overlay directory with its SHA-256 digest."""
    if raw_path is None or not str(raw_path).strip():
        raise VppError("Decisions config path must not be empty.", exit_code=1)
    unresolved = Path(str(raw_path)).expanduser()
    reg_cls = _cmd_attr("DecisionsRegistry", DecisionsRegistry)
    try:
        registry, digest = reg_cls.from_file_with_sha256(unresolved, pfh=pfh, prefixed=True)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid decisions config '{raw_path}': {exc}", exit_code=1) from exc
    return registry, digest


def _select_nvd_en_description(cve: Dict[str, Any]) -> str:
    descs = cve.get("descriptions") or []
    if not descs:
        return ""
    en_desc = next(
        (
            (d or {}).get("value")
            for d in descs
            if isinstance(d, dict) and str(d.get("lang", "")).lower() == "en"
        ),
        None,
    )
    if en_desc is not None:
        return str(en_desc)
    first = descs[0]
    return str((first or {}).get("value", "") or "") if isinstance(first, dict) else ""


def _build_v2_ctx(
    base_ctx: RunContext,
    *,
    db: Any,
    run_id: str,
    asset_matcher: Any = None,
    decisions_registry: Any = None,
    vex_registry: Any = None,
) -> RunContext:
    services = getattr(base_ctx, "services", None)
    if services is not None and is_dataclass(services):
        updated_services = replace(
            services,
            db=db,
            run_id=run_id,
            asset_matcher=asset_matcher,
            decisions_registry=decisions_registry,
            vex_registry=vex_registry,
        )
    else:
        updated_services = Services(
            db=db,
            run_id=run_id,
            asset_matcher=asset_matcher,
            decisions_registry=decisions_registry,
            vex_registry=vex_registry,
        )
    return replace(
        base_ctx,
        services=updated_services,
        db=db,
        run_id=run_id,
        asset_matcher=asset_matcher,
        decisions_registry=decisions_registry,
        vex_registry=vex_registry,
    )


def _flush_ledger_to_db(db: Any, run_id: str, ctx: RunContext) -> int:
    services = getattr(ctx, "services", None)
    ledger = getattr(services, "ledger", None) if services is not None else None
    if ledger is None:
        return 0
    snap = ledger.snapshot()
    rows = [asdict(entry) for entry in snap.entries]
    insert_fn = _cmd_attr("insert_ledger_events", insert_ledger_events)
    return insert_fn(db, run_id, rows, replace_existing=True)


def _instantiate_parser(parser_cls: Any, ctx: RunContext, scan_path: Path, *, allow_large: bool) -> Any:
    try:
        sig = inspect.signature(parser_cls.__init__)
        params = sig.parameters
        accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if accepts_kw or "allow_large" in params:
            return parser_cls(ctx, scan_path, allow_large=allow_large)
    except (TypeError, ValueError):
        pass
    return parser_cls(ctx, scan_path)


def _stream_files_to_db(
    ctx: RunContext,
    detector: SchemaDetector,
    db: VppDatabase,
    run_id: str,
    input_files: Sequence[Path],
    *,
    asset_matcher: Optional[AssetContextMatcher] = None,
    allow_large: bool = False,
    allow_degraded_input: bool = True,
    strict_ingestion: bool = False,
    min_ingestion_confidence: float = 0.0,
    show_ingestion_summary: bool = False,
) -> Dict[str, int]:
    from vulnparse_pin.app.normalization import enforce_batch_ingestion_gates, validate_scanner_input

    instantiate_fn = _cmd_attr("_instantiate_parser", _instantiate_parser)
    totals = {
        "assets_ingested": 0,
        "shadow_assets": 0,
        "raw_findings_ingested": 0,
        "unique_findings_ingested": 0,
        "deduplicated_findings": 0,
    }
    for scan_path in input_files:
        valid_path = validate_scanner_input(ctx, Path(scan_path), allow_large=allow_large)
        try:
            det = detector.select(ctx, valid_path, allow_large=allow_large)
            parser = instantiate_fn(det.parser_cls, ctx, valid_path, allow_large=allow_large)
            raw_batches = parser.iter_batches(batch_size=10_000)
            gated = enforce_batch_ingestion_gates(
                ctx,
                raw_batches,
                allow_degraded_input=allow_degraded_input,
                strict_ingestion=strict_ingestion,
                min_ingestion_confidence=min_ingestion_confidence,
                show_ingestion_summary=show_ingestion_summary,
            )
            stats = db.ingest_normalized_batches(run_id, gated, asset_matcher=asset_matcher)
        except VppError:
            raise
        except (ValueError, TypeError, OSError, RuntimeError) as exc:
            raise VppError(f"Failed to ingest scan file '{valid_path.name}': {exc}", exit_code=1) from exc

        for k in totals:
            if k == "raw_findings_ingested":
                totals[k] += int(stats.get(k, 0) or 0)
            else:
                totals[k] = max(totals[k], int(stats.get(k, 0) or 0))
    return totals


def _authorize_existing_db_path(pfh: Any, raw_db: Any, *, read_only: bool) -> Path:
    validate_db_fn = _cmd_attr("_validate_duckdb_paths", _validate_duckdb_paths)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    raw_path = Path(raw_db)
    try:
        validate_db_fn(raw_path)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    if not os.path.lexists(str(raw_path)):
        raise VppError(
            f"DuckDB workspace not found: {raw_path}. Run 'vpp scan' or 'vpp demo' first.",
            exit_code=1,
        )

    try:
        checked = pfh.ensure_readable_file(raw_path, label="DuckDB Workspace")
        if read_only:
            return checked
        return auth_out_fn(pfh, raw_path, label="DuckDB Workspace")
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid DuckDB workspace path '{raw_path}': {exc}", exit_code=1) from exc


def _print_v2_summary(
    db: VppDatabase,
    run_id: str,
    *,
    profile: str,
    diff_report: Optional[Any] = None,
    outputs: Optional[Dict[str, Optional[Path]]] = None,
    db_path: Optional[Path] = None,
) -> None:
    get_counts_fn = _cmd_attr("get_run_summary_counts", get_run_summary_counts)
    get_shadows_fn = _cmd_attr("get_shadow_assets", get_shadow_assets)
    counts = get_counts_fn(db, run_id)
    shadows = get_shadows_fn(db, run_id)
    by_tier = counts.get("by_priority_tier", {})
    by_sla = counts.get("by_sla_bucket", {})
    by_status = counts.get("by_decision_status", {})

    inv_count = sum(
        int(by_status.get(k, 0) or 0)
        for k in ("deferred_invalidated", "accepted_invalidated", "mitigated_invalidated")
    )

    print("\n" + "=" * 64)
    print(f"  VulnParse-Pin v{__version__} Summary  |  run={run_id}  |  profile={profile}")
    print("=" * 64)
    print(
        f"  Assets: {counts['total_assets']} total "
        f"({counts['matched_assets']} matched, {counts['shadow_assets']} UNMATCHED SHADOW)"
    )
    print(
        f"  Findings: {counts['total_findings']} total "
        f"({counts['cve_findings']} cve_threat, {counts['exposure_findings']} exposure_weakness, "
        f"{counts['deduplicated_findings']} deduplicated across scanners)"
    )
    print(f"  KEV Matches: {counts['kev_findings']}")
    vc_cnt = int(counts.get("vulncheck_kev_findings") or 0)
    euvd_cnt = int(counts.get("euvd_exploited_findings") or 0)
    if vc_cnt > 0 or euvd_cnt > 0:
        print(
            f"  Extended Intel: VulnCheck KEV++={vc_cnt} | "
            f"ENISA EUVD Exploited={euvd_cnt} "
            "(advisory; CISA KEV remains sole statutory BOD 26-04 trigger)"
        )
    vex_stmt_cnt = int(counts.get("vex_statement_count") or 0)
    vex_cnt = int(counts.get("vex_not_affected_findings") or 0)
    vex_ov_cnt = int(counts.get("vex_conflict_override_findings") or 0)
    if vex_stmt_cnt > 0 or vex_cnt > 0 or vex_ov_cnt > 0:
        print(
            f"  VEX Governance: {vex_stmt_cnt} statement(s) "
            f"({vex_cnt} not_affected, {vex_ov_cnt} conflict_override)"
        )
    pre_kev_cnt = int(counts.get("pre_kev_findings") or 0)
    if pre_kev_cnt > 0:
        print(f"  Pre-KEV Breakout Alerts: {pre_kev_cnt}")
    print(
        f"  Priority Tiers: P1={by_tier.get('P1', 0)}  P1B={by_tier.get('P1B', 0)}  "
        f"P2={by_tier.get('P2', 0)}  P3={by_tier.get('P3', 0)}  P4={by_tier.get('P4', 0)}"
    )
    if by_sla:
        sla_str = "  |  ".join(f"{k}: {v}" for k, v in sorted(by_sla.items()))
        print(f"  SLA Buckets: {sla_str}")
    if shadows:
        print(f"  [ALERT] Unmatched Shadow Assets ({len(shadows)}):")
        for s in shadows[:5]:
            ident = s.get("ip_address") or s.get("hostname") or s.get("canonical_key")
            print(
                f"    - {ident} (findings={s.get('finding_count', 0)}, "
                f"kev={s.get('kev_count', 0)}, internet_facing={s.get('internet_facing')})"
            )
    if inv_count > 0 or (diff_report is not None and getattr(diff_report, "invalidated_assumptions", None)):
        items = getattr(diff_report, "invalidated_assumptions", []) if diff_report is not None else []
        print(f"  [ALERT] Invalidated Deferrals/Assumptions: {max(inv_count, len(items))}")
        for item in items[:5]:
            print(
                f"    - {item.primary_cve or item.finding_id} ({item.decision_id or item.invalidation_kind}): "
                f"{', '.join(item.violated_predicates)}"
            )
    if diff_report is not None:
        sm = diff_report.summary
        print(
            f"  Diff ({diff_report.base_run_id} -> {diff_report.target_run_id}): "
            f"+{sm.newly_introduced_high_risk} high-risk | "
            f"{sm.threat_intel_escalated} escalated | "
            f"{sm.verified_remediated} remediated | "
            f"{sm.invalidated_assumptions} invalidated"
        )
    if db_path is not None:
        print(f"  Workspace DB: {db_path}")
        try:
            is_default_db = Path(db_path).name == ".vpp.db" and Path(db_path).resolve().parent == Path.cwd().resolve()
        except OSError:
            is_default_db = False
        print("  Open in TUI: vpp ui" if is_default_db else f"  Open in TUI: vpp ui --db {db_path}")
    if outputs:
        for k, v in outputs.items():
            if v is not None:
                print(f"  Export ({k}): {v}")
    print("=" * 64 + "\n")


def _apply_ml_mode_override(bundle: Any, args: Any) -> tuple[Any, Optional[str]]:
    """Apply CLI --ml-mode override onto RuntimeConfigBundle when provided."""
    raw_mode = getattr(args, "ml_mode", None)
    if not raw_mode:
        ml_pol = getattr(bundle, "ml_policy", None)
        return bundle, (getattr(ml_pol, "mode", None) if ml_pol is not None else None)

    ml_mode = str(raw_mode).strip().lower()
    if ml_mode not in ("off", "shadow", "active"):
        raise VppError(f"Unsupported --ml-mode '{raw_mode}'.", exit_code=2)

    g_cfg = dict(getattr(bundle, "global_config", {}) or {})
    ml_block = dict(g_cfg.get("ml") or {}) if isinstance(g_cfg.get("ml"), dict) else {}
    ml_block["mode"] = ml_mode
    g_cfg["ml"] = ml_block

    ml_pol = getattr(bundle, "ml_policy", None)
    if ml_pol is not None and is_dataclass(ml_pol):
        ml_pol = replace(ml_pol, mode=ml_mode)
    v2_cfg = getattr(bundle, "v2_config", None)
    if v2_cfg is not None and is_dataclass(v2_cfg) and ml_pol is not None:
        v2_cfg = replace(v2_cfg, ml=ml_pol)

    if is_dataclass(bundle):
        bundle = replace(bundle, global_config=g_cfg, ml_policy=ml_pol, v2_config=v2_cfg)
    return bundle, ml_mode


def _apply_ml_mode_to_ctx(base_ctx: RunContext, bundle: Any) -> RunContext:
    """Propagate overridden bundle global_config onto RunContext services."""
    cfg_yaml = getattr(bundle, "global_config", None)
    if not isinstance(cfg_yaml, dict):
        return base_ctx
    services = getattr(base_ctx, "services", None)
    if services is not None and is_dataclass(services):
        updated_services = replace(services, global_config=cfg_yaml)
        return replace(base_ctx, services=updated_services)
    return base_ctx


def _call_v2_duckdb_pipeline(
    v2_ctx: RunContext,
    *,
    bundle: Any,
    profile: Optional[str],
    nmap_path: Optional[str] = None,
    decisions_registry: Optional[Any] = None,
    vex_registry: Optional[Any] = None,
    now_utc: Optional[Any] = None,
    ml_mode: Optional[str] = None,
) -> Any:
    pipeline_fn = _cmd_attr("run_v2_duckdb_pipeline", run_v2_duckdb_pipeline)
    kwargs: Dict[str, Any] = {
        "bundle": bundle,
        "profile": profile,
        "decisions_registry": decisions_registry,
    }
    if nmap_path is not None:
        kwargs["nmap_path"] = nmap_path
    if now_utc is not None:
        kwargs["now_utc"] = now_utc
    try:
        pipe_params = inspect.signature(pipeline_fn).parameters
        if ml_mode is not None and "ml_mode" in pipe_params:
            kwargs["ml_mode"] = ml_mode
        if vex_registry is not None and "vex_registry" in pipe_params:
            kwargs["vex_registry"] = vex_registry
    except (TypeError, ValueError):
        pass
    return pipeline_fn(v2_ctx, **kwargs)
