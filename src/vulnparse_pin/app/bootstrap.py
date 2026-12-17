# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any, Optional

from vulnparse_pin import __version__
from vulnparse_pin.core.apppaths import AppPaths, _assert_no_symlink_components
from vulnparse_pin.core.classes.dataclass import FeedCachePolicy, FeedSpec, RunContext, Services, WebhookEndpointConfig, WebhookRuntimeConfig
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import PassRunner
from vulnparse_pin.core.classes.scoring_pol import ScoringPolicyV1
from vulnparse_pin.core.config_projector import ConfigProjector, RuntimeConfigBundle
from vulnparse_pin.core.config_source import ConfigFileSet, ConfigSource, RawConfigPayloads
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.passes.ACI.aci_pass import AttackCapabilityInferencePass
from vulnparse_pin.core.passes.Nmap.nmap_adapter_pass import NmapAdapterPass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringPass
from vulnparse_pin.core.passes.Summary.summary_pass import SummaryConfig, SummaryPass
from vulnparse_pin.core.passes.TopN.TN_triage_config import TriageConfigLoadResult, load_tn_config
from vulnparse_pin.core.passes.TopN.topn_pass import TopNPass
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.utils.banner import print_banner
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import ConsoleFormatter, LoggerWrapper, VulnParseRecordFilter
from vulnparse_pin.utils.nvdcacher import NVDFeedCache, nvd_policy_from_config

from vulnparse_pin.app.runtime_helpers import _require, build_feed_cache_policy, build_run_log, load_score_policy


@dataclass(frozen=True)
class RuntimeBootstrapState:
    paths: AppPaths
    pfh: PermFileHandler
    ctx: RunContext
    logger: Any
    cfg_yaml: dict
    scoring_cfg: dict
    topn_cfg: dict
    cfg_yaml_path: Path
    cfg_score_path: Path
    cfg_topn_path: Path
    nvd_cache: NVDFeedCache | None
    nvd_status: str
    nvdpol_start_y: int
    nvdpol_end_y: int
    feed_cache: FeedCacheManager
    detector: SchemaDetector
    passesList: list[Any]
    passOrchestrator: PassRunner
    config_bundle: Optional[RuntimeConfigBundle] = None
    debug_path_policy_only: bool = False


def build_pfh(paths: AppPaths, logger: Any, args: Any) -> PermFileHandler:
    """Construct PermFileHandler from AppPaths and CLI security flags."""
    raw_file_mode = getattr(args, "file_mode", None)
    raw_dir_mode = getattr(args, "dir_mode", None)
    return PermFileHandler(
        logger=logger,
        root_dir=paths.base_dir,
        allowed_roots=[
            paths.config_dir,
            paths.cache_dir,
            paths.log_dir,
            paths.output_dir,
        ],
        max_log_path_chars=25,
        hide_home=True,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_roots_on_read=bool(getattr(args, "enforce_root_read", False)),
        enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
        file_mode=0o600 if raw_file_mode is None else raw_file_mode,
        dir_mode=0o700 if raw_dir_mode is None else raw_dir_mode,
    )


def _build_webhook_runtime_config(cfg_yaml: dict, args: Any) -> WebhookRuntimeConfig:
    webhook_cfg = cfg_yaml.get("webhook", {}) if isinstance(cfg_yaml, dict) else {}
    if not isinstance(webhook_cfg, dict):
        webhook_cfg = {}

    filter_override = getattr(args, "webhook_oal_filter", None)
    cli_endpoint = getattr(args, "webhook_endpoint", None)

    endpoints: list[WebhookEndpointConfig] = []
    if cli_endpoint:
        endpoints.append(
            WebhookEndpointConfig(
                url=str(cli_endpoint),
                enabled=True,
                oal_filter=str(filter_override or "all"),
                format="generic",
            )
        )
    else:
        for raw_endpoint in webhook_cfg.get("endpoints", []):
            if not isinstance(raw_endpoint, dict):
                continue
            endpoints.append(
                WebhookEndpointConfig(
                    url=str(raw_endpoint.get("url", "")).strip(),
                    enabled=bool(raw_endpoint.get("enabled", False)),
                    oal_filter=str(filter_override or raw_endpoint.get("oal_filter", "all")),
                    format=str(raw_endpoint.get("format", "generic")),
                )
            )

    enabled = bool(cli_endpoint) or bool(webhook_cfg.get("enabled", False))
    return WebhookRuntimeConfig(
        enabled=enabled,
        signing_key_env=str(webhook_cfg.get("signing_key_env", "VP_WEBHOOK_HMAC_KEY")),
        key_id=str(webhook_cfg.get("key_id", "primary")),
        timeout_seconds=int(webhook_cfg.get("timeout_seconds", 5)),
        connect_timeout_seconds=int(webhook_cfg.get("connect_timeout_seconds", 3)),
        read_timeout_seconds=int(webhook_cfg.get("read_timeout_seconds", 5)),
        max_retries=int(webhook_cfg.get("max_retries", 2)),
        max_payload_bytes=int(webhook_cfg.get("max_payload_bytes", 262144)),
        replay_window_seconds=int(webhook_cfg.get("replay_window_seconds", 300)),
        allow_spool=bool(webhook_cfg.get("allow_spool", True)),
        spool_subdir=str(webhook_cfg.get("spool_subdir", "webhook_spool")),
        endpoints=tuple(endpoints),
    )


class _StderrOnlyLogger:
    """Stderr-only logger matching LoggerWrapper API without touching the filesystem."""

    def __init__(self, log_level: str = "INFO") -> None:
        self.logall = logging.getLogger("vulnparse.stderr_only")
        self.log_file = logging.getLogger("vulnparse.stderr_only.file")
        self.logall.handlers.clear()
        self.log_file.handlers.clear()

        level = getattr(logging, str(log_level or "INFO").upper(), logging.INFO)
        self.logall.setLevel(level)
        self.logall.propagate = False
        self.log_file.setLevel(logging.DEBUG)
        self.log_file.propagate = False

        console_handler = logging.StreamHandler(sys.stderr)
        console_handler.setLevel(level)
        console_handler.setFormatter(ConsoleFormatter())
        console_handler.addFilter(VulnParseRecordFilter(default_label=""))
        self.logall.addHandler(console_handler)
        self.log_file.addHandler(logging.NullHandler())

    def debug(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self.log_file.debug(msg, *args, **kwargs)

    def info(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self.log_file.info(msg, *args, **kwargs)

    def warning(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self.log_file.warning(msg, *args, **kwargs)

    def error(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self.log_file.error(msg, *args, **kwargs)

    def exception(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self.log_file.exception(msg, *args, **kwargs)

    def success(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self.log_file.success(msg, *args, **kwargs)

    def phase(self, phase: str) -> None:
        pstr = f"======= {phase.upper()} ======="
        self.logall.info(pstr, extra={"label": "PHASE"})

    def print_info(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.info(msg, extra={"label": label} if label else {})

    def print_success(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.success(msg, extra={"label": label} if label else {})

    def print_warning(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.warning(msg, extra={"label": label} if label else {})

    def print_error(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.error(msg, extra={"label": label} if label else {})

    def print_debug(self, msg: str, label: Optional[str] = None) -> None:
        self.logall.debug(msg, extra={"label": label} if label else {})


def _is_readonly_subcommand(args: Any) -> bool:
    """Return True for read-only CLI subcommands allowed to fall back to packaged defaults + stderr logging."""
    explicit = getattr(args, "_read_only_bootstrap", None)
    if explicit is not None:
        return bool(explicit)
    cmd = str(getattr(args, "command", "") or "").strip().lower()
    action = str(getattr(args, "action", "") or "").strip().lower()
    if cmd in {"export", "diff", "simulate", "verify", "ui"}:
        return True
    if cmd == "assets" and action == "audit":
        return True
    if cmd == "intel" and action == "status":
        return True
    if cmd == "ml" and action == "status":
        return True
    return False


def _is_ro_fs_error(exc: BaseException | None) -> bool:
    """Return True strictly for genuine OS read-only/permission errors (EACCES, EROFS, EPERM), never security PermissionErrors with errno=None."""
    if exc is None:
        return False
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (errno.EACCES, errno.EROFS, errno.EPERM):
        return True
    return False


def _is_pfh_ro_write_error(exc: BaseException) -> bool:
    """Return True ONLY when a PFH write check failed solely due to read-only/EACCES/EROFS/EPERM write denial, never read denials or security/tamper errors."""
    if isinstance(exc, FilePermissionError):
        msg = str(exc).lower()
        if "not readable" in msg:
            return False
        return "not writable" in msg or _is_ro_fs_error(exc.__cause__)
    if isinstance(exc, FilePathError):
        return _is_ro_fs_error(exc.__cause__)
    return _is_ro_fs_error(exc)


def _read_readonly_payloads_with_fallback(ctx: RunContext, files: ConfigFileSet) -> RawConfigPayloads:
    """
    Read any pre-existing on-disk config files via PFH (failing closed on symlinks or corrupt YAML/JSON)
    and fall back to packaged defaults ONLY for files that do not exist on disk.
    """
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    defaults = ConfigSource.load_packaged_defaults()
    yaml_loader = YAML(typ="safe", pure=True)

    _assert_no_symlink_components(files.global_yaml, label="Config file (config.yaml)")
    if os.path.lexists(str(files.global_yaml)):
        try:
            with ctx.pfh.open_for_read(files.global_yaml, mode="r", label="Global Config (YAML)") as r:
                cfg_yaml = yaml_loader.load(r)
        except (TypeError, ValueError, YAMLError) as e:
            raise RuntimeError("Could not parse yaml file.") from e
        if not isinstance(cfg_yaml, dict):
            raise RuntimeError("Global config must be an object/mapping at top-level.")
        ConfigSource._reject_nonfinite(cfg_yaml, path="config.yaml")
    else:
        cfg_yaml = defaults.global_config

    _assert_no_symlink_components(files.scoring_json, label="Config file (scoring.json)")
    if os.path.lexists(str(files.scoring_json)):
        try:
            with ctx.pfh.open_for_read(files.scoring_json, mode="r", label="Scoring Config (JSON)") as r:
                cfg_json = json.load(r, parse_constant=ConfigSource._reject_json_constant)
        except (json.JSONDecodeError, TypeError, ValueError) as e:
            raise RuntimeError("Could not load json config file.") from e
        if not isinstance(cfg_json, dict):
            raise RuntimeError("Scoring config must be an object at top-level.")
        ConfigSource._reject_nonfinite(cfg_json, path="scoring.json")
    else:
        cfg_json = defaults.scoring_config

    _assert_no_symlink_components(files.topn_json, label="Config file (tn_triage.json)")
    if os.path.lexists(str(files.topn_json)):
        try:
            with ctx.pfh.open_for_read(files.topn_json, mode="r", label="TopN Config (JSON)") as r:
                cfg_topn = json.load(r, parse_constant=ConfigSource._reject_json_constant)
        except (json.JSONDecodeError, TypeError, ValueError) as e:
            raise RuntimeError("Could not load json config file.") from e
        if not isinstance(cfg_topn, dict):
            raise RuntimeError("TopN config must be an object at top-level.")
        ConfigSource._reject_nonfinite(cfg_topn, path="tn_triage.json")
    else:
        cfg_topn = defaults.topn_config

    return RawConfigPayloads(
        global_config=cfg_yaml,
        scoring_config=cfg_json,
        topn_config=cfg_topn,
    )


def initialize_runtime(
    args: Any,
    *,
    quiet_banner: Optional[bool] = None,
    paths_override: Optional[AppPaths] = None,
) -> RuntimeBootstrapState:
    paths = paths_override or AppPaths.resolve(portable=getattr(args, "portable", None))
    log_level = str(getattr(args, "log_level", "INFO") or "INFO")
    debug_only = bool(getattr(args, "debug_path_policy", False))

    FEED_SPECS = {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
    }

    if debug_only:
        logger: Any = _StderrOnlyLogger(log_level=log_level)
        pfh = build_pfh(paths, logger, args)
        logger.print_info(f"\n{pfh.describe_policy()}", label="Path Policy")
        ctx = RunContext(paths=paths, pfh=pfh, logger=logger, services=None)
        feed_cache = FeedCacheManager(
            cache_dir=paths.cache_dir,
            pfh=pfh,
            logger=logger,
            specs=FEED_SPECS,
            policy=FeedCachePolicy(default_ttl_hours=24, ttl_hours={}),
            nvd_feeds_dir=paths.nvd_feeds_dir,
        )
        return RuntimeBootstrapState(
            paths=paths,
            pfh=pfh,
            ctx=ctx,
            logger=logger,
            cfg_yaml={},
            scoring_cfg={},
            topn_cfg={},
            cfg_yaml_path=paths.config_path_yaml(),
            cfg_score_path=paths.config_path_scoring(),
            cfg_topn_path=paths.config_path_topn(),
            nvd_cache=None,
            nvd_status="Disabled (--debug-path-policy)",
            nvdpol_start_y=2002,
            nvdpol_end_y=datetime.now(timezone.utc).year,
            feed_cache=feed_cache,
            detector=SchemaDetector(PARSER_SPECS),
            passesList=[],
            passOrchestrator=PassRunner([]),
            config_bundle=None,
            debug_path_policy_only=True,
        )

    is_readonly = _is_readonly_subcommand(args)
    config_degraded = False
    try:
        files = ConfigSource.ensure_files(paths)
    except OSError as exc:
        if not (is_readonly and _is_ro_fs_error(exc)):
            raise
        config_degraded = True
        files = ConfigFileSet(
            global_yaml=paths.config_path_yaml(),
            scoring_json=paths.config_path_scoring(),
            topn_json=paths.config_path_topn(),
        )
    cfg_yaml_path = files.global_yaml
    cfg_score_path = files.scoring_json
    cfg_topn_path = files.topn_json

    suppress_banner = bool(quiet_banner) if quiet_banner is not None else bool(getattr(args, "_quiet_banner", False))
    if not suppress_banner:
        print_banner()

    bootstrap_log = paths.log_dir / "bootstrap.log"
    if bool(getattr(args, "forbid_symlinks_write", True)):
        _assert_no_symlink_components(bootstrap_log, label="Bootstrap Log File")
    log_degraded = False
    try:
        logger = LoggerWrapper(str(bootstrap_log), log_level=log_level)
    except OSError as exc:
        if not (is_readonly and _is_ro_fs_error(exc)):
            raise
        log_degraded = True
        logger = _StderrOnlyLogger(log_level=log_level)
    if not suppress_banner:
        logger.print_info("Starting up VulnParse-Pin...", f"VulnParse-Pin {__version__}")

    pfh = build_pfh(paths, logger, args)

    ctx = RunContext(
        paths=paths,
        pfh=pfh,
        logger=logger,
        services=None,
    )

    if config_degraded:
        payloads = _read_readonly_payloads_with_fallback(ctx, files)
    else:
        payloads = ConfigSource.read_payloads(ctx, files)
    validation = ConfigValidator.validate(ctx, payloads)
    config_bundle = ConfigProjector.project(validation)
    cfg_yaml = config_bundle.global_config
    scoring_cfg = config_bundle.scoring_config
    topn_cfg = config_bundle.topn_config

    topn_pol: TriageConfigLoadResult = load_tn_config(ctx, topn_cfg)

    nmap_ctx_cfg = cfg_yaml.get("nmap_ctx", {}) or {}
    nmap_port_bonus = float(nmap_ctx_cfg.get("scoring_port_bonus", 0.0))
    score_pol: ScoringPolicyV1 = load_score_policy(scoring_cfg, nmap_port_bonus=nmap_port_bonus)
    try:
        _require(score_pol.w_epss_high >= 0, "w_epss_high must be >= 0")
        _require(score_pol.w_epss_medium >= 0, "w_epss_medium must be >= 0")
        _require(score_pol.w_exploit >= 0, "w_exploit must be >= 0")
        _require(score_pol.w_kev >= 0, "w_kev must be >= 0")
        _require(score_pol.kev_evd >= 0, "kev_evd must be >= 0")
        _require(score_pol.exploit_evd >= 0, "exploit_evd must be >= 0")
        _require(score_pol.band_critical >= 0, "band_critical must be >= 0")
        _require(score_pol.band_high >= 0, "band_high must be >= 0")
        _require(score_pol.band_medium >= 0, "band_medium must be >= 0")
        _require(score_pol.band_low >= 0, "band_low must be >= 0")
        _require(score_pol.epss_scale > 0, "epss.scale must be > 0")
        _require(score_pol.band_critical > score_pol.band_high > score_pol.band_medium > score_pol.band_low >= 0, "Invalid band thresholds")
        _require(score_pol.w_epss_high >= score_pol.w_epss_medium >= 0, "Invalid EPSS weights: epss_high must be >= epss_medium")
    except ValueError as e:
        logger.print_error("Scoring config has invalid values.", label="Scoring Config")
        raise RuntimeError(f"Scoring config has invalid values: {e}") from e

    feed_policy = build_feed_cache_policy(cfg_yaml)

    if bool(getattr(args, "forbid_symlinks_write", True)):
        _assert_no_symlink_components(paths.cache_dir, label="Cache Directory")
    try:
        feed_cache = FeedCacheManager.from_ctx(ctx, specs=FEED_SPECS, policy=feed_policy)
    except OSError as exc:
        if not (is_readonly and _is_ro_fs_error(exc)):
            raise
        feed_cache = FeedCacheManager(
            cache_dir=paths.cache_dir,
            pfh=pfh,
            logger=logger,
            specs=FEED_SPECS,
            policy=feed_policy,
            nvd_feeds_dir=paths.nvd_feeds_dir,
        )

    # Load NVD Policy
    nvd_policy = nvd_policy_from_config(cfg_yaml)
    nvdpol_start_y = nvd_policy["start_year"]
    nvdpol_end_y = nvd_policy["end_year"]
    if not bool(getattr(args, "no_nvd", False)):
        nvd_db_existed = os.path.lexists(str(paths.cache_dir / "nvd_cache.sqlite3"))
        try:
            nvd_cache = NVDFeedCache(ctx)
            nvd_status = "Enabled"
        except (FilePermissionError, FilePathError, OSError) as exc:
            err_lower = str(exc).lower()
            is_security_reject = any(
                tok in err_lower
                for tok in (
                    "symlink",
                    "non-regular",
                    "world-writable",
                    "signature",
                    "integrity",
                    "tamper",
                    "corrupt",
                    "unverified",
                    "nul",
                    "not readable",
                    "sidecar",
                )
            )
            if is_readonly and not nvd_db_existed and not is_security_reject and _is_pfh_ro_write_error(exc):
                nvd_cache = None
                nvd_status = "Disabled (read-only cache)"
            else:
                raise
    else:
        nvd_cache = None
        nvd_status = "Disabled (--no-nvd)"
        if not getattr(args, "_suppress_nvd_warning", False):
            logger.print_warning("NVD Cache is disabled. NVD data reconciliation will not be available during enrichment.")
        now_y = datetime.now(timezone.utc).year
        nvd_raw = cfg_yaml.get("feed_cache", {}).get("feeds", {}).get("nvd", {}) or cfg_yaml.get("feed_cache", {}).get("nvd", {})
        nvdpol_start_y = int(nvd_raw.get("start_year") or (now_y - 1))
        nvdpol_end_y = int(nvd_raw.get("end_year") or now_y)

    services = Services(
        feed_cache=feed_cache,
        nvd_cache=nvd_cache,
        scoring_config=score_pol,
        topn_config=topn_pol.config,
        ledger=LedgerService(),
        runmanifest_mode=getattr(args, "runmanifest_mode", "compact"),
        nmap_ctx_config=nmap_ctx_cfg,
        webhook_config=_build_webhook_runtime_config(cfg_yaml, args),
        global_config=cfg_yaml,
    )
    ctx = RunContext(paths=paths, pfh=pfh, logger=logger, services=services)

    log_file_arg = str(getattr(args, "log_file", "vulnparse_pin.log") or "vulnparse_pin.log")
    run_log_name = build_run_log(log_file_arg)
    run_log_candidate = paths.log_dir / Path(run_log_name).name
    if bool(getattr(args, "forbid_symlinks_write", True)):
        _assert_no_symlink_components(run_log_candidate, label="Run Log File")
    if not log_degraded:
        try:
            run_log_path = pfh.ensure_writable_file(
                run_log_candidate,
                label="Run Log File",
                create_parents=True,
                overwrite=True,
            )
            logger = LoggerWrapper(str(run_log_path), log_level=log_level)
        except (FilePermissionError, FilePathError, OSError) as exc:
            if not (is_readonly and _is_pfh_ro_write_error(exc)):
                raise
            logger = _StderrOnlyLogger(log_level=log_level)

    pfh.logger = logger
    ctx = RunContext(paths=paths, pfh=pfh, logger=logger, services=services)

    detector = SchemaDetector(PARSER_SPECS)

    if not suppress_banner:
        logger.phase("Initialization")
        logger.print_info(f"Using config: {cfg_yaml_path.name}", label="Global Config")
        logger.print_info(f"Using scoring config: {cfg_score_path.name}", label="Scoring Weight Config")
        logger.print_info(f"Using TopN Pass Config: {cfg_topn_path.name}", label="TopN Pass Config")
        enrichment_cfg = cfg_yaml.get("enrichment", {}) if isinstance(cfg_yaml, dict) else {}
        ghsa_source = getattr(args, "ghsa", None)
        confidence_cfg = enrichment_cfg.get("confidence") if isinstance(enrichment_cfg, dict) else None
        if isinstance(confidence_cfg, dict):
            model_version = confidence_cfg.get("model_version", "v1")
            base_scanner = confidence_cfg.get("base_scanner", 35)
            max_score = confidence_cfg.get("max_score", 100)
            weights = confidence_cfg.get("weights", {})
            logger.print_info(
                f"Confidence model={model_version}; base_scanner={base_scanner}; max_score={max_score}; "
                f"weights={weights}",
                label="Enrichment Confidence",
            )
        logger.print_info(
            f"GHSA source: {ghsa_source if ghsa_source else 'disabled'}",
            label="GHSA Config",
        )
        logger.debug("\n%s", pfh.describe_policy(), extra={"vp_label": "PFH Policy"})

    summary_cfg = cfg_yaml.get("summary", {}) if isinstance(cfg_yaml, dict) else {}
    summary_top_n = int(summary_cfg.get("top_n_findings", 20))
    if summary_top_n < 1:
        summary_top_n = 1

    passesList = [
        NmapAdapterPass(getattr(args, "nmap_ctx", None)),
        ScoringPass(ctx.services.scoring_config),
        AttackCapabilityInferencePass(ctx.services.topn_config.aci),
        TopNPass(ctx.services.topn_config),
        SummaryPass(SummaryConfig(include_top_risks=summary_top_n)),
    ]
    passOrchestrator = PassRunner(passesList)

    return RuntimeBootstrapState(
        paths=paths,
        pfh=pfh,
        ctx=ctx,
        logger=logger,
        cfg_yaml=cfg_yaml,
        scoring_cfg=scoring_cfg,
        topn_cfg=topn_cfg,
        cfg_yaml_path=cfg_yaml_path,
        cfg_score_path=cfg_score_path,
        cfg_topn_path=cfg_topn_path,
        nvd_cache=nvd_cache,
        nvd_status=nvd_status,
        nvdpol_start_y=nvdpol_start_y,
        nvdpol_end_y=nvdpol_end_y,
        feed_cache=feed_cache,
        detector=detector,
        passesList=passesList,
        passOrchestrator=passOrchestrator,
        config_bundle=config_bundle,
        debug_path_policy_only=debug_only,
    )
