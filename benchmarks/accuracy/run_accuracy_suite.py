# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Unified Layer 1 + Layer 2 (+ extensible OCSF/VEX) accuracy benchmark suite for VulnParse-Pin."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src"
for _p in (str(_REPO_ROOT), str(_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _has_real_module(name: str) -> bool:
    existing = sys.modules.get(name)
    if existing is not None:
        mod_dict = getattr(existing, "__dict__", None)
        if isinstance(mod_dict, dict) and mod_dict.get("__vpp_deferred_missing__"):
            return False
        if type(existing).__name__ == "_MissingDuckDBModule":
            return False
        return True
    return importlib.util.find_spec(name) is not None


def _install_deferred_duckdb_guard_if_missing() -> None:
    if "duckdb" in sys.modules or importlib.util.find_spec("duckdb") is not None:
        return

    class _MissingDuckDBModule(types.ModuleType):
        __vpp_deferred_missing__ = True

        def __getattr__(self, name: str) -> Any:
            raise ImportError(
                f"Optional dependency 'duckdb' is not installed (accessed 'duckdb.{name}')."
            )

    sys.modules["duckdb"] = _MissingDuckDBModule("duckdb")


_install_deferred_duckdb_guard_if_missing()

from benchmarks.accuracy.temporal_backtest import (
    DEFAULT_CORPUS_DIR as DEFAULT_ML_CORPUS_DIR,
    DEFAULT_CUTOFF_YEAR,
    DEFAULT_DECISION_THRESHOLD,
    run_temporal_backtest,
)
from vulnparse_pin.ml.calibration import _require_finite_float
from vulnparse_pin.ml.corpus import _check_no_symlinks_or_loops
from vulnparse_pin.storage.db import open_for_write_non_pfh

DEFAULT_ACCURACY_CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
DEFAULT_SCORECARD_PATH = Path(__file__).resolve().parent / "accuracy_scorecard.json"

_LAYER2_REQUIRED_MODULES: Tuple[str, ...] = ("duckdb", "lxml", "ruamel", "ijson")
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024

GATE_THRESHOLDS: Dict[str, float] = {
    "min_extraction_completeness": 1.0,
    "max_false_merge_rate": 0.0,
    "min_dedup_f1": 0.95,
    "min_cvss_provenance_accuracy": 1.0,
    "min_negation_sast_guardrail_accuracy": 1.0,
    "min_bod_26_04_sla_accuracy": 1.0,
    "min_deferral_invalidation_accuracy": 1.0,
    "min_closed_loop_handoff_accuracy": 1.0,
}


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{val}' rejected in accuracy benchmark.")


def _assert_regular_no_symlink(path: Path, *, label: str) -> Path:
    if "\x00" in str(path):
        raise ValueError(f"Forbidden NUL byte in path for {label}.")
    _check_no_symlinks_or_loops(path, label=label)
    if not os.path.lexists(str(path)):
        raise FileNotFoundError(f"Missing {label}: {path}")
    lst = os.lstat(str(path))
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular {label}: {path}")
    return path


def _assert_dir_no_symlink(path: Path, *, label: str) -> Path:
    if "\x00" in str(path):
        raise ValueError(f"Forbidden NUL byte in path for {label}.")
    _check_no_symlinks_or_loops(path, label=label)
    if not os.path.lexists(str(path)):
        raise FileNotFoundError(f"Missing {label}: {path}")
    lst = os.lstat(str(path))
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISDIR(lst.st_mode):
        raise ValueError(f"Expected directory for {label}, found non-directory: {path}")
    return path


def _read_json_regular(path: Path, *, label: str) -> Tuple[Any, str]:
    _assert_regular_no_symlink(path, label=label)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {path}")
        if st.st_size > _MAX_MANIFEST_BYTES:
            raise ValueError(f"{label} exceeds {_MAX_MANIFEST_BYTES} byte limit: {path}")
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(_MAX_MANIFEST_BYTES + 1)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    if len(raw) > _MAX_MANIFEST_BYTES:
        raise ValueError(f"{label} exceeds {_MAX_MANIFEST_BYTES} byte limit: {path}")
    digest = hashlib.sha256(raw).hexdigest()
    data = json.loads(raw.decode("utf-8"), parse_constant=_reject_nan_constant)
    return data, digest


def _resolve_corpus_child(corpus_dir: Path, rel_path: str, *, label: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError(f"Invalid empty relative path for {label}.")
    if rel_path.startswith(("/", "\\")) or ".." in Path(rel_path).parts:
        raise ValueError(f"Unsafe traversal path '{rel_path}' for {label}.")
    candidate = corpus_dir / rel_path
    _check_no_symlinks_or_loops(candidate, label=label)
    resolved_root = corpus_dir.resolve()
    resolved_child = candidate.resolve()
    try:
        resolved_child.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"Path '{rel_path}' escapes corpus directory for {label}.") from exc
    return candidate


def load_ground_truth_manifest(
    corpus_dir: Union[Path, str] = DEFAULT_ACCURACY_CORPUS_DIR,
) -> Tuple[Dict[str, Any], str]:
    """Symlink-safely load and validate `ground_truth_manifest.json` and referenced corpus files."""
    cdir = _assert_dir_no_symlink(Path(corpus_dir), label="Accuracy Corpus Directory")
    manifest_path = cdir / "ground_truth_manifest.json"
    manifest, manifest_sha = _read_json_regular(manifest_path, label="Ground Truth Manifest")
    if not isinstance(manifest, dict):
        raise ValueError("ground_truth_manifest.json must be a JSON object.")

    # Fail-closed symlink and existence verification across all declared corpus files
    _assert_regular_no_symlink(
        _resolve_corpus_child(cdir, str(manifest.get("assets_file") or ""), label="assets_file"),
        label="assets_file",
    )
    _assert_regular_no_symlink(
        _resolve_corpus_child(cdir, str(manifest.get("decisions_file") or ""), label="decisions_file"),
        label="decisions_file",
    )
    intel = manifest.get("intel")
    if not isinstance(intel, Mapping):
        raise ValueError("ground_truth_manifest.json missing 'intel' block.")
    for key in ("kev", "epss", "nvd", "exploitdb"):
        _assert_regular_no_symlink(
            _resolve_corpus_child(cdir, str(intel.get(key) or ""), label=f"intel.{key}"),
            label=f"intel.{key}",
        )
    for dir_key in ("ghsa_dir", "osv_dir"):
        if intel.get(dir_key):
            dpath = _assert_dir_no_symlink(
                _resolve_corpus_child(cdir, str(intel[dir_key]), label=f"intel.{dir_key}"),
                label=f"intel.{dir_key}",
            )
            for child in sorted(dpath.iterdir()):
                _assert_regular_no_symlink(child, label=f"intel.{dir_key}/{child.name}")

    for wave_key in ("wave1_scans", "wave2_scans"):
        scans = manifest.get(wave_key)
        if not isinstance(scans, list) or not scans:
            raise ValueError(f"ground_truth_manifest.json missing non-empty '{wave_key}'.")
        for entry in scans:
            if not isinstance(entry, Mapping):
                raise ValueError(f"Malformed scan entry in '{wave_key}'.")
            fpath = _resolve_corpus_child(cdir, str(entry.get("file") or ""), label=f"{wave_key}.{entry.get('file')}")
            _assert_regular_no_symlink(fpath, label=f"{wave_key}:{entry.get('file')}")

    return manifest, manifest_sha


def _evaluate_optional_extension(
    corpus_dir: Path,
    manifest: Mapping[str, Any],
    ext_name: str,
) -> Dict[str, Any]:
    """
    Auto-detect and validate optional OCSF (Milestone 3) or VEX (Milestone 4) corpus fixtures.
    When neither configured in manifest nor populated on disk, returns `status='not_configured'`.
    """
    ext_block = (manifest.get("extensions") or {}).get(ext_name)
    if not isinstance(ext_block, Mapping):
        ext_block = manifest.get(ext_name) if isinstance(manifest.get(ext_name), Mapping) else {}

    rel_dir = str(ext_block.get("dir") or ext_name).strip() or ext_name
    ext_dir = corpus_dir / rel_dir
    declared_fixtures = list(ext_block.get("fixtures") or [])
    enabled = bool(ext_block.get("enabled", False))

    discovered_files: List[Path] = []
    if os.path.lexists(str(ext_dir)):
        _assert_dir_no_symlink(ext_dir, label=f"Extension Directory ({ext_name})")
        for child in sorted(ext_dir.rglob("*")):
            if child.is_dir():
                _assert_dir_no_symlink(child, label=f"Extension Subdir ({ext_name}/{child.name})")
                continue
            _assert_regular_no_symlink(child, label=f"Extension Fixture ({ext_name}/{child.name})")
            if child.suffix.lower() in {".json", ".jsonl"}:
                discovered_files.append(child)

    for item in declared_fixtures:
        rel_f = str(item.get("file") if isinstance(item, Mapping) else item)
        fp = _assert_regular_no_symlink(
            _resolve_corpus_child(corpus_dir, rel_f, label=f"extension.{ext_name}.{rel_f}"),
            label=f"extension.{ext_name}.{rel_f}",
        )
        if fp not in discovered_files:
            discovered_files.append(fp)

    if not enabled and not discovered_files and not declared_fixtures:
        return {
            "extension": ext_name,
            "status": "not_configured",
            "fixtures_checked": 0,
            "passed": True,
            "failures": [],
        }

    failures: List[str] = []
    checked = 0
    for fp in discovered_files:
        try:
            if fp.suffix.lower() == ".jsonl":
                raw = fp.read_bytes().decode("utf-8")
                lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
                if not lines:
                    failures.append(f"{ext_name} fixture '{fp.name}' is empty.")
                for ln in lines:
                    obj = json.loads(ln, parse_constant=_reject_nan_constant)
                    if not isinstance(obj, dict):
                        failures.append(f"{ext_name} fixture '{fp.name}' contains non-object JSONL line.")
                        break
            else:
                obj, _ = _read_json_regular(fp, label=f"{ext_name} fixture ({fp.name})")
                if not isinstance(obj, (dict, list)):
                    failures.append(f"{ext_name} fixture '{fp.name}' must be a JSON object or array.")
            checked += 1
        except Exception as exc:
            failures.append(f"{ext_name} fixture '{fp.name}' failed validation: {exc}")

    if enabled and checked == 0:
        failures.append(f"{ext_name} extension is enabled in manifest but contains 0 valid fixtures.")

    return {
        "extension": ext_name,
        "status": "passed" if not failures else "failed",
        "fixtures_checked": checked,
        "passed": len(failures) == 0,
        "failures": failures,
    }


def _missing_layer2_dependencies() -> List[str]:
    return [mod for mod in _LAYER2_REQUIRED_MODULES if not _has_real_module(mod)]


def _parse_json_safe(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
        return parsed if parsed is not None else default
    except Exception:
        return default


def _run_layer2_duckdb_pipeline(
    corpus_dir: Path,
    manifest: Mapping[str, Any],
) -> Dict[str, Any]:
    """
    Execute the real end-to-end offline `vpp` DuckDB pipeline across Wave 1 & Wave 2
    and evaluate every Layer 2 quantitative accuracy dimension against ground truth.
    """
    missing_deps = _missing_layer2_dependencies()
    if missing_deps:
        raise RuntimeError(
            "Layer 2 multi-scanner accuracy suite requires runtime dependencies "
            f"({', '.join(missing_deps)}). Run inside the NAS/CI runtime container "
            "or pass --layer1-only for pure-Python Layer 1 evaluation."
        )

    from vulnparse_pin import __version__
    from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
    from vulnparse_pin.app.runtime_helpers import build_feed_cache_policy
    from vulnparse_pin.cli.commands import (
        _build_v2_ctx,
        _collect_run_cves_and_purls,
        _flush_ledger_to_db,
        _instantiate_parser,
        _load_local_nvd_into_cache,
    )
    from vulnparse_pin.core.apppaths import AppPaths
    from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
    from vulnparse_pin.core.classes.dataclass import FeedSpec, RunContext, Services
    from vulnparse_pin.core.classes.execution_manifest import LedgerService
    from vulnparse_pin.core.config_projector import ConfigProjector
    from vulnparse_pin.core.config_source import ConfigSource
    from vulnparse_pin.core.config_validator import ConfigValidator
    from vulnparse_pin.core.diff_engine import DiffEngine
    from vulnparse_pin.core.handoff import build_remediation_handoff, verify_handoff_integrity
    from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
    from vulnparse_pin.core.schema_detector import SchemaDetector
    from vulnparse_pin.io.pfhandler import PermFileHandler
    from vulnparse_pin.parsers import PARSER_SPECS
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import ensure_run
    from vulnparse_pin.utils.cvss_utils import resolve_effective_cvss_fields
    from vulnparse_pin.utils.enricher import load_epss, load_kev
    from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
    from vulnparse_pin.utils.feed_cache import FeedCacheManager
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
    from vulnparse_pin.utils.logger import LoggerWrapper
    from vulnparse_pin.utils.nvdcacher import NVDFeedCache
    from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource

    profile = str(manifest.get("profile") or "bod-26-04").strip()
    ml_mode = str(manifest.get("ml_mode") or "active").strip().lower()
    eval_now_str = str(manifest.get("evaluation_now_utc") or "2026-11-18T12:00:00Z").strip()
    eval_now_dt = datetime.fromisoformat(eval_now_str.replace("Z", "+00:00")).astimezone(timezone.utc)

    assets_path = _resolve_corpus_child(corpus_dir, str(manifest["assets_file"]), label="assets_file")
    decisions_path = _resolve_corpus_child(corpus_dir, str(manifest["decisions_file"]), label="decisions_file")
    intel_cfg = manifest["intel"]
    kev_path = _resolve_corpus_child(corpus_dir, str(intel_cfg["kev"]), label="intel.kev")
    epss_path = _resolve_corpus_child(corpus_dir, str(intel_cfg["epss"]), label="intel.epss")
    nvd_path = _resolve_corpus_child(corpus_dir, str(intel_cfg["nvd"]), label="intel.nvd")
    exploitdb_path = _resolve_corpus_child(corpus_dir, str(intel_cfg["exploitdb"]), label="intel.exploitdb")
    ghsa_dir = _resolve_corpus_child(corpus_dir, str(intel_cfg["ghsa_dir"]), label="intel.ghsa_dir")
    osv_dir = _resolve_corpus_child(corpus_dir, str(intel_cfg["osv_dir"]), label="intel.osv_dir")

    with ExitStack() as stack:
        temp_work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vpp-acc-bench-")))
        cache_dir = temp_work / "cache"
        iso_paths = AppPaths(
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
        cfg_files = ConfigSource.ensure_files(iso_paths)
        logger = LoggerWrapper(str(iso_paths.log_dir / "accuracy.log"), log_level="ERROR")
        pfh = PermFileHandler(
            logger,
            root_dir=temp_work,
            allowed_roots=[temp_work.resolve(), corpus_dir.resolve()],
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_roots_on_read=False,
            enforce_roots_on_write=True,
        )

        init_ctx = RunContext(paths=iso_paths, pfh=pfh, logger=logger, services=None)
        payloads = ConfigSource.read_payloads(init_ctx, cfg_files)
        validation = ConfigValidator.validate(init_ctx, payloads)
        bundle = ConfigProjector.project(validation)
        if bundle.ml_policy is not None:
            eff_bundle = replace(bundle, ml_policy=replace(bundle.ml_policy, mode=ml_mode))
        else:
            eff_bundle = bundle
        cfg_yaml = eff_bundle.global_config
        feed_policy = build_feed_cache_policy(cfg_yaml)
        feed_specs = {
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        }
        feed_cache = FeedCacheManager.from_ctx(init_ctx, specs=feed_specs, policy=feed_policy)
        nvd_cache = NVDFeedCache(init_ctx)
        detector = SchemaDetector(PARSER_SPECS)

        asset_matcher = AssetContextMatcher.from_file(assets_path, pfh=pfh)
        decisions_reg = DecisionsRegistry.from_file(decisions_path, pfh=pfh)

        def _make_ctx() -> RunContext:
            svc = Services(
                feed_cache=feed_cache,
                nvd_cache=nvd_cache,
                scoring_config=eff_bundle.scoring_policy.to_v1_policy(),
                topn_config=None,
                ledger=LedgerService(),
                runmanifest_mode="compact",
                global_config=cfg_yaml,
            )
            return RunContext(paths=iso_paths, pfh=pfh, logger=logger, services=svc)

        def _ingest_wave(
            db: VppDatabase,
            run_id: str,
            scan_entries: Sequence[Mapping[str, Any]],
            *,
            baseline_run_id: Optional[str] = None,
        ) -> Tuple[List[Dict[str, Any]], int, int]:
            ctx = _make_ctx()
            ensure_run(
                db,
                run_id,
                created_at_utc=eval_now_str,
                vpp_version=__version__,
                profile=profile,
                input_files=[str(s["file"]) for s in scan_entries],
                baseline_run_id=baseline_run_id,
                overwrite=True,
            )
            per_file_results: List[Dict[str, Any]] = []
            total_expected = 0
            total_actual = 0

            for entry in scan_entries:
                rel_file = str(entry["file"])
                exp_fmt = str(entry["format"])
                exp_cnt = int(entry["expected_raw_findings"])
                fpath = _assert_regular_no_symlink(
                    _resolve_corpus_child(corpus_dir, rel_file, label=f"{run_id}:{rel_file}"),
                    label=f"{run_id}:{rel_file}",
                )
                det = detector.select(ctx, fpath)
                detected_fmt = str(det.parser_name)
                parser = _instantiate_parser(det.parser_cls, ctx, fpath, allow_large=False)
                batches = list(parser.iter_batches(batch_size=10_000))
                actual_cnt = sum(len(b) for b in batches)
                db.ingest_normalized_batches(run_id, batches, asset_matcher=asset_matcher)

                total_expected += exp_cnt
                total_actual += actual_cnt
                per_file_results.append(
                    {
                        "file": rel_file,
                        "expected_format": exp_fmt,
                        "detected_format": detected_fmt,
                        "format_matched": detected_fmt == exp_fmt,
                        "expected_raw_findings": exp_cnt,
                        "actual_raw_findings": actual_cnt,
                        "completeness": round(
                            (min(actual_cnt, exp_cnt) / float(exp_cnt)) if exp_cnt > 0 else 1.0, 6
                        ),
                        "exact_count_match": actual_cnt == exp_cnt,
                    }
                )

            cves, purls = _collect_run_cves_and_purls(db, run_id)
            _load_local_nvd_into_cache(ctx, nvd_cache, nvd_path, target_cves=cves)
            kev_data = load_kev(ctx, str(kev_path), force_refresh=True, allow_regen=True, target_cves=cves)
            epss_data = load_epss(ctx, path_url=str(epss_path), force_refresh=True, allow_regen=True, target_cves=cves)
            exploit_data = load_exploit_data(ctx, source=str(exploitdb_path), force_refresh=True, allow_regen=True)

            ghsa_src = GHSAEnrichmentSource(ctx)
            ghsa_src.load_offline(
                db_path=str(ghsa_dir),
                target_cves=cves,
                target_purls=purls or None,
                force_reindex=True,
            )
            osv_src = OSVEnrichmentSource(ctx)
            osv_src.load_offline(
                db_path=str(osv_dir),
                target_cves=cves,
                target_purls=purls or None,
                force_reindex=True,
            )
            sources = {
                "nvd_cache": nvd_cache,
                "nvd_status": "Offline (Accuracy Corpus Snapshot)",
                "kev_data": kev_data,
                "epss_data": epss_data,
                "exploit_data": exploit_data,
                "ghsa_source": ghsa_src,
                "osv_source": osv_src,
                "ml_policy": eff_bundle.ml_policy,
                "sources": {
                    "nvd": "Offline (Accuracy Corpus Snapshot)",
                    "kev": True,
                    "epss": True,
                    "exploitdb": True,
                    "ghsa": True,
                    "osv": True,
                },
            }
            populate_enrichment_snapshots(db, run_id, ctx, sources, target_cves=cves, target_purls=purls)
            v2_ctx = _build_v2_ctx(
                ctx, db=db, run_id=run_id, asset_matcher=asset_matcher, decisions_registry=decisions_reg
            )
            run_v2_duckdb_pipeline(
                v2_ctx,
                bundle=eff_bundle,
                profile=profile,
                decisions_registry=decisions_reg,
                now_utc=eval_now_dt,
                ml_mode=ml_mode,
            )
            _flush_ledger_to_db(db, run_id, v2_ctx)
            return per_file_results, total_expected, total_actual

        db_path = temp_work / "accuracy_bench.vpp.db"
        with VppDatabase(db_path) as db:
            # --- Wave 1 ---
            w1_per_file, w1_exp_raw, w1_act_raw = _ingest_wave(
                db, "accuracy-wave1", manifest["wave1_scans"]
            )
            w1_findings = _load_run_findings_joined(db, "accuracy-wave1")
            w1_evidence = _load_run_evidence_by_finding(db, "accuracy-wave1")

            # --- Closed-loop Handoff (Wave 1 -> Wave 2) ---
            handoff_spec = manifest["closed_loop_handoff"]
            handoff_payload = build_remediation_handoff(
                db,
                run_id="accuracy-wave1",
                goal=str(handoff_spec["goal"]),
                created_at_utc=eval_now_str,
            )
            verify_handoff_integrity(handoff_payload)
            handoff_path = temp_work / "wave1_handoff.json"
            with open_for_write_non_pfh(
                handoff_path,
                label="Wave 1 Remediation Handoff",
                encoding="utf-8",
                file_mode=0o644,
                dir_mode=0o755,
            ) as hfh:
                json.dump(handoff_payload, hfh, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True)
                hfh.write("\n")

            # --- Wave 2 ---
            w2_per_file, w2_exp_raw, w2_act_raw = _ingest_wave(
                db, "accuracy-wave2", manifest["wave2_scans"], baseline_run_id="accuracy-wave1"
            )
            diff_report = DiffEngine(
                db, decisions_registry=decisions_reg, now_utc=eval_now_dt
            ).compare(
                "accuracy-wave1",
                "accuracy-wave2",
                persist=False,
                verify_handoffs=[handoff_path],
                pfh=pfh,
            )

    # --- Evaluate ALL Layer 2 Quantitative Accuracy Metrics ---
    extraction_eval = _evaluate_extraction_completeness(w1_per_file, w1_exp_raw, w1_act_raw, w2_per_file, w2_exp_raw, w2_act_raw)
    dedup_eval = _evaluate_deduplication(
        w1_findings,
        w1_evidence,
        manifest["deduplication"],
        expected_unique=int(manifest["expected_unique_findings_wave1"]),
    )
    cvss_eval = _evaluate_cvss_provenance(
        w1_findings,
        manifest["cvss_provenance_cases"],
        resolve_effective_cvss_fields=resolve_effective_cvss_fields,
    )
    guardrail_eval = _evaluate_negation_and_sast_guardrails(
        w1_findings, manifest["negation_and_sast_guardrails"]
    )
    sla_eval = _evaluate_bod_26_04_slas(w1_findings, manifest["bod_26_04_sla_cases"])
    deferral_eval = _evaluate_deferrals(w1_findings, manifest["deferral_cases"])
    handoff_eval = _evaluate_closed_loop_handoff(
        handoff_payload,
        diff_report.handoff_verifications,
        manifest["closed_loop_handoff"],
        w1_findings,
    )

    summary_metrics = {
        "extraction_completeness": extraction_eval["wave1_completeness"],
        "wave2_extraction_completeness": extraction_eval["wave2_completeness"],
        "formats_covered": len({item["expected_format"] for item in w1_per_file if item["format_matched"]}),
        "dedup_precision": dedup_eval["precision"],
        "dedup_recall": dedup_eval["recall"],
        "dedup_f1": dedup_eval["f1"],
        "false_merge_rate": dedup_eval["false_merge_rate"],
        "cvss_provenance_accuracy": cvss_eval["accuracy"],
        "negation_sast_guardrail_accuracy": guardrail_eval["accuracy"],
        "bod_26_04_sla_accuracy": sla_eval["accuracy"],
        "deferral_invalidation_accuracy": deferral_eval["accuracy"],
        "closed_loop_handoff_accuracy": handoff_eval["accuracy"],
    }

    failures = _check_layer2_gates(summary_metrics, extraction_eval, dedup_eval, cvss_eval, guardrail_eval, sla_eval, deferral_eval, handoff_eval)
    return {
        "status": "executed",
        "executed": True,
        "profile": profile,
        "ml_mode": ml_mode,
        "summary_metrics": summary_metrics,
        "extraction": extraction_eval,
        "deduplication": dedup_eval,
        "cvss_provenance": cvss_eval,
        "negation_and_sast_guardrails": guardrail_eval,
        "bod_26_04_slas": sla_eval,
        "deferrals": deferral_eval,
        "closed_loop_handoff": handoff_eval,
        "gates": {
            "passed": len(failures) == 0,
            "failures": failures,
        },
    }


def _load_run_findings_joined(db: Any, run_id: str) -> List[Dict[str, Any]]:
    rows = db.execute(
        """
        SELECT
            f.finding_id,
            f.asset_id,
            a.matched_rule_id,
            a.canonical_key,
            a.hostname,
            a.ip_address,
            a.inventory_status,
            a.internet_facing,
            f.scoring_track,
            f.primary_cve,
            f.title,
            f.source_format,
            f.source_count,
            f.is_deduplicated,
            f.detection_mode,
            f.signal_reliability,
            f.scanner_cvss_score,
            f.scanner_cvss_vector,
            e.cvss_score AS snap_cvss_score,
            e.cvss_provenance AS snap_cvss_provenance,
            e.cvss_version AS snap_cvss_version,
            e.cvss_vector AS snap_cvss_vector,
            e.in_kev AS snap_in_kev,
            e.verified_exploit AS snap_verified_exploit,
            e.heuristic_exploit_mention AS snap_heuristic_exploit,
            s.operational_score,
            s.score_trace_json,
            aci.ml_capabilities_json,
            td.priority_tier,
            td.sla_bucket,
            td.sla_days,
            td.decision_status,
            td.decision_id,
            td.rationale_summary
        FROM findings f
        LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN enrichment_snapshots e
            ON e.run_id = f.run_id AND UPPER(e.cve_id) = UPPER(f.primary_cve)
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN aci_signals aci ON aci.run_id = f.run_id AND aci.finding_id = f.finding_id
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        WHERE f.run_id = ?
        ORDER BY f.finding_id ASC
        """,
        [run_id],
    ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "finding_id": r[0],
                "asset_id": r[1],
                "matched_rule_id": r[2],
                "canonical_key": r[3],
                "hostname": r[4],
                "ip_address": r[5],
                "inventory_status": r[6],
                "internet_facing": bool(r[7]) if r[7] is not None else False,
                "scoring_track": r[8],
                "primary_cve": str(r[9]).upper() if r[9] else None,
                "title": r[10],
                "source_format": r[11],
                "source_count": int(r[12] or 1),
                "is_deduplicated": bool(r[13]),
                "detection_mode": r[14],
                "signal_reliability": float(r[15]) if r[15] is not None else None,
                "scanner_cvss_score": float(r[16]) if r[16] is not None else None,
                "scanner_cvss_vector": r[17],
                "snap_cvss_score": float(r[18]) if r[18] is not None else None,
                "snap_cvss_provenance": r[19],
                "snap_cvss_version": r[20],
                "snap_cvss_vector": r[21],
                "snap_in_kev": bool(r[22]) if r[22] is not None else False,
                "snap_verified_exploit": bool(r[23]) if r[23] is not None else False,
                "snap_heuristic_exploit": bool(r[24]) if r[24] is not None else False,
                "operational_score": float(r[25]) if r[25] is not None else 0.0,
                "score_trace": _parse_json_safe(r[26], {}),
                "ml_capabilities": _parse_json_safe(r[27], {}),
                "priority_tier": r[28],
                "sla_bucket": r[29],
                "sla_days": int(r[30]) if r[30] is not None else None,
                "decision_status": r[31],
                "decision_id": r[32],
                "rationale_summary": str(r[33] or ""),
            }
        )
    return out


def _load_run_evidence_by_finding(db: Any, run_id: str) -> Dict[str, List[Dict[str, Any]]]:
    rows = db.execute(
        """
        SELECT finding_id, source_format, scanner_sig
        FROM finding_evidence
        WHERE run_id = ?
        ORDER BY finding_id ASC, evidence_idx ASC
        """,
        [run_id],
    ).fetchall()
    by_fid: Dict[str, List[Dict[str, Any]]] = {}
    for fid, sfmt, ssig in rows:
        by_fid.setdefault(str(fid), []).append(
            {"source_format": sfmt, "scanner_sig": ssig}
        )
    return by_fid


def _evaluate_extraction_completeness(
    w1_per_file: Sequence[Dict[str, Any]],
    w1_exp: int,
    w1_act: int,
    w2_per_file: Sequence[Dict[str, Any]],
    w2_exp: int,
    w2_act: int,
) -> Dict[str, Any]:
    w1_exact = all(item["exact_count_match"] and item["format_matched"] for item in w1_per_file)
    w2_exact = all(item["exact_count_match"] and item["format_matched"] for item in w2_per_file)
    w1_comp = round((min(w1_act, w1_exp) / float(w1_exp)) if w1_exp > 0 else 1.0, 6)
    if not w1_exact:
        w1_comp = round(
            sum(item["completeness"] for item in w1_per_file if item["format_matched"]) / float(max(1, len(w1_per_file))),
            6,
        )
    w2_comp = round((min(w2_act, w2_exp) / float(w2_exp)) if w2_exp > 0 else 1.0, 6)
    if not w2_exact:
        w2_comp = round(
            sum(item["completeness"] for item in w2_per_file if item["format_matched"]) / float(max(1, len(w2_per_file))),
            6,
        )
    return {
        "wave1_expected_raw_findings": w1_exp,
        "wave1_actual_raw_findings": w1_act,
        "wave1_silent_drops": max(0, w1_exp - w1_act),
        "wave1_completeness": w1_comp,
        "wave1_per_format": list(w1_per_file),
        "wave2_expected_raw_findings": w2_exp,
        "wave2_actual_raw_findings": w2_act,
        "wave2_silent_drops": max(0, w2_exp - w2_act),
        "wave2_completeness": w2_comp,
        "wave2_per_format": list(w2_per_file),
    }


def _evaluate_deduplication(
    findings: Sequence[Dict[str, Any]],
    evidence_by_fid: Mapping[str, List[Dict[str, Any]]],
    dedup_spec: Mapping[str, Any],
    *,
    expected_unique: int,
) -> Dict[str, Any]:
    pos_groups = dedup_spec.get("positive_merge_groups") or []
    neg_traps = dedup_spec.get("negative_non_merge_traps") or []

    tp_pairs = 0
    fn_pairs = 0
    fp_pairs = 0
    tn_pairs = 0

    pos_results: List[Dict[str, Any]] = []
    for grp in pos_groups:
        rule_id = str(grp["asset_rule_id"])
        cve = str(grp["primary_cve"]).upper()
        exp_cnt = int(grp["expected_source_count"])
        exp_fmts = sorted(str(f) for f in grp["expected_formats"])
        matches = [
            f for f in findings
            if f.get("matched_rule_id") == rule_id and f.get("primary_cve") == cve
        ]
        total_expected_pairs = (exp_cnt * (exp_cnt - 1)) // 2
        if len(matches) == 1:
            row = matches[0]
            ev_list = evidence_by_fid.get(row["finding_id"], [])
            actual_fmts = sorted({str(ev["source_format"]) for ev in ev_list if ev.get("source_format")})
            actual_cnt = int(row["source_count"])
            merged_ok = (actual_cnt == exp_cnt and actual_fmts == exp_fmts)
            if merged_ok:
                tp_pairs += total_expected_pairs
            else:
                eff_merged = min(actual_cnt, exp_cnt)
                got_pairs = (eff_merged * (eff_merged - 1)) // 2
                tp_pairs += got_pairs
                fn_pairs += max(0, total_expected_pairs - got_pairs)
            pos_results.append(
                {
                    "id": grp["id"],
                    "passed": merged_ok,
                    "matched_finding_count": 1,
                    "expected_source_count": exp_cnt,
                    "actual_source_count": actual_cnt,
                    "expected_formats": exp_fmts,
                    "actual_formats": actual_fmts,
                }
            )
        else:
            fn_pairs += total_expected_pairs
            pos_results.append(
                {
                    "id": grp["id"],
                    "passed": False,
                    "matched_finding_count": len(matches),
                    "expected_source_count": exp_cnt,
                    "actual_source_count": sum(int(m["source_count"]) for m in matches),
                    "expected_formats": exp_fmts,
                    "actual_formats": [],
                }
            )

    neg_results: List[Dict[str, Any]] = []
    for trap in neg_traps:
        kind = str(trap["kind"])
        exp_distinct = int(trap["expected_distinct_findings"])
        total_neg_pairs = (exp_distinct * (exp_distinct - 1)) // 2
        if kind == "same_cve_distinct_shadow_hosts":
            cve = str(trap["primary_cve"]).upper()
            shared_ip = str(trap["shared_ip"])
            exp_hosts = sorted(str(h).lower() for h in trap["expected_hostnames"])
            matches = [
                f for f in findings
                if f.get("primary_cve") == cve and str(f.get("ip_address") or "") == shared_ip
            ]
            actual_fids = {m["finding_id"] for m in matches}
            actual_aids = {m["asset_id"] for m in matches}
            actual_hosts = sorted(str(m.get("hostname") or "").lower() for m in matches)
            passed = (
                len(actual_fids) == exp_distinct
                and len(actual_aids) == int(trap["expected_distinct_assets"])
                and actual_hosts == exp_hosts
            )
            merged_false = max(0, exp_distinct - len(actual_fids))
            neg_results.append(
                {
                    "id": trap["id"],
                    "kind": kind,
                    "passed": passed,
                    "expected_distinct_findings": exp_distinct,
                    "actual_distinct_findings": len(actual_fids),
                    "actual_distinct_assets": len(actual_aids),
                    "actual_hostnames": actual_hosts,
                }
            )
        elif kind == "same_asset_distinct_cves":
            rule_id = str(trap["asset_rule_id"])
            cves = {str(c).upper() for c in trap["cves"]}
            matches = [
                f for f in findings
                if f.get("matched_rule_id") == rule_id and f.get("primary_cve") in cves
            ]
            actual_fids = {m["finding_id"] for m in matches}
            passed = len(actual_fids) == exp_distinct
            merged_false = max(0, exp_distinct - len(actual_fids))
            neg_results.append(
                {
                    "id": trap["id"],
                    "kind": kind,
                    "passed": passed,
                    "expected_distinct_findings": exp_distinct,
                    "actual_distinct_findings": len(actual_fids),
                }
            )
        elif kind == "same_asset_distinct_exposures":
            rule_id = str(trap["asset_rule_id"])
            fmts = {str(x) for x in trap["source_formats"]}
            matches = [
                f for f in findings
                if f.get("matched_rule_id") == rule_id
                and f.get("scoring_track") == "exposure_weakness"
                and f.get("source_format") in fmts
            ]
            actual_fids = {m["finding_id"] for m in matches}
            passed = len(actual_fids) == exp_distinct
            merged_false = max(0, exp_distinct - len(actual_fids))
            neg_results.append(
                {
                    "id": trap["id"],
                    "kind": kind,
                    "passed": passed,
                    "expected_distinct_findings": exp_distinct,
                    "actual_distinct_findings": len(actual_fids),
                }
            )
        else:
            raise ValueError(f"Unsupported negative non-merge trap kind: {kind!r}.")

        if passed:
            tn_pairs += total_neg_pairs
        else:
            bad_pairs = max(1, (merged_false * (merged_false + 1)) // 2)
            bad_pairs = min(total_neg_pairs, bad_pairs)
            fp_pairs += bad_pairs
            tn_pairs += max(0, total_neg_pairs - bad_pairs)

    precision = (float(tp_pairs) / float(tp_pairs + fp_pairs)) if (tp_pairs + fp_pairs) > 0 else 1.0
    recall = (float(tp_pairs) / float(tp_pairs + fn_pairs)) if (tp_pairs + fn_pairs) > 0 else 1.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
    total_neg = fp_pairs + tn_pairs
    false_merge_rate = (float(fp_pairs) / float(total_neg)) if total_neg > 0 else 0.0

    return {
        "expected_unique_findings": expected_unique,
        "actual_unique_findings": len(findings),
        "unique_count_exact": len(findings) == expected_unique,
        "tp_pairs": tp_pairs,
        "fp_pairs": fp_pairs,
        "fn_pairs": fn_pairs,
        "tn_pairs": tn_pairs,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "false_merge_rate": round(false_merge_rate, 6),
        "positive_merge_groups": pos_results,
        "negative_non_merge_traps": neg_results,
    }


def _evaluate_cvss_provenance(
    findings: Sequence[Dict[str, Any]],
    cases: Sequence[Mapping[str, Any]],
    *,
    resolve_effective_cvss_fields: Any,
) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    passed_cnt = 0
    for case in cases:
        rule_id = str(case["asset_rule_id"])
        cve = str(case["primary_cve"]).upper()
        exp_prov = str(case["expected_provenance"])
        exp_score = float(case["expected_cvss"])
        row = next(
            (f for f in findings if f.get("matched_rule_id") == rule_id and f.get("primary_cve") == cve),
            None,
        )
        if row is None:
            results.append(
                {
                    "primary_cve": cve,
                    "asset_rule_id": rule_id,
                    "passed": False,
                    "error": "Finding not found in Wave 1 DuckDB results.",
                }
            )
            continue
        eff_score, eff_prov, _, _ = resolve_effective_cvss_fields(
            snap_cvss=row["snap_cvss_score"],
            snap_prov=row["snap_cvss_provenance"],
            snap_ver=row["snap_cvss_version"],
            snap_vec=row["snap_cvss_vector"],
            scanner_cvss=row["scanner_cvss_score"],
            scanner_vec=row["scanner_cvss_vector"],
            score_trace=row["score_trace"],
        )
        ok = (
            eff_prov == exp_prov
            and eff_score is not None
            and abs(float(eff_score) - exp_score) < 0.05
        )
        if ok:
            passed_cnt += 1
        results.append(
            {
                "primary_cve": cve,
                "asset_rule_id": rule_id,
                "expected_provenance": exp_prov,
                "actual_provenance": eff_prov,
                "expected_cvss": exp_score,
                "actual_cvss": round(float(eff_score), 4) if eff_score is not None else None,
                "passed": ok,
            }
        )
    accuracy = (float(passed_cnt) / float(len(cases))) if cases else 1.0
    return {
        "total_cases": len(cases),
        "passed_cases": passed_cnt,
        "accuracy": round(accuracy, 6),
        "cases": results,
    }


def _evaluate_negation_and_sast_guardrails(
    findings: Sequence[Dict[str, Any]],
    spec: Mapping[str, Any],
) -> Dict[str, Any]:
    neg_spec = spec["negated_advisory"]
    neg_row = next(
        (
            f for f in findings
            if f.get("matched_rule_id") == neg_spec["asset_rule_id"]
            and f.get("primary_cve") == str(neg_spec["primary_cve"]).upper()
        ),
        None,
    )
    if neg_row is None:
        neg_res: Dict[str, Any] = {"passed": False, "error": "Negated advisory finding not found."}
    else:
        ml_caps = neg_row.get("ml_capabilities") or {}
        neg_prob = float(ml_caps.get("negated_false_positive", 0.0))
        ml_trace = (neg_row.get("score_trace") or {}).get("ml_aci") or {}
        neg_guarded = bool(ml_trace.get("negated_guarded", False))
        applied_uplift = float(ml_trace.get("applied_uplift", 0.0))
        heur_exp = bool(neg_row.get("snap_heuristic_exploit", False))
        tier = str(neg_row.get("priority_tier") or "")
        forbidden = set(neg_spec.get("forbidden_priority_tiers") or [])
        neg_ok = (
            neg_prob >= float(neg_spec["min_negated_prob"])
            and neg_guarded == bool(neg_spec["expect_negated_guarded"])
            and abs(applied_uplift - float(neg_spec["expect_applied_uplift"])) < 1e-6
            and heur_exp == bool(neg_spec["expect_heuristic_exploit"])
            and tier not in forbidden
        )
        neg_res = {
            "primary_cve": neg_spec["primary_cve"],
            "negated_false_positive_prob": round(neg_prob, 6),
            "negated_guarded": neg_guarded,
            "applied_uplift": round(applied_uplift, 6),
            "heuristic_exploit": heur_exp,
            "priority_tier": tier,
            "passed": neg_ok,
        }

    sast_spec = spec["static_sast_p1_cap"]
    sast_row = next(
        (
            f for f in findings
            if f.get("matched_rule_id") == sast_spec["asset_rule_id"]
            and f.get("source_format") == sast_spec["source_format"]
            and f.get("detection_mode") == sast_spec["detection_mode"]
        ),
        None,
    )
    if sast_row is None:
        sast_res: Dict[str, Any] = {"passed": False, "error": "Static SAST finding not found."}
    else:
        sig_rel = float(sast_row.get("signal_reliability") or 0.0)
        tier = str(sast_row.get("priority_tier") or "")
        sla = str(sast_row.get("sla_bucket") or "")
        rationale = str(sast_row.get("rationale_summary") or "")
        forbidden = set(sast_spec.get("forbidden_priority_tiers") or [])
        cap_marker = str(sast_spec.get("expected_rationale_substring") or "SAST P1-cap guardrail applied")
        sast_ok = (
            abs(sig_rel - float(sast_spec["expected_signal_reliability"])) < 0.01
            and tier == str(sast_spec["expected_priority_tier"])
            and sla == str(sast_spec["expected_sla_bucket"])
            and tier not in forbidden
            and cap_marker in rationale
        )
        sast_res = {
            "finding_id": sast_row["finding_id"],
            "detection_mode": sast_row["detection_mode"],
            "signal_reliability": round(sig_rel, 4),
            "priority_tier": tier,
            "sla_bucket": sla,
            "sast_p1_cap_triggered": cap_marker in rationale,
            "rationale_summary": rationale,
            "passed": sast_ok,
        }

    passed_cnt = int(bool(neg_res.get("passed"))) + int(bool(sast_res.get("passed")))
    return {
        "total_checks": 2,
        "passed_checks": passed_cnt,
        "accuracy": round(float(passed_cnt) / 2.0, 6),
        "negated_advisory": neg_res,
        "static_sast_p1_cap": sast_res,
    }


def _evaluate_bod_26_04_slas(
    findings: Sequence[Dict[str, Any]],
    cases: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    passed_cnt = 0
    for case in cases:
        rule_id = str(case["asset_rule_id"])
        cve = str(case["primary_cve"]).upper()
        row = next(
            (f for f in findings if f.get("matched_rule_id") == rule_id and f.get("primary_cve") == cve),
            None,
        )
        if row is None:
            results.append({"primary_cve": cve, "asset_rule_id": rule_id, "passed": False, "error": "Not found"})
            continue
        ok = (
            str(row.get("priority_tier") or "") == str(case["expected_priority_tier"])
            and str(row.get("sla_bucket") or "") == str(case["expected_sla_bucket"])
            and row.get("sla_days") == case["expected_sla_days"]
            and bool(row.get("snap_in_kev")) == bool(case["expected_in_kev"])
        )
        if ok:
            passed_cnt += 1
        results.append(
            {
                "primary_cve": cve,
                "asset_rule_id": rule_id,
                "expected_priority_tier": case["expected_priority_tier"],
                "actual_priority_tier": row.get("priority_tier"),
                "expected_sla_bucket": case["expected_sla_bucket"],
                "actual_sla_bucket": row.get("sla_bucket"),
                "expected_sla_days": case["expected_sla_days"],
                "actual_sla_days": row.get("sla_days"),
                "passed": ok,
            }
        )
    accuracy = (float(passed_cnt) / float(len(cases))) if cases else 1.0
    return {
        "total_cases": len(cases),
        "passed_cases": passed_cnt,
        "accuracy": round(accuracy, 6),
        "cases": results,
    }


def _evaluate_deferrals(
    findings: Sequence[Dict[str, Any]],
    cases: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    passed_cnt = 0
    for case in cases:
        rule_id = str(case["asset_rule_id"])
        cve = str(case["primary_cve"]).upper()
        row = next(
            (f for f in findings if f.get("matched_rule_id") == rule_id and f.get("primary_cve") == cve),
            None,
        )
        if row is None:
            results.append({"decision_id": case["decision_id"], "passed": False, "error": "Not found"})
            continue
        ok = (
            str(row.get("decision_id") or "") == str(case["decision_id"])
            and str(row.get("decision_status") or "") == str(case["expected_decision_status"])
        )
        if ok:
            passed_cnt += 1
        results.append(
            {
                "decision_id": case["decision_id"],
                "primary_cve": cve,
                "expected_decision_status": case["expected_decision_status"],
                "actual_decision_status": row.get("decision_status"),
                "passed": ok,
            }
        )
    accuracy = (float(passed_cnt) / float(len(cases))) if cases else 1.0
    return {
        "total_cases": len(cases),
        "passed_cases": passed_cnt,
        "accuracy": round(accuracy, 6),
        "cases": results,
    }


def _evaluate_closed_loop_handoff(
    handoff_payload: Mapping[str, Any],
    verifications: Sequence[Any],
    spec: Mapping[str, Any],
    w1_findings: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    if not verifications:
        return {
            "passed": False,
            "accuracy": 0.0,
            "error": "No HandoffVerificationResult returned by DiffEngine.",
        }
    v = verifications[0]
    by_fid = {f["finding_id"]: f for f in w1_findings}
    closed_cves = sorted(
        {
            str(by_fid[fid]["primary_cve"])
            for fid in v.closed_finding_ids
            if fid in by_fid and by_fid[fid].get("primary_cve")
        }
    )
    exp_cves = sorted(str(c).upper() for c in spec["expected_closed_cves"])
    status_ok = str(v.status) == str(spec["expected_status"])
    count_ok = (
        int(v.expected_findings_count) == int(spec["expected_closed_findings_count"])
        and len(v.closed_finding_ids) == int(spec["expected_closed_findings_count"])
        and len(v.remaining_finding_ids) == int(spec["expected_remaining_count"])
        and len(v.new_p1_or_kev_finding_ids) == int(spec["expected_new_p1_or_kev_count"])
        and bool(v.integrity_verified)
        and closed_cves == exp_cves
    )
    passed = status_ok and count_ok
    accuracy = (
        round(float(len(v.closed_finding_ids)) / float(max(1, v.expected_findings_count)), 6)
        if passed
        else 0.0
    )
    return {
        "handoff_id": str(handoff_payload.get("handoff_id") or ""),
        "goal": str(spec["goal"]),
        "expected_status": str(spec["expected_status"]),
        "actual_status": str(v.status),
        "expected_findings_count": int(v.expected_findings_count),
        "closed_findings_count": len(v.closed_finding_ids),
        "remaining_findings_count": len(v.remaining_finding_ids),
        "new_p1_or_kev_count": len(v.new_p1_or_kev_finding_ids),
        "integrity_verified": bool(v.integrity_verified),
        "expected_closed_cves": exp_cves,
        "actual_closed_cves": closed_cves,
        "passed": passed,
        "accuracy": accuracy,
    }


def _check_layer2_gates(
    summary: Mapping[str, Any],
    extraction: Mapping[str, Any],
    dedup: Mapping[str, Any],
    cvss: Mapping[str, Any],
    guardrails: Mapping[str, Any],
    slas: Mapping[str, Any],
    deferrals: Mapping[str, Any],
    handoff: Mapping[str, Any],
) -> List[str]:
    failures: List[str] = []
    if float(summary["extraction_completeness"]) < GATE_THRESHOLDS["min_extraction_completeness"]:
        failures.append(
            f"Extraction completeness {summary['extraction_completeness']:.6f} < "
            f"{GATE_THRESHOLDS['min_extraction_completeness']:.2f} "
            f"(silent_drops={extraction['wave1_silent_drops']})."
        )
    if float(summary["wave2_extraction_completeness"]) < GATE_THRESHOLDS["min_extraction_completeness"]:
        failures.append(
            f"Wave 2 extraction completeness {summary['wave2_extraction_completeness']:.6f} < 1.00."
        )
    if float(summary["false_merge_rate"]) > GATE_THRESHOLDS["max_false_merge_rate"]:
        failures.append(
            f"False-merge rate {summary['false_merge_rate']:.6f} > {GATE_THRESHOLDS['max_false_merge_rate']:.2f}."
        )
    if float(summary["dedup_f1"]) < GATE_THRESHOLDS["min_dedup_f1"]:
        failures.append(
            f"Deduplication F1 {summary['dedup_f1']:.6f} < {GATE_THRESHOLDS['min_dedup_f1']:.2f}."
        )
    if not bool(dedup.get("unique_count_exact")):
        failures.append(
            f"Unique findings count mismatch: actual={dedup['actual_unique_findings']} "
            f"!= expected={dedup['expected_unique_findings']}."
        )
    if float(summary["cvss_provenance_accuracy"]) < GATE_THRESHOLDS["min_cvss_provenance_accuracy"]:
        failures.append(
            f"CVSS provenance accuracy {summary['cvss_provenance_accuracy']:.6f} < 1.00 "
            f"({cvss['passed_cases']}/{cvss['total_cases']})."
        )
    if float(summary["negation_sast_guardrail_accuracy"]) < GATE_THRESHOLDS["min_negation_sast_guardrail_accuracy"]:
        failures.append(
            f"Negation/SAST guardrail accuracy {summary['negation_sast_guardrail_accuracy']:.6f} < 1.00 "
            f"({guardrails['passed_checks']}/{guardrails['total_checks']})."
        )
    if float(summary["bod_26_04_sla_accuracy"]) < GATE_THRESHOLDS["min_bod_26_04_sla_accuracy"]:
        failures.append(
            f"BOD 26-04 SLA accuracy {summary['bod_26_04_sla_accuracy']:.6f} < 1.00 "
            f"({slas['passed_cases']}/{slas['total_cases']})."
        )
    if float(summary["deferral_invalidation_accuracy"]) < GATE_THRESHOLDS["min_deferral_invalidation_accuracy"]:
        failures.append(
            f"Deferral invalidation accuracy {summary['deferral_invalidation_accuracy']:.6f} < 1.00 "
            f"({deferrals['passed_cases']}/{deferrals['total_cases']})."
        )
    if float(summary["closed_loop_handoff_accuracy"]) < GATE_THRESHOLDS["min_closed_loop_handoff_accuracy"]:
        failures.append(
            f"Closed-loop RemediationHandoff@1.0 accuracy {summary['closed_loop_handoff_accuracy']:.6f} < 1.00 "
            f"(status={handoff.get('actual_status')})."
        )
    return failures


def run_accuracy_suite(
    *,
    ml_corpus_dir: Union[Path, str] = DEFAULT_ML_CORPUS_DIR,
    accuracy_corpus_dir: Union[Path, str] = DEFAULT_ACCURACY_CORPUS_DIR,
    cutoff_year: int = DEFAULT_CUTOFF_YEAR,
    threshold: float = DEFAULT_DECISION_THRESHOLD,
    layer1_only: bool = False,
) -> Dict[str, Any]:
    """
    Execute Layer 1 (temporal backtest), Layer 2 (multi-scanner ground-truth DuckDB pipeline),
    and auto-detected optional extensions (OCSF / VEX), returning a deterministic finite JSON scorecard.
    """
    acc_dir = Path(accuracy_corpus_dir)
    manifest, manifest_sha = load_ground_truth_manifest(acc_dir)

    layer1_report = run_temporal_backtest(
        corpus_dir=ml_corpus_dir,
        cutoff_year=cutoff_year,
        threshold=threshold,
    )

    if layer1_only:
        missing_deps = _missing_layer2_dependencies()
        layer2_report: Dict[str, Any] = {
            "status": "pending_duckdb_execution",
            "executed": False,
            "missing_dependencies": missing_deps,
            "profile": str(manifest.get("profile") or "bod-26-04"),
            "ml_mode": str(manifest.get("ml_mode") or "active"),
            "declared_wave1_formats": [str(item["format"]) for item in manifest["wave1_scans"]],
            "declared_wave1_raw_findings": sum(int(item["expected_raw_findings"]) for item in manifest["wave1_scans"]),
            "declared_unique_findings_wave1": int(manifest["expected_unique_findings_wave1"]),
            "gates": {
                "passed": False,
                "failures": [
                    "Layer 2 skipped (--layer1-only); full DuckDB execution required for strict pass."
                ],
            },
        }
    else:
        layer2_report = _run_layer2_duckdb_pipeline(acc_dir, manifest)

    extensions = {
        "ocsf": _evaluate_optional_extension(acc_dir, manifest, "ocsf"),
        "vex": _evaluate_optional_extension(acc_dir, manifest, "vex"),
    }

    all_failures: List[str] = []
    if not bool(layer1_report["gates"]["passed"]):
        all_failures.extend(f"[Layer 1] {msg}" for msg in layer1_report["gates"]["failures"])
    if not bool(layer2_report["gates"]["passed"]):
        all_failures.extend(f"[Layer 2] {msg}" for msg in layer2_report["gates"]["failures"])
    for ext_name, ext_res in extensions.items():
        if not bool(ext_res["passed"]):
            all_failures.extend(f"[Extension:{ext_name}] {msg}" for msg in ext_res["failures"])

    scorecard: Dict[str, Any] = {
        "schema_version": 1,
        "suite": "vpp_accuracy_benchmark_v22",
        "gate_thresholds": dict(GATE_THRESHOLDS),
        "ground_truth_manifest_sha256": manifest_sha,
        "layer1_temporal_backtest": layer1_report,
        "layer2_multi_scanner_corpus": layer2_report,
        "extensions": extensions,
        "overall_gates": {
            "passed": len(all_failures) == 0,
            "layer1_passed": bool(layer1_report["gates"]["passed"]),
            "layer2_passed": bool(layer2_report["gates"]["passed"]),
            "extensions_passed": all(bool(v["passed"]) for v in extensions.values()),
            "failures": all_failures,
        },
    }

    # Fail-closed finite JSON check (zero NaN/Inf)
    json.dumps(scorecard, sort_keys=True, allow_nan=False, ensure_ascii=True)
    return scorecard


def write_scorecard(path: Union[Path, str], scorecard: Mapping[str, Any]) -> Path:
    target = Path(path)
    _check_no_symlinks_or_loops(target.parent, label="Accuracy Scorecard Directory")
    _check_no_symlinks_or_loops(target, label="Accuracy Scorecard JSON")
    with open_for_write_non_pfh(
        target,
        label="Accuracy Scorecard JSON",
        encoding="utf-8",
        file_mode=0o644,
        dir_mode=0o755,
    ) as fh:
        json.dump(scorecard, fh, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True)
        fh.write("\n")
    return target


def _parse_cli_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run VulnParse-Pin Accuracy Benchmark Suite (Layer 1 temporal backtest, "
            "Layer 2 multi-scanner ground-truth DuckDB pipeline, and optional OCSF/VEX extensions)."
        )
    )
    parser.add_argument(
        "--ml-corpus-dir",
        default=str(DEFAULT_ML_CORPUS_DIR),
        help=f"Directory containing Layer 1 Pre-KEV/ACI JSONL splits (default: {DEFAULT_ML_CORPUS_DIR}).",
    )
    parser.add_argument(
        "--accuracy-corpus-dir",
        default=str(DEFAULT_ACCURACY_CORPUS_DIR),
        help=f"Directory containing Layer 2 ground_truth_manifest.json and scanner fixtures (default: {DEFAULT_ACCURACY_CORPUS_DIR}).",
    )
    parser.add_argument(
        "--cutoff-year",
        type=int,
        default=DEFAULT_CUTOFF_YEAR,
        help=f"Chronological temporal split cutoff year for Layer 1 (default: {DEFAULT_CUTOFF_YEAR}).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_DECISION_THRESHOLD,
        help=f"Decision threshold for Layer 1 probability models (default: {DEFAULT_DECISION_THRESHOLD}).",
    )
    parser.add_argument(
        "--layer1-only",
        action="store_true",
        help="Run pure-Python Layer 1 backtest + Layer 2 manifest/symlink integrity check without DuckDB.",
    )
    parser.add_argument(
        "--write-scorecard",
        action="store_true",
        help=f"Write deterministic canonical JSON scorecard to --scorecard-path (default: {DEFAULT_SCORECARD_PATH}).",
    )
    parser.add_argument(
        "--scorecard-path",
        default=str(DEFAULT_SCORECARD_PATH),
        help=f"Output path for accuracy_scorecard.json (default: {DEFAULT_SCORECARD_PATH}).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if ANY Layer 1, Layer 2, or enabled extension gate fails.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_cli_args(argv)
    try:
        if args.strict and args.layer1_only:
            raise ValueError("--strict cannot be combined with --layer1-only; full Layer 1 + Layer 2 execution is required.")
        scorecard = run_accuracy_suite(
            ml_corpus_dir=Path(args.ml_corpus_dir),
            accuracy_corpus_dir=Path(args.accuracy_corpus_dir),
            cutoff_year=args.cutoff_year,
            threshold=args.threshold,
            layer1_only=args.layer1_only,
        )
        if args.write_scorecard:
            write_scorecard(Path(args.scorecard_path), scorecard)
    except Exception as exc:
        print(f"ERROR: Accuracy suite failed closed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(scorecard, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True))
    if args.strict and not bool(scorecard["overall_gates"]["passed"]):
        for failure in scorecard["overall_gates"]["failures"]:
            print(f"GATE FAILURE: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
