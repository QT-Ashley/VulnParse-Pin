# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Layer 1 strict no-lookahead chronological temporal backtest for VulnParse-Pin."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import types
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src"
for _p in (str(_REPO_ROOT), str(_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _install_deferred_duckdb_guard_if_missing() -> None:
    """
    Allow stdlib pure-Python backtesting when optional dependency `duckdb` is absent;
    any actual DuckDB attribute access still fails closed with ImportError.
    """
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

from vulnparse_pin.ml import ACI_ML_LABELS, OFFENSIVE_ACI_LABELS, PRE_KEV_LABELS, train_ml_model
from vulnparse_pin.ml.calibration import (
    _require_finite_float,
    compute_brier_score,
    compute_ece,
    compute_pr_auc,
    compute_roc_auc,
    fit_platt_scaler,
    sigmoid,
)
from vulnparse_pin.ml.corpus import _check_no_symlinks_or_loops
from vulnparse_pin.ml.distilled import (
    DistilledLinearModel,
    _coerce_binary_label,
    extract_sparse_features,
)
from vulnparse_pin.ml.registry import LoadedModelArtifact
from vulnparse_pin.storage.db import open_for_write_non_pfh

DEFAULT_CORPUS_DIR = _REPO_ROOT / "benchmarks" / "ml" / "corpus"
# Default cutoff year 2025 ensures solid positive & negative counts in BOTH splits
# on the shipped empirical corpus: T_train (<2025: 44 pos / 148 neg = 192 CVEs)
# and T_eval (>=2025: 246 pos / 288 neg = 534 CVEs).
DEFAULT_CUTOFF_YEAR = 2025
DEFAULT_DECISION_THRESHOLD = 0.50
DEFAULT_K_VALUES: Tuple[int, ...] = (10, 25, 50, 100)

_CVE_YEAR_RE = re.compile(r"^CVE-(\d{4})-\d{4,}$", re.IGNORECASE)
_FORBIDDEN_LEAKAGE_KEYS = frozenset({"in_kev", "num:in_kev", "tag:in_kev", "kev", "is_kev"})
_MAX_JSONL_BYTES = 64 * 1024 * 1024


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{val}' rejected in temporal backtest input.")


def extract_cve_year(cve_id: Any) -> int:
    """Strictly parse publication year from a canonical CVE identifier."""
    if not isinstance(cve_id, str) or not cve_id.strip():
        raise ValueError(f"Missing or invalid cve_id for chronological split: {cve_id!r}.")
    cleaned = cve_id.strip().upper()
    match = _CVE_YEAR_RE.match(cleaned)
    if match is None:
        raise ValueError(f"Malformed CVE identifier '{cve_id}' (expected CVE-YYYY-NNNN+).")
    year = int(match.group(1))
    if year < 1999 or year > 2100:
        raise ValueError(f"Out-of-range CVE year {year} in '{cve_id}'.")
    return year


def _safe_optional_finite_float(val: Any, *, name: str) -> Optional[float]:
    if val is None or val == "":
        return None
    return _require_finite_float(val, name=name)


def _read_regular_file_bytes(path: Path, *, label: str, max_bytes: int = _MAX_JSONL_BYTES) -> bytes:
    """Symlink-safely read a regular file up to max_bytes, rejecting symlinks and special files."""
    if "\x00" in str(path):
        raise ValueError(f"Path for {label} contains forbidden NUL byte.")
    _check_no_symlinks_or_loops(path, label=label)
    if not os.path.lexists(str(path)):
        raise FileNotFoundError(f"Missing {label}: {path}")
    lst = os.lstat(str(path))
    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular {label}: {path}")
    if lst.st_size > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} byte limit: {path}")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} byte limit: {path}")
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} byte limit: {path}")
    return data


def _parse_jsonl_bytes(raw: bytes, *, filename: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line_no, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        obj = json.loads(stripped, parse_constant=_reject_nan_constant)
        if not isinstance(obj, dict):
            raise ValueError(f"Line {line_no} of '{filename}' must be a JSON object.")
        records.append(obj)
    return records


def _coerce_bool_strict(val: Any, *, name: str) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    if isinstance(val, (int, float)):
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError(f"Non-finite flag value for '{name}': {val!r}.")
        return bool(fval)
    raise ValueError(f"Invalid boolean flag value for '{name}': {val!r}.")


def strip_lookahead_features(record: Mapping[str, Any]) -> Dict[str, Any]:
    """
    Return a deep-sanitized copy of a corpus record with ALL post-cutoff KEV leakage
    (`in_kev`, `num:in_kev`, `tag:in_kev`) stripped and all numeric values validated finite.
    """
    if not isinstance(record, Mapping):
        raise ValueError(f"Corpus record must be a mapping, got {type(record).__name__}.")

    cve_raw = record.get("cve_id")
    cve_norm = str(cve_raw).strip().upper() if isinstance(cve_raw, str) and cve_raw.strip() else ""

    raw_num = record.get("numeric_features")
    clean_num: Dict[str, float] = {}
    if raw_num is not None:
        if not isinstance(raw_num, Mapping):
            raise ValueError(f"numeric_features must be a mapping, got {type(raw_num).__name__}.")
        for k, v in raw_num.items():
            key_str = str(k).strip()
            if not key_str or key_str.lower() in _FORBIDDEN_LEAKAGE_KEYS:
                continue
            if v is None:
                continue
            clean_num[key_str] = _require_finite_float(v, name=f"numeric_features[{key_str!r}]")

    raw_struct = record.get("structured_tokens") or ()
    clean_struct: List[str] = []
    for tok in raw_struct:
        t_clean = str(tok or "").strip().lower()
        if not t_clean or t_clean in _FORBIDDEN_LEAKAGE_KEYS:
            continue
        if t_clean not in clean_struct:
            clean_struct.append(t_clean)

    cvss_score = _safe_optional_finite_float(record.get("cvss_score"), name="cvss_score")
    if cvss_score is not None and (cvss_score < 0.0 or cvss_score > 10.0):
        raise ValueError(f"cvss_score must be within [0.0, 10.0], got {cvss_score!r}.")

    epss_score = _safe_optional_finite_float(record.get("epss_score"), name="epss_score")
    if epss_score is not None and (epss_score < 0.0 or epss_score > 1.0):
        raise ValueError(f"epss_score must be within [0.0, 1.0], got {epss_score!r}.")

    epss_pct = _safe_optional_finite_float(record.get("epss_percentile"), name="epss_percentile")
    if epss_pct is not None and (epss_pct < 0.0 or epss_pct > 1.0):
        raise ValueError(f"epss_percentile must be within [0.0, 1.0], got {epss_pct!r}.")

    raw_labels = record.get("labels")
    clean_labels: Dict[str, bool] = {}
    if raw_labels is not None:
        if not isinstance(raw_labels, Mapping):
            raise ValueError(f"labels must be a mapping, got {type(raw_labels).__name__}.")
        for lbl_k, lbl_v in raw_labels.items():
            clean_labels[str(lbl_k)] = bool(_coerce_binary_label(lbl_v, label_name=str(lbl_k)))
    elif "label" in record:
        clean_labels["pre_kev"] = bool(_coerce_binary_label(record.get("label"), label_name="pre_kev"))

    sanitized: Dict[str, Any] = {
        "cve_id": cve_norm,
        "cvss_score": cvss_score,
        "epss_score": epss_score,
        "epss_percentile": epss_pct,
        "epss_date": str(record.get("epss_date") or "").strip(),
        "in_kev": False,
        "verified_exploit": _coerce_bool_strict(record.get("verified_exploit", False), name="verified_exploit"),
        "heuristic_exploit": _coerce_bool_strict(record.get("heuristic_exploit", False), name="heuristic_exploit"),
        "has_advisory": _coerce_bool_strict(record.get("has_advisory", False), name="has_advisory"),
        "cwes": [str(c).strip().upper() for c in (record.get("cwes") or ()) if str(c or "").strip()],
        "tags": [str(t).strip().lower() for t in (record.get("tags") or ()) if str(t or "").strip()],
        "title": str(record.get("title") or ""),
        "description": str(record.get("description") or ""),
        "text": str(record.get("text") or ""),
        "source": str(record.get("source") or ""),
        "numeric_features": clean_num,
        "structured_tokens": clean_struct,
        "labels": clean_labels,
    }
    if "history" in record and isinstance(record.get("history"), list):
        sanitized["history"] = list(record["history"])
    if "in_kev" in sanitized["numeric_features"]:
        raise AssertionError("in_kev must never remain in sanitized numeric_features.")
    return sanitized


def validate_no_lookahead_split(
    train_records: Sequence[Mapping[str, Any]],
    eval_records: Sequence[Mapping[str, Any]],
    *,
    cutoff_year: int,
) -> Dict[str, Any]:
    """
    Fail-closed enforcement of strict chronological temporal split invariants:
      - Zero CVE ID overlap between train and eval splits
      - Strict `max(train_year) < cutoff_year <= min(eval_year)`
      - Zero `in_kev` feature leakage in `numeric_features` / `structured_tokens`
    """
    if isinstance(cutoff_year, bool) or not isinstance(cutoff_year, int):
        raise ValueError(f"cutoff_year must be an integer, got {cutoff_year!r}.")

    train_cves: Set[str] = set()
    train_years: List[int] = []
    for rec in train_records:
        cid = str(rec.get("cve_id") or "").strip().upper()
        yr = extract_cve_year(cid)
        if yr >= cutoff_year:
            raise ValueError(
                f"Temporal lookahead violation: train record '{cid}' (year={yr}) >= cutoff_year={cutoff_year}."
            )
        num_f = rec.get("numeric_features") or {}
        if isinstance(num_f, Mapping) and any(str(k).lower() in _FORBIDDEN_LEAKAGE_KEYS for k in num_f):
            raise ValueError(f"KEV leakage violation: train record '{cid}' contains forbidden in_kev feature.")
        train_cves.add(cid)
        train_years.append(yr)

    eval_cves: Set[str] = set()
    eval_years: List[int] = []
    for rec in eval_records:
        cid = str(rec.get("cve_id") or "").strip().upper()
        yr = extract_cve_year(cid)
        if yr < cutoff_year:
            raise ValueError(
                f"Temporal boundary violation: eval record '{cid}' (year={yr}) < cutoff_year={cutoff_year}."
            )
        num_f = rec.get("numeric_features") or {}
        if isinstance(num_f, Mapping) and any(str(k).lower() in _FORBIDDEN_LEAKAGE_KEYS for k in num_f):
            raise ValueError(f"KEV leakage violation: eval record '{cid}' contains forbidden in_kev feature.")
        eval_cves.add(cid)
        eval_years.append(yr)

    overlap = sorted(train_cves & eval_cves)
    if overlap:
        sample = ", ".join(overlap[:5])
        raise ValueError(
            f"Temporal lookahead leakage detected: {len(overlap)} overlapping CVE ID(s) "
            f"between train and eval splits ({sample})."
        )

    if train_years and eval_years and not (max(train_years) < cutoff_year <= min(eval_years)):
        raise ValueError(
            f"Temporal invariant violated: max(train_year)={max(train_years)}, "
            f"cutoff_year={cutoff_year}, min(eval_year)={min(eval_years)}."
        )

    return {
        "cutoff_year": cutoff_year,
        "train_records": len(train_records),
        "eval_records": len(eval_records),
        "train_unique_cves": len(train_cves),
        "eval_unique_cves": len(eval_cves),
        "cve_overlap_count": 0,
        "train_year_min": min(train_years) if train_years else None,
        "train_year_max": max(train_years) if train_years else None,
        "eval_year_min": min(eval_years) if eval_years else None,
        "eval_year_max": max(eval_years) if eval_years else None,
        "strict_chronological_order": True,
        "in_kev_excluded_from_features": True,
    }


def _deduplicate_by_cve(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deterministically deduplicate same-CVE records while rejecting label conflicts."""
    by_cve: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        cid = str(rec.get("cve_id") or "").strip().upper()
        extract_cve_year(cid)
        lbl = bool((rec.get("labels") or {}).get("pre_kev", False))
        prev = by_cve.get(cid)
        if prev is None:
            by_cve[cid] = rec
            continue
        prev_lbl = bool((prev.get("labels") or {}).get("pre_kev", False))
        if prev_lbl != lbl:
            raise ValueError(
                f"Conflicting ground-truth pre_kev labels for duplicate CVE '{cid}': {prev_lbl} vs {lbl}."
            )
        # Prefer empirical_pre_kev trajectory with richest velocity delta deterministically
        prev_key = (
            1 if prev.get("source") == "empirical_pre_kev" else 0,
            str(prev.get("epss_date") or ""),
            float((prev.get("numeric_features") or {}).get("epss_delta_7d", 0.0)),
        )
        cur_key = (
            1 if rec.get("source") == "empirical_pre_kev" else 0,
            str(rec.get("epss_date") or ""),
            float((rec.get("numeric_features") or {}).get("epss_delta_7d", 0.0)),
        )
        if cur_key > prev_key:
            by_cve[cid] = rec
    return [by_cve[cid] for cid in sorted(by_cve)]


def load_corpus_records(
    corpus_dir: Union[Path, str] = DEFAULT_CORPUS_DIR,
    *,
    verify_manifest: bool = True,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Optional[str]]:
    """
    Symlink-safely load Pre-KEV and optional ACI records from `corpus_dir`.
    Rejects cross-file CVE overlap between `pre_kev_train.jsonl` and `pre_kev_eval.jsonl`.
    """
    cdir = Path(corpus_dir)
    _check_no_symlinks_or_loops(cdir, label="Temporal Backtest Corpus Directory")
    if not cdir.is_dir():
        raise FileNotFoundError(f"Corpus directory not found: {cdir}")

    manifest_path = cdir / "dataset_manifest.json"
    manifest_sha: Optional[str] = None
    manifest_files: Mapping[str, Any] = {}
    if os.path.lexists(str(manifest_path)):
        m_bytes = _read_regular_file_bytes(manifest_path, label="Dataset Manifest")
        manifest_sha = hashlib.sha256(m_bytes).hexdigest()
        m_obj = json.loads(m_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
        if not isinstance(m_obj, Mapping) or not isinstance(m_obj.get("files"), Mapping):
            raise ValueError(f"Malformed dataset_manifest.json in '{cdir}'.")
        manifest_files = m_obj["files"]

    def _load_split(fname: str, *, required: bool) -> List[Dict[str, Any]]:
        fp = cdir / fname
        if not os.path.lexists(str(fp)):
            if required:
                raise FileNotFoundError(f"Missing required corpus split '{fname}' in '{cdir}'.")
            return []
        raw = _read_regular_file_bytes(fp, label=f"Corpus Split ({fname})")
        if verify_manifest and manifest_files:
            entry = manifest_files.get(fname)
            if isinstance(entry, Mapping) and entry.get("sha256"):
                expected = str(entry["sha256"]).strip().lower()
                actual = hashlib.sha256(raw).hexdigest()
                if not hmac.compare_digest(expected, actual):
                    raise ValueError(
                        f"SHA-256 mismatch for corpus split '{fname}': expected={expected}, actual={actual}."
                    )
        return _parse_jsonl_bytes(raw, filename=fname)

    raw_train = _load_split("pre_kev_train.jsonl", required=True)
    raw_eval = _load_split("pre_kev_eval.jsonl", required=True)

    train_file_cves = {str(r.get("cve_id") or "").strip().upper() for r in raw_train if r.get("cve_id")}
    eval_file_cves = {str(r.get("cve_id") or "").strip().upper() for r in raw_eval if r.get("cve_id")}
    file_overlap = sorted(train_file_cves & eval_file_cves)
    if file_overlap:
        sample = ", ".join(file_overlap[:5])
        raise ValueError(
            f"Corpus CVE overlap between pre_kev_train.jsonl and pre_kev_eval.jsonl ({len(file_overlap)}: {sample})."
        )

    sanitized_pk = [strip_lookahead_features(r) for r in (*raw_train, *raw_eval)]
    dedup_pk = _deduplicate_by_cve(sanitized_pk)

    aci_raw = [
        *_load_split("aci_train.jsonl", required=False),
        *_load_split("aci_eval.jsonl", required=False),
    ]
    sanitized_aci = [strip_lookahead_features(r) for r in aci_raw]
    return dedup_pk, sanitized_aci, manifest_sha


def _verify_trained_model_no_kev_leakage(payload: Mapping[str, Any], *, label: str) -> None:
    models_map = payload.get("models")
    if not isinstance(models_map, Mapping):
        raise ValueError(f"Trained model '{label}' missing 'models' map.")
    for lbl_name, spec in models_map.items():
        if not isinstance(spec, Mapping):
            continue
        weights = spec.get("weights") or {}
        if not isinstance(weights, Mapping):
            continue
        for feat_key in weights:
            low = str(feat_key).strip().lower()
            if low in _FORBIDDEN_LEAKAGE_KEYS or low.endswith(":in_kev"):
                raise ValueError(
                    f"Trained model '{label}' label '{lbl_name}' leaked forbidden KEV feature: {feat_key!r}."
                )


def _train_temporal_aci_engine(
    aci_records: Sequence[Mapping[str, Any]],
    *,
    cutoff_year: int,
) -> Optional[DistilledLinearModel]:
    """Train a fresh pure-Python ACI text capability model strictly before `cutoff_year`."""
    eligible: List[Dict[str, Any]] = []
    for raw in aci_records:
        rec = strip_lookahead_features(raw)
        cid = rec.get("cve_id") or ""
        if cid:
            if extract_cve_year(cid) >= cutoff_year:
                continue
        eligible.append(rec)

    if len(eligible) < 20:
        return None

    trained = train_ml_model(
        eligible,
        task="aci_capabilities",
        model_id=f"aci_temporal_lt_{cutoff_year}",
        labels=ACI_ML_LABELS,
        version="3.0.0-backtest",
        l2_reg=0.004,
        max_iter=250,
        max_features_per_label=350,
        backend="pure_python",
    )
    _verify_trained_model_no_kev_leakage(trained["payload"], label="aci_temporal")
    artifact = LoadedModelArtifact(
        model_id=f"aci_temporal_lt_{cutoff_year}",
        version="3.0.0-backtest",
        task="aci_capabilities",
        path=Path(f"aci_temporal_lt_{cutoff_year}.json"),
        sha256=hashlib.sha256(
            json.dumps(trained["payload"], sort_keys=True, allow_nan=False).encode("utf-8")
        ).hexdigest(),
        size_bytes=0,
        signature_mode="in_memory",
        provider="core",
        payload=trained["payload"],
    )
    return DistilledLinearModel(artifact)


def _score_aci_signal(
    rec: Mapping[str, Any],
    aci_engine: Optional[DistilledLinearModel],
) -> float:
    """Compute bounded [0.0, 1.0] zero-lookahead ACI text risk signal with negation guard."""
    if aci_engine is None:
        return 0.0
    text_parts = [str(rec.get(k) or "").strip() for k in ("title", "description", "text")]
    text = "\n".join(p for p in text_parts if p)
    cwes = [str(c).strip().lower() for c in (rec.get("cwes") or ()) if str(c or "").strip()]
    tags = [str(t).strip().lower() for t in (rec.get("tags") or ()) if str(t or "").strip()]
    if not text and not cwes and not tags:
        return 0.0
    num_aci: Dict[str, float] = {}
    if bool(rec.get("verified_exploit")) or bool(rec.get("heuristic_exploit")):
        num_aci["has_exploit"] = 1.0
    feats = extract_sparse_features(
        text,
        numeric_features=num_aci,
        structured_tokens=tuple(dict.fromkeys([*tags, *cwes])),
    )
    probs, _ = aci_engine.predict_features(feats, include_attributions=False)
    neg_prob = _require_finite_float(probs.get("negated_false_positive", 0.0), name="aci.negated")
    if neg_prob >= 0.50:
        return 0.0
    max_off = max(
        (_require_finite_float(probs.get(lbl, 0.0), name=f"aci.{lbl}") for lbl in OFFENSIVE_ACI_LABELS),
        default=0.0,
    )
    return round(min(max(max_off, 0.0), 1.0), 6)


def _raw_composite_signal(
    rec: Mapping[str, Any],
    *,
    pre_kev_prob: float,
    aci_signal: float,
) -> float:
    """
    Zero-lookahead composite priority signal combining out-of-time Pre-KEV probability,
    EPSS velocity surge, verified exploit intel, CVSS base score, and ACI text capability.
    """
    pk = _require_finite_float(pre_kev_prob, name="pre_kev_prob")
    aci = _require_finite_float(aci_signal, name="aci_signal")
    cvss = rec.get("cvss_score")
    cvss_norm = min(max(_require_finite_float(cvss, name="cvss_score") / 10.0, 0.0), 1.0) if cvss is not None else 0.0

    num = rec.get("numeric_features") or {}
    epss = _safe_optional_finite_float(rec.get("epss_score"), name="epss_score")
    epss_val = epss if epss is not None else float(num.get("epss_score", 0.0))
    d7 = float(num.get("epss_delta_7d", 0.0))
    d30 = float(num.get("epss_delta_30d", 0.0))
    slope = float(num.get("epss_slope", 0.0))
    vel_surge = min(1.0, max(0.0, max(d7 * 2.5, d30 * 1.5, slope * 4.0)))
    epss_vel_sig = min(1.0, max(0.0, 0.50 * epss_val + 0.50 * vel_surge))

    if bool(rec.get("verified_exploit")):
        exploit_sig = 1.0
    elif bool(rec.get("heuristic_exploit")):
        exploit_sig = 0.35
    else:
        exploit_sig = 0.0

    raw = (
        0.58 * pk
        + 0.16 * epss_vel_sig
        + 0.12 * exploit_sig
        + 0.08 * cvss_norm
        + 0.06 * aci
    )
    return round(min(max(raw, 0.0), 1.0), 6)


def _compute_confusion_matrix(
    y_true: Sequence[int],
    y_pred: Sequence[int],
    *,
    threshold: float,
) -> Dict[str, Any]:
    n = len(y_true)
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    prec = (float(tp) / float(tp + fp)) if (tp + fp) > 0 else 0.0
    rec = (float(tp) / float(tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0
    alert_count = tp + fp
    alert_rate = (float(alert_count) / float(n)) if n > 0 else 0.0
    return {
        "threshold": round(_require_finite_float(threshold, name="threshold"), 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "alert_count": alert_count,
        "alert_rate": round(alert_rate, 6),
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "f1": round(f1, 6),
    }


def _compute_top_k_metrics(
    y_true: Sequence[int],
    y_score: Sequence[float],
    cve_ids: Sequence[str],
    *,
    k_values: Sequence[int] = DEFAULT_K_VALUES,
) -> Dict[str, Dict[str, Any]]:
    n = len(y_true)
    pos_total = sum(1 for y in y_true if y > 0)
    base_rate = (float(pos_total) / float(n)) if n > 0 else 0.0
    ranked = sorted(
        zip(y_score, cve_ids, y_true),
        key=lambda item: (-_require_finite_float(item[0], name="score"), str(item[1])),
    )
    out: Dict[str, Dict[str, Any]] = {}
    for k_req in k_values:
        k_eff = min(max(0, int(k_req)), n)
        if k_eff == 0:
            prec = 0.0
            rec = 0.0
            lift = 0.0
            hits = 0
        else:
            hits = sum(1 for _, _, yt in ranked[:k_eff] if yt > 0)
            prec = float(hits) / float(k_eff)
            rec = (float(hits) / float(pos_total)) if pos_total > 0 else 0.0
            lift = (prec / base_rate) if base_rate > 0.0 else 0.0
        out[f"k_{k_req}"] = {
            "k_requested": int(k_req),
            "k_effective": k_eff,
            "hits": hits,
            "precision_at_k": round(prec, 6),
            "recall_at_k": round(rec, 6),
            "lift_at_k": round(lift, 6),
        }
    return out


def _compute_reliability_table(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    *,
    n_bins: int = 10,
) -> List[Dict[str, Any]]:
    bins = max(2, int(n_bins))
    counts = [0] * bins
    prob_sums = [0.0] * bins
    true_sums = [0.0] * bins
    for yt, yp in zip(y_true, y_prob):
        p = min(max(_require_finite_float(yp, name="y_prob"), 0.0), 1.0)
        idx = min(bins - 1, int(p * bins))
        counts[idx] += 1
        prob_sums[idx] += p
        true_sums[idx] += 1.0 if yt > 0 else 0.0

    table: List[Dict[str, Any]] = []
    width = 1.0 / float(bins)
    for idx in range(bins):
        cnt = counts[idx]
        mean_pred = (prob_sums[idx] / float(cnt)) if cnt > 0 else 0.0
        emp_rate = (true_sums[idx] / float(cnt)) if cnt > 0 else 0.0
        table.append(
            {
                "bin_idx": idx,
                "lower": round(idx * width, 4),
                "upper": round((idx + 1) * width, 4),
                "count": cnt,
                "mean_pred": round(mean_pred, 6),
                "empirical_rate": round(emp_rate, 6),
            }
        )
    return table


def _alerts_needed_for_recall(
    y_true: Sequence[int],
    y_score: Sequence[float],
    cve_ids: Sequence[str],
    *,
    recall_target: float,
) -> int:
    pos_total = sum(1 for y in y_true if y > 0)
    if pos_total == 0:
        return 0
    needed_hits = int(math.ceil(recall_target * float(pos_total)))
    ranked = sorted(
        zip(y_score, cve_ids, y_true),
        key=lambda item: (-_require_finite_float(item[0], name="score"), str(item[1])),
    )
    hits = 0
    for idx, (_, _, yt) in enumerate(ranked, start=1):
        if yt > 0:
            hits += 1
            if hits >= needed_hits:
                return idx
    return len(ranked)


def _compute_alert_volume_reduction(
    y_true: Sequence[int],
    model_scores: Sequence[float],
    cvss_scores: Sequence[float],
    cve_ids: Sequence[str],
    *,
    recall_target: float,
) -> Dict[str, Any]:
    vpp_alerts = _alerts_needed_for_recall(y_true, model_scores, cve_ids, recall_target=recall_target)
    cvss_rank_alerts = _alerts_needed_for_recall(y_true, cvss_scores, cve_ids, recall_target=recall_target)
    cvss_ge_7_alerts = sum(1 for s in cvss_scores if s >= 7.0)
    pos_total = sum(1 for y in y_true if y > 0)
    cvss_ge_7_hits = sum(1 for y, s in zip(y_true, cvss_scores) if y > 0 and s >= 7.0)
    cvss_ge_7_recall = (float(cvss_ge_7_hits) / float(pos_total)) if pos_total > 0 else 0.0

    red_vs_cvss7 = (
        ((float(cvss_ge_7_alerts) - float(vpp_alerts)) / float(cvss_ge_7_alerts)) * 100.0
        if cvss_ge_7_alerts > 0
        else 0.0
    )
    red_vs_cvss_rank = (
        ((float(cvss_rank_alerts) - float(vpp_alerts)) / float(cvss_rank_alerts)) * 100.0
        if cvss_rank_alerts > 0
        else 0.0
    )
    return {
        "recall_target": round(recall_target, 2),
        "vpp_alerts_needed": vpp_alerts,
        "cvss_ge_7_alerts": cvss_ge_7_alerts,
        "cvss_ge_7_achieved_recall": round(cvss_ge_7_recall, 6),
        "cvss_rank_alerts_needed": cvss_rank_alerts,
        "reduction_vs_cvss_ge_7_pct": round(red_vs_cvss7, 2),
        "reduction_vs_cvss_rank_pct": round(red_vs_cvss_rank, 2),
    }


def _explain_error_case(rec: Mapping[str, Any], *, is_fp: bool, score: float) -> str:
    cvss = rec.get("cvss_score")
    epss = rec.get("epss_score")
    num = rec.get("numeric_features") or {}
    d7 = float(num.get("epss_delta_7d", 0.0))
    ver_exp = bool(rec.get("verified_exploit"))
    cvss_s = f"{float(cvss):.1f}" if cvss is not None else "missing"
    epss_s = f"{float(epss):.4f}" if epss is not None else "missing"
    if is_fp:
        reasons: List[str] = []
        if cvss is not None and float(cvss) >= 7.0:
            reasons.append(f"elevated CVSS ({cvss_s})")
        if epss is not None and float(epss) >= 0.05:
            reasons.append(f"non-trivial EPSS ({epss_s})")
        if d7 > 0.0:
            reasons.append(f"mild positive 7d EPSS drift ({d7:+.4f})")
        if ver_exp:
            reasons.append("verified exploit reference present without breakout")
        detail = ", ".join(reasons) if reasons else f"boundary feature combination (CVSS={cvss_s}, EPSS={epss_s})"
        return f"Negative CVE scored {score:.4f} due to {detail}."
    reasons = []
    if epss is not None and float(epss) < 0.40:
        reasons.append(f"moderate EPSS ({epss_s})")
    if d7 < 0.20:
        reasons.append(f"slower 7d velocity ({d7:+.4f})")
    if not ver_exp:
        reasons.append("no verified public exploit yet")
    if cvss is not None and float(cvss) < 8.0:
        reasons.append(f"moderate CVSS ({cvss_s})")
    detail = ", ".join(reasons) if reasons else f"lower margin breakout profile (CVSS={cvss_s}, EPSS={epss_s})"
    return f"Positive breakout CVE scored {score:.4f} due to {detail}."


def _build_error_analysis(
    eval_records: Sequence[Mapping[str, Any]],
    pre_kev_scores: Sequence[float],
    composite_scores: Sequence[float],
    *,
    threshold: float,
    max_items: int = 10,
) -> Dict[str, Any]:
    fps: List[Dict[str, Any]] = []
    fns: List[Dict[str, Any]] = []
    neg_candidates: List[Dict[str, Any]] = []
    pos_candidates: List[Dict[str, Any]] = []

    for rec, pk_s, comp_s in zip(eval_records, pre_kev_scores, composite_scores):
        lbl = bool((rec.get("labels") or {}).get("pre_kev", False))
        num = rec.get("numeric_features") or {}
        entry = {
            "cve_id": str(rec.get("cve_id") or ""),
            "label": lbl,
            "cvss_score": float(rec["cvss_score"]) if rec.get("cvss_score") is not None else 0.0,
            "epss_score": float(rec["epss_score"]) if rec.get("epss_score") is not None else 0.0,
            "epss_delta_7d": round(float(num.get("epss_delta_7d", 0.0)), 6),
            "verified_exploit": bool(rec.get("verified_exploit")),
            "vpp_pre_kev_score": round(pk_s, 6),
            "vpp_composite_score": round(comp_s, 6),
            "reason": _explain_error_case(rec, is_fp=not lbl, score=comp_s),
        }
        if not lbl:
            neg_candidates.append(entry)
            if pk_s >= threshold or comp_s >= threshold:
                fps.append(entry)
        else:
            pos_candidates.append(entry)
            if pk_s < threshold or comp_s < threshold:
                fns.append(entry)

    fps.sort(key=lambda item: (-item["vpp_composite_score"], -item["vpp_pre_kev_score"], item["cve_id"]))
    fns.sort(key=lambda item: (item["vpp_composite_score"], item["vpp_pre_kev_score"], item["cve_id"]))
    neg_candidates.sort(key=lambda item: (-item["vpp_composite_score"], -item["vpp_pre_kev_score"], item["cve_id"]))
    pos_candidates.sort(key=lambda item: (item["vpp_composite_score"], item["vpp_pre_kev_score"], item["cve_id"]))

    return {
        "decision_threshold": round(threshold, 4),
        "false_positives_count": len(fps),
        "false_negatives_count": len(fns),
        "top_false_positives": fps[:max_items],
        "top_false_negatives": fns[:max_items],
        "hardest_negatives": neg_candidates[: min(5, max_items)],
        "hardest_positives": pos_candidates[: min(5, max_items)],
    }


def _evaluate_model_block(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    cvss_scores: Sequence[float],
    cve_ids: Sequence[str],
    *,
    threshold: float,
    k_values: Sequence[int] = DEFAULT_K_VALUES,
) -> Dict[str, Any]:
    n = len(y_true)
    pos_cnt = sum(1 for y in y_true if y > 0)
    neg_cnt = n - pos_cnt
    validated_probs = [_require_finite_float(p, name="y_prob") for p in y_prob]

    if n == 0:
        return {
            "sample_count": 0,
            "positive_count": 0,
            "negative_count": 0,
            "degenerate_eval": True,
            "roc_auc": 0.5,
            "pr_auc": 0.0,
            "brier_score": 0.0,
            "ece_10bin": 0.0,
            "reliability_10bin": _compute_reliability_table([], [], n_bins=10),
            "ranking_at_k": _compute_top_k_metrics([], [], [], k_values=k_values),
            "confusion_matrix": _compute_confusion_matrix([], [], threshold=threshold),
            "alert_volume_reduction_at_recall_80_pct": 0.0,
            "alert_volume_reduction_at_recall_90_pct": 0.0,
            "alert_volume_details": {
                "recall_80": _compute_alert_volume_reduction([], [], [], [], recall_target=0.80),
                "recall_90": _compute_alert_volume_reduction([], [], [], [], recall_target=0.90),
            },
        }

    preds = [1 if p >= threshold else 0 for p in validated_probs]
    avr_80 = _compute_alert_volume_reduction(y_true, validated_probs, cvss_scores, cve_ids, recall_target=0.80)
    avr_90 = _compute_alert_volume_reduction(y_true, validated_probs, cvss_scores, cve_ids, recall_target=0.90)
    return {
        "sample_count": n,
        "positive_count": pos_cnt,
        "negative_count": neg_cnt,
        "degenerate_eval": (pos_cnt == 0 or neg_cnt == 0),
        "roc_auc": compute_roc_auc(y_true, validated_probs),
        "pr_auc": compute_pr_auc(y_true, validated_probs),
        "brier_score": compute_brier_score(y_true, validated_probs),
        "ece_10bin": compute_ece(y_true, validated_probs, n_bins=10),
        "reliability_10bin": _compute_reliability_table(y_true, validated_probs, n_bins=10),
        "ranking_at_k": _compute_top_k_metrics(y_true, validated_probs, cve_ids, k_values=k_values),
        "confusion_matrix": _compute_confusion_matrix(y_true, preds, threshold=threshold),
        "alert_volume_reduction_at_recall_80_pct": avr_80["reduction_vs_cvss_ge_7_pct"],
        "alert_volume_reduction_at_recall_90_pct": avr_90["reduction_vs_cvss_ge_7_pct"],
        "alert_volume_details": {
            "recall_80": avr_80,
            "recall_90": avr_90,
        },
    }


def _evaluate_baseline_block(
    y_true: Sequence[int],
    ranking_scores: Sequence[float],
    binary_preds: Sequence[int],
    cve_ids: Sequence[str],
    *,
    threshold: float,
    k_values: Sequence[int] = DEFAULT_K_VALUES,
) -> Dict[str, Any]:
    n = len(y_true)
    validated_scores = [_require_finite_float(s, name="baseline_score") for s in ranking_scores]
    if n == 0:
        return {
            "sample_count": 0,
            "roc_auc": 0.5,
            "pr_auc": 0.0,
            "ranking_at_k": _compute_top_k_metrics([], [], [], k_values=k_values),
            "confusion_matrix": _compute_confusion_matrix([], [], threshold=threshold),
        }
    return {
        "sample_count": n,
        "roc_auc": compute_roc_auc(y_true, validated_scores),
        "pr_auc": compute_pr_auc(y_true, validated_scores),
        "ranking_at_k": _compute_top_k_metrics(y_true, validated_scores, cve_ids, k_values=k_values),
        "confusion_matrix": _compute_confusion_matrix(y_true, binary_preds, threshold=threshold),
    }


def evaluate_temporal_gates(result: Mapping[str, Any]) -> Tuple[bool, List[str]]:
    """Enforce strict no-lookahead and baseline superiority quality gates."""
    failures: List[str] = []
    split_meta = result.get("temporal_split")
    if not isinstance(split_meta, Mapping):
        return False, ["Missing temporal_split metadata."]

    if int(split_meta.get("cve_overlap_count", -1)) != 0:
        failures.append(f"Non-zero CVE overlap: {split_meta.get('cve_overlap_count')}.")
    if not bool(split_meta.get("strict_chronological_order")):
        failures.append("Strict chronological order invariant not satisfied.")
    if not bool(split_meta.get("in_kev_excluded_from_features")):
        failures.append("in_kev leakage exclusion invariant not satisfied.")

    models = result.get("models")
    baselines = result.get("baselines")
    if not isinstance(models, Mapping) or not isinstance(baselines, Mapping):
        return False, ["Missing models or baselines evaluation blocks."]

    pk = models.get("vpp_pre_kev")
    comp = models.get("vpp_composite")
    b_cvss7 = baselines.get("baseline_cvss_7")
    b_cvss9 = baselines.get("baseline_cvss_9")
    if not all(isinstance(x, Mapping) for x in (pk, comp, b_cvss7, b_cvss9)):
        return False, ["Incomplete models/baselines blocks."]

    assert isinstance(pk, Mapping) and isinstance(comp, Mapping)
    assert isinstance(b_cvss7, Mapping) and isinstance(b_cvss9, Mapping)

    if bool(pk.get("degenerate_eval")) or int(pk.get("sample_count", 0)) == 0:
        failures.append("Degenerate evaluation split (empty or single-class eval set).")
        return False, failures

    for m_name, m_block in (("vpp_pre_kev", pk), ("vpp_composite", comp)):
        roc = _require_finite_float(m_block.get("roc_auc"), name=f"{m_name}.roc_auc")
        pr = _require_finite_float(m_block.get("pr_auc"), name=f"{m_name}.pr_auc")
        brier = _require_finite_float(m_block.get("brier_score"), name=f"{m_name}.brier_score")
        ece = _require_finite_float(m_block.get("ece_10bin"), name=f"{m_name}.ece_10bin")
        f1 = _require_finite_float(m_block["confusion_matrix"]["f1"], name=f"{m_name}.f1")
        avr80 = _require_finite_float(
            m_block.get("alert_volume_reduction_at_recall_80_pct"),
            name=f"{m_name}.alert_volume_reduction_at_recall_80_pct",
        )
        if roc < 0.85:
            failures.append(f"{m_name} roc_auc={roc:.6f} < 0.85.")
        if pr < 0.80:
            failures.append(f"{m_name} pr_auc={pr:.6f} < 0.80.")
        if brier > 0.15:
            failures.append(f"{m_name} brier_score={brier:.6f} > 0.15.")
        if ece > 0.12:
            failures.append(f"{m_name} ece_10bin={ece:.6f} > 0.12.")
        if roc <= float(b_cvss7["roc_auc"]):
            failures.append(f"{m_name} roc_auc={roc:.6f} did not beat baseline_cvss_7 ({b_cvss7['roc_auc']:.6f}).")
        if f1 <= float(b_cvss7["confusion_matrix"]["f1"]):
            failures.append(
                f"{m_name} f1={f1:.6f} did not beat baseline_cvss_7 ({b_cvss7['confusion_matrix']['f1']:.6f})."
            )
        if f1 <= float(b_cvss9["confusion_matrix"]["f1"]):
            failures.append(
                f"{m_name} f1={f1:.6f} did not beat baseline_cvss_9 ({b_cvss9['confusion_matrix']['f1']:.6f})."
            )
        if avr80 <= 0.0:
            failures.append(
                f"{m_name} alert_volume_reduction_at_recall_80_pct={avr80:.2f}% must be > 0%."
            )

    return len(failures) == 0, failures


def run_temporal_backtest_on_splits(
    train_records: Sequence[Mapping[str, Any]],
    eval_records: Sequence[Mapping[str, Any]],
    *,
    cutoff_year: int = DEFAULT_CUTOFF_YEAR,
    threshold: float = DEFAULT_DECISION_THRESHOLD,
    aci_records: Sequence[Mapping[str, Any]] = (),
    corpus_manifest_sha256: Optional[str] = None,
    k_values: Sequence[int] = DEFAULT_K_VALUES,
) -> Dict[str, Any]:
    """
    Execute strict no-lookahead training on `train_records` and out-of-time evaluation
    on `eval_records` (pure Python, deterministic, finite JSON).
    """
    threshold_f = _require_finite_float(threshold, name="threshold")
    if threshold_f < 0.0 or threshold_f > 1.0:
        raise ValueError(f"threshold must be within [0.0, 1.0], got {threshold!r}.")

    sanitized_train = [strip_lookahead_features(r) for r in train_records]
    sanitized_eval = [strip_lookahead_features(r) for r in eval_records]

    split_meta = validate_no_lookahead_split(
        sanitized_train,
        sanitized_eval,
        cutoff_year=cutoff_year,
    )

    if not sanitized_train:
        raise ValueError(f"Training split before cutoff_year={cutoff_year} is empty.")
    train_pos = sum(1 for r in sanitized_train if (r.get("labels") or {}).get("pre_kev"))
    train_neg = len(sanitized_train) - train_pos
    if train_pos < 1 or train_neg < 1:
        raise ValueError(
            f"Training split before cutoff_year={cutoff_year} must contain both positive and negative "
            f"examples (got pos={train_pos}, neg={train_neg})."
        )

    # 1. Train fresh out-of-time Pre-KEV model strictly on sanitized T_train (zero in_kev!)
    pk_trained = train_ml_model(
        sanitized_train,
        task="pre_kev_breakout",
        model_id=f"pre_kev_temporal_lt_{cutoff_year}",
        labels=PRE_KEV_LABELS,
        version="1.0.0-backtest",
        l2_reg=0.004,
        max_iter=350,
        max_features_per_label=350,
        backend="pure_python",
    )
    _verify_trained_model_no_kev_leakage(pk_trained["payload"], label="pre_kev_temporal")
    pk_payload_sha = hashlib.sha256(
        json.dumps(pk_trained["payload"], sort_keys=True, allow_nan=False).encode("utf-8")
    ).hexdigest()
    pk_artifact = LoadedModelArtifact(
        model_id=f"pre_kev_temporal_lt_{cutoff_year}",
        version="1.0.0-backtest",
        task="pre_kev_breakout",
        path=Path(f"pre_kev_temporal_lt_{cutoff_year}.json"),
        sha256=pk_payload_sha,
        size_bytes=0,
        signature_mode="in_memory",
        provider="core",
        payload=pk_trained["payload"],
    )
    pk_engine = DistilledLinearModel(pk_artifact)

    # 2. Train fresh temporal-cutoff ACI text model strictly before cutoff_year (zero lookahead!)
    aci_engine = _train_temporal_aci_engine(aci_records, cutoff_year=cutoff_year)

    # 3. Fit Platt calibrator for vpp_composite STRICTLY on T_train (never on T_eval!)
    train_y: List[int] = []
    train_comp_raw: List[float] = []
    for rec in sanitized_train:
        feats = extract_sparse_features(
            rec.get("text", ""),
            numeric_features=rec.get("numeric_features"),
            structured_tokens=rec.get("structured_tokens", ()),
        )
        pk_probs, _ = pk_engine.predict_features(feats, include_attributions=False)
        pk_p = _require_finite_float(pk_probs.get("pre_kev", 0.0), name="train.pre_kev_prob")
        aci_s = _score_aci_signal(rec, aci_engine)
        train_comp_raw.append(_raw_composite_signal(rec, pre_kev_prob=pk_p, aci_signal=aci_s))
        train_y.append(1 if (rec.get("labels") or {}).get("pre_kev") else 0)
    comp_platt_a, comp_platt_b = fit_platt_scaler(train_comp_raw, train_y, from_probs=True)

    # 4. Score T_eval strictly out-of-time across vpp_pre_kev, vpp_composite, and 4 baselines
    eval_cves: List[str] = []
    eval_y: List[int] = []
    pk_scores: List[float] = []
    comp_scores: List[float] = []
    cvss_vals: List[float] = []
    epss_vals: List[float] = []

    for rec in sanitized_eval:
        eval_cves.append(str(rec["cve_id"]))
        eval_y.append(1 if (rec.get("labels") or {}).get("pre_kev") else 0)

        feats = extract_sparse_features(
            rec.get("text", ""),
            numeric_features=rec.get("numeric_features"),
            structured_tokens=rec.get("structured_tokens", ()),
        )
        pk_probs, _ = pk_engine.predict_features(feats, include_attributions=False)
        pk_p = round(_require_finite_float(pk_probs.get("pre_kev", 0.0), name="eval.pre_kev_prob"), 6)
        pk_scores.append(pk_p)

        aci_s = _score_aci_signal(rec, aci_engine)
        comp_raw = _raw_composite_signal(rec, pre_kev_prob=pk_p, aci_signal=aci_s)
        comp_logit = math.log(min(max(comp_raw, 1e-7), 1.0 - 1e-7) / (1.0 - min(max(comp_raw, 1e-7), 1.0 - 1e-7)))
        comp_p = round(sigmoid(comp_platt_a * comp_logit + comp_platt_b), 6)
        comp_scores.append(comp_p)

        cvss_v = float(rec["cvss_score"]) if rec.get("cvss_score") is not None else 0.0
        epss_v = float(rec["epss_score"]) if rec.get("epss_score") is not None else 0.0
        cvss_vals.append(cvss_v)
        epss_vals.append(epss_v)

    cvss_rank_scores = [round(v / 10.0, 6) for v in cvss_vals]
    b_cvss_9_preds = [1 if v >= 9.0 else 0 for v in cvss_vals]
    b_cvss_7_preds = [1 if v >= 7.0 else 0 for v in cvss_vals]
    b_epss_50_preds = [1 if v >= 0.50 else 0 for v in epss_vals]
    b_epss_10_preds = [1 if v >= 0.10 else 0 for v in epss_vals]

    split_meta["train_positive_count"] = train_pos
    split_meta["train_negative_count"] = train_neg
    split_meta["eval_positive_count"] = sum(eval_y)
    split_meta["eval_negative_count"] = len(eval_y) - sum(eval_y)

    result: Dict[str, Any] = {
        "schema_version": 1,
        "layer": "layer1_temporal_backtest",
        "corpus_manifest_sha256": corpus_manifest_sha256,
        "training_backend": pk_trained["backend"],
        "temporal_split": split_meta,
        "trained_models": {
            "pre_kev_model_id": pk_artifact.model_id,
            "pre_kev_model_sha256": pk_artifact.sha256,
            "aci_temporal_enabled": aci_engine is not None,
            "composite_platt_params": {"a": comp_platt_a, "b": comp_platt_b},
        },
        "models": {
            "vpp_pre_kev": _evaluate_model_block(
                eval_y,
                pk_scores,
                cvss_vals,
                eval_cves,
                threshold=threshold_f,
                k_values=k_values,
            ),
            "vpp_composite": _evaluate_model_block(
                eval_y,
                comp_scores,
                cvss_vals,
                eval_cves,
                threshold=threshold_f,
                k_values=k_values,
            ),
        },
        "baselines": {
            "baseline_cvss_9": _evaluate_baseline_block(
                eval_y, cvss_rank_scores, b_cvss_9_preds, eval_cves, threshold=9.0, k_values=k_values
            ),
            "baseline_cvss_7": _evaluate_baseline_block(
                eval_y, cvss_rank_scores, b_cvss_7_preds, eval_cves, threshold=7.0, k_values=k_values
            ),
            "baseline_epss_50": _evaluate_baseline_block(
                eval_y, epss_vals, b_epss_50_preds, eval_cves, threshold=0.50, k_values=k_values
            ),
            "baseline_epss_10": _evaluate_baseline_block(
                eval_y, epss_vals, b_epss_10_preds, eval_cves, threshold=0.10, k_values=k_values
            ),
        },
        "error_analysis": _build_error_analysis(
            sanitized_eval,
            pk_scores,
            comp_scores,
            threshold=threshold_f,
        ),
    }

    gates_passed, gate_failures = evaluate_temporal_gates(result)
    result["gates"] = {
        "passed": gates_passed,
        "failures": gate_failures,
    }
    # Fail-closed check ensuring zero NaN / Inf anywhere in serialized payload
    json.dumps(result, sort_keys=True, allow_nan=False, ensure_ascii=True)
    return result


def run_temporal_backtest(
    *,
    corpus_dir: Union[Path, str] = DEFAULT_CORPUS_DIR,
    cutoff_year: int = DEFAULT_CUTOFF_YEAR,
    threshold: float = DEFAULT_DECISION_THRESHOLD,
    verify_manifest: bool = True,
    k_values: Sequence[int] = DEFAULT_K_VALUES,
) -> Dict[str, Any]:
    """Load corpus, perform strict chronological split `year < cutoff_year <= year`, and evaluate."""
    pk_records, aci_records, manifest_sha = load_corpus_records(
        corpus_dir=corpus_dir,
        verify_manifest=verify_manifest,
    )
    train_records = [r for r in pk_records if extract_cve_year(r["cve_id"]) < cutoff_year]
    eval_records = [r for r in pk_records if extract_cve_year(r["cve_id"]) >= cutoff_year]
    return run_temporal_backtest_on_splits(
        train_records,
        eval_records,
        cutoff_year=cutoff_year,
        threshold=threshold,
        aci_records=aci_records,
        corpus_manifest_sha256=manifest_sha,
        k_values=k_values,
    )


def _write_json_0644(path: Path, payload: Mapping[str, Any]) -> None:
    _check_no_symlinks_or_loops(path.parent, label="Backtest Output Directory")
    _check_no_symlinks_or_loops(path, label="Backtest JSON Output")
    with open_for_write_non_pfh(
        path,
        label="Temporal Backtest JSON",
        encoding="utf-8",
        file_mode=0o644,
        dir_mode=0o755,
    ) as fh:
        json.dump(payload, fh, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True)
        fh.write("\n")


def _parse_cli_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run strict no-lookahead chronological temporal backtest for VulnParse-Pin "
            "Pre-KEV & Composite prioritization against CVSS and EPSS baselines."
        )
    )
    parser.add_argument(
        "--corpus-dir",
        default=str(DEFAULT_CORPUS_DIR),
        help=f"Corpus directory containing pre_kev_*.jsonl splits (default: {DEFAULT_CORPUS_DIR}).",
    )
    parser.add_argument(
        "--cutoff-year",
        type=int,
        default=DEFAULT_CUTOFF_YEAR,
        help=f"Strict chronological cutoff year T_train < cutoff <= T_eval (default: {DEFAULT_CUTOFF_YEAR}).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_DECISION_THRESHOLD,
        help=f"Probability decision threshold in [0.0, 1.0] (default: {DEFAULT_DECISION_THRESHOLD}).",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional output path to write deterministic JSON report (mode 0o644).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 if any no-lookahead, calibration, or baseline superiority gate fails.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_cli_args(argv)
    try:
        report = run_temporal_backtest(
            corpus_dir=Path(args.corpus_dir),
            cutoff_year=args.cutoff_year,
            threshold=args.threshold,
        )
        if args.json_out:
            _write_json_0644(Path(args.json_out), report)
    except Exception as exc:
        print(f"ERROR: Temporal backtest failed closed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True))
    if args.strict and not bool(report["gates"]["passed"]):
        for failure in report["gates"]["failures"]:
            print(f"GATE FAILURE: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
