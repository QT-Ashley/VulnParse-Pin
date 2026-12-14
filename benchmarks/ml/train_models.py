# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deterministic offline training, Platt calibration, and signing for v2.1 ML models."""

from __future__ import annotations

import argparse
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import random
import stat
import sys
import tempfile
import types
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))


def _install_deferred_duckdb_guard_if_missing() -> None:
    """
    Allow pure-Python stdlib retraining when `duckdb` is not installed on the build host;
    any actual DuckDB attribute access still fails closed with ImportError.
    """
    if "duckdb" in sys.modules or importlib.util.find_spec("duckdb") is not None:
        return

    class _MissingDuckDBModule(types.ModuleType):
        def __getattr__(self, name: str) -> Any:
            raise ImportError(f"Optional dependency 'duckdb' is not installed (accessed 'duckdb.{name}').")

    sys.modules["duckdb"] = _MissingDuckDBModule("duckdb")


_install_deferred_duckdb_guard_if_missing()

from vulnparse_pin.ml import (
    ACI_ML_LABELS,
    MAX_SHIPPED_CORPUS_BYTES,
    PRE_KEV_LABELS,
    evaluate_ml_corpus,
    get_shipped_corpus_manifest,
    load_shipped_corpus,
    train_ml_model,
    validate_corpus_record,
)
from vulnparse_pin.ml.aci_model import build_aci_text_and_features
from vulnparse_pin.ml.calibration import _require_finite_float
from vulnparse_pin.ml.corpus import _check_no_symlinks_or_loops
from vulnparse_pin.ml.pre_kev import build_pre_kev_features, compute_epss_velocity
from vulnparse_pin.ml.triage_archetype import (
    TRIAGE_ARCHETYPE_LABELS,
    evaluate_triage_archetype_corpus,
)
from vulnparse_pin.storage.db import open_for_write_non_pfh

_MODELS_DIR = _REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models"
_DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
_DEFAULT_SHIPPED_CORPUS_DIR = _MODELS_DIR / "corpus"
_SCORECARD_PATH = _REPO_ROOT / "benchmarks" / "ml" / "scorecard.json"

_MAX_CORE_MODEL_BYTES = 200 * 1024  # < 200 KB budget (strictly under 2 MB cap)
_REQUIRED_CORPUS_SPLITS: Tuple[str, ...] = (
    "aci_train.jsonl",
    "aci_eval.jsonl",
    "pre_kev_train.jsonl",
    "pre_kev_eval.jsonl",
)
_ALLOWED_FEATURE_PREFIXES: Tuple[str, ...] = ("num:", "tag:", "neg:", "bg:", "neg_bg:")


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{val}' rejected in training corpus.")


def _make_aci_corpus(seed: int, count: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    contexts = (
        "Apache HTTP Server 2.4",
        "OpenSSL gateway service",
        "Jenkins CI controller",
        "Spring Boot microservice",
        "PostgreSQL admin API",
        "Kubernetes ingress proxy",
        "WordPress plugin endpoint",
        "Redis management console",
        "Tomcat servlet container",
        "Nginx reverse proxy",
    )
    templates: List[Tuple[str, str, List[str], List[str], Optional[int], bool, bool, Tuple[str, ...]]] = [
        (
            "Remote Code Execution via Unauthenticated Request",
            "Allows unauthenticated remote code execution rce over network socket.",
            ["rce"],
            ["CWE-94"],
            443,
            True,
            False,
            ("remote_execution", "initial_access"),
        ),
        (
            "OS Command Injection in Diagnostic Handler",
            "Unsanitized shell input enables arbitrary command injection and os command execution.",
            ["command-injection", "rce"],
            ["CWE-78"],
            8080,
            True,
            False,
            ("command_execution", "remote_execution", "initial_access"),
        ),
        (
            "Authentication Bypass in Admin Portal",
            "Missing session verification permits auth bypass and default credential login.",
            ["auth-bypass", "default-login"],
            ["CWE-287", "CWE-306"],
            443,
            False,
            False,
            ("auth_bypass", "initial_access"),
        ),
        (
            "SQL Injection in Search Query Parameter",
            "Unparameterized SQL query leads to sql injection and union select extraction.",
            ["sqli", "sql-injection"],
            ["CWE-89"],
            443,
            False,
            False,
            ("sql_injection",),
        ),
        (
            "Local Kernel Privilege Escalation via Setuid Helper",
            "Race condition allows local privilege escalation privesc to root via sudo setuid binary.",
            ["privesc", "privilege-escalation"],
            ["CWE-269"],
            None,
            False,
            False,
            ("privilege_escalation",),
        ),
        (
            "Unsafe Java Deserialization Gadget Chain",
            "Untrusted object deserialization leads to remote code execution on initial access.",
            ["deserialization", "rce"],
            ["CWE-502"],
            8443,
            True,
            True,
            ("deserialization", "remote_execution", "initial_access"),
        ),
        (
            "Server-Side Request Forgery in Webhook Fetcher",
            "Attacker controlled URL triggers ssrf server-side request forgery to internal metadata.",
            ["ssrf"],
            ["CWE-918"],
            443,
            False,
            False,
            ("ssrf", "initial_access"),
        ),
        (
            "Exposed Admin Login Panel with Default Credentials",
            "Internet facing admin panel uses hardcoded credential enabling initial access.",
            ["panel", "default-login"],
            ["CWE-798"],
            80,
            False,
            False,
            ("auth_bypass", "initial_access"),
        ),
        (
            "Command Execution via Template Evaluation",
            "Remote template injection triggers command execution and arbitrary rce.",
            ["command-injection"],
            ["CWE-77"],
            443,
            True,
            False,
            ("command_execution", "remote_execution"),
        ),
        # Negated false positives
        (
            "RCE Advisory Check (Not Vulnerable)",
            "Target service is patched and not vulnerable to remote code execution; exploit blocked.",
            [],
            [],
            443,
            False,
            False,
            ("negated_false_positive",),
        ),
        (
            "Command Injection Scan Finding - Mitigated",
            "False positive report: command injection is fixed and mitigated by strict allowlist; unaffected.",
            [],
            [],
            80,
            False,
            False,
            ("negated_false_positive",),
        ),
        (
            "SQL Injection Heuristic Check - Remediated",
            "Without vulnerable parser path; sql injection is not exploitable and disabled in config.",
            [],
            [],
            443,
            False,
            False,
            ("negated_false_positive",),
        ),
        (
            "Auth Bypass & Deserialization Verification - Patched",
            "Service is immune and patched; never allows auth bypass or deserialization on endpoint.",
            [],
            [],
            8443,
            False,
            False,
            ("negated_false_positive",),
        ),
        (
            "SSRF Probe Result - False Positive",
            "No ssrf possible; outbound requests are blocked and server-side request forgery prevented.",
            [],
            [],
            443,
            False,
            False,
            ("negated_false_positive",),
        ),
        # Benign informational findings (all labels False)
        (
            "SSH Protocol Version Banner Disclosure",
            "OpenSSH server banner observed on TCP port 22 during routine service discovery.",
            ["banner"],
            [],
            22,
            False,
            False,
            (),
        ),
        (
            "TLS Certificate Expiration Notice",
            "X.509 server certificate metadata recorded during TLS handshake inspection.",
            ["tls"],
            [],
            443,
            False,
            False,
            (),
        ),
        (
            "HTTP Server Header Information",
            "Web server returned standard version header in response metadata.",
            ["info"],
            [],
            80,
            False,
            False,
            (),
        ),
    ]

    records: List[Dict[str, Any]] = []
    short_samples: List[Tuple[str, Tuple[str, ...]]] = [
        ("Remote code execution", ("remote_execution", "initial_access")),
        ("Unauthenticated RCE", ("remote_execution", "initial_access")),
        ("Command injection execution", ("command_execution", "remote_execution")),
        ("OS command execution", ("command_execution",)),
        ("SQL injection vulnerability", ("sql_injection",)),
        ("Authentication bypass", ("auth_bypass", "initial_access")),
        ("Default credentials login bypass", ("auth_bypass", "initial_access")),
        ("Local privilege escalation", ("privilege_escalation",)),
        ("Unsafe deserialization", ("deserialization", "remote_execution")),
        ("Server-side request forgery SSRF", ("ssrf", "initial_access")),
        ("Not vulnerable to remote code execution", ("negated_false_positive",)),
        ("Patched against SQL injection", ("negated_false_positive",)),
        ("Mitigated command injection false positive", ("negated_false_positive",)),
        ("OpenSSH version banner", ()),
    ]
    for s_idx in range(min(140, count // 4)):
        s_title, s_pos = short_samples[s_idx % len(short_samples)]
        s_label_map = {lbl: (lbl in s_pos) for lbl in ACI_ML_LABELS}
        s_text, s_num, s_struct = build_aci_text_and_features(title=s_title)
        records.append(
            {
                "title": s_title,
                "description": "",
                "plugin_output": "",
                "tags": [],
                "cwes": [],
                "scanner_sigs": [],
                "affected_port": None,
                "has_exploit": False,
                "in_kev": False,
                "text": s_text,
                "numeric_features": s_num,
                "structured_tokens": s_struct,
                "labels": s_label_map,
            }
        )

    for idx in range(count - len(records)):
        tpl = templates[idx % len(templates)]
        title_base, desc_base, tags, cwes, port, has_exp, in_kev, pos_labels = tpl
        comp = rng.choice(contexts)
        noise = rng.choice((
            "Detected via version comparison.",
            "Observed on production host.",
            "Verified during scheduled scan.",
            "Reported by network sensor.",
        ))
        title = f"{comp}: {title_base}"
        desc = f"{desc_base} {noise}"
        p_out = f"component={comp.lower().replace(' ', '_')}"
        label_map = {lbl: (lbl in pos_labels) for lbl in ACI_ML_LABELS}

        text, numeric, structured = build_aci_text_and_features(
            title=title,
            description=desc,
            plugin_output=p_out,
            tags=tags,
            cwes=cwes,
            scanner_sigs=[f"sig/{pos_labels[0] if pos_labels else 'info'}"],
            affected_port=port,
            has_exploit=has_exp,
            in_kev=in_kev,
        )
        records.append(
            {
                "title": title,
                "description": desc,
                "plugin_output": p_out,
                "tags": tags,
                "cwes": cwes,
                "scanner_sigs": [f"sig/{pos_labels[0] if pos_labels else 'info'}"],
                "affected_port": port,
                "has_exploit": has_exp,
                "in_kev": in_kev,
                "text": text,
                "numeric_features": numeric,
                "structured_tokens": structured,
                "labels": label_map,
            }
        )
    rng.shuffle(records)
    return records


def _make_pre_kev_corpus(seed: int, count: int) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    base_day = date(2026, 10, 1)
    records: List[Dict[str, Any]] = []

    for idx in range(count):
        archetype = idx % 5
        hist: List[Tuple[str, float, Optional[float]]] = []
        if archetype == 0:
            # Rapid Pre-KEV breakout: steep 7d/30d EPSS surge + exploit/high CVSS
            s0 = rng.uniform(0.004, 0.03)
            s1 = min(0.92, s0 + rng.uniform(0.08, 0.25))
            s2 = min(0.97, s1 + rng.uniform(0.18, 0.45))
            pct = min(0.999, 0.88 + rng.uniform(0.05, 0.11))
            cvss = rng.uniform(7.5, 9.8)
            ver_exp = rng.random() < 0.75
            heur_exp = rng.random() < 0.7
            has_adv = rng.random() < 0.5
            cwes = rng.choice((["CWE-94"], ["CWE-78"], ["CWE-502"], ["CWE-89"], ["CWE-287"], []))
            text = (
                "Remote code execution exploit poc surging in threat feeds"
                if rng.random() < 0.55
                else ""
            )
            is_breakout = True
        elif archetype == 1:
            # Moderate velocity + verified exploit + internet-accessible CWE -> breakout
            s0 = rng.uniform(0.02, 0.08)
            s1 = min(0.80, s0 + rng.uniform(0.06, 0.18))
            s2 = min(0.90, s1 + rng.uniform(0.10, 0.28))
            pct = min(0.99, 0.85 + rng.uniform(0.05, 0.13))
            cvss = rng.uniform(7.0, 9.8)
            ver_exp = True
            heur_exp = rng.random() < 0.6
            has_adv = rng.random() < 0.5
            cwes = rng.choice((["CWE-78"], ["CWE-918"], ["CWE-287"], []))
            text = (
                "Weaponized proof of concept auth bypass command execution"
                if rng.random() < 0.55
                else ""
            )
            is_breakout = True
        elif archetype == 2:
            # Flat high-ish or steady moderate EPSS without velocity surge -> negative control
            s0 = rng.uniform(0.02, 0.07)
            s1 = max(0.001, s0 + rng.uniform(-0.005, 0.005))
            s2 = max(0.001, s1 + rng.uniform(-0.005, 0.005))
            pct = min(0.90, 0.55 + rng.uniform(0.0, 0.25))
            cvss = rng.uniform(4.5, 7.5)
            ver_exp = False
            heur_exp = False
            has_adv = rng.random() < 0.4
            cwes = rng.choice((["CWE-79"], []))
            text = (
                "Cross site scripting informational advisory stable score"
                if rng.random() < 0.55
                else ""
            )
            is_breakout = False
        elif archetype == 3:
            # Low & flat EPSS -> negative
            s0 = rng.uniform(0.0005, 0.01)
            s1 = max(0.0005, s0 + rng.uniform(-0.001, 0.002))
            s2 = max(0.0005, s1 + rng.uniform(-0.001, 0.002))
            pct = rng.uniform(0.10, 0.55)
            cvss = rng.uniform(3.0, 6.5)
            ver_exp = False
            heur_exp = False
            has_adv = rng.random() < 0.2
            cwes = rng.choice((["CWE-200"], []))
            text = (
                "Low severity information disclosure no active exploitation"
                if rng.random() < 0.55
                else ""
            )
            is_breakout = False
        else:
            # Declining EPSS post-remediation / noise -> negative
            s0 = rng.uniform(0.08, 0.22)
            s1 = max(0.01, s0 - rng.uniform(0.02, 0.06))
            s2 = max(0.005, s1 - rng.uniform(0.02, 0.06))
            pct = rng.uniform(0.45, 0.78)
            cvss = rng.uniform(5.0, 7.8)
            ver_exp = False
            heur_exp = False
            has_adv = rng.random() < 0.5
            cwes = rng.choice((["CWE-200"], []))
            text = (
                "Decaying EPSS score patched vendor advisory"
                if rng.random() < 0.55
                else ""
            )
            is_breakout = False

        d0 = (base_day + timedelta(days=0)).isoformat()
        d1 = (base_day + timedelta(days=23)).isoformat()
        d2 = (base_day + timedelta(days=30)).isoformat()
        hist = [(d0, round(s0, 6), None), (d1, round(s1, 6), None)]

        vel = compute_epss_velocity(
            hist,
            current_score=round(s2, 6),
            current_percentile=round(pct, 6),
            current_date=d2,
        )
        clean_text, numeric, structured = build_pre_kev_features(
            velocity=vel,
            cvss_score=cvss,
            verified_exploit=ver_exp,
            heuristic_exploit=heur_exp,
            has_advisory=has_adv,
            cwes=cwes,
            text=text,
        )
        records.append(
            {
                "history": [*hist, (d2, round(s2, 6), round(pct, 6))],
                "epss_score": round(s2, 6),
                "epss_percentile": round(pct, 6),
                "epss_date": d2,
                "in_kev": False,
                "cvss_score": round(cvss, 2),
                "verified_exploit": ver_exp,
                "heuristic_exploit": heur_exp,
                "has_advisory": has_adv,
                "cwes": cwes,
                "text": clean_text,
                "numeric_features": numeric,
                "structured_tokens": structured,
                "labels": {"pre_kev": is_breakout},
            }
        )
    rng.shuffle(records)
    return records


_generate_aci_corpus = _make_aci_corpus
_generate_pre_kev_corpus = _make_pre_kev_corpus


def _mkdir_with_mode(path: Path, mode: int = 0o755, *, label: str = "output directory") -> None:
    """Reject symlinked target/ancestors, create missing components, and chmod newly created parents."""
    _check_no_symlinks_or_loops(path, label=label)
    if os.path.lexists(str(path)):
        lst = os.lstat(str(path))
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"Refusing symlink {label}: {path}")
        if not stat.S_ISDIR(lst.st_mode):
            raise ValueError(f"Expected directory for {label}, found non-directory: {path}")

    missing: List[Path] = []
    cur = path
    while not os.path.lexists(str(cur)):
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for seg in reversed(missing):
        seg.mkdir(exist_ok=True)
        if os.name != "nt" and not seg.is_symlink():
            os.chmod(seg, mode)
    _check_no_symlinks_or_loops(path, label=label)
    if os.name != "nt" and path.exists() and not path.is_symlink():
        os.chmod(path, mode)


def _snapshot_and_promote_pairs(
    staged_pairs: Sequence[Tuple[Path, Path]],
    *,
    stage_dir: Path,
    file_mode: int = 0o644,
    label_prefix: str = "ML Model Artifact",
) -> Tuple[List[Tuple[Path, Optional[Path], Optional[int]]], List[int]]:
    """
    Validate all destination paths against symlinks/non-regular files, snapshot existing files
    into `stage_dir/.rollback-backup`, and promote staged pairs. On mid-loop failure, rolls back
    all previously promoted paths and re-raises.
    """
    backup_dir = stage_dir / ".rollback-backup"
    backup_dir.mkdir(exist_ok=True)
    if os.name != "nt" and not backup_dir.is_symlink():
        os.chmod(backup_dir, 0o700)

    snapshots: List[Tuple[Path, Optional[Path], Optional[int]]] = []
    for idx, (src_p, dst_p) in enumerate(staged_pairs):
        _check_no_symlinks_or_loops(dst_p, label=f"{label_prefix} ({dst_p.name})")
        if os.path.lexists(str(dst_p)):
            lst = os.lstat(str(dst_p))
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError(f"Refusing symlink {label_prefix}: {dst_p}")
            if not stat.S_ISREG(lst.st_mode):
                raise ValueError(f"Refusing non-regular {label_prefix}: {dst_p}")
            orig_mode = stat.S_IMODE(lst.st_mode)
            bak_p = backup_dir / f"{idx:02d}_{dst_p.name}"
            bak_p.write_bytes(dst_p.read_bytes())
            if os.name != "nt" and not bak_p.is_symlink():
                os.chmod(bak_p, orig_mode)
            snapshots.append((dst_p, bak_p, orig_mode))
        else:
            snapshots.append((dst_p, None, None))

        if os.name != "nt" and not src_p.is_symlink():
            os.chmod(src_p, file_mode)

    promoted_indices: List[int] = []
    try:
        for idx, (src_p, dst_p) in enumerate(staged_pairs):
            os.replace(src_p, dst_p)
            promoted_indices.append(idx)
            if os.name != "nt" and not dst_p.is_symlink():
                os.chmod(dst_p, file_mode)
    except BaseException:
        _rollback_promoted_pairs(snapshots, promoted_indices, fallback_mode=file_mode)
        raise

    return snapshots, promoted_indices


def _rollback_promoted_pairs(
    snapshots: Sequence[Tuple[Path, Optional[Path], Optional[int]]],
    promoted_indices: Sequence[int],
    *,
    fallback_mode: int = 0o644,
) -> None:
    """Restore overwritten targets from snapshot backups and unlink newly created targets."""
    for idx in reversed(promoted_indices):
        dst_p, bak_p, orig_mode = snapshots[idx]
        try:
            if bak_p is not None and bak_p.exists():
                restore_mode = orig_mode if orig_mode is not None else fallback_mode
                if os.name != "nt" and not bak_p.is_symlink():
                    os.chmod(bak_p, restore_mode)
                try:
                    os.replace(bak_p, dst_p)
                except OSError:
                    if not dst_p.is_symlink():
                        dst_p.write_bytes(bak_p.read_bytes())
                if os.name != "nt" and os.path.lexists(str(dst_p)) and not dst_p.is_symlink():
                    os.chmod(dst_p, restore_mode)
            elif os.path.lexists(str(dst_p)) and not dst_p.is_symlink():
                dst_p.unlink()
        except OSError:
            pass


def _corpus_dir_has_complete_splits(corpus_dir: Path) -> bool:
    if not corpus_dir.is_dir():
        return False
    manifest_p = corpus_dir / "dataset_manifest.json"
    if not manifest_p.is_file() or manifest_p.is_symlink():
        return False
    for fname in _REQUIRED_CORPUS_SPLITS:
        fp = corpus_dir / fname
        if not fp.is_file() or fp.is_symlink():
            return False
    return True


def _load_verified_corpus_splits(
    corpus_dir: Path,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], str, str]:
    """Load and SHA-256 verify train/eval JSONL splits against `dataset_manifest.json`."""
    _check_no_symlinks_or_loops(corpus_dir, label="ML Corpus Directory")
    manifest_path = corpus_dir / "dataset_manifest.json"
    _check_no_symlinks_or_loops(manifest_path, label="Dataset Manifest")
    manifest_bytes = manifest_path.read_bytes()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError(f"Invalid dataset_manifest.json in '{corpus_dir}'.")

    files_meta = manifest["files"]
    loaded: Dict[str, List[Dict[str, Any]]] = {}
    for fname in _REQUIRED_CORPUS_SPLITS:
        entry = files_meta.get(fname)
        if not isinstance(entry, Mapping):
            raise ValueError(f"dataset_manifest.json is missing required split '{fname}'.")
        expected_sha = str(entry.get("sha256") or "").strip().lower()
        if len(expected_sha) != 64:
            raise ValueError(f"dataset_manifest.json has malformed sha256 for '{fname}'.")
        split_path = corpus_dir / fname
        _check_no_symlinks_or_loops(split_path, label=f"ML Split ({fname})")
        raw = split_path.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        if not hmac.compare_digest(expected_sha, actual_sha):
            raise ValueError(
                f"Corpus split SHA-256 mismatch for '{fname}': expected={expected_sha}, actual={actual_sha}."
            )
        recs: List[Dict[str, Any]] = []
        for line_no, raw_ln in enumerate(raw.decode("utf-8").splitlines(), start=1):
            s = raw_ln.strip()
            if not s:
                continue
            obj = json.loads(s, parse_constant=_reject_nan_constant)
            if not isinstance(obj, dict):
                raise ValueError(f"Line {line_no} of '{fname}' must be a JSON object.")
            recs.append(obj)
        if not recs:
            raise ValueError(f"Corpus split '{fname}' is empty.")
        loaded[fname] = recs

    corpus_mode = str(manifest.get("mode") or "offline").strip() or "offline"
    return (
        loaded["aci_train.jsonl"],
        loaded["aci_eval.jsonl"],
        loaded["pre_kev_train.jsonl"],
        loaded["pre_kev_eval.jsonl"],
        manifest_sha,
        corpus_mode,
    )


def _verify_model_weight_namespaces(payload: Mapping[str, Any], *, model_label: str) -> None:
    """Enforce R2B-002 invariant: zero colons in raw prose feature weights."""
    models_map = payload.get("models")
    if not isinstance(models_map, Mapping):
        raise ValueError(f"Model '{model_label}' missing 'models' map.")
    for lbl, spec in models_map.items():
        if not isinstance(spec, Mapping):
            continue
        weights = spec.get("weights") or {}
        if not isinstance(weights, Mapping):
            continue
        for fname in weights:
            key = str(fname)
            if ":" in key:
                if not key.startswith(_ALLOWED_FEATURE_PREFIXES) or key.count(":") != 1:
                    raise ValueError(
                        f"Model '{model_label}' label '{lbl}' contains forbidden colon token in weights: {key!r}."
                    )


def _load_triage_archetype_train_eval_split(
    shipped_corpus_dir: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Load `triage_archetype_reference.jsonl` and perform a deterministic stratified 80/20
    train/eval split with round-robin class interleaving so both training and Platt calibration
    folds contain balanced coverage across all 7 archetypes.
    """
    candidates: List[Path] = []
    if shipped_corpus_dir is not None:
        candidates.append(shipped_corpus_dir / "triage_archetype_reference.jsonl")
    candidates.append(_DEFAULT_SHIPPED_CORPUS_DIR / "triage_archetype_reference.jsonl")

    source_path: Optional[Path] = None
    for cand in candidates:
        if os.path.lexists(str(cand)):
            source_path = cand
            break
    if source_path is None:
        raise FileNotFoundError(
            "triage_archetype_reference.jsonl was not found in shipped corpus directories."
        )

    _check_no_symlinks_or_loops(source_path, label="Triage Archetype Reference Corpus")
    lst = os.lstat(str(source_path))
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing symlink or non-regular triage archetype corpus: {source_path}")
    raw_text = source_path.read_bytes().decode("utf-8")

    buckets: Dict[str, List[Dict[str, Any]]] = {lbl: [] for lbl in TRIAGE_ARCHETYPE_LABELS}
    for line_no, raw_ln in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_ln.strip()
        if not stripped:
            continue
        obj = json.loads(stripped, parse_constant=_reject_nan_constant)
        rec = validate_corpus_record(obj, task="triage_archetype", index=line_no - 1, strict_prose=True)
        arch = str(rec.get("archetype") or "").strip()
        if arch not in buckets:
            lbls = rec.get("labels") or {}
            arch = next((lbl for lbl in TRIAGE_ARCHETYPE_LABELS if lbls.get(lbl)), "")
        if arch not in buckets:
            raise ValueError(f"Triage archetype record at line {line_no} has no valid positive archetype.")
        buckets[arch].append(rec)

    train_buckets: Dict[str, List[Dict[str, Any]]] = {}
    eval_buckets: Dict[str, List[Dict[str, Any]]] = {}
    for lbl in TRIAGE_ARCHETYPE_LABELS:
        rows = buckets[lbl]
        if len(rows) < 5:
            raise ValueError(
                f"Triage archetype '{lbl}' requires at least 5 labeled records, found {len(rows)}."
            )
        t_rows: List[Dict[str, Any]] = []
        e_rows: List[Dict[str, Any]] = []
        for idx, row in enumerate(rows):
            if idx % 5 == 4:
                e_rows.append(row)
            else:
                t_rows.append(row)
        train_buckets[lbl] = t_rows
        eval_buckets[lbl] = e_rows

    def _interleave(grouped: Mapping[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        max_len = max((len(v) for v in grouped.values()), default=0)
        for i in range(max_len):
            for lbl in TRIAGE_ARCHETYPE_LABELS:
                rows = grouped[lbl]
                if i < len(rows):
                    out.append(rows[i])
        return out

    return _interleave(train_buckets), _interleave(eval_buckets)


def _check_triage_archetype_scorecard_block(
    ta: Mapping[str, Any],
    *,
    failures: List[str],
    min_roc_auc: float = 0.90,
    min_pr_auc: float = 0.80,
    max_ece: float = 0.12,
    max_brier: float = 0.15,
    min_accuracy: float = 0.90,
    max_model_bytes: int = _MAX_CORE_MODEL_BYTES,
) -> None:
    ta_size = ta.get("size_bytes")
    if isinstance(ta_size, bool) or not isinstance(ta_size, int) or ta_size <= 0 or ta_size >= max_model_bytes:
        failures.append(f"triage_archetype_v1_core size_bytes={ta_size!r} violates 0 < size < {max_model_bytes}.")

    try:
        ta_roc = _require_finite_float(ta.get("macro_roc_auc"), name="triage_archetype.macro_roc_auc")
        ta_pr = _require_finite_float(ta.get("macro_pr_auc"), name="triage_archetype.macro_pr_auc")
        ta_ece = _require_finite_float(ta.get("macro_ece"), name="triage_archetype.macro_ece")
        ta_brier = _require_finite_float(ta.get("macro_brier_score"), name="triage_archetype.macro_brier_score")
        ta_acc = _require_finite_float(ta.get("accuracy"), name="triage_archetype.accuracy")
    except ValueError as exc:
        failures.append(str(exc))
    else:
        if ta_roc < min_roc_auc:
            failures.append(f"triage_archetype_v1_core macro_roc_auc={ta_roc:.6f} < {min_roc_auc:.2f}.")
        if ta_pr < min_pr_auc:
            failures.append(f"triage_archetype_v1_core macro_pr_auc={ta_pr:.6f} < {min_pr_auc:.2f}.")
        if ta_ece > max_ece:
            failures.append(f"triage_archetype_v1_core macro_ece={ta_ece:.6f} > {max_ece:.2f}.")
        if ta_brier > max_brier:
            failures.append(f"triage_archetype_v1_core macro_brier_score={ta_brier:.6f} > {max_brier:.2f}.")
        if ta_acc < min_accuracy:
            failures.append(f"triage_archetype_v1_core accuracy={ta_acc:.6f} < {min_accuracy:.2f}.")

    per_label = ta.get("per_label")
    if not isinstance(per_label, Mapping) or not per_label:
        failures.append("triage_archetype_v1_core missing 'per_label' metrics.")
    else:
        for lbl in TRIAGE_ARCHETYPE_LABELS:
            lmetrics = per_label.get(lbl)
            if not isinstance(lmetrics, Mapping):
                failures.append(f"triage_archetype_v1_core per_label missing '{lbl}'.")
                continue
            pos_c = lmetrics.get("positive_count")
            neg_c = lmetrics.get("negative_count")
            if isinstance(pos_c, bool) or not isinstance(pos_c, int) or pos_c < 1:
                failures.append(
                    f"triage_archetype_v1_core label '{lbl}' degenerate positive_count={pos_c!r} (must be >= 1)."
                )
            if isinstance(neg_c, bool) or not isinstance(neg_c, int) or neg_c < 1:
                failures.append(
                    f"triage_archetype_v1_core label '{lbl}' degenerate negative_count={neg_c!r} (must be >= 1)."
                )
            try:
                l_roc = _require_finite_float(
                    lmetrics.get("roc_auc"),
                    name=f"triage_archetype.per_label[{lbl!r}].roc_auc",
                )
            except ValueError as exc:
                failures.append(str(exc))
            else:
                if l_roc <= 0.5:
                    failures.append(
                        f"triage_archetype_v1_core label '{lbl}' degenerate roc_auc={l_roc:.6f} (must be > 0.5)."
                    )


def enforce_scorecard_quality_gates(
    scorecard: Mapping[str, Any],
    *,
    min_aci_roc_auc: float = 0.90,
    min_aci_pr_auc: float = 0.80,
    max_aci_ece: float = 0.12,
    max_aci_brier: float = 0.15,
    min_pre_kev_roc_auc: float = 0.90,
    min_pre_kev_pr_auc: float = 0.80,
    max_pre_kev_ece: float = 0.12,
    max_pre_kev_brier: float = 0.15,
    max_model_bytes: int = _MAX_CORE_MODEL_BYTES,
    shipped_corpus_dir: Optional[Union[Path, str]] = None,
    max_shipped_corpus_bytes: int = MAX_SHIPPED_CORPUS_BYTES,
) -> None:
    """
    Fail-closed regression & integrity quality gates (PHASE2-04) enforced BEFORE promoting
    retrained model artifacts or scorecards.
    """
    failures: List[str] = []
    models = scorecard.get("models")
    if not isinstance(models, Mapping):
        raise ValueError("Scorecard missing 'models' mapping.")

    # --- ACI@3.0 Core Quality Gates ---
    aci = models.get("aci_v3_core")
    if not isinstance(aci, Mapping):
        failures.append("Scorecard missing 'models.aci_v3_core'.")
    else:
        aci_size = aci.get("size_bytes")
        if isinstance(aci_size, bool) or not isinstance(aci_size, int) or aci_size <= 0 or aci_size >= max_model_bytes:
            failures.append(f"aci_v3_core size_bytes={aci_size!r} violates 0 < size < {max_model_bytes}.")

        try:
            aci_roc = _require_finite_float(aci.get("macro_roc_auc"), name="aci.macro_roc_auc")
            aci_pr = _require_finite_float(aci.get("macro_pr_auc"), name="aci.macro_pr_auc")
            aci_ece = _require_finite_float(aci.get("macro_ece"), name="aci.macro_ece")
            aci_brier = _require_finite_float(aci.get("macro_brier_score"), name="aci.macro_brier_score")
        except ValueError as exc:
            failures.append(str(exc))
        else:
            if aci_roc < min_aci_roc_auc:
                failures.append(f"aci_v3_core macro_roc_auc={aci_roc:.6f} < {min_aci_roc_auc:.2f}.")
            if aci_pr < min_aci_pr_auc:
                failures.append(f"aci_v3_core macro_pr_auc={aci_pr:.6f} < {min_aci_pr_auc:.2f}.")
            if aci_ece > max_aci_ece:
                failures.append(f"aci_v3_core macro_ece={aci_ece:.6f} > {max_aci_ece:.2f}.")
            if aci_brier > max_aci_brier:
                failures.append(f"aci_v3_core macro_brier_score={aci_brier:.6f} > {max_aci_brier:.2f}.")

        per_label = aci.get("per_label")
        if not isinstance(per_label, Mapping) or not per_label:
            failures.append("aci_v3_core missing 'per_label' metrics.")
        else:
            for lbl in ACI_ML_LABELS:
                lmetrics = per_label.get(lbl)
                if not isinstance(lmetrics, Mapping):
                    failures.append(f"aci_v3_core per_label missing '{lbl}'.")
                    continue
                pos_c = lmetrics.get("positive_count")
                neg_c = lmetrics.get("negative_count")
                if isinstance(pos_c, bool) or not isinstance(pos_c, int) or pos_c < 1:
                    failures.append(f"aci_v3_core label '{lbl}' degenerate positive_count={pos_c!r} (must be >= 1).")
                if isinstance(neg_c, bool) or not isinstance(neg_c, int) or neg_c < 1:
                    failures.append(f"aci_v3_core label '{lbl}' degenerate negative_count={neg_c!r} (must be >= 1).")
                try:
                    l_roc = _require_finite_float(lmetrics.get("roc_auc"), name=f"aci.per_label[{lbl!r}].roc_auc")
                except ValueError as exc:
                    failures.append(str(exc))
                else:
                    if l_roc <= 0.5:
                        failures.append(
                            f"aci_v3_core label '{lbl}' degenerate roc_auc={l_roc:.6f} (must be > 0.5)."
                        )

    # --- Pre-KEV v1 Core Quality Gates ---
    pk = models.get("pre_kev_v1_core")
    if not isinstance(pk, Mapping):
        failures.append("Scorecard missing 'models.pre_kev_v1_core'.")
    else:
        pk_size = pk.get("size_bytes")
        if isinstance(pk_size, bool) or not isinstance(pk_size, int) or pk_size <= 0 or pk_size >= max_model_bytes:
            failures.append(f"pre_kev_v1_core size_bytes={pk_size!r} violates 0 < size < {max_model_bytes}.")

        pos_c = pk.get("positive_count")
        neg_c = pk.get("negative_count")
        if isinstance(pos_c, bool) or not isinstance(pos_c, int) or pos_c < 1:
            failures.append(f"pre_kev_v1_core degenerate positive_count={pos_c!r} (must be >= 1).")
        if isinstance(neg_c, bool) or not isinstance(neg_c, int) or neg_c < 1:
            failures.append(f"pre_kev_v1_core degenerate negative_count={neg_c!r} (must be >= 1).")

        try:
            pk_roc = _require_finite_float(pk.get("roc_auc"), name="pre_kev.roc_auc")
            pk_pr = _require_finite_float(pk.get("pr_auc"), name="pre_kev.pr_auc")
            pk_ece = _require_finite_float(pk.get("ece"), name="pre_kev.ece")
            pk_brier = _require_finite_float(pk.get("brier_score"), name="pre_kev.brier_score")
        except ValueError as exc:
            failures.append(str(exc))
        else:
            if pk_roc <= 0.5:
                failures.append(f"pre_kev_v1_core degenerate roc_auc={pk_roc:.6f} (must be > 0.5).")
            if pk_roc < min_pre_kev_roc_auc:
                failures.append(f"pre_kev_v1_core roc_auc={pk_roc:.6f} < {min_pre_kev_roc_auc:.2f}.")
            if pk_pr < min_pre_kev_pr_auc:
                failures.append(f"pre_kev_v1_core pr_auc={pk_pr:.6f} < {min_pre_kev_pr_auc:.2f}.")
            if pk_ece > max_pre_kev_ece:
                failures.append(f"pre_kev_v1_core ece={pk_ece:.6f} > {max_pre_kev_ece:.2f}.")
            if pk_brier > max_pre_kev_brier:
                failures.append(f"pre_kev_v1_core brier_score={pk_brier:.6f} > {max_pre_kev_brier:.2f}.")

    # --- Triage Archetype v1 Core Quality Gates (when present in scorecard) ---
    ta = models.get("triage_archetype_v1_core")
    if ta is not None:
        if not isinstance(ta, Mapping):
            failures.append("Scorecard 'models.triage_archetype_v1_core' must be a mapping.")
        else:
            _check_triage_archetype_scorecard_block(
                ta,
                failures=failures,
                max_model_bytes=max_model_bytes,
            )

    # --- Shipped Reference Corpus Integrity, Budget & Mode Gates ---
    if shipped_corpus_dir is not None:
        sc_dir = Path(shipped_corpus_dir)
        if sc_dir.exists():
            try:
                manifest = get_shipped_corpus_manifest(corpus_dir=sc_dir)
                tot_bytes = int(manifest["total_bytes"])
                if tot_bytes > max_shipped_corpus_bytes:
                    failures.append(
                        f"Shipped corpus total_bytes={tot_bytes} > {max_shipped_corpus_bytes}."
                    )
                load_shipped_corpus("aci", corpus_dir=sc_dir)
                load_shipped_corpus("pre_kev", corpus_dir=sc_dir)
                ta_corpus_path = sc_dir / "triage_archetype_reference.jsonl"
                has_ta_corpus = os.path.lexists(str(ta_corpus_path))
                if has_ta_corpus:
                    load_shipped_corpus("triage_archetype", corpus_dir=sc_dir)
                if os.name != "nt":
                    check_names = ["corpus_manifest.json", *sorted(manifest["files"].keys())]
                    if has_ta_corpus and "triage_archetype_reference.jsonl" not in check_names:
                        check_names.append("triage_archetype_reference.jsonl")
                    for fname in check_names:
                        fp = sc_dir / fname
                        st = os.lstat(fp)
                        if stat.S_ISLNK(st.st_mode):
                            failures.append(f"Shipped corpus file '{fname}' is a symlink.")
                        else:
                            mode = stat.S_IMODE(st.st_mode)
                            if mode != 0o644:
                                failures.append(
                                    f"Shipped corpus file '{fname}' has mode {oct(mode)}, expected 0o644."
                                )
            except Exception as exc:
                failures.append(f"Shipped corpus verification failed: {exc}")

    if failures:
        raise ValueError("ML quality gates failed:\n  - " + "\n  - ".join(failures))


def train_and_export_triage_archetype(
    *,
    models_dir: Union[Path, str] = _MODELS_DIR,
    backend: str = "pure_python",
    shipped_corpus_dir: Optional[Union[Path, str]] = _DEFAULT_SHIPPED_CORPUS_DIR,
) -> Dict[str, Any]:
    """Train, calibrate, sign, quality-gate, and atomically export `triage_archetype_v1_core.json`."""
    models_dir_p = Path(models_dir)
    _check_no_symlinks_or_loops(models_dir_p, label="ML Models Directory")
    _mkdir_with_mode(models_dir_p, 0o755, label="ML Models Directory")

    resolved_ship_dir = Path(shipped_corpus_dir) if shipped_corpus_dir is not None else None
    ta_train, ta_eval = _load_triage_archetype_train_eval_split(resolved_ship_dir)
    ta_path = models_dir_p / "triage_archetype_v1_core.json"

    with tempfile.TemporaryDirectory(prefix=".vpp-train-triage-", dir=models_dir_p) as stage_raw:
        stage_dir = Path(stage_raw)
        staged_ta = stage_dir / "triage_archetype_v1_core.json"
        ta_res = train_ml_model(
            ta_train,
            task="triage_archetype",
            model_id="triage_archetype_v1_core",
            labels=TRIAGE_ARCHETYPE_LABELS,
            version="1.0.0",
            l2_reg=0.004,
            max_iter=350,
            max_features_per_label=300,
            backend=backend,
            output_path=staged_ta,
        )
        _verify_model_weight_namespaces(ta_res["payload"], model_label="triage_archetype_v1_core")
        ta_size = staged_ta.stat().st_size
        if ta_size >= _MAX_CORE_MODEL_BYTES:
            raise RuntimeError(
                f"triage_archetype_v1_core.json size {ta_size} >= {_MAX_CORE_MODEL_BYTES} bytes."
            )
        ta_eval_metrics = evaluate_triage_archetype_corpus(
            ta_eval,
            model_path=staged_ta,
            provider="core",
        )
        ta_entry: Dict[str, Any] = {
            "model_id": "triage_archetype_v1_core",
            "version": "1.0.0",
            "artifact_path": "src/vulnparse_pin/resources/models/triage_archetype_v1_core.json",
            "size_bytes": ta_size,
            "sha256": ta_eval_metrics["model_sha256"],
            "train_samples": ta_res["train_samples"],
            "calibration_samples": ta_res["calibration_samples"],
            "eval_samples": ta_eval_metrics["sample_count"],
            "accuracy": ta_eval_metrics["accuracy"],
            "macro_roc_auc": ta_eval_metrics["macro_roc_auc"],
            "macro_pr_auc": ta_eval_metrics["macro_pr_auc"],
            "macro_brier_score": ta_eval_metrics["macro_brier_score"],
            "macro_ece": ta_eval_metrics["macro_ece"],
            "per_label": ta_eval_metrics["per_label"],
        }
        gate_failures: List[str] = []
        _check_triage_archetype_scorecard_block(
            ta_entry,
            failures=gate_failures,
            max_model_bytes=_MAX_CORE_MODEL_BYTES,
        )
        if gate_failures:
            raise ValueError("Triage archetype ML quality gates failed:\n  - " + "\n  - ".join(gate_failures))

        staged_pairs = (
            (staged_ta, ta_path),
            (Path(f"{staged_ta}.sig.json"), Path(f"{ta_path}.sig.json")),
        )
        _snapshot_and_promote_pairs(
            staged_pairs,
            stage_dir=stage_dir,
            file_mode=0o644,
            label_prefix="ML Model Artifact",
        )
    return ta_entry


def train_and_export_all(
    *,
    models_dir: Union[Path, str] = _MODELS_DIR,
    scorecard_path: Union[Path, str] = _SCORECARD_PATH,
    backend: str = "pure_python",
    corpus_dir: Optional[Union[Path, str]] = _DEFAULT_CORPUS_DIR,
    shipped_corpus_dir: Optional[Union[Path, str]] = _DEFAULT_SHIPPED_CORPUS_DIR,
) -> Dict[str, Any]:
    """Train, calibrate, sign, quality-gate, and atomically export bundled ACI@3.0, Pre-KEV v1, and Triage Archetype v1 models."""
    models_dir_p = Path(models_dir)
    scorecard_path_p = Path(scorecard_path)
    _check_no_symlinks_or_loops(models_dir_p, label="ML Models Directory")
    _check_no_symlinks_or_loops(scorecard_path_p.parent, label="ML Scorecard Directory")
    _check_no_symlinks_or_loops(scorecard_path_p, label="ML Scorecard JSON")
    _mkdir_with_mode(models_dir_p, 0o755, label="ML Models Directory")
    _mkdir_with_mode(scorecard_path_p.parent, 0o755, label="ML Scorecard Directory")

    corpus_manifest_sha256: Optional[str] = None
    corpus_mode = "synthetic_fallback"
    resolved_corpus_dir = Path(corpus_dir) if corpus_dir is not None else None
    if resolved_corpus_dir is not None and _corpus_dir_has_complete_splits(resolved_corpus_dir):
        (
            aci_train,
            aci_eval,
            pre_kev_train,
            pre_kev_eval,
            corpus_manifest_sha256,
            corpus_mode,
        ) = _load_verified_corpus_splits(resolved_corpus_dir)
    else:
        aci_train = _make_aci_corpus(seed=20261, count=680)
        aci_eval = _make_aci_corpus(seed=20262, count=255)
        pre_kev_train = _make_pre_kev_corpus(seed=20263, count=600)
        pre_kev_eval = _make_pre_kev_corpus(seed=20264, count=250)

    resolved_ship_dir = Path(shipped_corpus_dir) if shipped_corpus_dir is not None else None
    shipped_corpus_bytes: Optional[int] = None
    shipped_corpus_manifest_sha256: Optional[str] = None
    if resolved_ship_dir is not None and resolved_ship_dir.exists():
        ship_manifest = get_shipped_corpus_manifest(corpus_dir=resolved_ship_dir)
        shipped_corpus_bytes = int(ship_manifest["total_bytes"])
        shipped_corpus_manifest_sha256 = str(ship_manifest["manifest_sha256"])

    ta_train, ta_eval = _load_triage_archetype_train_eval_split(resolved_ship_dir)

    aci_path = models_dir_p / "aci_v3_core.json"
    pre_kev_path = models_dir_p / "pre_kev_v1_core.json"
    ta_path = models_dir_p / "triage_archetype_v1_core.json"

    # Stage all model artifacts & signatures inside an ephemeral directory so mid-way
    # training/size-cap/eval/quality-gate failures never leave partial or 0o600 files in models_dir.
    with tempfile.TemporaryDirectory(prefix=".vpp-train-stage-", dir=models_dir_p) as stage_raw:
        stage_dir = Path(stage_raw)
        staged_aci = stage_dir / "aci_v3_core.json"
        staged_pre_kev = stage_dir / "pre_kev_v1_core.json"
        staged_ta = stage_dir / "triage_archetype_v1_core.json"

        aci_res = train_ml_model(
            aci_train,
            task="aci_capabilities",
            model_id="aci_v3_core",
            labels=ACI_ML_LABELS,
            version="3.0.0",
            l2_reg=0.004,
            max_iter=350,
            max_features_per_label=350,
            backend=backend,
            output_path=staged_aci,
        )
        pre_kev_res = train_ml_model(
            pre_kev_train,
            task="pre_kev_breakout",
            model_id="pre_kev_v1_core",
            labels=PRE_KEV_LABELS,
            version="1.0.0",
            l2_reg=0.004,
            max_iter=350,
            max_features_per_label=350,
            backend=backend,
            output_path=staged_pre_kev,
        )
        ta_res = train_ml_model(
            ta_train,
            task="triage_archetype",
            model_id="triage_archetype_v1_core",
            labels=TRIAGE_ARCHETYPE_LABELS,
            version="1.0.0",
            l2_reg=0.004,
            max_iter=350,
            max_features_per_label=300,
            backend=backend,
            output_path=staged_ta,
        )

        _verify_model_weight_namespaces(aci_res["payload"], model_label="aci_v3_core")
        _verify_model_weight_namespaces(pre_kev_res["payload"], model_label="pre_kev_v1_core")
        _verify_model_weight_namespaces(ta_res["payload"], model_label="triage_archetype_v1_core")

        aci_size = staged_aci.stat().st_size
        pk_size = staged_pre_kev.stat().st_size
        ta_size = staged_ta.stat().st_size
        if aci_size >= _MAX_CORE_MODEL_BYTES:
            raise RuntimeError(f"aci_v3_core.json size {aci_size} >= {_MAX_CORE_MODEL_BYTES} bytes.")
        if pk_size >= _MAX_CORE_MODEL_BYTES:
            raise RuntimeError(f"pre_kev_v1_core.json size {pk_size} >= {_MAX_CORE_MODEL_BYTES} bytes.")
        if ta_size >= _MAX_CORE_MODEL_BYTES:
            raise RuntimeError(
                f"triage_archetype_v1_core.json size {ta_size} >= {_MAX_CORE_MODEL_BYTES} bytes."
            )

        aci_eval_metrics = evaluate_ml_corpus(aci_eval, model="aci", model_path=staged_aci, provider="core")
        pk_eval_metrics = evaluate_ml_corpus(pre_kev_eval, model="pre_kev", model_path=staged_pre_kev, provider="core")
        ta_eval_metrics = evaluate_triage_archetype_corpus(ta_eval, model_path=staged_ta, provider="core")

        scorecard: Dict[str, Any] = {
            "schema_version": 1,
            "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "training_backend": aci_res["backend"],
            "corpus_mode": corpus_mode,
            "corpus_manifest_sha256": corpus_manifest_sha256,
            "shipped_corpus_bytes": shipped_corpus_bytes,
            "shipped_corpus_manifest_sha256": shipped_corpus_manifest_sha256,
            "models": {
                "aci_v3_core": {
                    "model_id": "aci_v3_core",
                    "version": "3.0.0",
                    "artifact_path": "src/vulnparse_pin/resources/models/aci_v3_core.json",
                    "size_bytes": aci_size,
                    "sha256": aci_eval_metrics["model_sha256"],
                    "train_samples": aci_res["train_samples"],
                    "calibration_samples": aci_res["calibration_samples"],
                    "eval_samples": aci_eval_metrics["sample_count"],
                    "macro_roc_auc": aci_eval_metrics["macro_roc_auc"],
                    "macro_pr_auc": aci_eval_metrics["macro_pr_auc"],
                    "macro_brier_score": aci_eval_metrics["macro_brier_score"],
                    "macro_ece": aci_eval_metrics["macro_ece"],
                    "per_label": aci_eval_metrics["per_label"],
                },
                "pre_kev_v1_core": {
                    "model_id": "pre_kev_v1_core",
                    "version": "1.0.0",
                    "artifact_path": "src/vulnparse_pin/resources/models/pre_kev_v1_core.json",
                    "size_bytes": pk_size,
                    "sha256": pk_eval_metrics["model_sha256"],
                    "train_samples": pre_kev_res["train_samples"],
                    "calibration_samples": pre_kev_res["calibration_samples"],
                    "eval_samples": pk_eval_metrics["sample_count"],
                    "roc_auc": pk_eval_metrics["roc_auc"],
                    "pr_auc": pk_eval_metrics["pr_auc"],
                    "brier_score": pk_eval_metrics["brier_score"],
                    "ece": pk_eval_metrics["ece"],
                    "positive_count": pk_eval_metrics["positive_count"],
                    "negative_count": pk_eval_metrics["negative_count"],
                },
                "triage_archetype_v1_core": {
                    "model_id": "triage_archetype_v1_core",
                    "version": "1.0.0",
                    "artifact_path": "src/vulnparse_pin/resources/models/triage_archetype_v1_core.json",
                    "size_bytes": ta_size,
                    "sha256": ta_eval_metrics["model_sha256"],
                    "train_samples": ta_res["train_samples"],
                    "calibration_samples": ta_res["calibration_samples"],
                    "eval_samples": ta_eval_metrics["sample_count"],
                    "accuracy": ta_eval_metrics["accuracy"],
                    "macro_roc_auc": ta_eval_metrics["macro_roc_auc"],
                    "macro_pr_auc": ta_eval_metrics["macro_pr_auc"],
                    "macro_brier_score": ta_eval_metrics["macro_brier_score"],
                    "macro_ece": ta_eval_metrics["macro_ece"],
                    "per_label": ta_eval_metrics["per_label"],
                },
            },
        }

        # Enforce hard regression & shipped-corpus gates BEFORE promoting staged artifacts!
        enforce_scorecard_quality_gates(
            scorecard,
            shipped_corpus_dir=resolved_ship_dir,
        )

        # Bundled repository model assets must be world-readable (0o644, never world-writable)
        # so non-root container builds (e.g. USER 10001:10001) can read packaged model files,
        # while runtime write_signed_model_artifact() keeps 0o600 for user-trained custom models.
        # Promote all 6 model files + scorecard transactionally: any mid-loop os.replace() or
        # scorecard write failure rolls back overwritten artifacts and removes newly created ones.
        staged_pairs = (
            (staged_aci, aci_path),
            (Path(f"{staged_aci}.sig.json"), Path(f"{aci_path}.sig.json")),
            (staged_pre_kev, pre_kev_path),
            (Path(f"{staged_pre_kev}.sig.json"), Path(f"{pre_kev_path}.sig.json")),
            (staged_ta, ta_path),
            (Path(f"{staged_ta}.sig.json"), Path(f"{ta_path}.sig.json")),
        )
        snapshots, promoted_indices = _snapshot_and_promote_pairs(
            staged_pairs,
            stage_dir=stage_dir,
            file_mode=0o644,
            label_prefix="ML Model Artifact",
        )
        try:
            if os.name != "nt":
                if not scorecard_path_p.parent.is_symlink():
                    os.chmod(scorecard_path_p.parent, 0o755)

            with open_for_write_non_pfh(
                scorecard_path_p,
                label="ML Scorecard JSON",
                encoding="utf-8",
                file_mode=0o644,
                dir_mode=0o755,
            ) as fh:
                json.dump(scorecard, fh, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True)
                fh.write("\n")
        except BaseException:
            _rollback_promoted_pairs(snapshots, promoted_indices, fallback_mode=0o644)
            raise

    return scorecard


def _parse_cli_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic pure-Python trainer, calibrator, signer, and quality gate for VulnParse-Pin ML models."
    )
    parser.add_argument("--models-dir", default=str(_MODELS_DIR), help="Output directory for signed model artifacts.")
    parser.add_argument("--scorecard-path", default=str(_SCORECARD_PATH), help="Output path for scorecard.json.")
    parser.add_argument("--corpus-dir", default=str(_DEFAULT_CORPUS_DIR), help="Directory containing harvested splits.")
    parser.add_argument(
        "--shipped-corpus-dir",
        default=str(_DEFAULT_SHIPPED_CORPUS_DIR),
        help="Directory containing packaged shipped reference corpus.",
    )
    parser.add_argument(
        "--backend",
        default="pure_python",
        choices=("pure_python", "auto", "sklearn"),
        help="Training backend (default: pure_python for deterministic builds).",
    )
    parser.add_argument(
        "--only-triage-archetype",
        action="store_true",
        help="Train and export only triage_archetype_v1_core.json without rewriting other core models.",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    cli_args = _parse_cli_args()
    if cli_args.only_triage_archetype:
        result = train_and_export_triage_archetype(
            models_dir=Path(cli_args.models_dir),
            backend=cli_args.backend,
            shipped_corpus_dir=Path(cli_args.shipped_corpus_dir) if cli_args.shipped_corpus_dir else None,
        )
    else:
        result = train_and_export_all(
            models_dir=Path(cli_args.models_dir),
            scorecard_path=Path(cli_args.scorecard_path),
            backend=cli_args.backend,
            corpus_dir=Path(cli_args.corpus_dir) if cli_args.corpus_dir else None,
            shipped_corpus_dir=Path(cli_args.shipped_corpus_dir) if cli_args.shipped_corpus_dir else None,
        )
    print(json.dumps(result, indent=2, sort_keys=True))
