# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deterministic offline training, Platt calibration, and signing for v2.1 ML models."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import random
import tempfile
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from vulnparse_pin.ml import (
    ACI_ML_LABELS,
    PRE_KEV_LABELS,
    evaluate_ml_corpus,
    train_ml_model,
)
from vulnparse_pin.ml.aci_model import build_aci_text_and_features
from vulnparse_pin.ml.pre_kev import build_pre_kev_features, compute_epss_velocity
from vulnparse_pin.storage.db import open_for_write_non_pfh

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MODELS_DIR = _REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models"
_SCORECARD_PATH = _REPO_ROOT / "benchmarks" / "ml" / "scorecard.json"

_MAX_CORE_MODEL_BYTES = 200 * 1024  # < 200 KB budget (strictly under 2 MB cap)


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


def _mkdir_with_mode(path: Path, mode: int = 0o755) -> None:
    """Create missing directory components and set explicit POSIX mode on every newly created parent."""
    missing: List[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for seg in reversed(missing):
        seg.mkdir(exist_ok=True)
        if os.name != "nt" and not seg.is_symlink():
            os.chmod(seg, mode)
    if os.name != "nt" and path.exists() and not path.is_symlink():
        os.chmod(path, mode)


def train_and_export_all(
    *,
    models_dir: Path = _MODELS_DIR,
    scorecard_path: Path = _SCORECARD_PATH,
    backend: str = "auto",
) -> Dict[str, Any]:
    """Train, calibrate, sign, and evaluate bundled ACI@3.0 and Pre-KEV v1 models."""
    _mkdir_with_mode(models_dir, 0o755)
    _mkdir_with_mode(scorecard_path.parent, 0o755)

    aci_train = _make_aci_corpus(seed=20261, count=680)
    aci_eval = _make_aci_corpus(seed=20262, count=255)

    pre_kev_train = _make_pre_kev_corpus(seed=20263, count=600)
    pre_kev_eval = _make_pre_kev_corpus(seed=20264, count=250)

    aci_path = models_dir / "aci_v3_core.json"
    pre_kev_path = models_dir / "pre_kev_v1_core.json"

    # Stage both model artifacts & signatures inside an ephemeral directory so mid-way
    # training/size-cap/eval failures never leave partial or 0o600 files in models_dir.
    with tempfile.TemporaryDirectory(prefix=".vpp-train-stage-", dir=models_dir) as stage_raw:
        stage_dir = Path(stage_raw)
        staged_aci = stage_dir / "aci_v3_core.json"
        staged_pre_kev = stage_dir / "pre_kev_v1_core.json"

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

        aci_size = staged_aci.stat().st_size
        pk_size = staged_pre_kev.stat().st_size
        if aci_size >= _MAX_CORE_MODEL_BYTES:
            raise RuntimeError(f"aci_v3_core.json size {aci_size} >= {_MAX_CORE_MODEL_BYTES} bytes.")
        if pk_size >= _MAX_CORE_MODEL_BYTES:
            raise RuntimeError(f"pre_kev_v1_core.json size {pk_size} >= {_MAX_CORE_MODEL_BYTES} bytes.")

        aci_eval_metrics = evaluate_ml_corpus(aci_eval, model="aci", model_path=staged_aci, provider="core")
        pk_eval_metrics = evaluate_ml_corpus(pre_kev_eval, model="pre_kev", model_path=staged_pre_kev, provider="core")

        # Bundled repository model assets must be world-readable (0o644, never world-writable)
        # so non-root container builds (e.g. USER 10001:10001) can read packaged model files,
        # while runtime write_signed_model_artifact() keeps 0o600 for user-trained custom models.
        staged_pairs = (
            (staged_aci, aci_path),
            (Path(f"{staged_aci}.sig.json"), Path(f"{aci_path}.sig.json")),
            (staged_pre_kev, pre_kev_path),
            (Path(f"{staged_pre_kev}.sig.json"), Path(f"{pre_kev_path}.sig.json")),
        )
        for src_p, dst_p in staged_pairs:
            if os.name != "nt" and not src_p.is_symlink():
                os.chmod(src_p, 0o644)
            os.replace(src_p, dst_p)

    scorecard: Dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "training_backend": aci_res["backend"],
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
        },
    }

    if os.name != "nt":
        if not scorecard_path.parent.is_symlink():
            os.chmod(scorecard_path.parent, 0o755)

    with open_for_write_non_pfh(
        scorecard_path,
        label="ML Scorecard JSON",
        encoding="utf-8",
        file_mode=0o644,
        dir_mode=0o755,
    ) as fh:
        json.dump(scorecard, fh, indent=2, sort_keys=True)
        fh.write("\n")

    return scorecard


if __name__ == "__main__":
    result = train_and_export_all()
    print(json.dumps(result, indent=2))
