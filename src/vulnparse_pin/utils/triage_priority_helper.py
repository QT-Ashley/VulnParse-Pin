# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

import math

from vulnparse_pin.core.classes.dataclass import TriageConfig


def _require_finite_number(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite numeric value (got {type(value).__name__}).")
    coerced = float(value)
    if not math.isfinite(coerced):
        raise ValueError(f"{name} must be finite (got {value!r}).")
    return coerced


def determine_triage_priority(
    raw_score: float,
    severity: str,
    epss_score: float,
    cisa_kev: bool,
    exploit_available: bool,
    cfg: TriageConfig
) -> str:
    """
    Compute triage priority based on:
    - raw_score: numeric base (e.g. CVSS or fallback)
    - severity: original severity level
    - epss_score: EPSS probability
    - cisa_kev: on CISA Known Exploited Vuln List
    - exploit_available: any exploit detected
    - cfg: thresholds/toggles for profiles
    """
    score = _require_finite_number(raw_score, "raw_score")
    epss = _require_finite_number(epss_score, "epss_score")
    critical_score = _require_finite_number(cfg.critical_score, "cfg.critical_score")
    high_epss_score = _require_finite_number(cfg.high_epss_score, "cfg.high_epss_score")
    exploit_floor_score = _require_finite_number(cfg.exploit_floor_score, "cfg.exploit_floor_score")

    # 1) Override to Critical on KEV
    if cisa_kev:
        return "Critical"

    # 2) Use exploit to bump raw_score if missing CVSS
    if score == 0.0 and exploit_available:
        score = max(exploit_floor_score, score)

    # 3) Critical by raw score
    if score >= critical_score:
        return "Critical"

    # 4) Critical by High severity + EPSS
    if severity == "High" and epss >= high_epss_score:
        return "Critical"

    # 5) Warning Level
    if score >= 7.0 or (exploit_available and score >= exploit_floor_score):
        return "High"

    # 6) Everything else is Medium or below
    if score >= 4.0:
        return "Medium"

    return "Low"