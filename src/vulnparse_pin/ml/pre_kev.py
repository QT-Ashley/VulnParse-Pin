# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""EPSS velocity engine and Pre-KEV breakout detector."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from vulnparse_pin.ml.calibration import _require_finite_float, logit
from vulnparse_pin.ml.distilled import DistilledLinearModel
from vulnparse_pin.ml.registry import LoadedModelArtifact, load_signed_model

PRE_KEV_LABELS: Tuple[str, ...] = ("pre_kev",)


@dataclass(frozen=True)
class EPSSVelocityMetrics:
    """Trailing EPSS score trajectory metrics for a CVE."""

    epss_score: Optional[float]
    epss_percentile: Optional[float]
    epss_delta_7d: Optional[float]
    epss_delta_30d: Optional[float]
    epss_slope: Optional[float]
    observation_count: int
    latest_date: Optional[str]


@dataclass(frozen=True)
class PreKEVPrediction:
    """Pre-KEV breakout prediction with interpretable reasons and velocity metrics."""

    pre_kev_score: Optional[float]
    pre_kev_flag: bool
    pre_kev_reasons: List[str]
    attributions: List[Dict[str, Any]]
    velocity: EPSSVelocityMetrics
    model_id: Optional[str]
    model_sha256: Optional[str]
    provider: Optional[str]


def _parse_obs_date(raw: Optional[str]) -> Optional[date]:
    if not raw:
        return None
    s = str(raw).strip()
    if len(s) >= 10 and s[4] == "-" and s[7] == "-":
        try:
            return date.fromisoformat(s[:10])
        except ValueError:
            return None
    try:
        iso = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        return datetime.fromisoformat(iso).date()
    except ValueError:
        return None


def _clamp_prob(val: Optional[float]) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    if f > 1.0:
        f = f / 100.0
    return min(max(f, 0.0), 1.0)


def _interpolate_or_delta(
    points: Sequence[Tuple[date, float, Optional[float]]],
    cur_date: date,
    cur_score: float,
    target_days: int,
) -> float:
    prior = [(d, s) for d, s, _ in points if d < cur_date]
    if not prior:
        return 0.0

    # Prefer observation in [target_days - 2, target_days + 3] closest to target_days
    near = [
        (d, s)
        for d, s in prior
        if max(1, target_days - 2) <= (cur_date - d).days <= (target_days + 3)
    ]
    if near:
        _, ref_s = min(near, key=lambda item: (abs((cur_date - item[0]).days - target_days), item[0]))
        return round(cur_score - ref_s, 6)

    # Check if points bracket (cur_date - target_days) for clean linear interpolation
    older = [(d, s) for d, s in prior if (cur_date - d).days > target_days]
    newer = [(d, s) for d, s in prior if 0 < (cur_date - d).days < target_days]
    if older and not newer:
        d0, s0 = max(older, key=lambda item: item[0])
        span = float((cur_date - d0).days)
        if span <= float(max(35, target_days * 3)):
            frac = float(target_days) / span
            return round((cur_score - s0) * frac, 6)
        return round(cur_score - s0, 6)

    if older and newer:
        d_left, s_left = max(older, key=lambda item: item[0])
        d_right, s_right = min(newer, key=lambda item: item[0])
        span = float((d_right - d_left).days)
        if span > 0:
            target_d = cur_date.toordinal() - target_days
            t = float(target_d - d_left.toordinal()) / span
            interp_s = s_left + t * (s_right - s_left)
            return round(cur_score - interp_s, 6)

    # All prior observations are within < target_days; take earliest observation in window
    _, earliest_s = min(prior, key=lambda item: item[0])
    return round(cur_score - earliest_s, 6)


def compute_epss_velocity(
    history: Sequence[Tuple[str, float, Optional[float]]],
    *,
    current_score: Optional[float] = None,
    current_percentile: Optional[float] = None,
    current_date: Optional[str] = None,
) -> EPSSVelocityMetrics:
    """
    Compute 7d/30d EPSS deltas and trailing log-odds OLS velocity slope (per day).
    """
    by_day: Dict[date, Tuple[float, Optional[float]]] = {}
    for raw_date, raw_score, raw_pct in history:
        d = _parse_obs_date(raw_date)
        s = _clamp_prob(raw_score)
        if d is None or s is None:
            continue
        p = _clamp_prob(raw_pct)
        by_day[d] = (s, p)

    cur_s_clamped = _clamp_prob(current_score)
    cur_p_clamped = _clamp_prob(current_percentile)
    if cur_s_clamped is not None:
        cur_d = _parse_obs_date(current_date)
        if cur_d is None:
            if by_day:
                max_hist_d = max(by_day)
                today_d = datetime.now(timezone.utc).date()
                cur_d = today_d if today_d >= max_hist_d else max_hist_d
            else:
                cur_d = datetime.now(timezone.utc).date()
        prev_pct = by_day.get(cur_d, (cur_s_clamped, None))[1]
        by_day[cur_d] = (cur_s_clamped, cur_p_clamped if cur_p_clamped is not None else prev_pct)

    if not by_day:
        return EPSSVelocityMetrics(
            epss_score=None,
            epss_percentile=cur_p_clamped,
            epss_delta_7d=None,
            epss_delta_30d=None,
            epss_slope=None,
            observation_count=0,
            latest_date=None,
        )

    ordered = sorted((d, vals[0], vals[1]) for d, vals in by_day.items())
    latest_d, latest_s, latest_p = ordered[-1]
    if cur_p_clamped is not None:
        latest_p = cur_p_clamped

    if len(ordered) == 1:
        return EPSSVelocityMetrics(
            epss_score=round(latest_s, 6),
            epss_percentile=round(latest_p, 6) if latest_p is not None else None,
            epss_delta_7d=0.0,
            epss_delta_30d=0.0,
            epss_slope=0.0,
            observation_count=1,
            latest_date=latest_d.isoformat(),
        )

    delta_7d = _interpolate_or_delta(ordered, latest_d, latest_s, 7)
    delta_30d = _interpolate_or_delta(ordered, latest_d, latest_s, 30)

    # Trailing OLS slope of log-odds over up to 30 days (fallback to up to 90 days if sparse)
    window_pts = [pt for pt in ordered if (latest_d - pt[0]).days <= 30]
    if len(window_pts) < 2:
        window_pts = [pt for pt in ordered if (latest_d - pt[0]).days <= 90]
    if len(window_pts) < 2:
        window_pts = ordered[-2:]

    t0 = window_pts[0][0]
    ts = [float((d - t0).days) for d, _, _ in window_pts]
    ys = [logit(s, eps=1e-5) for _, s, _ in window_pts]
    n_w = float(len(ts))
    t_mean = sum(ts) / n_w
    y_mean = sum(ys) / n_w
    denom = sum((t - t_mean) ** 2 for t in ts)
    if denom > 1e-9:
        numer = sum((t - t_mean) * (y - y_mean) for t, y in zip(ts, ys))
        slope = round(numer / denom, 6)
    else:
        slope = 0.0

    return EPSSVelocityMetrics(
        epss_score=round(latest_s, 6),
        epss_percentile=round(latest_p, 6) if latest_p is not None else None,
        epss_delta_7d=delta_7d,
        epss_delta_30d=delta_30d,
        epss_slope=slope,
        observation_count=len(ordered),
        latest_date=latest_d.isoformat(),
    )


def _safe_finite_float(
    val: Optional[float],
    *,
    default: float = 0.0,
    lo: Optional[float] = None,
    hi: Optional[float] = None,
) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    if lo is not None and f < lo:
        f = lo
    if hi is not None and f > hi:
        f = hi
    return f


def build_pre_kev_features(
    *,
    velocity: EPSSVelocityMetrics,
    cvss_score: Optional[float] = None,
    verified_exploit: bool = False,
    heuristic_exploit: bool = False,
    has_advisory: bool = False,
    cwes: Sequence[str] = (),
    text: str = "",
) -> Tuple[str, Dict[str, float], Tuple[str, ...]]:
    """Build deterministic features for Pre-KEV breakout scoring."""
    epss_s = _safe_finite_float(velocity.epss_score, default=0.0, lo=0.0, hi=1.0)
    epss_p = _safe_finite_float(velocity.epss_percentile, default=0.0, lo=0.0, hi=1.0)
    d7 = _safe_finite_float(velocity.epss_delta_7d, default=0.0, lo=-1.0, hi=1.0)
    d30 = _safe_finite_float(velocity.epss_delta_30d, default=0.0, lo=-1.0, hi=1.0)
    slope = _safe_finite_float(velocity.epss_slope, default=0.0, lo=-3.0, hi=3.0)

    # Map clipped logit [-11.5129, 11.5129] -> [0.0, 1.0]
    has_epss = (
        velocity.epss_score is not None
        and not isinstance(velocity.epss_score, bool)
        and math.isfinite(float(velocity.epss_score))
    )
    log_odds_norm = (logit(epss_s, eps=1e-5) + 11.512925) / 23.025851 if has_epss else 0.0
    cvss_val = _safe_finite_float(cvss_score, default=0.0, lo=0.0, hi=10.0)
    cvss_norm = min(max(cvss_val / 10.0, 0.0), 1.0)

    numeric: Dict[str, float] = {
        "epss_score": round(epss_s, 6),
        "epss_percentile": round(epss_p, 6),
        "epss_log_odds_norm": round(min(max(log_odds_norm, 0.0), 1.0), 6),
        "epss_delta_7d": round(max(-1.0, min(1.0, d7)), 6),
        "epss_delta_30d": round(max(-1.0, min(1.0, d30)), 6),
        "epss_slope": round(slope, 6),
        "cvss_norm": round(cvss_norm, 6),
    }
    if verified_exploit:
        numeric["verified_exploit"] = 1.0
    if heuristic_exploit:
        numeric["heuristic_exploit"] = 1.0
    if has_advisory:
        numeric["has_advisory"] = 1.0
    if d7 >= 0.05 or slope >= 0.15:
        numeric["velocity_surge"] = 1.0
    if epss_s >= 0.10:
        numeric["high_epss"] = 1.0

    structured = tuple(
        dict.fromkeys(str(c).strip().lower() for c in cwes if c and str(c).strip())
    )
    return str(text or ""), numeric, structured


def _format_pre_kev_reason(
    feature: str,
    contribution: float,
    direction: str,
    *,
    velocity: EPSSVelocityMetrics,
    cvss_score: Optional[float],
    verified_exploit: bool,
    heuristic_exploit: bool,
) -> str:
    sign_c = f"{contribution:+.3f}"
    if feature == "num:epss_delta_7d":
        val = _safe_finite_float(velocity.epss_delta_7d, default=0.0, lo=-1.0, hi=1.0)
        return f"epss_delta_7d={val:+.4f} ({direction}, contrib={sign_c})"
    if feature == "num:epss_delta_30d":
        val = _safe_finite_float(velocity.epss_delta_30d, default=0.0, lo=-1.0, hi=1.0)
        return f"epss_delta_30d={val:+.4f} ({direction}, contrib={sign_c})"
    if feature == "num:epss_slope":
        val = _safe_finite_float(velocity.epss_slope, default=0.0, lo=-3.0, hi=3.0)
        return f"epss_slope={val:+.4f}/day ({direction}, contrib={sign_c})"
    if feature == "num:epss_score":
        val = _safe_finite_float(velocity.epss_score, default=0.0, lo=0.0, hi=1.0)
        return f"epss_score={val:.4f} ({direction}, contrib={sign_c})"
    if feature == "num:epss_percentile":
        val = _safe_finite_float(velocity.epss_percentile, default=0.0, lo=0.0, hi=1.0)
        return f"epss_percentile={val:.4f} ({direction}, contrib={sign_c})"
    if feature == "num:verified_exploit":
        return f"verified_exploit={verified_exploit} ({direction}, contrib={sign_c})"
    if feature == "num:heuristic_exploit":
        return f"heuristic_exploit={heuristic_exploit} ({direction}, contrib={sign_c})"
    if feature == "num:cvss_norm":
        val = _safe_finite_float(cvss_score, default=0.0, lo=0.0, hi=10.0)
        return f"cvss_score={val:.1f} ({direction}, contrib={sign_c})"
    clean_name = feature.removeprefix("num:").removeprefix("tag:")
    return f"{clean_name} ({direction}, contrib={sign_c})"


class PreKEVModel:
    """Runtime wrapper around signed `pre_kev_v1_core` model artifact."""

    def __init__(self, artifact: LoadedModelArtifact) -> None:
        self.artifact = artifact
        self.engine = DistilledLinearModel(artifact)

    @classmethod
    def load(
        cls,
        model_id_or_path: Optional[Union[str, Path]] = None,
        *,
        provider: str = "auto",
        hmac_key: Optional[Union[str, bytes]] = None,
    ) -> "PreKEVModel":
        target: Union[str, Path] = model_id_or_path if model_id_or_path else "pre_kev_v1_core"
        artifact = load_signed_model(
            target,
            provider=provider,
            hmac_key=hmac_key,
            expected_task="pre_kev_breakout",
        )
        return cls(artifact)

    def predict_cve(
        self,
        *,
        velocity: EPSSVelocityMetrics,
        in_kev: bool,
        cvss_score: Optional[float] = None,
        verified_exploit: bool = False,
        heuristic_exploit: bool = False,
        has_advisory: bool = False,
        cwes: Sequence[str] = (),
        text: str = "",
        threshold: float = 0.65,
        top_k: int = 5,
    ) -> PreKEVPrediction:
        """Evaluate Pre-KEV breakout score, threshold flag (when not in KEV), and top-K reasons."""
        threshold_f = _require_finite_float(threshold, name="threshold")
        if threshold_f < 0.0 or threshold_f > 1.0:
            raise ValueError(f"threshold must be within [0.0, 1.0], got {threshold!r}.")
        if isinstance(top_k, bool):
            raise ValueError(f"top_k must be an integer, got {top_k!r}.")
        clean_text, numeric, structured = build_pre_kev_features(
            velocity=velocity,
            cvss_score=cvss_score,
            verified_exploit=verified_exploit,
            heuristic_exploit=heuristic_exploit,
            has_advisory=has_advisory,
            cwes=cwes,
            text=text,
        )
        sig_canonical = json.dumps(
            {
                "text": clean_text,
                "numeric": sorted((str(k), float(v)) for k, v in numeric.items()),
                "structured": list(structured),
            },
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        sig_key = hashlib.sha256(sig_canonical.encode("utf-8")).hexdigest()
        probs, attr_map = self.engine.predict_signature(
            sig_key,
            text=clean_text,
            numeric_features=numeric,
            structured_tokens=structured,
            top_k=top_k,
            include_attributions=True,
        )
        score = round(_require_finite_float(probs.get("pre_kev", 0.0), name="pre_kev_score"), 4)
        flagged = (not bool(in_kev)) and (score >= threshold_f)
        attrs = [dict(item) for item in attr_map.get("pre_kev", [])]
        reasons = [
            _format_pre_kev_reason(
                str(item["feature"]),
                float(item["contribution"]),
                str(item["direction"]),
                velocity=velocity,
                cvss_score=cvss_score,
                verified_exploit=verified_exploit,
                heuristic_exploit=heuristic_exploit,
            )
            for item in attrs[: max(1, int(top_k))]
        ]
        return PreKEVPrediction(
            pre_kev_score=score,
            pre_kev_flag=flagged,
            pre_kev_reasons=reasons,
            attributions=attrs,
            velocity=velocity,
            model_id=self.artifact.model_id,
            model_sha256=self.artifact.sha256,
            provider=self.artifact.provider,
        )
