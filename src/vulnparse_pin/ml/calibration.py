# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Pure-Python probability calibration (Platt scaling) and evaluation metrics."""

from __future__ import annotations

import math
from typing import Any, Dict, Sequence, Tuple


def _require_finite_float(val: Any, *, name: str) -> float:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"{name} must be a finite real number, got {val!r}.")
    try:
        f = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite real number, got {val!r}.") from exc
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}.")
    return f


def _require_finite_label(val: Any, *, name: str = "y_true") -> float:
    if val is None:
        raise ValueError(f"{name} must be a finite numeric label, got None.")
    try:
        f = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite numeric label, got {val!r}.") from exc
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}.")
    return f


def sigmoid(z: float) -> float:
    """Numerically stable logistic sigmoid."""
    zf = _require_finite_float(z, name="z")
    if zf >= 35.0:
        return 1.0 - 1e-15
    if zf <= -35.0:
        return 1e-15
    if zf >= 0.0:
        ez = math.exp(-zf)
        return 1.0 / (1.0 + ez)
    ez = math.exp(zf)
    return ez / (1.0 + ez)


def logit(p: float, eps: float = 1e-7) -> float:
    """Numerically bounded log-odds transform."""
    pf = _require_finite_float(p, name="p")
    epsf = _require_finite_float(eps, name="eps")
    if epsf <= 0.0 or epsf >= 0.5:
        raise ValueError(f"eps must be in (0, 0.5), got {eps!r}.")
    clipped = min(max(pf, epsf), 1.0 - epsf)
    return math.log(clipped / (1.0 - clipped))


def compute_brier_score(y_true: Sequence[int], y_prob: Sequence[float]) -> float:
    """Compute Brier score (mean squared error of predicted probabilities)."""
    n = len(y_true)
    if n == 0 or n != len(y_prob):
        raise ValueError("y_true and y_prob must be non-empty sequences of equal length.")
    total = 0.0
    for yt, yp in zip(y_true, y_prob):
        yf = _require_finite_label(yt, name="y_true")
        pf = _require_finite_float(yp, name="y_prob")
        diff = pf - yf
        total += diff * diff
    return round(total / float(n), 6)


def compute_ece(y_true: Sequence[int], y_prob: Sequence[float], *, n_bins: int = 10) -> float:
    """Compute Expected Calibration Error (ECE) over uniform [0, 1] confidence bins."""
    n = len(y_true)
    if n == 0 or n != len(y_prob):
        raise ValueError("y_true and y_prob must be non-empty sequences of equal length.")
    bins = max(2, int(n_bins))
    bin_counts = [0] * bins
    bin_prob_sums = [0.0] * bins
    bin_true_sums = [0.0] * bins

    for yt, yp in zip(y_true, y_prob):
        yf = _require_finite_label(yt, name="y_true")
        pf = _require_finite_float(yp, name="y_prob")
        p = min(max(pf, 0.0), 1.0)
        idx = min(bins - 1, int(p * bins))
        bin_counts[idx] += 1
        bin_prob_sums[idx] += p
        bin_true_sums[idx] += yf

    ece = 0.0
    for idx in range(bins):
        cnt = bin_counts[idx]
        if cnt == 0:
            continue
        avg_conf = bin_prob_sums[idx] / float(cnt)
        avg_acc = bin_true_sums[idx] / float(cnt)
        ece += (float(cnt) / float(n)) * abs(avg_acc - avg_conf)
    return round(ece, 6)


def compute_roc_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """Compute exact ROC-AUC using average-rank Mann-Whitney U statistic."""
    n = len(y_true)
    if n == 0 or n != len(y_score):
        raise ValueError("y_true and y_score must be non-empty sequences of equal length.")
    validated = [
        (_require_finite_float(s, name="y_score"), 1 if _require_finite_label(y, name="y_true") > 0.0 else 0)
        for y, s in zip(y_true, y_score)
    ]
    pos_total = sum(lbl for _, lbl in validated)
    neg_total = n - pos_total
    if pos_total == 0 or neg_total == 0:
        return 1.0 if pos_total == n else 0.5

    paired = sorted(validated, key=lambda item: item[0])
    rank_sum_pos = 0.0
    i = 0
    while i < n:
        j = i + 1
        while j < n and paired[j][0] == paired[i][0]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        pos_in_tie = sum(paired[k][1] for k in range(i, j))
        rank_sum_pos += avg_rank * float(pos_in_tie)
        i = j

    u_stat = rank_sum_pos - (float(pos_total) * float(pos_total + 1)) / 2.0
    return round(u_stat / float(pos_total * neg_total), 6)


def compute_pr_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """Compute exact step-wise Average Precision (PR-AUC)."""
    n = len(y_true)
    if n == 0 or n != len(y_score):
        raise ValueError("y_true and y_score must be non-empty sequences of equal length.")
    validated = [
        (_require_finite_float(s, name="y_score"), 1 if _require_finite_label(y, name="y_true") > 0.0 else 0)
        for y, s in zip(y_true, y_score)
    ]
    pos_total = sum(lbl for _, lbl in validated)
    if pos_total == 0:
        return 0.0

    paired = sorted(validated, key=lambda item: -item[0])
    tp = 0
    fp = 0
    prev_recall = 0.0
    ap = 0.0
    i = 0
    while i < n:
        j = i + 1
        while j < n and paired[j][0] == paired[i][0]:
            j += 1
        for k in range(i, j):
            if paired[k][1]:
                tp += 1
            else:
                fp += 1
        recall = float(tp) / float(pos_total)
        precision = float(tp) / float(tp + fp)
        ap += (recall - prev_recall) * precision
        prev_recall = recall
        i = j
    return round(ap, 6)


def fit_platt_scaler(
    scores: Sequence[float],
    y_true: Sequence[int],
    *,
    from_probs: bool = False,
    l2_reg: float = 1e-2,
    max_iter: int = 200,
) -> Tuple[float, float]:
    """
    Fit deterministic Platt sigmoid scaling `p = sigmoid(a * z + b)` via damped Newton-Raphson
    with Lin-Lin-Weng target smoothing.
    """
    n = len(scores)
    if n == 0 or n != len(y_true):
        raise ValueError("scores and y_true must be non-empty sequences of equal length.")
    l2_reg_f = _require_finite_float(l2_reg, name="l2_reg")
    if l2_reg_f < 0.0:
        raise ValueError(f"l2_reg must be >= 0.0, got {l2_reg!r}.")

    zs = [logit(s) if from_probs else _require_finite_float(s, name="scores") for s in scores]
    ys = [1 if _require_finite_label(y, name="y_true") > 0.0 else 0 for y in y_true]
    n_pos = sum(ys)
    n_neg = n - n_pos
    if n_pos == 0 or n_neg == 0:
        return 1.0, 0.0

    t_pos = float(n_pos + 1) / float(n_pos + 2)
    t_neg = 1.0 / float(n_neg + 2)
    targets = [t_pos if y == 1 else t_neg for y in ys]

    a = 1.0
    b = math.log(float(n_pos + 1) / float(n_neg + 1))

    def _obj(ca: float, cb: float) -> float:
        loss = 0.0
        for z_i, t_i in zip(zs, targets):
            pred = min(max(sigmoid(ca * z_i + cb), 1e-12), 1.0 - 1e-12)
            loss -= t_i * math.log(pred) + (1.0 - t_i) * math.log(1.0 - pred)
        return (loss / float(n)) + 0.5 * l2_reg_f * ((ca - 1.0) ** 2 + cb * cb)

    cur_loss = _obj(a, b)
    for _ in range(max_iter):
        g_a = l2_reg_f * (a - 1.0)
        g_b = l2_reg_f * b
        h_aa = l2_reg_f + 1e-6
        h_bb = l2_reg_f + 1e-6
        h_ab = 0.0

        for z_i, t_i in zip(zs, targets):
            p_i = sigmoid(a * z_i + b)
            diff = (p_i - t_i) / float(n)
            w_i = (p_i * (1.0 - p_i)) / float(n)
            g_a += diff * z_i
            g_b += diff
            h_aa += w_i * z_i * z_i
            h_bb += w_i
            h_ab += w_i * z_i

        det = h_aa * h_bb - h_ab * h_ab
        if abs(det) < 1e-12:
            break
        step_a = (h_bb * g_a - h_ab * g_b) / det
        step_b = (h_aa * g_b - h_ab * g_a) / det

        if max(abs(step_a), abs(step_b)) < 1e-7:
            break

        step_size = 1.0
        accepted = False
        while step_size >= 1e-4:
            cand_a = max(0.05, a - step_size * step_a)
            cand_b = b - step_size * step_b
            cand_loss = _obj(cand_a, cand_b)
            if cand_loss <= cur_loss + 1e-9:
                a, b, cur_loss = cand_a, cand_b, cand_loss
                accepted = True
                break
            step_size *= 0.5
        if not accepted:
            break

    return round(float(a), 6), round(float(b), 6)


def evaluate_calibration(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    *,
    n_bins: int = 10,
) -> Dict[str, Any]:
    """Compute full calibration & discrimination scorecard for binary predictions."""
    n = len(y_true)
    if n == 0 or n != len(y_prob):
        raise ValueError("y_true and y_prob must be non-empty sequences of equal length.")
    ys = [_require_finite_label(y, name="y_true") for y in y_true]
    _ = [_require_finite_float(p, name="y_prob") for p in y_prob]
    pos_count = sum(1 for y in ys if y > 0.0)
    neg_count = n - pos_count
    return {
        "roc_auc": compute_roc_auc(y_true, y_prob),
        "pr_auc": compute_pr_auc(y_true, y_prob),
        "brier_score": compute_brier_score(y_true, y_prob),
        "ece": compute_ece(y_true, y_prob, n_bins=n_bins),
        "sample_count": n,
        "positive_count": pos_count,
        "negative_count": neg_count,
    }
