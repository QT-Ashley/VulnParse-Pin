# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Offline accuracy benchmarking package for VulnParse-Pin (Layers 1, 2 & 4)."""

from __future__ import annotations

from benchmarks.accuracy.temporal_backtest import (
    DEFAULT_CORPUS_DIR,
    DEFAULT_CUTOFF_YEAR,
    extract_cve_year,
    run_temporal_backtest,
    run_temporal_backtest_on_splits,
    strip_lookahead_features,
    validate_no_lookahead_split,
)

__all__ = [
    "DEFAULT_CORPUS_DIR",
    "DEFAULT_CUTOFF_YEAR",
    "extract_cve_year",
    "run_temporal_backtest",
    "run_temporal_backtest_on_splits",
    "strip_lookahead_features",
    "validate_no_lookahead_split",
]
