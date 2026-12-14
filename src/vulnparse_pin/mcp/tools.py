# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Read-only and opt-in write MCP tool definitions and handlers for VulnParse-Pin.

This module acts as a backwards-compatible façade over ``vulnparse_pin.mcp.handlers.*``
so all public and private symbols, monkeypatch hooks, and helper identities remain stable.
"""

from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from hashlib import sha256
import hmac
import io
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
import threading
from types import SimpleNamespace
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple, Union
from uuid import uuid4

import duckdb
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from ruamel.yaml import YAMLError

from vulnparse_pin import __version__
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    assert_fragment_target_not_protected,
    discover_yaml_overlay_files,
    make_deterministic_decision_id,
    merge_decisions_registries,
    write_decision_fragment,
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import ConfigProjector, RuntimeConfigBundle
from vulnparse_pin.core.config_source import ConfigFileSet, ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.deferral_tx import (
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
    restore_db_run_snapshot,
    snapshot_db_run_state,
)
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError, evaluate_fail_gate
from vulnparse_pin.core.handoff import (
    _BUNDLE_FILENAMES,
    HANDOFF_GOALS,
    _atomic_restore_bytes,
    _cleanup_missing_dirs,
    _collect_missing_dirs,
    _safe_unlink_regular_file,
    _snapshot_existing_regular_bytes,
    build_remediation_handoff,
    write_agent_pr_bundle,
)
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import _UMASK_LOCK, FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.mcp.handlers.common import (
    _ALLOWED_EXPORT_FORMATS,
    _ALLOWED_FAIL_ON,
    _ALLOWED_PROFILES,
    _ALLOWED_STATUSES,
    _ASSUMPTION_KEYS,
    _DATE_ONLY_RE,
    _ENV_VAR_NAME_RE,
    _HANDOFF_ID_RE,
    _OCC_SHA256_HEX_RE,
    _PRED_KV_RE,
    _STDOUT_REDIRECT_LOCK,
    VALID_MCP_SCOPES,
    WRITE_MCP_SCOPES,
    McpServerConfig,
    McpToolSpec,
    ToolDisabledError,
    _ExactTargetPermFileHandler,
    _SilentFeedLogger,
    _build_mcp_pfh,
    _build_silent_mcp_logger,
    _evaluate_fail_gate_compat,
    _make_yaml_target_pfh,
    _normalize_assumptions,
    _parse_bool_strict,
    _parse_bounded_float,
    _parse_bounded_int,
    _parse_future_iso_expiry,
    _read_bounded_bytes,
    _resolve_hmac_env_value,
    _resolve_run_id,
    _safe_finite_nonneg,
    _safe_int,
    _tool_result,
    _validate_mcp_config_path,
    parse_mcp_scopes,
)
from vulnparse_pin.mcp.handlers.dispatcher import McpToolDispatcher
from vulnparse_pin.mcp.handlers.simulation_utils import (
    _invoke_simulate_remediation,
    _normalize_simulation_payload,
    _simulate_remediation_fallback,
)
from vulnparse_pin.mcp.ui_app import WORKBENCH_RESOURCE_URI
from vulnparse_pin.storage.db import (
    VppDatabase,
    _check_no_symlinks_or_loops,
    _validate_duckdb_paths,
    copy_readonly_duckdb_snapshot,
)
from vulnparse_pin.storage.repositories import (
    _table_columns,
    _table_exists,
    delete_run,
    ensure_run,
    get_finding_detail,
    get_run_summary_counts,
    get_shadow_assets,
    list_runs,
    list_triage_runs,
    query_findings_page,
    query_remediation_actions,
    save_remediation_handoff,
    save_triage_run,
)
from vulnparse_pin.triage import (
    build_triage_plan,
    write_triage_plan_kit,
)
from vulnparse_pin.utils.http_hardening import safe_finite_nonneg
from vulnparse_pin.utils.prompt_sanitization import frame_untrusted_payload
from vulnparse_pin.utils.runmanifest import verify_runmanifest_file

__all__ = [
    "VALID_MCP_SCOPES",
    "WRITE_MCP_SCOPES",
    "McpServerConfig",
    "McpToolSpec",
    "ToolDisabledError",
    "McpToolDispatcher",
    "parse_mcp_scopes",
    "_STDOUT_REDIRECT_LOCK",
    "_safe_finite_nonneg",
    "_normalize_simulation_payload",
    "_simulate_remediation_fallback",
    "_invoke_simulate_remediation",
    "_evaluate_fail_gate_compat",
]
