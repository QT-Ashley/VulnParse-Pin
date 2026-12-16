# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import ExitStack, closing, redirect_stdout
from dataclasses import asdict, is_dataclass, replace
from datetime import datetime, timedelta, timezone
import errno
import gzip
import hashlib
from hashlib import sha256
import hmac
from importlib import resources
import inspect
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set
from urllib.parse import quote as _url_quote
from uuid import uuid4

import duckdb
from jinja2 import TemplateError

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import RuntimeBootstrapState, build_pfh, initialize_runtime
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.app.io_resolution import (
    has_url_scheme as _has_url_scheme,
    is_http_url as _is_http_url,
    validate_feed_override_url_policy,
)
from vulnparse_pin.app.output import (
    _append_rechained_ledger_events_to_db,
    export_v2_outputs,
    invoke_duckdb_csv_export,
    invoke_duckdb_json_export,
    record_deferral_db_update,
    validate_webhook_runtime_config,
    write_text_via_pfh,
)
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir,
    authorize_output_path,
    authorize_uncreated_output_path,
    authorize_uncreated_overlay_dir,
    build_feed_cache_policy,
    build_run_log,
)
from vulnparse_pin.cli.args import parse_nvd_years_spec
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.assets_simulate_cmd import (
    run_assets_command,
    run_simulate_command,
)
from vulnparse_pin.cli.subcommands.defer_cmd import run_defer_command
from vulnparse_pin.cli.subcommands.demo_cmd import run_demo_command
from vulnparse_pin.cli.subcommands.diff_assumptions import (
    _aggregate_max_metric_fail_closed,
    _copy_db_to_temp_for_re_enrich,
    _flatten_metric_candidates,
    _make_offline_re_enrich_args,
    _re_evaluate_stored_triage_assumptions,
)
from vulnparse_pin.cli.subcommands.diff_cmd import run_diff_command
from vulnparse_pin.cli.subcommands.export_verify_cmd import (
    _build_verify_pfh,
    _resolve_manifest_output_path,
    _verify_listed_manifest_outputs,
    run_export_command,
    run_verify_command,
)
from vulnparse_pin.cli.subcommands.intel_cmd import run_intel_command
from vulnparse_pin.cli.subcommands.intel_health import (
    _ALLOWED_SQLITE_TABLES,
    _INTEL_ENV_NAME_RE,
    _INTEL_FEED_SQLITE_MAP,
    _check_feed_health,
    _compute_file_sha256_ro,
    _inspect_sqlite_health,
    _inspect_vulncheck_euvd_cache_status,
    _open_regular_ro_stream,
    _parse_nvd_years,
    _verify_sqlite_caches_fail_closed,
    _verify_sqlite_sig_ro,
)
from vulnparse_pin.cli.subcommands.ml_cmd import (
    _ML_BUILTIN_ACI_ALIASES,
    _ML_BUILTIN_ALIASES,
    _ML_BUILTIN_PRE_KEV_ALIASES,
    _inspect_ml_workspace_summary,
    _invoke_ml_fn,
    _load_ml_corpus_records,
    _reject_corpus_nan_constant,
    run_ml_command,
)
from vulnparse_pin.cli.subcommands.scan_cmd import run_scan_command
from vulnparse_pin.cli.subcommands.shared import (
    _ALLOWED_FAIL_ON,
    _CVE_RE,
    _ENV_VAR_NAME_RE,
    _HANDOFF_ID_RE,
    DEFAULT_HANDOFF_HMAC_ENV,
    EPSS_FEED,
    KEV_FEED,
    _apply_ml_mode_override,
    _apply_ml_mode_to_ctx,
    _authorize_existing_db_path,
    _build_v2_ctx,
    _call_v2_duckdb_pipeline,
    _evaluate_fail_gate_compat,
    _flush_ledger_to_db,
    _instantiate_parser,
    _is_db_path_writable,
    _is_path_target_writable,
    _load_assets_target,
    _load_decisions_target,
    _normalize_ransomware_flag,
    _print_v2_summary,
    _resolve_cli_handoff_signing_value,
    _select_nvd_en_description,
    _stream_file_sha256,
    _stream_files_to_db,
)
from vulnparse_pin.cli.subcommands.source_loader import (
    _collect_run_cves_and_purls,
    _load_duckdb_sources,
)
from vulnparse_pin.cli.subcommands.source_validation import (
    _load_local_nvd_into_cache,
    _prevalidate_duckdb_source_args,
    _prevalidate_local_intel_source_path,
    _resolve_feed_override_source,
)
from vulnparse_pin.cli.subcommands.surfaces_cmd import (
    run_gui_command,
    run_mcp_command,
    run_ui_command,
)
from vulnparse_pin.cli.subcommands.triage_cmd import run_triage_command
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    assert_fragment_target_not_protected,
    atomic_write_yaml_bytes,
    locked_yaml_file,
    make_deterministic_decision_id,
    merge_decisions_registries,
    render_decision_fragment_yaml,
    upsert_decision,
    validate_safe_fragment_id,
    write_decision_fragment,
)
from vulnparse_pin.core.classes.dataclass import FeedSpec, RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator, validate_webhook_https_url
from vulnparse_pin.core.deferral_tx import (
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
)
from vulnparse_pin.core.diff_engine import (
    DiffEngine,
    NoBaselineRunError,
    _evaluate_assumed_state_predicates,
    clone_run_for_re_enrichment,
    evaluate_fail_gate,
    resolve_re_enrich_run_ids,
)
from vulnparse_pin.core.handoff import (
    build_remediation_handoff,
    dispatch_handoff_webhook,
    write_agent_pr_bundle,
)
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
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
    get_run_summary_counts,
    get_shadow_assets,
    get_triage_run,
    insert_ledger_events,
    list_runs,
    list_triage_runs,
    save_remediation_handoff,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    build_triage_plan,
    load_playbooks_from_dir,
    pack_triage_evidence,
    verify_triage_evidence_bundle,
    write_triage_plan_kit,
)
from vulnparse_pin.utils.cvss_utils import compute_cvss_base_score, resolve_effective_cvss_fields
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache, nvd_policy_from_config
from vulnparse_pin.utils.prompt_sanitization import sanitize_untrusted_text
