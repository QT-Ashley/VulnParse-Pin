# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""McpToolDispatcher composing domain handler mixins with scope gates and PFH confinement."""

from __future__ import annotations

from contextlib import redirect_stdout
import os
from pathlib import Path
import stat
import sys
import threading
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

import duckdb
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from ruamel.yaml import YAMLError

from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    merge_decisions_registries,
)
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.core.config_projector import ConfigProjector, RuntimeConfigBundle
from vulnparse_pin.core.config_source import ConfigFileSet, ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _STDOUT_REDIRECT_LOCK,
    McpServerConfig,
    McpToolSpec,
    ToolDisabledError,
    _ExactTargetPermFileHandler,
    _build_mcp_pfh,
    _build_silent_mcp_logger,
    _make_yaml_target_pfh,
    _resolve_run_id,
    _tool_result,
    parse_mcp_scopes,
)
from vulnparse_pin.mcp.handlers.defer_export_handlers import (
    McpDeferExportHandlersMixin,
    _assert_not_hardlinked_regular_path,
)
from vulnparse_pin.mcp.handlers.diff_handlers import McpDiffHandlersMixin
from vulnparse_pin.mcp.handlers.handoff_handlers import McpHandoffHandlersMixin
from vulnparse_pin.mcp.handlers.read_handlers import McpReadHandlersMixin
from vulnparse_pin.mcp.handlers.scan_handlers import McpScanHandlersMixin
from vulnparse_pin.mcp.handlers.tool_specs import build_mcp_tool_specs
from vulnparse_pin.mcp.handlers.triage_handlers import McpTriageHandlersMixin
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import list_runs


class McpToolDispatcher(
    McpReadHandlersMixin,
    McpDiffHandlersMixin,
    McpScanHandlersMixin,
    McpDeferExportHandlersMixin,
    McpHandoffHandlersMixin,
    McpTriageHandlersMixin,
):
    """Executes VulnParse-Pin MCP tools with read-only defaults, scope gates, and PFH confinement."""

    def __init__(self, config: McpServerConfig) -> None:
        self.config = config
        self.active_scopes: FrozenSet[str] = parse_mcp_scopes(
            config.mcp_scopes,
            allow_write=bool(config.allow_write),
        )
        self.pfh = _build_mcp_pfh(config)
        db_resolved = config.db_path.expanduser().resolve()
        self._db_pfh: PermFileHandler = _ExactTargetPermFileHandler(
            [db_resolved, Path(f"{db_resolved}.wal")],
            base_pfh=self.pfh,
        )
        self._assets_pfh: Optional[_ExactTargetPermFileHandler] = (
            _make_yaml_target_pfh(config.assets_path, base_pfh=self.pfh)
            if config.assets_path is not None
            else None
        )
        self._decisions_pfh: Optional[_ExactTargetPermFileHandler] = (
            _make_yaml_target_pfh(config.decisions_path, base_pfh=self.pfh)
            if config.decisions_path is not None
            else None
        )
        self._exec_lock = threading.RLock()
        self._tools: Dict[str, McpToolSpec] = {}
        self._validators: Dict[str, Draft202012Validator] = {}
        self._register_tools()
        for tname, tspec in self._tools.items():
            self._validators[tname] = Draft202012Validator(tspec.input_schema)

    def _is_tool_enabled(self, spec: McpToolSpec) -> bool:
        if spec.write_required and not self.config.allow_write:
            return False
        return spec.required_scope in self.active_scopes

    def _pfh_for_assets(self, path: Path) -> PermFileHandler:
        if self._assets_pfh is not None and self._assets_pfh.is_authorized_path(path):
            return self._assets_pfh
        return self.pfh

    def _pfh_for_decisions(self, path: Path) -> PermFileHandler:
        if self._decisions_pfh is not None and self._decisions_pfh.is_authorized_path(path):
            return self._decisions_pfh
        return self.pfh

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            spec.to_mcp_dict()
            for spec in self._tools.values()
            if self._is_tool_enabled(spec)
        ]

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        spec = self._tools.get(name)
        if spec is None:
            raise ToolDisabledError(f"Tool '{name}' is unavailable.")
        if (spec.write_required and not self.config.allow_write) or (
            spec.required_scope not in self.active_scopes
        ):
            raise ToolDisabledError(
                f"Tool '{name}' requires scope '{spec.required_scope}'"
                + (" and --allow-write." if spec.write_required else ".")
            )
        if arguments is None:
            args: Dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            return _tool_result(
                "Error: 'arguments' must be a JSON object.",
                {"error": "'arguments' must be a JSON object."},
                is_error=True,
            )

        stdout_lock = _tools_attr("_STDOUT_REDIRECT_LOCK", _STDOUT_REDIRECT_LOCK)
        with stdout_lock:
            with self._exec_lock:
                with redirect_stdout(sys.stderr):
                    try:
                        validator = self._validators.get(name)
                        if validator is not None:
                            try:
                                validator.validate(args)
                            except JsonSchemaValidationError as exc:
                                loc = "/".join(str(p) for p in exc.path) if exc.path else "<root>"
                                raise ValueError(f"Invalid arguments at {loc}: {exc.message}") from exc
                        return spec.handler(args)
                    except (
                        ValueError,
                        FilePathError,
                        FilePermissionError,
                        FileNotFoundError,
                        OSError,
                        duckdb.Error,
                        RuntimeError,
                        VppError,
                        YAMLError,
                    ) as exc:
                        return _tool_result(f"Error: {exc}", {"error": str(exc)}, is_error=True)

    def _resolve_active_app_paths(self) -> AppPaths:
        """Resolve active workspace/user AppPaths (matching Phase 1 F-05)."""
        app_paths_cls = _tools_attr("AppPaths", AppPaths)
        base = (
            self.config.workspace_root.expanduser().resolve()
            if self.config.workspace_root is not None
            else self.config.db_path.expanduser().resolve().parent
        )
        workspace_triplet = (
            base / "config.yaml",
            base / "scoring.json",
            base / "tn_triage.json",
        )
        if any(os.path.lexists(str(p)) for p in workspace_triplet):
            return app_paths_cls(
                portable=True,
                base_dir=base,
                config_dir=base,
                data_dir=base,
                cache_dir=base,
                log_dir=base,
                output_dir=base,
                nvd_dir=base,
                nvd_feeds_dir=base,
                kev_dir=base,
                epss_dir=base,
                exploitdb_dir=base,
            )
        return app_paths_cls.resolve(portable=self.config.portable)

    def _resolve_active_config_bundle_and_paths(self) -> Tuple[RuntimeConfigBundle, AppPaths]:
        """Resolve active workspace/user config bundle (matching Phase 1 F-05)."""
        paths = self._resolve_active_app_paths()

        files = ConfigFileSet(
            global_yaml=paths.config_path_yaml(),
            scoring_json=paths.config_path_scoring(),
            topn_json=paths.config_path_topn(),
        )
        triplet = (files.global_yaml, files.scoring_json, files.topn_json)
        present = [p for p in triplet if os.path.lexists(str(p))]
        cfg_projector_cls = _tools_attr("ConfigProjector", ConfigProjector)
        if not present:
            return cfg_projector_cls.load_packaged_default_bundle(), paths

        missing = [p.name for p in triplet if not os.path.lexists(str(p))]
        if missing:
            raise RuntimeError(
                f"Incomplete workspace config in {paths.config_dir}: missing {', '.join(missing)}."
            )

        cfg_pfh = PermFileHandler(
            logger=_build_silent_mcp_logger(),
            root_dir=paths.config_dir.resolve(),
            allowed_roots=[paths.config_dir.resolve()],
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_roots_on_read=True,
            enforce_roots_on_write=True,
            file_mode=self.pfh.file_mode,
            dir_mode=self.pfh.dir_mode,
        )
        tmp_ctx = RunContext(paths=paths, pfh=cfg_pfh, logger=_build_silent_mcp_logger())
        cfg_source_cls = _tools_attr("ConfigSource", ConfigSource)
        cfg_validator_cls = _tools_attr("ConfigValidator", ConfigValidator)
        raw_payloads = cfg_source_cls.read_payloads(tmp_ctx, files)
        validation = cfg_validator_cls.validate(tmp_ctx, raw_payloads)
        return cfg_projector_cls.project(validation), paths

    def _open_db_ro(self) -> VppDatabase:
        db_path = self.config.db_path.expanduser()
        validate_fn = _tools_attr("_validate_duckdb_paths", _validate_duckdb_paths)
        db_cls = _tools_attr("VppDatabase", VppDatabase)
        validate_fn(db_path)
        if not os.path.lexists(str(db_path)):
            self._db_pfh._assert_not_forbidden_symlink(db_path, "DuckDB Workspace", op="read")
            norm_db = self._db_pfh.normalize(db_path)
            if isinstance(self._db_pfh, _ExactTargetPermFileHandler):
                self._db_pfh._assert_exact_read_file(norm_db, "DuckDB Workspace")
            if getattr(self._db_pfh, "enforce_roots_on_read", False):
                self._db_pfh._assert_within_roots(norm_db, "DuckDB Workspace")
            raise FileNotFoundError(
                f"DuckDB workspace not found: {db_path}. Run 'vpp scan' or 'vpp demo' first."
            )
        checked = self._db_pfh.ensure_readable_file(db_path, label="DuckDB Workspace", log=False)
        return db_cls(checked, read_only=True)

    def _open_db_rw(self) -> VppDatabase:
        db_path = self.config.db_path.expanduser()
        validate_fn = _tools_attr("_validate_duckdb_paths", _validate_duckdb_paths)
        db_cls = _tools_attr("VppDatabase", VppDatabase)
        validate_fn(db_path)
        checked = self._db_pfh.ensure_writable_file(
            db_path, label="DuckDB Workspace", create_parents=True, overwrite=True, log=False
        )
        return db_cls(checked, read_only=False)

    def _prevalidate_db_run(
        self,
        requested_run_id: Any,
        *,
        require_runs: bool = True,
    ) -> Optional[str]:
        """Fail closed via read-only DB probe before opening RW or mutating filesystem state."""
        list_runs_fn = _tools_attr("list_runs", list_runs)
        with self._open_db_ro() as db:
            if require_runs:
                run_id, _, _ = _resolve_run_id(db, requested_run_id)
                return run_id
            runs = list_runs_fn(db)
            if runs:
                run_id, _, _ = _resolve_run_id(db, requested_run_id)
                return run_id
            if requested_run_id is not None and str(requested_run_id).strip():
                raise ValueError(f"Run '{str(requested_run_id).strip()}' does not exist in workspace.")
            return None

    def _prevalidate_writable_target_no_mkdir(
        self,
        anchored_path: Path,
        *,
        label: str,
        target_pfh: Optional[PermFileHandler] = None,
    ) -> Path:
        """Validate a writable regular-file target without creating parent directories."""
        active_pfh = target_pfh or self.pfh
        _check_no_symlinks_or_loops(anchored_path, label=label)
        active_pfh._assert_not_forbidden_symlink(anchored_path, label, op="write")
        norm = active_pfh.normalize(anchored_path)
        _check_no_symlinks_or_loops(norm, label=label)
        if isinstance(active_pfh, _ExactTargetPermFileHandler):
            active_pfh._assert_exact_write_file(norm, label)
        elif active_pfh.enforce_roots_on_write:
            active_pfh._assert_within_roots(norm, label)
            active_pfh._assert_parent_within_roots(norm, label)
        validate_uncreated_ancestor(
            norm,
            label=label,
            require_write=True,
            forbid_symlinks=active_pfh.forbid_symlinks_write,
            is_dir_target=False,
        )
        if os.path.lexists(str(norm)):
            st_norm = os.lstat(norm)
            if stat.S_ISLNK(st_norm.st_mode):
                raise FilePathError(f"Refusing symlink {label}: {norm}")
            if stat.S_ISDIR(st_norm.st_mode):
                raise FilePathError(f"Expected file for {label}, found directory: {norm}")
            if not stat.S_ISREG(st_norm.st_mode):
                raise FilePathError(f"Refusing non-regular file for {label}: {norm}")
            if not os.access(norm, os.W_OK):
                raise FilePermissionError(f"{label} is not writable: {norm}")
        _assert_not_hardlinked_regular_path(norm, label=label)
        return norm

    def _is_within_pfh_roots(self, candidate: Path) -> bool:
        if not self.pfh.enforce_roots_on_read or not self.pfh.allowed_roots:
            return True
        try:
            resolved = candidate.expanduser().resolve()
        except (OSError, RuntimeError):
            return False
        for root in self.pfh.allowed_roots:
            try:
                resolved.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _default_config_dir(self) -> Path:
        if self.config.workspace_root is not None:
            return Path(self.config.workspace_root).expanduser()
        return Path(self.config.db_path).expanduser().parent

    def _resolve_default_decisions_path(self) -> Path:
        if self.config.decisions_path is not None:
            return Path(self.config.decisions_path).expanduser()
        base = self._default_config_dir()
        cand_file = base / "decisions.yaml"
        if os.path.lexists(str(cand_file)):
            return cand_file
        cand_dir = base / "decisions.d"
        if os.path.lexists(str(cand_dir)) and stat.S_ISDIR(os.lstat(cand_dir).st_mode):
            return cand_dir
        return cand_file

    def _resolve_existing_decisions_path(self) -> Optional[Path]:
        if self.config.decisions_path is not None:
            candidate = Path(self.config.decisions_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        base = self._default_config_dir()
        fallback = base / "decisions.yaml"
        if os.path.lexists(str(fallback)):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback):
                return fallback
        fallback_dir = base / "decisions.d"
        if os.path.lexists(str(fallback_dir)) and stat.S_ISDIR(os.lstat(fallback_dir).st_mode):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback_dir):
                return fallback_dir
        return None

    def _resolve_existing_assets_path(self) -> Optional[Path]:
        if self.config.assets_path is not None:
            candidate = Path(self.config.assets_path).expanduser()
            if "\x00" in str(candidate):
                raise FilePathError("Configured assets_path contains forbidden NUL byte.")
            try:
                st = os.lstat(candidate)
            except FileNotFoundError as exc:
                if self.config.allow_write and candidate.name.endswith(".d"):
                    if self.pfh.forbid_symlinks_read or self.pfh.forbid_symlinks_write:
                        try:
                            _check_no_symlinks_or_loops(candidate, label="Assets Config")
                        except ValueError as sym_exc:
                            raise FilePathError(str(sym_exc)) from sym_exc
                    return None
                raise FilePathError(f"Configured assets_path does not exist: {candidate}") from exc
            except OSError as exc:
                raise FilePathError(f"Configured assets_path cannot be accessed: {candidate} ({exc})") from exc
            if stat.S_ISLNK(st.st_mode):
                if not candidate.exists():
                    raise FilePathError(f"Configured assets_path is a broken symlink: {candidate}")
                if self.pfh.forbid_symlinks_read:
                    raise FilePathError(f"Configured assets_path must not be a symlink: {candidate}")
            elif not candidate.exists():
                raise FilePathError(f"Configured assets_path does not exist: {candidate}")
            return candidate
        base = self._default_config_dir()
        fallback = base / "assets.yaml"
        if os.path.lexists(str(fallback)):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback):
                return fallback
        fallback_dir = base / "assets.d"
        if os.path.lexists(str(fallback_dir)) and stat.S_ISDIR(os.lstat(fallback_dir).st_mode):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback_dir):
                return fallback_dir
        return None

    def _load_effective_decisions_registry_with_sha256(
        self,
        *,
        decisions_file: Optional[Path] = None,
        asset_matcher: Optional[AssetContextMatcher] = None,
    ) -> Tuple[Optional[DecisionsRegistry], Optional[str]]:
        """Single-pass load + SHA-256 of decisions.yaml/decisions.d/ merged with inline assets waivers."""
        decisions_reg_cls = _tools_attr("DecisionsRegistry", DecisionsRegistry)
        asset_matcher_cls = _tools_attr("AssetContextMatcher", AssetContextMatcher)
        merge_regs_fn = _tools_attr("merge_decisions_registries", merge_decisions_registries)

        file_reg: Optional[DecisionsRegistry] = None
        decisions_sha: Optional[str] = None
        raw_dec = decisions_file if decisions_file is not None else self._resolve_existing_decisions_path()
        if raw_dec is not None and os.path.lexists(str(raw_dec)):
            dec_pfh = self._pfh_for_decisions(raw_dec)
            file_reg, decisions_sha = decisions_reg_cls.from_file_with_sha256(
                raw_dec, pfh=dec_pfh, prefixed=True
            )

        inline_reg: Optional[DecisionsRegistry] = None
        if asset_matcher is not None:
            if asset_matcher.inline_decisions:
                inline_reg = asset_matcher.inline_decisions_registry()
        else:
            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None and os.path.lexists(str(raw_assets)):
                assets_pfh = self._pfh_for_assets(raw_assets)
                matcher = asset_matcher_cls.from_file(raw_assets, pfh=assets_pfh)
                if matcher.inline_decisions:
                    inline_reg = matcher.inline_decisions_registry()

        return merge_regs_fn(file_reg, inline_reg), decisions_sha

    def _load_effective_decisions_registry(
        self,
        *,
        decisions_file: Optional[Path] = None,
        asset_matcher: Optional[AssetContextMatcher] = None,
    ) -> Optional[DecisionsRegistry]:
        """Load decisions.yaml (or decisions.d/) merged with inline assets.yaml (or assets.d/) waivers."""
        merged_reg, _ = self._load_effective_decisions_registry_with_sha256(
            decisions_file=decisions_file,
            asset_matcher=asset_matcher,
        )
        return merged_reg

    def _register_tools(self) -> None:
        for spec in build_mcp_tool_specs(self):
            self._tools[spec.name] = spec
