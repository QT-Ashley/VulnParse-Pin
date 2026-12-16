# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import errno
import inspect
import os
from pathlib import Path
import stat
import sys
from typing import Any, Dict, List, Optional

import duckdb

from vulnparse_pin.app.bootstrap import build_pfh, initialize_runtime
from vulnparse_pin.app.runtime_helpers import (
    assert_within_workspace_root_if_confined,
    authorize_output_dir,
    authorize_output_path,
    authorize_uncreated_output_path,
    authorize_uncreated_overlay_dir,
    validate_uncreated_ancestor,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_health import _verify_sqlite_caches_fail_closed
from vulnparse_pin.cli.subcommands.shared import (
    _authorize_existing_db_path,
    _is_db_path_writable,
    _is_path_target_writable,
    _load_assets_target,
    _load_decisions_target,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import assert_decision_target_not_protected
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import list_runs


def _validate_cli_path(raw: Any, flag_name: str, *, required: bool = True) -> Optional[str]:
    """Validate a raw CLI path value before Path(...) conversion; reject None/empty/whitespace/NUL."""
    if raw is None:
        if required:
            raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
        return None
    raw_str = os.fspath(raw) if isinstance(raw, os.PathLike) else str(raw)
    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        raise VppError(f"{flag_name} must be a non-empty path without NUL bytes.", exit_code=2)
    return raw_str.strip()


def _is_overlay_dir_root(path: Path) -> bool:
    if os.path.lexists(str(path)):
        return stat.S_ISDIR(os.lstat(path).st_mode)
    return path.name.endswith(".d")


def _authorize_uncreated_overlay_dir(pfh: Any, raw_dir: Path, *, label: str) -> Path:
    """Authorize a non-existent `*.d` overlay directory via PFH without creating it on disk."""
    return authorize_uncreated_overlay_dir(pfh, raw_dir, label=label)


def run_ui_command(args: Any) -> int:
    try:
        import textual
        _ = textual
        from vulnparse_pin.ui.app import VppApp
    except ImportError as exc:
        msg = 'Textual UI dependencies are not installed. Install with: pip install "vulnparse-pin[ui]"'
        raise VppError(msg, exit_code=1) from exc

    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    is_db_writable_fn = _cmd_attr("_is_db_path_writable", _is_db_path_writable)
    is_target_writable_fn = _cmd_attr("_is_path_target_writable", _is_path_target_writable)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)

    args._quiet_banner = True
    if getattr(args, "_read_only_bootstrap", None) is None:
        args._read_only_bootstrap = True
    if not bool(getattr(args, "debug_path_policy", False)) and not bool(getattr(args, "no_nvd", False)):
        pre_paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
        verify_caches_fn(
            pre_paths,
            skip_dbs={
                "kev_cache.sqlite3",
                "epss_cache.sqlite3",
                "ghsa_cache.sqlite3",
                "osv_cache.sqlite3",
                "vulncheck_euvd_cache.sqlite3",
            },
        )
    runtime = init_rt_fn(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_str = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
    assert db_str is not None
    raw_db = Path(db_str)
    try:
        check_sym_fn(raw_db, label="DuckDB Workspace")
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc
    db_path = auth_db_fn(pfh, raw_db, read_only=True)
    db_writable = is_db_writable_fn(db_path)
    if db_writable and db_path.parent != db_path.parent.parent:
        pfh.allow_workspace_root(db_path.parent)

    requested_run_id = getattr(args, "run_id", None)
    try:
        with db_cls(db_path, read_only=True) as db:
            runs = list_runs_fn(db)
            if requested_run_id and not any(r["run_id"] == requested_run_id for r in runs):
                raise VppError(f"Run '{requested_run_id}' does not exist in {db_path}.", exit_code=1)
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    decisions_arg = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=False)
    decisions_path: Optional[Path] = None
    if decisions_arg is not None:
        raw_dec = Path(decisions_arg).expanduser()
        try:
            check_sym_fn(raw_dec, label="Decisions Config")
            assert_decision_target_not_protected(
                raw_dec, label="Decisions Config", allow_dir_target=True, db_path=db_path, config_dirs=(runtime.paths.config_dir,)
            )
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        load_decisions_fn(pfh, raw_dec)
        try:
            st_dec = os.lstat(raw_dec)
            dec_is_dir = stat.S_ISDIR(st_dec.st_mode)
            dec_writable = db_writable and is_target_writable_fn(raw_dec, is_dir=dec_is_dir)
            if dec_is_dir:
                decisions_path = (
                    auth_dir_fn(pfh, raw_dec, label="Decisions Config")
                    if dec_writable
                    else pfh.ensure_readable_dir(raw_dec, label="Decisions Config")
                )
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_path = (
                    auth_out_fn(pfh, raw_dec, label="Decisions Config")
                    if dec_writable
                    else pfh.ensure_readable_file(raw_dec, label="Decisions Config")
                )
            else:
                raise ValueError(f"Refusing non-regular file for Decisions Config: {raw_dec}")
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Invalid decisions config '{decisions_arg}': {exc}", exit_code=1) from exc

    assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)
    assets_path: Optional[Path] = None
    if assets_arg is not None:
        raw_assets = Path(assets_arg).expanduser()
        target_is_dir = False
        try:
            target_is_dir = stat.S_ISDIR(os.stat(raw_assets).st_mode)
        except ValueError as exc:
            raise VppError(f"Invalid assets config '{assets_arg}': {exc}", exit_code=1) from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise VppError(f"Refusing symlink loop in Assets Config: {raw_assets}", exit_code=1) from exc
        if getattr(pfh, "forbid_symlinks_read", True) or target_is_dir:
            try:
                check_sym_fn(raw_assets, label="Assets Config")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        load_assets_fn(pfh, raw_assets, read_only=True)
        try:
            if stat.S_ISDIR(os.lstat(raw_assets).st_mode):
                assets_path = pfh.ensure_readable_dir(raw_assets, label="Assets Config")
            else:
                assets_path = pfh.ensure_readable_file(raw_assets, label="Assets Config")
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Invalid assets config '{assets_arg}': {exc}", exit_code=1) from exc

    raw_output_dir = getattr(args, "output_dir", ".")
    output_dir_val = (
        "."
        if raw_output_dir is None
        else _validate_cli_path(raw_output_dir, "--output-dir", required=True)
    )
    assert output_dir_val is not None
    template_dir_ui = _validate_cli_path(getattr(args, "template_dir", None), "--template-dir", required=False)

    app = VppApp(
        db_path=db_path,
        run_id=requested_run_id,
        assets_path=assets_path,
        decisions_path=decisions_path,
        output_dir=output_dir_val,
        template_dir=template_dir_ui,
        pfh=pfh,
        config_bundle=runtime.config_bundle,
        app_paths=runtime.paths,
    )
    app.run()
    if getattr(app, "_exception", None) is not None:
        raise VppError(f"TUI error: {app._exception}", exit_code=1)
    return 0


def run_mcp_command(args: Any) -> int:
    import logging
    from vulnparse_pin.mcp.server import VppMcpServer, serve_http, validate_http_security
    from vulnparse_pin.mcp.tools import McpServerConfig, parse_mcp_scopes
    from vulnparse_pin.utils.http_hardening import build_http_security_policy

    build_pfh_fn = _cmd_attr("build_pfh", build_pfh)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    validate_db_fn = _cmd_attr("_validate_duckdb_paths", _validate_duckdb_paths)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_uncreated_out_fn = _cmd_attr("authorize_uncreated_output_path", authorize_uncreated_output_path)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    pfh_cls = _cmd_attr("PermFileHandler", PermFileHandler)

    args._quiet_banner = True
    paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
    mcp_logger = logging.getLogger("vulnparse_pin.mcp.cli")
    if not mcp_logger.handlers:
        mcp_logger.addHandler(logging.NullHandler())
    mcp_logger.propagate = False
    pfh = build_pfh_fn(paths, mcp_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(pfh.describe_policy(), file=sys.stderr)
        return 0

    allow_write = bool(getattr(args, "allow_write", False))
    try:
        active_scopes = parse_mcp_scopes(getattr(args, "mcp_scopes", None), allow_write=allow_write)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=2) from exc

    transport = str(getattr(args, "transport", "stdio") or "stdio").strip().lower()
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1").strip()
    raw_port = getattr(args, "port", None)
    port = int(raw_port) if raw_port is not None else 8765
    auth_token_env = getattr(args, "auth_token_env", None)
    allowed_hosts = getattr(args, "allowed_hosts", None)

    if transport == "streamable-http":
        try:
            validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
            build_http_security_policy(
                host=host,
                port=port,
                auth_token_env=auth_token_env,
                allowed_hosts=allowed_hosts,
            )
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc

    ws_root_arg = _validate_cli_path(getattr(args, "workspace_root", None), "--workspace-root", required=False)
    ws_root: Optional[Path] = None
    if ws_root_arg is not None:
        ws_root = pfh.allow_workspace_root(ws_root_arg)

    db_str_mcp = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
    assert db_str_mcp is not None
    needs_db_write = allow_write and bool(active_scopes & frozenset({"scan", "defer", "handoff", "triage"}))
    raw_db = Path(db_str_mcp).expanduser()
    try:
        validate_db_fn(raw_db)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    enforce_root_read_flag = bool(getattr(args, "enforce_root_read", False))
    assert_within_workspace_root_if_confined(
        pfh,
        raw_db,
        ws_root=ws_root,
        enforce_root_read=enforce_root_read_flag,
        label="DuckDB Workspace",
        op="write" if needs_db_write else "read",
        check_sym_fn=check_sym_fn,
    )

    if needs_db_write:
        if os.path.lexists(str(raw_db)):
            db_path = auth_db_fn(pfh, raw_db, read_only=False)
        else:
            db_path = auth_uncreated_out_fn(pfh, raw_db, label="DuckDB Workspace")
    elif os.path.lexists(str(raw_db)):
        db_path = auth_db_fn(pfh, raw_db, read_only=True)
    else:
        # Cold-workspace MCP introspection: allow startup while enforcing fail-closed symlink,
        # ancestor readability/writability (with macOS SSV root-symlink awareness), and root confinement.
        try:
            check_sym_fn(raw_db, label="DuckDB Workspace")
            if hasattr(pfh, "_assert_not_forbidden_symlink"):
                pfh._assert_not_forbidden_symlink(raw_db, "DuckDB Workspace", op="read")
            raw_abs = raw_db if raw_db.is_absolute() else (Path(os.getcwd()) / raw_db)
            _, anc = validate_uncreated_ancestor(
                raw_abs,
                label="DuckDB Workspace",
                require_write=allow_write,
                forbid_symlinks=getattr(pfh, "forbid_symlinks_read", True),
                is_dir_target=False,
            )
            if not os.access(anc, os.R_OK | os.X_OK):
                raise FilePermissionError(f"Parent directory is not readable for DuckDB Workspace: {anc}")
            candidate = raw_abs.resolve(strict=False)
            if getattr(pfh, "enforce_roots_on_read", False):
                if hasattr(pfh, "_assert_within_roots"):
                    pfh._assert_within_roots(candidate, "DuckDB Workspace")
                pfh.ensure_readable_dir(anc, label="DuckDB Workspace")
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Invalid DuckDB workspace path '{raw_db}': {exc}", exit_code=1) from exc
        db_path = candidate

    assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)
    assets_path: Optional[Path] = None
    if assets_arg is not None:
        raw_assets = Path(assets_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_assets,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Assets Config",
            op="read",
            check_sym_fn=check_sym_fn,
        )
        try:
            check_sym_fn(raw_assets, label="Assets Config")
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        load_assets_fn(pfh, raw_assets, read_only=True)
        try:
            st_assets = os.lstat(raw_assets)
            if stat.S_ISDIR(st_assets.st_mode):
                assets_path = pfh.ensure_readable_dir(raw_assets, label="Assets Config")
            elif stat.S_ISREG(st_assets.st_mode):
                assets_path = pfh.ensure_readable_file(raw_assets, label="Assets Config")
            else:
                raise ValueError(f"Refusing non-regular file for Assets Config: {raw_assets}")
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Invalid assets config '{assets_arg}': {exc}", exit_code=1) from exc
    decisions_arg = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=False)
    decisions_path: Optional[Path] = None
    if decisions_arg is not None:
        raw_dec = Path(decisions_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_dec,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Decisions Config",
            op="write" if (allow_write and "defer" in active_scopes) else "read",
            check_sym_fn=check_sym_fn,
        )
        try:
            check_sym_fn(raw_dec, label="Decisions Config")
            assert_decision_target_not_protected(
                raw_dec, label="Decisions Config", allow_dir_target=True, db_path=db_path, workspace_root=ws_root, assets_path=assets_path, config_dirs=(app_paths_cls.resolve(portable=bool(getattr(args, "portable", False))).config_dir,)
            )
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_dec)):
            load_decisions_fn(pfh, raw_dec)
            st_dec = os.lstat(raw_dec)
            if stat.S_ISDIR(st_dec.st_mode):
                decisions_path = (
                    auth_dir_fn(pfh, raw_dec, label="Decisions Config")
                    if (allow_write and "defer" in active_scopes)
                    else pfh.ensure_readable_dir(raw_dec, label="Decisions Config")
                )
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_path = (
                    auth_out_fn(pfh, raw_dec, label="Decisions Config")
                    if (allow_write and "defer" in active_scopes)
                    else pfh.ensure_readable_file(raw_dec, label="Decisions Config")
                )
            else:
                raise VppError(f"Refusing non-regular file for Decisions Config: {raw_dec}", exit_code=1)
        elif allow_write and "defer" in active_scopes:
            if raw_dec.name.endswith(".d"):
                decisions_path = _authorize_uncreated_overlay_dir(pfh, raw_dec, label="Decisions Config")
            else:
                decisions_path = auth_uncreated_out_fn(pfh, raw_dec, label="Decisions Config")
        else:
            load_decisions_fn(pfh, raw_dec)

    if ws_root is not None:
        dedup_roots: List[Path] = [ws_root.resolve()]
        eff_enforce_root_read = True
    else:
        mcp_pfh_roots: List[Path] = [db_path.resolve().parent]
        if assets_path is not None:
            mcp_pfh_roots.append(
                assets_path.resolve() if _is_overlay_dir_root(assets_path) else assets_path.resolve().parent
            )
        if decisions_path is not None:
            mcp_pfh_roots.append(
                decisions_path.resolve() if _is_overlay_dir_root(decisions_path) else decisions_path.resolve().parent
            )
        if bool(getattr(args, "portable", False)):
            mcp_pfh_roots.append(Path.cwd().resolve())

        dedup_roots = []
        for root in mcp_pfh_roots:
            if root not in dedup_roots:
                dedup_roots.append(root)
        eff_enforce_root_read = bool(getattr(args, "enforce_root_read", False))

    mcp_pfh = pfh_cls(
        logger=mcp_logger,
        root_dir=dedup_roots[0],
        allowed_roots=dedup_roots,
        max_log_path_chars=80,
        hide_home=True,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_roots_on_read=eff_enforce_root_read,
        enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
        file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
        dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
    )

    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=allow_write,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=ws_root,
        pfh=mcp_pfh,
        portable=bool(getattr(args, "portable", False)),
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_root_read=eff_enforce_root_read,
        enforce_root_write=bool(getattr(args, "enforce_root_write", True)),
        mcp_scopes=active_scopes,
    )

    scopes_display = ", ".join(sorted(active_scopes))
    print(
        f"[MCP] Active scopes: {scopes_display} (transport={transport}, allow_write={allow_write})",
        file=sys.stderr,
    )

    if transport == "stdio":
        return VppMcpServer(cfg).serve_stdio()
    if transport == "streamable-http":
        serve_kwargs: Dict[str, Any] = {
            "host": host,
            "port": port,
            "auth_token_env": auth_token_env,
        }
        if allowed_hosts:
            serve_kwargs["allowed_hosts"] = allowed_hosts
        else:
            try:
                sig_params = inspect.signature(serve_http).parameters
                if "allowed_hosts" in sig_params or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
                ):
                    serve_kwargs["allowed_hosts"] = allowed_hosts
            except (TypeError, ValueError):
                pass
        return serve_http(cfg, **serve_kwargs)
    raise VppError(f"Unsupported MCP transport: {transport}", exit_code=2)


def run_gui_command(args: Any) -> int:
    import logging
    from vulnparse_pin.mcp.server import validate_http_security
    from vulnparse_pin.ui.gui_server import GuiServerConfig, serve_gui
    from vulnparse_pin.utils.http_hardening import build_http_security_policy

    build_pfh_fn = _cmd_attr("build_pfh", build_pfh)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    list_runs_fn = _cmd_attr("list_runs", list_runs)
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    load_assets_fn = _cmd_attr("_load_assets_target", _load_assets_target)
    load_decisions_fn = _cmd_attr("_load_decisions_target", _load_decisions_target)
    auth_dir_fn = _cmd_attr("authorize_output_dir", authorize_output_dir)
    auth_out_fn = _cmd_attr("authorize_output_path", authorize_output_path)
    auth_uncreated_out_fn = _cmd_attr("authorize_uncreated_output_path", authorize_uncreated_output_path)
    pfh_cls = _cmd_attr("PermFileHandler", PermFileHandler)

    args._quiet_banner = True
    paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
    gui_logger = logging.getLogger("vulnparse_pin.gui.cli")
    if not gui_logger.handlers:
        gui_logger.addHandler(logging.NullHandler())
    gui_logger.propagate = False
    pfh = build_pfh_fn(paths, gui_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(pfh.describe_policy(), file=sys.stderr)
        return 0

    allow_write = bool(getattr(args, "allow_write", False))
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1").strip()
    port = int(getattr(args, "port", 8787) if getattr(args, "port", None) is not None else 8787)
    auth_token_env = getattr(args, "auth_token_env", None)
    allowed_hosts = getattr(args, "allowed_hosts", None)

    try:
        validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
        build_http_security_policy(
            host=host,
            port=port,
            auth_token_env=auth_token_env,
            allowed_hosts=allowed_hosts,
        )
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    ws_root_arg = _validate_cli_path(getattr(args, "workspace_root", None), "--workspace-root", required=False)
    ws_root: Optional[Path] = pfh.allow_workspace_root(ws_root_arg) if ws_root_arg is not None else None

    enforce_root_read_flag = bool(getattr(args, "enforce_root_read", False))
    db_str_gui = _validate_cli_path(getattr(args, "db", None), "--db", required=True)
    assert db_str_gui is not None
    assert_within_workspace_root_if_confined(
        pfh,
        Path(db_str_gui).expanduser(),
        ws_root=ws_root,
        enforce_root_read=enforce_root_read_flag,
        label="DuckDB Workspace",
        op="write" if allow_write else "read",
        check_sym_fn=check_sym_fn,
    )
    db_path = auth_db_fn(pfh, db_str_gui, read_only=not allow_write)
    requested_run_id = getattr(args, "run_id", None)
    try:
        with db_cls(db_path, read_only=True) as db:
            runs = list_runs_fn(db)
            if requested_run_id and not any(r["run_id"] == requested_run_id for r in runs):
                raise VppError(f"Run '{requested_run_id}' does not exist in {db_path}.", exit_code=1)
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    assets_arg = _validate_cli_path(getattr(args, "assets", None), "--assets", required=False)
    assets_path: Optional[Path] = None
    if assets_arg is not None:
        raw_assets = Path(assets_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_assets,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Assets Config",
            op="write" if allow_write else "read",
            check_sym_fn=check_sym_fn,
        )
        try:
            check_sym_fn(raw_assets, label="Assets Config")
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_assets)):
            load_assets_fn(pfh, raw_assets, read_only=not allow_write)
            st_assets = os.lstat(raw_assets)
            if stat.S_ISDIR(st_assets.st_mode):
                assets_path = (
                    auth_dir_fn(pfh, raw_assets, label="Assets Config")
                    if allow_write
                    else pfh.ensure_readable_dir(raw_assets, label="Assets Config")
                )
            elif stat.S_ISREG(st_assets.st_mode):
                assets_path = (
                    auth_out_fn(pfh, raw_assets, label="Assets Config")
                    if allow_write
                    else pfh.ensure_readable_file(raw_assets, label="Assets Config")
                )
            else:
                raise VppError(f"Refusing non-regular file for Assets Config: {raw_assets}", exit_code=1)
        elif allow_write:
            if raw_assets.name.endswith(".d"):
                assets_path = _authorize_uncreated_overlay_dir(pfh, raw_assets, label="Assets Config")
            else:
                assets_path = auth_uncreated_out_fn(pfh, raw_assets, label="Assets Config")
        else:
            load_assets_fn(pfh, raw_assets, read_only=True)

    decisions_arg = _validate_cli_path(getattr(args, "decisions", None), "--decisions", required=False)
    decisions_path: Optional[Path] = None
    if decisions_arg is not None:
        raw_dec = Path(decisions_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_dec,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Decisions Config",
            op="write" if allow_write else "read",
            check_sym_fn=check_sym_fn,
        )
        try:
            check_sym_fn(raw_dec, label="Decisions Config")
            assert_decision_target_not_protected(
                raw_dec, label="Decisions Config", allow_dir_target=True, db_path=db_path, workspace_root=ws_root, assets_path=assets_path, config_dirs=(app_paths_cls.resolve(portable=bool(getattr(args, "portable", False))).config_dir,)
            )
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_dec)):
            load_decisions_fn(pfh, raw_dec)
            st_dec = os.lstat(raw_dec)
            if stat.S_ISDIR(st_dec.st_mode):
                decisions_path = (
                    auth_dir_fn(pfh, raw_dec, label="Decisions Config")
                    if allow_write
                    else pfh.ensure_readable_dir(raw_dec, label="Decisions Config")
                )
            elif stat.S_ISREG(st_dec.st_mode):
                decisions_path = (
                    auth_out_fn(pfh, raw_dec, label="Decisions Config")
                    if allow_write
                    else pfh.ensure_readable_file(raw_dec, label="Decisions Config")
                )
            else:
                raise VppError(f"Refusing non-regular file for Decisions Config: {raw_dec}", exit_code=1)
        elif allow_write:
            if raw_dec.name.endswith(".d"):
                decisions_path = _authorize_uncreated_overlay_dir(pfh, raw_dec, label="Decisions Config")
            else:
                decisions_path = auth_uncreated_out_fn(pfh, raw_dec, label="Decisions Config")
        else:
            load_decisions_fn(pfh, raw_dec)

    template_dir_arg = _validate_cli_path(getattr(args, "template_dir", None), "--template-dir", required=False)
    template_dir: Optional[Path] = None
    if template_dir_arg is not None:
        raw_tpl = Path(template_dir_arg).expanduser()
        assert_within_workspace_root_if_confined(
            pfh,
            raw_tpl,
            ws_root=ws_root,
            enforce_root_read=enforce_root_read_flag,
            label="Template Directory",
            op="read",
            check_sym_fn=check_sym_fn,
        )
        if getattr(pfh, "forbid_symlinks_read", True):
            try:
                check_sym_fn(raw_tpl, label="Template Directory")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        template_dir = raw_tpl

    if ws_root is not None:
        dedup_roots: List[Path] = [ws_root.resolve()]
        eff_enforce_root_read = True
    else:
        gui_roots: List[Path] = [db_path.resolve().parent]
        if assets_path is not None:
            gui_roots.append(
                assets_path.resolve() if _is_overlay_dir_root(assets_path) else assets_path.resolve().parent
            )
        if decisions_path is not None:
            gui_roots.append(
                decisions_path.resolve() if _is_overlay_dir_root(decisions_path) else decisions_path.resolve().parent
            )
        if template_dir is not None and template_dir.exists():
            gui_roots.append(template_dir.resolve())
        if bool(getattr(args, "portable", False)):
            gui_roots.append(Path.cwd().resolve())
        dedup_roots = list(dict.fromkeys(gui_roots))
        eff_enforce_root_read = bool(getattr(args, "enforce_root_read", False))

    gui_pfh = pfh_cls(
        logger=gui_logger,
        root_dir=dedup_roots[0],
        allowed_roots=dedup_roots,
        max_log_path_chars=80,
        hide_home=True,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_roots_on_read=eff_enforce_root_read,
        enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
        file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
        dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
    )

    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=requested_run_id,
        allow_write=allow_write,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=ws_root,
        template_dir=template_dir,
        pfh=gui_pfh,
        portable=bool(getattr(args, "portable", False)),
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_root_read=eff_enforce_root_read,
        enforce_root_write=bool(getattr(args, "enforce_root_write", True)),
    )
    serve_kwargs: Dict[str, Any] = {
        "host": host,
        "port": port,
        "auth_token_env": auth_token_env,
        "open_browser": not bool(getattr(args, "no_open", False)),
    }
    if allowed_hosts:
        serve_kwargs["allowed_hosts"] = allowed_hosts
    else:
        try:
            sig_params = inspect.signature(serve_gui).parameters
            if "allowed_hosts" in sig_params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
            ):
                serve_kwargs["allowed_hosts"] = allowed_hosts
        except (TypeError, ValueError):
            pass
    return serve_gui(cfg, **serve_kwargs)
