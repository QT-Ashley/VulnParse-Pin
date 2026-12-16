# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Deferral, GitOps fragment, export dossier, and protected-path guard MCP handler mixin."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Dict, List, Optional

from vulnparse_pin import __version__
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.app.runtime_helpers import validate_uncreated_ancestor
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    assert_decision_target_not_protected,
    assert_fragment_target_not_protected,
    discover_yaml_overlay_files,
    load_cfg_yaml_protected_targets_from_dir,
    make_deterministic_decision_id,
    write_decision_fragment,
)
from vulnparse_pin.core.deferral_tx import (
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
)
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import _UMASK_LOCK, FilePathError
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _ALLOWED_EXPORT_FORMATS,
    _ALLOWED_STATUSES,
    _OCC_SHA256_HEX_RE,
    _ExactTargetPermFileHandler,
    _build_silent_mcp_logger,
    _normalize_assumptions,
    _normalize_forensic_evidence_input,
    _parse_future_iso_expiry,
    _resolve_run_id,
    _tool_result,
)
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops


def _reject_hardlinked_regular_stat(st: os.stat_result, *, label: str, name: str) -> None:
    if os.name == "posix" and stat.S_ISREG(st.st_mode) and int(getattr(st, "st_nlink", 1)) > 1:
        raise FilePathError(f"Refusing hardlinked regular {label} (st_nlink={st.st_nlink}): {name}")


def _assert_not_hardlinked_regular_path(path: Path, *, label: str) -> None:
    if os.path.lexists(str(path)):
        _reject_hardlinked_regular_stat(os.lstat(str(path)), label=label, name=path.name)


class McpDeferExportHandlersMixin:
    """Mixin implementing path anchoring, protected-target checks, deferrals, and dossier exports."""

    def _anchor_mcp_path(self, raw_path: str) -> Path:
        if "\x00" in raw_path:
            raise ValueError("Path contains forbidden NUL byte.")
        raw_p = Path(raw_path).expanduser()
        if not raw_p.is_absolute() and self.config.workspace_root is not None:
            return Path(self.config.workspace_root).expanduser() / raw_p
        return raw_p

    def _atomic_write_text_pfh(self, target_path: Path, content: str, *, label: str) -> Path:
        """Atomically and symlink-safely write UTF-8 text via PFH with O_NOFOLLOW + fchmod."""
        _check_no_symlinks_or_loops(target_path, label=label)
        self.pfh._assert_not_forbidden_symlink(target_path, label, op="write")
        norm_target = self.pfh.normalize(target_path)
        _check_no_symlinks_or_loops(norm_target, label=label)
        if self.pfh.enforce_roots_on_write:
            self.pfh._assert_within_roots(norm_target, label)
            self.pfh._assert_parent_within_roots(norm_target, label)
        self._assert_export_target_not_protected(norm_target)
        _assert_not_hardlinked_regular_path(norm_target, label=label)
        authorized = self.pfh.ensure_writable_file(
            norm_target,
            label=label,
            create_parents=True,
            overwrite=True,
        )
        _check_no_symlinks_or_loops(authorized, label=label)
        self._assert_export_target_not_protected(authorized)
        from vulnparse_pin.core.handoff import atomic_write_bytes_pinned

        fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
        return atomic_write_bytes_pinned(
            authorized,
            content.encode("utf-8"),
            file_mode=fmode,
            label=label,
            pfh=self.pfh,
            error_cls=FilePathError,
        )

    def _assert_fragment_target_not_protected(
        self,
        target: Path,
        *,
        label: str = "Decision Fragment",
        allow_dir_target: bool = False,
    ) -> Path:
        db_res = self.config.db_path.expanduser().resolve()
        protected_paths: List[Path] = [
            db_res,
            Path(f"{db_res}.wal"),
            Path(f"{db_res}.tmp"),
            db_res.parent / "decisions.yaml",
            db_res.parent / "assets.yaml",
            db_res.parent / "config.yaml",
            db_res.parent / "scoring.json",
            db_res.parent / "tn_triage.json",
        ]
        protected_dirs: List[Path] = [db_res.parent / "assets.d"]
        app_paths_cls = _tools_attr("AppPaths", AppPaths)
        protected_cfg_dirs: set[Path] = {
            app_paths_cls.resolve(portable=self.config.portable).config_dir.expanduser().resolve(),
            app_paths_cls.resolve(portable=True).config_dir.expanduser().resolve(),
            self._resolve_active_app_paths().config_dir.expanduser().resolve(),
            (db_res.parent / "data" / "versions" / __version__ / "config").expanduser().resolve(),
        }
        if self.config.workspace_root is not None:
            ws_res = self.config.workspace_root.expanduser().resolve()
            for fname in ("decisions.yaml", "assets.yaml", "config.yaml", "scoring.json", "tn_triage.json"):
                protected_paths.append(ws_res / fname)
            protected_dirs.append(ws_res / "assets.d")
            protected_cfg_dirs.add((ws_res / "data" / "versions" / __version__ / "config").expanduser().resolve())
        for cfg_dir in protected_cfg_dirs:
            for fname in ("config.yaml", "scoring.json", "tn_triage.json"):
                protected_paths.append(cfg_dir / fname)
        if self.config.assets_path is not None:
            ap_res = self.config.assets_path.expanduser().resolve()
            protected_paths.append(ap_res)
            if ap_res.is_dir():
                protected_dirs.append(ap_res)
        if self.config.decisions_path is not None:
            dp_res = self.config.decisions_path.expanduser().resolve()
            if not dp_res.is_dir():
                protected_paths.append(dp_res)
        cfg_p_paths, cfg_p_dirs, _ = load_cfg_yaml_protected_targets_from_dir(
            search_dirs=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
            anchor_bases=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
        )
        protected_paths.extend(cfg_p_paths)
        protected_dirs.extend(cfg_p_dirs)

        abs_probe = target.expanduser().resolve(strict=False)
        for anc in (abs_probe, *abs_probe.parents):
            if anc.name.lower() == "assets.d":
                protected_dirs.append(anc)
                break

        base_dir: Optional[Path] = None
        cand_base = self.config.workspace_root or self._default_config_dir()
        if cand_base is not None:
            cand_base_res = cand_base.expanduser().resolve(strict=False)
            if abs_probe.is_relative_to(cand_base_res):
                base_dir = cand_base_res

        assert_fn = _tools_attr("assert_fragment_target_not_protected", assert_fragment_target_not_protected)
        try:
            return assert_fn(
                target,
                label=label,
                protected_paths=protected_paths,
                protected_dirs=protected_dirs,
                base_dir=base_dir,
                allow_dir_target=allow_dir_target,
            )
        except ValueError as exc:
            raise FilePathError(str(exc)) from exc

    def _handle_propose_deferral(self, args: Dict[str, Any]) -> Dict[str, Any]:
        asset_pattern = args.get("asset_pattern")
        cve_or_rule_id = args.get("cve_or_rule_id")
        status = args.get("status")
        rationale = args.get("rationale")
        owner = args.get("owner")
        expires_at = args.get("expires_at")
        raw_assumptions = args.get("assumptions")
        raw_output_fragment = args.get("output_fragment")
        raw_fragment_dir = args.get("fragment_dir")
        raw_exp_dec_sha = args.get("expected_decisions_sha256")
        raw_exp_sha = args.get("expected_sha256")
        forensic_evidence = _normalize_forensic_evidence_input(args.get("forensic_evidence"))

        for field_name, val in (
            ("asset_pattern", asset_pattern),
            ("cve_or_rule_id", cve_or_rule_id),
            ("rationale", rationale),
            ("owner", owner),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        status_norm = str(status or "").strip().lower()
        if status_norm not in _ALLOWED_STATUSES:
            raise ValueError(f"'status' must be one of: {', '.join(sorted(_ALLOWED_STATUSES))}.")

        expires_str, _ = _parse_future_iso_expiry(expires_at)
        assumptions = _normalize_assumptions(raw_assumptions)

        output_fragment: Optional[str] = None
        if raw_output_fragment is not None:
            if not isinstance(raw_output_fragment, str) or not raw_output_fragment.strip():
                raise ValueError("'output_fragment' must be a non-empty path string when provided.")
            if "\x00" in raw_output_fragment:
                raise ValueError("'output_fragment' contains forbidden NUL byte.")
            output_fragment = raw_output_fragment.strip()

        fragment_dir: Optional[str] = None
        if raw_fragment_dir is not None:
            if not isinstance(raw_fragment_dir, str) or not raw_fragment_dir.strip():
                raise ValueError("'fragment_dir' must be a non-empty directory path string when provided.")
            if "\x00" in raw_fragment_dir:
                raise ValueError("'fragment_dir' contains forbidden NUL byte.")
            fragment_dir = raw_fragment_dir.strip()

        if output_fragment is not None and fragment_dir is not None:
            raise ValueError("'output_fragment' and 'fragment_dir' are mutually exclusive.")

        occ_vals: List[str] = []
        for k_name, raw_occ in (("expected_decisions_sha256", raw_exp_dec_sha), ("expected_sha256", raw_exp_sha)):
            if raw_occ is None:
                continue
            if not isinstance(raw_occ, str) or not raw_occ.strip():
                raise ValueError(f"'{k_name}' must be a non-empty SHA-256 string when provided.")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_occ):
                raise ValueError(f"'{k_name}' contains forbidden control characters.")
            cleaned_occ = raw_occ.strip()
            if cleaned_occ.lower().startswith("sha256:"):
                cleaned_occ = cleaned_occ[7:]
            cleaned_occ_low = cleaned_occ.lower()
            if not _OCC_SHA256_HEX_RE.fullmatch(cleaned_occ_low):
                raise ValueError(
                    f"'{k_name}' must be a 64-character hex SHA-256 digest (optional 'sha256:' prefix)."
                )
            occ_vals.append(f"sha256:{cleaned_occ_low}")
        if len(occ_vals) == 2 and not hmac.compare_digest(occ_vals[0], occ_vals[1]):
            raise ValueError("Conflicting OCC digests provided in 'expected_decisions_sha256' and 'expected_sha256'.")
        expected_occ_sha: Optional[str] = occ_vals[0] if occ_vals else None

        is_fragment_only = output_fragment is not None or fragment_dir is not None
        if is_fragment_only and expected_occ_sha is not None:
            raise ValueError(
                "'expected_decisions_sha256'/'expected_sha256' cannot be combined with "
                "'output_fragment'/'fragment_dir' because fragment export does not mutate decisions."
            )

        entry: Dict[str, Any] = {
            "id": make_deterministic_decision_id(cve_or_rule_id, asset_pattern),
            "asset_pattern": asset_pattern.strip(),
            "cve_or_rule_id": cve_or_rule_id.strip(),
            "status": status_norm,
            "rationale": rationale.strip(),
            "owner": owner.strip(),
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "expires_at": expires_str,
            "assumptions": assumptions,
        }
        if forensic_evidence is not None:
            entry["forensic_evidence"] = forensic_evidence

        if is_fragment_only:
            write_frag_fn = _tools_attr("write_decision_fragment", write_decision_fragment)
            if output_fragment is not None:
                anchored_frag = self._anchor_mcp_path(output_fragment)
                _check_no_symlinks_or_loops(anchored_frag, label="Decision Fragment")
                _assert_not_hardlinked_regular_path(anchored_frag, label="Decision Fragment")
                self._assert_fragment_target_not_protected(
                    anchored_frag, label="Decision Fragment", allow_dir_target=False
                )
                frag_pfh = self._pfh_for_decisions(anchored_frag)
                written_path, saved, frag_hex = write_frag_fn(
                    anchored_frag,
                    entry,
                    pfh=frag_pfh,
                    overwrite=True,
                )
            else:
                assert fragment_dir is not None
                anchored_dir = self._anchor_mcp_path(fragment_dir)
                _check_no_symlinks_or_loops(anchored_dir, label="Decision Fragment Directory")
                if os.path.lexists(str(anchored_dir)) and not stat.S_ISDIR(os.lstat(anchored_dir).st_mode):
                    raise FilePathError(f"Decision Fragment Directory exists and is not a directory: {anchored_dir.name}")
                self._assert_fragment_target_not_protected(
                    anchored_dir, label="Decision Fragment Directory", allow_dir_target=True
                )
                planned_frag = anchored_dir / f"{entry['id']}.yaml"
                _assert_not_hardlinked_regular_path(planned_frag, label="Decision Fragment")
                self._assert_fragment_target_not_protected(
                    planned_frag, label="Decision Fragment", allow_dir_target=False
                )
                frag_pfh = self._pfh_for_decisions(anchored_dir)
                written_path, saved, frag_hex = write_frag_fn(
                    None,
                    entry,
                    fragment_dir=anchored_dir,
                    pfh=frag_pfh,
                    overwrite=True,
                )
            sha_prefixed = f"sha256:{frag_hex}"
            structured_frag = {
                "status": "fragment_written",
                "fragment_path": str(written_path),
                "decision": saved,
                "sha256": sha_prefixed,
                "db_mutated": False,
            }
            return _tool_result(
                f"Wrote GitOps decision fragment '{saved['id']}' ({saved['status']}) -> {written_path} ({sha_prefixed}).",
                structured_frag,
            )

        decisions_raw = self._resolve_default_decisions_path()
        _check_no_symlinks_or_loops(decisions_raw, label="Decisions Config")
        assert_decision_target_not_protected(
            decisions_raw,
            label="Decisions Config",
            allow_dir_target=True,
            db_path=self.config.db_path,
            workspace_root=self.config.workspace_root,
            assets_path=self.config.assets_path,
            config_dirs=(self._default_config_dir(), self._resolve_active_app_paths().config_dir),
        )
        dec_pfh = self._pfh_for_decisions(decisions_raw)
        is_existing_dir = os.path.lexists(str(decisions_raw)) and stat.S_ISDIR(os.lstat(decisions_raw).st_mode)
        is_uncreated_overlay = (not os.path.lexists(str(decisions_raw))) and decisions_raw.name.endswith(".d")
        if is_existing_dir:
            decisions_target = dec_pfh.ensure_readable_dir(decisions_raw, label="Decisions Config", log=False)
            _assert_not_hardlinked_regular_path(decisions_target / ".vpp.lock", label="Decisions Config lock file")
            _assert_not_hardlinked_regular_path(decisions_target / f"{entry['id']}.yaml", label="Decisions Config")
            for child_name in sorted(os.listdir(decisions_target)):
                if child_name.lower().endswith((".yaml", ".yml")):
                    _assert_not_hardlinked_regular_path(decisions_target / child_name, label="Decisions Config")
            dec_pfh.ensure_writable_file(
                decisions_target / ".vpp.lock",
                label="Decisions Config lock file",
                create_parents=False,
                overwrite=True,
                log=False,
            )
        elif is_uncreated_overlay:
            dec_pfh._assert_not_forbidden_symlink(decisions_raw, "Decisions Config", op="write")
            decisions_target = dec_pfh.normalize(decisions_raw)
            if isinstance(dec_pfh, _ExactTargetPermFileHandler):
                dec_pfh._assert_exact_dir(decisions_target, "Decisions Config")
            elif dec_pfh.enforce_roots_on_write:
                dec_pfh._assert_within_roots(decisions_target, "Decisions Config")
            validate_uncreated_ancestor(
                decisions_target,
                label="Decisions Config",
                require_write=True,
                forbid_symlinks=dec_pfh.forbid_symlinks_write,
                is_dir_target=True,
            )
        else:
            decisions_target = self._prevalidate_writable_target_no_mkdir(
                decisions_raw,
                label="Decisions Config",
                target_pfh=dec_pfh,
            )

        # Pre-validate DuckDB workspace/run_id and OCC BEFORE creating parent dirs or lockfiles
        requested_run = args.get("run_id")
        self._prevalidate_db_run(requested_run, require_runs=False)
        if expected_occ_sha is not None and not os.path.lexists(str(decisions_target)):
            conflict_msg = (
                f"Optimistic concurrency conflict on Decisions Config: expected {expected_occ_sha}, "
                "current on-disk digest is absent."
            )
            return _tool_result(
                f"Conflict (409): {conflict_msg}",
                {
                    "error": conflict_msg,
                    "status": "conflict",
                    "http_status": 409,
                    "expected_sha256": expected_occ_sha,
                    "current_sha256": None,
                },
                is_error=True,
            )
        bundle, paths = self._resolve_active_config_bundle_and_paths()

        discover_fn = _tools_attr("discover_yaml_overlay_files", discover_yaml_overlay_files)
        asset_matcher_cls = _tools_attr("AssetContextMatcher", AssetContextMatcher)

        def _load_inline_decisions() -> Optional[DecisionsRegistry]:
            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None and os.path.lexists(str(raw_assets)):
                _assert_not_hardlinked_regular_path(raw_assets, label="Assets Config")
                assets_pfh = self._pfh_for_assets(raw_assets)
                _, overlay_paths = discover_fn(raw_assets, label="Assets Config", pfh=assets_pfh)
                for overlay_p in overlay_paths:
                    _assert_not_hardlinked_regular_path(Path(overlay_p), label="Assets Config")
                matcher = asset_matcher_cls.from_file(raw_assets, pfh=assets_pfh)
                if matcher.inline_decisions:
                    return matcher.inline_decisions_registry()
            return None

        ledger_append_fn = _tools_attr(
            "_append_rechained_ledger_events_to_db",
            _append_rechained_ledger_events_to_db,
        )
        exec_deferral_fn = _tools_attr("execute_transactional_deferral", execute_transactional_deferral)
        triage_pass_cls = _tools_attr("TriageDecisionPass", TriageDecisionPass)
        remediation_pass_cls = _tools_attr("RemediationPass", RemediationPass)

        try:
            tx_result = exec_deferral_fn(
                DeferralTxRequest(
                    decisions_path=decisions_target,
                    entry=entry,
                    decisions_pfh=dec_pfh,
                    ctx_pfh=self.pfh,
                    db_opener=self._open_db_rw,
                    requested_run_id=requested_run,
                    bundle=bundle,
                    paths=paths,
                    inline_decisions_loader=_load_inline_decisions,
                    logger=_build_silent_mcp_logger(),
                    label="Decisions Config",
                    ledger_component="MCP",
                    ledger_event_type="MCP_DEFERRAL_PROPOSED",
                    ledger_reason_text=lambda saved_dec: (
                        f"MCP proposed {saved_dec['status']} decision '{saved_dec['id']}' for "
                        f"{saved_dec['cve_or_rule_id']} on '{saved_dec['asset_pattern']}' "
                        f"(owner={saved_dec['owner']})."
                    ),
                    ledger_append_fn=ledger_append_fn,
                    triage_pass_cls=triage_pass_cls,
                    remediation_pass_cls=remediation_pass_cls,
                    expected_decisions_sha256=expected_occ_sha,
                )
            )
        except DeferralOccConflictError as exc:
            return _tool_result(
                f"Conflict (409): {exc}",
                {
                    "error": str(exc),
                    "status": "conflict",
                    "http_status": 409,
                    "expected_sha256": exc.expected_sha256,
                    "current_sha256": exc.current_sha256,
                },
                is_error=True,
            )

        saved = tx_result.decision
        structured: Dict[str, Any] = {
            "decision": saved,
            "decisions_path": str(decisions_target),
            "decisions_sha256": tx_result.decisions_sha256,
            "run_id": tx_result.run_id,
            "ledger_event_type": "MCP_DEFERRAL_PROPOSED",
            "ledger_events_appended": tx_result.ledger_events_appended,
        }
        if tx_result.written_fragment_path is not None:
            structured["written_fragment_path"] = str(tx_result.written_fragment_path)
        dest_display = tx_result.written_fragment_path or decisions_target
        return _tool_result(
            f"Recorded {saved['status']} '{saved['id']}' for {saved['cve_or_rule_id']} "
            f"with {len(assumptions)} assumption(s) -> {dest_display}.",
            structured,
        )

    def _assert_export_target_not_protected(self, target: Path) -> None:
        resolved = target.resolve()
        db_res = self.config.db_path.expanduser().resolve()
        protected_paths: set[Path] = {
            db_res,
            Path(f"{db_res}.wal"),
            Path(f"{db_res}.tmp"),
            db_res.parent / "decisions.yaml",
            db_res.parent / "assets.yaml",
            db_res.parent / "config.yaml",
            db_res.parent / "scoring.json",
            db_res.parent / "tn_triage.json",
        }
        protected_dirs: set[Path] = {
            db_res.parent / "assets.d",
            db_res.parent / "decisions.d",
        }
        app_paths_cls = _tools_attr("AppPaths", AppPaths)
        protected_cfg_dirs: set[Path] = {
            app_paths_cls.resolve(portable=self.config.portable).config_dir.expanduser().resolve(),
            app_paths_cls.resolve(portable=True).config_dir.expanduser().resolve(),
            self._resolve_active_app_paths().config_dir.expanduser().resolve(),
            (db_res.parent / "data" / "versions" / __version__ / "config").expanduser().resolve(),
        }
        if self.config.workspace_root is not None:
            ws_res = self.config.workspace_root.expanduser().resolve()
            for fname in ("decisions.yaml", "assets.yaml", "config.yaml", "scoring.json", "tn_triage.json"):
                protected_paths.add(ws_res / fname)
            protected_dirs.add(ws_res / "assets.d")
            protected_dirs.add(ws_res / "decisions.d")
            protected_cfg_dirs.add((ws_res / "data" / "versions" / __version__ / "config").expanduser().resolve())
        for cfg_dir in protected_cfg_dirs:
            for fname in ("config.yaml", "scoring.json", "tn_triage.json"):
                protected_paths.add(cfg_dir / fname)
        if self.config.assets_path is not None:
            ap_res = self.config.assets_path.expanduser().resolve()
            protected_paths.add(ap_res)
            if ap_res.is_dir() or ap_res.name.endswith(".d"):
                protected_dirs.add(ap_res)
        if self.config.decisions_path is not None:
            dp_res = self.config.decisions_path.expanduser().resolve()
            protected_paths.add(dp_res)
            if dp_res.is_dir() or dp_res.name.endswith(".d"):
                protected_dirs.add(dp_res)
        cfg_p_paths, cfg_p_dirs, cfg_dec_dirs = load_cfg_yaml_protected_targets_from_dir(
            search_dirs=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
            anchor_bases=(db_res.parent, self.config.workspace_root, self._default_config_dir(), *protected_cfg_dirs),
        )
        protected_paths.update(cfg_p_paths)
        protected_dirs.update(cfg_p_dirs)
        protected_dirs.update(cfg_dec_dirs)

        if resolved in protected_paths:
            raise FilePathError(f"Refusing to overwrite protected workspace file: {resolved.name}")
        for anc in (resolved, *resolved.parents):
            if anc.name.lower() in ("assets.d", "decisions.d"):
                raise FilePathError(f"Refusing to export inside protected overlay directory: {anc.name}")
        for pdir in protected_dirs:
            if resolved == pdir or pdir in resolved.parents:
                raise FilePathError(f"Refusing to export inside protected overlay directory: {pdir.name}")
        low_suffix = resolved.suffix.lower()
        if low_suffix in {".db", ".duckdb", ".wal", ".sqlite", ".sqlite3", ".yaml", ".yml"}:
            raise FilePathError(f"Refusing to export over protected extension '{low_suffix}': {resolved.name}")

    def _handle_export_dossier(self, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_out = args.get("output_path")
        raw_fmt = args.get("format")
        if not isinstance(raw_out, str) or not raw_out.strip():
            raise ValueError("'output_path' is required and must be a non-empty path string.")
        if "\x00" in raw_out:
            raise ValueError("'output_path' contains forbidden NUL byte.")
        fmt = str(raw_fmt or "").strip().lower()
        if fmt not in _ALLOWED_EXPORT_FORMATS:
            raise ValueError(
                f"Unsupported format '{raw_fmt}'. Allowed: {', '.join(sorted(_ALLOWED_EXPORT_FORMATS))}."
            )
        finding_id = args.get("finding_id")
        if finding_id is not None:
            finding_id = str(finding_id).strip() or None
        if finding_id and fmt not in ("dossier-md", "dossier-html"):
            raise ValueError("'finding_id' only applies to dossier-md and dossier-html formats.")

        # Strict PFH confinement without widening allowed_roots on untrusted client path
        export_label = f"MCP Export ({fmt})"
        anchored_out = self._anchor_mcp_path(raw_out.strip())
        norm_out = self._prevalidate_writable_target_no_mkdir(anchored_out, label=export_label)
        self._assert_export_target_not_protected(norm_out)
        _assert_not_hardlinked_regular_path(norm_out, label=export_label)

        diff_engine_cls = _tools_attr("DiffEngine", DiffEngine)
        build_handoff_fn = _tools_attr("build_remediation_handoff", build_remediation_handoff)

        from vulnparse_pin.core.handoff import (
            _atomic_restore_bytes,
            _cleanup_missing_dirs,
            _collect_missing_dirs,
            _safe_unlink_regular_file,
            _snapshot_existing_regular_bytes,
            regular_file_matches_snapshot_strict,
        )

        with self._open_db_ro() as db:
            run_id, _, runs = _resolve_run_id(db, args.get("run_id"))
            diff_report = None
            if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html") and len(runs) >= 2:
                eff_reg = self._load_effective_decisions_registry()
                try:
                    diff_report = diff_engine_cls(db, decisions_registry=eff_reg).compare(
                        target_run_id=run_id, persist=False
                    )
                except NoBaselineRunError:
                    diff_report = None

            rendered_text: Optional[str] = None
            if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html"):
                from vulnparse_pin.reporting import renderer as _renderer

                if fmt == "dossier-md":
                    rendered_text = _renderer.render_dossier_markdown(db, run_id, finding_id=finding_id, diff_report=diff_report)
                elif fmt == "dossier-html":
                    rendered_text = _renderer.render_dossier_html(db, run_id, finding_id=finding_id, diff_report=diff_report)
                elif fmt == "roadmap-md":
                    rendered_text = _renderer.render_executive_roadmap_markdown(db, run_id, diff_report=diff_report)
                else:
                    rendered_text = _renderer.render_executive_roadmap_html(db, run_id, diff_report=diff_report)
            elif fmt in ("remediation-json", "remediation-md"):
                from vulnparse_pin.reporting.renderer import render_remediation_json, render_remediation_markdown

                rendered_text = (
                    render_remediation_json(db, run_id)
                    if fmt == "remediation-json"
                    else render_remediation_markdown(db, run_id)
                )
            elif fmt == "handoff-json":
                handoff = build_handoff_fn(db, run_id=run_id)
                rendered_text = (
                    json.dumps(handoff, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
                )

            missing_dirs = _collect_missing_dirs(norm_out.parent)
            pre_existed, pre_bytes = (
                _snapshot_existing_regular_bytes(norm_out)
                if os.path.lexists(str(norm_out))
                else (False, None)
            )
            fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
            try:
                target = self.pfh.ensure_writable_file(
                    norm_out,
                    label=export_label,
                    create_parents=True,
                    overwrite=True,
                )
                _check_no_symlinks_or_loops(target, label=export_label)
                self._assert_export_target_not_protected(target)
                _assert_not_hardlinked_regular_path(target, label=export_label)
                if rendered_text is not None:
                    self._atomic_write_text_pfh(target, rendered_text, label=export_label)
                elif fmt == "csv":
                    from vulnparse_pin.utils import csv_exporter as _csv_exp

                    _csv_exp.export_duckdb_csv(db, run_id, target, profile="full", pfh=self.pfh, csv_sanitization=True)
                else:
                    from vulnparse_pin.utils import reportgen as _reportgen

                    _reportgen.export_duckdb_json(db, run_id, target, presentation="namespace", pfh=self.pfh, pretty_print=True)
            except BaseException as orig_exc:
                rb_errs: List[tuple[Exception, str]] = []
                try:
                    if pre_existed and pre_bytes is not None:
                        if not regular_file_matches_snapshot_strict(norm_out, pre_bytes, label=export_label):
                            _atomic_restore_bytes(norm_out, pre_bytes, fmode=fmode, label=export_label)
                    elif (not pre_existed) and os.path.lexists(str(norm_out)):
                        _safe_unlink_regular_file(norm_out, label=export_label)
                except Exception as file_rb_exc:
                    rb_errs.append((file_rb_exc, f"file rollback failed: {file_rb_exc}"))
                if missing_dirs:
                    try:
                        _cleanup_missing_dirs(missing_dirs)
                    except Exception as dir_rb_exc:
                        rb_errs.append((dir_rb_exc, f"dir rollback failed: {dir_rb_exc}"))
                if rb_errs:
                    if len(rb_errs) == 1 and isinstance(rb_errs[0][0], FilePathError):
                        raise rb_errs[0][0] from orig_exc
                    msg = f"Export failed ({orig_exc}); rollback errors: {'; '.join(m for _, m in rb_errs)}"
                    raise (FilePathError(msg) if any(isinstance(e, FilePathError) for e, _ in rb_errs) else RuntimeError(msg)) from orig_exc
                raise

        size_bytes = target.stat().st_size if target.exists() else 0
        structured = {
            "run_id": run_id,
            "format": fmt,
            "output_path": str(target),
            "bytes_written": size_bytes,
        }
        return _tool_result(
            f"Exported {fmt} for run '{run_id}' to {target} ({size_bytes} bytes).",
            structured,
        )
