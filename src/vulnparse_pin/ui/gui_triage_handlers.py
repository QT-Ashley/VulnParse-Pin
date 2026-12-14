# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""BOD 26-04 3-Day Forensic Triage RPC handler mixin for ``VppGuiApp``."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import errno
import gzip
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
import zlib

from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.cli.subcommands.triage_pack_verify_cmd import (
    _build_decision_entries_from_clean_bundle,
    _normalize_digest_hex,
    _sanitize_path_segment,
)
from vulnparse_pin.core.assets_context import (
    assert_fragment_target_not_protected,
    upsert_decision,
    validate_safe_fragment_id,
    write_decision_fragment,
)
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import snapshot_db_run_state
from vulnparse_pin.core.handoff import (
    _atomic_restore_bytes,
    _cleanup_missing_dirs,
    _collect_missing_dirs,
    _safe_unlink_regular_file,
    _snapshot_existing_regular_bytes,
)
from vulnparse_pin.io.pfhandler import FilePathError, _UMASK_LOCK
from vulnparse_pin.mcp.handlers.common import (
    _HANDOFF_ID_RE,
    _parse_bool_strict,
    _parse_bounded_int,
    _resolve_run_id,
)
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import (
    _table_exists,
    get_triage_run,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    VERDICT_CLEAN,
    build_triage_plan,
    compile_triage_plan_kit_blobs,
    pack_triage_evidence,
    verify_triage_evidence_bundle,
)
from vulnparse_pin.triage.packager import (
    MAX_ARCHIVE_MEMBERS,
    VALID_FAIL_ON_MODES,
    _MAX_SEALED_BUNDLE_FILES,
    _check_decompression_limits,
    _open_regular_archive_fd,
    _validate_archive_member_relpath,
)
from vulnparse_pin.triage.playbook_loader import safe_read_regular_bytes

_TRIAGE_ID_RE = re.compile(r"\Atrg_v1_[0-9a-f]{16}\Z")
_SAFE_SUB_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_ALLOWED_ML_MODES = frozenset({"off", "shadow", "active"})
_ALLOWED_DECISION_STATUSES = frozenset({"deferred", "accepted", "mitigated"})
_INSPECT_TOP_FILES = frozenset(
    {
        "PLAYBOOK.md",
        "TRIAGE_REPORT.md",
        "triage_plan.json",
        "triage_evidence_manifest.json",
        "SHA256SUMS",
    }
)
_INSPECT_DEFAULT_ORDER: Tuple[str, ...] = (
    "TRIAGE_REPORT.md",
    "PLAYBOOK.md",
    "triage_evidence_manifest.json",
    "triage_plan.json",
    "SHA256SUMS",
)
_ALLOWED_ARTIFACT_INSPECT_EXTS: Tuple[str, ...] = (
    ".json",
    ".jsonl",
    ".ndjson",
    ".log",
    ".txt",
    ".csv",
    ".xml",
    ".yaml",
    ".yml",
    ".conf",
    ".cfg",
    ".ini",
    ".md",
)
_MAX_ARTIFACT_INSPECT_PARTS = 8
_MAX_INSPECT_REGULAR_FILES = _MAX_SEALED_BUNDLE_FILES
_MAX_INSPECT_WALK_ENTRIES = _MAX_SEALED_BUNDLE_FILES * 2
_MAX_INSPECT_BYTES = 2 * 1024 * 1024
_MAX_ARCHIVE_INSPECT_BYTES = 64 * 1024 * 1024
_MAX_PLAN_JSON_BYTES = 16 * 1024 * 1024
_MAX_ROLLBACK_SNAPSHOT_BYTES = 16 * 1024 * 1024


class _PreviewUnsupportedOrOversizedError(ValueError):
    """Non-security preview limit error (unsupported .tar/.zip format or >preview byte cap)."""


def _classify_triage_file_kind(rel_path: str) -> str:
    low = rel_path.lower()
    if low.endswith(".md"):
        return "markdown"
    if low.endswith(".json"):
        return "json"
    if low.endswith(".sh") or low.endswith(".ps1"):
        return "code"
    return "text"


def _is_allowed_inspect_rel_path(rel_path: str) -> bool:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path or "\\" in rel_path:
        return False
    if rel_path.startswith("/") or ".." in rel_path.split("/"):
        return False
    if rel_path in _INSPECT_TOP_FILES:
        return True
    parts = rel_path.split("/")
    if parts[0] == "artifacts":
        if not (2 <= len(parts) <= _MAX_ARTIFACT_INSPECT_PARTS):
            return False
        if not all(_SAFE_SUB_FILENAME_RE.fullmatch(seg) for seg in parts[1:]):
            return False
        return parts[-1].lower().endswith(_ALLOWED_ARTIFACT_INSPECT_EXTS)
    if len(parts) == 2:
        subdir, fname = parts
        if not _SAFE_SUB_FILENAME_RE.fullmatch(fname):
            return False
        if subdir == "guides" and fname.endswith(".md"):
            return True
        if subdir == "scripts" and (fname.endswith(".sh") or fname.endswith(".ps1")):
            return True
        return False
    return False


def _sort_inspect_available_files(paths: List[str]) -> List[str]:
    def _sort_key(rel: str) -> Tuple[int, str]:
        if rel == "TRIAGE_REPORT.md":
            return (0, rel)
        if rel == "PLAYBOOK.md":
            return (1, rel)
        if rel.startswith("guides/"):
            return (2, rel)
        if rel.startswith("scripts/"):
            return (3, rel)
        if rel.startswith("artifacts/"):
            return (4, rel)
        if rel == "triage_evidence_manifest.json":
            return (5, rel)
        if rel == "triage_plan.json":
            return (6, rel)
        if rel == "SHA256SUMS":
            return (7, rel)
        return (8, rel)

    return sorted(dict.fromkeys(paths), key=_sort_key)


def _validate_inspect_rel_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("'rel_path' must be a non-empty relative path string.")
    cleaned = raw.strip()
    if not _is_allowed_inspect_rel_path(cleaned):
        raise ValueError(
            f"Refusing non-allowlisted triage artifact path {cleaned!r}. "
            "Permitted files: PLAYBOOK.md, TRIAGE_REPORT.md, triage_plan.json, "
            "triage_evidence_manifest.json, SHA256SUMS, guides/*.md, scripts/*.sh, "
            "scripts/*.ps1, and allowlisted text/log/json files under artifacts/."
        )
    return cleaned


def _parse_str_list_or_csv(
    raw: Any,
    *,
    field_name: str,
    max_items: int = 200,
) -> Optional[List[str]]:
    if raw is None:
        return None
    if isinstance(raw, str):
        if "\x00" in raw:
            raise ValueError(f"'{field_name}' contains forbidden NUL byte.")
        items = [part.strip() for part in raw.split(",") if part.strip()]
        if not items:
            return None
        if len(items) > max_items:
            raise ValueError(f"'{field_name}' must contain at most {max_items} items.")
        return items
    if isinstance(raw, list):
        items = []
        for entry in raw:
            if not isinstance(entry, str) or not entry.strip() or "\x00" in entry:
                raise ValueError(f"'{field_name}' must contain non-empty strings without NUL bytes.")
            items.append(entry.strip())
        if len(items) > max_items:
            raise ValueError(f"'{field_name}' must contain at most {max_items} items.")
        return items if items else None
    raise ValueError(f"'{field_name}' must be a list of strings or a comma-separated string.")


def _reject_control_chars(raw: str, *, field_name: str) -> str:
    if "\x00" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"'{field_name}' contains forbidden control or NUL characters.")
    return raw


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token}")


def _is_targz_path(p: Path) -> bool:
    low = p.name.lower()
    return low.endswith(".tar.gz") or low.endswith(".tgz")


def _assert_no_hardlink(st: os.stat_result, path: Path, *, label: str) -> None:
    if os.name == "posix" and int(getattr(st, "st_nlink", 1)) > 1:
        raise FilePathError(
            f"Refusing hardlinked file (nlink={st.st_nlink}) for {label}: {path.name}"
        )


def _read_bundle_regular_file_no_hardlink(
    target_file: Path,
    *,
    expected_stat: Optional[os.stat_result] = None,
    max_bytes: int,
    label: str,
) -> bytes:
    """Open with O_NOFOLLOW, verify fstat regular/no-hardlink/same-inode, and read bounded bytes."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(target_file), open_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", errno.ELOOP)):
            raise FilePathError(f"Refusing symlink {label}: {target_file.name}") from exc
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(f"Triage artifact '{target_file.name}' not found.") from exc
        raise FilePathError(f"Unable to open {label} '{target_file.name}': {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise FilePathError(f"Refusing non-regular {label}: {target_file.name}")
        _assert_no_hardlink(fst, target_file, label=label)
        if expected_stat is not None and (fst.st_dev, fst.st_ino) != (
            expected_stat.st_dev,
            expected_stat.st_ino,
        ):
            raise FilePathError(
                f"Refusing {label}: file changed between lstat and open (TOCTOU inode mismatch)."
            )
        if int(fst.st_size) > max_bytes:
            raise _PreviewUnsupportedOrOversizedError(
                f"{label} exceeds {max_bytes} byte limit: {target_file.name}"
            )

        chunks: List[bytes] = []
        total = 0
        chunk_size = 65536
        while True:
            remaining = (max_bytes + 1) - total
            if remaining <= 0:
                break
            chunk = os.read(fd, min(chunk_size, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise _PreviewUnsupportedOrOversizedError(
                    f"{label} exceeds {max_bytes} byte limit: {target_file.name}"
                )
        return b"".join(chunks)
    finally:
        os.close(fd)


def _parse_nonempty_str_set(raw: Any, *, field_name: str, uppercase: bool = False) -> set[str]:
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a JSON array of strings.")
    out: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"'{field_name}' must contain only non-empty strings.")
        cleaned = item.strip()
        out.add(cleaned.upper() if uppercase else cleaned)
    return out


def _validate_unregistered_triage_backfill(
    rw_db: Any,
    *,
    run_id: str,
    triage_id: str,
    plan: Optional[Dict[str, Any]],
    manifest: Dict[str, Any],
) -> None:
    """Validate plan-vs-manifest parity and DuckDB run/finding existence before backfilling."""
    if not isinstance(plan, dict) or plan.get("schema_version") != "TriagePlan@1.0":
        raise ValueError(
            f"Refusing to backfill unregistered triage run '{triage_id}': "
            "sealed plan must be a valid TriagePlan@1.0 object."
        )
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "TriageEvidenceManifest@1.0":
        raise ValueError(
            f"Refusing to backfill unregistered triage run '{triage_id}': "
            "manifest must be a valid TriageEvidenceManifest@1.0 object."
        )

    plan_tid = str(plan.get("triage_id") or "").strip()
    plan_rid = str(plan.get("run_id") or "").strip()
    manifest_tid = str(manifest.get("triage_id") or "").strip()
    manifest_rid = str(manifest.get("run_id") or "").strip()
    if not _TRIAGE_ID_RE.fullmatch(triage_id) or plan_tid != triage_id or manifest_tid != triage_id:
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}': plan/manifest triage_id mismatch."
        )
    if not run_id or plan_rid != run_id or manifest_rid != run_id:
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}': plan/manifest run_id mismatch."
        )

    raw_targets = plan.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}': sealed plan must contain non-empty targets."
        )

    plan_asset_ids: set[str] = set()
    plan_finding_ids: set[str] = set()
    plan_cves: set[str] = set()
    plan_pairs: set[Tuple[str, str]] = set()
    for tgt in raw_targets:
        if not isinstance(tgt, dict):
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan target entry must be an object."
            )
        raw_aid = tgt.get("asset_id")
        if not isinstance(raw_aid, str) or not raw_aid.strip():
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan target is missing valid asset_id."
            )
        aid = raw_aid.strip()
        tgt_fids = _parse_nonempty_str_set(tgt.get("finding_ids"), field_name="plan.targets[].finding_ids")
        if not tgt_fids:
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': target '{aid}' has no finding_ids."
            )
        tgt_cves = (
            _parse_nonempty_str_set(tgt.get("cves"), field_name="plan.targets[].cves", uppercase=True)
            if tgt.get("cves") is not None
            else set()
        )
        plan_asset_ids.add(aid)
        plan_finding_ids.update(tgt_fids)
        plan_cves.update(tgt_cves)
        for fid in tgt_fids:
            plan_pairs.add((aid, fid))

    manifest_scope = manifest.get("scope")
    if not isinstance(manifest_scope, dict):
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}': manifest is missing a valid 'scope' object."
        )
    manifest_assets = _parse_nonempty_str_set(
        manifest_scope.get("asset_ids"), field_name="manifest.scope.asset_ids"
    )
    manifest_findings = _parse_nonempty_str_set(
        manifest_scope.get("finding_ids"), field_name="manifest.scope.finding_ids"
    )
    manifest_cves = _parse_nonempty_str_set(
        manifest_scope.get("cves"), field_name="manifest.scope.cves", uppercase=True
    )
    if (
        manifest_assets != plan_asset_ids
        or manifest_findings != plan_finding_ids
        or manifest_cves != plan_cves
    ):
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            "plan targets scope (asset_ids/finding_ids/cves) disagrees with manifest scope."
        )

    if plan.get("target_asset_ids") is not None:
        if _parse_nonempty_str_set(plan.get("target_asset_ids"), field_name="plan.target_asset_ids") != plan_asset_ids:
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan.target_asset_ids disagrees with plan.targets."
            )
    if plan.get("target_finding_ids") is not None:
        if _parse_nonempty_str_set(plan.get("target_finding_ids"), field_name="plan.target_finding_ids") != plan_finding_ids:
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan.target_finding_ids disagrees with plan.targets."
            )
    if isinstance(plan.get("scope"), dict):
        p_scope = plan["scope"]
        if p_scope.get("asset_ids") is not None and (
            _parse_nonempty_str_set(p_scope.get("asset_ids"), field_name="plan.scope.asset_ids") != plan_asset_ids
        ):
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan.scope.asset_ids disagrees with plan.targets."
            )
        if p_scope.get("finding_ids") is not None and (
            _parse_nonempty_str_set(p_scope.get("finding_ids"), field_name="plan.scope.finding_ids") != plan_finding_ids
        ):
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan.scope.finding_ids disagrees with plan.targets."
            )
        if p_scope.get("cves") is not None and (
            _parse_nonempty_str_set(p_scope.get("cves"), field_name="plan.scope.cves", uppercase=True) != plan_cves
        ):
            raise ValueError(
                f"Refusing to backfill triage run '{triage_id}': plan.scope.cves disagrees with plan.targets."
            )

    if not _table_exists(rw_db.conn, "runs") or not _table_exists(rw_db.conn, "findings"):
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}': DuckDB workspace is missing runs/findings tables."
        )
    run_row = rw_db.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [run_id]).fetchone()
    if run_row is None:
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}': run_id '{run_id}' does not exist in DuckDB runs."
        )

    cur_findings = rw_db.execute(
        "SELECT asset_id, finding_id FROM findings WHERE run_id = ?",
        [run_id],
    )
    db_pairs = {
        (str(row[0]).strip(), str(row[1]).strip())
        for row in (cur_findings.fetchall() or [])
        if row and row[0] is not None and row[1] is not None
    }
    missing_pairs = sorted(plan_pairs - db_pairs)
    if missing_pairs:
        sample = ", ".join(f"({aid}, {fid})" for aid, fid in missing_pairs[:5])
        raise ValueError(
            f"Refusing to backfill triage run '{triage_id}' (run '{run_id}'): "
            f"plan/manifest target(s) not found in DuckDB findings: {sample}."
        )


class _BoundedDecompressReader:
    """Streaming wrapper enforcing decompressed byte and ratio caps on every chunk."""

    def __init__(self, stream: Any, *, archive_size: int, max_decompressed: int) -> None:
        self._stream = stream
        self._archive_size = int(archive_size)
        self._max_decompressed = int(max_decompressed)
        self.total_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk_cap = 65536
        if size is None or size < 0:
            out = bytearray()
            while True:
                chunk = self._stream.read(chunk_cap)
                if not chunk:
                    break
                self.total_read += len(chunk)
                if self.total_read > self._max_decompressed:
                    raise ValueError(
                        f"Archive inspection aborted: decompressed bytes ({self.total_read}) exceed "
                        f"maximum limit ({self._max_decompressed})."
                    )
                _check_decompression_limits(
                    total_extracted=self.total_read,
                    archive_size=self._archive_size,
                )
                out.extend(chunk)
            return bytes(out)

        remaining = int(size)
        out = bytearray()
        while remaining > 0:
            step = min(remaining, chunk_cap)
            chunk = self._stream.read(step)
            if not chunk:
                break
            self.total_read += len(chunk)
            if self.total_read > self._max_decompressed:
                raise ValueError(
                    f"Archive inspection aborted: decompressed bytes ({self.total_read}) exceed "
                    f"maximum limit ({self._max_decompressed})."
                )
            _check_decompression_limits(
                total_extracted=self.total_read,
                archive_size=self._archive_size,
            )
            out.extend(chunk)
            remaining -= len(chunk)
        return bytes(out)


class GuiTriageHandlersMixin:
    """Mixin adding BOD 26-04 Forensic Triage RPCs to ``VppGuiApp``."""

    def _anchor_gui_triage_path(self, raw: Any, *, field_name: str) -> Path:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"'{field_name}' must be a non-empty path string.")
        cleaned = _reject_control_chars(raw.strip(), field_name=field_name)
        cand = Path(cleaned).expanduser()
        if not cand.is_absolute():
            cand = self._default_config_dir() / cand
        return cand

    def _gui_triage_protected_sets(self) -> Tuple[set[Path], set[Path]]:
        db_res = Path(self.config.db_path).expanduser().resolve(strict=False)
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
        base_res = self._default_config_dir().resolve(strict=False)
        for name in ("decisions.yaml", "assets.yaml", "config.yaml", "scoring.json", "tn_triage.json"):
            protected_paths.add(base_res / name)
        protected_dirs.add(base_res / "assets.d")
        protected_dirs.add(base_res / "decisions.d")
        for cfg_p in (self.config.assets_path, self.config.decisions_path):
            if cfg_p is not None:
                c_res = Path(cfg_p).expanduser().resolve(strict=False)
                protected_paths.add(c_res)
                if c_res.is_dir() or c_res.name.endswith(".d"):
                    protected_dirs.add(c_res)
        return protected_paths, protected_dirs

    def _assert_not_protected_triage_target(
        self,
        candidate: Path,
        *,
        label: str,
        allow_decisions_d: bool = False,
    ) -> None:
        resolved = candidate.expanduser().resolve(strict=False)
        protected_paths, protected_dirs = self._gui_triage_protected_sets()
        if resolved in protected_paths:
            raise FilePathError(f"Refusing protected workspace path for {label}: {candidate.name}")
        for pdir in protected_dirs:
            if allow_decisions_d and pdir.name.lower() == "decisions.d":
                continue
            if resolved == pdir or resolved.is_relative_to(pdir):
                raise FilePathError(
                    f"Refusing protected workspace directory for {label}: {candidate.name}"
                )
        if not allow_decisions_d:
            self.dispatcher._assert_export_target_not_protected(resolved)

    def _authorize_gui_read_path(self, raw_path: Path, *, label: str) -> Path:
        _check_no_symlinks_or_loops(raw_path, label=label)
        self.pfh._assert_not_forbidden_symlink(raw_path, label, op="read")
        norm = self.pfh.normalize(raw_path)
        if getattr(self.pfh, "allowed_roots", None):
            self.pfh._assert_within_roots(norm, label)
        db_res = Path(self.config.db_path).expanduser().resolve(strict=False)
        norm_res = norm.resolve(strict=False)
        if norm_res in {db_res, Path(f"{db_res}.wal"), Path(f"{db_res}.tmp")}:
            raise FilePathError(f"Refusing DuckDB storage file for {label}: {norm.name}")
        return norm

    def _authorize_gui_write_dir(self, raw_path: Path, *, label: str) -> Path:
        _check_no_symlinks_or_loops(raw_path, label=label)
        self.pfh._assert_not_forbidden_symlink(raw_path, label, op="write")
        norm = self.pfh.normalize(raw_path)
        if self.pfh.enforce_roots_on_write:
            self.pfh._assert_within_roots(norm, label)
        if os.path.lexists(str(norm)):
            st = os.lstat(str(norm))
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise FilePathError(f"{label} exists and is not a directory: {norm.name}")
        self._assert_not_protected_triage_target(norm, label=label, allow_decisions_d=False)
        return norm

    def _authorize_gui_write_file(self, raw_path: Path, *, label: str) -> Path:
        _check_no_symlinks_or_loops(raw_path, label=label)
        self.pfh._assert_not_forbidden_symlink(raw_path, label, op="write")
        norm = self.pfh.normalize(raw_path)
        if self.pfh.enforce_roots_on_write:
            self.pfh._assert_within_roots(norm, label)
        if os.path.lexists(str(norm)):
            st = os.lstat(str(norm))
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise FilePathError(f"Refusing non-regular or symlink file for {label}: {norm.name}")
        self._assert_not_protected_triage_target(norm, label=label, allow_decisions_d=False)
        return norm

    def _resolve_gui_hmac_bytes(
        self,
        args: Dict[str, Any],
        *,
        require: bool = False,
        default_env_if_unset: bool = False,
    ) -> Optional[bytes]:
        """Resolve HMAC bytes strictly from VP_TRIAGE_HMAC_KEY without exposing an env-var oracle."""
        if "hmac_key" in args and args.get("hmac_key") is not None:
            raise ValueError(
                "Raw HMAC keys are not accepted over HTTP; set VP_TRIAGE_HMAC_KEY in the server environment."
            )
        raw_env = args.get("triage_hmac_env")
        if raw_env is not None:
            if not isinstance(raw_env, str):
                raise ValueError("'triage_hmac_env' must be a string when provided.")
            cleaned_env = raw_env.strip()
            if cleaned_env and cleaned_env != TRIAGE_HMAC_ENV:
                raise ValueError(
                    f"Only '{TRIAGE_HMAC_ENV}' is permitted for 'triage_hmac_env' in GUI mode."
                )
        raw_secret = os.environ.get(TRIAGE_HMAC_ENV)
        if raw_secret and raw_secret.strip():
            return raw_secret.encode("utf-8")
        if require:
            raise ValueError(
                f"'require_hmac=True' requires signing credential in server environment variable '{TRIAGE_HMAC_ENV}'."
            )
        if default_env_if_unset:
            return None
        return None

    def _lookup_triage_bundle_path_by_id(
        self,
        triage_id: str,
        *,
        run_id: Optional[str] = None,
    ) -> Tuple[Path, Dict[str, Any]]:
        if not isinstance(triage_id, str) or not _TRIAGE_ID_RE.fullmatch(triage_id.strip()):
            raise ValueError(
                f"Invalid 'triage_id' {triage_id!r}: must match ^trg_v1_[0-9a-f]{{16}}$."
            )
        tid = triage_id.strip()
        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                resolved_run_id: Optional[str] = None
                if run_id is not None and str(run_id).strip():
                    resolved_run_id, _, _ = _resolve_run_id(db, str(run_id).strip())
                row = get_triage_run(db, triage_id=tid, run_id=resolved_run_id)
                if row is None and resolved_run_id is not None:
                    row = get_triage_run(db, triage_id=tid)
        if row is None:
            raise FileNotFoundError(f"Triage run '{tid}' not found in DuckDB workspace.")
        raw_bundle = str(row.get("bundle_path") or "").strip()
        if not raw_bundle:
            raise FileNotFoundError(
                f"Triage run '{tid}' does not have a recorded bundle_path on disk."
            )
        cand = Path(raw_bundle).expanduser()
        if not cand.is_absolute():
            cand = self._default_config_dir() / cand
        return self._authorize_gui_read_path(cand, label=f"triage bundle '{tid}'"), row

    def _inspect_bundle_path(
        self,
        bundle_path: Path,
        *,
        requested_rel: Optional[str] = None,
    ) -> Dict[str, Any]:
        _check_no_symlinks_or_loops(bundle_path, label="triage bundle path")
        self.pfh._assert_not_forbidden_symlink(bundle_path, "triage bundle path", op="read")
        if getattr(self.pfh, "allowed_roots", None):
            self.pfh._assert_within_roots(self.pfh.normalize(bundle_path), "triage bundle path")
        if not os.path.lexists(str(bundle_path)):
            raise FileNotFoundError(f"Triage bundle path does not exist: {bundle_path}")
        st = os.lstat(str(bundle_path))
        if stat.S_ISLNK(st.st_mode):
            raise FilePathError(f"Refusing symlink triage bundle path: {bundle_path}")

        if stat.S_ISREG(st.st_mode):
            if bundle_path.name == "triage_evidence_manifest.json":
                bundle_path = self._authorize_gui_read_path(
                    bundle_path.parent, label="triage bundle directory"
                )
                st = os.lstat(str(bundle_path))
            elif _is_targz_path(bundle_path):
                return self._inspect_targz_bundle(bundle_path, requested_rel=requested_rel)
            elif bundle_path.name.lower().endswith((".tar", ".zip")):
                raise _PreviewUnsupportedOrOversizedError(
                    f"Expected a triage bundle directory or .tar.gz archive for preview, got file '{bundle_path.name}'."
                )
            else:
                raise ValueError(
                    f"Expected a triage bundle directory or .tar.gz archive, got file '{bundle_path.name}'."
                )

        if not stat.S_ISDIR(st.st_mode):
            raise FilePathError(f"Triage bundle path is not a directory or .tar.gz archive: {bundle_path}")

        auth_dir = self.pfh.ensure_readable_dir(bundle_path, label="triage bundle directory", log=False)
        available: List[str] = []
        walk_visited = 0
        regular_file_count = 0
        for top_name in sorted(_INSPECT_TOP_FILES):
            cand = auth_dir / top_name
            if os.path.lexists(str(cand)):
                walk_visited += 1
                if walk_visited > _MAX_INSPECT_WALK_ENTRIES:
                    raise ValueError("Bundle directory exceeds maximum member count for inspection.")
                st_c = os.lstat(str(cand))
                if stat.S_ISREG(st_c.st_mode) and not stat.S_ISLNK(st_c.st_mode):
                    regular_file_count += 1
                    if regular_file_count > _MAX_INSPECT_REGULAR_FILES:
                        raise ValueError("Bundle directory exceeds maximum member count for inspection.")
                    available.append(top_name)
        for sub_name in ("guides", "scripts"):
            sub_dir = auth_dir / sub_name
            if os.path.lexists(str(sub_dir)):
                st_s = os.lstat(str(sub_dir))
                if stat.S_ISDIR(st_s.st_mode) and not stat.S_ISLNK(st_s.st_mode):
                    for fname in sorted(os.listdir(sub_dir)):
                        walk_visited += 1
                        if walk_visited > _MAX_INSPECT_WALK_ENTRIES:
                            raise ValueError("Bundle directory exceeds maximum member count for inspection.")
                        child = sub_dir / fname
                        st_ch = os.lstat(str(child))
                        if stat.S_ISREG(st_ch.st_mode) and not stat.S_ISLNK(st_ch.st_mode):
                            regular_file_count += 1
                            if regular_file_count > _MAX_INSPECT_REGULAR_FILES:
                                raise ValueError("Bundle directory exceeds maximum member count for inspection.")
                            rel = f"{sub_name}/{fname}"
                            if _is_allowed_inspect_rel_path(rel):
                                available.append(rel)

        art_root = auth_dir / "artifacts"
        if os.path.lexists(str(art_root)):
            st_art = os.lstat(str(art_root))
            if stat.S_ISDIR(st_art.st_mode) and not stat.S_ISLNK(st_art.st_mode):
                walk_stack: List[Tuple[Path, Tuple[str, ...]]] = [(art_root, ("artifacts",))]
                while walk_stack:
                    cur_dir, rel_parts = walk_stack.pop()
                    if len(rel_parts) >= _MAX_ARTIFACT_INSPECT_PARTS:
                        continue
                    try:
                        entries = sorted(os.listdir(cur_dir))
                    except OSError:
                        continue
                    subdirs_to_push: List[Tuple[Path, Tuple[str, ...]]] = []
                    for entry in entries:
                        walk_visited += 1
                        if walk_visited > _MAX_INSPECT_WALK_ENTRIES:
                            raise ValueError("Bundle directory exceeds maximum member count for inspection.")
                        child = cur_dir / entry
                        try:
                            st_ch = os.lstat(str(child))
                        except OSError:
                            continue
                        if stat.S_ISLNK(st_ch.st_mode):
                            continue
                        if stat.S_ISREG(st_ch.st_mode):
                            regular_file_count += 1
                            if regular_file_count > _MAX_INSPECT_REGULAR_FILES:
                                raise ValueError("Bundle directory exceeds maximum member count for inspection.")
                            if _SAFE_SUB_FILENAME_RE.fullmatch(entry):
                                rel = "/".join(rel_parts + (entry,))
                                if _is_allowed_inspect_rel_path(rel):
                                    available.append(rel)
                        elif stat.S_ISDIR(st_ch.st_mode) and _SAFE_SUB_FILENAME_RE.fullmatch(entry):
                            child_parts = rel_parts + (entry,)
                            if len(child_parts) < _MAX_ARTIFACT_INSPECT_PARTS:
                                subdirs_to_push.append((child, child_parts))
                    for item in reversed(subdirs_to_push):
                        walk_stack.append(item)

        available = _sort_inspect_available_files(available)

        selected_rel: Optional[str] = None
        if requested_rel is not None:
            selected_rel = _validate_inspect_rel_path(requested_rel)
        else:
            candidates = [p for p in _INSPECT_DEFAULT_ORDER if p in available] + [
                p for p in available if p not in _INSPECT_DEFAULT_ORDER
            ]
            oversized_dir_candidate: Optional[str] = None
            for cand_rel in candidates:
                cand_p = auth_dir / Path(*cand_rel.split("/"))
                try:
                    st_cand = os.lstat(str(cand_p))
                except OSError:
                    continue
                if stat.S_ISLNK(st_cand.st_mode) or not stat.S_ISREG(st_cand.st_mode):
                    continue
                if int(st_cand.st_size) <= _MAX_INSPECT_BYTES:
                    selected_rel = cand_rel
                    break
                if oversized_dir_candidate is None:
                    oversized_dir_candidate = cand_rel
            if selected_rel is None and oversized_dir_candidate is not None:
                raise _PreviewUnsupportedOrOversizedError(
                    f"triage artifact '{oversized_dir_candidate}' exceeds {_MAX_INSPECT_BYTES} byte limit: "
                    f"{Path(oversized_dir_candidate).name}"
                )

        if selected_rel is None:
            raise FileNotFoundError(f"No allowlisted triage kit or report files found in '{auth_dir}'.")

        target_file = auth_dir / Path(*selected_rel.split("/"))
        _check_no_symlinks_or_loops(target_file, label=f"triage artifact '{selected_rel}'")
        self.pfh._assert_not_forbidden_symlink(target_file, f"triage artifact '{selected_rel}'", op="read")
        if getattr(self.pfh, "allowed_roots", None):
            self.pfh._assert_within_roots(
                self.pfh.normalize(target_file), f"triage artifact '{selected_rel}'"
            )
        if not os.path.lexists(str(target_file)):
            raise FileNotFoundError(f"Triage artifact '{selected_rel}' not found in bundle.")
        st_tf = os.lstat(str(target_file))
        if stat.S_ISLNK(st_tf.st_mode) or not stat.S_ISREG(st_tf.st_mode):
            raise FilePathError(f"Refusing non-regular or symlink triage artifact: {selected_rel}")
        _assert_no_hardlink(st_tf, target_file, label=f"triage artifact '{selected_rel}'")

        raw_bytes = _read_bundle_regular_file_no_hardlink(
            target_file,
            expected_stat=st_tf,
            max_bytes=_MAX_INSPECT_BYTES,
            label=f"triage artifact '{selected_rel}'",
        )
        return {
            "bundle_path": str(auth_dir),
            "available_files": available,
            "rel_path": selected_rel,
            "kind": _classify_triage_file_kind(selected_rel),
            "size_bytes": len(raw_bytes),
            "content": raw_bytes.decode("utf-8", errors="replace"),
        }

    def _inspect_targz_bundle(
        self,
        archive_path: Path,
        *,
        requested_rel: Optional[str] = None,
    ) -> Dict[str, Any]:
        selected_req: Optional[str] = (
            _validate_inspect_rel_path(requested_rel) if requested_rel is not None else None
        )
        fh, archive_size = _open_regular_archive_fd(archive_path, pfh=self.pfh)
        try:
            with fh:
                st_arch = os.fstat(fh.fileno())
                _assert_no_hardlink(st_arch, archive_path, label="triage evidence archive")
                if archive_size > _MAX_ARCHIVE_INSPECT_BYTES:
                    raise _PreviewUnsupportedOrOversizedError(
                        f"Archive exceeds {_MAX_ARCHIVE_INSPECT_BYTES} byte inspector cap: {archive_path.name}"
                    )
                available: List[str] = []
                seen_rel: set[str] = set()
                best_rel: Optional[str] = None
                best_rank: Optional[int] = None
                best_data: Optional[bytes] = None
                oversized_candidate: Optional[str] = None
                header_count = 0
                reg_file_count = 0

                with gzip.GzipFile(fileobj=fh, mode="rb") as gz_fh:
                    bounded = _BoundedDecompressReader(
                        gz_fh,
                        archive_size=archive_size,
                        max_decompressed=_MAX_ARCHIVE_INSPECT_BYTES,
                    )
                    with tarfile.open(fileobj=bounded, mode="r|") as tf:
                        for member in tf:
                            header_count += 1
                            if header_count > _MAX_INSPECT_WALK_ENTRIES:
                                raise ValueError("Archive exceeds maximum member count for inspection.")
                            if (
                                member.issym()
                                or member.islnk()
                                or member.ischr()
                                or member.isblk()
                                or member.isfifo()
                                or member.isdev()
                            ):
                                raise ValueError(
                                    f"Refusing unsafe non-regular tar member during inspection: {member.name!r}"
                                )
                            if not (member.isreg() or member.isdir()):
                                raise ValueError(f"Refusing unsupported tar member type: {member.name!r}")
                            if member.isreg():
                                reg_file_count += 1
                                if reg_file_count > _MAX_INSPECT_REGULAR_FILES:
                                    raise ValueError("Archive exceeds maximum member count for inspection.")
                            rel = _validate_archive_member_relpath(
                                member.name, allow_empty_dir=member.isdir()
                            )
                            if rel is None or member.isdir() or not _is_allowed_inspect_rel_path(rel):
                                continue
                            if rel not in seen_rel:
                                seen_rel.add(rel)
                                available.append(rel)

                            want_read = False
                            cand_rank = 0
                            if selected_req is not None:
                                want_read = rel == selected_req and best_data is None
                            else:
                                if rel in _INSPECT_DEFAULT_ORDER:
                                    cand_rank = _INSPECT_DEFAULT_ORDER.index(rel)
                                else:
                                    cand_rank = len(_INSPECT_DEFAULT_ORDER) + len(available)
                                if best_rank is None or cand_rank < best_rank:
                                    want_read = True

                            if want_read:
                                if member.size < 0 or member.size > _MAX_INSPECT_BYTES:
                                    if selected_req is not None:
                                        raise _PreviewUnsupportedOrOversizedError(
                                            f"Archive member '{rel}' exceeds {_MAX_INSPECT_BYTES} byte inspector cap."
                                        )
                                    if oversized_candidate is None:
                                        oversized_candidate = rel
                                    continue
                                extracted = tf.extractfile(member)
                                if extracted is None:
                                    raise FileNotFoundError(f"Unable to read archive member '{rel}'.")
                                data = extracted.read(_MAX_INSPECT_BYTES + 1)
                                if len(data) > _MAX_INSPECT_BYTES:
                                    if selected_req is not None:
                                        raise _PreviewUnsupportedOrOversizedError(
                                            f"Archive member '{rel}' exceeds {_MAX_INSPECT_BYTES} byte inspector cap."
                                        )
                                    if oversized_candidate is None:
                                        oversized_candidate = rel
                                    continue
                                best_rel = rel
                                best_rank = cand_rank
                                best_data = data
        except (ValueError, FileNotFoundError, FilePathError):
            raise
        except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
            raise ValueError(f"Failed reading triage archive '{archive_path.name}': {exc}") from exc

        available = _sort_inspect_available_files(available)
        if best_rel is None or best_data is None:
            if selected_req is None and oversized_candidate is not None:
                raise _PreviewUnsupportedOrOversizedError(
                    f"Archive member '{oversized_candidate}' exceeds {_MAX_INSPECT_BYTES} byte inspector cap."
                )
            raise FileNotFoundError(
                f"Triage artifact '{selected_req or '(default)'}' not found in archive '{archive_path.name}'."
            )

        return {
            "bundle_path": str(archive_path),
            "available_files": available,
            "rel_path": best_rel,
            "kind": _classify_triage_file_kind(best_rel),
            "size_bytes": len(best_data),
            "content": best_data.decode("utf-8", errors="replace"),
        }

    def _record_gui_triage_evidence_to_db(
        self,
        *,
        run_id: str,
        triage_id: str,
        plan: Optional[Dict[str, Any]],
        manifest: Dict[str, Any],
        status: str,
        event_type: str,
        bundle_path: str,
        require_existing_digest_match: bool = False,
        hmac_verified: bool = False,
    ) -> int:
        status_u = str(status or "").strip().upper()
        with self._exec_lock:
            with self.dispatcher._open_db_rw() as rw_db:
                db_snapshot = snapshot_db_run_state(
                    rw_db,
                    run_id,
                    run_columns=(),
                    tables=("ledger_events",),
                )
                prev_row: Optional[Tuple[Tuple[str, ...], Tuple[Any, ...]]] = None
                if _table_exists(rw_db.conn, "triage_runs"):
                    cur_prev = rw_db.execute(
                        "SELECT * FROM triage_runs WHERE run_id = ? AND triage_id = ?",
                        [run_id, triage_id],
                    )
                    raw_prev = cur_prev.fetchone()
                    if raw_prev is not None and cur_prev.description:
                        prev_row = (
                            tuple(str(d[0]) for d in cur_prev.description),
                            tuple(raw_prev),
                        )

                incoming_integrity = (
                    manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
                )
                existing = get_triage_run(rw_db, triage_id=triage_id, run_id=run_id)
                if existing is None:
                    if plan is None:
                        raise ValueError(
                            f"Triage run '{triage_id}' (run '{run_id}') not found in DuckDB and no sealed plan is available."
                        )
                    if status_u == "VERIFIED" and (
                        incoming_integrity.get("signature_alg") != "hmac-sha256"
                        or not hmac_verified
                        or not _normalize_digest_hex(incoming_integrity.get("hmac_sha256"))
                    ):
                        raise ValueError(
                            f"Refusing to record VERIFIED status for unregistered triage run '{triage_id}' "
                            f"(run '{run_id}') without a verified HMAC-SHA256 signature "
                            f"(configure {TRIAGE_HMAC_ENV} or pre-register the triage plan in DuckDB)."
                        )
                    _validate_unregistered_triage_backfill(
                        rw_db,
                        run_id=run_id,
                        triage_id=triage_id,
                        plan=plan,
                        manifest=manifest,
                    )
                else:
                    if status_u == "VERIFIED" and not isinstance(plan, dict):
                        raise ValueError(
                            "Refusing to record VERIFIED status without verified sealed triage_plan.json."
                        )
                    stored_assets = {
                        str(x).strip()
                        for x in (existing.get("target_asset_ids") or [])
                        if str(x or "").strip()
                    }
                    stored_findings = {
                        str(x).strip()
                        for x in (existing.get("target_finding_ids") or [])
                        if str(x or "").strip()
                    }
                    incoming_scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
                    incoming_assets = {
                        str(x).strip()
                        for x in (incoming_scope.get("asset_ids") or [])
                        if str(x or "").strip()
                    }
                    incoming_findings = {
                        str(x).strip()
                        for x in (incoming_scope.get("finding_ids") or [])
                        if str(x or "").strip()
                    }
                    if incoming_assets != stored_assets or incoming_findings != stored_findings:
                        raise ValueError(
                            f"Refusing to update triage run '{triage_id}' (run '{run_id}'): "
                            "manifest scope asset_ids/finding_ids do not match stored triage plan scope."
                        )

                    existing_status = str(existing.get("status") or "").strip().upper()
                    if status_u == "PACKED" and existing_status in ("PACKED", "VERIFIED"):
                        raise ValueError(
                            f"Refusing to overwrite already-{existing_status} triage run '{triage_id}' "
                            f"(run '{run_id}'): compile a new triage plan for subsequent collection waves."
                        )

                    existing_manifest = (
                        existing.get("manifest") if isinstance(existing.get("manifest"), dict) else {}
                    )
                    existing_integrity = (
                        existing_manifest.get("integrity")
                        if isinstance(existing_manifest.get("integrity"), dict)
                        else {}
                    )

                    if require_existing_digest_match or status_u == "VERIFIED":
                        stored_sha = _normalize_digest_hex(existing.get("manifest_sha256"))
                        incoming_sha = _normalize_digest_hex(incoming_integrity.get("payload_sha256"))
                        if stored_sha:
                            if not incoming_sha or not hmac.compare_digest(stored_sha, incoming_sha):
                                raise ValueError(
                                    f"Refusing to overwrite already-packed triage run '{triage_id}' "
                                    f"(run '{run_id}'): verified manifest payload_sha256 disagrees with "
                                    "stored manifest_sha256."
                                )
                        if (
                            existing_integrity.get("signature_alg") == "hmac-sha256"
                            and incoming_integrity.get("signature_alg") != "hmac-sha256"
                        ):
                            raise ValueError(
                                f"Refusing to overwrite signed triage run '{triage_id}' "
                                f"(run '{run_id}') with an unsigned manifest."
                            )
                        if (
                            existing_integrity.get("signature_alg") == "hmac-sha256"
                            or incoming_integrity.get("signature_alg") == "hmac-sha256"
                        ):
                            if not hmac_verified:
                                raise ValueError(
                                    f"Refusing to record VERIFIED status for HMAC-signed triage run '{triage_id}' "
                                    f"(run '{run_id}') without verifying its HMAC signature (configure {TRIAGE_HMAC_ENV})."
                                )
                            existing_mac = _normalize_digest_hex(existing_integrity.get("hmac_sha256"))
                            incoming_mac = _normalize_digest_hex(incoming_integrity.get("hmac_sha256"))
                            if existing_mac and (
                                not incoming_mac or not hmac.compare_digest(existing_mac, incoming_mac)
                            ):
                                raise ValueError(
                                    f"Refusing to overwrite signed triage run '{triage_id}' "
                                    f"(run '{run_id}'): incoming HMAC digest disagrees with stored HMAC."
                                )

                try:
                    if existing is None and plan is not None:
                        save_triage_run(
                            rw_db,
                            run_id=run_id,
                            plan=plan,
                            bundle_path=bundle_path,
                            metadata={"source": "gui_triage_backfill"},
                        )
                    update_triage_run_evidence(
                        rw_db,
                        run_id=run_id,
                        triage_id=triage_id,
                        manifest=manifest,
                        status=status,
                        bundle_path=bundle_path,
                    )

                    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
                    integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
                    verdict = str(analysis.get("verdict") or "")
                    hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []

                    ledger = LedgerService()
                    ledger.append_event(
                        component="GUI",
                        event_type=event_type,
                        subject_ref=f"triage:{triage_id}",
                        reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                        reason_text=(
                            f"GUI recorded {event_type} for triage '{triage_id}' (run '{run_id}', "
                            f"status={status}, verdict={verdict or 'UNKNOWN'}, hits={len(hits)})."
                        ),
                        evidence={
                            "triage_id": triage_id,
                            "run_id": run_id,
                            "status": status,
                            "verdict": verdict,
                            "ioc_hit_count": len(hits),
                            "manifest_sha256": integrity.get("payload_sha256"),
                            "bundle_path": bundle_path,
                        },
                    )
                    ledger_ctx = SimpleNamespace(services=SimpleNamespace(ledger=ledger))
                    return int(_append_rechained_ledger_events_to_db(rw_db, run_id, ledger_ctx) or 0)
                except Exception as orig_exc:
                    try:
                        with rw_db.transaction():
                            for tbl_snap in reversed(db_snapshot.table_snapshots):
                                if tbl_snap.table_name != "ledger_events":
                                    raise ValueError(
                                        f"Unexpected snapshot table during triage rollback: {tbl_snap.table_name!r}"
                                    )
                                if _table_exists(rw_db.conn, tbl_snap.table_name):
                                    rw_db.execute(
                                        "DELETE FROM ledger_events WHERE run_id = ?",
                                        [db_snapshot.run_id],
                                    )
                            for tbl_snap in db_snapshot.table_snapshots:
                                if (
                                    tbl_snap.existed_before
                                    and tbl_snap.columns
                                    and tbl_snap.rows
                                    and _table_exists(rw_db.conn, tbl_snap.table_name)
                                ):
                                    if not all(
                                        re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", c) for c in tbl_snap.columns
                                    ):
                                        raise ValueError("Unsafe column identifier during ledger rollback.")
                                    qmarks = ", ".join(["?"] * len(tbl_snap.columns))
                                    col_list = ", ".join(tbl_snap.columns)
                                    rw_db.conn.executemany(
                                        f"INSERT INTO ledger_events ({col_list}) VALUES ({qmarks})",
                                        list(tbl_snap.rows),
                                    )
                            if _table_exists(rw_db.conn, "triage_runs"):
                                rw_db.execute(
                                    "DELETE FROM triage_runs WHERE run_id = ? AND triage_id = ?",
                                    [run_id, triage_id],
                                )
                                if prev_row is not None:
                                    p_cols, p_vals = prev_row
                                    if not all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", c) for c in p_cols):
                                        raise ValueError("Unsafe column identifier during triage_runs rollback.")
                                    qmarks = ", ".join(["?"] * len(p_cols))
                                    col_list = ", ".join(p_cols)
                                    rw_db.execute(
                                        f"INSERT INTO triage_runs ({col_list}) VALUES ({qmarks})",
                                        list(p_vals),
                                    )
                    except Exception as db_rb_exc:
                        raise RuntimeError(
                            f"Triage DB update failed ({orig_exc}) and DuckDB rollback failed: {db_rb_exc}"
                        ) from orig_exc
                    raise

    # ------------------------------------------------------------------
    # Read-only GUI Forensic Triage RPCs
    # ------------------------------------------------------------------

    def _handle_preview_triage_plan(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {
            "run_id",
            "strict_4factor",
            "include_14day",
            "cves",
            "asset_ids",
            "handoff_id",
            "collection_workspace",
            "min_free_mb",
            "max_artifact_mb",
            "max_bundle_mb",
            "ml_mode",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_preview_triage_plan: {', '.join(sorted(extra))}."
            )

        req_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if req_run is not None and (not isinstance(req_run, str) or not req_run.strip()):
            raise ValueError("'run_id' must be a non-empty string when provided.")

        strict_4factor = (
            True
            if args.get("strict_4factor") is None
            else _parse_bool_strict(args.get("strict_4factor"), field_name="strict_4factor")
        )
        include_14day = (
            False
            if args.get("include_14day") is None
            else _parse_bool_strict(args.get("include_14day"), field_name="include_14day")
        )
        parsed_cves = _parse_str_list_or_csv(args.get("cves"), field_name="cves")
        parsed_assets = _parse_str_list_or_csv(args.get("asset_ids"), field_name="asset_ids")

        raw_handoff_id = args.get("handoff_id")
        handoff_id: Optional[str] = None
        if raw_handoff_id is not None and str(raw_handoff_id).strip():
            if not isinstance(raw_handoff_id, str):
                raise ValueError("'handoff_id' must be a string when provided.")
            cand_hid = raw_handoff_id.strip()
            if not _HANDOFF_ID_RE.fullmatch(cand_hid):
                raise ValueError(
                    f"Invalid 'handoff_id' {cand_hid!r}: must match ^hof_v1_[0-9a-f]{{16}}$."
                )
            handoff_id = cand_hid

        raw_ws = args.get("collection_workspace")
        collection_workspace: Optional[str] = None
        if raw_ws is not None and str(raw_ws).strip():
            if not isinstance(raw_ws, str) or "\x00" in raw_ws:
                raise ValueError("'collection_workspace' must be a path string without NUL bytes.")
            collection_workspace = raw_ws.strip()

        min_free_mb = _parse_bounded_int(
            args.get("min_free_mb"), field_name="min_free_mb", default=512, low=1, high=1_048_576
        )
        max_artifact_mb = _parse_bounded_int(
            args.get("max_artifact_mb"), field_name="max_artifact_mb", default=64, low=1, high=4096
        )
        max_bundle_mb = _parse_bounded_int(
            args.get("max_bundle_mb"), field_name="max_bundle_mb", default=256, low=1, high=16_384
        )
        if max_artifact_mb > max_bundle_mb:
            raise ValueError("'max_artifact_mb' must not exceed 'max_bundle_mb'.")

        raw_ml_mode = args.get("ml_mode", "active")
        if not isinstance(raw_ml_mode, str) or raw_ml_mode.strip().lower() not in _ALLOWED_ML_MODES:
            raise ValueError(f"'ml_mode' must be one of: {', '.join(sorted(_ALLOWED_ML_MODES))}.")
        ml_mode = raw_ml_mode.strip().lower()

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_id, _, _ = _resolve_run_id(db, req_run)
                plan = build_triage_plan(
                    db,
                    run_id=run_id,
                    strict_4factor=strict_4factor,
                    include_14day=include_14day,
                    cves=parsed_cves,
                    asset_ids=parsed_assets,
                    handoff_id_or_payload=handoff_id,
                    allow_handoff_file_fallback=False,
                    collection_workspace=collection_workspace,
                    min_free_mb=min_free_mb,
                    max_artifact_mb=max_artifact_mb,
                    max_bundle_mb=max_bundle_mb,
                    ml_mode=ml_mode,
                )

        blobs = compile_triage_plan_kit_blobs(plan)
        files_list = [
            {
                "rel_path": rel_k,
                "kind": _classify_triage_file_kind(rel_k),
                "size_bytes": len(blob),
                "content": blob.decode("utf-8"),
            }
            for rel_k, (blob, _) in sorted(blobs.items())
        ]
        return {
            "persisted": False,
            "run_id": run_id,
            "triage_id": str(plan["triage_id"]),
            "plan_sha256": str(plan.get("plan_sha256") or ""),
            "status": str(plan.get("status") or ("PLANNED" if plan.get("targets") else "no_matching_findings")),
            "summary": plan.get("summary") or {},
            "playbook_ids": list(plan.get("playbook_ids") or []),
            "target_asset_ids": list(plan.get("target_asset_ids") or []),
            "target_finding_ids": list(plan.get("target_finding_ids") or []),
            "plan": plan,
            "files": files_list,
        }

    def _handle_inspect_triage_artifact(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {"triage_id", "run_id", "bundle_dir", "rel_path"}
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_inspect_triage_artifact: {', '.join(sorted(extra))}."
            )

        raw_tid = args.get("triage_id")
        raw_dir = args.get("bundle_dir")
        raw_rel = args.get("rel_path")
        req_run = args.get("run_id") if "run_id" in args else self.config.run_id

        requested_rel: Optional[str] = None
        if raw_rel is not None and str(raw_rel).strip():
            requested_rel = _validate_inspect_rel_path(raw_rel)

        triage_id_out: Optional[str] = None
        if raw_tid is not None and str(raw_tid).strip():
            bundle_path, row = self._lookup_triage_bundle_path_by_id(
                str(raw_tid).strip(), run_id=req_run
            )
            triage_id_out = str(row.get("triage_id") or str(raw_tid).strip())
        elif raw_dir is not None and str(raw_dir).strip():
            anchored = self._anchor_gui_triage_path(raw_dir, field_name="bundle_dir")
            bundle_path = self._authorize_gui_read_path(anchored, label="triage bundle directory")
        else:
            raise ValueError("Provide either 'triage_id' or 'bundle_dir' to inspect a triage artifact.")

        inspected = self._inspect_bundle_path(bundle_path, requested_rel=requested_rel)
        if triage_id_out is not None:
            inspected["triage_id"] = triage_id_out
        return inspected

    def _handle_verify_triage_bundle(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {
            "target",
            "triage_id",
            "run_id",
            "require_hmac",
            "fail_on",
            "record_in_db",
            "triage_hmac_env",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_verify_triage_bundle: {', '.join(sorted(extra))}."
            )

        record_in_db = (
            False
            if args.get("record_in_db") is None
            else _parse_bool_strict(args.get("record_in_db"), field_name="record_in_db")
        )
        if record_in_db and not self.config.allow_write:
            raise PermissionError(
                "Write operation 'gui_verify_triage_bundle(record_in_db=True)' requires --allow-write."
            )

        require_hmac = (
            False
            if args.get("require_hmac") is None
            else _parse_bool_strict(args.get("require_hmac"), field_name="require_hmac")
        )
        raw_fail_on = str(args.get("fail_on") or "tamper").strip().lower()
        if raw_fail_on not in VALID_FAIL_ON_MODES:
            raise ValueError(
                f"Invalid 'fail_on' mode {raw_fail_on!r}; expected one of: {', '.join(sorted(VALID_FAIL_ON_MODES))}."
            )

        hmac_bytes = self._resolve_gui_hmac_bytes(
            args, require=require_hmac, default_env_if_unset=True
        )

        raw_target = args.get("target")
        raw_tid = args.get("triage_id")
        req_run = args.get("run_id") if "run_id" in args else self.config.run_id

        if raw_target is not None and str(raw_target).strip():
            anchored = self._anchor_gui_triage_path(raw_target, field_name="target")
            target_path = self._authorize_gui_read_path(
                anchored, label="triage evidence verification target"
            )
        elif raw_tid is not None and str(raw_tid).strip():
            target_path, _ = self._lookup_triage_bundle_path_by_id(
                str(raw_tid).strip(), run_id=req_run
            )
        else:
            raise ValueError("Provide either 'target' path or 'triage_id' to verify a triage bundle.")

        ver_res = verify_triage_evidence_bundle(
            target_path,
            pfh=self.pfh,
            hmac_key=hmac_bytes,
            require_hmac=require_hmac,
            fail_on=raw_fail_on,
        )

        manifest = ver_res.get("manifest") if isinstance(ver_res.get("manifest"), dict) else None
        analysis = (
            manifest.get("analysis")
            if isinstance(manifest, dict) and isinstance(manifest.get("analysis"), dict)
            else {}
        )
        integrity = (
            manifest.get("integrity")
            if isinstance(manifest, dict) and isinstance(manifest.get("integrity"), dict)
            else {}
        )
        hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []

        recorded_in_db = False
        ledger_events_appended = 0
        if record_in_db:
            if not ver_res.get("integrity_ok") or not ver_res.get("verified"):
                errs = "; ".join(ver_res.get("errors") or []) or str(ver_res.get("failure_reason") or "failed")
                raise ValueError(
                    f"Refusing to record VERIFIED triage run in DuckDB: verification failed ({errs})."
                )
            if not isinstance(manifest, dict):
                raise ValueError("Verified bundle did not contain a valid manifest.")
            tid = str(ver_res.get("triage_id") or manifest.get("triage_id") or "").strip()
            rid = str(ver_res.get("run_id") or manifest.get("run_id") or "").strip()
            if not tid or not rid:
                raise ValueError("Verified manifest is missing required 'triage_id' or 'run_id'.")
            ledger_events_appended = self._record_gui_triage_evidence_to_db(
                run_id=rid,
                triage_id=tid,
                plan=ver_res.get("plan") if isinstance(ver_res.get("plan"), dict) else None,
                manifest=manifest,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(target_path),
                require_existing_digest_match=True,
                hmac_verified=bool(ver_res.get("hmac_verified")),
            )
            recorded_in_db = True

        report_markdown: Optional[str] = None
        available_files: List[str] = []
        try:
            inspected = self._inspect_bundle_path(target_path, requested_rel="TRIAGE_REPORT.md")
            report_markdown = inspected.get("content")
            available_files = list(inspected.get("available_files") or [])
        except (FileNotFoundError, _PreviewUnsupportedOrOversizedError):
            try:
                inspected_any = self._inspect_bundle_path(target_path, requested_rel=None)
                available_files = list(inspected_any.get("available_files") or [])
            except (FileNotFoundError, _PreviewUnsupportedOrOversizedError):
                available_files = []

        return {
            "verified": bool(ver_res.get("verified")),
            "integrity_ok": bool(ver_res.get("integrity_ok")),
            "policy_passed": bool(ver_res.get("verified")) if ver_res.get("integrity_ok") else False,
            "hmac_verified": bool(ver_res.get("hmac_verified")),
            "signature_verified": bool(ver_res.get("hmac_verified")),
            "signature_alg": integrity.get("signature_alg"),
            "verdict": ver_res.get("verdict"),
            "fail_on": ver_res.get("fail_on"),
            "failure_reason": ver_res.get("failure_reason"),
            "triage_id": ver_res.get("triage_id"),
            "run_id": ver_res.get("run_id"),
            "manifest_sha256": integrity.get("payload_sha256"),
            "files_verified": int(ver_res.get("files_verified") or 0),
            "ioc_hit_count": len(hits),
            "hits": hits,
            "errors": list(ver_res.get("errors") or []),
            "recorded_in_db": recorded_in_db,
            "ledger_events_appended": ledger_events_appended,
            "bundle_path": str(target_path),
            "available_files": available_files,
            "report_markdown": report_markdown,
        }

    # ------------------------------------------------------------------
    # Write-gated GUI Forensic Triage RPCs (--allow-write required)
    # ------------------------------------------------------------------

    def _handle_create_triage_plan(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {
            "run_id",
            "strict_4factor",
            "include_14day",
            "cves",
            "asset_ids",
            "handoff_id",
            "collection_workspace",
            "min_free_mb",
            "max_artifact_mb",
            "max_bundle_mb",
            "ml_mode",
            "output_dir",
            "record_in_db",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_create_triage_plan: {', '.join(sorted(extra))}."
            )

        mcp_args: Dict[str, Any] = {}
        req_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if req_run is not None:
            mcp_args["run_id"] = req_run

        mcp_args["strict_4factor"] = (
            True
            if args.get("strict_4factor") is None
            else _parse_bool_strict(args.get("strict_4factor"), field_name="strict_4factor")
        )
        mcp_args["include_14day"] = (
            False
            if args.get("include_14day") is None
            else _parse_bool_strict(args.get("include_14day"), field_name="include_14day")
        )
        mcp_args["record_in_db"] = (
            True
            if args.get("record_in_db") is None
            else _parse_bool_strict(args.get("record_in_db"), field_name="record_in_db")
        )

        parsed_cves = _parse_str_list_or_csv(args.get("cves"), field_name="cves")
        if parsed_cves is not None:
            mcp_args["cves"] = parsed_cves
        parsed_assets = _parse_str_list_or_csv(args.get("asset_ids"), field_name="asset_ids")
        if parsed_assets is not None:
            mcp_args["asset_ids"] = parsed_assets

        for opt_str in ("handoff_id", "collection_workspace", "ml_mode"):
            val = args.get(opt_str)
            if val is not None and (not isinstance(val, str) or val.strip()):
                mcp_args[opt_str] = val.strip() if isinstance(val, str) else val

        raw_out_dir = args.get("output_dir")
        if raw_out_dir is not None and (not isinstance(raw_out_dir, str) or raw_out_dir.strip()):
            anchored_out = self._anchor_gui_triage_path(raw_out_dir, field_name="output_dir")
            self._authorize_gui_write_dir(anchored_out, label="triage plan output directory")
            mcp_args["output_dir"] = str(anchored_out)

        for int_key in ("min_free_mb", "max_artifact_mb", "max_bundle_mb"):
            if args.get(int_key) is not None:
                mcp_args[int_key] = args.get(int_key)

        with self._exec_lock:
            tool_res = self.dispatcher._handle_create_triage_plan(mcp_args)

        if tool_res.get("isError") is True:
            sc = tool_res.get("structuredContent") or {}
            raise ValueError(str(sc.get("error") or "Failed to create triage plan."))

        sc = dict(tool_res.get("structuredContent") or {})
        plan = sc.get("plan") if isinstance(sc.get("plan"), dict) else None
        files_list: List[Dict[str, Any]] = []
        if plan is not None:
            blobs = compile_triage_plan_kit_blobs(plan)
            files_list = [
                {
                    "rel_path": rel_k,
                    "kind": _classify_triage_file_kind(rel_k),
                    "size_bytes": len(blob),
                    "content": blob.decode("utf-8"),
                }
                for rel_k, (blob, _) in sorted(blobs.items())
            ]

        sc["persisted"] = bool(sc.get("recorded_in_db") or sc.get("written_paths"))
        sc["files"] = files_list
        return sc

    def _load_plan_for_gui_pack(self, raw_plan: Any, *, run_id: Optional[str]) -> Dict[str, Any]:
        if not isinstance(raw_plan, str) or not raw_plan.strip():
            raise ValueError("'plan' is required (triage_id or path to triage_plan.json).")
        ref = _reject_control_chars(raw_plan.strip(), field_name="plan")

        if _TRIAGE_ID_RE.fullmatch(ref):
            with self._exec_lock:
                with self.dispatcher._open_db_ro() as db:
                    resolved_run: Optional[str] = None
                    if run_id is not None and str(run_id).strip():
                        resolved_run, _, _ = _resolve_run_id(db, str(run_id).strip())
                    row = get_triage_run(db, triage_id=ref, run_id=resolved_run)
                    if row is None and resolved_run is not None:
                        row = get_triage_run(db, triage_id=ref)
            if row is None or not isinstance(row.get("plan"), dict):
                raise FileNotFoundError(f"Triage plan '{ref}' not found in DuckDB workspace.")
            return dict(row["plan"])

        anchored = self._anchor_gui_triage_path(ref, field_name="plan")
        norm_plan = self._authorize_gui_read_path(anchored, label="triage_plan.json")
        if norm_plan.is_dir():
            norm_plan = self._authorize_gui_read_path(
                norm_plan / "triage_plan.json", label="triage_plan.json"
            )
        raw_bytes = safe_read_regular_bytes(
            norm_plan,
            max_bytes=_MAX_PLAN_JSON_BYTES,
            label="triage_plan.json",
            pfh=self.pfh,
        )
        parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_non_finite_json)
        if not isinstance(parsed, dict) or parsed.get("schema_version") != "TriagePlan@1.0":
            raise ValueError(f"File '{norm_plan.name}' does not contain a valid TriagePlan@1.0 JSON object.")
        return parsed

    def _prevalidate_emit_fragment_target(self, raw_emit: Any) -> Tuple[Path, bool, List[Any], List[Any], Optional[Path]]:
        anchored = self._anchor_gui_triage_path(raw_emit, field_name="emit_decision_fragment")
        _check_no_symlinks_or_loops(anchored, label="Decision Fragment Target")
        self.pfh._assert_not_forbidden_symlink(anchored, "Decision Fragment Target", op="write")
        norm = self.pfh.normalize(anchored)
        if self.pfh.enforce_roots_on_write:
            self.pfh._assert_within_roots(norm, "Decision Fragment Target")

        protected_paths_set, protected_dirs_set = self._gui_triage_protected_sets()
        dec_cfg_res = (
            Path(self.config.decisions_path).expanduser().resolve(strict=False)
            if self.config.decisions_path is not None
            else None
        )
        assets_cfg_res = (
            Path(self.config.assets_path).expanduser().resolve(strict=False)
            if self.config.assets_path is not None
            else None
        )

        def _is_allowed_decisions_overlay_dir(path_obj: Path) -> bool:
            if path_obj.name.lower() == "assets.d":
                return False
            if assets_cfg_res is not None and path_obj == assets_cfg_res:
                return False
            if path_obj.name.lower() == "decisions.d":
                return True
            if dec_cfg_res is not None and path_obj == dec_cfg_res and (
                path_obj.name.endswith(".d") or (os.path.lexists(str(path_obj)) and path_obj.is_dir())
            ):
                return True
            return False

        protected_paths: List[Any] = [
            p for p in protected_paths_set if not _is_allowed_decisions_overlay_dir(p)
        ]
        protected_dirs: List[Any] = [
            d for d in protected_dirs_set if not _is_allowed_decisions_overlay_dir(d)
        ]
        cand_abs = norm.resolve(strict=False)
        for anc in (cand_abs, *cand_abs.parents):
            if anc.name.lower() == "assets.d":
                protected_dirs.append(anc)
                break
        sib_assets = cand_abs.parent / "assets.d"
        if sib_assets not in protected_dirs:
            protected_dirs.append(sib_assets)

        base_dir: Optional[Path] = None
        pfh_root = getattr(self.pfh, "root_dir", None)
        if pfh_root is not None:
            root_abs = Path(pfh_root).expanduser().resolve(strict=False)
            if cand_abs.is_relative_to(root_abs):
                base_dir = root_abs

        is_dir_target = False
        if os.path.lexists(str(norm)):
            st_t = os.lstat(str(norm))
            if stat.S_ISLNK(st_t.st_mode):
                raise FilePathError(f"Refusing symlink decision fragment target: {norm.name}")
            if stat.S_ISDIR(st_t.st_mode):
                is_dir_target = True
            elif not stat.S_ISREG(st_t.st_mode):
                raise FilePathError(f"Decision fragment target is not a regular file or directory: {norm.name}")
        elif norm.name.endswith(".d"):
            is_dir_target = True

        assert_fragment_target_not_protected(
            norm,
            label="Decision Fragment Directory" if is_dir_target else "Decision Fragment",
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
            base_dir=base_dir,
            allow_dir_target=is_dir_target,
        )
        return norm, is_dir_target, protected_paths, protected_dirs, base_dir

    def _handle_pack_triage_evidence(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {
            "plan",
            "run_id",
            "artifacts_dir",
            "output_dir",
            "archive_path",
            "hash_only_artifacts",
            "collected_before_patch",
            "fail_on",
            "emit_decision_fragment",
            "decision_owner",
            "decision_expires",
            "decision_status",
            "decision_reason",
            "triage_hmac_env",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(
                f"Unexpected parameter(s) for gui_pack_triage_evidence: {', '.join(sorted(extra))}."
            )

        req_run = args.get("run_id") if "run_id" in args else self.config.run_id
        hash_only = (
            False
            if args.get("hash_only_artifacts") is None
            else _parse_bool_strict(args.get("hash_only_artifacts"), field_name="hash_only_artifacts")
        )
        collected_before_patch = (
            True
            if args.get("collected_before_patch") is None
            else _parse_bool_strict(
                args.get("collected_before_patch"), field_name="collected_before_patch"
            )
        )
        raw_fail_on = str(args.get("fail_on") or "tamper").strip().lower()
        if raw_fail_on not in VALID_FAIL_ON_MODES:
            raise ValueError(
                f"Invalid 'fail_on' mode {raw_fail_on!r}; expected one of: {', '.join(sorted(VALID_FAIL_ON_MODES))}."
            )

        hmac_bytes = self._resolve_gui_hmac_bytes(args, require=False, default_env_if_unset=True)

        dec_status = str(args.get("decision_status") or "deferred").strip().lower()
        if dec_status not in _ALLOWED_DECISION_STATUSES:
            raise ValueError(
                f"'decision_status' must be one of: {', '.join(sorted(_ALLOWED_DECISION_STATUSES))}."
            )
        raw_dec_exp = args.get("decision_expires")
        if raw_dec_exp is not None and str(raw_dec_exp).strip():
            dec_exp = str(raw_dec_exp).strip()
            if not _ISO_DATE_RE.fullmatch(dec_exp):
                raise ValueError("'decision_expires' must be a UTC date formatted as YYYY-MM-DD.")
            datetime.strptime(dec_exp, "%Y-%m-%d")
        else:
            dec_exp = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d")

        dec_owner = str(args.get("decision_owner") or "secops@local").strip() or "secops@local"
        dec_reason = args.get("decision_reason")
        if dec_reason is not None and not isinstance(dec_reason, str):
            raise ValueError("'decision_reason' must be a string when provided.")

        raw_emit = args.get("emit_decision_fragment")
        emit_cfg: Optional[Tuple[Path, bool, List[Any], List[Any], Optional[Path]]] = None
        if raw_emit is not None and str(raw_emit).strip():
            emit_cfg = self._prevalidate_emit_fragment_target(raw_emit)

        plan = self._load_plan_for_gui_pack(args.get("plan"), run_id=req_run)
        triage_id = str(plan.get("triage_id") or "").strip()
        run_id = str(plan.get("run_id") or "").strip()
        if not _TRIAGE_ID_RE.fullmatch(triage_id) or not run_id:
            raise ValueError("Loaded triage plan is missing a valid 'triage_id' or 'run_id'.")

        art_anchored = self._anchor_gui_triage_path(args.get("artifacts_dir"), field_name="artifacts_dir")
        artifacts_src = self._authorize_gui_read_path(art_anchored, label="collected artifacts source")
        if not os.path.lexists(str(artifacts_src)):
            raise FileNotFoundError(f"Collected artifacts source does not exist: {artifacts_src}")

        raw_out = args.get("output_dir")
        if raw_out is not None and str(raw_out).strip():
            out_anchored = self._anchor_gui_triage_path(raw_out, field_name="output_dir")
        else:
            out_anchored = (
                self._default_config_dir()
                / "triage_evidence"
                / _sanitize_path_segment(triage_id, fallback="triage")
            )
        out_dir = self._authorize_gui_write_dir(out_anchored, label="triage evidence output directory")

        archive_path: Optional[Path] = None
        raw_arch = args.get("archive_path")
        if raw_arch is not None and str(raw_arch).strip():
            arch_anchored = self._anchor_gui_triage_path(raw_arch, field_name="archive_path")
            if not _is_targz_path(arch_anchored):
                raise ValueError("'archive_path' must end with '.tar.gz' or '.tgz'.")
            archive_path = self._authorize_gui_write_file(arch_anchored, label="triage evidence archive")

        with self._exec_lock:
            # Pre-check immutability before touching output_dir or archive_path on disk
            with self.dispatcher._open_db_ro() as ro_db:
                pre_existing = get_triage_run(ro_db, triage_id=triage_id, run_id=run_id)
                if pre_existing is not None:
                    pre_status = str(pre_existing.get("status") or "").strip().upper()
                    if pre_status in ("PACKED", "VERIFIED"):
                        raise ValueError(
                            f"Refusing to overwrite already-{pre_status} triage run '{triage_id}' "
                            f"(run '{run_id}'): compile a new triage plan for subsequent collection waves."
                        )

            fmode = int(self.pfh.file_mode) if self.pfh.file_mode is not None else 0o600
            _check_no_symlinks_or_loops(out_dir, label="triage evidence output directory")
            self.pfh._assert_not_forbidden_symlink(out_dir, "triage evidence output directory", op="write")
            out_missing_dirs = _collect_missing_dirs(out_dir)
            out_preexisting_paths: set[Path] = set()
            out_preexisting_dirs: set[Path] = set()
            out_preexisting_bytes: Dict[Path, Tuple[Optional[bytes], int]] = {}
            snap_total = 0
            if os.path.lexists(str(out_dir)):
                st_top = os.lstat(str(out_dir))
                if stat.S_ISLNK(st_top.st_mode) or not stat.S_ISDIR(st_top.st_mode):
                    raise FilePathError(f"Refusing symlink or non-directory output_dir: {out_dir.name}")
                for root_s, dnames, fnames in os.walk(out_dir, followlinks=False):
                    for dn in dnames:
                        dp = Path(root_s) / dn
                        st_d = os.lstat(str(dp))
                        if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                            raise FilePathError(f"Refusing symlink or non-directory inside output_dir: {dn}")
                        out_preexisting_dirs.add(dp)
                    for fn in fnames:
                        fp = Path(root_s) / fn
                        out_preexisting_paths.add(fp)
                        st_p = os.lstat(str(fp))
                        if stat.S_ISLNK(st_p.st_mode) or not stat.S_ISREG(st_p.st_mode):
                            raise FilePathError(f"Refusing symlink or non-regular file in output_dir: {fn}")
                        _assert_no_hardlink(st_p, fp, label=f"pre-existing output_dir file '{fn}'")
                        if snap_total + st_p.st_size > _MAX_ROLLBACK_SNAPSHOT_BYTES:
                            raise ValueError(
                                f"Pre-existing files in '{out_dir.name}' exceed 16 MiB rollback snapshot cap."
                            )
                        existed, orig_b = _snapshot_existing_regular_bytes(fp)
                        if existed:
                            if orig_b is None:
                                raise ValueError(
                                    f"Pre-existing file '{fn}' exceeds 16 MiB rollback snapshot cap."
                                )
                            snap_total += len(orig_b)
                            out_preexisting_bytes[fp] = (orig_b, stat.S_IMODE(st_p.st_mode) or fmode)

            arch_missing_dirs: List[Path] = []
            arch_existed = False
            arch_orig_bytes: Optional[bytes] = None
            arch_orig_mode = fmode
            if archive_path is not None:
                arch_missing_dirs = _collect_missing_dirs(archive_path.parent)
                if os.path.lexists(str(archive_path)):
                    st_a = os.lstat(str(archive_path))
                    if stat.S_ISLNK(st_a.st_mode) or not stat.S_ISREG(st_a.st_mode):
                        raise FilePathError(f"Refusing symlink archive_path: {archive_path.name}")
                    _assert_no_hardlink(st_a, archive_path, label="pre-existing archive")
                    if snap_total + st_a.st_size > _MAX_ROLLBACK_SNAPSHOT_BYTES:
                        raise ValueError("Pre-existing archive exceeds 16 MiB rollback snapshot cap.")
                    arch_existed, arch_orig_bytes = _snapshot_existing_regular_bytes(archive_path)
                    arch_orig_mode = stat.S_IMODE(st_a.st_mode) or fmode

            frag_missing_dirs: List[Path] = []
            frag_preexisting_bytes: Dict[Path, Tuple[bytes, int]] = {}
            frag_written_paths: List[Path] = []
            frag_dir_existed = True
            frag_lock_path: Optional[Path] = None
            frag_lock_preexisted = True
            if emit_cfg is not None:
                emit_norm, is_dir_target, _, _, _ = emit_cfg
                _check_no_symlinks_or_loops(emit_norm, label="Decision Fragment Target")
                self.pfh._assert_not_forbidden_symlink(emit_norm, "Decision Fragment Target", op="write")
                if os.path.lexists(str(emit_norm)):
                    st_e = os.lstat(str(emit_norm))
                    if stat.S_ISLNK(st_e.st_mode):
                        raise FilePathError(f"Refusing symlink decision fragment target: {emit_norm.name}")
                    if is_dir_target and not stat.S_ISDIR(st_e.st_mode):
                        raise FilePathError(
                            f"Decision fragment directory target is not a directory: {emit_norm.name}"
                        )
                    if not is_dir_target and not stat.S_ISREG(st_e.st_mode):
                        raise FilePathError(
                            f"Decision fragment target is not a regular file: {emit_norm.name}"
                        )
                frag_dir_existed = (
                    os.path.lexists(str(emit_norm))
                    if is_dir_target
                    else os.path.lexists(str(emit_norm.parent))
                )
                frag_missing_dirs = _collect_missing_dirs(emit_norm if is_dir_target else emit_norm.parent)
                frag_lock_path = (
                    (emit_norm / ".vpp.lock")
                    if is_dir_target
                    else (emit_norm.parent / f".{emit_norm.name}.lock")
                )
                frag_lock_preexisted = os.path.lexists(str(frag_lock_path))
                if not is_dir_target and os.path.lexists(str(emit_norm)):
                    st_ef = os.lstat(str(emit_norm))
                    _assert_no_hardlink(st_ef, emit_norm, label="pre-existing decision fragment")
                    if snap_total + st_ef.st_size > _MAX_ROLLBACK_SNAPSHOT_BYTES:
                        raise ValueError("Pre-existing decision fragment exceeds 16 MiB rollback snapshot cap.")
                    ex_f, orig_fb = _snapshot_existing_regular_bytes(emit_norm)
                    if ex_f and orig_fb is not None:
                        snap_total += len(orig_fb)
                        frag_preexisting_bytes[emit_norm] = (orig_fb, stat.S_IMODE(st_ef.st_mode) or fmode)

            emitted_fragments: List[str] = []
            try:
                manifest = pack_triage_evidence(
                    plan=plan,
                    artifacts_source=artifacts_src,
                    output_dir=out_dir,
                    pfh=self.pfh,
                    archive_path=archive_path,
                    hash_only_artifacts=hash_only,
                    collected_before_patch=collected_before_patch,
                    hmac_key=hmac_bytes,
                )
                analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
                verdict = str(analysis.get("verdict") or "").strip()
                hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []
                integrity = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}

                if emit_cfg is not None:
                    if verdict != VERDICT_CLEAN:
                        raise ValueError(
                            f"Refusing emit_decision_fragment: forensic verdict is '{verdict or 'UNKNOWN'}' "
                            f"(must be {VERDICT_CLEAN} to emit BOD 26-04 decision fragments)."
                        )
                    emit_norm, is_dir_target, prot_paths, prot_dirs, base_dir = emit_cfg
                    _check_no_symlinks_or_loops(emit_norm, label="Decision Fragment Target")
                    self.pfh._assert_not_forbidden_symlink(emit_norm, "Decision Fragment Target", op="write")
                    entries = _build_decision_entries_from_clean_bundle(
                        plan=plan,
                        manifest=manifest,
                        bundle_ref=str(archive_path or out_dir),
                        decision_status=dec_status,
                        decision_owner=dec_owner,
                        decision_rationale=dec_reason,
                        decision_expires_at=dec_exp,
                    )
                    if not entries:
                        raise ValueError(
                            "Cannot emit decision fragment: triage plan contains no targeted assets/CVEs."
                        )
                    if is_dir_target:
                        for entry in entries:
                            safe_id = validate_safe_fragment_id(entry["id"])
                            cand_frag = emit_norm / f"{safe_id}.yaml"
                            assert_fragment_target_not_protected(
                                cand_frag,
                                label="Decision Fragment",
                                protected_paths=prot_paths,
                                protected_dirs=prot_dirs,
                                base_dir=base_dir,
                                allow_dir_target=False,
                            )
                            if os.path.lexists(str(cand_frag)):
                                st_cf = os.lstat(str(cand_frag))
                                if stat.S_ISLNK(st_cf.st_mode) or not stat.S_ISREG(st_cf.st_mode):
                                    raise FilePathError(
                                        f"Refusing symlink/non-regular decision fragment: {cand_frag.name}"
                                    )
                                _assert_no_hardlink(st_cf, cand_frag, label="pre-existing decision fragment")
                                if snap_total + st_cf.st_size > _MAX_ROLLBACK_SNAPSHOT_BYTES:
                                    raise ValueError("Pre-existing decision fragments exceed 16 MiB cap.")
                                ex_cf, orig_cfb = _snapshot_existing_regular_bytes(cand_frag)
                                if ex_cf and orig_cfb is not None:
                                    snap_total += len(orig_cfb)
                                    frag_preexisting_bytes[cand_frag] = (
                                        orig_cfb,
                                        stat.S_IMODE(st_cf.st_mode) or fmode,
                                    )
                        if not os.path.lexists(str(emit_norm)):
                            dmode = int(self.pfh.dir_mode) if self.pfh.dir_mode is not None else 0o700
                            if os.name == "posix":
                                with _UMASK_LOCK:
                                    old_umask = os.umask(0o777 & ~dmode)
                                    try:
                                        emit_norm.mkdir(mode=dmode, parents=True, exist_ok=True)
                                    finally:
                                        os.umask(old_umask)
                            else:
                                emit_norm.mkdir(parents=True, exist_ok=True)
                            self.pfh._apply_dir_mode(emit_norm)
                        auth_frag_dir = self.pfh.ensure_readable_dir(
                            emit_norm, label="Decision Fragment Directory", log=False
                        )
                        for entry in entries:
                            wpath, _, _ = write_decision_fragment(
                                None,
                                entry,
                                fragment_dir=auth_frag_dir,
                                pfh=self.pfh,
                                overwrite=True,
                            )
                            wp = Path(wpath)
                            frag_written_paths.append(wp)
                            emitted_fragments.append(str(wp))
                    else:
                        auth_frag_file = self.pfh.ensure_writable_file(
                            emit_norm, label="Decision Fragment", create_parents=True, overwrite=True, log=False
                        )
                        frag_written_paths.append(Path(auth_frag_file))
                        if len(entries) == 1:
                            wpath, _, _ = write_decision_fragment(
                                auth_frag_file, entries[0], pfh=self.pfh, overwrite=True
                            )
                            emitted_fragments.append(str(wpath))
                        else:
                            for entry in entries:
                                upsert_decision(auth_frag_file, entry, pfh=self.pfh)
                            emitted_fragments.append(str(auth_frag_file))

                ledger_events_appended = self._record_gui_triage_evidence_to_db(
                    run_id=run_id,
                    triage_id=triage_id,
                    plan=plan,
                    manifest=manifest,
                    status="PACKED",
                    event_type="TRIAGE_EVIDENCE_PACKED",
                    bundle_path=str(archive_path or out_dir),
                    require_existing_digest_match=False,
                    hmac_verified=hmac_bytes is not None,
                )
            except Exception as orig_exc:
                rb_errors: List[str] = []
                if frag_written_paths or frag_preexisting_bytes or frag_missing_dirs:
                    try:
                        for fp in reversed(frag_written_paths):
                            if fp not in frag_preexisting_bytes and os.path.lexists(str(fp)):
                                st_fr = os.lstat(str(fp))
                                if stat.S_ISLNK(st_fr.st_mode) or not stat.S_ISREG(st_fr.st_mode):
                                    raise FilePathError(
                                        f"Refusing symlink/non-regular fragment during rollback: {fp.name}"
                                    )
                                _safe_unlink_regular_file(fp, label=f"decision fragment '{fp.name}'")
                        for orig_fp, (orig_fb, orig_fm) in frag_preexisting_bytes.items():
                            _check_no_symlinks_or_loops(orig_fp.parent, label="rollback fragment parent")
                            self.pfh._assert_not_forbidden_symlink(
                                orig_fp.parent, "rollback fragment parent", op="write"
                            )
                            _check_no_symlinks_or_loops(orig_fp, label=f"rollback fragment '{orig_fp.name}'")
                            self.pfh._assert_not_forbidden_symlink(
                                orig_fp, f"rollback fragment '{orig_fp.name}'", op="write"
                            )
                            orig_fp.parent.mkdir(parents=True, exist_ok=True)
                            _atomic_restore_bytes(orig_fp, orig_fb, fmode=orig_fm, label=orig_fp.name)
                        if (
                            frag_lock_path is not None
                            and not frag_lock_preexisted
                            and (not frag_dir_existed or bool(frag_missing_dirs))
                            and os.path.lexists(str(frag_lock_path))
                        ):
                            st_lk = os.lstat(str(frag_lock_path))
                            if stat.S_ISLNK(st_lk.st_mode) or not stat.S_ISREG(st_lk.st_mode):
                                raise FilePathError(
                                    f"Refusing symlink/non-regular lock file during rollback: {frag_lock_path.name}"
                                )
                            _safe_unlink_regular_file(
                                frag_lock_path, label=f"decision lock '{frag_lock_path.name}'"
                            )
                        _cleanup_missing_dirs(frag_missing_dirs)
                    except Exception as frag_rb_exc:
                        rb_errors.append(f"decision fragment rollback failed: {frag_rb_exc}")

                try:
                    _check_no_symlinks_or_loops(out_dir, label="rollback output_dir")
                    self.pfh._assert_not_forbidden_symlink(out_dir, "rollback output_dir", op="write")
                    if os.path.lexists(str(out_dir)):
                        st_top_rb = os.lstat(str(out_dir))
                        if stat.S_ISLNK(st_top_rb.st_mode) or not stat.S_ISDIR(st_top_rb.st_mode):
                            raise FilePathError(
                                f"Refusing symlink/non-directory output_dir during rollback: {out_dir.name}"
                            )
                        for root_s, dirs, fnames in os.walk(out_dir, topdown=False, followlinks=False):
                            for fn in fnames:
                                fp = Path(root_s) / fn
                                if fp not in out_preexisting_paths and os.path.lexists(str(fp)):
                                    st_f = os.lstat(str(fp))
                                    if stat.S_ISLNK(st_f.st_mode) or not stat.S_ISREG(st_f.st_mode):
                                        raise FilePathError(
                                            f"Refusing symlink/non-regular file during rollback: {fn}"
                                        )
                                    _safe_unlink_regular_file(fp, label=f"triage bundle '{fn}'")
                            for dn in dirs:
                                dp = Path(root_s) / dn
                                if dp not in out_preexisting_dirs and os.path.lexists(str(dp)):
                                    st_d = os.lstat(str(dp))
                                    if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
                                        raise FilePathError(
                                            f"Refusing symlink/non-dir during rollback: {dn}"
                                        )
                                    dp.rmdir()
                        for orig_p, (orig_b, orig_m) in out_preexisting_bytes.items():
                            if orig_b is None:
                                raise ValueError(
                                    f"Missing rollback snapshot bytes for pre-existing file: {orig_p.name}"
                                )
                            _check_no_symlinks_or_loops(orig_p.parent, label="rollback parent directory")
                            self.pfh._assert_not_forbidden_symlink(
                                orig_p.parent, "rollback parent directory", op="write"
                            )
                            _check_no_symlinks_or_loops(orig_p, label=f"rollback file '{orig_p.name}'")
                            self.pfh._assert_not_forbidden_symlink(
                                orig_p, f"rollback file '{orig_p.name}'", op="write"
                            )
                            if self.pfh.enforce_roots_on_write:
                                self.pfh._assert_within_roots(orig_p, f"rollback file '{orig_p.name}'")
                            orig_p.parent.mkdir(parents=True, exist_ok=True)
                            _atomic_restore_bytes(orig_p, orig_b, fmode=orig_m, label=orig_p.name)
                    _cleanup_missing_dirs(out_missing_dirs)
                except Exception as fs_rb_exc:
                    rb_errors.append(f"output_dir rollback failed: {fs_rb_exc}")

                if archive_path is not None:
                    try:
                        _check_no_symlinks_or_loops(archive_path, label="rollback archive")
                        self.pfh._assert_not_forbidden_symlink(archive_path, "rollback archive", op="write")
                        if arch_existed and arch_orig_bytes is not None:
                            _atomic_restore_bytes(
                                archive_path, arch_orig_bytes, fmode=arch_orig_mode, label=archive_path.name
                            )
                        elif not arch_existed and os.path.lexists(str(archive_path)):
                            st_a_rb = os.lstat(str(archive_path))
                            if stat.S_ISLNK(st_a_rb.st_mode) or not stat.S_ISREG(st_a_rb.st_mode):
                                raise FilePathError(
                                    f"Refusing symlink/non-regular archive during rollback: {archive_path.name}"
                                )
                            _safe_unlink_regular_file(archive_path, label=archive_path.name)
                        _cleanup_missing_dirs(arch_missing_dirs)
                    except Exception as arch_rb_exc:
                        rb_errors.append(f"archive rollback failed: {arch_rb_exc}")

                if rb_errors:
                    raise RuntimeError(
                        f"Triage evidence pack failed ({orig_exc}) and filesystem rollback encountered error(s): "
                        f"{'; '.join(rb_errors)}"
                    ) from orig_exc
                raise

        report_markdown: Optional[str] = None
        available_files: List[str] = []
        try:
            inspected = self._inspect_bundle_path(out_dir, requested_rel="TRIAGE_REPORT.md")
            report_markdown = inspected.get("content")
            available_files = list(inspected.get("available_files") or [])
        except (FileNotFoundError, _PreviewUnsupportedOrOversizedError):
            try:
                inspected_any = self._inspect_bundle_path(out_dir, requested_rel=None)
                available_files = list(inspected_any.get("available_files") or [])
            except (FileNotFoundError, _PreviewUnsupportedOrOversizedError):
                available_files = []

        return {
            "triage_id": triage_id,
            "run_id": run_id,
            "status": "PACKED",
            "verdict": verdict,
            "ioc_hit_count": len(hits),
            "hits": hits,
            "missing_required_artifacts": list(analysis.get("missing_required_artifacts") or []),
            "tamper_anomalies": list(analysis.get("tamper_anomalies") or []),
            "escalation_required": bool(analysis.get("escalation_required")),
            "manifest_sha256": integrity.get("payload_sha256"),
            "signature_alg": integrity.get("signature_alg"),
            "output_dir": str(out_dir),
            "archive_path": str(archive_path) if archive_path is not None else None,
            "bundle_path": str(archive_path or out_dir),
            "recorded_in_db": True,
            "ledger_events_appended": ledger_events_appended,
            "emitted_fragments": emitted_fragments,
            "available_files": available_files,
            "report_markdown": report_markdown,
            "fail_on": raw_fail_on,
        }


__all__ = ["GuiTriageHandlersMixin"]
