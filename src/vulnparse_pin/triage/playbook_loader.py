# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Safe loader and fail-closed validator for TriagePlaybook@1.0 YAML definitions."""

from __future__ import annotations

import copy
import errno
from importlib import resources
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple, Union

from vulnparse_pin.io.pfhandler import (
    PermFileHandler,
    _is_trusted_darwin_root_symlink,
)


PLAYBOOK_SCHEMA_VERSION = "TriagePlaybook@1.0"

EXECUTION_MODES: FrozenSet[str] = frozenset({"host_script", "appliance_manual"})
TARGET_PLATFORMS: FrozenSet[str] = frozenset({"windows", "linux", "fortios", "panos", "ivanti"})
ARCHETYPE_IDS: FrozenSet[str] = frozenset(
    {
        "windows_iis_web_rce",
        "linux_service_container_privesc",
        "edge_appliance_fortios",
        "edge_appliance_panos",
        "edge_appliance_ivanti",
        "windows_os_baseline",
        "linux_os_baseline",
    }
)

WINDOWS_COLLECTOR_KINDS: FrozenSet[str] = frozenset(
    {
        "win_process_tree",
        "win_netstat",
        "win_iis_logs",
        "win_webroot_hashes",
        "win_event_logs",
        "win_persistence",
    }
)
LINUX_COLLECTOR_KINDS: FrozenSet[str] = frozenset(
    {
        "linux_proc_tree",
        "linux_sockets",
        "linux_container_meta",
        "linux_auth_logs",
        "linux_web_logs",
        "linux_persistence",
    }
)
APPLIANCE_COLLECTOR_KINDS: FrozenSet[str] = frozenset({"appliance_manual_export"})
ALLOWED_COLLECTOR_KINDS: FrozenSet[str] = (
    WINDOWS_COLLECTOR_KINDS | LINUX_COLLECTOR_KINDS | APPLIANCE_COLLECTOR_KINDS
)

ALLOWED_RULE_KINDS: FrozenSet[str] = frozenset(
    {"field_match", "line_regex", "file_hash", "process_lineage"}
)
ALLOWED_SEVERITIES: FrozenSet[str] = frozenset({"low", "medium", "high", "critical"})

FORBIDDEN_ARTIFACT_KEYS: FrozenSet[str] = frozenset(
    {
        "command",
        "cmd",
        "shell",
        "shell_command",
        "script",
        "exec",
        "powershell",
        "bash",
        "sh",
    }
)

MAX_PLAYBOOK_FILE_BYTES = 2 * 1024 * 1024
MAX_PLAYBOOK_DIR_BYTES = 16 * 1024 * 1024
MAX_PLAYBOOK_FILES = 64
MAX_REGEX_LENGTH = 512

_SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_BACKREF_RE = re.compile(r"(?<!\\)\\[1-9]")
_DEFAULT_EXT_BY_FORMAT: Dict[str, str] = {
    "json": "json",
    "jsonl": "jsonl",
    "csv": "csv",
    "txt": "txt",
    "log": "log",
    "evtx_json": "json",
    "xml": "xml",
    "conf": "conf",
}


def check_no_symlinks_or_loops(target: Path, *, label: str) -> None:
    """Fail closed if any path segment or the target path is a symlink or symlink loop."""
    if "\x00" in str(target):
        raise ValueError(f"{label} contains forbidden NUL byte.")
    raw = target.expanduser()
    if not raw.is_absolute():
        raw = Path(os.getcwd()) / raw

    anchor = Path(raw.anchor) if raw.anchor else Path("/")
    parts = raw.parts[1:] if raw.anchor else raw.parts
    cur = anchor
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop in {label}: {cur}") from exc
            raise ValueError(f"Could not inspect {label} for symlinks: {cur}") from exc
        if stat.S_ISLNK(st.st_mode):
            darwin_target = _is_trusted_darwin_root_symlink(cur, st)
            if darwin_target is not None:
                cur = darwin_target
                continue
            raise ValueError(f"Refusing symlink {label}: {cur}")


def _reject_hardlinked_regular_file(st: os.stat_result, path: Path, *, label: str) -> None:
    """Fail closed on POSIX regular files with st_nlink > 1 (never rejects directories)."""
    if (
        os.name == "posix"
        and stat.S_ISREG(st.st_mode)
        and int(getattr(st, "st_nlink", 1)) > 1
    ):
        raise ValueError(
            f"Refusing hardlinked regular {label} (st_nlink={st.st_nlink}): {path}"
        )


def _stat_regular_before_open(
    target: Path,
    *,
    label: str,
    forbid_symlinks: bool,
) -> os.stat_result:
    """
    Fail-closed pre-open stat check returning the expected regular inode stat_result.
    Never swallows FileNotFoundError/OSError into None.
    - When not a symlink: requires S_ISREG and POSIX st_nlink <= 1; returns lstat result.
    - When a symlink: rejects immediately if forbid_symlinks is True; if explicitly False,
      stats the resolved target via os.stat requiring S_ISREG and POSIX st_nlink <= 1.
    """
    try:
        lst = os.lstat(str(target))
    except FileNotFoundError as exc:
        raise ValueError(f"{label} does not exist: {target}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink {label}: {target}") from exc
        raise ValueError(f"Unable to inspect {label} '{target}': {exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        if forbid_symlinks:
            raise ValueError(f"Refusing symlink {label}: {target}")
        try:
            st_target = os.stat(str(target))
        except FileNotFoundError as exc:
            raise ValueError(f"Dangling symlink {label}: {target}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop {label}: {target}") from exc
            raise ValueError(
                f"Unable to inspect symlink target for {label} '{target}': {exc}"
            ) from exc
        if not stat.S_ISREG(st_target.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {target}")
        _reject_hardlinked_regular_file(st_target, target, label=label)
        return st_target

    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular {label}: {target}")
    _reject_hardlinked_regular_file(lst, target, label=label)
    return lst


def safe_read_regular_bytes(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    pfh: Optional[PermFileHandler] = None,
) -> bytes:
    """Read a regular non-symlink, non-hardlinked file with bounded size via O_NOFOLLOW + fstat parity."""
    if "\x00" in str(path):
        raise ValueError(f"{label} path contains forbidden NUL byte.")
    target = Path(path).expanduser()
    check_no_symlinks_or_loops(target, label=label)

    if pfh is not None:
        expected_st = _stat_regular_before_open(
            target,
            label=label,
            forbid_symlinks=True,
        )
        with pfh.open_for_read(target, mode="rb", label=label) as fh:
            if not hasattr(fh, "fileno"):
                raise ValueError(f"Unable to verify file descriptor for {label}: {target}")
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular {label}: {target}")
            _reject_hardlinked_regular_file(st, target, label=label)
            if (st.st_dev, st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
                raise ValueError(
                    f"Concurrent file replacement detected while reading {label}: {target}"
                )
            if st.st_size > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} byte limit: {target}")
            data = fh.read(max_bytes + 1)
    else:
        expected_st = _stat_regular_before_open(
            target,
            label=label,
            forbid_symlinks=True,
        )

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(target), open_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink {label}: {target}") from exc
            raise ValueError(f"Unable to open {label} '{target}': {exc}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular {label}: {target}")
            _reject_hardlinked_regular_file(st, target, label=label)
            if (st.st_dev, st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
                raise ValueError(
                    f"Concurrent file replacement detected while reading {label}: {target}"
                )
            if st.st_size > max_bytes:
                raise ValueError(f"{label} exceeds {max_bytes} byte limit: {target}")
        except Exception:
            os.close(fd)
            raise
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)

    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} byte limit: {target}")
    return data


def _load_safe_yaml(text: str, *, source: str) -> Any:
    """Parse YAML using ruamel.yaml safe pure loader (YAML 1.2, fail-closed without PyYAML fallback)."""
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    loader = YAML(typ="safe", pure=True)
    try:
        return loader.load(text)
    except YAMLError as exc:
        raise ValueError(f"Invalid YAML in triage playbook '{source}': {exc}") from exc


_REPEAT_QUANTIFIER_CHARS = frozenset({"+", chr(42)})
_GROUP_QUANTIFIER_CHARS = frozenset({"+", chr(42), "{"})


def _has_nested_quantifier(pattern: str) -> bool:
    """Detect nested quantifiers such as `(a+)+` or `(foo.*)*` to prevent catastrophic backtracking."""
    in_char_class = False
    escaped = False
    group_has_quant: List[bool] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            i += 1
            continue
        if ch == "(":
            group_has_quant.append(False)
            i += 1
            continue
        if ch == ")":
            inner_q = group_has_quant.pop() if group_has_quant else False
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt in _GROUP_QUANTIFIER_CHARS:
                if inner_q:
                    return True
                if group_has_quant:
                    group_has_quant[-1] = True
            elif inner_q and group_has_quant:
                group_has_quant[-1] = True
            i += 1
            continue
        if ch in _REPEAT_QUANTIFIER_CHARS:
            if group_has_quant:
                group_has_quant[-1] = True
            i += 1
            continue
        if ch == "{":
            close_idx = pattern.find("}", i + 1)
            if close_idx != -1:
                body = pattern[i + 1 : close_idx]
                if "," in body and group_has_quant:
                    group_has_quant[-1] = True
                i = close_idx + 1
                continue
        i += 1
    return False


def validate_safe_regex_pattern(pattern: Any, *, label: str) -> str:
    """Validate and compile a bounded, ReDoS-hardened regex pattern."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"{label} must be a non-empty regex string.")
    if "\x00" in pattern:
        raise ValueError(f"{label} contains forbidden NUL byte.")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise ValueError(f"{label} exceeds maximum regex length of {MAX_REGEX_LENGTH} characters.")
    if _BACKREF_RE.search(pattern):
        raise ValueError(f"{label} must not use regex backreferences.")
    if _has_nested_quantifier(pattern):
        raise ValueError(f"{label} rejected due to nested quantifier (ReDoS risk): {pattern!r}")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"{label} has invalid regular expression syntax: {exc}") from exc
    return pattern


def resolve_collector_filename(spec: Dict[str, Any]) -> str:
    """Resolve the flat safe output filename for a Step 2 CollectorSpec."""
    source_spec = spec.get("source_spec") if isinstance(spec.get("source_spec"), dict) else {}
    out_name = source_spec.get("output_filename")
    if isinstance(out_name, str) and out_name.strip():
        fname = out_name.strip()
    else:
        art_id = str(spec.get("artifact_id") or "artifact").strip()
        fmt = str(source_spec.get("expected_format") or "txt").strip().lower()
        ext = _DEFAULT_EXT_BY_FORMAT.get(fmt, "txt")
        fname = art_id if "." in art_id else f"{art_id}.{ext}"

    if ".." in fname or "/" in fname or "\\" in fname or not _SAFE_FILENAME_RE.fullmatch(fname):
        raise ValueError(
            f"CollectorSpec output filename {fname!r} must be a safe flat filename without path traversal."
        )
    return fname


def _validate_external_schema(playbook: Dict[str, Any]) -> None:
    """Validate against canonical `triage_playbook.schema.json` via schema_validate."""
    from vulnparse_pin.utils import schema_validate as _sv

    fn = getattr(_sv, "validate_triage_playbook_schema", None)
    if callable(fn):
        fn(playbook)


def validate_playbook(playbook: Any, *, source: str = "<playbook>") -> Dict[str, Any]:
    """
    Fail-closed validation of a TriagePlaybook@1.0 dictionary against canonical JSON Schema
    plus semantic/security invariants (no arbitrary shell commands, platform-kind parity,
    safe flat filenames, valid artifact_id cross-references, and ReDoS-safe regexes).
    """
    if not isinstance(playbook, dict):
        raise ValueError(f"Playbook '{source}' must be a YAML mapping, got {type(playbook).__name__}.")

    # Early explicit guard against arbitrary shell execution keys for crystal-clear errors
    step2_raw = playbook.get("step_2_preserve_and_collect")
    if isinstance(step2_raw, list):
        for idx, art in enumerate(step2_raw):
            if isinstance(art, dict):
                bad = sorted(k for k in art.keys() if str(k).lower() in FORBIDDEN_ARTIFACT_KEYS)
                if bad:
                    raise ValueError(
                        f"Playbook '{source}' step_2_preserve_and_collect[{idx}] contains forbidden "
                        f"arbitrary execution key(s): {', '.join(bad)}. "
                        "Only declarative collector_kind primitives are permitted."
                    )
                ss = art.get("source_spec")
                if isinstance(ss, dict):
                    bad_ss = sorted(k for k in ss.keys() if str(k).lower() in FORBIDDEN_ARTIFACT_KEYS)
                    if bad_ss:
                        raise ValueError(
                            f"Playbook '{source}' step_2_preserve_and_collect[{idx}].source_spec "
                            f"contains forbidden arbitrary execution key(s): {', '.join(bad_ss)}."
                        )

    # Canonical Draft 2020-12 JSON Schema validation
    _validate_external_schema(playbook)

    playbook_id = str(playbook["playbook_id"])
    execution_mode = str(playbook["execution_mode"])
    target_platform = str(playbook["target_platform"])

    if execution_mode == "host_script" and target_platform not in ("windows", "linux"):
        raise ValueError(
            f"Playbook '{playbook_id}' host_script execution_mode is only valid for windows/linux, "
            f"got {target_platform!r}."
        )
    if execution_mode == "appliance_manual" and target_platform not in ("fortios", "panos", "ivanti"):
        raise ValueError(
            f"Playbook '{playbook_id}' appliance_manual execution_mode requires an appliance platform, "
            f"got {target_platform!r}."
        )

    if execution_mode == "appliance_manual":
        allowed_kinds = APPLIANCE_COLLECTOR_KINDS
    elif target_platform == "windows":
        allowed_kinds = WINDOWS_COLLECTOR_KINDS
    else:
        allowed_kinds = LINUX_COLLECTOR_KINDS

    seen_artifact_ids: Set[str] = set()
    seen_filenames: Set[str] = set()
    for idx, art in enumerate(playbook["step_2_preserve_and_collect"]):
        actx = f"{playbook_id}.step_2_preserve_and_collect[{idx}]"
        art_id = str(art["artifact_id"])
        if art_id in seen_artifact_ids:
            raise ValueError(f"{actx} duplicate artifact_id {art_id!r}.")
        seen_artifact_ids.add(art_id)

        kind = str(art["collector_kind"])
        if kind not in allowed_kinds:
            raise ValueError(
                f"{actx}.collector_kind {kind!r} is incompatible with "
                f"execution_mode={execution_mode!r}, target_platform={target_platform!r}."
            )

        fname = resolve_collector_filename(art)
        if fname in seen_filenames:
            raise ValueError(f"{actx} duplicate output filename {fname!r}.")
        seen_filenames.add(fname)

    # Step 5 IOC rule cross-reference and ReDoS checks
    seen_rule_ids: Set[str] = set()
    for idx, rule in enumerate(playbook["step_5_triage_analysis"]):
        rctx = f"{playbook_id}.step_5_triage_analysis[{idx}]"
        rule_id = str(rule["rule_id"])
        if rule_id in seen_rule_ids:
            raise ValueError(f"{rctx} duplicate rule_id {rule_id!r}.")
        seen_rule_ids.add(rule_id)

        for ref_id in rule["artifact_ids"]:
            if ref_id not in seen_artifact_ids:
                raise ValueError(
                    f"{rctx}.artifact_ids references unknown Step 2 artifact_id {ref_id!r}."
                )

        rkind = str(rule["rule_kind"])
        match = rule["match"]
        if rkind == "line_regex":
            has_pat = False
            if "pattern" in match:
                validate_safe_regex_pattern(match["pattern"], label=f"{rctx}.match.pattern")
                has_pat = True
            if "patterns" in match:
                for p in match["patterns"]:
                    validate_safe_regex_pattern(p, label=f"{rctx}.match.patterns")
                has_pat = True
            if not has_pat:
                raise ValueError(f"{rctx} line_regex requires 'pattern' or 'patterns'.")
        elif rkind == "field_match":
            if "field" not in match:
                raise ValueError(f"{rctx} field_match requires match.field.")
            if "pattern" in match:
                validate_safe_regex_pattern(match["pattern"], label=f"{rctx}.match.pattern")
            if "patterns" in match:
                for p in match["patterns"]:
                    validate_safe_regex_pattern(p, label=f"{rctx}.match.patterns")
        elif rkind == "file_hash":
            if not match.get("hashes"):
                raise ValueError(f"{rctx} file_hash requires non-empty match.hashes.")
        elif rkind == "process_lineage":
            if not match.get("parent_names") or not match.get("child_names"):
                raise ValueError(
                    f"{rctx} process_lineage requires non-empty match.parent_names and match.child_names."
                )

    return copy.deepcopy(playbook)


def load_builtin_playbooks() -> Dict[str, Dict[str, Any]]:
    """Load and validate all shipped TriagePlaybook@1.0 YAML definitions."""
    pkg_dir = resources.files("vulnparse_pin.resources.playbooks")
    entries = sorted(
        (entry for entry in pkg_dir.iterdir() if entry.name.endswith((".yaml", ".yml"))),
        key=lambda item: item.name,
    )
    if not entries:
        raise RuntimeError("No built-in triage playbooks found in vulnparse_pin.resources.playbooks.")

    loaded: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        raw_text = entry.read_text(encoding="utf-8")
        data = _load_safe_yaml(raw_text, source=entry.name)
        validated = validate_playbook(data, source=entry.name)
        pid = validated["playbook_id"]
        if pid in loaded:
            raise RuntimeError(f"Duplicate built-in triage playbook_id: {pid!r}")
        loaded[pid] = validated
    return loaded


def load_playbooks_from_dir(
    path: Union[Path, str],
    *,
    pfh: Optional[PermFileHandler] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Symlink-safely load and validate custom TriagePlaybook@1.0 YAML files from a directory.
    Fails closed on symlinks, non-regular files, size limit breaches, or schema violations.
    """
    if not isinstance(path, (Path, str)) or not str(path).strip():
        raise ValueError("Custom playbook directory path must be a non-empty path.")
    if "\x00" in str(path):
        raise ValueError("Custom playbook directory path contains forbidden NUL byte.")

    target_dir = Path(path).expanduser()
    check_no_symlinks_or_loops(target_dir, label="custom playbooks directory")
    if pfh is not None:
        target_dir = pfh.ensure_readable_dir(target_dir, label="custom playbooks directory")
    else:
        try:
            st = os.lstat(target_dir)
        except FileNotFoundError as exc:
            raise ValueError(f"Custom playbooks directory does not exist: {target_dir}") from exc
        except OSError as exc:
            raise ValueError(f"Unable to inspect custom playbooks directory '{target_dir}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink custom playbooks directory: {target_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Custom playbooks path is not a directory: {target_dir}")

    yaml_files: List[Tuple[str, Path]] = []
    for name in sorted(os.listdir(target_dir)):
        if not name.lower().endswith((".yaml", ".yml")):
            continue
        child = target_dir / name
        check_no_symlinks_or_loops(child, label=f"custom playbook '{name}'")
        try:
            cst = os.lstat(child)
        except OSError as exc:
            raise ValueError(f"Unable to inspect custom playbook '{child}': {exc}") from exc
        if stat.S_ISLNK(cst.st_mode):
            raise ValueError(f"Refusing symlink custom playbook file: {child}")
        if not stat.S_ISREG(cst.st_mode):
            raise ValueError(f"Refusing non-regular custom playbook file: {child}")
        _reject_hardlinked_regular_file(cst, child, label=f"custom playbook '{name}'")
        yaml_files.append((name, child))

    if not yaml_files:
        raise ValueError(f"No .yaml/.yml playbook files found in custom playbooks directory: {target_dir}")
    if len(yaml_files) > MAX_PLAYBOOK_FILES:
        raise ValueError(
            f"Custom playbooks directory exceeds maximum of {MAX_PLAYBOOK_FILES} YAML files: {target_dir}"
        )

    loaded: Dict[str, Dict[str, Any]] = {}
    total_bytes = 0
    for name, fpath in yaml_files:
        raw_bytes = safe_read_regular_bytes(
            fpath,
            max_bytes=MAX_PLAYBOOK_FILE_BYTES,
            label=f"custom playbook '{name}'",
            pfh=pfh,
        )
        total_bytes += len(raw_bytes)
        if total_bytes > MAX_PLAYBOOK_DIR_BYTES:
            raise ValueError(
                f"Custom playbooks directory exceeds {MAX_PLAYBOOK_DIR_BYTES} byte aggregate limit: {target_dir}"
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Custom playbook '{name}' is not valid UTF-8: {exc}") from exc

        data = _load_safe_yaml(text, source=name)
        validated = validate_playbook(data, source=name)
        pid = validated["playbook_id"]
        if pid in loaded:
            raise ValueError(f"Duplicate playbook_id {pid!r} in custom playbooks directory: {target_dir}")
        loaded[pid] = validated

    return loaded


__all__ = [
    "ALLOWED_COLLECTOR_KINDS",
    "ALLOWED_RULE_KINDS",
    "ALLOWED_SEVERITIES",
    "APPLIANCE_COLLECTOR_KINDS",
    "ARCHETYPE_IDS",
    "EXECUTION_MODES",
    "FORBIDDEN_ARTIFACT_KEYS",
    "LINUX_COLLECTOR_KINDS",
    "MAX_PLAYBOOK_DIR_BYTES",
    "MAX_PLAYBOOK_FILE_BYTES",
    "MAX_PLAYBOOK_FILES",
    "MAX_REGEX_LENGTH",
    "PLAYBOOK_SCHEMA_VERSION",
    "TARGET_PLATFORMS",
    "WINDOWS_COLLECTOR_KINDS",
    "check_no_symlinks_or_loops",
    "load_builtin_playbooks",
    "load_playbooks_from_dir",
    "resolve_collector_filename",
    "safe_read_regular_bytes",
    "validate_playbook",
    "validate_safe_regex_pattern",
]
