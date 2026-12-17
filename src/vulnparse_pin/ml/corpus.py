# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Fail-closed loader and schema validator for packaged and external ML reference corpora."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
from importlib import resources
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from vulnparse_pin.io.pfhandler import _is_trusted_darwin_root_symlink
from vulnparse_pin.ml.aci_model import ACI_ML_LABELS
from vulnparse_pin.ml.calibration import _require_finite_float
from vulnparse_pin.ml.distilled import _coerce_binary_label
from vulnparse_pin.ml.triage_archetype import (
    TRIAGE_ARCHETYPE_LABELS,
    build_triage_archetype_text_and_features,
)


def _check_no_symlinks_or_loops(target: Path, *, label: str) -> None:
    """Fail closed if any path segment or the target path is a symlink/loop."""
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

CORPUS_SCHEMA_VERSION = 1
MAX_SHIPPED_CORPUS_BYTES = 250 * 1024  # 256,000-byte hard total budget
MAX_EXTERNAL_CORPUS_BYTES = 64 * 1024 * 1024  # 64 MiB cap for external user corpora

SHIPPED_CORPUS_MANIFEST_NAME = "corpus_manifest.json"
SHIPPED_CORPUS_FILES: Dict[str, str] = {
    "aci": "aci_reference.jsonl",
    "pre_kev": "pre_kev_reference.jsonl",
}
OPTIONAL_SHIPPED_CORPUS_FILES: Dict[str, str] = {
    "triage_archetype": "triage_archetype_reference.jsonl",
}

_TASK_ALIASES: Dict[str, str] = {
    "aci": "aci",
    "aci_v3": "aci",
    "aci_v3_core": "aci",
    "aci@3.0": "aci",
    "aci_capabilities": "aci",
    "pre_kev": "pre_kev",
    "pre-kev": "pre_kev",
    "pre_kev_v1": "pre_kev",
    "pre_kev_v1_core": "pre_kev",
    "pre_kev@1.0": "pre_kev",
    "pre_kev_breakout": "pre_kev",
    "triage_archetype": "triage_archetype",
    "triage-archetype": "triage_archetype",
    "triage_archetype_v1": "triage_archetype",
    "triage_archetype_v1_core": "triage_archetype",
    "triage_archetype@1.0": "triage_archetype",
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_UNSAFE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RESERVED_NS_RE = re.compile(r"(?i)(?:^|[^a-z0-9_])(?:num|tag|neg|bg|neg_bg):")


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Invalid non-finite JSON numeric constant '{val}' in ML corpus.")


def normalize_corpus_task(task: str) -> str:
    """Normalize an ML task or model alias to canonical corpus task ('aci', 'pre_kev', or 'triage_archetype')."""
    if not isinstance(task, str) or not task.strip():
        raise ValueError(
            f"Invalid ML corpus task {task!r}; expected 'aci', 'pre_kev', or 'triage_archetype'."
        )
    norm = _TASK_ALIASES.get(task.strip().lower())
    if norm is None:
        raise ValueError(
            f"Unsupported ML corpus task '{task}'. Expected one of {sorted(_TASK_ALIASES)}."
        )
    return norm


def _validate_safe_basename(filename: Any, *, label: str = "corpus filename") -> str:
    if not isinstance(filename, str) or not filename:
        raise ValueError(f"{label} must be a non-empty string.")
    if (
        "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or ".." in filename
        or not _SAFE_FILENAME_RE.match(filename)
    ):
        raise ValueError(f"Unsafe {label}: {filename!r}.")
    return filename


def _read_verified_regular_bytes(
    target: Path,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    raw_str = str(target)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"Invalid {label} path.")

    _check_no_symlinks_or_loops(target, label=label)
    if not os.path.lexists(raw_str):
        raise FileNotFoundError(f"{label} does not exist: {target}")

    try:
        lst = os.lstat(raw_str)
    except OSError as exc:
        raise ValueError(f"Failed to inspect {label} '{target}': {exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        raise ValueError(f"Refusing symlink {label}: {target}")
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular {label}: {target}")
    if os.name != "nt" and bool(lst.st_mode & stat.S_IWOTH):
        raise ValueError(f"Refusing world-writable {label}: {target}")
    if lst.st_size > max_bytes:
        raise ValueError(
            f"{label} '{target}' exceeds maximum size budget ({lst.st_size} > {max_bytes} bytes)."
        )

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    try:
        fd = os.open(raw_str, flags)
    except OSError as exc:
        raise ValueError(f"Unable to open {label} '{target}': {exc}") from exc

    fd_owned = True
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {target}")
        if fst.st_size > max_bytes:
            raise ValueError(
                f"{label} '{target}' exceeds maximum size budget ({fst.st_size} > {max_bytes} bytes)."
            )
        fh = os.fdopen(fd, "rb")
        fd_owned = False
        with fh:
            data = fh.read(max_bytes + 1)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise

    if len(data) > max_bytes:
        raise ValueError(
            f"{label} '{target}' exceeds maximum size budget ({len(data)} > {max_bytes} bytes)."
        )
    return data


def _get_shipped_corpus_traversable() -> Any:
    return resources.files("vulnparse_pin.resources.models").joinpath("corpus")


def _read_corpus_resource_bytes(
    filename: str,
    *,
    corpus_dir: Optional[Union[str, Path]],
    max_bytes: int,
    label: str,
) -> bytes:
    safe_name = _validate_safe_basename(filename, label=label)
    if corpus_dir is not None:
        base_dir = Path(corpus_dir).expanduser()
        _check_no_symlinks_or_loops(base_dir, label="Shipped ML Corpus Directory")
        if not base_dir.is_dir():
            raise FileNotFoundError(f"Shipped ML corpus directory does not exist: {base_dir}")
        return _read_verified_regular_bytes(base_dir / safe_name, max_bytes=max_bytes, label=label)

    pkg_dir = _get_shipped_corpus_traversable()
    ref = pkg_dir.joinpath(safe_name)
    candidate = Path(str(ref))
    if os.path.lexists(str(candidate)):
        return _read_verified_regular_bytes(candidate, max_bytes=max_bytes, label=label)

    with contextlib.ExitStack() as stack:
        try:
            resolved = Path(stack.enter_context(resources.as_file(ref)))
        except (FileNotFoundError, OSError) as exc:
            raise FileNotFoundError(f"{label} '{safe_name}' is missing from packaged corpus.") from exc
        return _read_verified_regular_bytes(resolved, max_bytes=max_bytes, label=label)


def _compute_filesystem_corpus_dir_bytes(corpus_dir: Optional[Union[str, Path]]) -> Optional[int]:
    """Sum regular file sizes in corpus dir when backed by a local filesystem directory."""
    if corpus_dir is not None:
        base_dir = Path(corpus_dir).expanduser()
    else:
        pkg_dir = _get_shipped_corpus_traversable()
        base_dir = Path(str(pkg_dir))
    if not os.path.lexists(str(base_dir)):
        return None
    _check_no_symlinks_or_loops(base_dir, label="Shipped ML Corpus Directory")
    if not base_dir.is_dir():
        return None
    total = 0
    for entry in sorted(base_dir.iterdir()):
        if entry.name == "__pycache__" or entry.name.endswith((".pyc", ".pyo")):
            continue
        lst = os.lstat(str(entry))
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"Refusing symlink inside shipped ML corpus directory: {entry}")
        if stat.S_ISREG(lst.st_mode):
            if os.name != "nt" and bool(lst.st_mode & stat.S_IWOTH):
                raise ValueError(f"Refusing world-writable file in shipped ML corpus directory: {entry}")
            total += int(lst.st_size)
    return total


def _validate_prose_string(
    val: Any,
    *,
    field_name: str,
    strict_prose: bool,
) -> str:
    if val is None:
        return ""
    if not isinstance(val, str):
        raise ValueError(f"Corpus field '{field_name}' must be a string, got {type(val).__name__}.")
    if _ANSI_ESCAPE_RE.search(val) or _UNSAFE_CONTROL_RE.search(val):
        raise ValueError(f"Corpus field '{field_name}' contains unsafe control or ANSI escape characters.")
    if strict_prose and _RESERVED_NS_RE.search(val):
        raise ValueError(
            f"Corpus field '{field_name}' contains unsanitized reserved ML feature namespace token."
        )
    return val


def _validate_string_list(val: Any, *, field_name: str) -> List[str]:
    if val is None:
        return []
    if not isinstance(val, (list, tuple)):
        raise ValueError(f"Corpus field '{field_name}' must be a list of strings, got {type(val).__name__}.")
    out: List[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(
                f"Corpus field '{field_name}[{idx}]' must be a string, got {type(item).__name__}."
            )
        if _ANSI_ESCAPE_RE.search(item) or _UNSAFE_CONTROL_RE.search(item):
            raise ValueError(
                f"Corpus field '{field_name}[{idx}]' contains unsafe control or ANSI escape characters."
            )
        out.append(item)
    return out


def validate_corpus_record(
    record: Mapping[str, Any],
    *,
    task: str,
    index: int = 0,
    strict_prose: bool = False,
) -> Dict[str, Any]:
    """Validate a single ACI or Pre-KEV corpus record fail-closed."""
    if not isinstance(record, Mapping):
        raise ValueError(f"Corpus record #{index} must be a JSON object, got {type(record).__name__}.")
    norm_task = normalize_corpus_task(task)
    rec = dict(record)

    # Validate prose strings
    for prose_key in (
        "title",
        "description",
        "plugin_output",
        "text",
        "cve_id",
        "source",
        "service_name",
        "os_hint",
        "archetype",
    ):
        if prose_key in rec and rec[prose_key] is not None:
            _validate_prose_string(
                rec[prose_key],
                field_name=f"record[{index}].{prose_key}",
                strict_prose=(
                    strict_prose
                    and prose_key in ("title", "description", "plugin_output", "text", "service_name", "os_hint")
                ),
            )

    # Validate list-of-string metadata fields
    for seq_key in (
        "tags",
        "cves",
        "cwes",
        "aci_capabilities",
        "scanner_sigs",
        "references",
        "structured_tokens",
    ):
        if seq_key in rec and rec[seq_key] is not None:
            _validate_string_list(rec[seq_key], field_name=f"record[{index}].{seq_key}")

    # Validate numeric feature dicts (reject bool / NaN / Inf)
    for map_key in ("numeric_features", "features"):
        if map_key in rec and rec[map_key] is not None:
            fmap = rec[map_key]
            if not isinstance(fmap, Mapping):
                raise ValueError(
                    f"Corpus record #{index} field '{map_key}' must be an object, got {type(fmap).__name__}."
                )
            for fk, fv in fmap.items():
                if not isinstance(fk, str) or not fk.strip():
                    raise ValueError(f"Corpus record #{index} has invalid feature key {fk!r} in '{map_key}'.")
                _require_finite_float(fv, name=f"record[{index}].{map_key}[{fk!r}]")

    # Validate boolean flag fields when present
    for bkey in ("has_exploit", "in_kev", "verified_exploit", "heuristic_exploit", "has_advisory"):
        if bkey in rec and rec[bkey] is not None:
            bval = rec[bkey]
            if isinstance(bval, float) and not math.isfinite(bval):
                raise ValueError(f"Corpus record #{index} field '{bkey}' is non-finite.")
            if not isinstance(bval, bool):
                raise ValueError(
                    f"Corpus record #{index} field '{bkey}' must be a boolean, got {type(bval).__name__}."
                )

    if norm_task == "aci":
        if "affected_port" in rec and rec["affected_port"] is not None:
            port_v = rec["affected_port"]
            if isinstance(port_v, bool) or not isinstance(port_v, int) or port_v < 1 or port_v > 65535:
                raise ValueError(
                    f"Corpus record #{index} 'affected_port' must be an int in 1..65535, got {port_v!r}."
                )
        raw_labels = rec.get("labels")
        if not isinstance(raw_labels, Mapping) or not raw_labels:
            raise ValueError(f"ACI corpus record #{index} requires a non-empty 'labels' object.")
        for lk, lv in raw_labels.items():
            if not isinstance(lk, str) or not lk.strip():
                raise ValueError(f"ACI corpus record #{index} has invalid label key {lk!r}.")
            _coerce_binary_label(lv, label_name=f"record[{index}].labels[{lk!r}]")
        if strict_prose:
            missing_lbls = [lbl for lbl in ACI_ML_LABELS if lbl not in raw_labels]
            if missing_lbls:
                raise ValueError(
                    f"Shipped ACI corpus record #{index} is missing required label keys: {missing_lbls}."
                )
    elif norm_task == "triage_archetype":
        if "affected_port" in rec and rec["affected_port"] is not None:
            port_v = rec["affected_port"]
            if isinstance(port_v, bool) or not isinstance(port_v, int) or port_v < 1 or port_v > 65535:
                raise ValueError(
                    f"Corpus record #{index} 'affected_port' must be an int in 1..65535, got {port_v!r}."
                )
        raw_labels = rec.get("labels")
        raw_arch = rec.get("archetype")
        if raw_arch is not None:
            if not isinstance(raw_arch, str) or raw_arch not in TRIAGE_ARCHETYPE_LABELS:
                raise ValueError(
                    f"Triage archetype corpus record #{index} has invalid 'archetype': {raw_arch!r}."
                )
        if raw_labels is not None:
            if not isinstance(raw_labels, Mapping) or not raw_labels:
                raise ValueError(
                    f"Triage archetype corpus record #{index} requires a non-empty 'labels' object."
                )
            pos_labels: List[str] = []
            for lk, lv in raw_labels.items():
                if not isinstance(lk, str) or not lk.strip():
                    raise ValueError(
                        f"Triage archetype corpus record #{index} has invalid label key {lk!r}."
                    )
                if strict_prose and lk not in TRIAGE_ARCHETYPE_LABELS:
                    raise ValueError(
                        f"Shipped triage_archetype corpus record #{index} has unknown label key {lk!r}."
                    )
                if _coerce_binary_label(lv, label_name=f"record[{index}].labels[{lk!r}]") == 1:
                    pos_labels.append(lk)
            if strict_prose:
                if len(pos_labels) != 1:
                    raise ValueError(
                        f"Shipped triage_archetype corpus record #{index} must have exactly 1 positive archetype label, got {pos_labels!r}."
                    )
                if raw_arch is not None and raw_arch != pos_labels[0]:
                    raise ValueError(
                        f"Triage archetype corpus record #{index} 'archetype' ({raw_arch!r}) disagrees with labels ({pos_labels[0]!r})."
                    )
        elif raw_arch is None:
            raise ValueError(
                f"Triage archetype corpus record #{index} requires 'labels' object or 'archetype' string."
            )
        if "text" not in rec or "numeric_features" not in rec or "structured_tokens" not in rec:
            hyd_text, hyd_num, hyd_struct = build_triage_archetype_text_and_features(
                title=str(rec.get("title") or ""),
                description=str(rec.get("description") or ""),
                plugin_output=str(rec.get("plugin_output") or ""),
                service_name=str(rec.get("service_name") or ""),
                os_hint=str(rec.get("os_hint") or ""),
                cves=tuple(rec.get("cves") or ()),
                cwes=tuple(rec.get("cwes") or ()),
                aci_capabilities=tuple(rec.get("aci_capabilities") or ()),
                tags=tuple(rec.get("tags") or ()),
                affected_port=rec.get("affected_port"),
            )
            rec.setdefault("text", hyd_text)
            rec.setdefault("numeric_features", hyd_num)
            rec.setdefault("structured_tokens", list(hyd_struct))
        if raw_labels is None and raw_arch is not None:
            rec["labels"] = {str(raw_arch): True}
    else:
        for prob_key in ("epss_score", "epss_percentile"):
            if prob_key in rec and rec[prob_key] is not None:
                pv = _require_finite_float(rec[prob_key], name=f"record[{index}].{prob_key}")
                if pv < 0.0 or pv > 1.0:
                    raise ValueError(
                        f"Pre-KEV corpus record #{index} '{prob_key}' must be in [0.0, 1.0], got {pv!r}."
                    )
        if "cvss_score" in rec and rec["cvss_score"] is not None:
            cv = _require_finite_float(rec["cvss_score"], name=f"record[{index}].cvss_score")
            if cv < 0.0 or cv > 10.0:
                raise ValueError(
                    f"Pre-KEV corpus record #{index} 'cvss_score' must be in [0.0, 10.0], got {cv!r}."
                )
        if "history" in rec and rec["history"] is not None:
            hist = rec["history"]
            if not isinstance(hist, (list, tuple)):
                raise ValueError(f"Pre-KEV corpus record #{index} 'history' must be a list.")
            for h_idx, entry in enumerate(hist):
                if not isinstance(entry, (list, tuple)) or len(entry) != 3:
                    raise ValueError(
                        f"Pre-KEV corpus record #{index} history[{h_idx}] must be [date, score, percentile]."
                    )
                if not isinstance(entry[0], str) or not entry[0].strip():
                    raise ValueError(
                        f"Pre-KEV corpus record #{index} history[{h_idx}][0] must be a date string."
                    )
                hs = _require_finite_float(entry[1], name=f"record[{index}].history[{h_idx}].score")
                if hs < 0.0 or hs > 1.0:
                    raise ValueError(
                        f"Pre-KEV corpus record #{index} history[{h_idx}] score must be in [0.0, 1.0]."
                    )
                if entry[2] is not None:
                    hp = _require_finite_float(entry[2], name=f"record[{index}].history[{h_idx}].percentile")
                    if hp < 0.0 or hp > 1.0:
                        raise ValueError(
                            f"Pre-KEV corpus record #{index} history[{h_idx}] percentile must be in [0.0, 1.0]."
                        )
        raw_labels = rec.get("labels")
        if raw_labels is not None:
            if not isinstance(raw_labels, Mapping) or "pre_kev" not in raw_labels:
                raise ValueError(
                    f"Pre-KEV corpus record #{index} 'labels' must be an object containing 'pre_kev'."
                )
            _coerce_binary_label(raw_labels["pre_kev"], label_name=f"record[{index}].labels['pre_kev']")
        elif "label" in rec:
            _coerce_binary_label(rec["label"], label_name=f"record[{index}].label")
        else:
            raise ValueError(f"Pre-KEV corpus record #{index} requires 'labels.pre_kev' or 'label'.")

    return rec


def get_shipped_corpus_manifest(
    *,
    corpus_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """
    Load and fail-closed verify the packaged shipped reference corpus manifest,
    checking SHA-256 integrity of every listed corpus file and enforcing the 250 KB total budget.
    """
    manifest_bytes = _read_corpus_resource_bytes(
        SHIPPED_CORPUS_MANIFEST_NAME,
        corpus_dir=corpus_dir,
        max_bytes=MAX_SHIPPED_CORPUS_BYTES,
        label="Shipped ML Corpus Manifest",
    )
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid shipped ML corpus manifest JSON: {exc}") from exc

    if not isinstance(manifest, dict):
        raise ValueError("Shipped ML corpus manifest must be a JSON object.")

    schema_ver = manifest.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != CORPUS_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported shipped ML corpus manifest schema_version={schema_ver!r}; "
            f"expected {CORPUS_SCHEMA_VERSION}."
        )

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        raise ValueError("Shipped ML corpus manifest requires a non-empty 'files' mapping.")

    for req_file in SHIPPED_CORPUS_FILES.values():
        if req_file not in files_map:
            raise ValueError(f"Shipped ML corpus manifest is missing required entry '{req_file}'.")

    verified_files: Dict[str, Dict[str, Any]] = {}
    sum_files_bytes = 0

    for fname, entry in files_map.items():
        safe_name = _validate_safe_basename(fname, label="Shipped ML Corpus File")
        if not isinstance(entry, Mapping):
            raise ValueError(f"Manifest entry for '{safe_name}' must be an object.")
        raw_expected_sha = entry.get("sha256")
        if not isinstance(raw_expected_sha, str) or not _SHA256_HEX_RE.match(raw_expected_sha.strip().lower()):
            raise ValueError(
                f"Manifest entry for '{safe_name}' has missing or malformed 'sha256'."
            )
        expected_sha = raw_expected_sha.strip().lower()

        file_bytes = _read_corpus_resource_bytes(
            safe_name,
            corpus_dir=corpus_dir,
            max_bytes=MAX_SHIPPED_CORPUS_BYTES,
            label=f"Shipped ML Corpus ({safe_name})",
        )
        actual_sha = hashlib.sha256(file_bytes).hexdigest()
        if not hmac.compare_digest(expected_sha, actual_sha):
            raise ValueError(
                f"Shipped ML corpus SHA-256 mismatch for '{safe_name}': "
                f"expected={expected_sha}, actual={actual_sha}."
            )

        actual_size = len(file_bytes)
        if "size_bytes" in entry and entry["size_bytes"] is not None:
            exp_size = entry["size_bytes"]
            if isinstance(exp_size, bool) or not isinstance(exp_size, int) or exp_size != actual_size:
                raise ValueError(
                    f"Shipped ML corpus size mismatch for '{safe_name}': "
                    f"manifest={exp_size!r}, actual={actual_size}."
                )

        sum_files_bytes += actual_size
        verified_entry = dict(entry)
        verified_entry["sha256"] = actual_sha
        verified_entry["size_bytes"] = actual_size
        verified_files[safe_name] = verified_entry

    total_bytes = len(manifest_bytes) + sum_files_bytes
    fs_dir_bytes = _compute_filesystem_corpus_dir_bytes(corpus_dir)
    if fs_dir_bytes is not None and fs_dir_bytes > total_bytes:
        total_bytes = fs_dir_bytes

    if total_bytes > MAX_SHIPPED_CORPUS_BYTES:
        raise ValueError(
            f"Shipped ML corpus exceeds hard budget ({total_bytes} > {MAX_SHIPPED_CORPUS_BYTES} bytes)."
        )

    out = dict(manifest)
    out["schema_version"] = CORPUS_SCHEMA_VERSION
    out["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
    out["files"] = verified_files
    out["data_bytes"] = sum_files_bytes
    out["total_bytes"] = total_bytes
    out["budget_bytes"] = MAX_SHIPPED_CORPUS_BYTES
    out["verified"] = True
    return out


def load_shipped_corpus(
    task: str,
    *,
    corpus_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """
    Load and verify the shipped reference JSONL corpus for `task` ('aci', 'pre_kev', or 'triage_archetype'),
    enforcing SHA-256 manifest verification, total size cap, finite numbers, and record schemas.
    """
    norm_task = normalize_corpus_task(task)
    manifest = get_shipped_corpus_manifest(corpus_dir=corpus_dir)
    if norm_task in SHIPPED_CORPUS_FILES:
        filename = SHIPPED_CORPUS_FILES[norm_task]
        entry: Optional[Mapping[str, Any]] = manifest["files"][filename]
    else:
        filename = OPTIONAL_SHIPPED_CORPUS_FILES[norm_task]
        entry = manifest["files"].get(filename)

    raw_bytes = _read_corpus_resource_bytes(
        filename,
        corpus_dir=corpus_dir,
        max_bytes=MAX_SHIPPED_CORPUS_BYTES,
        label=f"Shipped ML Corpus ({filename})",
    )
    if entry is not None:
        expected_sha = str(entry["sha256"]).lower()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(expected_sha, actual_sha):
            raise ValueError(
                f"Shipped ML corpus SHA-256 mismatch for '{filename}': "
                f"expected={expected_sha}, actual={actual_sha}."
            )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Shipped ML corpus '{filename}' is not valid UTF-8: {exc}") from exc

    records: List[Dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped, parse_constant=_reject_nan_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(
                f"Invalid JSON on line {line_no} of shipped ML corpus '{filename}': {exc}"
            ) from exc
        validated = validate_corpus_record(
            obj,
            task=norm_task,
            index=len(records),
            strict_prose=True,
        )
        records.append(validated)

    if not records:
        raise ValueError(f"Shipped ML corpus '{filename}' contains no records.")

    expected_count = entry.get("record_count") if entry is not None else None
    if expected_count is not None:
        if isinstance(expected_count, bool) or not isinstance(expected_count, int) or expected_count != len(records):
            raise ValueError(
                f"Shipped ML corpus record count mismatch for '{filename}': "
                f"manifest={expected_count!r}, actual={len(records)}."
            )

    return records


def get_shipped_corpus_status(
    *,
    corpus_dir: Optional[Union[str, Path]] = None,
    strict: bool = False,
) -> Dict[str, Any]:
    """Return concise verification & telemetry summary for `get_ml_status()`."""
    try:
        manifest = get_shipped_corpus_manifest(corpus_dir=corpus_dir)
        tasks_summary: Dict[str, Dict[str, Any]] = {}
        for task_key, fname in SHIPPED_CORPUS_FILES.items():
            finfo = manifest["files"][fname]
            tasks_summary[task_key] = {
                "filename": fname,
                "record_count": int(finfo.get("record_count") or 0),
                "size_bytes": int(finfo["size_bytes"]),
                "sha256": str(finfo["sha256"]),
            }
        return {
            "schema_version": manifest["schema_version"],
            "generated_at": manifest.get("generated_at"),
            "mode": manifest.get("mode"),
            "sources": list(manifest.get("sources") or []),
            "total_bytes": int(manifest["total_bytes"]),
            "budget_bytes": int(manifest["budget_bytes"]),
            "manifest_sha256": str(manifest["manifest_sha256"]),
            "tasks": tasks_summary,
            "verified": True,
        }
    except Exception as exc:
        if strict:
            raise
        return {
            "schema_version": CORPUS_SCHEMA_VERSION,
            "budget_bytes": MAX_SHIPPED_CORPUS_BYTES,
            "verified": False,
            "error": str(exc),
        }


def load_corpus_file(
    corpus_path: Union[str, Path],
    *,
    pfh: Optional[Any] = None,
    max_bytes: int = MAX_EXTERNAL_CORPUS_BYTES,
) -> List[Dict[str, Any]]:
    """Load an external JSON or JSONL ML corpus file via PFH (if provided) or fail-closed file reader."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError(f"ML corpus max_bytes must be a non-negative integer, got {max_bytes!r}.")
    path_obj = Path(corpus_path)
    if pfh is not None:
        readable = Path(pfh.ensure_readable_file(path_obj, label="ML Corpus"))
        with pfh.open_for_read(readable, mode="rb", label="ML Corpus") as fh:
            raw_bytes = fh.read(max_bytes + 1)
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raw_bytes = str(raw_bytes).encode("utf-8")
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"ML corpus '{readable}' exceeds maximum size cap ({max_bytes} bytes).")
        try:
            raw = bytes(raw_bytes).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"ML corpus '{readable}' is not valid UTF-8: {exc}") from exc
    else:
        raw_bytes = _read_verified_regular_bytes(path_obj, max_bytes=max_bytes, label="ML Corpus")
        try:
            raw = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"ML corpus '{path_obj}' is not valid UTF-8: {exc}") from exc

    stripped = raw.strip()
    if not stripped:
        return []

    if path_obj.suffix.lower() in (".jsonl", ".ndjson") or (stripped.startswith("{") and "\n{" in stripped):
        records: List[Dict[str, Any]] = []
        for ln in stripped.splitlines():
            s = ln.strip()
            if s:
                obj = json.loads(s, parse_constant=_reject_nan_constant)
                if not isinstance(obj, dict):
                    raise ValueError("JSONL ML corpus lines must be JSON objects.")
                records.append(obj)
        return records

    parsed = json.loads(stripped, parse_constant=_reject_nan_constant)
    if isinstance(parsed, list):
        for idx, item in enumerate(parsed):
            if not isinstance(item, dict):
                raise ValueError(
                    f"ML corpus JSON array element at index {idx} must be a JSON object, got {type(item).__name__}."
                )
        return parsed
    if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
        recs = parsed["records"]
        for idx, item in enumerate(recs):
            if not isinstance(item, dict):
                raise ValueError(
                    f"ML corpus JSON 'records' element at index {idx} must be a JSON object, got {type(item).__name__}."
                )
        return recs
    raise ValueError("ML corpus JSON must be a list of objects or {'records': [...]}.")


def resolve_corpus_records(
    corpus_spec: Union[str, Path],
    *,
    task: str,
    pfh: Optional[Any] = None,
    corpus_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """
    Resolve `--corpus` specification:
      - 'shipped' -> load verified packaged reference corpus for `task`
      - filesystem path -> preserve PFH-validated JSONL/JSON file loading behavior
    """
    if str(corpus_spec).strip().lower() == "shipped":
        return load_shipped_corpus(task, corpus_dir=corpus_dir)
    return load_corpus_file(corpus_spec, pfh=pfh)


__all__ = [
    "CORPUS_SCHEMA_VERSION",
    "MAX_EXTERNAL_CORPUS_BYTES",
    "MAX_SHIPPED_CORPUS_BYTES",
    "OPTIONAL_SHIPPED_CORPUS_FILES",
    "SHIPPED_CORPUS_FILES",
    "SHIPPED_CORPUS_MANIFEST_NAME",
    "get_shipped_corpus_manifest",
    "get_shipped_corpus_status",
    "load_corpus_file",
    "load_shipped_corpus",
    "normalize_corpus_task",
    "resolve_corpus_records",
    "validate_corpus_record",
]
