# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Safe loader and fail-closed validator for TriagePlaybook@1.0 YAML definitions."""

from __future__ import annotations

import copy
import errno
import importlib
from importlib import resources
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple, Union


def _load_re_parser() -> Any:
    try:
        return importlib.import_module("re._parser")
    except ImportError:
        return importlib.import_module("sre_parse")


_re_parser: Any = _load_re_parser()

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
        st_parent: Optional[os.stat_result] = None
        try:
            if os.name == "posix":
                from vulnparse_pin.storage.db import _dir_fd_supported, open_dir_pinned_nofollow

                parent_fd = open_dir_pinned_nofollow(
                    target.parent, label=f"{label} parent", error_cls=ValueError
                )
                st_parent = os.fstat(parent_fd)
                try:
                    if _dir_fd_supported(os.open):
                        fd = os.open(target.name, open_flags, dir_fd=parent_fd)
                    else:
                        fd = os.open(str(target), open_flags)
                finally:
                    os.close(parent_fd)
            else:
                fd = os.open(str(target), open_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink {label}: {target}") from exc
            raise ValueError(f"Unable to open {label} '{target}': {exc}") from exc
        try:
            if st_parent is not None:
                chk_fd = open_dir_pinned_nofollow(
                    target.parent, label=f"{label} parent", error_cls=ValueError
                )
                try:
                    st_cur_p = os.fstat(chk_fd)
                finally:
                    os.close(chk_fd)
                if (st_cur_p.st_dev, st_cur_p.st_ino) != (st_parent.st_dev, st_parent.st_ino):
                    raise ValueError(f"Parent directory changed while opening {label}: {target}")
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
        except BaseException:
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


_ASCII_ALL_MASK = (1 << 128) - 1
_NA_DIGIT = 1
_NA_WORD_ALPHA = 2
_NA_SPACE = 4
_NA_OTHER = 8
_NA_ALL = _NA_DIGIT | _NA_WORD_ALPHA | _NA_SPACE | _NA_OTHER
_UNBOUNDED_REPEAT_THRESHOLD = 256
_MAX_UNBOUNDED_REPEATS_PER_BRANCH = 4
_MAX_VAR_REPEATS_PER_BRANCH = 10
_MAX_BOUNDED_OVERLAP_PRODUCT = 256
_MAX_BOUNDED_BRANCH_PRODUCT = 768
_MAX_GUARDED_BOUNDED_AFTER_UNBOUNDED_SPAN = 128
_MAX_BRANCH_PATH_PRODUCT = 128

_REPEAT_OP_NAMES = frozenset({"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"})
_GROUPREF_OP_NAMES = frozenset(
    {
        "GROUPREF",
        "GROUPREF_EXISTS",
        "GROUPREF_IGNORE",
        "GROUPREF_LOC_IGNORE",
        "GROUPREF_UNI_IGNORE",
    }
)


def _ascii_mask_for_chars(chars: str) -> int:
    mask = 0
    for ch in chars:
        code = ord(ch)
        if code < 128:
            mask |= 1 << code
    return mask


_ASCII_DIGIT_MASK = _ascii_mask_for_chars("0123456789")
_ASCII_WORD_MASK = _ascii_mask_for_chars(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
)
_ASCII_SPACE_MASK = _ascii_mask_for_chars(" \t\n\r\f\v")
_ASCII_LINEBREAK_MASK = _ascii_mask_for_chars("\n\r\v\f\x1c\x1d\x1e")


_NON_ASCII_TO_ASCII_CASEFOLD: Tuple[Tuple[int, Tuple[int, ...]], ...] = (
    (0x0130, (ord("i"), ord("I"))),  # İ
    (0x0131, (ord("i"), ord("I"))),  # ı
    (0x017F, (ord("s"), ord("S"))),  # ſ
    (0x212A, (ord("k"), ord("K"))),  # K
)


def _literal_casefold_profile(code: int) -> Tuple[int, int]:
    ascii_mask = 0
    na_mask = 0
    ch = chr(code)
    folded = ch.casefold()
    variants = {ch, ch.lower(), ch.upper(), folded, folded.lower(), folded.upper()}
    for v in variants:
        for vc in v:
            vc_ord = ord(vc)
            if vc_ord < 128:
                ascii_mask |= 1 << vc_ord
            else:
                na_mask = _NA_ALL
    for cp, ascii_ords in _NON_ASCII_TO_ASCII_CASEFOLD:
        if code == cp:
            na_mask = _NA_ALL
            for ao in ascii_ords:
                ascii_mask |= 1 << ao
    if ch.lower() in ("i", "k", "s"):
        na_mask |= _NA_WORD_ALPHA
    return ascii_mask, na_mask


def _next_ascii_mode(cur: bool, add_flags: int, del_flags: int) -> bool:
    return bool(
        (add_flags & int(re.ASCII))
        or (cur and not (del_flags & int(re.ASCII)) and not (add_flags & int(re.UNICODE)))
    )


def _next_multiline_mode(cur: bool, add_flags: int, del_flags: int) -> bool:
    return bool((add_flags & int(re.MULTILINE)) or (cur and not (del_flags & int(re.MULTILINE))))


def _next_ignorecase_mode(cur: bool, add_flags: int, del_flags: int) -> bool:
    return bool((add_flags & int(re.IGNORECASE)) or (cur and not (del_flags & int(re.IGNORECASE))))


def _next_dotall_mode(cur: bool, add_flags: int, del_flags: int) -> bool:
    return bool((add_flags & int(re.DOTALL)) or (cur and not (del_flags & int(re.DOTALL))))


def _category_profile(cat: Any, *, ascii_mode: bool = False) -> Tuple[int, int]:
    name = str(cat)
    if name in ("CATEGORY_DIGIT", "CATEGORY_UNI_DIGIT"):
        return (_ASCII_DIGIT_MASK, 0) if ascii_mode else (_ASCII_DIGIT_MASK, _NA_DIGIT)
    if name in ("CATEGORY_NOT_DIGIT", "CATEGORY_UNI_NOT_DIGIT"):
        return (
            (_ASCII_ALL_MASK & ~_ASCII_DIGIT_MASK, _NA_ALL)
            if ascii_mode
            else (_ASCII_ALL_MASK & ~_ASCII_DIGIT_MASK, _NA_ALL & ~_NA_DIGIT)
        )
    if name in ("CATEGORY_WORD", "CATEGORY_LOC_WORD", "CATEGORY_UNI_WORD"):
        return (_ASCII_WORD_MASK, 0) if ascii_mode else (_ASCII_WORD_MASK, _NA_DIGIT | _NA_WORD_ALPHA)
    if name in ("CATEGORY_NOT_WORD", "CATEGORY_LOC_NOT_WORD", "CATEGORY_UNI_NOT_WORD"):
        return (
            (_ASCII_ALL_MASK & ~_ASCII_WORD_MASK, _NA_ALL)
            if ascii_mode
            else (_ASCII_ALL_MASK & ~_ASCII_WORD_MASK, _NA_SPACE | _NA_OTHER)
        )
    if name in ("CATEGORY_SPACE", "CATEGORY_UNI_SPACE"):
        return (_ASCII_SPACE_MASK, 0) if ascii_mode else (_ASCII_SPACE_MASK, _NA_SPACE)
    if name in ("CATEGORY_NOT_SPACE", "CATEGORY_UNI_NOT_SPACE"):
        return (
            (_ASCII_ALL_MASK & ~_ASCII_SPACE_MASK, _NA_ALL)
            if ascii_mode
            else (_ASCII_ALL_MASK & ~_ASCII_SPACE_MASK, _NA_ALL & ~_NA_SPACE)
        )
    if name in ("CATEGORY_LINEBREAK", "CATEGORY_UNI_LINEBREAK"):
        return _ASCII_LINEBREAK_MASK, _NA_OTHER
    if name in ("CATEGORY_NOT_LINEBREAK", "CATEGORY_UNI_NOT_LINEBREAK"):
        return _ASCII_ALL_MASK & ~_ASCII_LINEBREAK_MASK, _NA_ALL
    return _ASCII_ALL_MASK, _NA_ALL


def _char_profile_of_in(items: Any, *, ascii_mode: bool = False) -> Tuple[int, int]:
    item_list = list(items)
    negated = bool(item_list) and str(item_list[0][0]) == "NEGATE"
    body = item_list[1:] if negated else item_list

    if negated:
        excl_ascii = 0
        excl_na = 0
        for op, av in body:
            op_name = str(op)
            if op_name == "LITERAL":
                if av < 128:
                    excl_ascii |= 1 << av
            elif op_name == "RANGE":
                lo, hi = av
                for code in range(max(0, lo), min(hi, 127) + 1):
                    excl_ascii |= 1 << code
            elif op_name == "CATEGORY":
                cm, cna = _category_profile(av, ascii_mode=ascii_mode)
                excl_ascii |= cm
                excl_na |= cna
            else:
                return _ASCII_ALL_MASK, _NA_ALL
        return _ASCII_ALL_MASK & ~excl_ascii, _NA_ALL & ~excl_na

    pos_ascii = 0
    pos_na = 0
    for op, av in body:
        op_name = str(op)
        if op_name == "LITERAL":
            am, nam = _literal_casefold_profile(av)
            pos_ascii |= am
            pos_na |= nam
        elif op_name == "RANGE":
            lo, hi = av
            for code in range(max(0, lo), min(hi, 127) + 1):
                am, nam = _literal_casefold_profile(code)
                pos_ascii |= am
                pos_na |= nam
            if hi >= 128:
                pos_na = _NA_ALL
                for cp, ascii_ords in _NON_ASCII_TO_ASCII_CASEFOLD:
                    if lo <= cp <= hi:
                        for ao in ascii_ords:
                            pos_ascii |= 1 << ao
        elif op_name == "CATEGORY":
            cm, cna = _category_profile(av, ascii_mode=ascii_mode)
            pos_ascii |= cm
            pos_na |= cna
        else:
            return _ASCII_ALL_MASK, _NA_ALL
    return pos_ascii, pos_na


def _char_profile_of_subpattern(subpattern: Any, *, ascii_mode: bool = False) -> Tuple[int, int]:
    items = list(subpattern)
    cur_ascii = ascii_mode
    while len(items) == 1:
        op_name = str(items[0][0])
        if op_name == "SUBPATTERN":
            cur_ascii = _next_ascii_mode(
                cur_ascii,
                int(items[0][1][1] or 0),
                int(items[0][1][2] or 0),
            )
            items = list(items[0][1][3])
        elif op_name == "ATOMIC_GROUP":
            items = list(items[0][1])
        else:
            break
    if len(items) != 1:
        return _ASCII_ALL_MASK, _NA_ALL

    op, av = items[0]
    op_name = str(op)
    if op_name in ("ANY", "ANY_ALL"):
        return _ASCII_ALL_MASK, _NA_ALL
    if op_name in ("LITERAL", "LITERAL_IGNORE", "LITERAL_LOC_IGNORE", "LITERAL_UNI_IGNORE"):
        return _literal_casefold_profile(av)
    if op_name in (
        "NOT_LITERAL",
        "NOT_LITERAL_IGNORE",
        "NOT_LITERAL_LOC_IGNORE",
        "NOT_LITERAL_UNI_IGNORE",
    ):
        excl = (1 << av) if av < 128 else 0
        return _ASCII_ALL_MASK & ~excl, _NA_ALL
    if op_name == "CATEGORY":
        return _category_profile(av, ascii_mode=cur_ascii)
    if op_name in ("IN", "IN_IGNORE", "IN_LOC_IGNORE", "IN_UNI_IGNORE"):
        return _char_profile_of_in(av, ascii_mode=cur_ascii)
    return _ASCII_ALL_MASK, _NA_ALL


def _exact_single_char_ast_key(
    subpattern: Any,
    *,
    ascii_mode: bool = False,
    ignorecase_mode: bool = False,
    dotall_mode: bool = False,
) -> Optional[Tuple[Any, ...]]:
    """Return an exact canonical single-character AST + inline-flag key, or None for multi-char/non-atomic bodies."""
    items = list(subpattern)
    cur_ascii = ascii_mode
    cur_ic = ignorecase_mode
    cur_dotall = dotall_mode
    while len(items) == 1:
        op_name = str(items[0][0])
        if op_name == "SUBPATTERN":
            add_f = int(items[0][1][1] or 0)
            del_f = int(items[0][1][2] or 0)
            cur_ascii = _next_ascii_mode(cur_ascii, add_f, del_f)
            cur_ic = _next_ignorecase_mode(cur_ic, add_f, del_f)
            cur_dotall = _next_dotall_mode(cur_dotall, add_f, del_f)
            items = list(items[0][1][3])
        elif op_name == "ATOMIC_GROUP":
            items = list(items[0][1])
        else:
            break
    if len(items) != 1:
        return None
    op, av = items[0]
    op_name = str(op)
    if op_name in ("ANY", "ANY_ALL"):
        return ("ANY", bool(cur_dotall or op_name == "ANY_ALL"))
    if op_name in ("LITERAL", "LITERAL_IGNORE", "LITERAL_LOC_IGNORE", "LITERAL_UNI_IGNORE"):
        eff_ic = bool(cur_ic or ("IGNORE" in op_name))
        return ("LITERAL", int(av), bool(cur_ascii), eff_ic)
    if op_name in ("NOT_LITERAL", "NOT_LITERAL_IGNORE", "NOT_LITERAL_LOC_IGNORE", "NOT_LITERAL_UNI_IGNORE"):
        eff_ic = bool(cur_ic or ("IGNORE" in op_name))
        return ("NOT_LITERAL", int(av), bool(cur_ascii), eff_ic)
    if op_name == "CATEGORY":
        return ("CATEGORY", str(av), bool(cur_ascii))
    if op_name in ("IN", "IN_IGNORE", "IN_LOC_IGNORE", "IN_UNI_IGNORE"):
        eff_ic = bool(cur_ic or ("IGNORE" in op_name))
        norm_items: List[Tuple[Any, ...]] = []
        for iop, iav in av:
            iop_name = str(iop)
            if iop_name == "NEGATE":
                norm_items.append(("NEGATE",))
            elif iop_name == "LITERAL":
                norm_items.append(("LITERAL", int(iav)))
            elif iop_name == "RANGE":
                norm_items.append(("RANGE", int(iav[0]), int(iav[1])))
            elif iop_name == "CATEGORY":
                norm_items.append(("CATEGORY", str(iav)))
            else:
                return None
        return ("IN", tuple(norm_items), bool(cur_ascii), eff_ic)
    return None


def _profiles_overlap(p1: Tuple[int, int], p2: Tuple[int, int]) -> bool:
    return (p1[0] & p2[0]) != 0 or (p1[1] & p2[1]) != 0


def _union_profile_of_subpattern(sub: Any, *, ascii_mode: bool = False) -> Tuple[int, int]:
    """Conservative union character profile across all consuming tokens in a subpattern."""
    a_mask = 0
    na_mask = 0
    for op, av in sub:
        op_name = str(op)
        if op_name in ("AT", "ASSERT", "ASSERT_NOT"):
            continue
        if op_name == "SUBPATTERN":
            child_ascii = _next_ascii_mode(ascii_mode, int(av[1] or 0), int(av[2] or 0))
            ca, cna = _union_profile_of_subpattern(av[3], ascii_mode=child_ascii)
            a_mask |= ca
            na_mask |= cna
        elif op_name == "ATOMIC_GROUP":
            ca, cna = _union_profile_of_subpattern(av, ascii_mode=ascii_mode)
            a_mask |= ca
            na_mask |= cna
        elif op_name == "BRANCH":
            for arm in av[1]:
                ca, cna = _union_profile_of_subpattern(arm, ascii_mode=ascii_mode)
                a_mask |= ca
                na_mask |= cna
        elif op_name in _REPEAT_OP_NAMES:
            _, max_count, body = av
            if max_count == 0:
                continue
            ca, cna = _union_profile_of_subpattern(body, ascii_mode=ascii_mode)
            a_mask |= ca
            na_mask |= cna
        else:
            ca, cna = _char_profile_of_subpattern([(op, av)], ascii_mode=ascii_mode)
            a_mask |= ca
            na_mask |= cna
    return a_mask, na_mask


def _in_has_casefold_duplicate_literal(items: Any) -> bool:
    item_list = list(items)
    if item_list and str(item_list[0][0]) == "NEGATE":
        return False
    seen_folded: Set[str] = set()
    for op, av in item_list:
        if str(op) == "LITERAL":
            folded = chr(av).casefold()
            if folded in seen_folded:
                return True
            seen_folded.add(folded)
    return False


def _validate_regex_ast(parsed: Any, *, label: str, pattern: str) -> None:
    """Walk parsed Python regex AST to reject backreferences, nested/alternating repeats, and ReDoS chains."""

    def _check_for_backrefs_and_nested(sub: Any, *, inside_repeat: bool) -> None:
        for op, av in sub:
            op_name = str(op)
            if op_name in _GROUPREF_OP_NAMES:
                raise ValueError(f"{label} must not use regex backreferences.")
            if op_name in _REPEAT_OP_NAMES:
                _, max_count, body = av
                if inside_repeat:
                    raise ValueError(
                        f"{label} rejected due to nested quantifier (ReDoS risk): {pattern!r}"
                    )
                _check_for_backrefs_and_nested(body, inside_repeat=(max_count > 1))
            elif op_name == "BRANCH":
                if inside_repeat:
                    raise ValueError(
                        f"{label} rejected due to alternation inside quantified group (ReDoS risk): {pattern!r}"
                    )
                for arm in av[1]:
                    _check_for_backrefs_and_nested(arm, inside_repeat=inside_repeat)
            elif op_name == "SUBPATTERN":
                _check_for_backrefs_and_nested(av[3], inside_repeat=inside_repeat)
            elif op_name in ("ASSERT", "ASSERT_NOT"):
                _check_for_backrefs_and_nested(av[1], inside_repeat=inside_repeat)
            elif op_name == "ATOMIC_GROUP":
                _check_for_backrefs_and_nested(av, inside_repeat=inside_repeat)
            elif op_name in ("IN", "IN_IGNORE", "IN_LOC_IGNORE", "IN_UNI_IGNORE"):
                if inside_repeat and _in_has_casefold_duplicate_literal(av):
                    raise ValueError(
                        f"{label} rejected due to ambiguous case-colliding alternation inside quantified group "
                        f"(ReDoS risk): {pattern!r}"
                    )

    # Active entry tuple:
    # (char_profile, is_unbounded, overlap_product, after_unbounded, from_branch_or_opt, is_guarded)
    _ActiveEntry = Tuple[Tuple[int, int], bool, int, bool, bool, bool]

    def _reject_unguarded_unbounded_continuation(entries: List[_ActiveEntry]) -> None:
        for _, e_unb, _, _, _, e_guarded in entries:
            if e_unb and not e_guarded:
                raise ValueError(
                    f"{label} rejected due to unanchored/unguarded unbounded quantifier followed by "
                    f"consuming pattern (quadratic ReDoS risk): {pattern!r}"
                )

    def _subpattern_is_nullable(subpat: Any) -> bool:
        for s_op, s_av in subpat:
            s_name = str(s_op)
            if s_name == "SUBPATTERN":
                if not _subpattern_is_nullable(s_av[3]):
                    return False
            elif s_name == "ATOMIC_GROUP":
                if not _subpattern_is_nullable(s_av):
                    return False
            elif s_name == "BRANCH":
                if not any(_subpattern_is_nullable(a) for a in s_av[1]):
                    return False
            elif s_name in _REPEAT_OP_NAMES:
                s_min, s_max, s_body = s_av
                if s_max > 0 and s_min > 0 and not _subpattern_is_nullable(s_body):
                    return False
            elif s_name in ("AT", "ASSERT", "ASSERT_NOT"):
                continue
            else:
                return False
        return True

    def _first_char_profile_of_subpattern(subpat: Any, *, ascii_mode: bool) -> Tuple[int, int]:
        ascii_mask = 0
        na_mask = 0
        for s_op, s_av in subpat:
            s_name = str(s_op)
            if s_name == "SUBPATTERN":
                sub_ascii = _next_ascii_mode(ascii_mode, int(s_av[1] or 0), int(s_av[2] or 0))
                a, na = _first_char_profile_of_subpattern(s_av[3], ascii_mode=sub_ascii)
                ascii_mask |= a
                na_mask |= na
                if not _subpattern_is_nullable(s_av[3]):
                    break
            elif s_name == "ATOMIC_GROUP":
                a, na = _first_char_profile_of_subpattern(s_av, ascii_mode=ascii_mode)
                ascii_mask |= a
                na_mask |= na
                if not _subpattern_is_nullable(s_av):
                    break
            elif s_name == "BRANCH":
                any_null = False
                for s_arm in s_av[1]:
                    a, na = _first_char_profile_of_subpattern(s_arm, ascii_mode=ascii_mode)
                    ascii_mask |= a
                    na_mask |= na
                    if _subpattern_is_nullable(s_arm):
                        any_null = True
                if not any_null:
                    break
            elif s_name in _REPEAT_OP_NAMES:
                s_min, s_max, s_body = s_av
                if s_max == 0:
                    continue
                a, na = _first_char_profile_of_subpattern(s_body, ascii_mode=ascii_mode)
                ascii_mask |= a
                na_mask |= na
                if s_min > 0 and not _subpattern_is_nullable(s_body):
                    break
            elif s_name in ("AT", "ASSERT", "ASSERT_NOT"):
                continue
            else:
                a, na = _char_profile_of_subpattern([(s_op, s_av)], ascii_mode=ascii_mode)
                ascii_mask |= a
                na_mask |= na
                break
        return (ascii_mask, na_mask)

    def _mandatory_prefix_profiles(subpat: Any, *, ascii_mode: bool) -> List[Tuple[int, int]]:
        """Extract leading fixed-position mandatory single-char profiles before any variable/branch node."""
        out: List[Tuple[int, int]] = []
        for s_op, s_av in subpat:
            s_name = str(s_op)
            if s_name == "SUBPATTERN":
                sub_ascii = _next_ascii_mode(ascii_mode, int(s_av[1] or 0), int(s_av[2] or 0))
                inner = _mandatory_prefix_profiles(s_av[3], ascii_mode=sub_ascii)
                out.extend(inner)
                # Stop if inner stopped early (contained a branch/variable node)
                if len(inner) == 0:
                    break
                # Check if inner fully consumed subpat without stopping early by verifying fixed length
                if not all(str(iop) in ("LITERAL", "LITERAL_IGNORE", "LITERAL_UNI_IGNORE", "LITERAL_LOC_IGNORE", "NOT_LITERAL", "NOT_LITERAL_IGNORE", "NOT_LITERAL_UNI_IGNORE", "NOT_LITERAL_LOC_IGNORE", "IN", "IN_IGNORE", "IN_UNI_IGNORE", "IN_LOC_IGNORE", "ANY", "CATEGORY") for iop, _ in s_av[3]):
                    break
            elif s_name in ("AT", "ASSERT", "ASSERT_NOT"):
                continue
            elif s_name in _REPEAT_OP_NAMES:
                s_min, s_max, s_body = s_av
                if s_min > 0 and s_min == s_max:
                    bp = _mandatory_prefix_profiles(s_body, ascii_mode=ascii_mode)
                    if bp and len(s_body) == len(bp):
                        for _ in range(min(s_min, 16)):
                            out.extend(bp)
                        continue
                break
            elif s_name in ("BRANCH", "ATOMIC_GROUP"):
                break
            else:
                out.append(_char_profile_of_subpattern([(s_op, s_av)], ascii_mode=ascii_mode))
            if len(out) >= 16:
                break
        return out

    def _arms_overlap(
        fp_i: Tuple[int, int],
        fp_j: Tuple[int, int],
        null_i: bool,
        null_j: bool,
        pref_i: List[Tuple[int, int]],
        pref_j: List[Tuple[int, int]],
    ) -> bool:
        if null_i and null_j:
            return True
        if fp_i == (0, 0) or fp_j == (0, 0):
            return True
        if not _profiles_overlap(fp_i, fp_j):
            return False
        limit = min(len(pref_i), len(pref_j))
        for k in range(limit):
            if not _profiles_overlap(pref_i[k], pref_j[k]):
                return False
        return True

    def _subpattern_choice_weight(subpat: Any, *, ascii_mode: bool) -> int:
        cap = _MAX_BOUNDED_BRANCH_PRODUCT + 1
        weight = 1
        for s_op, s_av in subpat:
            s_name = str(s_op)
            if s_name == "SUBPATTERN":
                sub_ascii = _next_ascii_mode(ascii_mode, int(s_av[1] or 0), int(s_av[2] or 0))
                item_w = _subpattern_choice_weight(s_av[3], ascii_mode=sub_ascii)
            elif s_name == "ATOMIC_GROUP":
                item_w = _subpattern_choice_weight(s_av, ascii_mode=ascii_mode)
            elif s_name == "BRANCH":
                s_arms = s_av[1]
                if len(s_arms) <= 1:
                    item_w = _subpattern_choice_weight(s_arms[0], ascii_mode=ascii_mode) if s_arms else 1
                else:
                    s_ws = [_subpattern_choice_weight(a, ascii_mode=ascii_mode) for a in s_arms]
                    s_fps = [_first_char_profile_of_subpattern(a, ascii_mode=ascii_mode) for a in s_arms]
                    s_ns = [_subpattern_is_nullable(a) for a in s_arms]
                    s_prefs = [_mandatory_prefix_profiles(a, ascii_mode=ascii_mode) for a in s_arms]
                    best = 1
                    for idx_i in range(len(s_arms)):
                        total = 0
                        for idx_j in range(len(s_arms)):
                            if idx_i == idx_j or _arms_overlap(
                                s_fps[idx_i], s_fps[idx_j], s_ns[idx_i], s_ns[idx_j], s_prefs[idx_i], s_prefs[idx_j]
                            ):
                                total += s_ws[idx_j]
                        if total > best:
                            best = total
                    item_w = best
            elif s_name in _REPEAT_OP_NAMES:
                s_min, s_max, s_body = s_av
                if s_max == 0:
                    item_w = 1
                elif s_max == 1:
                    body_w = _subpattern_choice_weight(s_body, ascii_mode=ascii_mode)
                    item_w = body_w if s_min == 1 else (1 + body_w)
                elif s_max > _UNBOUNDED_REPEAT_THRESHOLD:
                    # Unbounded repeats are governed by strict overlap/guardedness invariants;
                    # do not inflate guarded disjoint unbounded runs (e.g. 'signal[ \t]+11') as bounded choices.
                    item_w = 1
                else:
                    item_w = max(1, int(s_max) - int(s_min) + 1)
            elif s_name in ("ASSERT", "ASSERT_NOT"):
                item_w = _subpattern_choice_weight(s_av[1], ascii_mode=ascii_mode)
            else:
                item_w = 1
            weight = min(cap, weight * max(1, item_w))
            if weight >= cap:
                return cap
        return weight

    def _check_sequence(
        sub: Any,
        active_entries: List[_ActiveEntry],
        unbounded_count: int,
        var_count: int,
        path_product: int = 1,
        *,
        ascii_mode: bool = False,
        multiline_mode: bool = False,
        ignorecase_mode: bool = False,
        dotall_mode: bool = False,
        at_start_anchor: bool = False,
        prev_mandatory_prof: Optional[Tuple[int, int]] = None,
        last_unb_atom_key: Optional[Tuple[Any, ...]] = None,
        in_lookaround: bool = False,
    ) -> Tuple[List[_ActiveEntry], int, int, int, bool, Optional[Tuple[int, int]], Optional[Tuple[Any, ...]]]:
        cur_active: List[_ActiveEntry] = list(active_entries)
        cur_unb = unbounded_count
        cur_var = var_count
        cur_paths = path_product
        cur_anchored = at_start_anchor
        cur_prev_prof = prev_mandatory_prof
        cur_unb_key = last_unb_atom_key
        for op, av in sub:
            op_name = str(op)
            if op_name == "SUBPATTERN":
                add_f = int(av[1] or 0)
                del_f = int(av[2] or 0)
                child_ascii = _next_ascii_mode(ascii_mode, add_f, del_f)
                child_ml = _next_multiline_mode(multiline_mode, add_f, del_f)
                child_ic = _next_ignorecase_mode(ignorecase_mode, add_f, del_f)
                child_dotall = _next_dotall_mode(dotall_mode, add_f, del_f)
                cur_active, cur_unb, cur_var, cur_paths, cur_anchored, cur_prev_prof, cur_unb_key = _check_sequence(
                    av[3],
                    cur_active,
                    cur_unb,
                    cur_var,
                    cur_paths,
                    ascii_mode=child_ascii,
                    multiline_mode=child_ml,
                    ignorecase_mode=child_ic,
                    dotall_mode=child_dotall,
                    at_start_anchor=cur_anchored,
                    prev_mandatory_prof=cur_prev_prof,
                    last_unb_atom_key=cur_unb_key,
                    in_lookaround=in_lookaround,
                )
            elif op_name == "ATOMIC_GROUP":
                cur_active, cur_unb, cur_var, cur_paths, cur_anchored, cur_prev_prof, cur_unb_key = _check_sequence(
                    av,
                    cur_active,
                    cur_unb,
                    cur_var,
                    cur_paths,
                    ascii_mode=ascii_mode,
                    multiline_mode=multiline_mode,
                    ignorecase_mode=ignorecase_mode,
                    dotall_mode=dotall_mode,
                    at_start_anchor=cur_anchored,
                    prev_mandatory_prof=cur_prev_prof,
                    last_unb_atom_key=cur_unb_key,
                    in_lookaround=in_lookaround,
                )
            elif op_name == "BRANCH":
                arms = av[1]
                branch_prof = (0, 0)
                if len(arms) >= 2:
                    cur_var += 1
                    if cur_var > _MAX_VAR_REPEATS_PER_BRANCH:
                        raise ValueError(
                            f"{label} rejected due to excessive variable quantifiers/branches "
                            f"(>{_MAX_VAR_REPEATS_PER_BRANCH}, ReDoS risk): {pattern!r}"
                        )
                    branch_prof = _union_profile_of_subpattern([(op, av)], ascii_mode=ascii_mode)
                    if branch_prof != (0, 0):
                        if not in_lookaround:
                            _reject_unguarded_unbounded_continuation(cur_active)
                        for prev_prof, prev_unb, _, prev_after_unb, _, _ in cur_active:
                            if (prev_unb or prev_after_unb) and _profiles_overlap(prev_prof, branch_prof):
                                raise ValueError(
                                    f"{label} rejected due to unbounded quantifier overlapping "
                                    f"alternation (ReDoS risk): {pattern!r}"
                                )
                arm_weights = [_subpattern_choice_weight(a, ascii_mode=ascii_mode) for a in arms]
                arm_profs = [_union_profile_of_subpattern(a, ascii_mode=ascii_mode) for a in arms]
                arm_first_profs = [_first_char_profile_of_subpattern(a, ascii_mode=ascii_mode) for a in arms]
                arm_nulls = [_subpattern_is_nullable(a) for a in arms]
                arm_prefs = [_mandatory_prefix_profiles(a, ascii_mode=ascii_mode) for a in arms]
                merged_active: List[_ActiveEntry] = []
                max_arm_unb = cur_unb
                base_var = cur_var
                arm_var_deltas: List[int] = []
                total_arm_paths = 0
                all_arms_anchored = True
                arm_prev_profs: List[Optional[Tuple[int, int]]] = []
                survive_counts: Dict[Tuple[Tuple[int, int], bool], int] = {}
                survive_weights: Dict[Tuple[Tuple[int, int], bool], int] = {}
                incoming_prods: Dict[Tuple[Tuple[int, int], bool], int] = {}
                for e_p, e_u, e_prod, _, _, _ in cur_active:
                    k = (e_p, e_u)
                    incoming_prods[k] = max(incoming_prods.get(k, 1), max(e_prod, 1))
                for arm_idx, arm in enumerate(arms):
                    arm_active, arm_unb, arm_var, arm_paths, arm_anchored, arm_prev, _ = _check_sequence(
                        arm,
                        cur_active,
                        cur_unb,
                        base_var,
                        cur_paths,
                        ascii_mode=ascii_mode,
                        multiline_mode=multiline_mode,
                        ignorecase_mode=ignorecase_mode,
                        dotall_mode=dotall_mode,
                        at_start_anchor=cur_anchored,
                        prev_mandatory_prof=cur_prev_prof,
                        last_unb_atom_key=None,
                        in_lookaround=in_lookaround,
                    )
                    if not arm_anchored:
                        all_arms_anchored = False
                    arm_prev_profs.append(arm_prev)
                    total_arm_paths += arm_paths
                    if total_arm_paths > _MAX_BRANCH_PATH_PRODUCT:
                        raise ValueError(
                            f"{label} rejected due to excessive alternation path fanout "
                            f"(>{_MAX_BRANCH_PATH_PRODUCT}, ReDoS risk): {pattern!r}"
                        )
                    if arm_unb > max_arm_unb:
                        max_arm_unb = arm_unb
                    arm_var_deltas.append(max(0, arm_var - base_var))
                    arm_keys: Set[Tuple[Tuple[int, int], bool]] = set()
                    for entry in arm_active:
                        ek = (entry[0], entry[1])
                        if ek in incoming_prods:
                            arm_keys.add(ek)
                        if entry not in merged_active:
                            merged_active.append(entry)
                    for ek in arm_keys:
                        survive_counts[ek] = survive_counts.get(ek, 0) + 1
                        survive_weights[ek] = survive_weights.get(ek, 0) + arm_weights[arm_idx]
                max_cluster_var_delta = 0
                for idx_i in range(len(arms)):
                    cluster_delta = 0
                    for idx_j in range(len(arms)):
                        if idx_i == idx_j or _arms_overlap(
                            arm_first_profs[idx_i],
                            arm_first_profs[idx_j],
                            arm_nulls[idx_i],
                            arm_nulls[idx_j],
                            arm_prefs[idx_i],
                            arm_prefs[idx_j],
                        ):
                            cluster_delta += arm_var_deltas[idx_j]
                    if cluster_delta > max_cluster_var_delta:
                        max_cluster_var_delta = cluster_delta
                next_branch_var = base_var + max_cluster_var_delta
                if next_branch_var > _MAX_VAR_REPEATS_PER_BRANCH:
                    raise ValueError(
                        f"{label} rejected due to excessive variable quantifiers across "
                        f"overlapping alternation arms (>{_MAX_VAR_REPEATS_PER_BRANCH}, ReDoS risk): {pattern!r}"
                    )
                nullable_count = sum(1 for is_n in arm_nulls if is_n)
                branch_overlap_weight = 1
                has_overlapping_siblings = False
                if len(arms) >= 2:
                    for idx_i in range(len(arms)):
                        cluster_w = 0
                        cluster_sz = 0
                        for idx_j in range(len(arms)):
                            if idx_i == idx_j or _arms_overlap(
                                arm_first_profs[idx_i],
                                arm_first_profs[idx_j],
                                arm_nulls[idx_i],
                                arm_nulls[idx_j],
                                arm_prefs[idx_i],
                                arm_prefs[idx_j],
                            ):
                                cluster_w += arm_weights[idx_j]
                                cluster_sz += 1
                        if cluster_sz >= 2:
                            has_overlapping_siblings = True
                            if cluster_w > branch_overlap_weight:
                                branch_overlap_weight = cluster_w
                branch_limit = (
                    _MAX_BOUNDED_OVERLAP_PRODUCT
                    if (has_overlapping_siblings or nullable_count >= 2)
                    else _MAX_BOUNDED_BRANCH_PRODUCT
                )
                if len(arms) >= 2 and survive_counts:
                    updated_active: List[_ActiveEntry] = []
                    for entry in merged_active:
                        e_prof, e_unb, e_prod, e_au, e_br, e_grd = entry
                        hits = survive_counts.get((e_prof, e_unb), 0)
                        s_weight = survive_weights.get((e_prof, e_unb), hits)
                        if hits >= 2:
                            eff_mult = max(hits, s_weight)
                            bumped = max(e_prod, incoming_prods[(e_prof, e_unb)] * eff_mult)
                            if e_unb or e_au:
                                raise ValueError(
                                    f"{label} rejected due to unbounded quantifier amplified by "
                                    f"overlapping alternation (ReDoS risk): {pattern!r}"
                                )
                            if bumped >= branch_limit:
                                raise ValueError(
                                    f"{label} rejected due to bounded quantifier amplified by "
                                    f"overlapping alternation (>={branch_limit}, "
                                    f"ReDoS risk): {pattern!r}"
                                )
                            entry = (e_prof, e_unb, bumped, e_au, True, e_grd)
                        if entry not in updated_active:
                            updated_active.append(entry)
                    merged_active = updated_active
                if len(arms) >= 2:
                    br_prod = max(branch_overlap_weight, nullable_count)
                    if (has_overlapping_siblings or nullable_count >= 2) and br_prod >= _MAX_BOUNDED_OVERLAP_PRODUCT:
                        raise ValueError(
                            f"{label} rejected due to excessive overlapping alternation weight "
                            f"(>={_MAX_BOUNDED_OVERLAP_PRODUCT}, ReDoS risk): {pattern!r}"
                        )
                    for prev_prof, prev_unb, prev_prod, prev_au, _, _ in cur_active:
                        ov_prof = branch_prof != (0, 0) and _profiles_overlap(prev_prof, branch_prof)
                        if not ov_prof and nullable_count < 2:
                            continue
                        if prev_unb or prev_au:
                            raise ValueError(
                                f"{label} rejected due to unbounded quantifier overlapping "
                                f"alternation chain (ReDoS risk): {pattern!r}"
                            )
                        overlap_arms_w = sum(
                            arm_weights[idx_i]
                            for idx_i in range(len(arms))
                            if arm_first_profs[idx_i] == (0, 0)
                            or arm_nulls[idx_i]
                            or (ov_prof and _profiles_overlap(prev_prof, arm_profs[idx_i]))
                        )
                        mult = max(
                            overlap_arms_w,
                            branch_overlap_weight if ov_prof else nullable_count,
                            2 if ov_prof else 1,
                        )
                        br_prod = max(br_prod, prev_prod * mult)
                        if br_prod >= branch_limit:
                            raise ValueError(
                                f"{label} rejected due to overlapping alternation chain product "
                                f"(>={branch_limit}, ReDoS risk): {pattern!r}"
                            )
                    if branch_prof != (0, 0):
                        br_entry: _ActiveEntry = (branch_prof, False, br_prod, False, True, False)
                        if br_entry not in merged_active:
                            merged_active.append(br_entry)
                cur_active = merged_active
                cur_unb = max_arm_unb
                cur_var = next_branch_var
                cur_paths = max(cur_paths, total_arm_paths)
                cur_anchored = all_arms_anchored
                if arm_prev_profs and all(p is not None for p in arm_prev_profs):
                    u_ascii = 0
                    u_na = 0
                    for p in arm_prev_profs:
                        assert p is not None
                        u_ascii |= p[0]
                        u_na |= p[1]
                    cur_prev_prof = (u_ascii, u_na)
                else:
                    cur_prev_prof = None
                cur_unb_key = None
            elif op_name in ("ASSERT", "ASSERT_NOT"):
                if not in_lookaround:
                    unguarded_unb = [e for e in cur_active if e[1] and not e[5]]
                    if unguarded_unb:
                        is_self_complement_neg_la = (
                            op_name == "ASSERT_NOT"
                            and int(av[0]) == 1
                            and len(unguarded_unb) == 1
                            and cur_unb_key is not None
                        )
                        if is_self_complement_neg_la:
                            la_atom_key = _exact_single_char_ast_key(
                                av[1],
                                ascii_mode=ascii_mode,
                                ignorecase_mode=ignorecase_mode,
                                dotall_mode=dotall_mode,
                            )
                            is_self_complement_neg_la = la_atom_key is not None and la_atom_key == cur_unb_key
                        if not is_self_complement_neg_la:
                            _reject_unguarded_unbounded_continuation(cur_active)
                assert_active, assert_unb, assert_var, assert_paths, _, _, _ = _check_sequence(
                    av[1],
                    list(cur_active),
                    cur_unb,
                    cur_var,
                    cur_paths,
                    ascii_mode=ascii_mode,
                    multiline_mode=multiline_mode,
                    ignorecase_mode=ignorecase_mode,
                    dotall_mode=dotall_mode,
                    at_start_anchor=cur_anchored,
                    prev_mandatory_prof=cur_prev_prof,
                    last_unb_atom_key=None,
                    in_lookaround=True,
                )
                if (not cur_anchored) and assert_unb > cur_unb:
                    raise ValueError(
                        f"{label} rejected due to unbounded quantifier inside unanchored lookaround "
                        f"(ReDoS risk): {pattern!r}"
                    )
                if not cur_anchored:
                    for entry in assert_active:
                        if entry not in cur_active:
                            cur_active.append(entry)
                cur_unb = assert_unb
                cur_var = assert_var
                cur_paths = assert_paths
                cur_unb_key = None
            elif op_name == "AT":
                at_name = str(av)
                if not in_lookaround:
                    _reject_unguarded_unbounded_continuation(cur_active)
                if at_name == "AT_BEGINNING_STRING" or (at_name == "AT_BEGINNING" and not multiline_mode):
                    cur_anchored = True
                cur_unb_key = None
                continue
            elif op_name in _REPEAT_OP_NAMES:
                min_count, max_count, body = av
                if max_count == 0:
                    continue
                if max_count == 1:
                    if min_count == 1:
                        cur_active, cur_unb, cur_var, cur_paths, cur_anchored, cur_prev_prof, cur_unb_key = _check_sequence(
                            body,
                            cur_active,
                            cur_unb,
                            cur_var,
                            cur_paths,
                            ascii_mode=ascii_mode,
                            multiline_mode=multiline_mode,
                            ignorecase_mode=ignorecase_mode,
                            dotall_mode=dotall_mode,
                            at_start_anchor=cur_anchored,
                            prev_mandatory_prof=cur_prev_prof,
                            last_unb_atom_key=cur_unb_key,
                        )
                    else:
                        next_var = cur_var + 1
                        if next_var > _MAX_VAR_REPEATS_PER_BRANCH:
                            raise ValueError(
                                f"{label} rejected due to excessive variable quantifiers "
                                f"(>{_MAX_VAR_REPEATS_PER_BRANCH}, ReDoS risk): {pattern!r}"
                            )
                        opt_prof = _union_profile_of_subpattern(body, ascii_mode=ascii_mode)
                        if opt_prof != (0, 0):
                            for e_prof, e_unb, _, e_au, _, _ in cur_active:
                                if (e_unb or e_au) and _profiles_overlap(e_prof, opt_prof):
                                    raise ValueError(
                                        f"{label} rejected due to unbounded quantifier overlapping "
                                        f"optional atom/group (ReDoS risk): {pattern!r}"
                                    )
                        arm_active, arm_unb, arm_var, arm_paths, _, arm_prev, _ = _check_sequence(
                            body,
                            cur_active,
                            cur_unb,
                            next_var,
                            cur_paths,
                            ascii_mode=ascii_mode,
                            multiline_mode=multiline_mode,
                            ignorecase_mode=ignorecase_mode,
                            dotall_mode=dotall_mode,
                            at_start_anchor=False,
                            prev_mandatory_prof=cur_prev_prof,
                            last_unb_atom_key=None,
                        )
                        next_paths = cur_paths + arm_paths
                        if next_paths > _MAX_BRANCH_PATH_PRODUCT:
                            raise ValueError(
                                f"{label} rejected due to excessive optional/alternation path fanout "
                                f"(>{_MAX_BRANCH_PATH_PRODUCT}, ReDoS risk): {pattern!r}"
                            )
                        merged_opt: List[_ActiveEntry] = []
                        opt_weight = 1 + _subpattern_choice_weight(body, ascii_mode=ascii_mode)
                        opt_limit = (
                            _MAX_BOUNDED_BRANCH_PRODUCT if opt_weight <= 2 else _MAX_BOUNDED_OVERLAP_PRODUCT
                        )
                        if opt_weight >= opt_limit:
                            raise ValueError(
                                f"{label} rejected due to excessive optional group choice weight "
                                f"(>={opt_limit}, ReDoS risk): {pattern!r}"
                            )
                        opt_prod = opt_weight
                        for e_prof, e_unb, e_prod, e_au, e_br, e_grd in cur_active:
                            if opt_prof != (0, 0) and _profiles_overlap(e_prof, opt_prof):
                                if e_unb or e_au:
                                    raise ValueError(
                                        f"{label} rejected due to unbounded quantifier amplified by "
                                        f"overlapping optional chain (ReDoS risk): {pattern!r}"
                                    )
                                bumped = e_prod * opt_weight
                                if bumped >= opt_limit:
                                    raise ValueError(
                                        f"{label} rejected due to bounded quantifier amplified by "
                                        f"overlapping optional chain (>={opt_limit}, "
                                        f"ReDoS risk): {pattern!r}"
                                    )
                                opt_prod = max(opt_prod, bumped)
                                bumped_e: _ActiveEntry = (e_prof, e_unb, bumped, e_au, True, e_grd)
                                if bumped_e not in merged_opt:
                                    merged_opt.append(bumped_e)
                            else:
                                unchanged_e: _ActiveEntry = (e_prof, e_unb, e_prod, e_au, e_br, e_grd)
                                if unchanged_e not in merged_opt:
                                    merged_opt.append(unchanged_e)
                        for entry in arm_active:
                            if entry not in merged_opt:
                                merged_opt.append(entry)
                        if opt_prof != (0, 0):
                            opt_entry: _ActiveEntry = (opt_prof, False, opt_prod, False, True, False)
                            if opt_entry not in merged_opt:
                                merged_opt.append(opt_entry)
                        cur_active = merged_opt
                        cur_unb = max(cur_unb, arm_unb)
                        cur_var = max(next_var, arm_var)
                        cur_paths = next_paths
                        cur_anchored = False
                        if cur_prev_prof is not None and arm_prev is not None:
                            cur_prev_prof = (cur_prev_prof[0] | arm_prev[0], cur_prev_prof[1] | arm_prev[1])
                        else:
                            cur_prev_prof = None
                        cur_unb_key = None
                    continue
                body_prof = _char_profile_of_subpattern(body, ascii_mode=ascii_mode)
                if not in_lookaround:
                    _reject_unguarded_unbounded_continuation(cur_active)
                if max_count > _UNBOUNDED_REPEAT_THRESHOLD:
                    cur_unb += 1
                    if cur_unb > _MAX_UNBOUNDED_REPEATS_PER_BRANCH:
                        raise ValueError(
                            f"{label} rejected due to excessive unbounded quantifiers "
                            f"(>{_MAX_UNBOUNDED_REPEATS_PER_BRANCH}, ReDoS risk): {pattern!r}"
                        )
                    if min_count < max_count:
                        cur_var += 1
                        if cur_var > _MAX_VAR_REPEATS_PER_BRANCH:
                            raise ValueError(
                                f"{label} rejected due to excessive variable quantifiers "
                                f"(>{_MAX_VAR_REPEATS_PER_BRANCH}, ReDoS risk): {pattern!r}"
                            )
                    is_guarded = bool(
                        cur_anchored
                        or (cur_prev_prof is not None and not _profiles_overlap(cur_prev_prof, body_prof))
                    )
                    for prev_prof, prev_unb, prev_prod, prev_after_unb, prev_br, _ in cur_active:
                        if not _profiles_overlap(prev_prof, body_prof):
                            continue
                        if prev_unb or prev_after_unb:
                            raise ValueError(
                                f"{label} rejected due to overlapping unbounded quantifiers "
                                f"(ReDoS risk): {pattern!r}"
                            )
                        if prev_br or (
                            prev_prod >= 2
                            and ((not is_guarded) or prev_prod > _MAX_GUARDED_BOUNDED_AFTER_UNBOUNDED_SPAN)
                        ):
                            raise ValueError(
                                f"{label} rejected due to overlapping variable quantifier or alternation "
                                f"preceding unbounded quantifier (ReDoS risk): {pattern!r}"
                            )
                    if min_count > 0:
                        cur_active = [e for e in cur_active if _profiles_overlap(e[0], body_prof)]
                    new_entry: _ActiveEntry = (body_prof, True, 1, False, False, is_guarded)
                    if new_entry not in cur_active:
                        cur_active.append(new_entry)
                    cur_anchored = False
                    cur_prev_prof = body_prof if min_count > 0 else None
                    cur_unb_key = (
                        _exact_single_char_ast_key(
                            body,
                            ascii_mode=ascii_mode,
                            ignorecase_mode=ignorecase_mode,
                            dotall_mode=dotall_mode,
                        )
                        if min_count > 0
                        else None
                    )
                else:
                    span = max_count - min_count + 1
                    if span <= 1:
                        cur_active = [e for e in cur_active if _profiles_overlap(e[0], body_prof)]
                        cur_anchored = False
                        cur_prev_prof = body_prof
                        cur_unb_key = None
                    else:
                        cur_var += 1
                        if cur_var > _MAX_VAR_REPEATS_PER_BRANCH:
                            raise ValueError(
                                f"{label} rejected due to excessive variable quantifiers "
                                f"(>{_MAX_VAR_REPEATS_PER_BRANCH}, ReDoS risk): {pattern!r}"
                            )
                        new_prod = span
                        saw_unbounded = False
                        for prev_prof, prev_unb, prev_prod, prev_after_unb, prev_br, prev_grd in cur_active:
                            if not _profiles_overlap(prev_prof, body_prof):
                                continue
                            if prev_unb:
                                if (not prev_grd) or span > _MAX_GUARDED_BOUNDED_AFTER_UNBOUNDED_SPAN:
                                    raise ValueError(
                                        f"{label} rejected due to bounded quantifier overlapping "
                                        f"preceding unbounded quantifier (ReDoS risk): {pattern!r}"
                                    )
                                saw_unbounded = True
                            if prev_after_unb:
                                raise ValueError(
                                    f"{label} rejected due to chained bounded quantifiers following "
                                    f"overlapping unbounded quantifier (ReDoS risk): {pattern!r}"
                                )
                            new_prod = max(new_prod, prev_prod * span)
                            limit = _MAX_BOUNDED_BRANCH_PRODUCT if prev_br else _MAX_BOUNDED_OVERLAP_PRODUCT
                            if new_prod >= limit:
                                raise ValueError(
                                    f"{label} rejected due to overlapping bounded quantifier product "
                                    f"(>={limit}, ReDoS risk): {pattern!r}"
                                )
                        if min_count > 0:
                            cur_active = [e for e in cur_active if _profiles_overlap(e[0], body_prof)]
                        new_entry = (body_prof, False, new_prod, saw_unbounded, False, False)
                        if new_entry not in cur_active:
                            cur_active.append(new_entry)
                        cur_anchored = False
                        cur_prev_prof = body_prof if min_count > 0 else None
                        cur_unb_key = None
            else:
                if not in_lookaround:
                    _reject_unguarded_unbounded_continuation(cur_active)
                atom_prof = _char_profile_of_subpattern([(op, av)], ascii_mode=ascii_mode)
                cur_active = [e for e in cur_active if _profiles_overlap(e[0], atom_prof)]
                cur_anchored = False
                cur_prev_prof = atom_prof
                cur_unb_key = None
        return cur_active, cur_unb, cur_var, cur_paths, cur_anchored, cur_prev_prof, cur_unb_key

    root_flags = int(getattr(getattr(parsed, "state", None), "flags", 0) or 0)
    root_ascii = bool(root_flags & int(re.ASCII))
    root_ml = bool(root_flags & int(re.MULTILINE))
    root_ic = bool(root_flags & int(re.IGNORECASE))
    root_dotall = bool(root_flags & int(re.DOTALL))
    _check_for_backrefs_and_nested(parsed, inside_repeat=False)
    _check_sequence(
        parsed,
        [],
        0,
        0,
        1,
        ascii_mode=root_ascii,
        multiline_mode=root_ml,
        ignorecase_mode=root_ic,
        dotall_mode=root_dotall,
        at_start_anchor=False,
        prev_mandatory_prof=None,
        last_unb_atom_key=None,
    )


def _has_nested_quantifier(pattern: str) -> bool:
    """Return True if a regex pattern contains ReDoS-prone nested, alternating, or overlapping quantifiers."""
    try:
        for base_flags in (0, int(re.IGNORECASE)):
            parsed = _re_parser.parse(pattern, base_flags)
            _validate_regex_ast(parsed, label="regex", pattern=pattern)
    except ValueError:
        return True
    except re.error:
        return False
    return False


def validate_safe_regex_pattern(pattern: Any, *, label: str) -> str:
    """Validate and compile a bounded, AST-verified ReDoS-hardened regex pattern."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"{label} must be a non-empty regex string.")
    if "\x00" in pattern:
        raise ValueError(f"{label} contains forbidden NUL byte.")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise ValueError(f"{label} exceeds maximum regex length of {MAX_REGEX_LENGTH} characters.")
    for base_flags in (0, int(re.IGNORECASE)):
        try:
            parsed = _re_parser.parse(pattern, base_flags)
        except re.error as exc:
            raise ValueError(f"{label} has invalid regular expression syntax: {exc}") from exc
        _validate_regex_ast(parsed, label=label, pattern=pattern)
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
