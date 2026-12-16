# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Zero-dependency, ReDoS-hardened offline IOC analysis and Step 6 verdict engine."""

from __future__ import annotations

import csv
import hmac
import io
import json
import os
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from vulnparse_pin.triage.playbook_loader import (
    resolve_collector_filename,
    validate_playbook,
    validate_safe_regex_pattern,
)
from vulnparse_pin.utils.http_hardening import exceeds_json_depth
from vulnparse_pin.utils.prompt_sanitization import sanitize_untrusted_text


VERDICT_CLEAN = "CLEAN_NO_IOC_DETECTED"
VERDICT_SUSPICIOUS = "SUSPICIOUS_ESCALATE_IR"
VERDICT_INCONCLUSIVE = "INCONCLUSIVE_MISSING_ARTIFACTS"

MAX_LINE_SLICE_CHARS = 16 * 1024
MAX_HITS_PER_RULE = 50
MAX_LINES_PER_ARTIFACT = 100_000
MAX_EXCERPT_CHARS = 300
MAX_FIELD_REGEX_CHARS = 4096

# Linear O(N) key=value extractor with mutually exclusive quoted/unquoted branches (zero ReDoS)
_KV_PAIR_RE = re.compile(
    r'(?:^|[ \t,;])([A-Za-z0-9_.-]{1,64})=(?:"([^"\r\n]{0,512})"|([^\s"\r\n,;]{1,512}))'
)
_SHA256_LINE_RE = re.compile(r"\A([0-9a-fA-F]{64})[ \t]+(.{1,512})\Z")


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not permitted: {token!r}")


def _sanitize_excerpt(text: Any, audit: Dict[str, int]) -> str:
    clean, delta = sanitize_untrusted_text(
        str(text or ""),
        max_chars=MAX_EXCERPT_CHARS,
        escape_markdown_fences=True,
    )
    for k, v in delta.items():
        audit[k] = audit.get(k, 0) + int(v)
    return clean.replace("\n", " ").strip()


def _normalize_proc_name(raw: Any) -> str:
    s = str(raw or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = s.replace("\\", "/")
    base = s.rsplit("/", 1)[-1]
    return base.strip().lower()


def _parse_structured_records_with_status(
    filename: str,
    text: str,
    *,
    expected_format: str = "",
) -> Tuple[List[Tuple[int, Dict[str, Any]]], bool]:
    """
    Parse JSON, JSONL, CSV, W3C IIS log, or key=value syslog lines into
    ``([(line_number, record_dict), ...], corrupt_or_truncated_json)``
    without third-party dependencies.

    When strict JSON parsing fails on a JSON artifact, lines are normalized
    (stripping trailing commas and bare array brackets) so valid records
    emitted prior to truncation are still scanned while flagging
    ``corrupt_or_truncated_json=True`` for fail-closed verdict handling.
    """
    low_name = filename.lower()
    fmt_l = (expected_format or "").strip().lower()
    is_declared_json = low_name.endswith(".json") or fmt_l in ("json", "evtx_json")
    is_declared_jsonl = low_name.endswith((".jsonl", ".ndjson")) or fmt_l in ("jsonl", "ndjson")
    stripped = text.strip()
    if not stripped:
        return [], is_declared_json

    if is_declared_json or is_declared_jsonl or stripped.startswith("[") or stripped.startswith("{"):
        whole_file_depth_exceeded = exceeds_json_depth(stripped, max_depth=64)
        try:
            if whole_file_depth_exceeded:
                raise ValueError("JSON nesting depth exceeds limit (64).")
            loaded = json.loads(stripped, parse_constant=_reject_non_finite_json)
            if isinstance(loaded, list):
                valid_dicts = [
                    (idx, item)
                    for idx, item in enumerate(loaded[:MAX_LINES_PER_ARTIFACT], start=1)
                    if isinstance(item, dict)
                ]
                has_corrupt = any(not isinstance(item, dict) for item in loaded)
                return valid_dicts, has_corrupt
            if isinstance(loaded, dict):
                for list_key in ("records", "events", "processes", "items", "files", "artifacts"):
                    sub = loaded.get(list_key)
                    if isinstance(sub, list):
                        valid_dicts = [
                            (idx, item)
                            for idx, item in enumerate(sub[:MAX_LINES_PER_ARTIFACT], start=1)
                            if isinstance(item, dict)
                        ]
                        has_corrupt = any(not isinstance(item, dict) for item in sub)
                        return valid_dicts, has_corrupt
                return [(1, loaded)], False
            return [], (is_declared_json or is_declared_jsonl)
        except (ValueError, RecursionError):
            jsonl_rows: List[Tuple[int, Dict[str, Any]]] = []
            failed_lines = 0
            stripped_array_syntax = stripped.startswith("[")
            for lineno, raw_line in enumerate(text.splitlines()[:MAX_LINES_PER_ARTIFACT], start=1):
                ln = raw_line.strip()
                if not ln or ln in ("[", "]"):
                    continue
                ln_clean = ln.rstrip(",").strip()
                if ln_clean != ln:
                    stripped_array_syntax = True
                if ln_clean.startswith("["):
                    stripped_array_syntax = True
                    ln_clean = ln_clean[1:].strip()
                if ln_clean.endswith("]"):
                    stripped_array_syntax = True
                    ln_clean = ln_clean[:-1].rstrip(",").strip()
                if not ln_clean or ln_clean in ("[", "]"):
                    continue
                if exceeds_json_depth(ln_clean, max_depth=64):
                    failed_lines += 1
                    continue
                try:
                    obj = json.loads(ln_clean, parse_constant=_reject_non_finite_json)
                    if isinstance(obj, dict):
                        jsonl_rows.append((lineno, obj))
                    else:
                        failed_lines += 1
                except (ValueError, RecursionError):
                    failed_lines += 1
                    continue

            # Recover complete elements from compact single-line truncated JSON arrays
            if not jsonl_rows and stripped.startswith("[") and not whole_file_depth_exceeded:
                decoder = json.JSONDecoder(parse_constant=_reject_non_finite_json)
                pos = 1
                n_len = len(stripped)
                while pos < n_len and len(jsonl_rows) < MAX_LINES_PER_ARTIFACT:
                    while pos < n_len and stripped[pos] in " \t\r\n,":
                        pos += 1
                    if pos >= n_len or stripped[pos] == "]":
                        break
                    try:
                        obj, end_pos = decoder.raw_decode(stripped, pos)
                    except (ValueError, RecursionError):
                        break
                    if end_pos <= pos:
                        break
                    if isinstance(obj, dict):
                        jsonl_rows.append((len(jsonl_rows) + 1, obj))
                    pos = end_pos

            if is_declared_json:
                return jsonl_rows, True
            if is_declared_jsonl:
                corrupt = whole_file_depth_exceeded or stripped_array_syntax or failed_lines > 0 or not jsonl_rows
                return jsonl_rows, corrupt
            if jsonl_rows:
                corrupt = whole_file_depth_exceeded or stripped_array_syntax or failed_lines > 0
                return jsonl_rows, corrupt
            if whole_file_depth_exceeded:
                return [], True

    if low_name.endswith(".csv"):
        rows: List[Tuple[int, Dict[str, Any]]] = []
        reader = csv.DictReader(io.StringIO(text))
        for idx, row in enumerate(reader, start=2):
            if idx > MAX_LINES_PER_ARTIFACT:
                break
            if isinstance(row, dict):
                rows.append((idx, dict(row)))
        return rows, False

    w3c_fields: Optional[List[str]] = None
    lines = text.splitlines()[:MAX_LINES_PER_ARTIFACT]
    records: List[Tuple[int, Dict[str, Any]]] = []
    for lineno, raw_line in enumerate(lines, start=1):
        sliced = raw_line[:MAX_LINE_SLICE_CHARS]
        if sliced.startswith("#Fields:"):
            w3c_fields = sliced[len("#Fields:") :].strip().split()
            continue
        if not sliced.strip() or sliced.startswith("#"):
            continue
        if w3c_fields:
            parts = sliced.split()
            if len(parts) >= len(w3c_fields):
                rec = {w3c_fields[i]: parts[i] for i in range(len(w3c_fields))}
                rec["raw_line"] = sliced
                records.append((lineno, rec))
                continue
        kv: Dict[str, Any] = {"raw_line": sliced}
        for match in _KV_PAIR_RE.finditer(sliced):
            key = match.group(1)
            val = match.group(2) if match.group(2) is not None else match.group(3)
            if key and val is not None:
                kv[key] = val
        records.append((lineno, kv))
    return records, False


def _parse_structured_records(filename: str, text: str) -> List[Tuple[int, Dict[str, Any]]]:
    """
    Parse JSON, JSONL, CSV, W3C IIS log, or key=value syslog lines into
    ``[(line_number, record_dict), ...]`` without third-party dependencies.
    """
    records, _ = _parse_structured_records_with_status(filename, text)
    return records


def _lookup_field_ci(record: Dict[str, Any], field_name: str) -> Tuple[bool, Any]:
    if field_name in record and record[field_name] is not None:
        return True, record[field_name]
    target_low = field_name.lower()
    for k, v in record.items():
        if str(k).lower() == target_low and v is not None:
            return True, v
    return False, None


def _build_hit(
    *,
    rule: Dict[str, Any],
    playbook_id: str,
    artifact_id: str,
    asset_id: Optional[str],
    rel_path: str,
    line_number: Optional[int],
    matched_value: str,
    evidence_excerpt: str,
) -> Dict[str, Any]:
    return {
        "rule_id": str(rule["rule_id"]),
        "title": str(rule["title"]),
        "severity": str(rule["severity"]).lower(),
        "mitre_attack_id": rule.get("mitre_attack_id"),
        "playbook_id": playbook_id,
        "artifact_id": artifact_id,
        "asset_id": asset_id,
        "rel_path": rel_path,
        "rule_kind": str(rule["rule_kind"]),
        "line_number": int(line_number) if (line_number is not None and line_number >= 1) else None,
        "matched_value": matched_value[:1024],
        "evidence_excerpt": evidence_excerpt[:1024],
        "rationale": str(rule["rationale"])[:1024],
    }


def _eval_line_regex_rule(
    *,
    rule: Dict[str, Any],
    playbook_id: str,
    artifact_id: str,
    asset_id: Optional[str],
    rel_path: str,
    text: str,
    audit: Dict[str, int],
) -> List[Dict[str, Any]]:
    match_cfg = rule["match"]
    patterns: List[str] = []
    if "pattern" in match_cfg:
        patterns.append(validate_safe_regex_pattern(match_cfg["pattern"], label=f"rule {rule['rule_id']}"))
    if "patterns" in match_cfg:
        for p in match_cfg["patterns"]:
            patterns.append(validate_safe_regex_pattern(p, label=f"rule {rule['rule_id']}"))

    flags = re.IGNORECASE if bool(match_cfg.get("case_insensitive", True)) else 0
    compiled = [re.compile(p, flags) for p in patterns]
    negate = bool(match_cfg.get("negate", False))

    hits: List[Dict[str, Any]] = []
    for lineno, raw_line in enumerate(text.splitlines()[:MAX_LINES_PER_ARTIFACT], start=1):
        if len(hits) >= MAX_HITS_PER_RULE:
            break
        bounded = raw_line[:MAX_LINE_SLICE_CHARS]
        matched_str: Optional[str] = None
        for rx in compiled:
            m = rx.search(bounded)
            if m is not None:
                matched_str = m.group(0)
                break
        is_hit = (matched_str is None) if negate else (matched_str is not None)
        if is_hit:
            hits.append(
                _build_hit(
                    rule=rule,
                    playbook_id=playbook_id,
                    artifact_id=artifact_id,
                    asset_id=asset_id,
                    rel_path=rel_path,
                    line_number=lineno,
                    matched_value=_sanitize_excerpt(matched_str or "<negated_match>", audit),
                    evidence_excerpt=_sanitize_excerpt(bounded, audit),
                )
            )
    return hits


def _eval_field_match_rule(
    *,
    rule: Dict[str, Any],
    playbook_id: str,
    artifact_id: str,
    asset_id: Optional[str],
    filename: str,
    rel_path: str,
    text: str,
    audit: Dict[str, int],
    parsed_records: Optional[List[Tuple[int, Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    match_cfg = rule["match"]
    field = str(match_cfg["field"])
    ci = bool(match_cfg.get("case_insensitive", True))
    negate = bool(match_cfg.get("negate", False))

    compiled_rx: List[re.Pattern[str]] = []
    flags = re.IGNORECASE if ci else 0
    if "pattern" in match_cfg:
        validate_safe_regex_pattern(match_cfg["pattern"], label=f"rule {rule['rule_id']}")
        compiled_rx.append(re.compile(match_cfg["pattern"], flags))
    if "patterns" in match_cfg:
        for p in match_cfg["patterns"]:
            validate_safe_regex_pattern(p, label=f"rule {rule['rule_id']}")
            compiled_rx.append(re.compile(p, flags))

    records = (
        parsed_records
        if parsed_records is not None
        else _parse_structured_records(filename, text)
    )
    hits: List[Dict[str, Any]] = []

    for lineno, rec in records:
        if len(hits) >= MAX_HITS_PER_RULE:
            break
        found, raw_val = _lookup_field_ci(rec, field)
        if not found:
            continue

        val_str = str(raw_val)[:MAX_FIELD_REGEX_CHARS]
        val_cmp = val_str.lower() if ci else val_str

        cond_results: List[bool] = []
        if "equals" in match_cfg:
            eq_target = match_cfg["equals"]
            if isinstance(eq_target, bool):
                if isinstance(raw_val, bool):
                    cond_results.append(raw_val is eq_target)
                else:
                    cond_results.append(val_str.strip().lower() == ("true" if eq_target else "false"))
            else:
                tgt_s = str(eq_target)
                cond_results.append(val_cmp == (tgt_s.lower() if ci else tgt_s))

        if "in_set" in match_cfg:
            allowed = match_cfg["in_set"]
            norm_set = {
                (str(x).lower() if ci else str(x)) for x in allowed
            }
            cond_results.append(val_cmp in norm_set)

        if "contains" in match_cfg:
            raw_c = match_cfg["contains"]
            subs = [raw_c] if isinstance(raw_c, str) else list(raw_c)
            cond_results.append(
                any((str(sub).lower() if ci else str(sub)) in val_cmp for sub in subs)
            )

        if compiled_rx:
            cond_results.append(any(rx.search(val_str) is not None for rx in compiled_rx))

        if not cond_results:
            continue
        matched = all(cond_results)
        if negate:
            matched = not matched
        if not matched:
            continue

        excerpt_src = rec.get("raw_line") or json.dumps(rec, ensure_ascii=True, sort_keys=True)
        hits.append(
            _build_hit(
                rule=rule,
                playbook_id=playbook_id,
                artifact_id=artifact_id,
                asset_id=asset_id,
                rel_path=rel_path,
                line_number=lineno,
                matched_value=_sanitize_excerpt(f"{field}={val_str}", audit),
                evidence_excerpt=_sanitize_excerpt(excerpt_src, audit),
            )
        )
    return hits


def _eval_file_hash_rule(
    *,
    rule: Dict[str, Any],
    playbook_id: str,
    artifact_id: str,
    asset_id: Optional[str],
    filename: str,
    rel_path: str,
    artifact_sha256: str,
    text: str,
    audit: Dict[str, int],
    parsed_records: Optional[List[Tuple[int, Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    target_hashes = [str(h).strip().lower() for h in (rule["match"].get("hashes") or []) if h]
    hits: List[Dict[str, Any]] = []

    def _matches_target(candidate_hex: str) -> Optional[str]:
        norm = candidate_hex.strip().lower()
        if len(norm) != 64:
            return None
        for th in target_hashes:
            if hmac.compare_digest(norm, th):
                return th
        return None

    # 1. Check collected artifact's own SHA-256
    art_hit = _matches_target(artifact_sha256)
    if art_hit:
        hits.append(
            _build_hit(
                rule=rule,
                playbook_id=playbook_id,
                artifact_id=artifact_id,
                asset_id=asset_id,
                rel_path=rel_path,
                line_number=None,
                matched_value=art_hit,
                evidence_excerpt=_sanitize_excerpt(f"artifact={filename} sha256={art_hit}", audit),
            )
        )

    # 2. Check structured hash inventory records (e.g. windows_webroot_hashes.json)
    records = (
        parsed_records
        if parsed_records is not None
        else _parse_structured_records(filename, text)
    )
    for lineno, rec in records:
        if len(hits) >= MAX_HITS_PER_RULE:
            break
        ok_h, rec_hash = _lookup_field_ci(rec, "sha256")
        if not ok_h:
            ok_h, rec_hash = _lookup_field_ci(rec, "hash")
        if not ok_h or rec_hash is None:
            continue
        matched_h = _matches_target(str(rec_hash))
        if not matched_h:
            continue
        _, rec_path = _lookup_field_ci(rec, "path")
        hits.append(
            _build_hit(
                rule=rule,
                playbook_id=playbook_id,
                artifact_id=artifact_id,
                asset_id=asset_id,
                rel_path=rel_path,
                line_number=lineno,
                matched_value=matched_h,
                evidence_excerpt=_sanitize_excerpt(
                    f"path={rec_path or filename} sha256={matched_h}", audit
                ),
            )
        )

    # 3. Fallback plain `<sha256>  <path>` lines
    if not records:
        for lineno, raw_line in enumerate(text.splitlines()[:MAX_LINES_PER_ARTIFACT], start=1):
            if len(hits) >= MAX_HITS_PER_RULE:
                break
            m = _SHA256_LINE_RE.match(raw_line[:MAX_LINE_SLICE_CHARS].strip())
            if not m:
                continue
            matched_h = _matches_target(m.group(1))
            if not matched_h:
                continue
            hits.append(
                _build_hit(
                    rule=rule,
                    playbook_id=playbook_id,
                    artifact_id=artifact_id,
                    asset_id=asset_id,
                    rel_path=rel_path,
                    line_number=lineno,
                    matched_value=matched_h,
                    evidence_excerpt=_sanitize_excerpt(
                        f"path={m.group(2).strip()} sha256={matched_h}", audit
                    ),
                )
            )
    return hits


def _eval_process_lineage_rule(
    *,
    rule: Dict[str, Any],
    playbook_id: str,
    artifact_id: str,
    asset_id: Optional[str],
    filename: str,
    rel_path: str,
    text: str,
    audit: Dict[str, int],
    parsed_records: Optional[List[Tuple[int, Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    records = (
        parsed_records
        if parsed_records is not None
        else _parse_structured_records(filename, text)
    )
    if not records:
        return []

    match_cfg = rule["match"]
    parent_targets = {_normalize_proc_name(p) for p in (match_cfg.get("parent_names") or []) if p}
    child_targets = {_normalize_proc_name(c) for c in (match_cfg.get("child_names") or []) if c}

    procs: List[Tuple[int, Dict[str, Any]]] = []
    by_pid: Dict[int, Dict[str, Any]] = {}
    for lineno, rec in records:
        _, pid_raw = _lookup_field_ci(rec, "pid")
        if pid_raw is None:
            _, pid_raw = _lookup_field_ci(rec, "ProcessId")
        _, ppid_raw = _lookup_field_ci(rec, "ppid")
        if ppid_raw is None:
            _, ppid_raw = _lookup_field_ci(rec, "ParentProcessId")
        try:
            pid = int(pid_raw) if pid_raw is not None else -1
        except (TypeError, ValueError):
            pid = -1
        try:
            ppid = int(ppid_raw) if ppid_raw is not None else -1
        except (TypeError, ValueError):
            ppid = -1

        name_raw = None
        for k in ("name", "Name", "comm", "exe", "ExecutablePath"):
            ok, v = _lookup_field_ci(rec, k)
            if ok and v:
                name_raw = v
                break
        _, p_direct = _lookup_field_ci(rec, "parent_name")
        if p_direct is None:
            _, p_direct = _lookup_field_ci(rec, "ParentName")
        _, cmdline = _lookup_field_ci(rec, "cmdline")
        if cmdline is None:
            _, cmdline = _lookup_field_ci(rec, "CommandLine")

        norm_rec = {
            "pid": pid,
            "ppid": ppid,
            "name": _normalize_proc_name(name_raw),
            "parent_name_direct": _normalize_proc_name(p_direct),
            "cmdline": str(cmdline or ""),
        }
        procs.append((lineno, norm_rec))
        if pid >= 0:
            by_pid[pid] = norm_rec

    hits: List[Dict[str, Any]] = []
    for lineno, proc in procs:
        if len(hits) >= MAX_HITS_PER_RULE:
            break
        child_name = proc["name"]
        if child_name not in child_targets:
            continue
        parent_rec = by_pid.get(proc["ppid"])
        parent_name = parent_rec["name"] if parent_rec is not None else proc["parent_name_direct"]
        if parent_name not in parent_targets:
            continue

        lineage_desc = f"{parent_name} (pid={proc['ppid']}) -> {child_name} (pid={proc['pid']})"
        hits.append(
            _build_hit(
                rule=rule,
                playbook_id=playbook_id,
                artifact_id=artifact_id,
                asset_id=asset_id,
                rel_path=rel_path,
                line_number=lineno,
                matched_value=_sanitize_excerpt(lineage_desc, audit),
                evidence_excerpt=_sanitize_excerpt(f"{lineage_desc} cmd={proc['cmdline']}", audit),
            )
        )
    return hits


def analyze_target_artifacts(
    *,
    playbook: Dict[str, Any],
    artifact_payloads: Dict[str, Dict[str, Any]],
    tamper_anomalies: Optional[Sequence[Dict[str, Any]]] = None,
    asset_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Execute Step 5 typed IOC rules and Step 6 deterministic verdict evaluation over
    ingested artifacts for a single target.

    ``artifact_payloads`` maps ``output_filename -> {"sha256", "size_bytes", "bytes", "rel_path", ...}``.
    """
    pb = validate_playbook(playbook)
    playbook_id = pb["playbook_id"]
    anomalies = list(tamper_anomalies or [])
    sanitization_audit: Dict[str, int] = {
        "stripped_ansi_sequences": 0,
        "stripped_bidi_or_format_chars": 0,
        "stripped_control_chars": 0,
        "escaped_fences": 0,
        "truncated_fields": 0,
        "flagged_injection_markers": 0,
    }

    present_lookup: Dict[str, Dict[str, Any]] = {}
    for fname, info in artifact_payloads.items():
        base = os.path.basename(str(fname))
        present_lookup[base] = info

    # Map artifact_id -> filename/spec and identify required + rule-referenced artifacts
    id_to_filename: Dict[str, str] = {}
    filename_to_expected_format: Dict[str, str] = {}
    required_artifacts: List[Tuple[str, str]] = []
    for spec in pb["step_2_preserve_and_collect"]:
        art_id = str(spec["artifact_id"])
        fname = resolve_collector_filename(spec)
        id_to_filename[art_id] = fname
        src_spec_map = spec.get("source_spec") if isinstance(spec.get("source_spec"), dict) else {}
        expected_fmt_map = str(src_spec_map.get("expected_format") or "").strip().lower()
        if expected_fmt_map and fname not in filename_to_expected_format:
            filename_to_expected_format[fname] = expected_fmt_map
        if spec["required"]:
            required_artifacts.append((art_id, fname))

    rule_referenced_ids: Set[str] = set()
    for rule in pb["step_5_triage_analysis"]:
        for ref_id in rule.get("artifact_ids") or []:
            rule_referenced_ids.add(str(ref_id))

    decoded_cache: Dict[str, str] = {}
    for fname, info in present_lookup.items():
        raw_b = info.get("bytes")
        if isinstance(raw_b, (bytes, bytearray)):
            decoded_cache[fname] = raw_b.decode("utf-8", errors="replace")
        elif isinstance(info.get("text"), str):
            decoded_cache[fname] = info["text"]
        else:
            decoded_cache[fname] = ""

    structured_cache: Dict[str, Tuple[List[Tuple[int, Dict[str, Any]]], bool]] = {}

    def _get_structured(fname: str) -> Tuple[List[Tuple[int, Dict[str, Any]]], bool]:
        if fname not in structured_cache:
            structured_cache[fname] = _parse_structured_records_with_status(
                fname,
                decoded_cache.get(fname, ""),
                expected_format=filename_to_expected_format.get(fname, ""),
            )
        return structured_cache[fname]

    ioc_hits: List[Dict[str, Any]] = []
    rules_evaluated = 0
    for rule in pb["step_5_triage_analysis"]:
        rules_evaluated += 1
        rkind = rule["rule_kind"]
        for art_id in rule["artifact_ids"]:
            fname = id_to_filename.get(art_id)
            if not fname:
                continue
            info = present_lookup.get(fname)
            if info is None:
                continue
            rel_path = str(info.get("rel_path") or fname)
            text = decoded_cache.get(fname, "")
            if rkind == "line_regex":
                ioc_hits.extend(
                    _eval_line_regex_rule(
                        rule=rule,
                        playbook_id=playbook_id,
                        artifact_id=art_id,
                        asset_id=asset_id,
                        rel_path=rel_path,
                        text=text,
                        audit=sanitization_audit,
                    )
                )
            elif rkind == "field_match":
                parsed_recs, _ = _get_structured(fname)
                ioc_hits.extend(
                    _eval_field_match_rule(
                        rule=rule,
                        playbook_id=playbook_id,
                        artifact_id=art_id,
                        asset_id=asset_id,
                        filename=fname,
                        rel_path=rel_path,
                        text=text,
                        audit=sanitization_audit,
                        parsed_records=parsed_recs,
                    )
                )
            elif rkind == "file_hash":
                parsed_recs, _ = _get_structured(fname)
                ioc_hits.extend(
                    _eval_file_hash_rule(
                        rule=rule,
                        playbook_id=playbook_id,
                        artifact_id=art_id,
                        asset_id=asset_id,
                        filename=fname,
                        rel_path=rel_path,
                        artifact_sha256=str(info.get("sha256") or ""),
                        text=text,
                        audit=sanitization_audit,
                        parsed_records=parsed_recs,
                    )
                )
            elif rkind == "process_lineage":
                parsed_recs, _ = _get_structured(fname)
                ioc_hits.extend(
                    _eval_process_lineage_rule(
                        rule=rule,
                        playbook_id=playbook_id,
                        artifact_id=art_id,
                        asset_id=asset_id,
                        filename=fname,
                        rel_path=rel_path,
                        text=text,
                        audit=sanitization_audit,
                        parsed_records=parsed_recs,
                    )
                )

    # Track missing, errored, truncated, or corrupt JSON artifacts fail-closed
    missing_required: List[Dict[str, Any]] = []
    for spec in pb["step_2_preserve_and_collect"]:
        art_id = str(spec["artifact_id"])
        fname = id_to_filename[art_id]
        is_req = bool(spec["required"])
        is_rule_ref = art_id in rule_referenced_ids
        if not (is_req or is_rule_ref):
            continue

        info = present_lookup.get(fname)
        if info is None:
            if is_req:
                missing_required.append(
                    {"artifact_id": art_id, "filename": fname, "asset_id": asset_id}
                )
            continue

        src_spec = spec.get("source_spec") if isinstance(spec.get("source_spec"), dict) else {}
        expected_fmt = str(src_spec.get("expected_format") or "").strip().lower()
        if fname.lower().endswith((".json", ".jsonl", ".ndjson")) or expected_fmt in {
            "json",
            "jsonl",
            "ndjson",
            "evtx_json",
        }:
            _get_structured(fname)

        collector_status = str(info.get("collector_status") or "collected").strip().lower()
        is_truncated = bool(info.get("truncated", False))
        is_corrupt_json = bool(structured_cache.get(fname, ([], False))[1])

        if collector_status == "skipped":
            if is_req:
                missing_required.append(
                    {
                        "artifact_id": art_id,
                        "filename": fname,
                        "asset_id": asset_id,
                        "reason": "collector_skipped",
                    }
                )
                continue
        elif collector_status not in ("", "collected"):
            missing_required.append(
                {
                    "artifact_id": art_id,
                    "filename": fname,
                    "asset_id": asset_id,
                    "reason": "collector_error",
                }
            )
            continue

        if is_truncated:
            missing_required.append(
                {
                    "artifact_id": art_id,
                    "filename": fname,
                    "asset_id": asset_id,
                    "reason": "truncated",
                }
            )
        elif is_corrupt_json:
            missing_required.append(
                {
                    "artifact_id": art_id,
                    "filename": fname,
                    "asset_id": asset_id,
                    "reason": "corrupt_json",
                }
            )

    step6 = pb["step_6_escalation_decision"]
    escalate_sevs = {s.lower() for s in (step6.get("escalate_on_severities") or ["high", "critical"])}
    escalation_hits = [h for h in ioc_hits if str(h.get("severity") or "").lower() in escalate_sevs]

    if anomalies or escalation_hits:
        verdict = VERDICT_SUSPICIOUS
        escalation_required = True
    elif missing_required:
        verdict = VERDICT_INCONCLUSIVE
        escalation_required = False
    else:
        verdict = VERDICT_CLEAN
        escalation_required = False

    required_id_set = {aid for aid, _ in required_artifacts}
    incomplete_required_ids = {
        str(m.get("artifact_id") or "")
        for m in missing_required
        if str(m.get("artifact_id") or "") in required_id_set
    }

    return {
        "verdict": verdict,
        "escalation_required": escalation_required,
        "rules_evaluated": rules_evaluated,
        "required_artifacts_total": len(required_artifacts),
        "required_artifacts_present": max(0, len(required_artifacts) - len(incomplete_required_ids)),
        "missing_required_artifacts": missing_required,
        "ioc_hit_count": len(ioc_hits),
        "escalation_hit_count": len(escalation_hits),
        "ioc_hits": ioc_hits,
        "tamper_anomalies": anomalies,
        "sanitization_audit": sanitization_audit,
    }


__all__ = [
    "MAX_EXCERPT_CHARS",
    "MAX_HITS_PER_RULE",
    "MAX_LINES_PER_ARTIFACT",
    "MAX_LINE_SLICE_CHARS",
    "VERDICT_CLEAN",
    "VERDICT_INCONCLUSIVE",
    "VERDICT_SUSPICIOUS",
    "analyze_target_artifacts",
]
