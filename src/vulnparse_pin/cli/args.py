# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import argparse
import atexit
from contextlib import ExitStack
from datetime import date, datetime, timezone
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Optional, Sequence, Union

from vulnparse_pin import __version__

PathLikeSimple = Union[str, Path]
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

SUBCOMMANDS = frozenset({
    "scan",
    "demo",
    "diff",
    "ui",
    "gui",
    "export",
    "verify",
    "defer",
    "intel",
    "ml",
    "mcp",
    "assets",
    "simulate",
    "triage",
})

_DEMO_NMAP_SAMPLE_NAME = "base_test_nmap.xml"
_DEMO_OPENVAS_SAMPLE_NAME = "openvas_updated_test.xml"
_DEMO_RESOURCE_STACK = ExitStack()
atexit.register(_DEMO_RESOURCE_STACK.close)

_VALUE_TAKING_FLAGS = frozenset({
    "-f", "--file",
    "--kev-source", "--epss-source", "--exploit-source", "-es",
    "--kev-feed", "--kev",
    "--epss-feed", "--epss",
    "--nvd", "--nvd-source",
    "--osv",
    "--ghsa", "--ghsa-budget",
    "--nmap-ctx", "--nmap", "-nmap",
    "--output", "-o", "--output-json",
    "--verify-runmanifest",
    "--log-file", "-Lf",
    "--log-level", "-Ll",
    "--exploit-db", "-edb",
    "--output-csv", "-oC", "--csv-profile",
    "--output-md", "-oM",
    "--output-md-technical", "-oMT",
    "--output-pr-comment",
    "--output-html",
    "--output-dossier",
    "--output-runmanifest", "-oRM", "--runmanifest-mode",
    "--output-all", "--output_all", "-oA",
    "--webhook-endpoint", "--webhook-oal-filter",
    "--file-mode", "-fm", "--dir-mode", "-dm",
    "--overlay-mode",
    "--min-ingestion-confidence",
    "--db", "--assets", "--decisions", "--profile",
    "--template-dir", "--run-id", "--baseline-run-id",
    "--output-dir", "--fail-on", "--format", "--finding-id",
    "--asset", "--id", "--status", "--rationale", "--owner", "--expires",
    "--in-kev", "--max-epss", "--max-epss-percentile", "--internet-facing",
    "--max-cvss", "--decision-id",
    "--feed", "--years",
    "--ml-mode", "--transport", "--host", "--port", "--auth-token-env", "--allowed-host",
    "--workspace-root", "--corpus", "--model-dir", "--provider", "--model", "--task",
    "--source", "--merge", "--column-map", "--default-private-exposure",
    "--action-id", "--top", "--action-type", "--target", "--goal", "--target-risk-pct",
    "--mcp-scopes", "--handoff-hmac-env", "--webhook-url", "--verify-handoff", "--base",
    "--vex", "--vulncheck-kev", "--euvd", "--vulncheck-token-env",
    "--output-fragment", "--fragment-dir", "--expected-sha256",
    "--triage-manifest", "--asset-id",
    "--collection-workspace", "--cve", "--handoff", "--playbook-dir",
    "--min-free-mb", "--max-artifact-mb", "--max-bundle-mb",
    "--plan", "--artifacts-dir", "--archive", "--triage-hmac-env",
    "--emit-decision-fragment", "--decision-status", "--decision-owner",
    "--decision-rationale", "--decision-expires-at",
})


class _LegacyArgError(ValueError):
    """Raised when legacy v1 CLI flags contain conflicting or incomplete syntax."""


def _env_is_portable() -> bool:
    return os.getenv("VULNPARSE_PIN_PORTABLE", "").strip().lower() in {"1", "true", "yes", "y", "on"}


def parse_nvd_years_spec(raw: str) -> set[int]:
    """Parse and validate --years (YYYY or YYYY-YYYY comma-separated) against 2002..now_year+1."""
    spec = str(raw).strip()
    if not spec:
        raise ValueError("--years must not be empty (expected e.g. 2024, 2021-2026, or 2021,2024).")
    max_year = datetime.now(timezone.utc).year + 1
    years: set[int] = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            raise ValueError(f"Invalid --years list '{raw}': empty entry.")
        if "-" in token:
            pieces = token.split("-")
            if (
                len(pieces) != 2
                or not (pieces[0].isdigit() and len(pieces[0]) == 4 and pieces[1].isdigit() and len(pieces[1]) == 4)
            ):
                raise ValueError(f"Invalid year range '{token}' in --years (expected YYYY-YYYY).")
            start_y, end_y = int(pieces[0]), int(pieces[1])
            if start_y > end_y:
                raise ValueError(f"Invalid year range '{token}' in --years: start year must be <= end year.")
            if start_y < 2002 or end_y > max_year:
                raise ValueError(f"Year range '{token}' out of NVD bounds (2002-{max_year}).")
            years.update(range(start_y, end_y + 1))
        else:
            if not (token.isdigit() and len(token) == 4):
                raise ValueError(f"Invalid year '{token}' in --years (expected 4-digit YYYY).")
            year_val = int(token)
            if year_val < 2002 or year_val > max_year:
                raise ValueError(f"Year '{token}' out of NVD bounds (2002-{max_year}).")
            years.add(year_val)
    return years


def _validate_years_spec(raw: str) -> str:
    parse_nvd_years_spec(raw)
    return str(raw).strip()


def _resolve_demo_inputs() -> tuple[Optional[Path], Optional[Path]]:
    """Return (openvas_sample_path, nmap_sample_path) for legacy demo mode."""
    openvas_path: Optional[Path] = None
    nmap_path: Optional[Path] = None

    from importlib import resources
    try:
        openvas_ref = resources.files("vulnparse_pin.resources").joinpath(_DEMO_OPENVAS_SAMPLE_NAME)
        if openvas_ref.is_file():
            p = _DEMO_RESOURCE_STACK.enter_context(resources.as_file(openvas_ref))
            openvas_path = p.resolve()

        ref = resources.files("vulnparse_pin.resources").joinpath(_DEMO_NMAP_SAMPLE_NAME)
        if ref.is_file():
            p = _DEMO_RESOURCE_STACK.enter_context(resources.as_file(ref))
            nmap_path = p.resolve()
    except (TypeError, FileNotFoundError, ModuleNotFoundError):
        pass

    return openvas_path, nmap_path


class _OctalAwareDefaultsHelpFormatter(argparse.ArgumentDefaultsHelpFormatter):
    """Display integer file/dir permission mode defaults in octal (0o600/0o700) and avoid misleading/duplicate default annotations."""

    def _get_help_string(self, action: argparse.Action) -> Optional[str]:
        help_text = action.help
        if help_text is None:
            return None
        if "--allow-symlinks-read" in getattr(action, "option_strings", ()):
            if "%(default)" not in help_text and "(default:" not in help_text:
                return f"{help_text} (default: disabled)"
            return help_text
        if action.dest == "overlay_mode" and action.default is None:
            if "%(default)" not in help_text and "(default:" not in help_text:
                return f"{help_text} (default: flatten)"
            return help_text
        if action.dest in ("file_mode", "dir_mode") and isinstance(action.default, int):
            if "%(default)" not in help_text and "(default:" not in help_text:
                return f"{help_text} (default: 0o{action.default:03o})"
            return help_text
        if "(default:" in help_text:
            return help_text
        return super()._get_help_string(action)


def parse_mode(value: str) -> int:
    """Parse and validate a standard POSIX permission mode string within 0o000..0o777 (octal only)."""
    s = str(value).strip()
    if not s or s[0] in ("+", "-") or "_" in s or s.startswith(("0x", "0X")):
        raise argparse.ArgumentTypeError(
            f"Invalid mode '{value}': expected an unsigned octal POSIX mode within 0o000-0o777."
        )
    try:
        mode = int(s, 8)
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            f"Invalid mode '{value}' is not a valid octal POSIX mode (0o000-0o777). Trace: {e}"
        ) from e
    if mode < 0 or mode > 0o777:
        raise argparse.ArgumentTypeError(
            f"Invalid mode '{value}' is out of valid range (0o000-0o777)."
        )
    return mode


def valid_input_file(path: PathLikeSimple) -> Path:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"File: '{path}' does not exist or is not a file.") from exc
    if stat.S_ISLNK(st.st_mode):
        # Defer symlink policy enforcement to PermFileHandler (--forbid-symlinks-read / --allow-symlinks-read).
        return Path(path)
    if not stat.S_ISREG(st.st_mode):
        raise argparse.ArgumentTypeError(f"File: '{path}' does not exist or is not a file.")
    if not os.access(path, os.R_OK):
        raise argparse.ArgumentTypeError(f"File: '{path}' is not readable.")
    return Path(path)


def valid_input_file_or_dir(path: PathLikeSimple) -> Path:
    raw = str(path)
    if "\x00" in raw or not raw.strip():
        raise argparse.ArgumentTypeError("Path must be a non-empty file or directory path without NUL bytes.")
    expanded = Path(raw).expanduser()
    try:
        st = os.lstat(expanded)
    except OSError as exc:
        raise argparse.ArgumentTypeError(
            f"Path: '{path}' does not exist or is not a readable file or directory."
        ) from exc
    if stat.S_ISLNK(st.st_mode):
        # Defer symlink policy enforcement to PermFileHandler and discover_yaml_overlay_files.
        return Path(path)
    if stat.S_ISREG(st.st_mode):
        if not os.access(expanded, os.R_OK):
            raise argparse.ArgumentTypeError(f"File: '{path}' is not readable.")
        return Path(path)
    if stat.S_ISDIR(st.st_mode):
        if not os.access(expanded, os.R_OK | os.X_OK):
            raise argparse.ArgumentTypeError(f"Directory: '{path}' is not readable or accessible.")
        return Path(path)
    raise argparse.ArgumentTypeError(f"Path: '{path}' must be a regular file or directory.")


def valid_existing_path(path: PathLikeSimple) -> Path:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"Path: '{path}' does not exist.") from exc
    if stat.S_ISLNK(st.st_mode):
        # Defer symlink policy enforcement to PermFileHandler (--forbid-symlinks-read / --allow-symlinks-read).
        return Path(path)
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise argparse.ArgumentTypeError(f"Path: '{path}' must be a file or directory.")
    if not os.access(path, os.R_OK):
        raise argparse.ArgumentTypeError(f"Path: '{path}' is not readable.")
    return Path(path)


def valid_nmap_adapter_file(path: PathLikeSimple) -> Path:
    resolved = valid_input_file(path)
    if resolved.suffix.lower() != ".xml":
        raise argparse.ArgumentTypeError("Nmap adapter source must be an .xml file.")
    return resolved


def valid_https_url(value: str) -> str:
    from vulnparse_pin.core.config_validator import validate_webhook_https_url

    try:
        return validate_webhook_https_url(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def valid_log_level(level: str) -> str:
    levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    lvl = level.upper()
    if lvl not in levels:
        raise argparse.ArgumentTypeError(f"Invalid log level '{level}'. Choose from {levels}.")
    return lvl


def parse_tri_bool(value: str) -> bool:
    low = str(value).strip().lower()
    if low in {"true", "1", "yes", "y"}:
        return True
    if low in {"false", "0", "no", "n"}:
        return False
    raise argparse.ArgumentTypeError(f"Invalid boolean value '{value}'. Expected true or false.")


def valid_iso_date(value: str) -> str:
    raw = str(value).strip()
    try:
        if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
            date.fromisoformat(raw)
        else:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            datetime.fromisoformat(iso)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid date '{value}'. Expected YYYY-MM-DD or ISO-8601 timestamp."
        ) from exc
    return raw


def _find_first_positional(tokens: list[str]) -> tuple[Optional[int], Optional[str]]:
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            return None, None
        if tok.startswith("-"):
            if "=" in tok:
                i += 1
                continue
            if tok == "--ghsa":
                if i + 1 < len(tokens) and not tokens[i + 1].startswith("-") and tokens[i + 1] not in SUBCOMMANDS:
                    i += 2
                    continue
                i += 1
                continue
            if tok in _VALUE_TAKING_FLAGS:
                i += 2
                continue
            i += 1
            continue
        return i, tok
    return None, None


def _extract_flag_value(tokens: list[str], flag_names: tuple[str, ...]) -> tuple[Optional[str], list[str]]:
    extracted: Optional[str] = None
    remaining: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        matched_eq = next((f for f in flag_names if tok.startswith(f"{f}=")), None)
        if matched_eq is not None:
            extracted = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in flag_names:
            if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                extracted = tokens[i + 1]
                i += 2
                continue
            i += 1
            continue
        remaining.append(tok)
        i += 1
    return extracted, remaining


def _preprocess_legacy_argv(raw_argv: Sequence[str]) -> tuple[list[str], bool]:
    """
    Transparently rewrite legacy v1 flag-style invocations into v2 subcommands,
    emitting a 1-line deprecation notice to stderr.
    Returns (rewritten_argv, is_legacy_demo).
    """
    tokens = list(raw_argv)
    if not tokens:
        return tokens, False

    # Stop inspecting legacy shim flags at explicit `--` separator
    sep_idx = tokens.index("--") if "--" in tokens else None
    pre_sep = tokens[:sep_idx] if sep_idx is not None else tokens
    post_sep = tokens[sep_idx:] if sep_idx is not None else []
    has_verify_rm = any(t == "--verify-runmanifest" or t.startswith("--verify-runmanifest=") for t in pre_sep)
    has_demo = "--demo" in pre_sep
    has_file = any(t in ("-f", "--file") or t.startswith("--file=") for t in pre_sep)
    has_debug_policy = "--debug-path-policy" in pre_sep

    if any(t in ("-v", "--version") for t in pre_sep):
        pos_idx, pos_tok = _find_first_positional(pre_sep)
        if pos_tok not in SUBCOMMANDS:
            return ["--version"], False

    if any(t in ("-h", "--help") for t in pre_sep) and not (
        has_verify_rm or has_demo or has_file or has_debug_policy
    ):
        pos_idx, pos_tok = _find_first_positional(pre_sep)
        if pos_tok is None:
            return tokens, False

    pos_idx, pos_tok = _find_first_positional(pre_sep)
    if pos_tok in SUBCOMMANDS:
        if pos_tok == "verify" and has_verify_rm:
            rm_path, rest = _extract_flag_value(
                [t for idx_t, t in enumerate(pre_sep) if idx_t != pos_idx],
                ("--verify-runmanifest",),
            )
            if not rm_path or not str(rm_path).strip():
                raise _LegacyArgError(
                    "--verify-runmanifest requires a runmanifest.json path "
                    "(deprecated; use 'vpp verify <runmanifest.json>')."
                )
            print(
                "[DEPRECATED] '--verify-runmanifest' is deprecated; use 'vpp verify <runmanifest.json>'.",
                file=sys.stderr,
            )
            return ["verify", rm_path, *rest, *post_sep], False
        if pos_tok == "intel":
            if pos_idx is not None and pos_idx > 0:
                intel_pre = [*pre_sep[:pos_idx], *pre_sep[pos_idx + 1 :]]
            else:
                intel_pre = list(pre_sep[1:])
            act_idx, act_tok = _find_first_positional(intel_pre)
            if act_idx is not None and act_tok == "refresh":
                intel_pre = [*intel_pre[:act_idx], "sync", *intel_pre[act_idx + 1 :]]
            return ["intel", *intel_pre, *post_sep], False
        if pos_idx is not None and pos_idx > 0:
            reordered = [pos_tok, *pre_sep[:pos_idx], *pre_sep[pos_idx + 1 :], *post_sep]
            return reordered, False
        return tokens, False

    if (has_verify_rm and has_demo) or (has_verify_rm and has_file):
        raise _LegacyArgError(
            "--verify-runmanifest cannot be combined with --demo or -f/--file. "
            "Use 'vpp verify <runmanifest.json>' or 'vpp scan <file>'."
        )
    if has_demo and has_file:
        raise _LegacyArgError(
            "--demo uses bundled fixtures and cannot be combined with -f/--file. "
            "Use 'vpp scan <file>' to scan your own file."
        )

    if has_verify_rm:
        rm_path, rest = _extract_flag_value(pre_sep, ("--verify-runmanifest",))
        if not rm_path or not str(rm_path).strip():
            raise _LegacyArgError(
                "--verify-runmanifest requires a runmanifest.json path "
                "(deprecated; use 'vpp verify <runmanifest.json>')."
            )
        print(
            "[DEPRECATED] '--verify-runmanifest' is deprecated; use 'vpp verify <runmanifest.json>'.",
            file=sys.stderr,
        )
        return ["verify", rm_path, *rest, *post_sep], False

    if has_demo:
        print(
            "[DEPRECATED] '--demo' is deprecated; use 'vpp demo --no-ui'.",
            file=sys.stderr,
        )
        filtered = [tok for tok in pre_sep if tok != "--demo"]
        return ["demo", "--no-ui", *filtered, *post_sep], True

    if has_file or has_debug_policy:
        flag_desc = "-f/--file" if has_file else "--debug-path-policy"
        print(
            f"[DEPRECATED] Top-level '{flag_desc}' is deprecated; use 'vpp scan ...'.",
            file=sys.stderr,
        )
        return ["scan", *tokens], False

    return tokens, False


def _add_common_runtime_options(
    parser: argparse.ArgumentParser,
    *,
    suppress_defaults: bool = False,
) -> None:
    def _d(val: Any) -> Any:
        return argparse.SUPPRESS if suppress_defaults else val

    gen_group = parser.add_argument_group("General Options", "General runtime flags.")
    file_group = parser.add_argument_group(
        "Filesystem Options",
        "[Security Warning] Filesystem I/O and permissions flags. Take caution and read documentation on potential effects of flags.",
    )
    port_group = parser.add_argument_group("Portability", "Options to run VulnParse in a portable setting.")

    gen_group.add_argument("--log-file", "-Lf", default=_d("vulnparse_pin.log"), help="Log file destination.")
    gen_group.add_argument(
        "--log-level",
        "-Ll",
        default=_d("INFO"),
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Sets logging level for log.",
        type=valid_log_level,
    )
    gen_group.add_argument(
        "--version",
        "-v",
        help="Show program version and exit.",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    file_group.add_argument(
        "--forbid-symlinks-read",
        "--forbid-symlinks_read",
        "-Sr",
        action="store_true",
        default=_d(True),
        help="Disables following symlinks when resolving paths during read operations (default: enabled).",
    )
    file_group.add_argument(
        "--allow-symlinks-read",
        dest="forbid_symlinks_read",
        action="store_false",
        default=_d(True),
        help="Explicitly allow following symlinks when resolving paths during read operations.",
    )
    file_group.add_argument(
        "--forbid-symlinks-write",
        "--forbid-symlinks_write",
        "-Sw",
        action="store_true",
        default=_d(True),
        help="Disables following symlinks when resolving paths during write operations.",
    )
    file_group.add_argument(
        "--enforce-root-read",
        "-err",
        action="store_true",
        default=_d(False),
        help="Enforces read operations only on files located within the list of acceptable roots.",
    )
    file_group.add_argument(
        "--enforce-root-write",
        "-erw",
        action="store_true",
        default=_d(True),
        help="Enforces write operations only on files located within the list of acceptable roots.",
    )
    file_group.add_argument(
        "--file-mode",
        "-fm",
        type=parse_mode,
        default=_d(0o600),
        metavar="0o600",
        help="POSIX ONLY - Enables file-level chmod permissions on file write operations (octal).",
    )
    file_group.add_argument(
        "--dir-mode",
        "-dm",
        type=parse_mode,
        default=_d(0o700),
        metavar="0o700",
        help="POSIX ONLY - Enables directory-level chmod permissions on directory creation (octal).",
    )
    file_group.add_argument(
        "--debug-path-policy",
        action="store_true",
        default=_d(False),
        help="Display path policy for PFHandler and exit.",
    )

    port_group.add_argument(
        "--portable",
        "-P",
        action="store_true",
        default=_d(False),
        help="Use ./data folder next to executable/script for application data (config/cache/logs/output).",
    )


def _configure_scan_parser(scan_parser: argparse.ArgumentParser) -> None:
    _add_common_runtime_options(scan_parser)
    scan_group = scan_parser.add_argument_group("Scan Inputs & Context", "Scanner input files and v2 context options.")
    enrich_group = scan_parser.add_argument_group("Enrichment", "Vulnerability enrichment flags.")
    output_group = scan_parser.add_argument_group("Output Options", "Flags controlling exported artifacts and presentation.")

    scan_group.add_argument("files", nargs="*", type=valid_input_file, help="Path(s) to vulnerability scan file(s).")
    scan_group.add_argument("--file", "-f", help="Path to vulnerability scan file (legacy compat).", required=False, default=None, type=valid_input_file)
    scan_group.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace database path.")
    scan_group.add_argument("--assets", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Asset context inventory YAML file or assets.d/ overlay directory.")
    scan_group.add_argument("--decisions", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Triage decisions/deferrals YAML file or decisions.d/ overlay directory.")
    scan_group.add_argument(
        "--vex",
        action="append",
        default=None,
        metavar="VEX_FILE",
        help="Path to an offline VEX document (OpenVEX JSON or CycloneDX VEX JSON). Repeat flag for multiple files.",
    )
    scan_group.add_argument("--profile", choices=["default", "bod-26-04"], default="default", help="Triage decision profile.")
    scan_group.add_argument("--ml-mode", choices=["off", "shadow", "active"], default=None, help="Override v2.1 ML mode (off, shadow, active).")
    scan_group.add_argument("--run-id", default=None, metavar="ID", help="Explicit run identifier.")
    scan_group.add_argument("--baseline-run-id", default=None, metavar="ID", help="Baseline run_id for scan-over-scan diff.")
    scan_group.add_argument("--strict-schema", action="store_true", default=False, help="Enforce strict schema validation across inputs and configs.")

    scan_group.add_argument("--allow-large", "-al", action="store_true", default=False, help="Allow parsing very large reports (up to ~50GB).")
    scan_group.add_argument("--allow-degraded-input", action=argparse.BooleanOptionalAction, default=True, help="Allow partial/minimal ingestion findings to continue through pipeline.")
    scan_group.add_argument("--strict-ingestion", action="store_true", default=False, help="Fail normalization if degraded ingestion findings are present.")
    scan_group.add_argument("--min-ingestion-confidence", type=float, default=0.0, metavar="0.0-1.0", help="Reject findings whose ingestion confidence falls below this threshold.")
    scan_group.add_argument("--show-ingestion-summary", action="store_true", default=False, help="Print ingestion quality summary after parser normalization.")

    enrich_group.add_argument("--offline", action="store_true", default=False, help="Run 100%% offline using local caches and supplied feed paths.")
    enrich_group.add_argument("--no-kev", action="store_true", default=False, help="Disable KEV enrichment.")
    enrich_group.add_argument("--no-epss", action="store_true", default=False, help="Disable EPSS enrichment.")
    enrich_group.add_argument("--no-exploit", action="store_true", default=False, help="Disable Exploit-DB enrichment.")
    enrich_group.add_argument("--no-nvd", action="store_true", default=False, help="Disable NVD enrichment.")
    enrich_group.add_argument("--kev-source", choices=["online", "offline"], default="online", help="Select KEV source mode.")
    enrich_group.add_argument("--epss-source", choices=["online", "offline"], default="online", help="Select EPSS source mode.")
    enrich_group.add_argument("--exploit-source", "-es", choices=["online", "offline"], default="online", help="Select Exploit-DB source mode.")
    enrich_group.add_argument("--kev-feed", "--kev", dest="kev_feed", type=str, default=None, help="Optional KEV feed override (URL or local path).")
    enrich_group.add_argument("--epss-feed", "--epss", dest="epss_feed", type=str, default=None, help="Optional EPSS feed override (URL or local path).")
    enrich_group.add_argument("--nvd", "--nvd-source", dest="nvd_source", type=str, default=None, help="Optional local NVD JSON / .json.gz file or directory.")
    enrich_group.add_argument("--exploit-db", "-edb", type=str, default=None, help="Path to offline exploit database (CSV).")
    enrich_group.add_argument("--ghsa", nargs="?", const="online", default=None, metavar="[PATH|online]", help="Enable GHSA enrichment (online or offline local path).")
    enrich_group.add_argument("--ghsa-budget", type=int, default=None, metavar="COUNT", help="Optional GHSA online lookup budget override.")
    enrich_group.add_argument("--osv", type=str, default=None, metavar="PATH", help="Optional offline OSV JSON/directory/zip archive.")
    enrich_group.add_argument(
        "--vulncheck-kev",
        dest="vulncheck_kev",
        type=str,
        default=None,
        metavar="PATH",
        help="Optional offline VulnCheck KEV++ snapshot JSON file.",
    )
    enrich_group.add_argument(
        "--euvd",
        dest="euvd",
        type=str,
        default=None,
        metavar="PATH",
        help="Optional offline ENISA EUVD snapshot JSON file.",
    )
    enrich_group.add_argument("--nmap", "--nmap-ctx", "-nmap", dest="nmap_ctx", type=valid_nmap_adapter_file, default=None, metavar="PATH", help="Optional Nmap XML adapter source.")
    enrich_group.add_argument("--refresh-cache", action="store_true", default=False, help="Force cache refresh for feeds.")
    enrich_group.add_argument("--allow_regen", "--allow-regen", dest="allow_regen", action="store_true", default=False, help="Allow regeneration of cache meta and checksum if missing.")

    output_group.add_argument("--template-dir", type=valid_existing_path, default=None, metavar="DIR", help="Custom Jinja2 reporting templates directory.")
    output_group.add_argument("--output-dossier", type=str, default=None, metavar="PATH", help="Write Decision Defense Dossier (.md and .html).")
    output_group.add_argument("--output-html", type=str, default=None, metavar="PATH", help="Write HTML Decision Defense Dossier.")
    output_group.add_argument("--output", "-o", "--output-json", dest="output", metavar="FILE", default=None, help="Write JSON output to PATH.")
    output_group.add_argument("--output-csv", "-oC", type=str, metavar="PATH", default=None, help="Write enriched results in CSV format.")
    output_group.add_argument("--csv-profile", choices=["full", "analyst", "audit"], default="full", help="CSV output profile.")
    output_group.add_argument("--output-md", "-oM", type=str, metavar="PATH", default=None, help="Generate Markdown report.")
    output_group.add_argument("--output-md-technical", "-oMT", type=str, metavar="PATH", default=None, help="Generate detailed technical Markdown report.")
    output_group.add_argument("--output-runmanifest", "-oRM", type=str, metavar="PATH", default=None, help="Generate RunManifest JSON artifact.")
    output_group.add_argument("--output-all", "--output_all", "-oA", dest="output_all", type=str, metavar="BASENAME", default=None, help="Base name for all output artifacts.")
    output_group.add_argument("--runmanifest-mode", choices=["compact", "expanded"], default="compact", help="Decision detail level in RunManifest ledger.")
    output_group.add_argument("--pretty-print", "-pp", action="store_true", default=False, help="Pretty-print JSON output.")
    output_group.add_argument("--presentation", action="store_true", default=False, help="Export presentation-friendly JSON view.")
    output_group.add_argument("--overlay-mode", choices=["flatten", "namespace"], default=None, help="Overlay mode used with --presentation.")
    output_group.add_argument("--no-csv-sanitize", "-noC", action="store_true", default=False, help="Disable CSV cell sanitization (requires --confirm-unsafe-csv).")
    output_group.add_argument("--confirm-unsafe-csv", action="store_true", default=False, help="Explicitly confirm disabling CSV formula-injection sanitization.")
    output_group.add_argument("--webhook-endpoint", type=valid_https_url, metavar="URL", default=None, help="Override configured webhook delivery target with an HTTPS endpoint.")
    output_group.add_argument("--webhook-oal-filter", choices=["all", "P1", "P1b", "P2"], metavar="LANE", default=None, help="Override webhook OAL lane filter.")


def _validate_scan_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if getattr(args, "debug_path_policy", False):
        return

    files_list: list[Path] = []
    if getattr(args, "file", None) is not None:
        files_list.append(args.file)
    for fpath in getattr(args, "files", None) or []:
        if fpath not in files_list:
            files_list.append(fpath)

    if not files_list:
        parser.error("scan requires at least one input scan file (<files...> or --file/-f)")

    args.input_files = files_list
    if args.file is None:
        args.file = files_list[0]

    if args.output_all:
        _base = str(Path(args.output_all).with_suffix(""))
        if not args.output:
            args.output = _base + ".json"
        if not args.output_csv:
            args.output_csv = _base + ".csv"
        if not args.output_md:
            args.output_md = _base + "_summary.md"
        if not args.output_md_technical:
            args.output_md_technical = _base + "_technical.md"
        if not args.output_runmanifest:
            args.output_runmanifest = _base + "_runmanifest.json"

    if args.webhook_oal_filter and not (args.webhook_endpoint or args.file):
        parser.error("--webhook-oal-filter requires a normal scan execution context.")

    if args.overlay_mode is not None and (not args.presentation):
        parser.error("--overlay-mode requires --presentation (e.g. --presentation --overlay-mode namespace).")
    args.overlay_mode = args.overlay_mode or "flatten"

    if args.run_id and args.baseline_run_id and args.run_id == args.baseline_run_id:
        parser.error("--baseline-run-id must differ from --run-id.")

    if not math.isfinite(args.min_ingestion_confidence) or not (0.0 <= args.min_ingestion_confidence <= 1.0):
        parser.error("--min-ingestion-confidence must be between 0.0 and 1.0")

    if args.strict_ingestion:
        args.allow_degraded_input = False

    if args.confirm_unsafe_csv and not args.no_csv_sanitize:
        parser.error("--confirm-unsafe-csv has no effect without --no-csv-sanitize.")

    if (not args.output_csv) and args.no_csv_sanitize:
        parser.error(
            "[Security Warning] --no-csv-sanitize requires --output-csv (or --output-all) "
            "and explicit --confirm-unsafe-csv."
        )

    if args.output_csv and args.no_csv_sanitize and not args.confirm_unsafe_csv:
        print(
            "[Security Warning] --no-csv-sanitize disables CSV formula-injection escaping and requires "
            "--confirm-unsafe-csv (scan will abort with exit code 2 otherwise).",
            file=sys.stderr,
        )

    if args.csv_profile != "full" and not args.output_csv:
        parser.error("--csv-profile requires --output-csv when using non-default profiles.")

    if (not args.no_exploit) and (args.exploit_source == "offline") and (not args.exploit_db):
        parser.error(
            "Offline exploit source requires --exploit-db PATH to be set "
            "(or pass --no-exploit to disable Exploit-DB enrichment)."
        )

    if args.ghsa is not None:
        ghsa_value = str(args.ghsa).strip()
        if not ghsa_value:
            parser.error(
                "--ghsa value must not be empty or whitespace "
                "(omit the value for online mode, or pass 'online' or an existing path)."
            )
        if ghsa_value.lower() == "online":
            args.ghsa = "online"
        else:
            try:
                args.ghsa = valid_existing_path(ghsa_value)
            except argparse.ArgumentTypeError as exc:
                parser.error(f"--ghsa: {exc}")

    if args.osv is not None and not str(args.osv).strip():
        parser.error("--osv path must not be empty or whitespace.")

    if args.nvd_source is not None and not str(args.nvd_source).strip():
        parser.error("--nvd/--nvd-source path must not be empty or whitespace.")

    if getattr(args, "vex", None) is not None:
        cleaned_vex: list[str] = []
        for raw_vp in args.vex:
            vp = str(raw_vp or "").strip()
            if not vp or "\x00" in vp:
                parser.error("--vex path must not be empty or whitespace.")
            cleaned_vex.append(vp)
        args.vex = cleaned_vex

    if getattr(args, "vulncheck_kev", None) is not None:
        vc_path = str(args.vulncheck_kev).strip()
        if not vc_path or "\x00" in vc_path:
            parser.error("--vulncheck-kev path must not be empty or whitespace.")
        args.vulncheck_kev = vc_path

    if getattr(args, "euvd", None) is not None:
        euvd_path = str(args.euvd).strip()
        if not euvd_path or "\x00" in euvd_path:
            parser.error("--euvd path must not be empty or whitespace.")
        args.euvd = euvd_path

    if args.ghsa_budget is not None and args.ghsa_budget < 1:
        parser.error("--ghsa-budget must be a positive integer.")

    if args.ghsa_budget is not None and args.ghsa != "online":
        parser.error("--ghsa-budget requires online GHSA mode (--ghsa or --ghsa online).")

    if args.nmap_ctx is not None:
        args.nmap_ctx = valid_nmap_adapter_file(args.nmap_ctx)


def build_parser(prog: str = "vpp") -> tuple[argparse.ArgumentParser, dict[str, argparse.ArgumentParser]]:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="VulnParse-Pin (vpp): Parse, enrich, prioritize, diff, and defend vulnerability triage decisions offline.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version",
        "-v",
        help="Show program version and exit.",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    # 1. vpp scan
    scan_p = subparsers.add_parser(
        "scan",
        help="Ingest, enrich, score, triage, and export vulnerability scan results.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _configure_scan_parser(scan_p)

    # 2. vpp demo
    demo_p = subparsers.add_parser(
        "demo",
        help="Run 100%% offline end-to-end demo using bundled multi-scanner fixtures.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(demo_p)
    demo_p.add_argument("--db", default=".vpp-demo.db", metavar="PATH", help="Demo DuckDB workspace path.")
    demo_p.add_argument("--profile", choices=["default", "bod-26-04"], default="default", help="Triage decision profile.")
    demo_p.add_argument("--ml-mode", choices=["off", "shadow", "active"], default=None, help="Override v2.1 ML mode (off, shadow, active).")
    demo_p.add_argument("--no-ui", action="store_true", default=False, help="Do not launch Textual TUI after demo walkthrough.")
    demo_p.add_argument("--gui", action="store_true", default=False, help="Launch built-in local browser GUI (vpp gui) after demo walkthrough.")
    demo_p.add_argument("--output-dir", default="vpp_demo_output", metavar="DIR", help="Directory for exported demo artifacts.")
    demo_p.add_argument("--template-dir", type=valid_existing_path, default=None, metavar="DIR", help="Custom Jinja2 reporting templates directory.")

    # 3. vpp diff
    diff_p = subparsers.add_parser(
        "diff",
        help="Compare two scan runs (or scan files) and evaluate stale-assumption / CI fail gates.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(diff_p)
    diff_p.add_argument("base", nargs="?", default=None, help="Base run_id or scan file path.")
    diff_p.add_argument("target", nargs="?", default=None, help="Target run_id or scan file path.")
    diff_p.add_argument("--base", dest="base_opt", default=None, metavar="RUN_OR_FILE", help="Base run_id or scan file path (alternative to positional base).")
    diff_p.add_argument("--target", dest="target_opt", default=None, metavar="RUN_OR_FILE", help="Target run_id or scan file path (alternative to positional target).")
    diff_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path.")
    diff_p.add_argument("--decisions", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Decisions registry YAML file or decisions.d/ overlay directory.")
    diff_p.add_argument("--assets", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Optional assets.yaml file or assets.d/ directory when diffing two scan files on the fly.")
    diff_p.add_argument("--profile", choices=["default", "bod-26-04"], default=None, help="Triage profile override (defaults to stored run profile or 'default').")
    diff_p.add_argument("--offline", action="store_true", default=False, help="Offline mode if ingesting scan files.")
    diff_p.add_argument(
        "--re-enrich",
        action="store_true",
        default=False,
        help="Re-evaluate target run CVEs against current local KEV/EPSS/NVD caches before diffing.",
    )
    diff_p.add_argument(
        "--verify-handoff",
        action="append",
        default=None,
        metavar="ID_OR_PATH",
        help="Verify a RemediationHandoff@1.0 ID or handoff.json file path against the target run (repeatable).",
    )
    diff_p.add_argument(
        "--handoff-hmac-env",
        default=None,
        metavar="ENV_VAR",
        help="Environment variable holding HMAC-SHA256 signing credential for handoff verification (defaults to VP_HANDOFF_HMAC_KEY when set).",
    )
    diff_p.add_argument(
        "--fail-on",
        choices=["p1", "p2", "kev", "pre-kev", "stale-assumption", "handoff-unverified", "triage-unverified", "none"],
        default="none",
        help="Exit with code 2 when specified delta condition triggers.",
    )
    diff_p.add_argument("--output-md", default=None, metavar="PATH", help="Write Markdown diff report.")
    diff_p.add_argument("--output-pr-comment", default=None, metavar="PATH", help="Write concise PR comment Markdown.")
    diff_p.add_argument("--output-json", default=None, metavar="PATH", help="Write structured JSON diff report.")
    diff_p.add_argument("--template-dir", type=valid_existing_path, default=None, metavar="DIR", help="Custom Jinja2 templates directory.")

    # 4. vpp ui
    ui_p = subparsers.add_parser(
        "ui",
        help="Launch interactive Textual TUI workbench over .vpp.db.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(ui_p)
    ui_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path.")
    ui_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id (defaults to latest run).")
    ui_p.add_argument("--assets", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Optional assets.yaml file or assets.d/ directory for inline decisions and asset context.")
    ui_p.add_argument("--decisions", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Optional decisions.yaml file or decisions.d/ directory for interactive deferrals.")
    ui_p.add_argument("--output-dir", default=".", metavar="DIR", help="Directory for dossier exports triggered inside UI.")
    ui_p.add_argument("--template-dir", type=valid_existing_path, default=None, metavar="DIR", help="Custom Jinja2 templates directory.")

    # 5. vpp export
    export_p = subparsers.add_parser(
        "export",
        help="Export Decision Defense Dossiers, Executive Roadmaps, CSV, or JSON from .vpp.db.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(export_p)
    export_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path.")
    export_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id (defaults to latest run).")
    export_p.add_argument("--finding-id", default=None, metavar="ID", help="Optional single finding_id for dossier export.")
    export_p.add_argument("--assets", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Optional assets.yaml file or assets.d/ directory for inline decisions during diff-aware exports.")
    export_p.add_argument("--decisions", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Optional decisions.yaml file or decisions.d/ directory for deferral/assumption evaluation during diff-aware exports.")
    export_p.add_argument(
        "--format",
        required=True,
        choices=[
            "dossier-md",
            "dossier-html",
            "roadmap-md",
            "roadmap-html",
            "remediation-json",
            "remediation-md",
            "simulator-html",
            "handoff-json",
            "agent-pr-bundle",
            "csv",
            "json",
        ],
        help="Export artifact format.",
    )
    export_p.add_argument("--output", "-o", default=None, metavar="PATH", help="Output file or directory path.")
    export_p.add_argument("--template-dir", type=valid_existing_path, default=None, metavar="DIR", help="Custom Jinja2 templates directory.")
    export_p.add_argument("--csv-profile", choices=["full", "analyst", "audit"], default="full", help="CSV export profile.")
    export_p.add_argument("--overlay-mode", choices=["flatten", "namespace"], default="namespace", help="JSON presentation mode.")
    export_p.add_argument("--pretty-print", "-pp", action="store_true", default=False, help="Pretty-print JSON output.")
    export_p.add_argument("--no-csv-sanitize", "-noC", action="store_true", default=False, help="Disable CSV cell sanitization (requires --confirm-unsafe-csv).")
    export_p.add_argument("--confirm-unsafe-csv", action="store_true", default=False, help="Explicitly confirm disabling CSV formula-injection sanitization.")
    export_p.add_argument("--action-id", action="append", default=[], metavar="ACTION_ID", help="Specific Remediation@1.0 action_id to include in handoff (repeatable).")
    export_p.add_argument(
        "--goal",
        choices=["clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"],
        default=None,
        help="Select minimal ranked actions needed to achieve a remediation handoff goal.",
    )
    export_p.add_argument("--top", type=int, default=None, metavar="N", help="Include the top N ranked remediation actions in handoff.")
    export_p.add_argument("--target-risk-pct", type=float, default=None, metavar="PCT", help="Target risk reduction percent (0-100] when --goal risk-pct is set.")
    export_p.add_argument(
        "--handoff-hmac-env",
        default=None,
        metavar="ENV_VAR",
        help="Environment variable holding HMAC-SHA256 signing credential for handoff (defaults to VP_HANDOFF_HMAC_KEY when set).",
    )
    export_p.add_argument(
        "--webhook-url",
        type=valid_https_url,
        default=None,
        metavar="URL",
        help="Optional HTTPS webhook endpoint to dispatch the generated handoff payload (blocked by --offline).",
    )
    export_p.add_argument("--offline", action="store_true", default=False, help="Enforce offline execution (blocks outbound --webhook-url dispatch).")
    export_p.add_argument("--no-record-handoff", action="store_true", default=False, help="Do not persist generated handoff or ledger event into DuckDB.")

    # 6. vpp verify
    verify_p = subparsers.add_parser(
        "verify",
        help="Verify RunManifest or TriageEvidenceManifest schema, digest, and integrity.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(verify_p)
    verify_p.add_argument(
        "runmanifest",
        type=valid_input_file_or_dir,
        help="Path to runmanifest JSON file, triage evidence bundle directory, manifest JSON, or .tar.gz archive.",
    )
    verify_p.add_argument(
        "--triage-hmac-env",
        default=None,
        metavar="ENV_VAR",
        help="Environment variable holding HMAC-SHA256 signing credential for triage bundle verification (defaults to VP_TRIAGE_HMAC_KEY when set).",
    )
    verify_p.add_argument(
        "--require-hmac",
        action="store_true",
        default=False,
        help="Fail triage bundle verification unless a valid HMAC-SHA256 signature is present and verified.",
    )

    # 7. vpp defer
    defer_p = subparsers.add_parser(
        "defer",
        help="Upsert a deferral, acceptance, or mitigation entry in decisions.yaml.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(defer_p)
    defer_p.add_argument("--asset", dest="asset_pattern", required=True, metavar="PATTERN", help="Asset ID or glob pattern.")
    defer_p.add_argument("--asset-id", dest="asset_id", default=None, metavar="ASSET_ID", help="Optional exact canonical asset_id pinned on the decision entry and verified against --triage-manifest scope.")
    defer_p.add_argument("--id", dest="cve_or_rule_id", required=True, metavar="CVE_OR_RULE", help="CVE ID or scanner rule/template ID.")
    defer_p.add_argument("--status", required=True, choices=["deferred", "accepted", "mitigated"], help="Decision status.")
    defer_p.add_argument("--rationale", required=True, metavar="TEXT", help="Audit-defensible rationale.")
    defer_p.add_argument("--owner", required=True, metavar="NAME", help="Responsible owner.")
    defer_p.add_argument("--expires", dest="expires_at", type=valid_iso_date, default=None, metavar="YYYY-MM-DD", help="Expiration date (YYYY-MM-DD or ISO-8601).")
    defer_p.add_argument("--in-kev", dest="in_kev", type=parse_tri_bool, default=None, metavar="true|false", help="Assumption: CVE is/is not in CISA KEV.")
    defer_p.add_argument("--max-epss", dest="max_epss", type=float, default=None, metavar="FLOAT", help="Assumption: maximum EPSS score [0.0-1.0].")
    defer_p.add_argument("--max-epss-percentile", dest="max_epss_percentile", type=float, default=None, metavar="FLOAT", help="Assumption: maximum EPSS percentile [0.0-1.0].")
    defer_p.add_argument("--internet-facing", dest="internet_facing", type=parse_tri_bool, default=None, metavar="true|false", help="Assumption: asset internet exposure state.")
    defer_p.add_argument("--max-cvss", dest="max_cvss", type=float, default=None, metavar="FLOAT", help="Assumption: maximum CVSS base score [0.0-10.0].")
    defer_p.add_argument("--decision-id", default=None, metavar="ID", help="Explicit decision identifier.")
    defer_p.add_argument("--decisions", default="decisions.yaml", metavar="PATH", help="Decisions registry YAML file or decisions.d/ overlay directory path.")
    defer_p.add_argument("--output-fragment", default=None, metavar="PATH", help="Emit a schema-validated single-decision YAML fragment to PATH for GitOps PR/MR review without mutating --decisions or DuckDB.")
    defer_p.add_argument("--fragment-dir", default=None, metavar="DIR", help="Emit a schema-validated <decision_id>.yaml fragment inside DIR (e.g. decisions.d/) for GitOps PR/MR review without mutating DuckDB.")
    defer_p.add_argument("--expected-sha256", default=None, metavar="SHA256", help="Optional optimistic concurrency SHA-256 digest (sha256:<hex> or <64-hex>) checked before mutating --decisions.")
    defer_p.add_argument("--triage-manifest", default=None, metavar="PATH", help="Optional verified CLEAN_NO_IOC_DETECTED TriageEvidenceManifest@1.0 bundle, manifest JSON, or .tar.gz archive to attach BOD 26-04 forensic_evidence.")
    defer_p.add_argument("--triage-hmac-env", default=None, metavar="ENV_VAR", help="Environment variable holding HMAC-SHA256 signing credential for --triage-manifest verification (defaults to VP_TRIAGE_HMAC_KEY when set).")
    defer_p.add_argument("--require-hmac", action="store_true", default=False, help="Require a verified HMAC-SHA256 signature on --triage-manifest.")
    defer_p.add_argument("--db", default=None, metavar="PATH", help="Optional .vpp.db to refresh triage decisions.")
    defer_p.add_argument("--run-id", default=None, metavar="ID", help="Optional target run_id when refreshing --db (defaults to latest).")

    # 8. vpp intel
    intel_p = subparsers.add_parser(
        "intel",
        help="Inspect local threat-intel cache freshness/HMAC health or sync feeds.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(intel_p)
    intel_p.add_argument("action", nargs="?", choices=["status", "sync"], default="status", help="Intel action: status or sync (alias: refresh).")
    intel_p.add_argument(
        "--feed",
        choices=["all", "nvd", "epss", "kev", "exploit_db", "ghsa", "osv", "vulncheck", "euvd"],
        default="all",
        help="Specific feed to inspect or sync.",
    )
    intel_p.add_argument("--offline", action="store_true", default=False, help="Strict offline mode: block all network refreshes.")
    intel_p.add_argument("--refresh", action="store_true", default=False, help="Force feed refresh during sync.")
    intel_p.add_argument("--allow-regen", "--allow_regen", dest="allow_regen", action="store_true", default=False, help="Allow local checksum regeneration if missing.")
    intel_p.add_argument("--kev-feed", default=None, metavar="PATH_OR_URL", help="Custom KEV source.")
    intel_p.add_argument("--epss-feed", default=None, metavar="PATH_OR_URL", help="Custom EPSS source.")
    intel_p.add_argument("--exploit-db", "-edb", default=None, metavar="PATH", help="Local Exploit-DB CSV source.")
    intel_p.add_argument("--nvd", dest="nvd_source", default=None, metavar="PATH", help="Local NVD JSON / .json.gz / directory.")
    intel_p.add_argument("--ghsa", default=None, metavar="PATH", help="Local GHSA advisory JSON/directory.")
    intel_p.add_argument("--osv", default=None, metavar="PATH", help="Local OSV JSON/directory/zip.")
    intel_p.add_argument(
        "--vulncheck-kev",
        dest="vulncheck_kev",
        default=None,
        metavar="PATH",
        help="Offline VulnCheck KEV++ snapshot JSON to import into local signed cache.",
    )
    intel_p.add_argument(
        "--euvd",
        dest="euvd",
        default=None,
        metavar="PATH",
        help="Offline ENISA EUVD snapshot JSON to import into local signed cache.",
    )
    intel_p.add_argument(
        "--vulncheck-online",
        dest="vulncheck_online",
        action="store_true",
        default=False,
        help="Refresh VulnCheck KEV++ cache from online API (blocked under --offline).",
    )
    intel_p.add_argument(
        "--vulncheck-token-env",
        dest="vulncheck_token_env",
        default="VULNCHECK_API_TOKEN",
        metavar="ENV_VAR",
        help="Environment variable name holding the VulnCheck API credential (env var name only).",
    )
    intel_p.add_argument(
        "--euvd-online",
        dest="euvd_online",
        action="store_true",
        default=False,
        help="Refresh ENISA EUVD cache from online API (blocked under --offline).",
    )
    intel_p.add_argument(
        "--years",
        default=None,
        metavar="YEARS",
        help="Optional NVD year or range/list for 'intel sync' (e.g. 2021-2026 or 2021,2024).",
    )
    intel_p.add_argument("--json", dest="json_output", action="store_true", default=False, help="Print status as JSON.")

    # 9. vpp ml
    ml_p = subparsers.add_parser(
        "ml",
        help="Inspect, evaluate, calibrate, or train offline ACI@3.0 and Pre-KEV ML models.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(ml_p)
    ml_p.add_argument("action", nargs="?", choices=["status", "eval", "calibrate", "train"], default="status", help="ML action: status, eval, calibrate, or train.")
    ml_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path.")
    ml_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id.")
    ml_p.add_argument("--corpus", default=None, metavar="PATH", help="Evaluation or training corpus JSON/JSONL path.")
    ml_p.add_argument("--model", default="aci", metavar="MODEL", help="Target model identifier or path (e.g., aci, pre_kev, or artifact path).")
    ml_p.add_argument("--task", choices=["aci_capabilities", "pre_kev_breakout"], default="pre_kev_breakout", help="Training task name.")
    ml_p.add_argument("--model-dir", default=None, metavar="DIR", help="Directory for model artifacts/calibration outputs.")
    ml_p.add_argument("--output", "-o", default=None, metavar="PATH", help="Optional output artifact path.")
    ml_p.add_argument("--provider", choices=["auto", "core", "onnx"], default="auto", help="ML inference backend provider.")
    ml_p.add_argument("--json", dest="json_output", action="store_true", default=False, help="Emit output as JSON.")

    # 10. vpp mcp
    mcp_p = subparsers.add_parser(
        "mcp",
        help="Run the VulnParse-Pin MCP server (read-only by default) over stdio or streamable-http.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(mcp_p)
    mcp_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace database path.")
    mcp_p.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio", help="MCP transport mode.")
    mcp_p.add_argument("--host", default="127.0.0.1", metavar="HOST", help="HTTP bind host (non-loopback requires --auth-token-env).")
    mcp_p.add_argument("--port", type=int, default=8765, metavar="PORT", help="HTTP listen port for streamable-http (0 selects an ephemeral port).")
    mcp_p.add_argument("--auth-token-env", default=None, metavar="ENV_VAR", help="Environment variable holding Bearer token for streamable-http.")
    mcp_p.add_argument(
        "--allowed-host",
        action="append",
        default=None,
        dest="allowed_hosts",
        metavar="HOST",
        help="Explicitly allowed HTTP Host/Origin hostname or IP literal (repeatable; required for unspecified wildcard binds).",
    )
    mcp_p.add_argument("--allow-write", action="store_true", default=False, help="Enable opt-in write MCP tools (scan, deferral, export, handoff, triage).")
    mcp_p.add_argument(
        "--mcp-scopes",
        default=None,
        metavar="SCOPES",
        help="Comma-separated MCP tool scopes (read,export,handoff,defer,scan,triage); write scopes require --allow-write.",
    )
    mcp_p.add_argument("--assets", type=valid_input_file_or_dir, default=None, metavar="PATH", help="Optional assets.yaml file or assets.d/ directory for MCP scan tool.")
    mcp_p.add_argument("--decisions", default=None, metavar="PATH", help="Optional decisions.yaml file or decisions.d/ directory for MCP deferral/scan tools.")
    mcp_p.add_argument("--workspace-root", default=None, metavar="DIR", help="Explicit workspace root directory for PFH path confinement.")

    # 11. vpp gui
    gui_p = subparsers.add_parser(
        "gui",
        help="Launch the zero-dependency local browser GUI workbench over .vpp.db (read-only by default).",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(gui_p)
    gui_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace database path.")
    gui_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id (defaults to latest populated run).")
    gui_p.add_argument("--host", default="127.0.0.1", metavar="HOST", help="HTTP bind host (non-loopback requires --auth-token-env).")
    gui_p.add_argument("--port", type=int, default=8787, metavar="PORT", help="HTTP listen port (0 selects an ephemeral port).")
    gui_p.add_argument("--no-open", action="store_true", default=False, help="Do not automatically open a web browser.")
    gui_p.add_argument("--allow-write", action="store_true", default=False, help="Enable write-gated GUI modals (deferral recording and Shadow-IT promotion).")
    gui_p.add_argument("--auth-token-env", default=None, metavar="ENV_VAR", help="Environment variable holding Bearer token (required for non-loopback bind).")
    gui_p.add_argument(
        "--allowed-host",
        action="append",
        default=None,
        dest="allowed_hosts",
        metavar="HOST",
        help="Explicitly allowed HTTP Host/Origin hostname or IP literal (repeatable; required for unspecified wildcard binds).",
    )
    gui_p.add_argument("--assets", default=None, metavar="PATH", help="Optional assets.yaml file or assets.d/ directory for inventory audit and Shadow-IT promotion.")
    gui_p.add_argument("--decisions", default=None, metavar="PATH", help="Optional decisions.yaml file or decisions.d/ directory for write-gated GUI deferrals.")
    gui_p.add_argument("--workspace-root", default=None, metavar="DIR", help="Explicit workspace root directory for PFH path confinement.")
    gui_p.add_argument("--template-dir", type=valid_existing_path, default=None, metavar="DIR", help="Custom Jinja2 reporting templates directory.")

    # 12. vpp assets
    assets_p = subparsers.add_parser(
        "assets",
        help="Compile CMDB/cloud/Nmap exports to assets.yaml, audit drift against .vpp.db, or bootstrap Shadow-IT stubs.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(assets_p)
    assets_p.add_argument("action", choices=["compile", "audit", "bootstrap"], help="Inventory action: compile, audit, or bootstrap.")
    assets_p.add_argument("inputs", nargs=argparse.ZERO_OR_MORE, help="Offline inventory export file(s) for 'vpp assets compile'.")
    assets_p.add_argument(
        "--source",
        choices=[
            "auto",
            "netbox-json",
            "netbox-csv",
            "aws-ec2",
            "gcp-compute",
            "azure-vm",
            "csv",
            "nmap-xml",
            "servicenow-json",
            "qualys-asset-xml",
            "qualys-asset-json",
            "crowdstrike-hosts-json",
        ],
        default="auto",
        help="Input inventory format for 'compile' (default: auto-detect).",
    )
    assets_p.add_argument("--assets", default=None, metavar="PATH", help="Existing assets.yaml file or assets.d/ directory path for 'audit'.")
    assets_p.add_argument("--merge", default=None, metavar="PATH", help="Merge compiled/bootstrapped rules into an existing assets.yaml preserving pinned overrides.")
    assets_p.add_argument("--output", "-o", default=None, metavar="PATH", help="Output assets.yaml path (stdout if omitted).")
    assets_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path for 'audit' and 'bootstrap'.")
    assets_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id in .vpp.db (defaults to latest run).")
    assets_p.add_argument("--column-map", action="append", default=[], metavar="FIELD=HEADER", help="Override CSV column header mapping (repeatable).")
    assets_p.add_argument("--overwrite-pinned", action="store_true", default=False, help="Allow --merge to overwrite manually pinned criticality/internet_facing/owner fields.")
    assets_p.add_argument("--include-inactive", action="store_true", default=False, help="Include stopped, offline, or decommissioned assets during 'compile'.")
    assets_p.add_argument("--all-assets", action="store_true", default=False, help="Include matched assets in addition to shadow assets during 'bootstrap'.")
    assets_p.add_argument("--default-private-exposure", type=parse_tri_bool, default=None, metavar="true|false", help="Optional fallback internet_facing value for private-only cloud/CMDB assets (default: null).")
    assets_p.add_argument("--fail-on", choices=["none", "shadow", "stale-rules", "any"], default="none", help="Exit code 2 during 'audit' when shadow assets or stale rules are detected.")
    assets_p.add_argument("--output-md", default=None, metavar="PATH", help="Write Markdown audit report during 'audit'.")
    assets_p.add_argument("--json", dest="json_output", action="store_true", default=False, help="Emit structured JSON output.")

    # 13. vpp simulate
    sim_p = subparsers.add_parser(
        "simulate",
        help="Run read-only counterfactual Remediation@1.0 what-if simulations and QBR exports.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(sim_p)
    sim_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path.")
    sim_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id (defaults to latest populated run).")
    sim_p.add_argument("--action-id", action="append", default=[], metavar="ACTION_ID", help="Specific Remediation@1.0 action_id to simulate (repeatable).")
    sim_p.add_argument("--top", type=int, default=None, metavar="N", help="Simulate applying the top N ranked remediation actions.")
    sim_p.add_argument(
        "--action-type",
        action="append",
        choices=["upgrade_package", "rebuild_image", "remediate_service", "fix_code_location"],
        default=[],
        help="Filter candidate actions by remediation type (repeatable).",
    )
    sim_p.add_argument("--target", default=None, metavar="GLOB", help="Filter candidate actions by case-insensitive substring or glob on target_key/title.")
    sim_p.add_argument(
        "--goal",
        choices=["clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"],
        default=None,
        help="Select minimal ranked actions needed to achieve a remediation goal.",
    )
    sim_p.add_argument("--target-risk-pct", type=float, default=None, metavar="PCT", help="Target risk reduction percent (0-100] when --goal risk-pct is set (default: 80.0).")
    sim_p.add_argument("--output-md", default=None, metavar="PATH", help="Write QBR / pentest outbrief Markdown scenario report.")
    sim_p.add_argument("--output-json", default=None, metavar="PATH", help="Write structured simulation JSON report.")
    sim_p.add_argument("--output-html", default=None, metavar="PATH", help="Write standalone client-shareable interactive simulator HTML.")
    sim_p.add_argument("--json", dest="json_output", action="store_true", default=False, help="Print simulation payload as JSON to stdout.")

    # 14. vpp triage
    triage_p = subparsers.add_parser(
        "triage",
        help="Plan, pack, and verify Automated CISA BOD 26-04 '3-Day Tier' forensic triage bundles.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(triage_p)
    triage_subparsers = triage_p.add_subparsers(
        dest="triage_action",
        metavar="{plan,pack,verify}",
        required=True,
    )

    triage_plan_p = triage_subparsers.add_parser(
        "plan",
        help="Route 3-day BOD 26-04 findings to forensic playbooks and generate offline collection kits.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(triage_plan_p, suppress_defaults=True)
    triage_plan_p.add_argument("--db", default=".vpp.db", metavar="PATH", help="DuckDB workspace path.")
    triage_plan_p.add_argument("--run-id", default=None, metavar="ID", help="Target run_id (defaults to latest run).")
    triage_plan_p.add_argument("--output-dir", default=None, metavar="DIR", help="Output kit directory (default: vpp_triage_plan_<run_id>).")
    triage_plan_p.add_argument("--collection-workspace", default=None, metavar="DIR", help="On-host collection staging workspace directory override.")
    triage_plan_p.add_argument("--strict-4factor", action="store_true", default=False, help="Restrict selection strictly to 4-factor SSVC 3-day findings.")
    triage_plan_p.add_argument("--include-14day", action="store_true", default=False, help="Include 14-day BOD 26-04 tier findings in addition to 3-day tier.")
    triage_plan_p.add_argument("--cve", action="append", default=None, dest="cves", metavar="CVE", help="Filter selection to specific CVE ID(s) (repeatable).")
    triage_plan_p.add_argument("--asset", action="append", default=None, dest="assets", metavar="ASSET", help="Filter selection to specific asset ID/host/IP selector(s) (repeatable).")
    triage_plan_p.add_argument("--handoff", default=None, metavar="ID_OR_PATH", help="Scope triage plan to a RemediationHandoff@1.0 ID or handoff JSON file path.")
    triage_plan_p.add_argument("--playbook-dir", default=None, metavar="DIR", help="Optional custom TriagePlaybook@1.0 YAML directory.")
    triage_plan_p.add_argument("--min-free-mb", type=int, default=512, metavar="MB", help="Minimum free disk space (MB) enforced by generated collector scripts.")
    triage_plan_p.add_argument("--max-artifact-mb", type=int, default=64, metavar="MB", help="Maximum per-artifact size (MB) enforced by generated collector scripts.")
    triage_plan_p.add_argument("--max-bundle-mb", type=int, default=256, metavar="MB", help="Maximum total bundle size (MB) enforced by generated collector scripts.")
    triage_plan_p.add_argument("--ml-mode", choices=["off", "shadow", "active"], default="active", help="ML routing assistance mode (off, shadow, active).")
    triage_plan_p.add_argument("--no-record", action="store_true", default=False, help="Do not persist the triage plan into DuckDB triage_runs or ledger_events.")

    triage_pack_p = triage_subparsers.add_parser(
        "pack",
        help="Analyze collected forensic artifacts and seal a TriageEvidenceManifest@1.0 evidence bundle.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(triage_pack_p, suppress_defaults=True)
    triage_pack_p.add_argument("--plan", required=True, metavar="PATH_OR_ID", help="Path to triage_plan.json or triage_id stored in --db.")
    triage_pack_p.add_argument("--artifacts-dir", required=True, metavar="DIR", help="Collected artifacts directory or .tar.gz/.tgz/.zip archive.")
    triage_pack_p.add_argument("--output-dir", default=None, metavar="DIR", help="Output evidence bundle directory (default: vpp_triage_evidence_<triage_id>).")
    triage_pack_p.add_argument("--archive", default=None, metavar="PATH", help="Optional deterministic .tar.gz archive output path.")
    triage_pack_p.add_argument("--hash-only-artifacts", action="store_true", default=False, help="Record SHA-256 digests without copying raw artifact payloads into the sealed bundle.")
    triage_pack_p.add_argument(
        "--collected-before-patch",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Record whether forensic artifacts were collected before patching (default: enabled).",
    )
    triage_pack_p.add_argument(
        "--collected-after-patch",
        dest="collected_before_patch",
        action="store_false",
        default=argparse.SUPPRESS,
        help="Mark forensic artifacts as collected after patching (alias for --no-collected-before-patch).",
    )
    triage_pack_p.add_argument("--triage-hmac-env", default=None, metavar="ENV_VAR", help="Environment variable holding optional HMAC-SHA256 signing credential (e.g. VP_TRIAGE_HMAC_KEY).")
    triage_pack_p.add_argument("--playbook-dir", default=None, metavar="DIR", help="Optional custom TriagePlaybook@1.0 YAML directory.")
    triage_pack_p.add_argument("--db", default=None, metavar="PATH", help="Optional DuckDB workspace path to resolve --plan triage_id and record packed evidence.")
    triage_pack_p.add_argument("--emit-decision-fragment", default=None, metavar="PATH", help="Emit GitOps decision YAML fragment(s) to file or .d/ directory (refused unless verdict is CLEAN_NO_IOC_DETECTED).")
    triage_pack_p.add_argument("--decision-status", choices=["deferred", "accepted", "mitigated"], default="deferred", help="Decision status for --emit-decision-fragment.")
    triage_pack_p.add_argument("--decision-owner", default=None, metavar="NAME", help="Responsible owner for --emit-decision-fragment.")
    triage_pack_p.add_argument("--decision-rationale", default=None, metavar="TEXT", help="Audit-defensible rationale for --emit-decision-fragment.")
    triage_pack_p.add_argument("--decision-expires-at", type=valid_iso_date, default=None, metavar="YYYY-MM-DD", help="Optional expiration date (YYYY-MM-DD or ISO-8601) for --emit-decision-fragment.")
    triage_pack_p.add_argument("--fail-on", choices=["none", "suspicious", "inconclusive"], default="none", help="Exit with code 2 if analysis verdict triggers the specified policy gate.")

    triage_verify_p = triage_subparsers.add_parser(
        "verify",
        help="Cryptographically verify a sealed TriageEvidenceManifest@1.0 bundle, manifest, or archive.",
        formatter_class=_OctalAwareDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    _add_common_runtime_options(triage_verify_p, suppress_defaults=True)
    triage_verify_p.add_argument("target", metavar="TARGET", help="Path to evidence bundle directory, triage_evidence_manifest.json, or .tar.gz archive.")
    triage_verify_p.add_argument("--triage-hmac-env", default=None, metavar="ENV_VAR", help="Environment variable holding HMAC-SHA256 signing credential (defaults to VP_TRIAGE_HMAC_KEY when set).")
    triage_verify_p.add_argument("--require-hmac", action="store_true", default=False, help="Fail verification unless a valid HMAC-SHA256 signature is present and verified.")
    triage_verify_p.add_argument("--fail-on", choices=["tamper", "suspicious", "inconclusive"], default="tamper", help="Policy gate mode (exit 1 on tamper, exit 2 on verdict policy breach).")
    triage_verify_p.add_argument("--db", default=None, metavar="PATH", help="Optional DuckDB workspace path to record VERIFIED status and ledger event.")

    return parser, {
        "scan": scan_p,
        "demo": demo_p,
        "diff": diff_p,
        "ui": ui_p,
        "gui": gui_p,
        "export": export_p,
        "verify": verify_p,
        "defer": defer_p,
        "intel": intel_p,
        "ml": ml_p,
        "mcp": mcp_p,
        "assets": assets_p,
        "simulate": sim_p,
        "triage": triage_p,
    }


def _validate_export_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if getattr(args, "debug_path_policy", False):
        return
    if args.confirm_unsafe_csv and not args.no_csv_sanitize:
        parser.error("--confirm-unsafe-csv has no effect without --no-csv-sanitize.")
    if args.no_csv_sanitize and args.format != "csv":
        parser.error("--no-csv-sanitize only applies when --format csv is selected.")
    if args.no_csv_sanitize and not args.confirm_unsafe_csv:
        print(
            "[Security Warning] --no-csv-sanitize disables CSV formula-injection escaping and requires "
            "--confirm-unsafe-csv (export will abort with exit code 2 otherwise).",
            file=sys.stderr,
        )
    if args.csv_profile != "full" and args.format != "csv":
        parser.error("--csv-profile requires --format csv when using non-default profiles.")
    if args.pretty_print and args.format != "json":
        parser.error("--pretty-print only applies when --format json is selected.")
    if getattr(args, "finding_id", None) and args.format not in ("dossier-md", "dossier-html"):
        parser.error("--finding-id only applies to dossier-md and dossier-html formats.")

    is_handoff_fmt = args.format in ("handoff-json", "agent-pr-bundle")
    if not is_handoff_fmt:
        for flag_name, attr_name in (
            ("--action-id", "action_id"),
            ("--goal", "goal"),
            ("--top", "top"),
            ("--target-risk-pct", "target_risk_pct"),
            ("--handoff-hmac-env", "handoff_hmac_env"),
            ("--webhook-url", "webhook_url"),
            ("--no-record-handoff", "no_record_handoff"),
        ):
            val = getattr(args, attr_name, None)
            if val is not None and val is not False and val != []:
                parser.error(f"{flag_name} only applies to --format handoff-json or --format agent-pr-bundle.")
    else:
        if getattr(args, "action_id", None):
            cleaned_aids: list[str] = []
            for raw_aid in args.action_id:
                aid = str(raw_aid or "").strip()
                if not aid or "\x00" in aid:
                    parser.error("--action-id must not be empty or whitespace.")
                cleaned_aids.append(aid)
            args.action_id = cleaned_aids
        if getattr(args, "top", None) is not None and (args.top < 1 or args.top > 500):
            parser.error("--top must be between 1 and 500.")
        if getattr(args, "target_risk_pct", None) is not None:
            if not math.isfinite(args.target_risk_pct) or not (0.0 < args.target_risk_pct <= 100.0):
                parser.error("--target-risk-pct must be in (0.0, 100.0].")
            if getattr(args, "goal", None) != "risk-pct":
                parser.error("--target-risk-pct requires --goal risk-pct.")
        if getattr(args, "handoff_hmac_env", None) is not None:
            env_name = str(args.handoff_hmac_env).strip()
            if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
                parser.error("--handoff-hmac-env must be a valid environment variable name.")
            args.handoff_hmac_env = env_name
        if getattr(args, "offline", False) and getattr(args, "webhook_url", None):
            parser.error("--webhook-url cannot be combined with --offline.")


def _validate_intel_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if getattr(args, "debug_path_policy", False):
        return
    if getattr(args, "ghsa", None) is not None and not str(args.ghsa).strip():
        parser.error("--ghsa path must not be empty or whitespace.")
    if getattr(args, "osv", None) is not None and not str(args.osv).strip():
        parser.error("--osv path must not be empty or whitespace.")
    if getattr(args, "nvd_source", None) is not None and not str(args.nvd_source).strip():
        parser.error("--nvd path must not be empty or whitespace.")
    if getattr(args, "vulncheck_kev", None) is not None:
        vc_path = str(args.vulncheck_kev).strip()
        if not vc_path or "\x00" in vc_path:
            parser.error("--vulncheck-kev path must not be empty or whitespace.")
        args.vulncheck_kev = vc_path
    if getattr(args, "euvd", None) is not None:
        euvd_path = str(args.euvd).strip()
        if not euvd_path or "\x00" in euvd_path:
            parser.error("--euvd path must not be empty or whitespace.")
        args.euvd = euvd_path
    if getattr(args, "vulncheck_token_env", None) is not None:
        env_name = str(args.vulncheck_token_env).strip()
        if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
            parser.error("--vulncheck-token-env must be a valid environment variable name (never a raw credential).")
        args.vulncheck_token_env = env_name
    if args.action == "status":
        if getattr(args, "vulncheck_kev", None) or getattr(args, "euvd", None):
            parser.error("--vulncheck-kev and --euvd are only supported with 'vpp intel sync' / 'vpp intel refresh'.")
        if getattr(args, "vulncheck_online", False) or getattr(args, "euvd_online", False):
            parser.error("--vulncheck-online and --euvd-online are only supported with 'vpp intel sync' / 'vpp intel refresh'.")
    else:
        if getattr(args, "vulncheck_kev", None) and getattr(args, "vulncheck_online", False):
            parser.error("--vulncheck-kev cannot be combined with --vulncheck-online.")
        if getattr(args, "euvd", None) and getattr(args, "euvd_online", False):
            parser.error("--euvd cannot be combined with --euvd-online.")
    if getattr(args, "json_output", False) and args.action != "status":
        parser.error("--json is only supported with 'vpp intel status'.")
    if getattr(args, "years", None) is not None:
        if args.action != "sync":
            parser.error("--years is only supported with 'vpp intel sync' (e.g. vpp intel sync --feed nvd --years 2021-2026).")
        if args.feed not in ("all", "nvd"):
            parser.error(f"--years only applies to NVD feeds (--feed nvd or --feed all), not --feed {args.feed}.")
        try:
            args.years = _validate_years_spec(args.years)
        except ValueError as exc:
            parser.error(str(exc))


def get_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    parser, subparsers_map = build_parser()

    try:
        rewritten, is_legacy_demo = _preprocess_legacy_argv(raw_argv)
    except _LegacyArgError as exc:
        parser.error(str(exc))

    rewritten_pre_sep = rewritten[: rewritten.index("--")] if "--" in rewritten else rewritten
    if "--debug-path-policy" in rewritten_pre_sep and not any(t in ("-h", "--help") for t in rewritten_pre_sep):
        def _relax_for_debug(subp: argparse.ArgumentParser) -> None:
            for action in subp._actions:
                if getattr(action, "required", False):
                    action.required = False
                if isinstance(action, argparse._SubParsersAction):
                    for nested in (action.choices or {}).values():
                        if isinstance(nested, argparse.ArgumentParser):
                            _relax_for_debug(nested)
                    continue
                if not action.option_strings and action.nargs is None:
                    action.nargs = "?"
                    action.default = None

        for subparser in subparsers_map.values():
            _relax_for_debug(subparser)

    args = parser.parse_args(rewritten)

    if getattr(args, "enforce_root_read", False) and not getattr(args, "portable", False) and not _env_is_portable():
        print(
            "[WARNING] --enforce-root-read without --portable (-P) restricts reads to the OS user data "
            "directory; pass --portable (-P) to allow reading files under the current working directory.",
            file=sys.stderr,
        )

    def _validate_non_empty_cli_path(
        subp: argparse.ArgumentParser,
        attr_name: str,
        flag_name: str,
    ) -> None:
        raw_val = getattr(args, attr_name, None)
        if raw_val is not None:
            cleaned = str(raw_val).strip()
            if not cleaned or "\x00" in cleaned:
                subp.error(f"{flag_name} must be a non-empty path without NUL bytes.")
            setattr(args, attr_name, Path(cleaned) if isinstance(raw_val, Path) else cleaned)

    if args.command == "scan":
        _validate_scan_args(subparsers_map["scan"], args)
    elif args.command == "diff":
        if not getattr(args, "debug_path_policy", False):
            diff_subp = subparsers_map["diff"]
            base_opt = getattr(args, "base_opt", None)
            target_opt = getattr(args, "target_opt", None)
            if args.base is not None and base_opt is not None:
                diff_subp.error("Cannot specify both positional base and --base.")
            if args.target is not None and target_opt is not None:
                diff_subp.error("Cannot specify both positional target and --target.")
            if args.base is None and base_opt is not None:
                args.base = base_opt
            if args.target is None and target_opt is not None:
                args.target = target_opt
            for attr_name, flag_name in (
                ("base", "--base"),
                ("target", "--target"),
                ("db", "--db"),
                ("decisions", "--decisions"),
                ("assets", "--assets"),
                ("output_pr_comment", "--output-pr-comment"),
                ("output_md", "--output-md"),
                ("output_json", "--output-json"),
                ("template_dir", "--template-dir"),
            ):
                _validate_non_empty_cli_path(diff_subp, attr_name, flag_name)
            if getattr(args, "handoff_hmac_env", None) is not None:
                env_name = str(args.handoff_hmac_env).strip()
                if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
                    diff_subp.error("--handoff-hmac-env must be a valid environment variable name.")
                args.handoff_hmac_env = env_name
            if getattr(args, "verify_handoff", None) is not None:
                cleaned_refs: list[str] = []
                for ref in args.verify_handoff:
                    ref_s = str(ref or "").strip()
                    if not ref_s or "\x00" in ref_s:
                        diff_subp.error("--verify-handoff requires a non-empty handoff ID or file path.")
                    cleaned_refs.append(ref_s)
                args.verify_handoff = cleaned_refs
    elif args.command == "export":
        _validate_export_args(subparsers_map["export"], args)
    elif args.command == "intel":
        _validate_intel_args(subparsers_map["intel"], args)
    elif args.command == "ui":
        if not getattr(args, "debug_path_policy", False):
            ui_subp = subparsers_map["ui"]
            for attr_name, flag_name in (
                ("db", "--db"),
                ("decisions", "--decisions"),
                ("assets", "--assets"),
                ("output_dir", "--output-dir"),
                ("template_dir", "--template-dir"),
            ):
                _validate_non_empty_cli_path(ui_subp, attr_name, flag_name)
    elif args.command == "ml":
        if not getattr(args, "debug_path_policy", False):
            ml_subp = subparsers_map["ml"]
            for attr_name, flag_name in (
                ("db", "--db"),
                ("corpus", "--corpus"),
                ("output", "--output"),
                ("model_dir", "--model-dir"),
                ("model", "--model"),
            ):
                _validate_non_empty_cli_path(ml_subp, attr_name, flag_name)
    elif args.command == "mcp":
        if not getattr(args, "debug_path_policy", False):
            mcp_subp = subparsers_map["mcp"]
            if args.port < 0 or args.port > 65535:
                mcp_subp.error("--port must be between 0 and 65535.")
            for attr_name, flag_name in (
                ("db", "--db"),
                ("decisions", "--decisions"),
                ("assets", "--assets"),
                ("workspace_root", "--workspace-root"),
            ):
                _validate_non_empty_cli_path(mcp_subp, attr_name, flag_name)
            if getattr(args, "mcp_scopes", None) is not None:
                from vulnparse_pin.mcp.tools import parse_mcp_scopes

                try:
                    parse_mcp_scopes(args.mcp_scopes, allow_write=bool(args.allow_write))
                except ValueError as exc:
                    mcp_subp.error(str(exc))
                args.mcp_scopes = str(args.mcp_scopes).strip()
    elif args.command == "gui":
        if not getattr(args, "debug_path_policy", False):
            gui_subp = subparsers_map["gui"]
            if args.port < 0 or args.port > 65535:
                gui_subp.error("--port must be between 0 and 65535.")
            for attr_name, flag_name in (
                ("db", "--db"),
                ("decisions", "--decisions"),
                ("assets", "--assets"),
                ("workspace_root", "--workspace-root"),
                ("template_dir", "--template-dir"),
            ):
                _validate_non_empty_cli_path(gui_subp, attr_name, flag_name)
    elif args.command == "simulate":
        if not getattr(args, "debug_path_policy", False):
            sim_subp = subparsers_map["simulate"]
            if args.top is not None and (args.top < 1 or args.top > 500):
                sim_subp.error("--top must be between 1 and 500.")
            if args.target_risk_pct is not None and (
                not math.isfinite(args.target_risk_pct) or not (0.0 < args.target_risk_pct <= 100.0)
            ):
                sim_subp.error("--target-risk-pct must be in (0.0, 100.0].")
            if args.target_risk_pct is not None and args.goal != "risk-pct":
                sim_subp.error("--target-risk-pct requires --goal risk-pct.")
            for attr_name, flag_name in (
                ("db", "--db"),
                ("output_md", "--output-md"),
                ("output_json", "--output-json"),
                ("output_html", "--output-html"),
            ):
                _validate_non_empty_cli_path(sim_subp, attr_name, flag_name)
    elif args.command == "assets":
        if not getattr(args, "debug_path_policy", False):
            assets_subp = subparsers_map["assets"]
            if args.action == "compile" and not args.inputs:
                assets_subp.error("'vpp assets compile' requires at least one input export file.")
            if args.action in ("audit", "bootstrap") and args.inputs:
                assets_subp.error(
                    f"'vpp assets {args.action}' does not accept positional input files (use --db and optional --assets)."
                )
            for attr_name, flag_name in (
                ("db", "--db"),
                ("assets", "--assets"),
                ("merge", "--merge"),
                ("output", "--output"),
                ("output_md", "--output-md"),
            ):
                _validate_non_empty_cli_path(assets_subp, attr_name, flag_name)
            cleaned_inputs: list[str] = []
            for raw_inp in args.inputs or []:
                inp_s = str(raw_inp).strip()
                if not inp_s or "\x00" in inp_s:
                    assets_subp.error("Input export paths must be non-empty paths without NUL bytes.")
                cleaned_inputs.append(inp_s)
            if args.inputs:
                args.inputs = cleaned_inputs
            for raw_map in args.column_map or []:
                if "=" not in str(raw_map) or not str(raw_map).split("=", 1)[0].strip() or not str(raw_map).split("=", 1)[1].strip():
                    assets_subp.error(
                        f"Invalid --column-map '{raw_map}': expected FIELD=HEADER."
                    )
    elif args.command == "demo":
        if getattr(args, "gui", False) and getattr(args, "no_ui", False):
            subparsers_map["demo"].error("--gui cannot be combined with --no-ui.")
        if is_legacy_demo:
            demo_openvas_path, demo_nmap_path = _resolve_demo_inputs()
            if demo_openvas_path is None or demo_nmap_path is None:
                subparsers_map["demo"].error(
                    "--demo: required demo samples not found. Expected OpenVAS fixture at "
                    "packaged resource 'openvas_updated_test.xml' and packaged Nmap context "
                    "sample 'base_test_nmap.xml'."
                )
            if not os.access(demo_openvas_path, os.R_OK):
                subparsers_map["demo"].error(f"--demo: OpenVAS sample file is not readable: {demo_openvas_path}")
            if not os.access(demo_nmap_path, os.R_OK):
                subparsers_map["demo"].error(f"--demo: Nmap sample file is not readable: {demo_nmap_path}")

            args.demo = True
            args.file = demo_openvas_path
            args.nmap_ctx = demo_nmap_path
            args.ghsa = "online"
            args.ghsa_budget = 25
            args.output_all = "demo_output"
            args.output_runmanifest = "demo_runmanifest.json"
            args._legacy_demo = True
    elif args.command == "defer":
        defer_subp = subparsers_map["defer"]
        if args.max_epss is not None and (not math.isfinite(args.max_epss) or not (0.0 <= args.max_epss <= 1.0)):
            defer_subp.error("--max-epss must be between 0.0 and 1.0")
        if args.max_epss_percentile is not None and (
            not math.isfinite(args.max_epss_percentile) or not (0.0 <= args.max_epss_percentile <= 1.0)
        ):
            defer_subp.error("--max-epss-percentile must be between 0.0 and 1.0")
        if args.max_cvss is not None and (not math.isfinite(args.max_cvss) or not (0.0 <= args.max_cvss <= 10.0)):
            defer_subp.error("--max-cvss must be between 0.0 and 10.0")
        _validate_non_empty_cli_path(defer_subp, "decisions", "--decisions")
        _validate_non_empty_cli_path(defer_subp, "db", "--db")
        _validate_non_empty_cli_path(defer_subp, "triage_manifest", "--triage-manifest")
        if getattr(args, "asset_id", None) is not None:
            aid_clean = str(args.asset_id).strip()
            if not aid_clean or "\x00" in aid_clean:
                defer_subp.error("--asset-id must be a non-empty asset identifier without NUL bytes.")
            args.asset_id = aid_clean
        if getattr(args, "triage_hmac_env", None) is not None:
            env_name = str(args.triage_hmac_env).strip()
            if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
                defer_subp.error("--triage-hmac-env must be a valid environment variable name.")
            args.triage_hmac_env = env_name
        if getattr(args, "output_fragment", None) is not None:
            out_frag = str(args.output_fragment).strip()
            if not out_frag or "\x00" in out_frag:
                defer_subp.error("--output-fragment must be a non-empty path without NUL bytes.")
            args.output_fragment = out_frag
        if getattr(args, "fragment_dir", None) is not None:
            frag_dir = str(args.fragment_dir).strip()
            if not frag_dir or "\x00" in frag_dir:
                defer_subp.error("--fragment-dir must be a non-empty directory path without NUL bytes.")
            args.fragment_dir = frag_dir
        if getattr(args, "output_fragment", None) and getattr(args, "fragment_dir", None):
            defer_subp.error("--output-fragment and --fragment-dir are mutually exclusive.")
        if getattr(args, "expected_sha256", None) is not None:
            exp_sha = str(args.expected_sha256).strip()
            if not exp_sha or "\x00" in exp_sha or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in exp_sha):
                defer_subp.error(
                    "--expected-sha256 must be a 64-character hex SHA-256 digest (optional 'sha256:' prefix)."
                )
            cleaned_sha = exp_sha[7:] if exp_sha.lower().startswith("sha256:") else exp_sha
            if not re.fullmatch(r"[0-9a-fA-F]{64}", cleaned_sha):
                defer_subp.error(
                    "--expected-sha256 must be a 64-character hex SHA-256 digest (optional 'sha256:' prefix)."
                )
            args.expected_sha256 = f"sha256:{cleaned_sha.lower()}"
    elif args.command == "verify":
        if not getattr(args, "debug_path_policy", False):
            verify_subp = subparsers_map["verify"]
            if getattr(args, "triage_hmac_env", None) is not None:
                env_name = str(args.triage_hmac_env).strip()
                if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
                    verify_subp.error("--triage-hmac-env must be a valid environment variable name.")
                args.triage_hmac_env = env_name
    elif args.command == "triage":
        if not getattr(args, "debug_path_policy", False):
            triage_subp = subparsers_map["triage"]
            t_act = getattr(args, "triage_action", None)
            if t_act == "plan":
                for attr_name, flag_name in (
                    ("db", "--db"),
                    ("output_dir", "--output-dir"),
                    ("collection_workspace", "--collection-workspace"),
                    ("handoff", "--handoff"),
                    ("playbook_dir", "--playbook-dir"),
                ):
                    _validate_non_empty_cli_path(triage_subp, attr_name, flag_name)
                if args.min_free_mb < 1 or args.min_free_mb > 1_048_576:
                    triage_subp.error("--min-free-mb must be between 1 and 1048576.")
                if args.max_artifact_mb < 1 or args.max_artifact_mb > 4096:
                    triage_subp.error("--max-artifact-mb must be between 1 and 4096.")
                if args.max_bundle_mb < 1 or args.max_bundle_mb > 16_384:
                    triage_subp.error("--max-bundle-mb must be between 1 and 16384.")
                if args.max_artifact_mb > args.max_bundle_mb:
                    triage_subp.error("--max-artifact-mb must not exceed --max-bundle-mb.")
                if getattr(args, "cves", None):
                    cleaned_cves: list[str] = []
                    for c_raw in args.cves:
                        c_s = str(c_raw or "").strip()
                        if not c_s or "\x00" in c_s:
                            triage_subp.error("--cve must be a non-empty CVE identifier.")
                        cleaned_cves.append(c_s)
                    args.cves = cleaned_cves
                if getattr(args, "assets", None):
                    cleaned_assets: list[str] = []
                    for a_raw in args.assets:
                        a_s = str(a_raw or "").strip()
                        if not a_s or "\x00" in a_s:
                            triage_subp.error("--asset must be a non-empty asset selector.")
                        cleaned_assets.append(a_s)
                    args.assets = cleaned_assets
            elif t_act == "pack":
                for attr_name, flag_name in (
                    ("plan", "--plan"),
                    ("artifacts_dir", "--artifacts-dir"),
                    ("output_dir", "--output-dir"),
                    ("archive", "--archive"),
                    ("playbook_dir", "--playbook-dir"),
                    ("db", "--db"),
                    ("emit_decision_fragment", "--emit-decision-fragment"),
                ):
                    _validate_non_empty_cli_path(triage_subp, attr_name, flag_name)
                if getattr(args, "triage_hmac_env", None) is not None:
                    env_name = str(args.triage_hmac_env).strip()
                    if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
                        triage_subp.error("--triage-hmac-env must be a valid environment variable name.")
                    args.triage_hmac_env = env_name
            elif t_act == "verify":
                for attr_name, flag_name in (
                    ("target", "target"),
                    ("db", "--db"),
                ):
                    _validate_non_empty_cli_path(triage_subp, attr_name, flag_name)
                if getattr(args, "triage_hmac_env", None) is not None:
                    env_name = str(args.triage_hmac_env).strip()
                    if not env_name or not _ENV_VAR_NAME_RE.fullmatch(env_name):
                        triage_subp.error("--triage-hmac-env must be a valid environment variable name.")
                    args.triage_hmac_env = env_name

    return args
