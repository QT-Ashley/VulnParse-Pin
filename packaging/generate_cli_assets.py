# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Generate deterministic man pages and shell completions from VulnParse-Pin's CLI parser.

Runs with pure Python stdlib only (no third-party runtime dependencies).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MAN_DATE = "2026-12-10"
DEFAULT_PROGS: tuple[str, ...] = ("vpp", "vulnparse-pin")

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_LINEBREAK_RE = re.compile(r"[\r\n\t\u2028\u2029]+")
_WHITESPACE_RE = re.compile(r"\s+")
_SAFE_INLINE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:@/+-]+$")
_SAFE_SH_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_OCTAL_MODE_DESTS = frozenset({"file_mode", "dir_mode"})

_PATH_METAVARS = frozenset({
    "PATH",
    "FILE",
    "DIR",
    "PATH_OR_URL",
    "[PATH|online]",
    "BASENAME",
})
_DIR_METAVARS = frozenset({"DIR"})

_EXACT_DIR_OPTIONS = frozenset({
    "--output-dir",
    "--template-dir",
    "--workspace-root",
    "--model-dir",
    "--fragment-dir",
    "--collection-workspace",
    "--playbook-dir",
    "--artifacts-dir",
})
_EXACT_FILE_OPTIONS = frozenset({
    "--file",
    "-f",
    "--db",
    "--assets",
    "--decisions",
    "--output",
    "-o",
    "--output-all",
    "--output_all",
    "--output-fragment",
    "--log-file",
    "--corpus",
    "--exploit-db",
    "--kev-feed",
    "--kev",
    "--epss-feed",
    "--epss",
    "--nvd",
    "--nvd-source",
    "--osv",
    "--ghsa",
    "--vulncheck-kev",
    "--euvd",
    "--vex",
    "--verify-handoff",
    "--base",
    "--target",
    "--nmap",
    "--nmap-ctx",
    "--merge",
    "--verify-runmanifest",
    "--plan",
    "--archive",
    "--triage-manifest",
    "--emit-decision-fragment",
})

_NO_VALUE_ACTION_TYPES = (
    argparse._StoreTrueAction,
    argparse._StoreFalseAction,
    argparse._StoreConstAction,
    argparse._AppendConstAction,
    argparse._CountAction,
    argparse._HelpAction,
    argparse._VersionAction,
    argparse.BooleanOptionalAction,
)


@dataclass(frozen=True)
class OptionSpec:
    option_strings: tuple[str, ...]
    dest: str
    help_text: str
    takes_value: bool
    choices: tuple[str, ...]
    default_display: str | None
    metavar: str
    required: bool
    is_path: bool
    is_dir: bool
    repeatable: bool


@dataclass(frozen=True)
class PositionalSpec:
    dest: str
    metavar: str
    help_text: str
    choices: tuple[str, ...]
    default_display: str | None
    optional: bool
    variadic: bool


@dataclass(frozen=True)
class SubcommandSpec:
    name: str
    help_text: str
    positionals: tuple[PositionalSpec, ...]
    nested_commands: tuple[str, ...]
    nested_subparsers: tuple["SubcommandSpec", ...]
    options: tuple[OptionSpec, ...]


@dataclass(frozen=True)
class CliSpec:
    prog: str
    version: str
    description: str
    global_options: tuple[OptionSpec, ...]
    subcommands: tuple[SubcommandSpec, ...]


def _ensure_src_importable() -> None:
    src_dir = REPO_ROOT / "src"
    if src_dir.is_dir():
        src_str = str(src_dir)
        if src_str not in sys.path:
            sys.path.insert(0, src_str)


def _load_default_parser(
    prog: str = "vpp",
) -> tuple[argparse.ArgumentParser, dict[str, argparse.ArgumentParser], str]:
    _ensure_src_importable()
    from vulnparse_pin import __version__
    from vulnparse_pin.cli.args import build_parser

    parser, subparsers = build_parser(prog=prog)
    return parser, subparsers, __version__


def _sanitize_text(raw: Any) -> str:
    """Strip control characters, unescape argparse '%%', and collapse line breaks safely."""
    if raw is None:
        return ""
    text = str(raw)
    if "%%" in text:
        text = text.replace("%%", "%")
    text = _LINEBREAK_RE.sub(" ", text)
    text = _CONTROL_RE.sub("", text)
    text = _WHITESPACE_RE.sub(" ", text)
    return text.strip()


def _sanitize_token(raw: Any) -> str:
    """Strip ASCII/C1 control characters and line breaks from an option/choice token."""
    text = str(raw)
    text = _LINEBREAK_RE.sub("", text)
    text = _CONTROL_RE.sub("", text)
    return text


def _format_default(action: argparse.Action) -> str | None:
    if isinstance(action, (argparse._HelpAction, argparse._VersionAction)):
        return None
    default = action.default
    if default is None or default is argparse.SUPPRESS:
        return None
    if action.dest in _OCTAL_MODE_DESTS and isinstance(default, int) and not isinstance(default, bool):
        return f"0o{default:03o}"
    if isinstance(default, bool):
        return "enabled" if default else "disabled"
    if isinstance(default, (list, tuple)):
        if not default:
            return None
        return ", ".join(_sanitize_text(item) for item in default)
    return _sanitize_text(default)


def _format_metavar(action: argparse.Action, choices: tuple[str, ...], takes_value: bool) -> str:
    if not takes_value:
        return ""
    if action.metavar is not None:
        if isinstance(action.metavar, tuple):
            return " ".join(_sanitize_token(m) for m in action.metavar)
        return _sanitize_token(action.metavar)
    if choices:
        return "{" + "|".join(choices) + "}"
    return _sanitize_token(action.dest).upper()


def _is_path_option(action: argparse.Action, metavar: str) -> tuple[bool, bool]:
    if metavar in _DIR_METAVARS:
        return True, True
    if metavar in _PATH_METAVARS:
        return True, False
    type_name = getattr(action.type, "__name__", "")
    if type_name in {"valid_input_file", "valid_existing_path", "valid_nmap_adapter_file"}:
        return True, False
    for opt in action.option_strings:
        if opt in _EXACT_DIR_OPTIONS:
            return True, True
        if opt in _EXACT_FILE_OPTIONS:
            return True, False
        if opt.startswith("--output-"):
            is_dir = opt.endswith("-dir")
            return True, is_dir
    return False, False


def _extract_option_spec(action: argparse.Action) -> OptionSpec:
    takes_value = not (isinstance(action, _NO_VALUE_ACTION_TYPES) or action.nargs == 0)
    choices = tuple(_sanitize_token(c) for c in action.choices) if action.choices else ()
    metavar = _format_metavar(action, choices, takes_value)
    is_path, is_dir = _is_path_option(action, metavar) if takes_value else (False, False)
    opt_strings = tuple(_sanitize_token(opt) for opt in action.option_strings if _sanitize_token(opt))
    help_text = _sanitize_text(action.help) if action.help is not argparse.SUPPRESS else ""
    return OptionSpec(
        option_strings=opt_strings,
        dest=_sanitize_token(action.dest),
        help_text=help_text,
        takes_value=takes_value,
        choices=choices,
        default_display=_format_default(action),
        metavar=metavar,
        required=bool(getattr(action, "required", False)),
        is_path=is_path,
        is_dir=is_dir,
        repeatable=isinstance(action, argparse._AppendAction),
    )


def _extract_positional_spec(action: argparse.Action) -> PositionalSpec:
    choices = tuple(_sanitize_token(c) for c in action.choices) if action.choices else ()
    if action.metavar is not None:
        metavar = _sanitize_token(action.metavar)
    elif choices:
        metavar = "{" + "|".join(choices) + "}"
    else:
        metavar = _sanitize_token(action.dest).upper()
    optional = action.nargs in (argparse.OPTIONAL, argparse.ZERO_OR_MORE)
    variadic = action.nargs in (argparse.ZERO_OR_MORE, argparse.ONE_OR_MORE)
    help_text = _sanitize_text(action.help) if action.help is not argparse.SUPPRESS else ""
    return PositionalSpec(
        dest=_sanitize_token(action.dest),
        metavar=metavar,
        help_text=help_text,
        choices=choices,
        default_display=_format_default(action),
        optional=optional,
        variadic=variadic,
    )


def _discover_subparsers(
    parser: argparse.ArgumentParser,
    explicit_subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
) -> tuple[dict[str, argparse.ArgumentParser], dict[str, str]]:
    help_map: dict[str, str] = {}
    discovered: dict[str, argparse.ArgumentParser] = {}
    for action in getattr(parser, "_actions", ()):
        if isinstance(action, argparse._SubParsersAction):
            for choice_action in getattr(action, "_choices_actions", ()):
                help_map[_sanitize_token(choice_action.dest)] = _sanitize_text(choice_action.help)
            if isinstance(action.choices, Mapping):
                for name, subparser in action.choices.items():
                    if isinstance(subparser, argparse.ArgumentParser):
                        discovered[_sanitize_token(name)] = subparser
    if explicit_subparsers is not None:
        ordered: dict[str, argparse.ArgumentParser] = {}
        for name, subparser in explicit_subparsers.items():
            ordered[_sanitize_token(name)] = subparser
        return ordered, help_map
    return discovered, help_map


def _extract_subcommand_spec(
    name: str,
    subparser: argparse.ArgumentParser,
    help_override: str,
) -> SubcommandSpec:
    options: list[OptionSpec] = []
    positionals: list[PositionalSpec] = []
    nested_subparser_specs: list[SubcommandSpec] = []

    nested_map, nested_help = _discover_subparsers(subparser)
    for nested_name, nested_parser in nested_map.items():
        nested_subparser_specs.append(
            _extract_subcommand_spec(nested_name, nested_parser, nested_help.get(nested_name, ""))
        )

    for action in getattr(subparser, "_actions", ()):
        if isinstance(action, argparse._SubParsersAction):
            continue
        if action.option_strings:
            options.append(_extract_option_spec(action))
        else:
            positionals.append(_extract_positional_spec(action))

    nested_names: list[str] = [ns.name for ns in nested_subparser_specs]
    if not nested_names and positionals and positionals[0].choices:
        nested_names.extend(positionals[0].choices)

    help_text = help_override or _sanitize_text(subparser.description)
    return SubcommandSpec(
        name=_sanitize_token(name),
        help_text=help_text,
        positionals=tuple(positionals),
        nested_commands=tuple(nested_names),
        nested_subparsers=tuple(nested_subparser_specs),
        options=tuple(options),
    )


def extract_cli_spec(
    parser: argparse.ArgumentParser | None = None,
    subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
    *,
    version: str | None = None,
    prog: str | None = None,
) -> CliSpec:
    """Introspect an argparse CLI tree into a sanitized, immutable CliSpec."""
    resolved_version = version
    if parser is None:
        parser, default_subs, pkg_version = _load_default_parser(prog=prog or "vpp")
        if subparsers is None:
            subparsers = default_subs
        if resolved_version is None:
            resolved_version = pkg_version
    elif resolved_version is None:
        try:
            _ensure_src_importable()
            from vulnparse_pin import __version__ as pkg_version

            resolved_version = pkg_version
        except Exception:
            resolved_version = "0.0.0"

    sub_map, sub_help_map = _discover_subparsers(parser, subparsers)
    global_opts: list[OptionSpec] = []
    for action in getattr(parser, "_actions", ()):
        if isinstance(action, argparse._SubParsersAction):
            continue
        if action.option_strings:
            global_opts.append(_extract_option_spec(action))

    sub_specs = tuple(
        _extract_subcommand_spec(name, sp, sub_help_map.get(name, ""))
        for name, sp in sub_map.items()
    )

    resolved_prog = prog if prog is not None else (parser.prog or "vpp")
    return CliSpec(
        prog=_sanitize_token(resolved_prog),
        version=_sanitize_token(resolved_version),
        description=_sanitize_text(parser.description),
        global_options=tuple(global_opts),
        subcommands=sub_specs,
    )


def _resolve_release_date(release_date: str | None = None) -> str:
    if release_date is not None:
        cleaned = _sanitize_text(release_date)
        if cleaned:
            return cleaned
    epoch_raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch_raw.isdigit():
        return datetime.fromtimestamp(int(epoch_raw), tz=timezone.utc).strftime("%Y-%m-%d")
    return DEFAULT_MAN_DATE


# ---------------------------------------------------------------------------
# Man page renderer (troff / groff)
# ---------------------------------------------------------------------------


def escape_roff(raw: Any) -> str:
    """Escape arbitrary text safely for groff/troff man pages.

    Strips control chars/newlines, escapes backslashes and hyphens, and neutralizes
    leading '.' or "'" control characters with '\\&' so macro injection is impossible.
    """
    text = _sanitize_text(raw)
    if not text:
        return ""
    text = text.replace("\\", r"\e")
    text = text.replace("-", r"\-")
    text = text.replace("/", r"/\:")
    text = text.replace("|", r"|\:")
    text = text.replace("_", r"_\:")
    if text.startswith((".", "'")):
        text = r"\&" + text
    return text


def _escape_roff_quoted(raw: Any) -> str:
    """Escape text for double-quoted roff macro arguments such as .TH."""
    text = escape_roff(raw)
    return text.replace('"', r"\(dq")


def _format_roff_option_header(opt: OptionSpec) -> str:
    parts: list[str] = []
    for flag in opt.option_strings:
        escaped_flag = escape_roff(flag)
        if opt.takes_value and opt.metavar:
            parts.append(f"\\fB{escaped_flag}\\fR \\fI{escape_roff(opt.metavar)}\\fR")
        else:
            parts.append(f"\\fB{escaped_flag}\\fR")
    return ", ".join(parts)


def _format_roff_option_body(opt: OptionSpec) -> str:
    segments: list[str] = []
    if opt.help_text:
        segments.append(escape_roff(opt.help_text))
    if opt.choices:
        joined = ", ".join(escape_roff(c) for c in opt.choices)
        segments.append(f"Choices: {joined}.")
    if opt.default_display is not None and f"(default: {opt.default_display})" not in opt.help_text:
        segments.append(f"(default: {escape_roff(opt.default_display)})")
    if opt.required:
        segments.append("[required]")
    if opt.repeatable:
        segments.append("[repeatable]")
    body = " ".join(segments) if segments else "No description available."
    if body.startswith((".", "'")):
        body = r"\&" + body
    return body


def _find_common_options(subcommands: tuple[SubcommandSpec, ...]) -> tuple[OptionSpec, ...]:
    """Identify identical options present on every subcommand (when >=2 subcommands exist)."""
    if len(subcommands) < 2:
        return ()
    common_keys: set[tuple[tuple[str, ...], str, str | None, tuple[str, ...]]] | None = None
    for sub in subcommands:
        sub_keys = {
            (o.option_strings, o.dest, o.default_display, o.choices)
            for o in sub.options
            if o.dest != "help"
        }
        common_keys = sub_keys if common_keys is None else (common_keys & sub_keys)
    if not common_keys:
        return ()
    return tuple(
        o
        for o in subcommands[0].options
        if (o.option_strings, o.dest, o.default_display, o.choices) in common_keys
    )


def _format_subcommand_synopsis(prog: str, sub: SubcommandSpec) -> str:
    parts = [f"\\fB{escape_roff(prog)}\\fR", f"\\fB{escape_roff(sub.name)}\\fR"]
    if sub.nested_subparsers:
        nested_choices = r"|\:".join(escape_roff(ns.name) for ns in sub.nested_subparsers)
        parts.append(f"\\fB{{{nested_choices}}}\\fR")
    for pos in sub.positionals:
        mv = escape_roff(pos.metavar)
        suffix = "..." if pos.variadic else ""
        if pos.optional:
            parts.append(f"[\\fI{mv}\\fR{suffix}]")
        else:
            parts.append(f"\\fI{mv}\\fR{suffix}")
    parts.append("[\\fIOPTIONS\\fR]")
    return " ".join(parts)


def render_man_page(
    parser: argparse.ArgumentParser | None = None,
    subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
    *,
    version: str | None = None,
    prog: str | None = None,
    aliases: Sequence[str] | None = None,
    release_date: str | None = None,
) -> str:
    """Render the full troff/groff man page from parser introspection."""
    spec = extract_cli_spec(parser, subparsers, version=version, prog=prog)
    man_date = _resolve_release_date(release_date)
    title = _escape_roff_quoted(spec.prog.upper())
    header_ver = _escape_roff_quoted(f"VulnParse-Pin {spec.version}")
    if aliases is None:
        alias_list: tuple[str, ...] = ("vulnparse-pin",) if spec.prog == "vpp" else ()
    else:
        alias_list = tuple(_sanitize_token(a) for a in aliases if _sanitize_token(a) and _sanitize_token(a) != spec.prog)

    common_opts = _find_common_options(spec.subcommands)
    common_key_set = {
        (o.option_strings, o.dest, o.default_display, o.choices) for o in common_opts
    }

    name_entries = ", ".join([escape_roff(spec.prog), *(escape_roff(a) for a in alias_list)])
    lines: list[str] = [
        f'.\\" Generated by packaging/generate_cli_assets.py for VulnParse-Pin {escape_roff(spec.version)}',
        ".ds AD l",
        f'.TH {title} 1 "{_escape_roff_quoted(man_date)}" "{header_ver}" "User Commands"',
        ".ad l",
        ".nh",
        ".SH NAME",
        f"{name_entries} \\- offline vulnerability intelligence and decision support CLI",
        ".SH SYNOPSIS",
        f".B {escape_roff(spec.prog)}",
        "[\\fB\\-h\\fR | \\fB\\-\\-help\\fR] [\\fB\\-v\\fR | \\fB\\-\\-version\\fR]",
        ".br",
        f".B {escape_roff(spec.prog)}",
        "\\fICOMMAND\\fR [\\fIARGS\\fR...] [\\fIOPTIONS\\fR]",
    ]
    for alias in alias_list:
        lines.extend([
            ".br",
            f".B {escape_roff(alias)}",
            "\\fICOMMAND\\fR [\\fIARGS\\fR...] [\\fIOPTIONS\\fR]",
        ])
    lines.extend([
        ".SH DESCRIPTION",
        escape_roff(
            spec.description
            or "VulnParse-Pin (vpp) parses, enriches, prioritizes, diffs, simulates, and defends vulnerability triage decisions offline."
        ),
        ".PP",
        "All vulnerability triage decisions are persisted to a local DuckDB workspace (default: \\fI.vpp.db\\fR) "
        "and can be exported into audit\\-ready Decision Defense Dossiers, executive roadmaps, CSV/JSON views, "
        "or verified via hash\\-chained RunManifest ledgers.",
    ])

    if spec.global_options:
        lines.append(".SH GLOBAL OPTIONS")
        for opt in spec.global_options:
            lines.append(".TP")
            lines.append(_format_roff_option_header(opt))
            lines.append(_format_roff_option_body(opt))

    if common_opts:
        lines.append(".SH COMMON OPTIONS")
        lines.append("The following runtime, filesystem security, and portability options are available across all subcommands:")
        for opt in common_opts:
            lines.append(".TP")
            lines.append(_format_roff_option_header(opt))
            lines.append(_format_roff_option_body(opt))

    lines.append(".SH SUBCOMMANDS")
    for sub in spec.subcommands:
        lines.append(f".SS {escape_roff(sub.name)}")
        lines.append(_format_subcommand_synopsis(spec.prog, sub))
        if sub.help_text:
            lines.append(".PP")
            lines.append(escape_roff(sub.help_text))

        if sub.positionals:
            lines.append(".PP")
            lines.append("\\fBPositional Arguments:\\fR")
            for pos in sub.positionals:
                lines.append(".TP")
                lines.append(f"\\fI{escape_roff(pos.metavar)}\\fR")
                pos_parts: list[str] = []
                if pos.help_text:
                    pos_parts.append(escape_roff(pos.help_text))
                if pos.choices:
                    pos_parts.append(
                        "Allowed actions: "
                        + ", ".join(f"\\fB{escape_roff(c)}\\fR" for c in pos.choices)
                        + "."
                    )
                if pos.default_display is not None:
                    pos_parts.append(f"(default: {escape_roff(pos.default_display)})")
                pos_body = " ".join(pos_parts) if pos_parts else "Positional argument."
                if pos_body.startswith((".", "'")):
                    pos_body = r"\&" + pos_body
                lines.append(pos_body)

        for nested in sub.nested_subparsers:
            lines.append(".PP")
            lines.append(f"\\fBSubcommand: {escape_roff(sub.name)} {escape_roff(nested.name)}\\fR")
            if nested.help_text:
                lines.append(".br")
                lines.append(escape_roff(nested.help_text))
            for nopt in nested.options:
                if nopt.dest == "help":
                    continue
                lines.append(".TP")
                lines.append(_format_roff_option_header(nopt))
                lines.append(_format_roff_option_body(nopt))

        specific_opts = [
            o
            for o in sub.options
            if o.dest != "help"
            and (o.option_strings, o.dest, o.default_display, o.choices) not in common_key_set
        ]
        if specific_opts:
            lines.append(".PP")
            lines.append("\\fBOptions:\\fR")
            for opt in specific_opts:
                lines.append(".TP")
                lines.append(_format_roff_option_header(opt))
                lines.append(_format_roff_option_body(opt))

    lines.extend([
        ".SH EXIT CODES",
        ".TP",
        "\\fB0\\fR",
        "Command completed successfully (for CI policy gates such as \\fBvpp diff \\-\\-fail\\-on\\fR or "
        "\\fBvpp assets audit \\-\\-fail\\-on\\fR, no configured failure threshold was triggered).",
        ".TP",
        "\\fB1\\fR",
        "Operational, runtime, integrity, or path\\-policy error (unreadable input, symlink or allowed\\-root policy "
        "violation, RunManifest integrity verification failure, missing DuckDB workspace/run, or unexpected runtime failure).",
        ".TP",
        "\\fB2\\fR",
        "CLI usage or argument validation error, unconfirmed unsafe CSV override, or CI policy gate threshold triggered.",
        ".SH ENVIRONMENT",
        ".TP",
        "\\fBVULNPARSE_PIN_PORTABLE\\fR",
        "Set to \\fB1\\fR, \\fBtrue\\fR, \\fByes\\fR, or \\fBon\\fR to store configuration, caches, logs, "
        "and outputs under a local \\fI./data\\fR directory instead of OS user data directories.",
        ".TP",
        "\\fBVP_SQLITE_HMAC_KEY\\fR",
        "Optional HMAC secret used to verify integrity of local SQLite threat\\-intelligence caches.",
        ".TP",
        "\\fBVP_FEED_CACHE_HMAC_KEY\\fR",
        "Optional HMAC secret used to verify integrity of local threat\\-intelligence feed caches.",
        ".TP",
        "\\fBVP_MODEL_HMAC_KEY\\fR",
        "Optional HMAC secret required to authenticate signed offline ML model artifacts used by \\fBvpp ml\\fR.",
        ".TP",
        "\\fBVP_WEBHOOK_ALLOW_PRIVATE\\fR",
        "Opt\\-in override (\\fB1\\fR/\\fBtrue\\fR) permitting private\\-network webhook targets, which are "
        "blocked by default for SSRF defense.",
        ".SH EXAMPLES",
        ".TP",
        "Run the offline end\\-to\\-end demo without launching the interactive TUI:",
        ".B vpp demo \\-\\-no\\-ui",
        ".TP",
        "Ingest a scan offline and export all standard artifacts:",
        ".B vpp scan report.nessus \\-\\-offline \\-\\-output\\-all out/report",
        ".TP",
        "Compare two runs and fail CI if new CISA KEV findings appear:",
        ".B vpp diff run\\-base run\\-head \\-\\-fail\\-on kev",
        ".TP",
        "Compile an inventory CSV into assets.yaml and inspect threat\\-intel cache status:",
        ".B vpp assets compile cmdb.csv \\-o assets.yaml && vpp intel status \\-\\-json",
        ".TP",
        "Verify a hash\\-chained RunManifest ledger:",
        ".B vpp verify out/report_runmanifest.json",
    ])
    see_also_urls = (
        [
            "Website: https://vulnparse\\-pin.com",
            ".br",
            "Project documentation: https://vulnparse\\-pin.com/docs",
            ".br",
            "Source repository: https://github.com/QT\\-Ashley/VulnParse\\-Pin",
        ]
        if spec.prog in DEFAULT_PROGS
        else [
            "Source repository: https://github.com/QT\\-Ashley/VulnParse\\-Pin",
        ]
    )
    lines.extend([
        ".SH SEE ALSO",
        *(f".BR {escape_roff(alias)} (1)" for alias in alias_list),
        ".PP",
        *see_also_urls,
    ])
    return "\n".join(lines) + "\n"


def render_alias_man_page(target: str = "man1/vpp.1") -> str:
    """Render a standard roff .so alias page pointing vulnparse-pin(1) to vpp(1)."""
    clean_target = _sanitize_token(target)
    if not clean_target or ".." in clean_target or clean_target.startswith("/"):
        raise ValueError(f"Invalid man alias target: {target!r}")
    return f".so {clean_target}\n"


# ---------------------------------------------------------------------------
# Bash completion renderer (bash-completion v2, zero compgen -W eval)
# ---------------------------------------------------------------------------


def _bash_sq(raw: str) -> str:
    """Single-quote a literal string safely for Bash (immune to $(), ``, and $VAR)."""
    cleaned = _sanitize_token(raw)
    return "'" + cleaned.replace("'", r"'\''") + "'"


def _bash_case_pattern(tokens: Sequence[str]) -> str:
    return "|".join(_bash_sq(tok) for tok in tokens)


def _collect_subcommand_options(sub: SubcommandSpec) -> tuple[OptionSpec, ...]:
    """Return deduplicated options for a subcommand and any nested subparsers."""
    seen_flags: set[tuple[str, ...]] = set()
    merged: list[OptionSpec] = []
    for opt in sub.options:
        key = opt.option_strings
        if key not in seen_flags:
            seen_flags.add(key)
            merged.append(opt)
    for nested in sub.nested_subparsers:
        for opt in nested.options:
            key = opt.option_strings
            if key not in seen_flags:
                seen_flags.add(key)
                merged.append(opt)
    return tuple(merged)


def render_bash_completion(
    parser: argparse.ArgumentParser | None = None,
    subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
    *,
    progs: Sequence[str] = DEFAULT_PROGS,
) -> str:
    """Render a bash-completion v2 script supporting both vpp and vulnparse-pin."""
    spec = extract_cli_spec(parser, subparsers)
    valid_progs = [_sanitize_token(p) for p in progs if _sanitize_token(p)]
    if not valid_progs:
        raise ValueError("At least one program name is required for bash completion.")
    for p in valid_progs:
        if not _SAFE_SH_IDENT_RE.fullmatch(p):
            raise ValueError(f"Unsafe program name for bash completion: {p!r}")

    top_subcommands = [sub.name for sub in spec.subcommands]
    top_flags = [opt for o in spec.global_options for opt in o.option_strings]

    lines: list[str] = [
        "# SPDX-License-Identifier: Apache-2.0",
        "# Copyright 2025-2026 Quashawn Ashley",
        f"# Bash completion for {' and '.join(valid_progs)} (VulnParse-Pin {spec.version})",
        "# Generated automatically by packaging/generate_cli_assets.py",
        "",
        "_vpp_add_matches() {",
        '    local cur="$1"',
        "    shift",
        "    local cand",
        '    for cand in "$@"; do',
        '        if [[ "$cand" == "$cur"* ]]; then',
        '            COMPREPLY+=( "$cand" )',
        "        fi",
        "    done",
        "}",
        "",
        "_vpp_add_eq_matches() {",
        '    local prefix="$1"',
        '    local cur_val="$2"',
        "    shift 2",
        "    local cand",
        '    for cand in "$@"; do',
        '        if [[ "$cand" == "$cur_val"* ]]; then',
        '            COMPREPLY+=( "${prefix}${cand}" )',
        "        fi",
        "    done",
        "}",
        "",
        "_vpp_complete_files() {",
        '    local cur="$1"',
        "    local item",
        "    while IFS= read -r item; do",
        '        COMPREPLY+=( "$item" )',
        '    done < <(compgen -f -- "$cur")',
        "}",
        "",
        "_vpp_complete_dirs() {",
        '    local cur="$1"',
        "    local item",
        "    while IFS= read -r item; do",
        '        COMPREPLY+=( "$item" )',
        '    done < <(compgen -d -- "$cur")',
        "}",
        "",
        "_vpp_completions() {",
        "    local cur prev words cword",
        "    COMPREPLY=()",
        "    if declare -F _init_completion >/dev/null 2>&1; then",
        "        _init_completion -n = || return",
        "    else",
        '        cur="${COMP_WORDS[COMP_CWORD]}"',
        '        prev=""',
        "        if (( COMP_CWORD > 0 )); then",
        '            prev="${COMP_WORDS[COMP_CWORD-1]}"',
        "        fi",
        '        words=("${COMP_WORDS[@]}")',
        "        cword=$COMP_CWORD",
        "    fi",
        "",
        "    local -a top_commands=( " + " ".join(_bash_sq(c) for c in top_subcommands) + " )",
        "    local -a top_flags=( " + " ".join(_bash_sq(f) for f in top_flags) + " )",
        '    local cmd=""',
        "    local cmd_idx=0",
        "    local i word",
        "    for (( i=1; i < cword; i++ )); do",
        '        word="${words[i]}"',
        '        if [[ "$word" == "--" ]]; then',
        '            _vpp_complete_files "$cur"',
        "            return 0",
        "        fi",
        '        case "$word" in',
    ]

    if top_subcommands:
        lines.append(f"            {_bash_case_pattern(top_subcommands)})")
        lines.append('                cmd="$word"')
        lines.append("                cmd_idx=$i")
        lines.append("                break")
        lines.append("                ;;")
    lines.extend([
        "        esac",
        "    done",
        "",
        '    if [[ -z "$cmd" ]]; then',
        '        if [[ "$cur" == -* ]]; then',
        '            _vpp_add_matches "$cur" "${top_flags[@]}"',
        "        else",
        '            _vpp_add_matches "$cur" "${top_commands[@]}"',
        "        fi",
        "        return 0",
        "    fi",
        "",
        "    # Respect POSIX '--' end-of-options separator after subcommand",
        "    for (( i=cmd_idx+1; i < cword; i++ )); do",
        '        if [[ "${words[i]}" == "--" ]]; then',
        '            _vpp_complete_files "$cur"',
        "            return 0",
        "        fi",
        "    done",
        "",
        '    local eq_opt="" eq_val=""',
        '    if [[ "$cur" == --*=* ]]; then',
        '        eq_opt="${cur%%=*}"',
        '        eq_val="${cur#*=}"',
        "    fi",
        "",
        '    case "$cmd" in',
    ])

    for sub in spec.subcommands:
        all_flags: list[str] = []
        choice_opts: list[OptionSpec] = []
        file_flags: list[str] = []
        dir_flags: list[str] = []

        for opt in _collect_subcommand_options(sub):
            for flag in opt.option_strings:
                if flag not in all_flags:
                    all_flags.append(flag)
            if opt.choices:
                choice_opts.append(opt)
            elif opt.is_dir:
                dir_flags.extend(opt.option_strings)
            elif opt.is_path:
                file_flags.extend(opt.option_strings)

        lines.append(f"        {_bash_sq(sub.name)})")

        # Handle --flag=value completions for choice options
        eq_choice_opts = [
            (opt, [f for f in opt.option_strings if f.startswith("--")])
            for opt in choice_opts
            if any(f.startswith("--") for f in opt.option_strings)
        ]
        if eq_choice_opts:
            lines.append('            if [[ -n "$eq_opt" ]]; then')
            lines.append('                case "$eq_opt" in')
            for opt, long_flags in eq_choice_opts:
                vals = " ".join(_bash_sq(c) for c in opt.choices)
                lines.append(f"                    {_bash_case_pattern(long_flags)})")
                lines.append(f'                        _vpp_add_eq_matches "${{eq_opt}}=" "$eq_val" {vals}')
                lines.append("                        return 0")
                lines.append("                        ;;")
            lines.append("                esac")
            lines.append("            fi")

        # Handle prev flag value completions
        if choice_opts or dir_flags or file_flags:
            lines.append('            case "$prev" in')
            for opt in choice_opts:
                vals = " ".join(_bash_sq(c) for c in opt.choices)
                lines.append(f"                {_bash_case_pattern(opt.option_strings)})")
                lines.append(f'                    _vpp_add_matches "$cur" {vals}')
                lines.append("                    return 0")
                lines.append("                    ;;")
            if dir_flags:
                lines.append(f"                {_bash_case_pattern(dir_flags)})")
                lines.append('                    _vpp_complete_dirs "$cur"')
                lines.append("                    return 0")
                lines.append("                    ;;")
            if file_flags:
                lines.append(f"                {_bash_case_pattern(file_flags)})")
                lines.append('                    _vpp_complete_files "$cur"')
                lines.append("                    return 0")
                lines.append("                    ;;")
            lines.append("            esac")

        # Handle nested sub-subcommands (e.g., assets compile|audit|bootstrap, ml status|eval|..., intel status|sync)
        if sub.nested_commands:
            nested_vals = " ".join(_bash_sq(n) for n in sub.nested_commands)
            lines.extend([
                '            local has_nested=""',
                "            local j tok",
                "            for (( j=cmd_idx+1; j < cword; j++ )); do",
                '                tok="${words[j]}"',
                '                case "$tok" in',
                f"                    {_bash_case_pattern(sub.nested_commands)})",
                '                        has_nested="$tok"',
                "                        break",
                "                        ;;",
                "                esac",
                "            done",
                '            if [[ -z "$has_nested" && "$cur" != -* ]]; then',
                f'                _vpp_add_matches "$cur" {nested_vals}',
                "                return 0",
                "            fi",
            ])

        flag_literals = " ".join(_bash_sq(f) for f in all_flags)
        has_file_pos = any(not p.choices for p in sub.positionals)
        lines.append('            if [[ "$cur" == -* ]]; then')
        lines.append(f'                _vpp_add_matches "$cur" {flag_literals}')
        if has_file_pos:
            lines.append("            else")
            lines.append('                _vpp_complete_files "$cur"')
        else:
            lines.append("            else")
            lines.append(f'                _vpp_add_matches "$cur" {flag_literals}')
        lines.append("            fi")
        lines.append("            return 0")
        lines.append("            ;;")

    lines.extend([
        "    esac",
        "    return 0",
        "}",
        "",
        "complete -F _vpp_completions " + " ".join(valid_progs),
        "",
    ])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Zsh completion renderer (_vpp)
# ---------------------------------------------------------------------------


def _zsh_sq(raw: str) -> str:
    """Single-quote a string safely for Zsh."""
    cleaned = _sanitize_token(raw)
    return "'" + cleaned.replace("'", r"'\''") + "'"


def _zsh_escape_desc(raw: str) -> str:
    """Escape text for use inside zsh _arguments option[desc] and _describe specs."""
    text = _sanitize_text(raw)
    text = text.replace("\\", "\\\\")
    text = text.replace(":", "\\:")
    text = text.replace("[", "\\[")
    text = text.replace("]", "\\]")
    return text


def _zsh_escape_opt(raw: str) -> str:
    """Escape an option string for zsh _arguments."""
    text = _sanitize_token(raw)
    for ch in "\\:[]=+*":
        text = text.replace(ch, "\\" + ch)
    return text


def _zsh_choices_action(choices: Sequence[str]) -> str:
    """Build a safe zsh _arguments action for a choice list (immune to command substitution)."""
    clean_choices = [_sanitize_token(c) for c in choices if _sanitize_token(c)]
    if not clean_choices:
        return ""
    if all(_SAFE_INLINE_TOKEN_RE.fullmatch(c) for c in clean_choices):
        return "(" + " ".join(clean_choices) + ")"
    # Fallback for adversarial/metacharacter choices: invoke compadd with literal single-quoted words.
    quoted_words = " ".join(_zsh_sq(c) for c in clean_choices)
    return f" compadd -- {quoted_words}"


def _zsh_option_specs(opt: OptionSpec) -> list[str]:
    desc = _zsh_escape_desc(opt.help_text or opt.dest)
    value_suffix = ""
    if opt.takes_value:
        mv = _zsh_escape_desc(opt.metavar or opt.dest.upper())
        if opt.choices:
            action = _zsh_choices_action(opt.choices)
            value_suffix = f":{mv}:{action}"
        elif opt.is_dir:
            value_suffix = f":{mv}:_files -/"
        elif opt.is_path:
            value_suffix = f":{mv}:_files"
        else:
            value_suffix = f":{mv}:"

    specs: list[str] = []
    for flag in opt.option_strings:
        escaped_flag = _zsh_escape_opt(flag)
        if opt.repeatable:
            spec_str = f"*{escaped_flag}[{desc}]{value_suffix}"
        else:
            spec_str = f"{escaped_flag}[{desc}]{value_suffix}"
        specs.append(_zsh_sq(spec_str))
    return specs


def render_zsh_completion(
    parser: argparse.ArgumentParser | None = None,
    subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
    *,
    progs: Sequence[str] = DEFAULT_PROGS,
) -> str:
    """Render a zsh completion script (#compdef vpp vulnparse-pin)."""
    spec = extract_cli_spec(parser, subparsers)
    valid_progs = [_sanitize_token(p) for p in progs if _sanitize_token(p)]
    if not valid_progs:
        raise ValueError("At least one program name is required for zsh completion.")
    for p in valid_progs:
        if not _SAFE_SH_IDENT_RE.fullmatch(p):
            raise ValueError(f"Unsafe program name for zsh completion: {p!r}")

    lines: list[str] = [
        f"#compdef {' '.join(valid_progs)}",
        "# SPDX-License-Identifier: Apache-2.0",
        "# Copyright 2025-2026 Quashawn Ashley",
        f"# Zsh completion for {' and '.join(valid_progs)} (VulnParse-Pin {spec.version})",
        "# Generated automatically by packaging/generate_cli_assets.py",
        "",
        "_vpp() {",
        "    local context state state_descr line",
        "    typeset -A opt_args",
        "",
        "    local -a commands",
        "    commands=(",
    ]
    for sub in spec.subcommands:
        sub_desc = _zsh_escape_desc(sub.help_text or sub.name)
        lines.append(f"        {_zsh_sq(f'{_zsh_escape_opt(sub.name)}:{sub_desc}')}")
    lines.extend([
        "    )",
        "",
        "    _arguments -C \\",
    ])
    for gopt in spec.global_options:
        for opt_spec in _zsh_option_specs(gopt):
            lines.append(f"        {opt_spec} \\")
    lines.extend([
        "        '1:command:->command' \\",
        "        '*::arg:->args'",
        "",
        '    case "$state" in',
        "        command)",
        "            _describe -t commands 'vpp command' commands",
        "            return 0",
        "            ;;",
        "        args)",
        '            case "$line[1]" in',
    ])

    for sub in spec.subcommands:
        arg_lines: list[str] = []
        for opt in _collect_subcommand_options(sub):
            arg_lines.extend(_zsh_option_specs(opt))
        pos_index = 1
        for pos in sub.positionals:
            pos_desc = _zsh_escape_desc(pos.help_text or pos.metavar)
            if pos.choices:
                pos_action = _zsh_choices_action(pos.choices)
                spec_str = f"{pos_index}:{pos_desc}:{pos_action}"
            elif pos.variadic:
                spec_str = f"*:{pos_desc}:_files"
            else:
                spec_str = f"{pos_index}:{pos_desc}:_files"
            arg_lines.append(_zsh_sq(spec_str))
            pos_index += 1
        if sub.nested_subparsers and not sub.positionals:
            nested_action = _zsh_choices_action([ns.name for ns in sub.nested_subparsers])
            arg_lines.append(_zsh_sq(f"1:subcommand:{nested_action}"))

        lines.append(f"                {_zsh_sq(sub.name)})")
        if arg_lines:
            lines.append("                    _arguments \\")
            for idx, entry in enumerate(arg_lines):
                trail = " \\" if idx < len(arg_lines) - 1 else ""
                lines.append(f"                        {entry}{trail}")
        else:
            lines.append("                    _arguments")
        lines.append("                    ;;")

    lines.extend([
        "            esac",
        "            ;;",
        "    esac",
        "}",
        "",
        '_vpp "$@"',
        "",
    ])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Fish completion renderer (vpp.fish)
# ---------------------------------------------------------------------------


def _fish_sq(raw: str) -> str:
    """Single-quote a string safely for Fish (escaping \\ and ' inside single quotes)."""
    cleaned = _sanitize_token(raw)
    escaped = cleaned.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _fish_sq_desc(raw: str) -> str:
    cleaned = _sanitize_text(raw)
    escaped = cleaned.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _fish_escape_arg_token(raw: str) -> str:
    """Escape a token used inside fish `complete -a '...'` so subshell/var expansion never runs."""
    cleaned = _sanitize_token(raw)
    if _SAFE_INLINE_TOKEN_RE.fullmatch(cleaned):
        return cleaned
    # Escape characters fish interprets when tokenizing/expanding -a arguments.
    out_chars: list[str] = []
    for ch in cleaned:
        if ch in "\\'\"()$`;|&<>?*~# \t":
            out_chars.append("\\" + ch)
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def _fish_flag_switch(flag: str) -> str:
    """Map an option string to the proper fish complete flag (-l, -s, or -o)."""
    clean = _sanitize_token(flag)
    if clean.startswith("--") and len(clean) > 2:
        return f"-l {_fish_sq(clean[2:])}"
    if clean.startswith("-") and len(clean) == 2:
        return f"-s {_fish_sq(clean[1:])}"
    if clean.startswith("-") and len(clean) > 2:
        # Fish uses -o (--old-option) for single-dash multi-character flags like -Lf, -err, -oC, -nmap
        return f"-o {_fish_sq(clean[1:])}"
    return f"-l {_fish_sq(clean)}"


def render_fish_completion(
    parser: argparse.ArgumentParser | None = None,
    subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
    *,
    progs: Sequence[str] = DEFAULT_PROGS,
) -> str:
    """Render a fish completion script covering both vpp and vulnparse-pin."""
    spec = extract_cli_spec(parser, subparsers)
    valid_progs = [_sanitize_token(p) for p in progs if _sanitize_token(p)]
    if not valid_progs:
        raise ValueError("At least one program name is required for fish completion.")
    for p in valid_progs:
        if not _SAFE_SH_IDENT_RE.fullmatch(p):
            raise ValueError(f"Unsafe program name for fish completion: {p!r}")

    top_subcommands = [sub.name for sub in spec.subcommands]
    top_cmd_args = " ".join(_fish_sq(c) for c in top_subcommands)

    lines: list[str] = [
        "# SPDX-License-Identifier: Apache-2.0",
        "# Copyright 2025-2026 Quashawn Ashley",
        f"# Fish completion for {' and '.join(valid_progs)} (VulnParse-Pin {spec.version})",
        "# Generated automatically by packaging/generate_cli_assets.py",
        "",
        "function __vpp_active_command",
        "    set -l cmd (commandline -opc)",
        "    set -e cmd[1]",
        "    for tok in $cmd",
        "        if test \"$tok\" = '--'",
        "            return 1",
        "        end",
        f"        if contains -- $tok {top_cmd_args}",
        "            echo $tok",
        "            return 0",
        "        end",
        "    end",
        "    return 1",
        "end",
        "",
        "function __vpp_after_double_dash",
        "    set -l cmd (commandline -opc)",
        "    set -e cmd[1]",
        "    contains -- '--' $cmd",
        "end",
        "",
        "function __vpp_needs_command",
        "    if __vpp_after_double_dash",
        "        return 1",
        "    end",
        "    not __vpp_active_command >/dev/null",
        "end",
        "",
        "function __vpp_using_command",
        "    if __vpp_after_double_dash",
        "        return 1",
        "    end",
        "    set -l active (__vpp_active_command)",
        "    and test \"$active\" = \"$argv[1]\"",
        "end",
        "",
        "function __vpp_needs_nested",
        "    if __vpp_after_double_dash",
        "        return 1",
        "    end",
        "    set -l parent $argv[1]",
        "    set -e argv[1]",
        "    set -l active (__vpp_active_command)",
        "    or return 1",
        "    if test \"$active\" != \"$parent\"",
        "        return 1",
        "    end",
        "    set -l cmd (commandline -opc)",
        "    set -e cmd[1]",
        "    set -l seen_parent 0",
        "    for tok in $cmd",
        "        if test \"$tok\" = '--'",
        "            return 1",
        "        end",
        "        if test $seen_parent -eq 0",
        "            if test \"$tok\" = \"$parent\"",
        "                set seen_parent 1",
        "            end",
        "            continue",
        "        end",
        "        if contains -- $tok $argv",
        "            return 1",
        "        end",
        "    end",
        "    return 0",
        "end",
        "",
    ]

    for prog_name in valid_progs:
        lines.append(f"# Completions for {prog_name}")
        # Global options
        for gopt in spec.global_options:
            desc = _fish_sq_desc(gopt.help_text or gopt.dest)
            for flag in gopt.option_strings:
                lines.append(
                    f"complete -c {prog_name} -n '__vpp_needs_command' {_fish_flag_switch(flag)} -d {desc}"
                )

        # Top-level subcommands
        for sub in spec.subcommands:
            desc = _fish_sq_desc(sub.help_text or sub.name)
            sub_arg = _fish_sq(_fish_escape_arg_token(sub.name))
            lines.append(
                f"complete -c {prog_name} -f -n '__vpp_needs_command' -a {sub_arg} -d {desc}"
            )

        # Subcommand-specific nested subcommands and flags
        for sub in spec.subcommands:
            cond_sub = _fish_sq(f"__vpp_using_command {_fish_escape_arg_token(sub.name)}")
            if sub.nested_commands:
                nested_cond_args = " ".join(_fish_escape_arg_token(n) for n in sub.nested_commands)
                cond_nested = _fish_sq(
                    f"__vpp_needs_nested {_fish_escape_arg_token(sub.name)} {nested_cond_args}"
                )
                for nested in sub.nested_commands:
                    nested_arg = _fish_sq(_fish_escape_arg_token(nested))
                    lines.append(
                        f"complete -c {prog_name} -f -n {cond_nested} -a {nested_arg} "
                        f"-d {_fish_sq_desc(f'{sub.name} {nested}')}"
                    )

            for opt in _collect_subcommand_options(sub):
                desc = _fish_sq_desc(opt.help_text or opt.dest)
                for flag in opt.option_strings:
                    switch = _fish_flag_switch(flag)
                    if opt.choices:
                        arg_list = " ".join(_fish_escape_arg_token(c) for c in opt.choices)
                        lines.append(
                            f"complete -c {prog_name} -n {cond_sub} {switch} -r -f "
                            f"-a {_fish_sq(arg_list)} -d {desc}"
                        )
                    elif opt.is_dir:
                        lines.append(
                            f"complete -c {prog_name} -n {cond_sub} {switch} -r -f "
                            f"-a '(__fish_complete_directories)' -d {desc}"
                        )
                    elif opt.is_path:
                        lines.append(
                            f"complete -c {prog_name} -n {cond_sub} {switch} -r -F -d {desc}"
                        )
                    elif opt.takes_value:
                        lines.append(
                            f"complete -c {prog_name} -n {cond_sub} {switch} -r -f -d {desc}"
                        )
                    else:
                        lines.append(
                            f"complete -c {prog_name} -n {cond_sub} {switch} -d {desc}"
                        )
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# High-level file generator and CLI entrypoint
# ---------------------------------------------------------------------------


def generate_cli_assets(
    out_dir: str | Path,
    *,
    version: str | None = None,
    prog: str = "vpp",
    release_date: str | None = None,
    parser: argparse.ArgumentParser | None = None,
    subparsers: Mapping[str, argparse.ArgumentParser] | None = None,
) -> dict[str, Path]:
    """Generate deterministic man page(s) and shell completions into out_dir.

    For the default prog='vpp', emits all 5 VulnParse-Pin assets (vpp.1, vulnparse-pin.1,
    vpp.bash, _vpp, vpp.fish). For a custom prog, emits consistent <prog>-named assets
    and targets completions strictly at <prog>.
    """
    clean_prog = _sanitize_token(prog)
    if not clean_prog or not _SAFE_SH_IDENT_RE.fullmatch(clean_prog) or clean_prog in (".", "..") or ".." in clean_prog:
        raise ValueError(f"Unsafe prog name for CLI asset generation: {prog!r}")

    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    if clean_prog == "vpp":
        progs: tuple[str, ...] = DEFAULT_PROGS
        aliases: tuple[str, ...] = ("vulnparse-pin",)
        outputs: dict[str, str] = {
            "vpp.1": render_man_page(
                parser,
                subparsers,
                version=version,
                prog=clean_prog,
                aliases=aliases,
                release_date=release_date,
            ),
            "vulnparse-pin.1": render_alias_man_page("man1/vpp.1"),
            "vpp.bash": render_bash_completion(parser, subparsers, progs=progs),
            "_vpp": render_zsh_completion(parser, subparsers, progs=progs),
            "vpp.fish": render_fish_completion(parser, subparsers, progs=progs),
        }
    else:
        progs = (clean_prog,)
        outputs = {
            f"{clean_prog}.1": render_man_page(
                parser,
                subparsers,
                version=version,
                prog=clean_prog,
                aliases=(),
                release_date=release_date,
            ),
            f"{clean_prog}.bash": render_bash_completion(parser, subparsers, progs=progs),
            f"_{clean_prog}": render_zsh_completion(parser, subparsers, progs=progs),
            f"{clean_prog}.fish": render_fish_completion(parser, subparsers, progs=progs),
        }

    written: dict[str, Path] = {}
    for filename, content in outputs.items():
        path = target_dir / filename
        path.write_bytes(content.encode("utf-8"))
        written[filename] = path
    return written


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="generate_cli_assets.py",
        description="Generate deterministic man pages and shell completions for VulnParse-Pin.",
    )
    p.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Destination directory for generated CLI assets.",
    )
    p.add_argument(
        "--version",
        default=None,
        help="Override VulnParse-Pin version string in generated assets.",
    )
    p.add_argument(
        "--prog",
        default="vpp",
        help="Primary executable name for the man page (default: vpp).",
    )
    p.add_argument(
        "--date",
        default=None,
        help="Override man page date (YYYY-MM-DD); defaults to SOURCE_DATE_EPOCH or deterministic fallback.",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_cli().parse_args(argv)
    written = generate_cli_assets(
        args.out_dir,
        version=args.version,
        prog=args.prog,
        release_date=args.date,
    )
    for name in sorted(written):
        print(f"generated {written[name]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
