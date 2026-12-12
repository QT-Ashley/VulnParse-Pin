# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os
import re
from typing import Any
from urllib.parse import urlsplit

from colorama import Fore, Style

from vulnparse_pin.app.bootstrap import RuntimeBootstrapState
from vulnparse_pin.app.runtime_helpers import authorize_output_path
from vulnparse_pin.cli.errors import VppError

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def is_http_url(value: Any) -> bool:
    v = str(value or "").strip().lower()
    return v.startswith("http://") or v.startswith("https://")


def has_url_scheme(value: Any) -> bool:
    v = str(value or "").strip()
    if _URL_SCHEME_RE.match(v):
        return True
    v_low = v.lower()
    return v_low.startswith(("http:", "https:", "ftp:", "file:"))


def validate_feed_override_url_policy(
    raw_override: Any,
    *,
    eff_mode: str,
    feed_name: str,
    source_flag: str,
    feed_flag: str | None = None,
) -> tuple[str, bool]:
    """
    Validate a KEV/EPSS feed override value against unified online/offline URL policy.

    Returns ``(normalized_value, is_remote_https_url)`` and raises ``ValueError`` on
    empty values, any URL scheme in offline mode, or any non-HTTPS/malformed URL in
    online mode.
    """
    raw = str(raw_override).strip() if raw_override is not None else ""
    flag_label = feed_flag or source_flag
    if not raw:
        raise ValueError(f"{flag_label} must not be empty.")
    if "\x00" in raw:
        raise ValueError(f"{flag_label} contains forbidden NUL byte.")

    mode = str(eff_mode or "online").strip().lower()
    has_scheme = is_http_url(raw) or has_url_scheme(raw)

    if mode == "offline":
        if has_scheme:
            raise ValueError(
                f"{source_flag} offline does not allow HTTP/HTTPS or URL {feed_name} overrides via {flag_label}: {raw}"
            )
        return raw, False

    if has_scheme:
        if not raw.lower().startswith("https://"):
            raise ValueError(
                f"{source_flag} online requires an HTTPS URL override (rejected '{raw}')."
            )
        parsed = urlsplit(raw)
        if not parsed.netloc:
            raise ValueError(
                f"{source_flag} online requires an HTTPS URL override with a valid host (rejected '{raw}')."
            )
        return raw, True

    return raw, False


@dataclass(frozen=True)
class ResolvedIOState:
    scanner_input: Path
    json_output: Path | None
    csv_output: Path | None
    md_output: Path | None
    md_tech_output: Path | None
    runmanifest_output: Path | None
    exploit_db: Path | None
    csv_sanitization_enabled: bool
    kev_source: str | Path | None
    epss_source: str | Path | None
    html_output: Path | None = None
    dossier_output: Path | None = None


def resolve_io_paths_and_modes(args, runtime: RuntimeBootstrapState, kev_feed: str, epss_feed: str) -> ResolvedIOState:
    paths = runtime.paths
    pfh = runtime.pfh
    ctx = runtime.ctx
    logger = runtime.logger

    scanner_input = pfh.ensure_readable_file(args.file, label="Scanner Input")

    kev_path, _, _ = ctx.services.feed_cache.resolve("kev")
    epss_path, _, _ = ctx.services.feed_cache.resolve("epss")

    json_output = None
    if getattr(args, "output", None):
        json_output = authorize_output_path(pfh, args.output, label="JSON Output File")

    csv_output = None
    if getattr(args, "output_csv", None):
        csv_output = authorize_output_path(pfh, args.output_csv, label="CSV Output File")

    md_output = None
    if getattr(args, "output_md", None):
        md_output = authorize_output_path(pfh, args.output_md, label="Markdown Executive Report")

    md_tech_output = None
    if getattr(args, "output_md_technical", None):
        md_tech_output = authorize_output_path(pfh, args.output_md_technical, label="Markdown Technical Report")

    html_output = None
    if getattr(args, "output_html", None):
        html_output = authorize_output_path(pfh, args.output_html, label="HTML Dossier Report")

    dossier_output = None
    if getattr(args, "output_dossier", None):
        raw_dos = str(args.output_dossier)
        # Validate parent & symlinks without creating file prematurely if directory/stem
        if hasattr(pfh, "_to_unresolved_abs_path"):
            dos_abs = pfh._to_unresolved_abs_path(raw_dos)
        else:
            dos_abs = Path(raw_dos).expanduser().resolve()
        if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
            pfh._inspect_raw_symlinks(dos_abs, label="Dossier Output", op="write", raise_on_error=True)
        if dos_abs.exists() and dos_abs.is_dir():
            if hasattr(pfh, "allow_workspace_root"):
                pfh.allow_workspace_root(dos_abs)
            dossier_output = dos_abs
        else:
            authorize_output_path(pfh, dos_abs.with_suffix(".md"), label="Dossier Markdown Output")
            authorize_output_path(pfh, dos_abs.with_suffix(".html"), label="Dossier HTML Output")
            dossier_output = dos_abs

    runmanifest_output = None
    if getattr(args, "output_runmanifest", None):
        runmanifest_output = authorize_output_path(pfh, args.output_runmanifest, label="RunManifest Output File")

    exploit_db = None
    offline_flag = bool(getattr(args, "offline", False))
    raw_edb = getattr(args, "exploit_db", None)
    exploit_source_mode = str(getattr(args, "exploit_source", "online") or "online").strip().lower()
    exploit_mode = "offline" if (offline_flag or exploit_source_mode == "offline") else exploit_source_mode
    if (not getattr(args, "no_exploit", False)) and (exploit_mode == "offline" or raw_edb is not None):
        if raw_edb is not None:
            edb_str = str(raw_edb).strip()
            if not edb_str or "\x00" in edb_str:
                raise ValueError("--exploit-db must not be empty.")
            if edb_str.lower() == "online":
                if offline_flag or exploit_mode == "offline":
                    raise ValueError(
                        "Offline mode does not allow '--exploit-db online'; supply a local .csv file path."
                    )
                raise ValueError(
                    "--exploit-db expects a local .csv file path, not 'online'."
                )
            if is_http_url(edb_str) or has_url_scheme(edb_str):
                raise ValueError(
                    f"--exploit-db expects a local .csv file path, not a URL: {edb_str}"
                )
            if Path(edb_str).suffix.lower() != ".csv":
                raise ValueError(
                    f"--exploit-db must point to a local .csv file (rejected '{edb_str}')."
                )
            src = pfh.ensure_readable_file(edb_str, label="Exploit-DB Input File")
            dst = pfh.ensure_writable_file(
                paths.cache_dir / "exploit_db" / "files_exploit.csv",
                label="Exploit-DB Cache File",
                create_parents=True,
                overwrite=True,
            )
            with pfh.open_for_read(src, mode="rb", label="Exploit-DB Input File") as r, pfh.open_for_write(
                dst, mode="wb", label="Exploit-DB Cached File"
            ) as w:
                w.write(r.read())
            exploit_db = dst
        elif not offline_flag:
            logger.print_error(
                "Exploit enrichment flag + Offline mode set, but no proper local exploit database file passed. "
                "Supply the exploit-db with a proper file path and try again."
            )
            raise RuntimeError(
                "Enrich-exploit and Offline mode set without specifying Exploit-DB argument. "
                "Please supply file path to --exploit-db and try again."
            )

    logger.debug('Scanner input: "%s"', pfh.format_for_log(scanner_input))
    if json_output:
        logger.debug('JSON output: "%s"', pfh.format_for_log(json_output))
    if csv_output:
        logger.debug('CSV output: "%s"', pfh.format_for_log(csv_output))

    csv_sanitization_enabled = not bool(getattr(args, "no_csv_sanitize", False))
    if not csv_sanitization_enabled:
        if not bool(getattr(args, "confirm_unsafe_csv", False)):
            msg = (
                "Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv "
                "(spreadsheet formula injection protection)."
            )
            logger.print_error(msg, label="CSV-DANGEROUS_ACTION")
            raise VppError(msg, exit_code=2)
        logger.print_warning(
            f"Running with CSV cell sanitization {Fore.LIGHTRED_EX}OFF{Style.RESET_ALL} (--confirm-unsafe-csv). This action will be logged.",
            label="CSV-DANGEROUS_ACTION",
        )
    else:
        logger.print_info(
            "Sanitization is enabled: dangerous prefixes (=, +, -, @) will be escaped to prevent CSV formula injection.",
            label="CSV-Sanitization",
        )

    kev_source: str | Path | None = None
    eff_kev_mode: str | None = None
    if not getattr(args, "no_kev", False):
        kev_override = getattr(args, "kev_feed", None)
        base_kev_mode = (
            "offline"
            if (offline_flag or str(getattr(args, "kev_source", "online") or "online").strip().lower() == "offline")
            else "online"
        )
        if kev_override is not None:
            norm_kev, is_remote_kev = validate_feed_override_url_policy(
                kev_override,
                eff_mode=base_kev_mode,
                feed_name="KEV",
                source_flag="--kev-source",
                feed_flag="--kev-feed",
            )
            if is_remote_kev:
                eff_kev_mode = "online"
                kev_source = norm_kev
            else:
                eff_kev_mode = "offline"
                kev_source = pfh.ensure_readable_file(norm_kev, label="KEV Local Cache File")
        else:
            eff_kev_mode = base_kev_mode
            kev_source = kev_path if eff_kev_mode == "offline" else kev_feed

    epss_source: str | Path | None = None
    eff_epss_mode: str | None = None
    if not getattr(args, "no_epss", False):
        epss_override = getattr(args, "epss_feed", None)
        base_epss_mode = (
            "offline"
            if (offline_flag or str(getattr(args, "epss_source", "online") or "online").strip().lower() == "offline")
            else "online"
        )
        if epss_override is not None:
            norm_epss, is_remote_epss = validate_feed_override_url_policy(
                epss_override,
                eff_mode=base_epss_mode,
                feed_name="EPSS",
                source_flag="--epss-source",
                feed_flag="--epss-feed",
            )
            if is_remote_epss:
                eff_epss_mode = "online"
                epss_source = norm_epss
            else:
                eff_epss_mode = "offline"
                epss_source = pfh.ensure_readable_file(norm_epss, label="EPSS Local Cache File")
        else:
            eff_epss_mode = base_epss_mode
            epss_source = epss_path if eff_epss_mode == "offline" else epss_feed

    if (not getattr(args, "no_kev", False)) and eff_kev_mode == "offline":
        logger.print_info("[*] KEV offline mode enabled. Using local cache/file.", label="Mode-Offline")
        if os.path.lexists(str(kev_source)):
            kev_source = pfh.ensure_readable_file(kev_source, label="KEV Local Cache File")
        if not os.path.exists(str(kev_source)):
            logger.print_error(f"[OFFLINE] KEV cache not found: {kev_source}", label="Mode-Offline")
            raise FileNotFoundError("Missing KEV cache.")

    if (not getattr(args, "no_epss", False)) and eff_epss_mode == "offline":
        logger.print_info("[*] EPSS offline mode enabled. Using local cache/file.", label="Mode-Offline")
        if os.path.lexists(str(epss_source)):
            epss_source = pfh.ensure_readable_file(epss_source, label="EPSS Local Cache File")
        if not os.path.exists(str(epss_source)):
            logger.print_error(f"[OFFLINE] EPSS cache not found: {epss_source}", label="Mode-Offline")
            raise FileNotFoundError("Missing EPSS cache.")

    return ResolvedIOState(
        scanner_input=scanner_input,
        json_output=json_output,
        csv_output=csv_output,
        md_output=md_output,
        md_tech_output=md_tech_output,
        runmanifest_output=runmanifest_output,
        exploit_db=exploit_db,
        csv_sanitization_enabled=csv_sanitization_enabled,
        kev_source=kev_source,
        epss_source=epss_source,
        html_output=html_output,
        dossier_output=dossier_output,
    )
