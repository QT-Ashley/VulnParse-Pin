# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Zero-injection PowerShell (.ps1), POSIX sh (.sh), and vendor DFIR runbook compiler."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Dict, List, Optional, Tuple, Union

from vulnparse_pin.io.pfhandler import PermFileHandler, _UMASK_LOCK
from vulnparse_pin.triage.playbook_loader import (
    ALLOWED_COLLECTOR_KINDS,
    check_no_symlinks_or_loops,
    load_builtin_playbooks,
    resolve_collector_filename,
    validate_playbook,
)
from vulnparse_pin.utils.prompt_sanitization import (
    UNTRUSTED_CONTENT_TRUST_TAG,
    sanitize_untrusted_text,
)


_TRIAGE_ID_RE = re.compile(r"\Atrg_v1_[0-9a-f]{16}\Z")
_SAFE_SLUG_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_POSIX_WORKSPACE_RE = re.compile(r"\A/[A-Za-z0-9/_.-]{1,240}\Z")
_WINDOWS_WORKSPACE_RE = re.compile(r"\A[A-Za-z]:\\[A-Za-z0-9_ .\\-]{1,240}\Z")
_SHELL_META_CHARS = frozenset("`$;|&><(){}[]!*?~'\"\r\n\x00")

_POSIX_FORBIDDEN_SUBTREE_PREFIXES = (
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var/log",
    "/var/lib",
    "/var/run",
    "/var/spool",
    "/var/cache",
)
_POSIX_FORBIDDEN_EXACT_ROOTS = frozenset({"/", "/var"})
_WINDOWS_FORBIDDEN_PREFIXES = (
    "\\windows",
    "\\program files",
    "\\program files (x86)",
    "\\system32",
)


def make_safe_asset_slug(asset_id: str, *, max_len: int = 48) -> str:
    """
    Deterministically map an arbitrary asset identifier into a safe filename/script slug
    matching ``^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`` without leaking raw untrusted characters.
    """
    raw = str(asset_id or "")
    if _SAFE_SLUG_RE.fullmatch(raw) and len(raw) <= max_len:
        return raw
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_-")
    if not cleaned:
        cleaned = "asset"
    if not cleaned[0].isalnum():
        cleaned = "a_" + cleaned
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    prefix = cleaned[: max(1, max_len - 9)].rstrip("_-") or "asset"
    slug = f"{prefix}_{digest}"
    if not _SAFE_SLUG_RE.fullmatch(slug):
        return f"asset_{digest}"
    return slug


def validate_resource_limits(
    min_free_mb: int,
    max_artifact_mb: int,
    max_bundle_mb: int,
) -> Tuple[int, int, int]:
    """Validate collector disk-headroom and byte-cap limits fail-closed."""
    for name, val, upper in (
        ("min_free_mb", min_free_mb, 1_048_576),
        ("max_artifact_mb", max_artifact_mb, 4096),
        ("max_bundle_mb", max_bundle_mb, 16_384),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > upper:
            raise ValueError(f"{name} must be an integer between 1 and {upper}, got {val!r}.")
    if max_artifact_mb > max_bundle_mb:
        raise ValueError(
            f"max_artifact_mb ({max_artifact_mb}) must not exceed max_bundle_mb ({max_bundle_mb})."
        )
    return int(min_free_mb), int(max_artifact_mb), int(max_bundle_mb)


def validate_collection_workspace(
    workspace: str,
    *,
    platform: str,
) -> str:
    """
    Validate a target host collection workspace path strictly against allowlists.
    Rejects relative paths, traversal ('..'), NUL/control chars, shell metacharacters,
    and OS system roots ('/' or 'C:\\').
    """
    if not isinstance(workspace, str) or not workspace.strip():
        raise ValueError("collection_workspace must be a non-empty string.")
    if workspace != workspace.strip():
        raise ValueError("collection_workspace must not have leading or trailing whitespace.")
    if any(ch in _SHELL_META_CHARS or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in workspace):
        raise ValueError(
            f"collection_workspace {workspace!r} contains forbidden control or shell metacharacters."
        )

    plat = str(platform or "").strip().lower()
    if plat == "windows":
        if "/" in workspace:
            raise ValueError(
                f"Windows collection_workspace {workspace!r} must use backslash separators (e.g. C:\\ProgramData\\VppTriage)."
            )
        if not _WINDOWS_WORKSPACE_RE.fullmatch(workspace):
            raise ValueError(
                f"Invalid Windows collection_workspace {workspace!r}: must be an absolute allowlisted path (e.g. C:\\ProgramData\\VppTriage)."
            )
        parts = [seg for seg in workspace[3:].split("\\") if seg]
        if not parts:
            raise ValueError(f"Refusing bare Windows drive root as collection_workspace: {workspace!r}")
        if any(seg in (".", "..") for seg in parts):
            raise ValueError(f"Refusing path traversal in Windows collection_workspace: {workspace!r}")
        tail_lower = "\\" + "\\".join(p.lower() for p in parts)
        for bad in _WINDOWS_FORBIDDEN_PREFIXES:
            if tail_lower == bad or tail_lower.startswith(bad + "\\"):
                raise ValueError(
                    f"Refusing system directory as Windows collection_workspace: {workspace!r}"
                )
        return workspace.rstrip("\\")

    if "\\" in workspace or ":" in workspace:
        raise ValueError(
            f"POSIX collection_workspace {workspace!r} must not contain backslashes or colons."
        )
    if "//" in workspace:
        raise ValueError(
            f"POSIX collection_workspace {workspace!r} must not contain duplicate slashes ('//')."
        )
    if not _POSIX_WORKSPACE_RE.fullmatch(workspace):
        raise ValueError(
            f"Invalid POSIX collection_workspace {workspace!r}: must be an absolute path matching ^/[A-Za-z0-9/_.-]+$."
        )
    segments = [seg for seg in workspace.split("/") if seg]
    if not segments:
        raise ValueError("Refusing filesystem root '/' as collection_workspace.")
    if any(seg in (".", "..") for seg in segments):
        raise ValueError(f"Refusing path traversal in POSIX collection_workspace: {workspace!r}")
    normalized = "/" + "/".join(segments)
    if normalized in _POSIX_FORBIDDEN_EXACT_ROOTS or any(
        normalized == prefix or normalized.startswith(prefix + "/")
        for prefix in _POSIX_FORBIDDEN_SUBTREE_PREFIXES
    ):
        raise ValueError(
            f"Refusing critical OS directory {normalized!r} as collection_workspace."
        )
    return normalized


def default_collection_workspace(platform: str, triage_id: str, safe_asset_slug: str) -> str:
    """Build a safe default target-host workspace path for the platform."""
    if not _TRIAGE_ID_RE.fullmatch(triage_id):
        raise ValueError(f"Invalid triage_id {triage_id!r}.")
    if not _SAFE_SLUG_RE.fullmatch(safe_asset_slug):
        raise ValueError(f"Invalid safe_asset_slug {safe_asset_slug!r}.")
    if str(platform).lower() == "windows":
        return f"C:\\ProgramData\\VulnParsePin\\Triage\\{triage_id}_{safe_asset_slug}"
    return f"/var/tmp/vpp_triage_{triage_id}_{safe_asset_slug}"


def _md_escape_inline(value: Any, *, max_chars: int = 1024) -> str:
    clean, _ = sanitize_untrusted_text(
        str(value if value is not None else ""),
        max_chars=max_chars,
        escape_markdown_fences=True,
    )
    collapsed = (
        clean.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
        .strip()
    )
    return (
        collapsed.replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )


def _as_str_list(val: Any) -> List[str]:
    if isinstance(val, list):
        return [str(x) for x in val if str(x).strip()]
    if val is None or isinstance(val, bool):
        return []
    s = str(val).strip()
    return [s] if s else []


def _validate_script_inputs(
    *,
    triage_id: str,
    safe_asset_slug: str,
    playbook: Dict[str, Any],
    collection_workspace: Optional[str],
    min_free_mb: int,
    max_artifact_mb: int,
    max_bundle_mb: int,
) -> Tuple[Dict[str, Any], str, int, int, int]:
    if not _TRIAGE_ID_RE.fullmatch(str(triage_id or "")):
        raise ValueError(f"Invalid triage_id {triage_id!r}; expected trg_v1_<16-hex>.")
    if not _SAFE_SLUG_RE.fullmatch(str(safe_asset_slug or "")):
        raise ValueError(f"Invalid safe_asset_slug {safe_asset_slug!r}.")
    pb = validate_playbook(playbook)
    mf, ma, mb = validate_resource_limits(min_free_mb, max_artifact_mb, max_bundle_mb)
    plat = pb["target_platform"]
    if collection_workspace is not None:
        ws = validate_collection_workspace(collection_workspace, platform=plat)
    else:
        ws = default_collection_workspace(plat, triage_id, safe_asset_slug)
    return pb, ws, mf, ma, mb


def compile_windows_powershell_collector(
    *,
    triage_id: str,
    safe_asset_slug: str,
    playbook: Dict[str, Any],
    collection_workspace: Optional[str] = None,
    min_free_mb: int = 512,
    max_artifact_mb: int = 64,
    max_bundle_mb: int = 256,
) -> str:
    """
    Compile a strictly read-only, zero-injection PowerShell 5.1+ collector script from
    declarative playbook collector_kind primitives. Untrusted scanner strings are NEVER
    interpolated into the generated script.
    """
    pb, ws, mf, ma, mb = _validate_script_inputs(
        triage_id=triage_id,
        safe_asset_slug=safe_asset_slug,
        playbook=playbook,
        collection_workspace=collection_workspace,
        min_free_mb=min_free_mb,
        max_artifact_mb=max_artifact_mb,
        max_bundle_mb=max_bundle_mb,
    )
    if pb["execution_mode"] != "host_script" or pb["target_platform"] != "windows":
        raise ValueError(
            f"Playbook {pb['playbook_id']!r} is not a Windows host_script playbook."
        )

    playbook_id = pb["playbook_id"]
    artifacts = pb["step_2_preserve_and_collect"]

    collector_blocks: List[str] = []
    for art in artifacts:
        kind = art["collector_kind"]
        art_id = art["artifact_id"]
        fname = resolve_collector_filename(art)
        src_spec = art.get("source_spec") or {}
        spec_mb = max(1, int(math.ceil(int(art["max_bytes"]) / float(1024 * 1024))))
        art_cap_mb = min(spec_mb, ma)
        if kind not in ALLOWED_COLLECTOR_KINDS or not _SAFE_FILENAME_RE.fullmatch(fname):
            raise ValueError(f"Refusing unsafe collector specification: {kind!r} / {fname!r}")

        if kind == "win_process_tree":
            collector_blocks.append(
                f"Invoke-CollectWindowsProcessTree -ArtifactId '{art_id}' -FileName '{fname}' -CapMB {art_cap_mb}"
            )
        elif kind == "win_netstat":
            collector_blocks.append(
                f"Invoke-CollectWindowsNetConnections -ArtifactId '{art_id}' -FileName '{fname}' -CapMB {art_cap_mb}"
            )
        elif kind == "win_iis_logs":
            collector_blocks.append(
                f"Invoke-CollectWindowsIisLogs -ArtifactId '{art_id}' -FileName '{fname}' -CapMB {art_cap_mb}"
            )
        elif kind == "win_webroot_hashes":
            exts = src_spec.get("extensions") or [".aspx", ".ashx", ".asmx", ".config"]
            safe_exts = [
                ("." + e.lstrip("."))
                for e in exts
                if isinstance(e, str) and re.fullmatch(r"\.?[A-Za-z0-9]{1,12}", e)
            ]
            if not safe_exts:
                safe_exts = [".aspx", ".ashx", ".asmx", ".config"]
            ext_literal = ", ".join("'" + e + "'" for e in safe_exts)
            collector_blocks.append(
                f"Invoke-CollectWindowsWebrootHashes -ArtifactId '{art_id}' -FileName '{fname}' -CapMB {art_cap_mb} -Extensions @({ext_literal})"
            )
        elif kind == "win_persistence":
            collector_blocks.append(
                f"Invoke-CollectWindowsPersistence -ArtifactId '{art_id}' -FileName '{fname}' -CapMB {art_cap_mb}"
            )
        elif kind == "win_event_logs":
            raw_ids = src_spec.get("event_ids") or [4624, 4625, 4688, 7045]
            safe_ids = [
                int(eid)
                for eid in raw_ids
                if not isinstance(eid, bool) and isinstance(eid, int) and 1 <= eid <= 65535
            ]
            if not safe_ids:
                safe_ids = [4624, 4625, 4688, 7045]
            ids_literal = ", ".join(str(eid) for eid in safe_ids)
            collector_blocks.append(
                f"Invoke-CollectWindowsEvents -ArtifactId '{art_id}' -FileName '{fname}' -CapMB {art_cap_mb} -EventIds @({ids_literal})"
            )
        else:
            raise ValueError(f"Unsupported Windows collector_kind: {kind!r}")

    invocations_text = "\n".join(collector_blocks)

    script = f"""#Requires -Version 5.1
<#
SPDX-License-Identifier: Apache-2.0
VulnParse-Pin (vpp) CISA BOD 26-04 Read-Only Windows Forensic Triage Collector
Triage ID   : {triage_id}
Playbook ID : {playbook_id}
Asset Slug  : {safe_asset_slug}
NOTE: Zero untrusted scanner strings are embedded in this script. Strictly read-only collection.
#>
[CmdletBinding()]
param(
    [string]$WorkspaceDir = '{ws}',
    [int]$MinFreeMB = {mf},
    [int]$MaxArtifactMB = {ma},
    [int]$MaxBundleMB = {mb}
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($MinFreeMB -lt 1 -or $MinFreeMB -gt 1048576 -or $MaxArtifactMB -lt 1 -or $MaxArtifactMB -gt 4096 -or $MaxBundleMB -lt 1 -or $MaxBundleMB -gt 16384) {{
    throw 'MinFreeMB (1..1048576), MaxArtifactMB (1..4096), and MaxBundleMB (1..16384) must be within bounds.'
}}
if ($MaxArtifactMB -gt $MaxBundleMB) {{
    throw 'MaxArtifactMB must not exceed MaxBundleMB.'
}}

function Assert-SafeWorkspacePath {{
    param([Parameter(Mandatory=$true)][string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) {{
        throw 'WorkspaceDir must not be empty.'
    }}
    if ($Candidate.IndexOf([char]0) -ge 0 -or $Candidate.Contains('/') -or $Candidate -match '[`$;|&><(){{}}\\[\\]!\\*?~''"\\r\\n]') {{
        throw 'WorkspaceDir contains forbidden characters.'
    }}
    if (-not [System.IO.Path]::IsPathRooted($Candidate) -or $Candidate -notmatch '^[A-Za-z]:\\\\') {{
        throw "WorkspaceDir must be an absolute drive-qualified path: $Candidate"
    }}
    $parts = $Candidate.Substring(3).Split('\\', [System.StringSplitOptions]::RemoveEmptyEntries)
    if ($parts.Length -eq 0) {{
        throw "Refusing bare drive root as WorkspaceDir: $Candidate"
    }}
    foreach ($seg in $parts) {{
        if ($seg -eq '.' -or $seg -eq '..') {{
            throw "Refusing path traversal segment in WorkspaceDir: $Candidate"
        }}
    }}
    $normLower = ('\\' + ($parts -join '\\')).ToLowerInvariant()
    foreach ($blocked in @('\\windows', '\\program files', '\\program files (x86)', '\\system32')) {{
        if ($normLower -eq $blocked -or $normLower.StartsWith($blocked + '\\')) {{
            throw "Refusing protected OS directory as WorkspaceDir: $Candidate"
        }}
    }}
    $driveRoot = $Candidate.Substring(0, 3)
    $cursor = $driveRoot.TrimEnd('\\')
    foreach ($seg in $parts) {{
        $cursor = $cursor + '\\' + $seg
        if (Test-Path -LiteralPath $cursor) {{
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {{
                throw "Refusing reparse point / symlink component in WorkspaceDir: $cursor"
            }}
        }}
    }}
    return [System.IO.Path]::GetFullPath($Candidate)
}}

$ResolvedWorkspace = Assert-SafeWorkspacePath -Candidate $WorkspaceDir
$DriveRoot = [System.IO.Path]::GetPathRoot($ResolvedWorkspace)
$DriveInfo = [System.IO.DriveInfo]::new($DriveRoot)
$FreeMB = [math]::Floor($DriveInfo.AvailableFreeSpace / 1MB)
if ($FreeMB -lt $MinFreeMB) {{
    throw "Insufficient free disk space on $DriveRoot ($FreeMB MB free < $MinFreeMB MB required). Aborting without writing artifacts."
}}

if (-not (Test-Path -LiteralPath $ResolvedWorkspace)) {{
    New-Item -ItemType Directory -Path $ResolvedWorkspace -Force | Out-Null
}}
$WsItem = Get-Item -LiteralPath $ResolvedWorkspace -Force
if (($WsItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or -not $WsItem.PSIsContainer) {{
    throw "WorkspaceDir must be a real non-reparse directory: $ResolvedWorkspace"
}}

$script:MaxBundleBytes = [int64]$MaxBundleMB * 1MB
$script:TotalBytesWritten = [int64]0
$script:ManifestEntries = New-Object System.Collections.Generic.List[object]

function Write-BoundedArtifactText {{
    param(
        [string]$ArtifactId,
        [string]$CollectorKind,
        [string]$FileName,
        [int]$CapMB,
        [string]$Content,
        [string]$Status = 'collected'
    )
    $destPath = Join-Path -Path $ResolvedWorkspace -ChildPath $FileName
    if (Test-Path -LiteralPath $destPath) {{
        $existing = Get-Item -LiteralPath $destPath -Force
        if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {{
            throw "Refusing to overwrite reparse point: $destPath"
        }}
    }}
    $artCapBytes = [int64]([math]::Min($CapMB, $MaxArtifactMB)) * [int64]1048576
    $remaining = [int64]$script:MaxBundleBytes - [int64]$script:TotalBytesWritten
    if ($remaining -lt 0) {{ $remaining = [int64]0 }}
    $effectiveCap = [int64]([math]::Min($artCapBytes, $remaining))
    $truncated = $false
    $bytesWritten = [int64]0
    $chunkChars = 16384
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $fs = New-Object System.IO.FileStream(
        $destPath,
        [System.IO.FileMode]::Create,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None,
        65536
    )
    try {{
        $charOffset = 0
        $totalChars = $Content.Length
        while ($charOffset -lt $totalChars) {{
            $takeChars = [math]::Min($chunkChars, $totalChars - $charOffset)
            $chunkBytes = $utf8NoBom.GetBytes($Content.Substring($charOffset, $takeChars))
            $charOffset += $takeChars
            $leftToWrite = [int64]$effectiveCap - $bytesWritten
            if ($leftToWrite -le 0) {{
                $truncated = $true
                break
            }}
            $writeCount = [int]([math]::Min([int64]$chunkBytes.Length, $leftToWrite))
            if ($writeCount -lt $chunkBytes.Length) {{
                $truncated = $true
            }}
            if ($writeCount -gt 0) {{
                $fs.Write($chunkBytes, 0, $writeCount)
                $bytesWritten += [int64]$writeCount
            }}
            if ($truncated) {{
                break
            }}
        }}
        $fs.Flush()
    }} finally {{
        $fs.Dispose()
    }}
    $script:TotalBytesWritten += $bytesWritten
    $sha = (Get-FileHash -LiteralPath $destPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:ManifestEntries.Add([pscustomobject]@{{
        artifact_id = $ArtifactId
        collector_kind = $CollectorKind
        filename = $FileName
        sha256 = $sha
        size_bytes = $bytesWritten
        status = $Status
        truncated = $truncated
    }})
}}

function Invoke-CollectWindowsProcessTree {{
    param([string]$ArtifactId, [string]$FileName, [int]$CapMB)
    try {{
        $procs = Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
        $json = ConvertTo-Json -InputObject @($procs) -Depth 4
        Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_process_tree' -FileName $FileName -CapMB $CapMB -Content $json
    }} catch {{
        Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_process_tree' -FileName $FileName -CapMB $CapMB -Content '[]' -Status 'error'
    }}
}}

function Invoke-CollectWindowsNetConnections {{
    param([string]$ArtifactId, [string]$FileName, [int]$CapMB)
    try {{
        $conns = Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
        $json = ConvertTo-Json -InputObject @($conns) -Depth 4
        Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_netstat' -FileName $FileName -CapMB $CapMB -Content $json
    }} catch {{
        Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_netstat' -FileName $FileName -CapMB $CapMB -Content '[]' -Status 'error'
    }}
}}

function Invoke-CollectWindowsIisLogs {{
    param([string]$ArtifactId, [string]$FileName, [int]$CapMB)
    $sb = New-Object System.Text.StringBuilder
    $logBase = Join-Path -Path $env:SystemDrive -ChildPath 'inetpub\\logs\\LogFiles'
    if (Test-Path -LiteralPath $logBase) {{
        $baseItem = Get-Item -LiteralPath $logBase -Force
        if (($baseItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {{
            $files = Get-ChildItem -LiteralPath $logBase -Filter '*.log' -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object {{ ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 }} |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 5
            foreach ($f in $files) {{
                [void]$sb.AppendLine("# Source: $($f.Name)")
                $tailLines = Get-Content -LiteralPath $f.FullName -Tail 2000 -ErrorAction SilentlyContinue
                foreach ($ln in $tailLines) {{ [void]$sb.AppendLine($ln) }}
            }}
        }}
    }}
    Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_iis_logs' -FileName $FileName -CapMB $CapMB -Content $sb.ToString()
}}

function Invoke-CollectWindowsWebrootHashes {{
    param([string]$ArtifactId, [string]$FileName, [int]$CapMB, [string[]]$Extensions)
    $rows = New-Object System.Collections.Generic.List[object]
    $webRoot = Join-Path -Path $env:SystemDrive -ChildPath 'inetpub\\wwwroot'
    if (Test-Path -LiteralPath $webRoot) {{
        $rootItem = Get-Item -LiteralPath $webRoot -Force
        if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {{
            $files = Get-ChildItem -LiteralPath $webRoot -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object {{ ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and ($Extensions -contains $_.Extension.ToLowerInvariant()) }} |
                Select-Object -First 2000
            foreach ($f in $files) {{
                try {{
                    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                    $rows.Add([pscustomobject]@{{
                        path = $f.FullName
                        sha256 = $h
                        size_bytes = [int64]$f.Length
                        last_write_utc = $f.LastWriteTimeUtc.ToString('o')
                    }})
                }} catch {{ }}
            }}
        }}
    }}
    $json = ConvertTo-Json -InputObject @($rows) -Depth 4
    Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_webroot_hashes' -FileName $FileName -CapMB $CapMB -Content $json
}}

function Invoke-CollectWindowsPersistence {{
    param([string]$ArtifactId, [string]$FileName, [int]$CapMB)
    $tasks = @()
    try {{ $tasks = @(Get-ScheduledTask | Select-Object TaskName, TaskPath, State) }} catch {{ }}
    $svcs = @()
    try {{ $svcs = @(Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, State, StartMode, PathName) }} catch {{ }}
    $runKeys = @{{}}
    foreach ($rk in @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run')) {{
        if (Test-Path -LiteralPath $rk) {{
            try {{
                $props = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
                $runKeys[$rk] = ($props | Out-String)
            }} catch {{ }}
        }}
    }}
    $payload = [pscustomobject]@{{
        scheduled_tasks = $tasks
        services = $svcs
        registry_run = $runKeys
    }}
    $json = ConvertTo-Json -InputObject $payload -Depth 5
    Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_persistence' -FileName $FileName -CapMB $CapMB -Content $json
}}

function Invoke-CollectWindowsEvents {{
    param([string]$ArtifactId, [string]$FileName, [int]$CapMB, [int[]]$EventIds)
    $records = New-Object System.Collections.Generic.List[object]
    foreach ($logName in @('Security', 'System')) {{
        try {{
            $evts = Get-WinEvent -FilterHashtable @{{ LogName = $logName; Id = $EventIds }} -MaxEvents 500 -ErrorAction SilentlyContinue
            foreach ($ev in $evts) {{
                $records.Add([pscustomobject]@{{
                    LogName = $logName
                    EventID = [int]$ev.Id
                    TimeCreatedUtc = $ev.TimeCreated.ToUniversalTime().ToString('o')
                    ProviderName = $ev.ProviderName
                    Message = $ev.Message
                }})
            }}
        }} catch {{ }}
    }}
    $json = ConvertTo-Json -InputObject @($records) -Depth 4
    Write-BoundedArtifactText -ArtifactId $ArtifactId -CollectorKind 'win_event_logs' -FileName $FileName -CapMB $CapMB -Content $json
}}

{invocations_text}

$Manifest = [pscustomobject]@{{
    schema_version = 'CollectionManifest@1.0'
    triage_id = '{triage_id}'
    asset_slug = '{safe_asset_slug}'
    playbook_id = '{playbook_id}'
    platform = 'windows'
    collected_at_utc = [DateTime]::UtcNow.ToString('o')
    limits = [pscustomobject]@{{
        min_free_mb = $MinFreeMB
        max_artifact_mb = $MaxArtifactMB
        max_bundle_mb = $MaxBundleMB
    }}
    total_bytes_written = $script:TotalBytesWritten
    artifacts = @($script:ManifestEntries)
}}

$ManifestPath = Join-Path -Path $ResolvedWorkspace -ChildPath 'collection_manifest.json'
$ManifestJson = ConvertTo-Json -InputObject $Manifest -Depth 6
[System.IO.File]::WriteAllText($ManifestPath, $ManifestJson + "`n", [System.Text.Encoding]::UTF8)
Write-Output "Collection complete: $ManifestPath"
"""
    return script


def compile_linux_posix_collector(
    *,
    triage_id: str,
    safe_asset_slug: str,
    playbook: Dict[str, Any],
    collection_workspace: Optional[str] = None,
    min_free_mb: int = 512,
    max_artifact_mb: int = 64,
    max_bundle_mb: int = 256,
) -> str:
    """
    Compile a strictly POSIX `/bin/sh` (`set -eu`, `umask 077`, `LC_ALL=C`), read-only,
    zero-injection forensic collector from declarative playbook collector_kind primitives.
    Supports `--root-prefix DIR` for safe isolated testing without touching real host paths.
    """
    pb, ws, mf, ma, mb = _validate_script_inputs(
        triage_id=triage_id,
        safe_asset_slug=safe_asset_slug,
        playbook=playbook,
        collection_workspace=collection_workspace,
        min_free_mb=min_free_mb,
        max_artifact_mb=max_artifact_mb,
        max_bundle_mb=max_bundle_mb,
    )
    if pb["execution_mode"] != "host_script" or pb["target_platform"] != "linux":
        raise ValueError(
            f"Playbook {pb['playbook_id']!r} is not a Linux host_script playbook."
        )

    playbook_id = pb["playbook_id"]
    artifacts = pb["step_2_preserve_and_collect"]

    invocations: List[str] = []
    for art in artifacts:
        kind = art["collector_kind"]
        art_id = art["artifact_id"]
        fname = resolve_collector_filename(art)
        spec_mb = max(1, int(math.ceil(int(art["max_bytes"]) / float(1024 * 1024))))
        art_cap_mb = min(spec_mb, ma)
        if kind not in ALLOWED_COLLECTOR_KINDS or not _SAFE_FILENAME_RE.fullmatch(fname):
            raise ValueError(f"Refusing unsafe collector specification: {kind!r} / {fname!r}")

        if kind == "linux_proc_tree":
            invocations.append(f"collect_linux_proc_tree '{art_id}' '{fname}' '{art_cap_mb}'")
        elif kind == "linux_sockets":
            invocations.append(f"collect_linux_sockets '{art_id}' '{fname}' '{art_cap_mb}'")
        elif kind == "linux_container_meta":
            invocations.append(f"collect_linux_container_meta '{art_id}' '{fname}' '{art_cap_mb}'")
        elif kind == "linux_auth_logs":
            invocations.append(f"collect_linux_auth_logs '{art_id}' '{fname}' '{art_cap_mb}'")
        elif kind == "linux_web_logs":
            invocations.append(f"collect_linux_web_logs '{art_id}' '{fname}' '{art_cap_mb}'")
        elif kind == "linux_persistence":
            invocations.append(f"collect_linux_persistence '{art_id}' '{fname}' '{art_cap_mb}'")
        else:
            raise ValueError(f"Unsupported Linux collector_kind: {kind!r}")

    invocations_block = "\n".join(invocations)

    script = f"""#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# VulnParse-Pin (vpp) CISA BOD 26-04 Read-Only POSIX Forensic Triage Collector
# Triage ID   : {triage_id}
# Playbook ID : {playbook_id}
# Asset Slug  : {safe_asset_slug}
# NOTE: Zero untrusted scanner strings are embedded in this script. Strictly read-only collection.

set -eu
umask 077
LC_ALL=C
export LC_ALL

TRIAGE_ID='{triage_id}'
PLAYBOOK_ID='{playbook_id}'
ASSET_SLUG='{safe_asset_slug}'

WORKSPACE_DIR='{ws}'
MIN_FREE_MB={mf}
MAX_ARTIFACT_MB={ma}
MAX_BUNDLE_MB={mb}
ROOT_PREFIX='/'

die() {{
    printf '[ERROR] %s\\n' "$1" >&2
    exit 1
}}

is_int_in_range() {{
    val="$1"
    min_v="$2"
    max_v="$3"
    case "$val" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "${{#val}}" -le 9 ] || return 1
    [ "$val" -ge "$min_v" ] && [ "$val" -le "$max_v" ]
}}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --workspace-dir)
            [ "$#" -ge 2 ] || die '--workspace-dir requires a value'
            WORKSPACE_DIR="$2"
            shift 2
            ;;
        --min-free-mb)
            [ "$#" -ge 2 ] || die '--min-free-mb requires a value'
            MIN_FREE_MB="$2"
            shift 2
            ;;
        --max-artifact-mb)
            [ "$#" -ge 2 ] || die '--max-artifact-mb requires a value'
            MAX_ARTIFACT_MB="$2"
            shift 2
            ;;
        --max-bundle-mb)
            [ "$#" -ge 2 ] || die '--max-bundle-mb requires a value'
            MAX_BUNDLE_MB="$2"
            shift 2
            ;;
        --root-prefix)
            [ "$#" -ge 2 ] || die '--root-prefix requires a value'
            ROOT_PREFIX="$2"
            shift 2
            ;;
        --help|-h)
            printf 'Usage: %s [--workspace-dir DIR] [--min-free-mb N] [--max-artifact-mb N] [--max-bundle-mb N] [--root-prefix DIR]\\n' "$0"
            exit 0
            ;;
        *)
            die "Unknown option: $1"
            ;;
    esac
done

is_int_in_range "$MIN_FREE_MB" 1 1048576 || die "Invalid --min-free-mb (expected 1..1048576): $MIN_FREE_MB"
is_int_in_range "$MAX_ARTIFACT_MB" 1 4096 || die "Invalid --max-artifact-mb (expected 1..4096): $MAX_ARTIFACT_MB"
is_int_in_range "$MAX_BUNDLE_MB" 1 16384 || die "Invalid --max-bundle-mb (expected 1..16384): $MAX_BUNDLE_MB"
[ "$MAX_ARTIFACT_MB" -le "$MAX_BUNDLE_MB" ] || die 'max-artifact-mb must not exceed max-bundle-mb'

validate_posix_path() {{
    p="$1"
    label="$2"
    allow_root="$3"
    [ -n "$p" ] || die "$label must not be empty"
    case "$p" in
        /*) ;;
        *) die "$label must be an absolute path: $p" ;;
    esac
    case "$p" in
        *//*) die "Refusing duplicate slashes in $label: $p" ;;
    esac
    case "/$p/" in
        */../*|*/./*) die "Refusing path traversal in $label: $p" ;;
    esac
    case "$p" in
        *'
'*|*'	'*) die "Refusing control whitespace in $label" ;;
    esac
    while [ "$p" != '/' ]; do
        case "$p" in
            */) p="${{p%/}}" ;;
            *) break ;;
        esac
    done
    if [ "$allow_root" != 'yes' ]; then
        case "$p" in
            /|/bin|/bin/*|/boot|/boot/*|/dev|/dev/*|/etc|/etc/*|/lib|/lib/*|/lib64|/lib64/*|/proc|/proc/*|/root|/root/*|/run|/run/*|/sbin|/sbin/*|/sys|/sys/*|/usr|/usr/*|/var|/var/log|/var/log/*|/var/lib|/var/lib/*|/var/run|/var/run/*|/var/spool|/var/spool/*|/var/cache|/var/cache/*)
                die "Refusing protected OS directory for $label: $p"
                ;;
        esac
    fi
    if [ "$p" != '/' ]; then
        cur=''
        rest="${{p#/}}"
        while [ -n "$rest" ]; do
            seg="${{rest%%/*}}"
            if [ "$seg" = "$rest" ]; then
                rest=''
            else
                rest="${{rest#*/}}"
            fi
            [ -n "$seg" ] || continue
            cur="$cur/$seg"
            if [ -L "$cur" ]; then
                die "Refusing symlink component in $label: $cur"
            fi
        done
    fi
    printf '%s' "$p"
}}

WORKSPACE_DIR="$(validate_posix_path "$WORKSPACE_DIR" 'workspace-dir' 'no')"
ROOT_PREFIX="$(validate_posix_path "$ROOT_PREFIX" 'root-prefix' 'yes')"
[ -d "$ROOT_PREFIX" ] || die "root-prefix directory does not exist: $ROOT_PREFIX"
[ ! -L "$ROOT_PREFIX" ] || die "Refusing symlink root-prefix: $ROOT_PREFIX"

# Verify disk headroom BEFORE creating directories or writing files
ANCESTOR="$WORKSPACE_DIR"
while [ ! -d "$ANCESTOR" ]; do
    NEXT="${{ANCESTOR%/*}}"
    [ -n "$NEXT" ] || NEXT='/'
    if [ "$NEXT" = "$ANCESTOR" ]; then
        break
    fi
    ANCESTOR="$NEXT"
done
[ -d "$ANCESTOR" ] || die "Unable to locate existing ancestor directory for $WORKSPACE_DIR"

AVAIL_KB="$(df -Pk "$ANCESTOR" 2>/dev/null | awk 'NR>1 {{ val=$(NF-2) }} END {{ print val }}')"
case "$AVAIL_KB" in
    ''|*[!0-9]*) die "Unable to determine free disk space on $ANCESTOR" ;;
esac
AVAIL_MB=$((AVAIL_KB / 1024))
if [ "$AVAIL_MB" -lt "$MIN_FREE_MB" ]; then
    die "Insufficient free disk space on $ANCESTOR (${{AVAIL_MB}} MB free < ${{MIN_FREE_MB}} MB required). Aborting without writing artifacts."
fi

WS_PARENT="${{WORKSPACE_DIR%/*}}"
[ -n "$WS_PARENT" ] || WS_PARENT='/'
if [ ! -e "$WORKSPACE_DIR" ] && [ ! -L "$WORKSPACE_DIR" ]; then
    if [ ! -d "$WS_PARENT" ]; then
        mkdir -p "$WS_PARENT"
    fi
    [ -d "$WS_PARENT" ] && [ ! -L "$WS_PARENT" ] || die "Workspace parent is invalid or symlink: $WS_PARENT"
    mkdir "$WORKSPACE_DIR" || die "Refusing pre-existing or race-created workspace directory: $WORKSPACE_DIR"
else
    [ ! -L "$WORKSPACE_DIR" ] && [ -d "$WORKSPACE_DIR" ] || die "Workspace directory is invalid or symlink: $WORKSPACE_DIR"
    [ -O "$WORKSPACE_DIR" ] || die "Refusing workspace directory not owned by current user: $WORKSPACE_DIR"
    for _pre_entry in "$WORKSPACE_DIR"/* "$WORKSPACE_DIR"/.*; do
        [ -e "$_pre_entry" ] || [ -L "$_pre_entry" ] || continue
        case "${{_pre_entry##*/}}" in
            .|..) continue ;;
        esac
        [ ! -L "$_pre_entry" ] || die "Refusing pre-existing symlink inside workspace directory: $_pre_entry"
    done
fi
[ -d "$WORKSPACE_DIR" ] && [ ! -L "$WORKSPACE_DIR" ] && [ -O "$WORKSPACE_DIR" ] || die "Workspace directory failed ownership/symlink verification: $WORKSPACE_DIR"

STAGE_DIR="$(mktemp -d "${{WORKSPACE_DIR}}/.vpp_stage_${{TRIAGE_ID}}.XXXXXX")"
[ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ] && [ ! -L "$STAGE_DIR" ] && [ -O "$STAGE_DIR" ] || die 'Failed to create private staging directory'
trap 'rm -rf "$STAGE_DIR"' EXIT INT TERM

MAX_BUNDLE_BYTES=$((MAX_BUNDLE_MB * 1048576))
MAX_ART_BYTES=$((MAX_ARTIFACT_MB * 1048576))
STAGE_CAP_BYTES=$((MAX_ART_BYTES + 1))
TOTAL_BYTES=0
MANIFEST_ROWS_FILE="$STAGE_DIR/manifest_rows.tmp"
[ ! -L "$MANIFEST_ROWS_FILE" ] || die "Refusing symlink staging manifest: $MANIFEST_ROWS_FILE"
: > "$MANIFEST_ROWS_FILE"

rpath() {{
    rel="$1"
    if [ "$ROOT_PREFIX" = '/' ]; then
        printf '/%s' "${{rel#/}}"
    else
        printf '%s/%s' "$ROOT_PREFIX" "${{rel#/}}"
    fi
}}

compute_sha256() {{
    fpath="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$fpath" | awk '{{ print $1 }}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$fpath" | awk '{{ print $1 }}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$fpath" | awk '{{ print $NF }}'
    else
        die 'No SHA-256 utility available (sha256sum, shasum, or openssl required)'
    fi
}}

file_size_bytes() {{
    wc -c < "$1" | awk '{{ print $1 + 0 }}'
}}

json_escape() {{
    awk 'BEGIN {{ first=1 }} {{
        gsub(/\\\\/, "\\\\\\\\")
        gsub(/"/, "\\\\\\"")
        gsub(/\\r/, "")
        gsub(/\\t/, "\\\\t")
        if (!first) printf "\\\\n"
        printf "%s", $0
        first=0
    }}'
}}

finalize_artifact() {{
    art_id="$1"
    kind="$2"
    fname="$3"
    cap_mb="$4"
    tmp_src="$5"
    status="$6"

    dst="$WORKSPACE_DIR/$fname"
    [ ! -L "$dst" ] || die "Refusing symlink artifact destination: $dst"

    art_cap_bytes=$((cap_mb * 1048576))
    if [ "$art_cap_bytes" -gt "$MAX_ART_BYTES" ]; then
        art_cap_bytes="$MAX_ART_BYTES"
    fi
    rem_bytes=$((MAX_BUNDLE_BYTES - TOTAL_BYTES))
    if [ "$rem_bytes" -lt 0 ]; then
        rem_bytes=0
    fi
    eff_cap="$art_cap_bytes"
    if [ "$rem_bytes" -lt "$eff_cap" ]; then
        eff_cap="$rem_bytes"
    fi

    src_size="$(file_size_bytes "$tmp_src")"
    truncated='false'
    if [ "$src_size" -gt "$eff_cap" ]; then
        truncated='true'
        if [ "$eff_cap" -gt 0 ]; then
            blocks=$((eff_cap / 4096))
            rem=$((eff_cap % 4096))
            if [ "$blocks" -gt 0 ]; then
                dd if="$tmp_src" of="$dst" bs=4096 count="$blocks" >/dev/null 2>&1 || true
            else
                : > "$dst"
            fi
            if [ "$rem" -gt 0 ]; then
                dd if="$tmp_src" ibs=4096 skip="$blocks" 2>/dev/null | dd bs=1 count="$rem" 2>/dev/null >> "$dst" || true
            fi
        else
            : > "$dst"
        fi
    else
        cp "$tmp_src" "$dst"
    fi
    rm -f "$tmp_src"

    written="$(file_size_bytes "$dst")"
    TOTAL_BYTES=$((TOTAL_BYTES + written))
    sha="$(compute_sha256 "$dst")"

    printf '    {{"artifact_id":"%s","collector_kind":"%s","filename":"%s","sha256":"%s","size_bytes":%s,"status":"%s","truncated":%s}}\\n' \
        "$art_id" "$kind" "$fname" "$sha" "$written" "$status" "$truncated" >> "$MANIFEST_ROWS_FILE"
}}

append_regular_bounded() {{
    src_file="$1"
    cap_kb="$2"
    if [ -f "$src_file" ] && [ ! -L "$src_file" ] && [ -r "$src_file" ]; then
        printf '=== FILE: %s ===\\n' "$src_file"
        dd if="$src_file" bs=1024 count="$cap_kb" 2>/dev/null || true
        printf '\\n'
    fi
}}

collect_linux_proc_tree() {{
    art_id="$1"
    fname="$2"
    cap_mb="$3"
    tmp="$STAGE_DIR/tmp_$fname"
    [ ! -L "$tmp" ] || die "Refusing symlink staging file: $tmp"
    proc_dir="$(rpath 'proc')"
    {{
        printf '[\\n'
        first_row=1
        if [ -d "$proc_dir" ] && [ ! -L "$proc_dir" ]; then
            for pdir in "$proc_dir"/[0-9]*; do
                [ -d "$pdir" ] || continue
                [ ! -L "$pdir" ] || continue
                pid="${{pdir##*/}}"
                case "$pid" in
                    ''|*[!0-9]*) continue ;;
                esac
                comm=''
                if [ -f "$pdir/comm" ] && [ ! -L "$pdir/comm" ] && [ -r "$pdir/comm" ]; then
                    comm="$(head -n 1 "$pdir/comm" 2>/dev/null | tr -d '\\000-\\010\\013\\014\\016-\\037\\177\\r\\n' || true)"
                fi
                ppid='0'
                if [ -f "$pdir/status" ] && [ ! -L "$pdir/status" ] && [ -r "$pdir/status" ]; then
                    ppid="$(awk '/^PPid:/ {{ print $2; exit }}' "$pdir/status" 2>/dev/null || printf '0')"
                    case "$ppid" in ''|*[!0-9]*) ppid='0' ;; esac
                fi
                cmdline=''
                if [ -f "$pdir/cmdline" ] && [ ! -L "$pdir/cmdline" ] && [ -r "$pdir/cmdline" ]; then
                    cmdline="$(dd if="$pdir/cmdline" bs=4096 count=1 2>/dev/null | tr '\\000' ' ' | tr -d '\\001-\\010\\013\\014\\016-\\037\\177\\r\\n' || true)"
                fi
                exe_target=''
                deleted_exe='false'
                if [ -L "$pdir/exe" ]; then
                    exe_target="$(readlink "$pdir/exe" 2>/dev/null | tr -d '\\000-\\010\\013\\014\\016-\\037\\177\\r\\n' || true)"
                elif [ -f "$pdir/exe_target" ] && [ ! -L "$pdir/exe_target" ] && [ -r "$pdir/exe_target" ]; then
                    exe_target="$(head -n 1 "$pdir/exe_target" 2>/dev/null | tr -d '\\000-\\010\\013\\014\\016-\\037\\177\\r\\n' || true)"
                fi
                case "$exe_target" in
                    *' (deleted)') deleted_exe='true' ;;
                esac
                esc_comm="$(printf '%s' "$comm" | json_escape)"
                esc_cmd="$(printf '%s' "$cmdline" | json_escape)"
                esc_exe="$(printf '%s' "$exe_target" | json_escape)"
                if [ "$first_row" -eq 0 ]; then
                    printf ',\\n'
                fi
                printf '  {{"pid":%s,"ppid":%s,"name":"%s","cmdline":"%s","exe":"%s","deleted_exe":%s}}' \
                    "$pid" "$ppid" "$esc_comm" "$esc_cmd" "$esc_exe" "$deleted_exe"
                first_row=0
            done
        fi
        printf '\\n]\\n'
    }} | head -c "$STAGE_CAP_BYTES" > "$tmp"
    finalize_artifact "$art_id" 'linux_proc_tree' "$fname" "$cap_mb" "$tmp" 'collected'
}}

collect_linux_sockets() {{
    art_id="$1"
    fname="$2"
    cap_mb="$3"
    tmp="$STAGE_DIR/tmp_$fname"
    [ ! -L "$tmp" ] || die "Refusing symlink staging file: $tmp"
    {{
        if [ "$ROOT_PREFIX" = '/' ]; then
            if command -v ss >/dev/null 2>&1; then
                ss -tunap 2>/dev/null | head -n 2000 || true
            elif command -v netstat >/dev/null 2>&1; then
                netstat -tunap 2>/dev/null | head -n 2000 || true
            fi
        fi
        append_regular_bounded "$(rpath 'proc/net/tcp')" 512
        append_regular_bounded "$(rpath 'proc/net/tcp6')" 512
    }} | head -c "$STAGE_CAP_BYTES" > "$tmp"
    finalize_artifact "$art_id" 'linux_sockets' "$fname" "$cap_mb" "$tmp" 'collected'
}}

collect_linux_container_meta() {{
    art_id="$1"
    fname="$2"
    cap_mb="$3"
    tmp="$STAGE_DIR/tmp_$fname"
    [ ! -L "$tmp" ] || die "Refusing symlink staging file: $tmp"
    {{
        if [ -e "$(rpath '.dockerenv')" ]; then
            printf 'marker: .dockerenv present\\n'
        fi
        if [ -e "$(rpath 'run/.containerenv')" ]; then
            printf 'marker: /run/.containerenv present\\n'
        fi
        append_regular_bounded "$(rpath 'proc/1/cgroup')" 256
        append_regular_bounded "$(rpath 'proc/self/mountinfo')" 512
        append_regular_bounded "$(rpath 'proc/1/mountinfo')" 512
    }} | head -c "$STAGE_CAP_BYTES" > "$tmp"
    finalize_artifact "$art_id" 'linux_container_meta' "$fname" "$cap_mb" "$tmp" 'collected'
}}

collect_linux_auth_logs() {{
    art_id="$1"
    fname="$2"
    cap_mb="$3"
    tmp="$STAGE_DIR/tmp_$fname"
    [ ! -L "$tmp" ] || die "Refusing symlink staging file: $tmp"
    cap_kb=$((cap_mb * 1024))
    {{
        append_regular_bounded "$(rpath 'var/log/auth.log')" "$cap_kb"
        append_regular_bounded "$(rpath 'var/log/secure')" "$cap_kb"
        if [ "$ROOT_PREFIX" = '/' ] && [ ! -r /var/log/auth.log ] && [ ! -r /var/log/secure ] && command -v journalctl >/dev/null 2>&1; then
            journalctl -u ssh -u sshd -n 500 --no-pager 2>/dev/null || true
        fi
    }} | head -c "$STAGE_CAP_BYTES" > "$tmp"
    finalize_artifact "$art_id" 'linux_auth_logs' "$fname" "$cap_mb" "$tmp" 'collected'
}}

collect_linux_web_logs() {{
    art_id="$1"
    fname="$2"
    cap_mb="$3"
    tmp="$STAGE_DIR/tmp_$fname"
    [ ! -L "$tmp" ] || die "Refusing symlink staging file: $tmp"
    cap_kb=$((cap_mb * 256))
    {{
        append_regular_bounded "$(rpath 'var/log/nginx/access.log')" "$cap_kb"
        append_regular_bounded "$(rpath 'var/log/nginx/error.log')" "$cap_kb"
        append_regular_bounded "$(rpath 'var/log/apache2/access.log')" "$cap_kb"
        append_regular_bounded "$(rpath 'var/log/httpd/access_log')" "$cap_kb"
    }} | head -c "$STAGE_CAP_BYTES" > "$tmp"
    finalize_artifact "$art_id" 'linux_web_logs' "$fname" "$cap_mb" "$tmp" 'collected'
}}

collect_linux_persistence() {{
    art_id="$1"
    fname="$2"
    cap_mb="$3"
    tmp="$STAGE_DIR/tmp_$fname"
    [ ! -L "$tmp" ] || die "Refusing symlink staging file: $tmp"
    {{
        append_regular_bounded "$(rpath 'etc/crontab')" 256
        cron_d="$(rpath 'etc/cron.d')"
        if [ -d "$cron_d" ] && [ ! -L "$cron_d" ]; then
            for cf in "$cron_d"/*; do
                append_regular_bounded "$cf" 64
            done
        fi
        sysd_dir="$(rpath 'etc/systemd/system')"
        if [ -d "$sysd_dir" ] && [ ! -L "$sysd_dir" ]; then
            for sf in "$sysd_dir"/*.service; do
                append_regular_bounded "$sf" 64
            done
        fi
        append_regular_bounded "$(rpath 'root/.ssh/authorized_keys')" 64
        home_dir="$(rpath 'home')"
        if [ -d "$home_dir" ] && [ ! -L "$home_dir" ]; then
            for ak in "$home_dir"/*/.ssh/authorized_keys; do
                append_regular_bounded "$ak" 64
            done
        fi
        for suid_base in "$(rpath 'usr/local/bin')" "$(rpath 'tmp')" "$(rpath 'var/tmp')"; do
            if [ -d "$suid_base" ] && [ ! -L "$suid_base" ]; then
                printf '=== SUID SCAN: %s ===\\n' "$suid_base"
                find "$suid_base" -maxdepth 3 -xdev -type f -perm -4000 2>/dev/null | head -n 200 || true
            fi
        done
    }} | head -c "$STAGE_CAP_BYTES" > "$tmp"
    finalize_artifact "$art_id" 'linux_persistence' "$fname" "$cap_mb" "$tmp" 'collected'
}}

{invocations_block}

COLLECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf '1970-01-01T00:00:00Z')"
MANIFEST_PATH="$WORKSPACE_DIR/collection_manifest.json"
[ ! -L "$MANIFEST_PATH" ] || die "Refusing symlink manifest path: $MANIFEST_PATH"

{{
    printf '{{\\n'
    printf '  "schema_version": "CollectionManifest@1.0",\\n'
    printf '  "triage_id": "%s",\\n' "$TRIAGE_ID"
    printf '  "asset_slug": "%s",\\n' "$ASSET_SLUG"
    printf '  "playbook_id": "%s",\\n' "$PLAYBOOK_ID"
    printf '  "platform": "linux",\\n'
    printf '  "collected_at_utc": "%s",\\n' "$COLLECTED_AT"
    printf '  "limits": {{"min_free_mb": %s, "max_artifact_mb": %s, "max_bundle_mb": %s}},\\n' \
        "$MIN_FREE_MB" "$MAX_ARTIFACT_MB" "$MAX_BUNDLE_MB"
    printf '  "total_bytes_written": %s,\\n' "$TOTAL_BYTES"
    printf '  "artifacts": [\\n'
    awk 'NR > 1 {{ printf ",\\n" }} {{ printf "%s", $0 }} END {{ if (NR > 0) printf "\\n" }}' "$MANIFEST_ROWS_FILE"
    printf '  ]\\n'
    printf '}}\\n'
}} > "$MANIFEST_PATH"

rm -f "$MANIFEST_ROWS_FILE"
printf 'Collection complete: %s\\n' "$MANIFEST_PATH"
"""
    return script


def render_target_playbook_markdown(
    *,
    plan: Dict[str, Any],
    target: Dict[str, Any],
    playbook: Dict[str, Any],
    script_rel_path: Optional[str] = None,
) -> str:
    """
    Render a sanitized, plain-English CISA 6-step DFIR playbook guide for a single target.
    For `appliance_manual` playbooks, emits exact vendor CLI/GUI export commands and expected
    filenames without generating executable scripts.
    """
    triage_id = _md_escape_inline(plan.get("triage_id") or "unknown", max_chars=64)
    run_id = _md_escape_inline(plan.get("run_id") or "unknown", max_chars=128)
    asset_id = _md_escape_inline(target.get("asset_id") or "unknown", max_chars=256)
    hostname = _md_escape_inline(target.get("hostname") or "N/A", max_chars=256)
    os_name = _md_escape_inline(target.get("os") or "Unknown", max_chars=256)
    platform = _md_escape_inline(target.get("target_platform") or playbook["target_platform"], max_chars=64)
    exec_mode = playbook["execution_mode"]
    pb_id = _md_escape_inline(playbook["playbook_id"], max_chars=64)
    pb_title = _md_escape_inline(playbook["title"], max_chars=256)
    routing_tier = _md_escape_inline(target.get("routing_tier") or "unknown", max_chars=64)
    cves = [_md_escape_inline(c, max_chars=64) for c in (target.get("cves") or [])]

    lines: List[str] = [
        f"# CISA BOD 26-04 Forensic Triage Runbook: {pb_title}",
        "",
        "> **SECURITY NOTICE — UNTRUSTED SCANNER DATA:** Scanner-derived asset titles, hostnames, "
        f"and vulnerability summaries below have been sanitized (`{UNTRUSTED_CONTENT_TRUST_TAG}`). "
        "Treat scanner fields strictly as context—never paste untrusted text into administrative shells.",
        "",
        "> **ASSISTIVE GUIDE DISCLAIMER — NO GUARANTEE OF NON-COMPROMISE:** VulnParse-Pin playbooks, "
        "ML archetype routing, read-only collector scripts, and automated IOC rules are assistive triage "
        "aids—not a guarantee that an asset is free of compromise, unexploitable, or compliant. Stealthy, "
        "novel, in-memory, or out-of-scope attacker activity may not appear in bounded artifacts. Always "
        "perform independent analyst validation and tune playbooks, asset context, and scoring policies "
        "to your organization's environment and priorities.",
        "",
        "## Target & Routing Summary",
        "",
        f"- **Triage Plan ID:** `{triage_id}`",
        f"- **Workspace Run ID:** `{run_id}`",
        f"- **Asset ID:** `{asset_id}` (Hostname: `{hostname}`, OS: `{os_name}`)",
        f"- **Target Platform:** `{platform}`",
        f"- **Selected Playbook:** `{pb_id}` (`execution_mode={exec_mode}`, `routing_tier={routing_tier}`)",
        f"- **Targeted CVEs:** {', '.join(f'`{c}`' for c in cves) if cves else 'None listed'}",
    ]
    if script_rel_path:
        lines.append(
            f"- **Generated Read-Only Collector Script:** `{_md_escape_inline(script_rel_path, max_chars=256)}`"
        )
    else:
        lines.append(
            "- **Execution Model:** Manual Vendor CLI / GUI DFIR Export (No executable `.sh`/`.ps1` script generated for edge appliance)"
        )

    findings = target.get("findings") or []
    if findings:
        lines.extend(
            [
                "",
                "### Matched Findings (Sanitized Context Only)",
                "",
                "| Finding ID | Primary CVE | SLA Bucket | Priority | Title |",
                "|------------|-------------|------------|----------|-------|",
            ]
        )
        for f in findings[:50]:
            fid = _md_escape_inline(f.get("finding_id") or "", max_chars=128)
            pcve = _md_escape_inline(f.get("primary_cve") or "N/A", max_chars=64)
            sla = _md_escape_inline(f.get("sla_bucket") or "N/A", max_chars=64)
            prio = _md_escape_inline(f.get("priority_tier") or "N/A", max_chars=32)
            ftitle = _md_escape_inline(f.get("title") or "", max_chars=180)
            lines.append(f"| `{fid}` | `{pcve}` | {sla} | {prio} | {ftitle} |")

    s1 = playbook["step_1_scoping"]
    lines.extend(
        [
            "",
            f"## Step 1 — Scoping & Volatility Preservation (SLA: {int(s1['sla_hours'])} hours)",
            "",
        ]
    )
    if s1.get("target_services"):
        svc_list = ", ".join(f"`{_md_escape_inline(s)}`" for s in s1["target_services"])
        lines.append(f"- **Target Services:** {svc_list}")
    for note in _as_str_list(s1.get("notes")):
        lines.append(f"> **Evidence Ordering Mandate:** {_md_escape_inline(note, max_chars=1024)}")
    lines.append("")
    for ev in _as_str_list(s1.get("exposure_verification")):
        lines.append(f"- [ ] {_md_escape_inline(ev, max_chars=512)}")

    s2_specs = playbook["step_2_preserve_and_collect"]
    lines.extend(
        [
            "",
            "## Step 2 — Preserve & Collect Forensic Artifacts",
            "",
            "| Artifact ID | Expected Filename | Collector Primitive | Required | Max Size (MB) | Description |",
            "|-------------|-------------------|---------------------|----------|---------------|-------------|",
        ]
    )
    for art in s2_specs:
        fname = resolve_collector_filename(art)
        max_mb = max(1, int(math.ceil(int(art["max_bytes"]) / float(1024 * 1024))))
        lines.append(
            f"| `{_md_escape_inline(art['artifact_id'])}` | `{_md_escape_inline(fname)}` | "
            f"`{_md_escape_inline(art['collector_kind'])}` | {'Yes' if art['required'] else 'No'} | "
            f"{max_mb} | {_md_escape_inline(art['description'], max_chars=300)} |"
        )

    if exec_mode == "appliance_manual":
        lines.extend(["", "### Vendor DFIR Export Checklist (Manual Steps)", ""])
        for art in s2_specs:
            fname = resolve_collector_filename(art)
            lines.append(f"#### `{_md_escape_inline(fname)}` (`{_md_escape_inline(art['artifact_id'])}`)")
            lines.append("")
            steps = (art.get("source_spec") or {}).get("commands_guide") or []
            for st_idx, step_txt in enumerate(steps, start=1):
                lines.append(f"{st_idx}. {_md_escape_inline(step_txt, max_chars=512)}")
            lines.append("")
        lines.append(
            "After exporting all required files above into a single staging directory, run "
            "`vpp triage pack` against that directory to perform offline IOC analysis and seal "
            "a `TriageEvidenceManifest@1.0` bundle."
        )
    elif script_rel_path:
        lines.extend(
            [
                "",
                "### Host Collection Execution",
                "",
                f"Run `{_md_escape_inline(script_rel_path)}` on the target host prior to patching or rebooting, "
                "then copy the output directory (including `collection_manifest.json`) to an isolated analysis workstation "
                "and execute `vpp triage pack`.",
            ]
        )

    s3 = playbook["step_3_critical_patching_stabilization"]
    lines.extend(["", "## Step 3 — Critical Patching & Stabilization", ""])
    for gate in _as_str_list(s3.get("pre_patch_gate")):
        lines.append(f"> **Pre-Patch Gate:** {_md_escape_inline(gate, max_chars=1024)}")
    lines.append("")
    for act in _as_str_list(s3.get("patch_guidance")):
        lines.append(f"- [ ] {_md_escape_inline(act, max_chars=512)}")
    for warn in _as_str_list(s3.get("reboot_warning")):
        lines.extend(["", f"> **Reboot Warning:** {_md_escape_inline(warn, max_chars=1024)}"])

    s4 = playbook["step_4_contain_and_control"]
    lines.extend(["", "## Step 4 — Contain & Control", ""])
    for heading, key in (
        ("Network Controls", "network_controls"),
        ("Credential Actions", "credential_actions"),
        ("HVA Stabilization", "hva_stabilization"),
    ):
        items = _as_str_list(s4.get(key))
        if items:
            lines.append(f"### {heading}")
            lines.append("")
            for act in items:
                lines.append(f"- [ ] {_md_escape_inline(act, max_chars=512)}")
            lines.append("")

    s5_rules = playbook["step_5_triage_analysis"]
    lines.extend(
        [
            "## Step 5 — Offline Triage Analysis (Automated IOC Rules)",
            "",
            "| Rule ID | Severity | Kind | Target Artifact IDs | MITRE ATT&CK | Rationale |",
            "|---------|----------|------|---------------------|--------------|-----------|",
        ]
    )
    for rule in s5_rules:
        aid_str = ", ".join(f"`{_md_escape_inline(a)}`" for a in rule["artifact_ids"])
        mitre = _md_escape_inline(rule.get("mitre_attack_id") or "N/A")
        lines.append(
            f"| `{_md_escape_inline(rule['rule_id'])}` | {rule['severity'].upper()} | "
            f"`{_md_escape_inline(rule['rule_kind'])}` | {aid_str} | {mitre} | "
            f"{_md_escape_inline(rule['rationale'], max_chars=300)} |"
        )

    s6 = playbook["step_6_escalation_decision"]
    lines.extend(
        [
            "",
            "## Step 6 — Escalation Decision Matrix",
            "",
            f"- **Escalation Severities:** {', '.join(s.upper() for s in s6['escalate_on_severities'])}",
        ]
    )
    for g in _as_str_list(s6.get("cisa_reporting_guidance")):
        lines.append(f"- **Suspicious / IR Escalation (`SUSPICIOUS_ESCALATE_IR`):** {_md_escape_inline(g, max_chars=1024)}")
    for c in _as_str_list(s6.get("clean_clearance_criteria")):
        lines.append(f"- **Clean Clearance (`CLEAN_NO_IOC_DETECTED`):** {_md_escape_inline(c, max_chars=1024)}")
    lines.append("")
    return "\n".join(lines)


def render_master_playbook_markdown(
    plan: Dict[str, Any],
    generated_files_by_slug: Dict[str, Dict[str, Optional[str]]],
) -> str:
    """Render master `PLAYBOOK.md` summarizing all targets in a `TriagePlan@1.0` kit."""
    triage_id = _md_escape_inline(plan.get("triage_id") or "unknown", max_chars=64)
    run_id = _md_escape_inline(plan.get("run_id") or "unknown", max_chars=128)
    plan_sha = _md_escape_inline(plan.get("plan_sha256") or "", max_chars=128)
    targets = plan.get("targets") or []

    lines: List[str] = [
        f"# VulnParse-Pin CISA BOD 26-04 Forensic Triage Kit (`{triage_id}`)",
        "",
        "> **SECURITY NOTICE — UNTRUSTED SCANNER DATA:** Scanner-originated descriptions in "
        f"`triage_plan.json` and guides below have been sanitized (`{UNTRUSTED_CONTENT_TRUST_TAG}`). "
        "Collector scripts contain zero untrusted scanner text and operate strictly read-only.",
        "",
        "> **ASSISTIVE GUIDE DISCLAIMER — NO GUARANTEE OF NON-COMPROMISE:** VulnParse-Pin playbooks, "
        "ML archetype routing, read-only collector scripts, and automated IOC rules are assistive triage "
        "aids—not a guarantee that an asset is free of compromise, unexploitable, or compliant. Stealthy, "
        "novel, in-memory, or out-of-scope attacker activity may not appear in bounded artifacts. Always "
        "perform independent analyst validation and tune playbooks, asset context, and scoring policies "
        "to your organization's environment and priorities.",
        "",
        "## Kit Overview",
        "",
        f"- **Triage Plan ID:** `{triage_id}`",
        f"- **Run ID:** `{run_id}`",
        f"- **Plan Canonical Digest:** `{plan_sha}`",
        f"- **Total Targeted Assets:** {len(targets)}",
        "",
    ]
    if not targets:
        lines.extend(
            [
                "No findings matched the selected BOD 26-04 forensic triage filters for this run.",
                "",
            ]
        )
        return "\n".join(lines)

    lines.extend(
        [
            "## Targeted Assets & Generated Collection Assets",
            "",
            "| Asset ID | Platform | Playbook | Execution Mode | Routing Tier | Collector Script | Runbook Guide |",
            "|----------|----------|----------|----------------|--------------|------------------|---------------|",
        ]
    )
    for tgt in targets:
        slug = str(tgt.get("safe_asset_slug") or "")
        file_map = generated_files_by_slug.get(slug, {})
        script_rel = file_map.get("script")
        guide_rel = file_map.get("guide")
        script_cell = f"`{_md_escape_inline(script_rel)}`" if script_rel else "Manual DFIR Export"
        guide_cell = f"`{_md_escape_inline(guide_rel)}`" if guide_rel else "N/A"
        lines.append(
            f"| `{_md_escape_inline(tgt.get('asset_id'))}` | `{_md_escape_inline(tgt.get('target_platform'))}` | "
            f"`{_md_escape_inline(tgt.get('playbook_id'))}` | `{_md_escape_inline(tgt.get('execution_mode'))}` | "
            f"`{_md_escape_inline(tgt.get('routing_tier'))}` | {script_cell} | {guide_cell} |"
        )

    lines.extend(
        [
            "",
            "## Next Steps",
            "",
            "1. Execute host collector scripts (or follow vendor appliance DFIR export guides) **before** applying patches or rebooting.",
            "2. Transfer collected artifact directories (with `collection_manifest.json`) to an isolated triage workstation.",
            "3. Run `vpp triage pack --plan triage_plan.json --artifacts <collected_dir> --out <bundle_dir>` to run offline IOC analysis and seal `TriageEvidenceManifest@1.0`.",
            "4. Run `vpp triage verify <bundle_dir>` to validate cryptographic integrity (`SHA256SUMS`, canonical digest, and optional HMAC).",
            "",
        ]
    )
    return "\n".join(lines)


def _safe_atomic_write_bytes(
    target_path: Path,
    payload: bytes,
    *,
    pfh: Optional[PermFileHandler],
    label: str,
    file_mode: int = 0o600,
    dir_mode: int = 0o700,
) -> Path:
    """Atomically and symlink-safely write raw bytes using O_NOFOLLOW temp staging."""
    if "\x00" in str(target_path):
        raise ValueError(f"{label} path contains forbidden NUL byte.")
    check_no_symlinks_or_loops(target_path, label=label)

    requested_mode = int(file_mode) & 0o777
    if pfh is not None:
        authorized = pfh.ensure_writable_file(
            target_path,
            label=label,
            create_parents=True,
            overwrite=True,
        )
        if (requested_mode & 0o100) != 0:
            effective_mode = requested_mode
        else:
            effective_mode = (
                int(pfh.file_mode) & 0o777 if pfh.file_mode is not None else requested_mode
            )
    else:
        authorized = target_path.expanduser()
        parent = authorized.parent
        check_no_symlinks_or_loops(parent, label=f"{label} parent directory")
        if not parent.exists():
            if os.name == "posix":
                with _UMASK_LOCK:
                    prev_umask = os.umask(0o777 & ~dir_mode)
                    try:
                        parent.mkdir(mode=dir_mode, parents=True, exist_ok=True)
                    finally:
                        os.umask(prev_umask)
            else:
                parent.mkdir(parents=True, exist_ok=True)
        effective_mode = requested_mode

    check_no_symlinks_or_loops(authorized, label=label)
    if os.path.lexists(str(authorized)):
        st_ex = os.lstat(str(authorized))
        if stat.S_ISLNK(st_ex.st_mode) or not stat.S_ISREG(st_ex.st_mode):
            raise ValueError(f"Refusing non-regular or symlink {label}: {authorized}")
        if (
            os.name == "posix"
            and stat.S_ISREG(st_ex.st_mode)
            and int(getattr(st_ex, "st_nlink", 1)) > 1
        ):
            raise ValueError(
                f"Refusing hardlinked regular destination for {label} "
                f"(st_nlink={st_ex.st_nlink}): {authorized}"
            )

    tmp_path = authorized.with_name(f".{authorized.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    unlink_tmp = True
    try:
        if os.name == "posix":
            with _UMASK_LOCK:
                prev_umask = os.umask(0o777 & ~effective_mode)
                try:
                    fd = os.open(str(tmp_path), open_flags, effective_mode)
                finally:
                    os.umask(prev_umask)
        else:
            fd = os.open(str(tmp_path), open_flags, effective_mode)
        st_tmp = os.fstat(fd)
        if not stat.S_ISREG(st_tmp.st_mode):
            raise ValueError(f"Refusing non-regular staging file for {label}: {tmp_path}")
        if (
            os.name == "posix"
            and stat.S_ISREG(st_tmp.st_mode)
            and int(getattr(st_tmp, "st_nlink", 1)) > 1
        ):
            raise ValueError(
                f"Refusing hardlinked staging file for {label} "
                f"(st_nlink={st_tmp.st_nlink}): {tmp_path}"
            )
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, effective_mode)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload)
            fh.flush()
        check_no_symlinks_or_loops(authorized, label=label)
        if os.path.lexists(str(authorized)):
            st_final = os.lstat(str(authorized))
            if stat.S_ISLNK(st_final.st_mode) or not stat.S_ISREG(st_final.st_mode):
                raise ValueError(f"Refusing non-regular or symlink {label}: {authorized}")
            if (
                os.name == "posix"
                and stat.S_ISREG(st_final.st_mode)
                and int(getattr(st_final, "st_nlink", 1)) > 1
            ):
                raise ValueError(
                    f"Refusing hardlinked regular destination for {label} "
                    f"(st_nlink={st_final.st_nlink}): {authorized}"
                )
        os.replace(str(tmp_path), str(authorized))
        unlink_tmp = False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if unlink_tmp:
            try:
                if os.path.lexists(str(tmp_path)):
                    os.unlink(str(tmp_path))
            except OSError:
                pass
    return authorized


def compile_triage_plan_kit_blobs(
    plan: Dict[str, Any],
    *,
    playbooks: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Tuple[bytes, int]]:
    """
    Pure in-memory compiler returning ``{rel_posix_path: (utf8_bytes, file_mode)}``
    for a complete CISA BOD 26-04 forensic triage kit with zero filesystem access:
      - ``triage_plan.json``
      - ``PLAYBOOK.md``
      - Per-target ``guides/PLAYBOOK_<safe_asset>.md``
      - Per-host ``scripts/collect_windows_<safe_asset>.ps1`` or ``scripts/collect_linux_<safe_asset>.sh``
        (NEVER generated for ``appliance_manual`` targets)
      - ``SHA256SUMS`` covering every generated file in sorted relative POSIX order.
    """
    if not isinstance(plan, dict) or plan.get("schema_version") != "TriagePlan@1.0":
        raise ValueError("Expected valid TriagePlan@1.0 dictionary.")
    triage_id = str(plan.get("triage_id") or "")
    if not _TRIAGE_ID_RE.fullmatch(triage_id):
        raise ValueError(f"Invalid triage_id in plan: {triage_id!r}")

    resolved_playbooks: Dict[str, Dict[str, Any]] = load_builtin_playbooks()
    if playbooks:
        for pid, pb in playbooks.items():
            validated = validate_playbook(pb, source=str(pid))
            resolved_playbooks[validated["playbook_id"]] = validated

    limits = plan.get("limits") if isinstance(plan.get("limits"), dict) else {}
    min_free_mb, max_artifact_mb, max_bundle_mb = validate_resource_limits(
        int(limits.get("min_free_mb", 512)),
        int(limits.get("max_artifact_mb", 64)),
        int(limits.get("max_bundle_mb", 256)),
    )
    custom_ws = limits.get("collection_workspace")

    file_blobs: Dict[str, Tuple[bytes, int]] = {}
    generated_by_slug: Dict[str, Dict[str, Optional[str]]] = {}

    plan_json = (
        json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    file_blobs["triage_plan.json"] = (plan_json, 0o600)

    for tgt in plan.get("targets") or []:
        if not isinstance(tgt, dict):
            continue
        pb_id = str(tgt.get("playbook_id") or "")
        pb = resolved_playbooks.get(pb_id)
        if pb is None:
            raise ValueError(f"Playbook '{pb_id}' referenced by triage plan is not loaded.")

        slug = make_safe_asset_slug(str(tgt.get("safe_asset_slug") or tgt.get("asset_id") or "asset"))
        script_rel: Optional[str] = None

        if pb["execution_mode"] == "host_script":
            plat = pb["target_platform"]
            if plat == "windows":
                script_rel = f"scripts/collect_windows_{slug}.ps1"
                script_text = compile_windows_powershell_collector(
                    triage_id=triage_id,
                    safe_asset_slug=slug,
                    playbook=pb,
                    collection_workspace=custom_ws,
                    min_free_mb=min_free_mb,
                    max_artifact_mb=max_artifact_mb,
                    max_bundle_mb=max_bundle_mb,
                )
                file_blobs[script_rel] = (script_text.encode("utf-8"), 0o600)
            elif plat == "linux":
                script_rel = f"scripts/collect_linux_{slug}.sh"
                script_text = compile_linux_posix_collector(
                    triage_id=triage_id,
                    safe_asset_slug=slug,
                    playbook=pb,
                    collection_workspace=custom_ws,
                    min_free_mb=min_free_mb,
                    max_artifact_mb=max_artifact_mb,
                    max_bundle_mb=max_bundle_mb,
                )
                file_blobs[script_rel] = (script_text.encode("utf-8"), 0o700)

        guide_rel = f"guides/PLAYBOOK_{slug}.md"
        guide_text = render_target_playbook_markdown(
            plan=plan,
            target=tgt,
            playbook=pb,
            script_rel_path=script_rel,
        )
        file_blobs[guide_rel] = (guide_text.encode("utf-8"), 0o600)
        generated_by_slug[slug] = {"script": script_rel, "guide": guide_rel}

    master_md = render_master_playbook_markdown(plan, generated_by_slug)
    file_blobs["PLAYBOOK.md"] = (master_md.encode("utf-8"), 0o600)

    sha_lines: List[str] = []
    for rel_posix in sorted(file_blobs.keys()):
        digest = hashlib.sha256(file_blobs[rel_posix][0]).hexdigest()
        sha_lines.append(f"{digest}  {rel_posix}")
    file_blobs["SHA256SUMS"] = (("\n".join(sha_lines) + "\n").encode("utf-8"), 0o600)
    return file_blobs


def write_triage_plan_kit(
    plan: Dict[str, Any],
    output_dir: Union[Path, str],
    *,
    pfh: Optional[PermFileHandler] = None,
    playbooks: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, str]:
    """
    Write a complete, symlink-safe CISA BOD 26-04 forensic triage kit into ``output_dir``:
      - ``triage_plan.json``
      - ``PLAYBOOK.md``
      - Per-target ``guides/PLAYBOOK_<safe_asset>.md``
      - Per-host ``scripts/collect_windows_<safe_asset>.ps1`` or ``scripts/collect_linux_<safe_asset>.sh``
        (NEVER generated for ``appliance_manual`` targets)
      - ``SHA256SUMS`` covering every generated file in sorted relative POSIX order.
    """
    if not isinstance(plan, dict) or plan.get("schema_version") != "TriagePlan@1.0":
        raise ValueError("Expected valid TriagePlan@1.0 dictionary.")
    triage_id = str(plan.get("triage_id") or "")
    if not _TRIAGE_ID_RE.fullmatch(triage_id):
        raise ValueError(f"Invalid triage_id in plan: {triage_id!r}")

    if not isinstance(output_dir, (Path, str)) or not str(output_dir).strip():
        raise ValueError("output_dir must be a non-empty path.")
    out_dir = Path(output_dir).expanduser()
    check_no_symlinks_or_loops(out_dir, label="triage plan kit directory")
    if out_dir.exists() and not out_dir.is_dir():
        raise ValueError(f"Expected directory for triage plan kit, found non-directory: {out_dir}")

    file_blobs = compile_triage_plan_kit_blobs(plan, playbooks=playbooks)

    written: Dict[str, str] = {}
    for rel_posix in sorted(file_blobs.keys()):
        blob, mode = file_blobs[rel_posix]
        dest = out_dir / Path(*rel_posix.split("/"))
        saved = _safe_atomic_write_bytes(
            dest,
            blob,
            pfh=pfh,
            label=f"triage kit '{rel_posix}'",
            file_mode=mode,
        )
        written[rel_posix] = str(saved)
    return written


__all__ = [
    "compile_linux_posix_collector",
    "compile_triage_plan_kit_blobs",
    "compile_windows_powershell_collector",
    "default_collection_workspace",
    "make_safe_asset_slug",
    "render_master_playbook_markdown",
    "render_target_playbook_markdown",
    "validate_collection_workspace",
    "validate_resource_limits",
    "write_triage_plan_kit",
]
