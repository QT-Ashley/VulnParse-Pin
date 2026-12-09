# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Single-source mechanical release, packaging, lockfile, and documentation drift gate.

Runs exclusively on the Python 3.11+ standard library so it executes cleanly in local
sandboxes, PR CI, non-prod release rehearsals, and tag-triggered release gates.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from typing import Any
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[1]

_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[.-][0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?\Z")
_SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_DOCKER_FROM_SHA_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}(?:\s+AS\s+\w+)?\Z", re.IGNORECASE)
_HASH_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})\b")
_PIP_INSTALL_RE = re.compile(r"\bpip(?:3)?\s+install\b")
_PY_BUILD_RE = re.compile(r"\bpython(?:3(?:\.\d+)?)?[\"']?\s+-m\s+build\b")
_GITLAB_PY_BUILD_RE = re.compile(
    r"""(?:python(?:3(?:\.\d+)?)?|\$\{?[A-Za-z0-9_]*PY[A-Za-z0-9_]*\}?)["']?\s+-m\s+build\b"""
)
_RUBY_PIP_INSTALL_RE = re.compile(
    r"""(?:["']pip(?:3)?["']\s*,\s*["']install["']|\bpip(?:3)?\s+install\b)"""
)
_RUBY_PY_BUILD_RE = re.compile(
    r"""(?:["']-m["']\s*,\s*["']build["']|\bpython(?:3(?:\.\d+)?)?["']?\s+-m\s+build\b)"""
)
_RUBY_UPGRADE_PIP_RE = re.compile(r"""(?:--upgrade\s+pip|["']--upgrade["']\s*,\s*["']pip["'])""")
_TEST_HARDCODED_CLI_VER_RE = re.compile(
    r"\bassert\b[^\n]*(?:['\"]vpp\s+[0-9]+\.[0-9]+\.[0-9]+['\"]"
    r"|['\"][0-9]+\.[0-9]+\.[0-9]+['\"]\s+in\s+[A-Za-z_][A-Za-z0-9_]*\.stdout)"
)
_PRIVATE_LAB_LEAK_RE = re.compile(
    r"(?:Dockerfile\.lab|docker-compose\.lab\.yml|nas-vpp-lab\.sh|\.lab_targets)"
)
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")

LOCKFILE_NAMES = (
    "requirements-build.txt",
    "requirements-core.txt",
    "requirements-ui.txt",
    "requirements-runtime.txt",
    "requirements-sbom.txt",
    "requirements-ci.txt",
    "requirements-docs.txt",
)

REQUIRED_TRACKED_FILES = (
    "scripts/check_release_drift.py",
    "scripts/generate_validation_showcase.py",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    ".github/workflows/release-rehearsal.yml",
    ".github/workflows/docs-pages.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/scorecard.yml",
    ".github/workflows/ml-quarterly-retrain.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/dependabot.yml",
    ".gitlab-ci.yml",
    ".gitlab/merge_request_templates/Default.md",
    "examples/deploy/requirements-runtime.txt",
    "fuzz/__init__.py",
    "fuzz/fuzz_parsers.py",
    "fuzz/targets.py",
    "packaging/build_linux_pkg.py",
    "packaging/build_pkg_repos.py",
    "packaging/build_homebrew_bottle.py",
    "packaging/generate_cli_assets.py",
    "packaging/r2_sync.py",
    "packaging/python_standalone.json",
    "plugins/vpp-mcp/plugin.json",
    "plugins/vpp-mcp/mcp_config.json",
    "plugins/vpp-mcp/.mcp.json",
    "benchmarks/ml/harvest_corpus.py",
    "benchmarks/ml/scorecard.json",
    "benchmarks/ml/corpus/dataset_manifest.json",
    "benchmarks/ml/corpus/aci_train.jsonl",
    "benchmarks/ml/corpus/aci_eval.jsonl",
    "benchmarks/ml/corpus/pre_kev_train.jsonl",
    "benchmarks/ml/corpus/pre_kev_eval.jsonl",
    "src/vulnparse_pin/resources/models/aci_v3_core.json",
    "src/vulnparse_pin/resources/models/aci_v3_core.json.sig.json",
    "src/vulnparse_pin/resources/models/pre_kev_v1_core.json",
    "src/vulnparse_pin/resources/models/pre_kev_v1_core.json.sig.json",
    "src/vulnparse_pin/resources/models/corpus/corpus_manifest.json",
    "src/vulnparse_pin/resources/models/corpus/aci_reference.jsonl",
    "src/vulnparse_pin/resources/models/corpus/pre_kev_reference.jsonl",
)

STATIC_0644_ASSETS = (
    "scripts/check_release_drift.py",
    "CONTRIBUTING.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".gitlab/merge_request_templates/Default.md",
    "examples/deploy/requirements-runtime.txt",
    "packaging/requirements-build.txt",
    "packaging/requirements-core.txt",
    "packaging/requirements-ui.txt",
    "packaging/requirements-runtime.txt",
    "packaging/requirements-sbom.txt",
    "packaging/requirements-ci.txt",
    "packaging/requirements-docs.txt",
    "plugins/vpp-mcp/plugin.json",
    "plugins/vpp-mcp/mcp_config.json",
    "plugins/vpp-mcp/.mcp.json",
    "benchmarks/ml/scorecard.json",
    "benchmarks/ml/corpus/dataset_manifest.json",
    "benchmarks/ml/corpus/aci_train.jsonl",
    "benchmarks/ml/corpus/aci_eval.jsonl",
    "benchmarks/ml/corpus/pre_kev_train.jsonl",
    "benchmarks/ml/corpus/pre_kev_eval.jsonl",
    "src/vulnparse_pin/resources/models/aci_v3_core.json",
    "src/vulnparse_pin/resources/models/aci_v3_core.json.sig.json",
    "src/vulnparse_pin/resources/models/pre_kev_v1_core.json",
    "src/vulnparse_pin/resources/models/pre_kev_v1_core.json.sig.json",
    "src/vulnparse_pin/resources/models/corpus/corpus_manifest.json",
    "src/vulnparse_pin/resources/models/corpus/aci_reference.jsonl",
    "src/vulnparse_pin/resources/models/corpus/pre_kev_reference.jsonl",
)


def extract_canonical_version(repo_root: Path) -> str:
    """Parse __version__ from src/vulnparse_pin/__init__.py via AST."""
    init_path = repo_root / "src" / "vulnparse_pin" / "__init__.py"
    tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=str(init_path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value
    raise ValueError(f"Could not find string literal __version__ in {init_path}")


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _parse_version_tuple(raw_version: str) -> tuple[Any, ...]:
    s = raw_version.strip().lower()
    m = re.fullmatch(
        r"(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)"
        r"(?:[._-]?(alpha|a|beta|b|rc|c|pre|preview)[._-]?([0-9]+))?"
        r"(?:[._-]?(post|rev|r)[._-]?([0-9]+))?"
        r"(?:[._-]?dev[._-]?([0-9]+))?",
        s,
    )
    if not m:
        raise ValueError(f"Unparseable version string: {raw_version!r}")
    epoch_s, rel_s, pre_l, pre_n, post_l, post_n, dev_n = m.groups()
    epoch = int(epoch_s) if epoch_s is not None else 0
    rel_parts = [int(p) for p in rel_s.split(".")]
    while len(rel_parts) > 1 and rel_parts[-1] == 0:
        rel_parts.pop()
    pre_order = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
    if pre_l is not None:
        pre_key = (0, pre_order[pre_l], int(pre_n))
    elif dev_n is not None and post_l is None:
        pre_key = (-1, 0, 0)
    else:
        pre_key = (1, 0, 0)
    post_key = (1, int(post_n)) if post_l is not None else (0, 0)
    dev_key = (0, int(dev_n)) if dev_n is not None else (1, 0)
    return (epoch, tuple(rel_parts), pre_key, post_key, dev_key)


def _parse_lockfile(req_path: Path) -> tuple[dict[str, tuple[str, frozenset[str]]], list[str]]:
    issues: list[str] = []
    if not req_path.is_file():
        return {}, [f"Gate 2: missing lockfile {req_path}"]
    raw_lines = [
        ln.strip()
        for ln in req_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    joined = "\n".join(raw_lines).replace("\\\n", " ").splitlines()
    if len(joined) < 3:
        issues.append(f"Gate 2: unexpectedly few entries ({len(joined)}) in {req_path.name}")
    parsed: dict[str, tuple[str, frozenset[str]]] = {}
    for entry in joined:
        m = re.match(r"^([A-Za-z0-9._-]+)\s*==\s*([^\s\\;]+)", entry)
        if not m:
            issues.append(f"Gate 2: unpinned spec in {req_path.name}: {entry!r}")
            continue
        hashes = frozenset(_HASH_RE.findall(entry))
        if not hashes:
            issues.append(f"Gate 2: missing --hash=sha256:<64-hex> in {req_path.name}: {entry!r}")
            continue
        pkg = _normalize_pkg_name(m.group(1))
        ver = m.group(2)
        if pkg in parsed and parsed[pkg][0] != ver:
            issues.append(
                f"Gate 2: conflicting duplicate pin for {pkg} in {req_path.name}: {parsed[pkg][0]} vs {ver}"
            )
            continue
        parsed[pkg] = (ver, hashes)
    return parsed, issues


def _iter_shell_segments(raw_script: str) -> list[str]:
    non_comment = "\n".join(
        ln for ln in raw_script.splitlines() if not ln.lstrip().startswith("#")
    )
    joined = re.sub(r"\\\r?\n", " ", non_comment)
    return [seg.strip() for seg in re.split(r"(?:\r?\n|;|&&|\|\|)", joined) if seg.strip()]


def _dockerignore_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    cleaned = pattern.strip().lstrip("/").rstrip("/")
    parts: list[str] = ["^"]
    idx = 0
    length = len(cleaned)
    while idx < length:
        if cleaned.startswith("**/", idx):
            parts.append("(?:.*/)?")
            idx += 3
        elif cleaned.startswith("/**", idx):
            parts.append("(?:/.*)?")
            idx += 3
        elif cleaned.startswith("**", idx):
            parts.append(".*")
            idx += 2
        elif cleaned[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif cleaned[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(cleaned[idx]))
            idx += 1
    parts.append(r"\Z")
    return re.compile("".join(parts))


def is_dockerignored(rel_posix_path: str, dockerignore_lines: list[str]) -> bool:
    """Evaluate .dockerignore rules using moby last-match-wins semantics."""
    norm = rel_posix_path.strip().lstrip("/").rstrip("/")
    segments = norm.split("/")
    prefixes = ["/".join(segments[:i]) for i in range(1, len(segments) + 1)]
    excluded = False
    for raw in dockerignore_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        is_neg = stripped.startswith("!")
        pat = stripped[1:].strip() if is_neg else stripped
        if not pat:
            continue
        regex = _dockerignore_pattern_to_regex(pat)
        if any(regex.match(prefix) for prefix in prefixes):
            excluded = not is_neg
    return excluded


def scan_test_source_for_hardcoded_cli_version(source: str, label: str) -> list[str]:
    """Detect hardcoded CLI version literals (e.g. '2.1.0' in proc.stdout) in test assertions."""
    issues: list[str] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        if _TEST_HARDCODED_CLI_VER_RE.search(line):
            issues.append(
                f"Gate 1: hardcoded CLI version assertion in {label}:{lineno} (compare against __version__ instead)"
            )
    return issues


def check_changelog_parity(changelog_text: str, version: str) -> list[str]:
    """Validate [Unreleased] ordering, current release heading, and bottom compare links."""
    issues: list[str] = []
    target_ver = version.strip()
    is_prerelease = "-" in target_ver
    base_ver = target_ver.split("-", 1)[0]
    lines = changelog_text.splitlines()
    unreleased_idx: int | None = None
    release_idx: int | None = None
    for idx, line in enumerate(lines, start=1):
        if unreleased_idx is None and line.startswith("## [Unreleased]"):
            unreleased_idx = idx
        if release_idx is None and line.startswith(f"## [{target_ver}]"):
            release_idx = idx
    if unreleased_idx is None:
        issues.append("Gate 1: CHANGELOG.md missing '## [Unreleased]' section")
    if release_idx is None:
        issues.append(f"Gate 1: CHANGELOG.md missing release heading for {target_ver}")
    if unreleased_idx is not None and release_idx is not None and unreleased_idx >= release_idx:
        issues.append("Gate 1: CHANGELOG.md '## [Unreleased]' must appear above current release heading")

    if is_prerelease:
        if any(line.startswith(f"## [{base_ver}]") for line in lines):
            issues.append(
                f"Gate 1: CHANGELOG.md contains stable heading '## [{base_ver}]' for pre-release version {target_ver!r}"
            )
        stable_unrel_re = re.compile(
            rf"^\[Unreleased\]:\s+https://github\.com/QT-Ashley/VulnParse-Pin/compare/v{re.escape(base_ver)}\.\.\.HEAD\s*$",
            re.MULTILINE,
        )
        if stable_unrel_re.search(changelog_text):
            issues.append(
                f"Gate 1: CHANGELOG.md uses stable compare link v{base_ver}...HEAD for pre-release version {target_ver!r}"
            )
        stable_rel_re = re.compile(
            rf"^\[{re.escape(base_ver)}\]:\s+https://github\.com/QT-Ashley/VulnParse-Pin/compare/\S+\.\.\.v{re.escape(base_ver)}\s*$",
            re.MULTILINE,
        )
        if stable_rel_re.search(changelog_text):
            issues.append(
                f"Gate 1: CHANGELOG.md contains stable bottom compare link [{base_ver}] for pre-release version {target_ver!r}"
            )

    unreleased_link = f"[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v{target_ver}...HEAD"
    unreleased_link_re = re.compile(
        rf"^\[Unreleased\]:\s+https://github\.com/QT-Ashley/VulnParse-Pin/compare/v{re.escape(target_ver)}\.\.\.HEAD\s*$",
        re.MULTILINE,
    )
    if not unreleased_link_re.search(changelog_text):
        issues.append(f"Gate 1: CHANGELOG.md missing compare link {unreleased_link!r}")
    rel_link_re = re.compile(
        rf"^\[{re.escape(target_ver)}\]:\s+https://github\.com/QT-Ashley/VulnParse-Pin/compare/\S+\.\.\.v{re.escape(target_ver)}\s*$",
        re.MULTILINE,
    )
    if not rel_link_re.search(changelog_text):
        issues.append(f"Gate 1: CHANGELOG.md missing bottom compare link for [{target_ver}]")
    return issues


def check_public_doc_text_leaks(doc_text: str, rel_label: str) -> list[str]:
    """Reject private local lab file references in public documentation."""
    match = _PRIVATE_LAB_LEAK_RE.search(doc_text)
    if match:
        return [f"Gate 6: private lab reference {match.group(0)!r} leaked in public doc {rel_label}"]
    return []


def _check_gate1_version_manifests_and_tests(
    repo_root: Path, version: str, expect_version: str | None
) -> list[str]:
    issues: list[str] = []
    if not _SEMVER_RE.match(version):
        issues.append(f"Gate 1: invalid canonical __version__={version!r}")
    if expect_version is not None and expect_version != version:
        issues.append(f"Gate 1: expected version {expect_version!r} != canonical __version__ {version!r}")

    plugin_path = repo_root / "plugins" / "vpp-mcp" / "plugin.json"
    if not plugin_path.is_file():
        issues.append("Gate 1: missing plugins/vpp-mcp/plugin.json")
    else:
        plugin_meta = json.loads(plugin_path.read_text(encoding="utf-8"))
        if plugin_meta.get("version") != version:
            issues.append(
                f"Gate 1: plugins/vpp-mcp/plugin.json version={plugin_meta.get('version')!r} != {version!r}"
            )

    root_df = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    deploy_df = (repo_root / "examples" / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    compose_raw = (repo_root / "examples" / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    k8s_raw = (repo_root / "examples" / "deploy" / "k8s-cronjob-vpp-drift.yaml").read_text(encoding="utf-8")

    if f'ARG VPP_VERSION="{version}"' not in root_df:
        issues.append(f"Gate 1: Dockerfile missing ARG VPP_VERSION=\"{version}\"")
    if f'ARG VPP_PYPI_VERSION="{version}"' not in deploy_df:
        issues.append(f"Gate 1: examples/deploy/Dockerfile missing ARG VPP_PYPI_VERSION=\"{version}\"")
    if f"ghcr.io/qt-ashley/vulnparse-pin:{version}" not in compose_raw:
        issues.append(
            f"Gate 1: examples/deploy/docker-compose.yml missing ghcr.io/qt-ashley/vulnparse-pin:{version}"
        )
    if f"ghcr.io/qt-ashley/vulnparse-pin:{version}" not in k8s_raw:
        issues.append(
            f"Gate 1: examples/deploy/k8s-cronjob-vpp-drift.yaml missing ghcr.io/qt-ashley/vulnparse-pin:{version}"
        )

    changelog_text = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
    issues.extend(check_changelog_parity(changelog_text, version))

    tests_dir = repo_root / "tests"
    if tests_dir.is_dir():
        for test_file in sorted(tests_dir.rglob("*.py")):
            rel = test_file.relative_to(repo_root).as_posix()
            issues.extend(
                scan_test_source_for_hardcoded_cli_version(
                    test_file.read_text(encoding="utf-8"), rel
                )
            )
    return issues


def _check_gate2_lockfiles_and_pyproject(repo_root: Path) -> list[str]:
    issues: list[str] = []
    parsed_maps: dict[str, dict[str, tuple[str, frozenset[str]]]] = {}
    for name in LOCKFILE_NAMES:
        req_path = repo_root / "packaging" / name
        parsed, file_issues = _parse_lockfile(req_path)
        issues.extend(file_issues)
        parsed_maps[name] = parsed

    deploy_req = repo_root / "examples" / "deploy" / "requirements-runtime.txt"
    pkg_runtime = repo_root / "packaging" / "requirements-runtime.txt"
    if not deploy_req.is_file():
        issues.append("Gate 2: missing examples/deploy/requirements-runtime.txt")
    elif pkg_runtime.is_file() and deploy_req.read_bytes() != pkg_runtime.read_bytes():
        issues.append("Gate 2: examples/deploy/requirements-runtime.txt drifted from packaging/requirements-runtime.txt")

    # Cross-lockfile parity: 0 version splits and identical hash sets for shared packages
    seen_pkg: dict[str, tuple[str, str, frozenset[str]]] = {}
    for name, pkg_map in parsed_maps.items():
        for pkg, (ver, hashes) in pkg_map.items():
            if pkg not in seen_pkg:
                seen_pkg[pkg] = (name, ver, hashes)
            else:
                first_name, first_ver, first_hashes = seen_pkg[pkg]
                if ver != first_ver:
                    issues.append(
                        f"Gate 2: version split for {pkg}: {first_name}=={first_ver} vs {name}=={ver}"
                    )
                elif hashes != first_hashes:
                    issues.append(
                        f"Gate 2: hash set mismatch for {pkg}=={ver} between {first_name} and {name}"
                    )

    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    build_reqs = list((pyproject.get("build-system") or {}).get("requires") or [])
    project_cfg = pyproject.get("project") or {}
    core_deps = list(project_cfg.get("dependencies") or [])
    opt_deps = project_cfg.get("optional-dependencies") or {}

    closure_specs: dict[str, list[str]] = {
        "requirements-build.txt": build_reqs
        + [
            s
            for s in opt_deps.get("dev", [])
            if _normalize_pkg_name(re.split(r"[<>=!~;\s\[]", s, maxsplit=1)[0]) == "build"
        ],
        "requirements-core.txt": core_deps,
        "requirements-ui.txt": core_deps + list(opt_deps.get("ui") or []),
        "requirements-runtime.txt": core_deps
        + list(opt_deps.get("ui") or [])
        + list(opt_deps.get("mcp") or []),
        "requirements-sbom.txt": list(opt_deps.get("sbom") or []),
        "requirements-ci.txt": (
            build_reqs
            + core_deps
            + list(opt_deps.get("dev") or [])
            + list(opt_deps.get("ui") or [])
            + list(opt_deps.get("mcp") or [])
            + list(opt_deps.get("sbom") or [])
        ),
    }
    spec_re = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(.*)$")
    clause_re = re.compile(r"^(>=|<=|==|!=|>|<)\s*([0-9][0-9A-Za-z._-]*)$")

    for req_name, specs in closure_specs.items():
        pkg_map = parsed_maps.get(req_name, {})
        for raw_spec in specs:
            no_marker = raw_spec.split(";", 1)[0].strip()
            m = spec_re.match(no_marker)
            if not m:
                issues.append(f"Gate 2: {req_name}: unparseable dependency spec {raw_spec!r}")
                continue
            pkg = _normalize_pkg_name(m.group(1))
            constraints_str = m.group(2).strip()
            entry = pkg_map.get(pkg)
            if entry is None:
                issues.append(f"Gate 2: {req_name} missing pyproject.toml dependency {pkg!r}")
                continue
            pinned_ver = _parse_version_tuple(entry[0])
            if not constraints_str:
                continue
            for clause in (c.strip() for c in constraints_str.split(",") if c.strip()):
                cm = clause_re.match(clause)
                if not cm:
                    issues.append(f"Gate 2: {req_name}: unsupported constraint {clause!r} on {pkg!r}")
                    continue
                op, bound_str = cm.group(1), cm.group(2)
                bound_ver = _parse_version_tuple(bound_str)
                ok = (
                    (op == ">=" and pinned_ver >= bound_ver)
                    or (op == "<=" and pinned_ver <= bound_ver)
                    or (op == "==" and pinned_ver == bound_ver)
                    or (op == "!=" and pinned_ver != bound_ver)
                    or (op == ">" and pinned_ver > bound_ver)
                    or (op == "<" and pinned_ver < bound_ver)
                )
                if not ok:
                    issues.append(
                        f"Gate 2: {req_name} pin {pkg}=={entry[0]} violates pyproject.toml {op}{bound_str}"
                    )
    return issues


def _check_gate3_and_4_ignores_and_modes(repo_root: Path, version: str) -> list[str]:
    issues: list[str] = []
    has_git = (repo_root / ".git").exists() and shutil.which("git") is not None
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")

    for rel in REQUIRED_TRACKED_FILES:
        target = repo_root / rel
        if not target.is_file():
            issues.append(f"Gate 4: missing required tracked file {rel}")
            continue
        if has_git:
            proc = subprocess.run(
                ["git", "check-ignore", "-q", rel],
                cwd=repo_root,
                env=git_env,
                check=False,
            )
            if proc.returncode == 0:
                issues.append(f"Gate 4: required file {rel} is gitignored")

    if os.name != "nt":
        for rel in STATIC_0644_ASSETS:
            target = repo_root / rel
            if not target.is_file():
                continue
            mode = stat.S_IMODE(os.lstat(target).st_mode)
            if mode != 0o644:
                issues.append(f"Gate 4: static asset {rel} has mode {oct(mode)} (expected 0o644)")

    dockerignore_path = repo_root / ".dockerignore"
    if not dockerignore_path.is_file():
        issues.append("Gate 3: missing .dockerignore")
    else:
        lines = dockerignore_path.read_text(encoding="utf-8").splitlines()
        must_exclude = (
            "examples/deploy/.env",
            "examples/deploy/work/.vpp.db",
            "wheelhouse/signing.key",
            "fuzz/fuzz_parsers.py",
            "scripts/check_release_drift.py",
            ".gitlab-ci.yml",
            ".gitlab/merge_request_templates/Default.md",
            "benchmarks/ml/corpus/dataset_manifest.json",
            ".env",
        )
        for rel in must_exclude:
            if not is_dockerignored(rel, lines):
                issues.append(f"Gate 3: .dockerignore failed to exclude {rel}")
        must_include = (
            "examples/deploy/requirements-runtime.txt",
            f"wheelhouse/vulnparse_pin-{version}-py3-none-any.whl",
            "packaging/requirements-runtime.txt",
            "src/vulnparse_pin/__init__.py",
            "src/vulnparse_pin/resources/models/corpus/corpus_manifest.json",
            "src/vulnparse_pin/resources/models/corpus/aci_reference.jsonl",
            "pyproject.toml",
            "LICENSE",
            "NOTICE",
            "README.md",
        )
        for rel in must_include:
            if is_dockerignored(rel, lines):
                issues.append(f"Gate 3: .dockerignore unexpectedly excluded {rel}")
    return issues


def _iter_repo_python_files(repo_root: Path) -> list[Path]:
    if (repo_root / ".git").exists() and shutil.which("git"):
        git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.py"],
            cwd=repo_root,
            env=git_env,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            found = sorted(
                {
                    repo_root / rel
                    for rel in proc.stdout.decode("utf-8", "replace").split("\x00")
                    if rel and (repo_root / rel).is_file()
                }
            )
            if found:
                return found

    excluded = {".git", ".venv", "__pycache__", "build", "dist", "site", ".lab_targets"}
    return [
        p
        for p in sorted(repo_root.rglob("*.py"))
        if not any(part in excluded or part.endswith(".egg-info") for part in p.relative_to(repo_root).parts)
    ]


def _check_pip_install_segment(seg: str, rel: str) -> list[str]:
    """Enforce --require-hashes plus either --only-binary=:all: or local-wheel (--no-index --no-deps)."""
    if "--require-hashes" not in seg:
        return [f"Gate 5: unhashed pip install in {rel}: {seg!r}"]
    has_only_binary = "--only-binary=:all:" in seg
    has_local_wheel = "--no-index" in seg and "--no-deps" in seg
    if not (has_only_binary or has_local_wheel):
        return [
            f"Gate 5: pip install missing --only-binary=:all: or local-wheel (--no-index --no-deps) in {rel}: {seg!r}"
        ]
    return []


def _iter_ruby_statements(raw_ruby: str) -> list[str]:
    stmts: list[str] = []
    buf: list[str] = []
    for raw_line in raw_ruby.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                stmts.append(" ".join(buf))
                buf = []
            continue
        buf.append(stripped)
        if not stripped.endswith((",", "\\")):
            stmts.append(" ".join(buf))
            buf = []
    if buf:
        stmts.append(" ".join(buf))
    return stmts


def check_formula_supply_chain(
    formula_text: str, rel: str = "packaging/Formula/vulnparse-pin.rb.tmpl"
) -> list[str]:
    """Audit Homebrew Formula template for hash-locked pip installs and --no-isolation builds."""
    issues: list[str] = []
    if _RUBY_UPGRADE_PIP_RE.search(formula_text):
        issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}")
    for stmt in _iter_ruby_statements(formula_text):
        if _RUBY_PIP_INSTALL_RE.search(stmt):
            issues.extend(_check_pip_install_segment(stmt, rel))
        if _RUBY_PY_BUILD_RE.search(stmt) and "--no-isolation" not in stmt:
            issues.append(f"Gate 5: isolated python -m build in {rel}: {stmt!r}")
    return issues


def check_packaging_python_supply_chain(py_text: str, rel: str) -> list[str]:
    """Audit packaging/*.py command lists and string literals for unhashed pip installs or isolated builds."""
    issues: list[str] = []
    try:
        tree = ast.parse(py_text, filename=rel)
    except SyntaxError:
        return issues

    docstring_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                docstring_nodes.add(id(node.body[0].value))

    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            str_elts = [
                elt.value
                for elt in node.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
            if not str_elts:
                continue
            has_pip_install = any(
                (
                    str_elts[idx] in ("pip", "pip3")
                    or str_elts[idx].endswith("/pip")
                    or str_elts[idx].endswith("/pip3")
                )
                and str_elts[idx + 1] == "install"
                for idx in range(len(str_elts) - 1)
            )
            if has_pip_install:
                seg = " ".join(str_elts)
                if "--upgrade" in str_elts and "pip" in str_elts[str_elts.index("install") + 1 :]:
                    issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}: {seg!r}")
                issues.extend(_check_pip_install_segment(seg, rel))
            has_py_build = any(
                str_elts[idx] == "-m" and str_elts[idx + 1] == "build"
                for idx in range(len(str_elts) - 1)
            )
            if has_py_build and "--no-isolation" not in str_elts:
                issues.append(f"Gate 5: isolated python -m build in {rel}: {' '.join(str_elts)!r}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in docstring_nodes:
                continue
            val = node.value
            if "--upgrade pip" in val:
                issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}")
            for seg in _iter_shell_segments(val):
                if _PIP_INSTALL_RE.search(seg):
                    issues.extend(_check_pip_install_segment(seg, rel))
                if _PY_BUILD_RE.search(seg) and "--no-isolation" not in seg:
                    issues.append(f"Gate 5: isolated python -m build in {rel}: {seg!r}")
        elif isinstance(node, ast.JoinedStr):
            joined = "".join(
                part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else " <expr> "
                for part in node.values
            )
            if "--upgrade pip" in joined:
                issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}")
            for seg in _iter_shell_segments(joined):
                if _PIP_INSTALL_RE.search(seg):
                    issues.extend(_check_pip_install_segment(seg, rel))
                if _PY_BUILD_RE.search(seg) and "--no-isolation" not in seg:
                    issues.append(f"Gate 5: isolated python -m build in {rel}: {seg!r}")
    return issues


def check_workflow_permissions(wf_text: str, rel: str) -> list[str]:
    """Verify workflow declares top-level permissions: and never grants write-all."""
    issues: list[str] = []
    lines = wf_text.splitlines()
    found_top_level = False
    for idx, line in enumerate(lines):
        m = re.match(r"^permissions\s*:(.*)$", line)
        if not m:
            continue
        inline_val = m.group(1).split("#", 1)[0].strip()
        if inline_val:
            found_top_level = True
            break
        # Block mapping: verify the next non-blank, non-comment line is indented
        for nxt in lines[idx + 1 :]:
            stripped = nxt.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if nxt.startswith((" ", "\t")):
                found_top_level = True
            break
        break
    if not found_top_level:
        issues.append(f"Gate 5: missing top-level 'permissions:' declaration in {rel}")

    non_comment = "\n".join(ln.split("#", 1)[0] for ln in lines)
    if re.search(r"\bwrite-all\b", non_comment, re.IGNORECASE):
        issues.append(f"Gate 5: forbidden 'write-all' permission in {rel}")
    return issues


def check_gitlab_ci_supply_chain(gitlab_text: str, rel: str = ".gitlab-ci.yml") -> list[str]:
    """Audit .gitlab-ci.yml for hash-locked pip installs, --no-isolation builds, and trailing newline."""
    issues: list[str] = []
    if "--upgrade pip" in gitlab_text:
        issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}")
    if not gitlab_text.endswith("\n"):
        issues.append(f"Gate 5: missing trailing newline in {rel}")
    for seg in _iter_shell_segments(gitlab_text):
        if _PIP_INSTALL_RE.search(seg):
            if "--upgrade pip" not in seg and re.search(r"(?:--upgrade|-U)\b.*\bpip\b", seg):
                issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}: {seg!r}")
            issues.extend(_check_pip_install_segment(seg, rel))
        if (_PY_BUILD_RE.search(seg) or _GITLAB_PY_BUILD_RE.search(seg)) and "--no-isolation" not in seg:
            issues.append(f"Gate 5: isolated python -m build in {rel}: {seg!r}")
    return issues


def _check_gate5_ast_and_supply_chain(repo_root: Path) -> list[str]:
    issues: list[str] = []
    for py_path in _iter_repo_python_files(repo_root):
        rel = py_path.relative_to(repo_root).as_posix()
        try:
            ast.parse(py_path.read_text(encoding="utf-8"), filename=rel, feature_version=(3, 11))
        except SyntaxError as exc:
            issues.append(f"Gate 5: Python 3.11 SyntaxError in {rel}:{exc.lineno}: {exc.msg}")

    for df_rel in ("Dockerfile", "examples/deploy/Dockerfile"):
        df_path = repo_root / df_rel
        text = df_path.read_text(encoding="utf-8")
        if "--upgrade pip" in text:
            issues.append(f"Gate 5: unpinned '--upgrade pip' in {df_rel}")
        from_lines = [ln.strip() for ln in text.splitlines() if ln.strip().upper().startswith("FROM ")]
        if len(from_lines) != 2:
            issues.append(f"Gate 5: expected 2 FROM stages in {df_rel}, found {len(from_lines)}")
        for fl in from_lines:
            if not _DOCKER_FROM_SHA_RE.match(fl):
                issues.append(f"Gate 5: unpinned FROM in {df_rel}: {fl!r}")
        for seg in _iter_shell_segments(text):
            if _PIP_INSTALL_RE.search(seg):
                issues.extend(_check_pip_install_segment(seg, df_rel))
            if _PY_BUILD_RE.search(seg) and "--no-isolation" not in seg:
                issues.append(f"Gate 5: isolated python -m build in {df_rel}: {seg!r}")
        if df_rel == "examples/deploy/Dockerfile" and re.search(
            r"^COPY\b[^\n]*\bexamples/deploy/", text, re.MULTILINE | re.IGNORECASE
        ):
            issues.append(
                "Gate 5: examples/deploy/Dockerfile COPY uses un-wildcarded 'examples/deploy/' prefix "
                "(breaks BuildKit standalone context lstat; wildcard first segment e.g. example[s]/deplo[y]/)"
            )

    formula_rel = "packaging/Formula/vulnparse-pin.rb.tmpl"
    formula_path = repo_root / formula_rel
    if not formula_path.is_file():
        issues.append(f"Gate 5: missing {formula_rel}")
    else:
        issues.extend(check_formula_supply_chain(formula_path.read_text(encoding="utf-8"), formula_rel))

    packaging_dir = repo_root / "packaging"
    if packaging_dir.is_dir():
        for pkg_py in sorted(packaging_dir.glob("*.py")):
            pkg_rel = pkg_py.relative_to(repo_root).as_posix()
            issues.extend(check_packaging_python_supply_chain(pkg_py.read_text(encoding="utf-8"), pkg_rel))

    wf_dir = repo_root / ".github" / "workflows"
    wf_files = sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml"))
    if len(wf_files) < 7:
        issues.append(f"Gate 5: expected >= 7 workflow files under .github/workflows/, found {len(wf_files)}")

    uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
    for wf_path in wf_files:
        text = wf_path.read_text(encoding="utf-8")
        rel = wf_path.relative_to(repo_root).as_posix()
        issues.extend(check_workflow_permissions(text, rel))
        if "codeql[" in text.lower():
            issues.append(f"Gate 5: forbidden CodeQL suppression in {rel}")
        if "--upgrade pip" in text:
            issues.append(f"Gate 5: unpinned '--upgrade pip' in {rel}")
        if not text.endswith("\n"):
            issues.append(f"Gate 5: missing trailing newline in {rel}")

        lines = text.splitlines()
        for idx, line in enumerate(lines):
            um = uses_re.match(line)
            if um:
                ref = um.group(1).strip().strip("'\"")
                if not ref.startswith("./") and not _SHA_PIN_RE.match(ref):
                    issues.append(f"Gate 5: unpinned uses {ref!r} in {rel}:{idx + 1}")
                if ref.lower().startswith("actions/checkout@"):
                    window = "\n".join(lines[idx : idx + 8])
                    if "persist-credentials: false" not in window:
                        issues.append(
                            f"Gate 5: actions/checkout missing persist-credentials: false in {rel}:{idx + 1}"
                        )
        for seg in _iter_shell_segments(text):
            if _PIP_INSTALL_RE.search(seg):
                issues.extend(_check_pip_install_segment(seg, rel))
            if _PY_BUILD_RE.search(seg) and "--no-isolation" not in seg:
                issues.append(f"Gate 5: isolated python -m build in {rel}: {seg!r}")

    gitlab_rel = ".gitlab-ci.yml"
    gitlab_path = repo_root / gitlab_rel
    if gitlab_path.is_file():
        issues.extend(check_gitlab_ci_supply_chain(gitlab_path.read_text(encoding="utf-8"), gitlab_rel))
    return issues


def _strip_fenced_code(md_text: str) -> str:
    out_lines: list[str] = []
    in_fence = False
    for line in md_text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out_lines.append(line)
    return "\n".join(out_lines)


def _check_gate6_docs_and_mkdocs(repo_root: Path, version: str) -> list[str]:
    issues: list[str] = []
    base_ver = version.split("-", 1)[0]

    mkdocs_path = repo_root / "documentation" / "mkdocs.yml"
    docs_dir = repo_root / "documentation" / "docs"
    if not mkdocs_path.is_file():
        issues.append("Gate 6: missing documentation/mkdocs.yml")
    else:
        nav_re = re.compile(r":\s+([^#\n]+\.md)\s*$")
        nav_count = 0
        for line in mkdocs_path.read_text(encoding="utf-8").splitlines():
            m = nav_re.search(line)
            if not m:
                continue
            nav_rel = m.group(1).strip().strip("'\"")
            nav_count += 1
            if not (docs_dir / nav_rel).is_file():
                issues.append(f"Gate 6: mkdocs.yml nav entry missing file: documentation/docs/{nav_rel}")
        if nav_count < 30:
            issues.append(f"Gate 6: unexpectedly few mkdocs.yml nav entries ({nav_count})")

    doc_targets: list[tuple[Path, str]] = [
        (repo_root / "README.md", f"ghcr.io/qt-ashley/vulnparse-pin:{base_ver}"),
        (repo_root / "examples" / "README.md", f"# VulnParse-Pin v{base_ver} Runnable Examples"),
        (repo_root / "plugins" / "vpp-mcp" / "README.md", f"v{base_ver}"),
        (docs_dir / "Installation.md", f"vulnparse-pin_{base_ver}-1_amd64.deb"),
        (docs_dir / "Installation.md", f"vulnparse-pin-{base_ver}-1.x86_64.rpm"),
        (docs_dir / "Deployment Options.md", f"ghcr.io/qt-ashley/vulnparse-pin:{base_ver}"),
        (docs_dir / "Deployment Options.md", "VPP_PYPI_SHA256"),
        (docs_dir / "Getting Started In 5 Minutes.md", f"**v{base_ver}**"),
        (docs_dir / "Security Features.md", f"VulnParse-Pin v{base_ver}"),
        (docs_dir / "Testing Guide.md", f"`v{base_ver}`"),
        (docs_dir / "Upgrade and Migration.md", f"**v{base_ver}**"),
        (docs_dir / "Deprecation and Versioning Policy.md", f"`v{base_ver}`"),
    ]
    for path, needle in doc_targets:
        if not path.is_file():
            issues.append(f"Gate 6: missing expected doc file {path.relative_to(repo_root).as_posix()}")
            continue
        content = path.read_text(encoding="utf-8")
        if needle not in content:
            issues.append(
                f"Gate 6: {path.relative_to(repo_root).as_posix()} missing active version/contract marker {needle!r}"
            )

    # Preserve OASIS SARIF 2.1.0 and textual>=2.1.0
    if "SARIF 2.1.0" not in (docs_dir / "Input_Scan_Schemas.md").read_text(encoding="utf-8"):
        issues.append("Gate 6: OASIS 'SARIF 2.1.0' reference unexpectedly altered in Input_Scan_Schemas.md")
    if "textual>=2.1.0" not in (docs_dir / "Installation.md").read_text(encoding="utf-8"):
        issues.append("Gate 6: 'textual>=2.1.0' minimum spec unexpectedly altered in Installation.md")

    # Scan all tracked public markdown files for private lab leaks and broken relative links
    public_md_files: list[Path] = [
        repo_root / "README.md",
        repo_root / "CHANGELOG.md",
        repo_root / "CONTRIBUTING.md",
        repo_root / ".github" / "PULL_REQUEST_TEMPLATE.md",
        repo_root / ".gitlab" / "merge_request_templates" / "Default.md",
        repo_root / "examples" / "README.md",
        repo_root / "plugins" / "vpp-mcp" / "README.md",
    ]
    if docs_dir.is_dir():
        public_md_files.extend(sorted(docs_dir.rglob("*.md")))

    for md_path in public_md_files:
        if not md_path.is_file():
            continue
        rel = md_path.relative_to(repo_root).as_posix()
        raw = md_path.read_text(encoding="utf-8")
        issues.extend(check_public_doc_text_leaks(raw, rel))
        prose = _strip_fenced_code(raw)
        for lm in _MD_LINK_RE.finditer(prose):
            target = lm.group(1).strip()
            if (
                not target
                or target.startswith(("#", "http://", "https://", "mailto:", "tel:"))
                or "://" in target
            ):
                continue
            clean_target = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not clean_target:
                continue
            resolved = (md_path.parent / clean_target).resolve()
            if not resolved.exists():
                issues.append(f"Gate 6: broken relative link {target!r} in {rel}")
    return issues


def check_repository_drift(repo_root: Path = REPO_ROOT, expect_version: str | None = None) -> list[str]:
    """Execute Gates 1-6 across the repository and return a list of drift/invariant violations."""
    version = extract_canonical_version(repo_root)
    issues: list[str] = []
    issues.extend(_check_gate1_version_manifests_and_tests(repo_root, version, expect_version))
    issues.extend(_check_gate2_lockfiles_and_pyproject(repo_root))
    issues.extend(_check_gate3_and_4_ignores_and_modes(repo_root, version))
    issues.extend(_check_gate5_ast_and_supply_chain(repo_root))
    issues.extend(_check_gate6_docs_and_mkdocs(repo_root, version))
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify zero version, lockfile, manifest, workflow, and documentation drift."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--expect-version",
        default=None,
        help="Optional semantic version expected to match src/vulnparse_pin/__init__.py.",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    version = extract_canonical_version(repo_root)
    issues = check_repository_drift(repo_root, expect_version=args.expect_version)
    if issues:
        for item in issues:
            print(f"[DRIFT] {item}", file=sys.stderr)
        print(f"Release drift gate FAILED ({len(issues)} issue(s)).", file=sys.stderr)
        return 1
    print(f"[PASS] Release drift gate clean for v{version} (Gates 1-6 verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
