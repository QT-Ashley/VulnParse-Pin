# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar CI/CD, CodeQL anti-cache-poisoning, gitignore hygiene, and Python 3.11+ compatibility gates."""

from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tokenize
import tomllib
from typing import Any

import pytest
from ruamel.yaml import YAML

from vulnparse_pin.ml.registry import write_signed_model_artifact
from vulnparse_pin.storage.db import VppDatabase

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
_YAML = YAML(typ="safe", pure=True)
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_CODEQL_HEURISTIC_REF_RE = re.compile(r"(head|branch|ref|sha|commit)", re.IGNORECASE)
_INLINE_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_BRACKET_PROP_RE = re.compile(r"\[\s*['\"]([^'\"]+)['\"]\s*\]")


def _load_workflow(name: str) -> dict[str, Any]:
    data = _YAML.load((WORKFLOWS_DIR / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _extract_quote_delimiter(tok_string: str) -> str:
    """Return the quote delimiter (' \" ''' \"\"\") from a STRING or FSTRING_START token."""
    idx = 0
    while idx < len(tok_string) and tok_string[idx] in "rRuUbBfF":
        idx += 1
    rest = tok_string[idx:]
    if rest.startswith("'''"):
        return "'''"
    if rest.startswith('"""'):
        return '"""'
    if rest.startswith("'"):
        return "'"
    if rest.startswith('"'):
        return '"'
    return ""


def _slice_source_span(lines: list[str], start: tuple[int, int], end: tuple[int, int]) -> str:
    """Extract raw source text between 1-based (line, col) token coordinates."""
    s_line, s_col = start
    e_line, e_col = end
    if s_line == e_line:
        return lines[s_line - 1][s_col:e_col]
    parts = [lines[s_line - 1][s_col:]]
    for line_no in range(s_line + 1, e_line):
        parts.append(lines[line_no - 1])
    parts.append(lines[e_line - 1][:e_col])
    return "".join(parts)


def _quote_collides_py311(enclosing_delim: str, inner_delim: str) -> bool:
    """Return True if inner_delim is illegal inside an enclosing Python 3.11 f-string delimiter."""
    if not enclosing_delim or not inner_delim:
        return False
    if len(enclosing_delim) == 1:
        # Single/double-quoted f-strings forbid both single and triple quotes of the same quote char.
        return inner_delim[0] == enclosing_delim
    # Triple-quoted f-strings allow single quotes of the same char (e.g. f'''{'a'}'''),
    # but forbid reusing the identical triple quote delimiter.
    return inner_delim == enclosing_delim


def find_py311_incompatibilities(source: str, filename: str = "<memory>") -> list[str]:
    """Detect Python 3.12+ (PEP 701 / PEP 695) syntax incompatibilities even when executed on Python 3.12-3.14."""
    issues: list[str] = []

    try:
        tree = ast.parse(source, filename=filename, feature_version=(3, 11))
    except SyntaxError as exc:
        issues.append(f"{filename}:{exc.lineno}: SyntaxError under Python 3.11 grammar: {exc.msg}")
        return issues

    # PEP 695 defense-in-depth check on Python 3.12+ AST nodes
    type_alias_cls = getattr(ast, "TypeAlias", None)
    for node in ast.walk(tree):
        if type_alias_cls is not None and isinstance(node, type_alias_cls):
            issues.append(f"{filename}:{getattr(node, 'lineno', 0)}: PEP 695 TypeAlias incompatible with Python 3.11")
        type_params = getattr(node, "type_params", None)
        if type_params:
            issues.append(f"{filename}:{getattr(node, 'lineno', 0)}: PEP 695 type_params incompatible with Python 3.11")

    # On Python 3.11 itself, ast.parse above already enforced pre-PEP-701 f-string rules.
    fstring_start_tok = getattr(tokenize, "FSTRING_START", None)
    fstring_middle_tok = getattr(tokenize, "FSTRING_MIDDLE", None)
    fstring_end_tok = getattr(tokenize, "FSTRING_END", None)
    if fstring_start_tok is None or fstring_middle_tok is None or fstring_end_tok is None:
        return issues

    lines = source.splitlines(keepends=True)
    fstack: list[dict[str, Any]] = []
    prev_end: tuple[int, int] | None = None

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except tokenize.TokenError as exc:
        issues.append(f"{filename}: TokenError during Python 3.11 scan: {exc}")
        return issues

    for tok in tokens:
        ttype = tok.type
        tstr = tok.string

        in_any_expr = any(frame["expr_depth"] > 0 for frame in fstack)
        has_single_line_enclosing = any(
            frame["delim"] in ("'", '"') and frame["expr_depth"] > 0 for frame in fstack
        )

        # Check line-continuation backslashes in whitespace gaps inside f-string expressions
        if in_any_expr and prev_end is not None and prev_end < tok.start:
            gap = _slice_source_span(lines, prev_end, tok.start)
            if "\\" in gap:
                issues.append(f"{filename}:{tok.start[0]}: PEP 701 backslash inside f-string expression")

        if ttype == fstring_start_tok:
            delim = _extract_quote_delimiter(tstr)
            for enclosing in fstack:
                if enclosing["expr_depth"] > 0 and _quote_collides_py311(enclosing["delim"], delim):
                    issues.append(
                        f"{filename}:{tok.start[0]}: PEP 701 nested f-string reuses enclosing quote {enclosing['delim']!r}"
                    )
                    break
            fstack.append(
                {
                    "delim": delim,
                    "expr_depth": 0,
                    "bracket_depth": 0,
                    "in_format_spec": False,
                }
            )
            prev_end = tok.end
            continue

        if ttype == fstring_end_tok:
            if fstack:
                fstack.pop()
            prev_end = tok.end
            continue

        if not fstack:
            prev_end = tok.end
            continue

        top = fstack[-1]

        if ttype == tokenize.OP and tstr == "{":
            if top["expr_depth"] == 0:
                top["bracket_depth"] = 0
                top["in_format_spec"] = False
            top["expr_depth"] += 1
            prev_end = tok.end
            continue

        if ttype == tokenize.OP and tstr == "}":
            if top["expr_depth"] > 0:
                top["expr_depth"] -= 1
                if top["expr_depth"] == 0:
                    top["bracket_depth"] = 0
                    top["in_format_spec"] = False
            prev_end = tok.end
            continue

        if ttype == tokenize.OP and top["expr_depth"] > 0:
            if tstr in ("(", "["):
                top["bracket_depth"] += 1
            elif tstr in (")", "]") and top["bracket_depth"] > 0:
                top["bracket_depth"] -= 1
            elif tstr == ":" and top["expr_depth"] == 1 and top["bracket_depth"] == 0:
                top["in_format_spec"] = True

        # Check physical newlines anywhere inside a single/double-quoted enclosing f-string expression
        if has_single_line_enclosing:
            if ttype in (tokenize.NL, tokenize.NEWLINE):
                issues.append(
                    f"{filename}:{tok.start[0]}: PEP 701 newline inside single-quoted f-string expression"
                )
            elif ttype in (tokenize.STRING, fstring_middle_tok) and ("\n" in tstr or "\r" in tstr):
                issues.append(
                    f"{filename}:{tok.start[0]}: PEP 701 literal newline inside single-quoted f-string expression"
                )

        if in_any_expr:
            if ttype == tokenize.COMMENT:
                issues.append(f"{filename}:{tok.start[0]}: PEP 701 comment inside f-string expression")

            if ttype == tokenize.STRING:
                str_delim = _extract_quote_delimiter(tstr)
                for enclosing in fstack:
                    if enclosing["expr_depth"] > 0 and _quote_collides_py311(enclosing["delim"], str_delim):
                        issues.append(
                            f"{filename}:{tok.start[0]}: PEP 701 string literal reuses enclosing f-string quote {enclosing['delim']!r}"
                        )
                        break

            # Python 3.11 allows backslashes in literal format-spec FSTRING_MIDDLE of the outermost f-string
            # (e.g. f"{val:\>10}"), but forbids backslashes anywhere in expression tokens or nested f-strings.
            is_outer_format_spec_literal = (
                ttype == fstring_middle_tok
                and len(fstack) == 1
                and top["expr_depth"] == 1
                and top["in_format_spec"]
            )
            if not is_outer_format_spec_literal and "\\" in tstr:
                issues.append(f"{filename}:{tok.start[0]}: PEP 701 backslash inside f-string expression")

        prev_end = tok.end

    return issues


def _iter_repo_python_files() -> list[Path]:
    """Dynamically discover all tracked/non-ignored Python files across the entire repository."""
    if (REPO_ROOT / ".git").exists() and shutil.which("git"):
        git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.py"],
            cwd=REPO_ROOT,
            env=git_env,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            discovered = sorted(
                {
                    REPO_ROOT / rel
                    for rel in proc.stdout.decode("utf-8", "replace").split("\x00")
                    if rel and (REPO_ROOT / rel).is_file()
                }
            )
            if discovered:
                return discovered

    excluded_dirs = {
        ".git",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "site",
        ".lab_targets",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
    targets: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*.py")):
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(p in excluded_dirs or p.startswith(".venv") or p.endswith(".egg-info") for p in rel_parts):
            continue
        targets.append(path)
    return targets


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Actionable Operator Diagnostics
# ---------------------------------------------------------------------------


def test_pillar1_release_tag_error_ergonomics_and_showcase_pipe_escaping(tmp_path: Path) -> None:
    """release.yml resolve-tag gives actionable operator instructions on bad dispatches; showcase escapes pipes cleanly."""
    release = _load_workflow("release.yml")
    resolve_step = next(s for s in release["jobs"]["validation-gate"]["steps"] if s.get("id") == "resolve-tag")

    gh_out = tmp_path / "gh_out"
    gh_out.write_text("", encoding="utf-8")
    proc_branch = subprocess.run(
        ["bash", "-c", resolve_step["run"]],
        env=dict(
            os.environ,
            EVENT_NAME="workflow_dispatch",
            GITHUB_REF_VAL="refs/heads/main",
            GITHUB_REF_TYPE_VAL="branch",
            REF_NAME="main",
            GITHUB_OUTPUT=str(gh_out),
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_branch.returncode != 0
    assert "Use workflow from" in proc_branch.stderr
    assert "Tags -> vX.Y.Z" in proc_branch.stderr

    # Verify scripts/generate_validation_showcase.py imports cleanly, renders byte-identical committed Markdown,
    # and properly escapes pipe characters in action titles and canonical asset keys.
    spec = importlib.util.spec_from_file_location(
        "gen_showcase_py311_check",
        REPO_ROOT / "scripts" / "generate_validation_showcase.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    committed_metrics = json.loads(
        (REPO_ROOT / "examples" / "validation-reports" / "sanitized_metrics_summary.json").read_text(encoding="utf-8")
    )
    committed_report = (
        REPO_ROOT / "examples" / "validation-reports" / "executive_validation_report.md"
    ).read_text(encoding="utf-8")
    assert mod._build_executive_validation_report(committed_metrics) == committed_report

    mutated = copy.deepcopy(committed_metrics)
    mutated["remediation_actions"][0]["title"] = "Upgrade demo | pipe-safe"
    mutated["assets"][0]["canonical_key"] = "web-01|prod"
    rendered = mod._build_executive_validation_report(mutated)
    assert r"Upgrade demo \| pipe-safe" in rendered
    assert r"web-01\|prod" in rendered


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (CI/Release Matrix & System Tool Parity)
# ---------------------------------------------------------------------------


def test_pillar2_ci_and_release_matrix_and_system_tool_parity() -> None:
    """ci.yml and release.yml align Python 3.11-3.14 with pyproject.toml and install required system tools."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["requires-python"] == ">=3.11"

    ci = _load_workflow("ci.yml")
    release = _load_workflow("release.yml")

    expected_py = ["3.11", "3.12", "3.13", "3.14"]
    assert ci["jobs"]["test-and-compliance"]["strategy"]["matrix"]["python-version"] == expected_py
    assert release["jobs"]["test-matrix"]["strategy"]["matrix"]["python-version"] == expected_py

    ci_runs = "\n".join(s.get("run", "") for s in ci["jobs"]["test-and-compliance"]["steps"])
    rel_runs = "\n".join(s.get("run", "") for s in release["jobs"]["test-matrix"]["steps"])
    pkg_runs = "\n".join(s.get("run", "") for s in release["jobs"]["publish-pkg-repos"]["steps"])

    for pkg in ("groff-base", "gnupg", "zstd"):
        assert pkg in ci_runs, f"ci.yml missing apt package {pkg}"
        assert pkg in rel_runs, f"release.yml test-matrix missing apt package {pkg}"
    assert "zstd" in pkg_runs, "release.yml publish-pkg-repos missing zstd"
    assert "[dev,ui,mcp,sbom]" in ci_runs
    assert "[dev,ui,mcp,sbom]" in rel_runs

    # Live runner checks (groff & gpg expected everywhere; zstd guaranteed on GitHub Actions Linux)
    assert shutil.which("gpg") is not None, "gpg must be available in test environment"
    assert shutil.which("groff") is not None, "groff must be available in test environment"
    if os.environ.get("GITHUB_ACTIONS") == "true" and sys.platform.startswith("linux"):
        assert shutil.which("zstd") is not None, "zstd must be installed on GitHub Actions Linux runners"


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Py3.11 Scanner, Gitignore, POSIX Modes)
# ---------------------------------------------------------------------------


def test_pillar3_repo_wide_python311_compatibility_and_detector_self_proof() -> None:
    """Every tracked Python file must be Python 3.11 compatible, and the detector must fail on PEP 701/695 probes."""
    # 1. Prove the detector itself catches synthetic PEP 701 / PEP 695 constructs on Python 3.11-3.14
    invalid_samples = [
        r'''x = f"{val.replace('|', '\\|')}"''' + "\n",
        r'''x = f"{items[1:3].replace('|', '\\|')}"''' + "\n",
        r'''x = f"{val:{fmt.replace('a', '\\b')}}"''' + "\n",
        r'''x = f"{f'hello\nworld'}"''' + "\n",
        '''x = f"{1 + \\\n 2}"\n''',
        '''x = f"{data["key"]}"\n''',
        'x = f"{"""a"""}"\n',
        "x = f'{'''a'''}'\n",
        'x = f"{f"""{val}"""}"\n',
        "x = f'{f'''{val}'''}'\n",
        'x = f"{b"""a"""}"\n',
        '''x = f"{val # inline comment\n}"\n''',
        '''x = f"{(\n1 + 2\n)}"\n''',
        'x = f"{f\'\'\'{1 +\n2}\'\'\'}"\n',
        'x = f\'{f"""{1 +\n2}"""}\'\n',
        'x = f"{\'\'\'line1\nline2\'\'\'}"\n',
        'x = f"{f\'\'\'line1\nline2\'\'\'}"\n',
        "type MyAlias = list[str]\n",
        "def identity[T](value: T) -> T:\n    return value\n",
    ]
    for sample in invalid_samples:
        found = find_py311_incompatibilities(sample, filename="<negative-probe>")
        assert found, f"Detector failed to reject Python 3.12+-only syntax: {sample!r}"

    # 2. Prove valid Python 3.11 f-strings (raw regexes, format-spec backslash fills, triple-quoted) pass
    valid_samples = [
        r'pat = rf"\d+{width}\s+"' + "\n",
        '''msg = f"{data['key']}"\n''',
        'nested = f"{val:{width}}"\n',
        r'fill_right = f"{val:\\>10}"' + "\n",
        r'fill_center = f"{val:\\^8}"' + "\n",
        'escaped_braces = f"{{literal}} {val}"\n',
        "multiline = f'''{\n    1 + 2\n}'''\n",
        "triple_single = f'''{'a'}'''\n",
        'triple_double = f"""{f"a"}"""\n',
        'nested_distinct = f"{f\'{x}\'}"\n',
    ]
    for sample in valid_samples:
        found = find_py311_incompatibilities(sample, filename="<positive-probe>")
        assert found == [], f"False positive on valid Python 3.11 syntax {sample!r}: {found}"

    # 3. Scan EVERY Python file across src/, tests/, packaging/, benchmarks/, scripts/generate_validation_showcase.py
    py_files = _iter_repo_python_files()
    assert len(py_files) >= 30, f"Expected full repo Python inventory, found only {len(py_files)} files"
    all_issues: list[str] = []
    for py_path in py_files:
        rel = py_path.relative_to(REPO_ROOT).as_posix()
        src = py_path.read_text(encoding="utf-8")
        all_issues.extend(find_py311_incompatibilities(src, filename=rel))
    assert all_issues == [], "Python 3.11 syntax incompatibilities detected:\n" + "\n".join(all_issues)


def test_pillar3_gitignore_checkout_completeness_and_posix_asset_vs_runtime_modes(tmp_path: Path) -> None:
    """Required repo assets must not be gitignored, static JSONs must be 0o644, and runtime DB/custom models stay 0o600."""
    git_dir = tmp_path / "gitignore_completeness"
    git_dir.mkdir()
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "init", "-q"], cwd=git_dir, env=git_env, check=True)
    (git_dir / ".gitignore").write_text((REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")

    required_repo_files = [
        "plugins/vpp-mcp/plugin.json",
        "plugins/vpp-mcp/mcp_config.json",
        "plugins/vpp-mcp/.mcp.json",
        "plugins/vpp-mcp/README.md",
        "plugins/vpp-mcp/skills/vpp-triage/SKILL.md",
        "benchmarks/ml/scorecard.json",
        "examples/validation-reports/sanitized_metrics_summary.json",
        "samples/operational_v21/nmap_lab_targets.xml",
        "packaging/build_linux_pkg.py",
        "packaging/build_pkg_repos.py",
        "packaging/build_homebrew_bottle.py",
        "packaging/r2_sync.py",
        "packaging/generate_cli_assets.py",
        "packaging/python_standalone.json",
        "packaging/requirements-build.txt",
        "src/vulnparse_pin/resources/models/aci_v3_core.json",
        "src/vulnparse_pin/resources/models/aci_v3_core.json.sig.json",
        "src/vulnparse_pin/resources/models/pre_kev_v1_core.json",
        "src/vulnparse_pin/resources/models/pre_kev_v1_core.json.sig.json",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/workflows/release-rehearsal.yml",
        ".github/workflows/docs-pages.yml",
        ".github/workflows/scorecard.yml",
        ".github/workflows/codeql.yml",
        ".github/dependabot.yml",
        "scripts/check_release_drift.py",
        "CODE_OF_CONDUCT.md",
    ]
    for rel_path in required_repo_files:
        assert (REPO_ROOT / rel_path).is_file(), f"Required repo file missing on disk: {rel_path}"
        chk = subprocess.run(["git", "check-ignore", "-q", rel_path], cwd=git_dir, env=git_env, check=False)
        assert chk.returncode == 1, f"Required repo file is unexpectedly gitignored: {rel_path}"

    if os.name != "nt":
        # Static bundled/tracked JSON assets must be 0o644 (world-readable for non-root containers, never S_IWOTH)
        static_json_assets = [
            REPO_ROOT / "benchmarks" / "ml" / "scorecard.json",
            REPO_ROOT / "plugins" / "vpp-mcp" / "plugin.json",
            REPO_ROOT / "plugins" / "vpp-mcp" / "mcp_config.json",
            REPO_ROOT / "plugins" / "vpp-mcp" / ".mcp.json",
            REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models" / "aci_v3_core.json",
            REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models" / "aci_v3_core.json.sig.json",
            REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models" / "pre_kev_v1_core.json",
            REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models" / "pre_kev_v1_core.json.sig.json",
        ]
        for asset in static_json_assets:
            mode = stat.S_IMODE(os.lstat(asset).st_mode)
            assert mode == 0o644, f"Expected 0o644 on static asset {asset.relative_to(REPO_ROOT)}, got {oct(mode)}"
            assert not (mode & stat.S_IWOTH)

        # Re-running train_and_export_all under strict 0o077 umask into nested multi-level directories
        # must chmod EVERY newly created parent dir to 0o755 and bundled outputs to 0o644,
        # AND mid-way failure must leave zero partial/0o600 files in models_dir.
        nested_models = tmp_path / "nested_m" / "lvl1" / "exported_models"
        nested_scorecard = tmp_path / "nested_s" / "lvl1" / "exported_scorecard" / "scorecard.json"
        umask_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os; from pathlib import Path; "
                "from benchmarks.ml.train_models import train_and_export_all; "
                "os.umask(0o077); "
                f"train_and_export_all(models_dir=Path({str(nested_models)!r}), scorecard_path=Path({str(nested_scorecard)!r}))",
            ],
            cwd=REPO_ROOT,
            env=dict(os.environ, PYTHONPATH=f"{REPO_ROOT}:{REPO_ROOT / 'src'}"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert umask_probe.returncode == 0, umask_probe.stderr
        for created_dir in (
            tmp_path / "nested_m",
            tmp_path / "nested_m" / "lvl1",
            nested_models,
            tmp_path / "nested_s",
            tmp_path / "nested_s" / "lvl1",
            nested_scorecard.parent,
        ):
            assert stat.S_IMODE(os.lstat(created_dir).st_mode) == 0o755, f"Expected 0o755 on {created_dir}"
        for out_file in (
            nested_scorecard,
            nested_models / "aci_v3_core.json",
            nested_models / "aci_v3_core.json.sig.json",
            nested_models / "pre_kev_v1_core.json",
            nested_models / "pre_kev_v1_core.json.sig.json",
        ):
            assert stat.S_IMODE(os.lstat(out_file).st_mode) == 0o644, f"Expected 0o644 on {out_file.name}"

        # Mid-way failure atomicity: if second model training fails, models_dir must contain zero partial/0o600 artifacts
        atomic_models = tmp_path / "atomic_fail_models"
        atomic_scorecard = tmp_path / "atomic_fail_sc" / "scorecard.json"
        atomic_script = "\n".join(
            [
                "from pathlib import Path",
                "import benchmarks.ml.train_models as tm",
                "orig = tm.train_ml_model",
                "calls = []",
                "def _fail_second(*a, **kw):",
                "    calls.append(1)",
                "    if len(calls) == 2:",
                "        raise RuntimeError('simulated mid-way failure')",
                "    return orig(*a, **kw)",
                "tm.train_ml_model = _fail_second",
                "try:",
                f"    tm.train_and_export_all(models_dir=Path({str(atomic_models)!r}), scorecard_path=Path({str(atomic_scorecard)!r}))",
                "except RuntimeError:",
                "    pass",
            ]
        )
        atomic_probe = subprocess.run(
            [sys.executable, "-c", atomic_script],
            cwd=REPO_ROOT,
            env=dict(os.environ, PYTHONPATH=f"{REPO_ROOT}:{REPO_ROOT / 'src'}"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert atomic_probe.returncode == 0, atomic_probe.stderr
        assert list(atomic_models.iterdir()) == [], f"Partial artifacts left after mid-way failure: {list(atomic_models.iterdir())}"
        assert not atomic_scorecard.exists()

        # Runtime DB and custom write_signed_model_artifact MUST strictly retain 0o600
        tmp_db = tmp_path / "runtime.vpp.db"
        with VppDatabase(tmp_db):
            pass
        assert (stat.S_IMODE(os.lstat(tmp_db).st_mode) & 0o077) == 0

        custom_model = tmp_path / "custom_model.json"
        write_signed_model_artifact(
            custom_model,
            {
                "schema_version": 1,
                "model_id": "custom_test",
                "task": "aci_capabilities",
                "version": "1.0.0",
            },
        )
        assert (stat.S_IMODE(os.lstat(custom_model).st_mode) & 0o077) == 0
        assert (stat.S_IMODE(os.lstat(Path(f"{custom_model}.sig.json")).st_mode) & 0o077) == 0


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial CodeQL & Supply-Chain Workflow Gates
# ---------------------------------------------------------------------------


def _normalize_actions_expr(expr: str) -> str:
    """Normalize bracket notation (e.g. github['event']['comment']) to dotted lowercase for injection checks."""
    return _BRACKET_PROP_RE.sub(r".\1", expr).strip().lower()


def _check_inline_expressions(wf_name: str, job_name: str, field_label: str, text: str) -> list[str]:
    issues: list[str] = []
    for match in _INLINE_EXPR_RE.finditer(text):
        raw_expr = match.group(1)
        norm = _normalize_actions_expr(raw_expr)
        if any(
            bad in norm
            for bad in (
                "inputs.",
                "steps.",
                "needs.",
                "github.event.",
                "github.head_ref",
                "github.base_ref",
                "github.ref_name",
                "github.ref",
            )
        ):
            issues.append(f"{wf_name}:{job_name}: inline expression injection risk in {field_label}: {raw_expr!r}")
        elif _CODEQL_HEURISTIC_REF_RE.search(norm) and norm != "github.sha":
            issues.append(f"{wf_name}:{job_name}: suspicious ref expression in {field_label}: {raw_expr!r}")
    return issues


def _audit_workflow_for_codeql_issues(wf_name: str, raw_text: str) -> list[str]:
    """Check a GitHub Actions workflow against CodeQL UntrustedCheckout & CachePoisoning invariants."""
    issues: list[str] = []
    if "codeql[" in raw_text.lower():
        issues.append(f"{wf_name}: forbidden CodeQL suppression comment")

    wf = _YAML.load(raw_text)
    if not isinstance(wf, dict):
        return [f"{wf_name}: workflow root must be a YAML mapping"]

    on_block = wf.get("on") if "on" in wf else wf.get(True)
    if isinstance(on_block, str):
        trigger_names = {on_block}
        on_map: dict[str, Any] = {on_block: None}
    elif isinstance(on_block, list):
        trigger_names = {str(item) for item in on_block}
        on_map = {str(item): None for item in on_block}
    elif isinstance(on_block, dict):
        trigger_names = {str(k) for k in on_block}
        on_map = {str(k): v for k, v in on_block.items()}
    else:
        issues.append(f"{wf_name}: missing trigger map")
        return issues

    for forbidden_trigger in ("pull_request_target", "issue_comment", "workflow_run"):
        if forbidden_trigger in trigger_names:
            issues.append(f"{wf_name}: dangerous trigger {forbidden_trigger}")

    top_perms = wf.get("permissions")
    if isinstance(top_perms, str):
        if top_perms.lower() not in ("read-all", "none"):
            issues.append(f"{wf_name}: top-level permission {top_perms!r} too broad")
    elif isinstance(top_perms, dict):
        for perm_key, perm_val in top_perms.items():
            if perm_val not in ("read", "none"):
                issues.append(f"{wf_name}: top-level permission {perm_key}:{perm_val} too broad")
    else:
        issues.append(f"{wf_name}: missing explicit top-level permissions")

    if "workflow_dispatch" in on_map and on_map["workflow_dispatch"] not in (None, {}):
        issues.append(f"{wf_name}: workflow_dispatch must not declare inputs (CodeQL CWE-349 taint)")

    has_dispatch_or_external = bool(
        trigger_names & {"workflow_dispatch", "pull_request_target", "workflow_run", "issue_comment"}
    )

    for job_name, job in (wf.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue

        job_perms = job.get("permissions")
        if isinstance(job_perms, str) and job_perms.lower() == "write-all":
            issues.append(f"{wf_name}:{job_name}: forbidden job-level permissions: write-all")

        job_uses = str(job.get("uses") or "").strip()
        if job_uses and not job_uses.startswith("./") and not _SHA_PIN_RE.match(job_uses):
            issues.append(f"{wf_name}:{job_name}: unpinned reusable workflow uses: {job_uses}")

        for step in job.get("steps") or []:
            uses = str(step.get("uses") or "").strip()
            uses_lower = uses.lower()
            with_cfg = step.get("with") or {}
            if uses and not uses.startswith("./") and not _SHA_PIN_RE.match(uses):
                issues.append(f"{wf_name}:{job_name}: unpinned uses {uses}")

            if uses_lower.startswith("actions/checkout@"):
                if "repository" in with_cfg:
                    issues.append(f"{wf_name}:{job_name}: checkout overrides repository")
                ref_val = with_cfg.get("ref")
                requires_explicit_sha = (
                    bool(trigger_names & {"pull_request_target", "workflow_run"})
                    or ("workflow_dispatch" in trigger_names and "pull_request" not in trigger_names)
                )
                if requires_explicit_sha and ref_val is None:
                    issues.append(
                        f"{wf_name}:{job_name}: actions/checkout on dispatch/release workflow must explicitly pin ref: ${{{{ github.sha }}}}"
                    )
                elif ref_val is not None and str(ref_val).strip() != "${{ github.sha }}":
                    issues.append(
                        f"{wf_name}:{job_name}: actions/checkout ref={ref_val!r} violates CodeQL UntrustedCheckout invariant"
                    )

            if has_dispatch_or_external:
                if uses_lower.startswith("actions/cache"):
                    issues.append(f"{wf_name}:{job_name}: actions/cache forbidden in dispatch/external workflow")
                if uses_lower.startswith("actions/setup-") and with_cfg.get("cache"):
                    issues.append(f"{wf_name}:{job_name}: setup action cache forbidden in dispatch/external workflow")
                if uses_lower.startswith("docker/build-push-action@") and (
                    with_cfg.get("cache-from") or with_cfg.get("cache-to")
                ):
                    issues.append(f"{wf_name}:{job_name}: docker build cache forbidden in dispatch/external workflow")

            if uses_lower.startswith("actions/github-script@") and with_cfg.get("script"):
                issues.extend(
                    _check_inline_expressions(wf_name, job_name, "with.script", str(with_cfg["script"]))
                )

            run_block = str(step.get("run") or "")
            if run_block:
                issues.extend(_check_inline_expressions(wf_name, job_name, "run:", run_block))

    return issues


def test_pillar4_codeql_cache_poisoning_and_untrusted_checkout_invariants() -> None:
    """Enforce CodeQL UntrustedCheckoutQuery.qll & CachePoisoningViaPoisonableStep.ql invariants on all workflows."""
    # Self-proof: detector MUST catch CodeQL cache-poisoning, untrusted-checkout, case/bracket/script bypasses, and suppressions
    poisoned_samples = [
        (
            "bad-dispatch-input.yml",
            "on:\n  workflow_dispatch:\n    inputs:\n      release_tag:\n        type: string\n"
            "permissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8\n",
        ),
        (
            "bad-dispatch-omit-ref.yml",
            "on:\n  workflow_dispatch: {}\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8\n",
        ),
        (
            "bad-needs-sha.yml",
            "on:\n  workflow_dispatch: {}\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8\n"
            "        with:\n          ref: ${{ needs.validation-gate.outputs.release_sha }}\n",
        ),
        (
            "bad-steps-ref.yml",
            "on:\n  workflow_dispatch: {}\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8\n"
            "        with:\n          ref: ${{ format('refs/tags/{0}', steps.resolve-tag.outputs.release_tag) }}\n",
        ),
        (
            "bad-case-checkout.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: Actions/Checkout@8e8c483db84b4bee98b60c0593521ed34d9990e8\n"
            "        with:\n          ref: ${{ github.head_ref }}\n",
        ),
        (
            "bad-workflow-run.yml",
            "on: workflow_run\npermissions: {}\njobs: {}\n",
        ),
        (
            "bad-write-all.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    permissions: write-all\n    runs-on: ubuntu-latest\n    steps: []\n",
        ),
        (
            "bad-top-write-all.yml",
            "on:\n  push:\npermissions: write-all\njobs: {}\n",
        ),
        (
            "bad-dispatch-cache.yml",
            "on:\n  workflow_dispatch: {}\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/setup-python@a309ff8b426b58ec0e2a45f0f869d46889d02405\n"
            "        with:\n          cache: pip\n",
        ),
        (
            "bad-github-script-expr.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea\n"
            "        with:\n          script: console.log('${{ inputs.x }}')\n",
        ),
        (
            "bad-brace-in-expr.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo \"${{ format('}', inputs.evil) }}\"\n",
        ),
        (
            "bad-base-ref-run.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo \"${{ github.base_ref }}\"\n",
        ),
        (
            "bad-ref-name-run.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo \"${{ github.ref_name }}\"\n",
        ),
        (
            "bad-bracket-event-run.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo \"${{ github['event']['comment']['body'] }}\"\n",
        ),
        (
            "bad-suppression.yml",
            "# codeql[actions/cache-poisoning]\non:\n  push:\npermissions: {}\njobs: {}\n",
        ),
        (
            "bad-unpinned.yml",
            "on:\n  push:\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v6\n",
        ),
    ]
    for bad_name, bad_yaml in poisoned_samples:
        assert _audit_workflow_for_codeql_issues(bad_name, bad_yaml), f"CodeQL gate failed to reject {bad_name}"

    workflow_files = sorted(WORKFLOWS_DIR.glob("*.yml")) + sorted(WORKFLOWS_DIR.glob("*.yaml"))
    assert len(workflow_files) >= 5

    all_issues: list[str] = []
    for wf_path in workflow_files:
        all_issues.extend(_audit_workflow_for_codeql_issues(wf_path.name, wf_path.read_text(encoding="utf-8")))
    assert all_issues == [], "Workflow CodeQL/supply-chain violations found:\n" + "\n".join(all_issues)

    # Verify scorecard.yml & codeql.yml enforce persist-credentials: false and least-privilege permissions
    scorecard = _load_workflow("scorecard.yml")
    assert scorecard["permissions"] == "read-all"
    sc_analysis = scorecard["jobs"]["analysis"]
    assert sc_analysis["permissions"] == {
        "security-events": "write",
        "id-token": "write",
        "contents": "read",
    }
    sc_co = next(s for s in sc_analysis["steps"] if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert sc_co["with"]["persist-credentials"] is False

    codeql = _load_workflow("codeql.yml")
    assert codeql["permissions"] == {}
    cq_job = codeql["jobs"]["analyze"]
    assert cq_job["permissions"] == {
        "contents": "read",
        "security-events": "write",
        "actions": "read",
    }
    cq_co = next(s for s in cq_job["steps"] if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert cq_co["with"]["persist-credentials"] is False
    cq_langs = {entry["language"] for entry in cq_job["strategy"]["matrix"]["include"]}
    assert cq_langs == {"python", "actions"}
    assert not any("autobuild" in str(s.get("uses", "")) for s in cq_job["steps"])

    # Verify .github/dependabot.yml covers github-actions, pip, and docker ecosystems
    dependabot = _YAML.load((REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    assert dependabot["version"] == 2
    ecosystems = {entry["package-ecosystem"] for entry in dependabot["updates"]}
    assert {"github-actions", "pip", "docker"} <= ecosystems

    # Verify release.yml specifically pins all 8 checkouts to github.sha and tag-gates all 9 downstream jobs
    release = _load_workflow("release.yml")
    jobs = release["jobs"]
    downstream_jobs = [name for name in jobs if name != "validation-gate"]
    assert len(downstream_jobs) == 9
    for job_name in downstream_jobs:
        cond = str(jobs[job_name].get("if") or "")
        assert cond.startswith("startsWith(github.ref, 'refs/tags/v')")
        assert "workflow_dispatch" not in cond


def test_pillar4_codeql_python_sast_and_scorecard_pinned_build_gates() -> None:
    """Guard against CodeQL Python SAST regressions (#30-#34) and Scorecard Pinned-Dependencies regressions."""
    # 1. Alerts #30/#31: core/id.py must not define `no_secret` (matches CodeQL SensitiveDataHeuristics maybeSecret)
    id_src = (REPO_ROOT / "src" / "vulnparse_pin" / "core" / "id.py").read_text(encoding="utf-8")
    id_tree = ast.parse(id_src)
    bad_names = [
        node.lineno
        for node in ast.walk(id_tree)
        if isinstance(node, ast.Name) and node.id == "no_secret"
    ]
    assert bad_names == [], f"Found CodeQL sensitive-heuristic trigger variable 'no_secret' at lines {bad_names}"

    # 2. Alerts #32/#33: HTMLParser-based script extractor handles HTML5 end tags and fails closed on malformed tags
    spec = importlib.util.spec_from_file_location(
        "generate_validation_showcase_sast_gate",
        REPO_ROOT / "scripts" / "generate_validation_showcase.py",
    )
    assert spec is not None and spec.loader is not None
    gen_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_mod)

    tricky_html = (
        '<html><body><script id="vpp-sim-snapshot" type="application/json">'
        '{"ok": 1}</script\t\n bar></body></html>'
    )
    extracted = gen_mod._extract_script_blocks(tricky_html)
    assert len(extracted) == 1
    attrs, body, start, end = extracted[0]
    assert attrs == {"id": "vpp-sim-snapshot", "type": "application/json"}
    assert body == '{"ok": 1}'
    assert tricky_html[start:end] == '{"ok": 1}'

    with pytest.raises(ValueError, match="Self-closing"):
        gen_mod._extract_script_blocks('<html><script src="evil.js"/></html>')
    with pytest.raises(ValueError, match="Unclosed"):
        gen_mod._extract_script_blocks("<html><script>alert(1)</html>")

    # 3. Zero regex-based `</script>` filters anywhere across src/, scripts/, packaging/, or tests/
    close_script_marker = "</" + "script>"
    bad_html_regexes: list[str] = []
    for py_path in _iter_repo_python_files():
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("compile", "search", "match", "findall", "finditer", "sub", "split")
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and close_script_marker in node.args[0].value.lower()
            ):
                bad_html_regexes.append(f"{py_path.relative_to(REPO_ROOT)}:{node.lineno}")
    assert bad_html_regexes == [], f"Found disallowed HTML <script> closing-tag regexes: {bad_html_regexes}"

    # 4. Scorecard Pinned-Dependencies: zero unpinned `pip install --upgrade pip` in workflows or Dockerfiles
    pip_upgrade_targets = (
        sorted(WORKFLOWS_DIR.glob("*.yml"))
        + sorted(WORKFLOWS_DIR.glob("*.yaml"))
        + [REPO_ROOT / "Dockerfile", REPO_ROOT / "examples" / "deploy" / "Dockerfile"]
    )
    for target_path in pip_upgrade_targets:
        text = target_path.read_text(encoding="utf-8")
        assert "--upgrade pip" not in text, f"Unpinned 'pip install --upgrade pip' found in {target_path.relative_to(REPO_ROOT)}"

    # 5. packaging/requirements-build.txt pins every package by == and --hash=sha256:<64-hex> and release.yml enforces --require-hashes
    req_build_path = REPO_ROOT / "packaging" / "requirements-build.txt"
    req_lines = [
        ln.strip()
        for ln in req_build_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    joined_entries = "\n".join(req_lines).replace("\\\n", " ").splitlines()
    assert len(joined_entries) >= 3
    hash_re = re.compile(r"--hash=sha256:[0-9a-f]{64}\b")
    for entry in joined_entries:
        assert "==" in entry, f"Unpinned version in requirements-build.txt: {entry}"
        assert hash_re.search(entry), f"Missing 64-hex sha256 hash in requirements-build.txt: {entry}"

    release_wf = _load_workflow("release.yml")
    build_run = "\n".join(s.get("run", "") for s in release_wf["jobs"]["build"]["steps"])
    assert "--require-hashes" in build_run and "packaging/requirements-build.txt" in build_run


def _iter_shell_segments(raw_script: str) -> list[str]:
    """Normalize shell/Dockerfile line continuations, drop comment lines, and split into command segments."""
    non_comment = "\n".join(
        ln for ln in raw_script.splitlines() if not ln.lstrip().startswith("#")
    )
    joined = re.sub(r"\\\r?\n", " ", non_comment)
    return [seg.strip() for seg in re.split(r"(?:\r?\n|;|&&|\|\|)", joined) if seg.strip()]


def _find_unhashed_pip_installs(raw_script: str) -> tuple[int, list[str]]:
    """Return (total_pip_installs, unhashed_segments) for a shell script or Dockerfile."""
    pip_re = re.compile(r"\bpip(?:3)?\s+install\b")
    total = 0
    unhashed: list[str] = []
    for seg in _iter_shell_segments(raw_script):
        if pip_re.search(seg):
            total += 1
            if "--require-hashes" not in seg:
                unhashed.append(seg)
    return total, unhashed


def _find_isolated_build_violations(raw_script: str) -> tuple[int, list[str]]:
    """Return (total_python_m_build, missing_no_isolation_segments)."""
    build_re = re.compile(r"\bpython(?:3(?:\.\d+)?)?[\"']?\s+-m\s+build\b")
    total = 0
    violations: list[str] = []
    for seg in _iter_shell_segments(raw_script):
        if build_re.search(seg):
            total += 1
            if "--no-isolation" not in seg:
                violations.append(seg)
    return total, violations


def test_pillar4_scorecard_pinned_dependencies_and_manifest_version_parity(tmp_path: Path) -> None:
    """Adversarial gates for F-03/NEW-01, F-04/NEW-02, F-06, and F-08 across workflows, Dockerfiles, packaging, and manifests."""
    from vulnparse_pin import __version__

    # Self-proof: helpers MUST catch unhashed pip installs and unisolated python -m build
    tot_bad_pip, bad_pip = _find_unhashed_pip_installs("pip install requests==2.33.1")
    assert tot_bad_pip == 1 and len(bad_pip) == 1
    tot_bad_bld, bad_bld = _find_isolated_build_violations("/tmp/venv/bin/python -m build --wheel")
    assert tot_bad_bld == 1 and len(bad_bld) == 1

    # 1. ZERO unhashed pip installs across ALL workflows, BOTH Dockerfiles, and packaging/build_linux_pkg.py
    for wf_name, min_pip in (
        ("ci.yml", 4),
        ("release.yml", 7),
        ("release-rehearsal.yml", 5),
        ("docs-pages.yml", 1),
    ):
        wf = _load_workflow(wf_name)
        all_runs = "\n".join(
            str(step.get("run") or "")
            for job in (wf.get("jobs") or {}).values()
            for step in (job.get("steps") or [])
        )
        total, unhashed = _find_unhashed_pip_installs(all_runs)
        assert total >= min_pip, f"Expected >= {min_pip} pip install commands in {wf_name}, found {total}"
        assert unhashed == [], f"Unhashed pip install in {wf_name}: {unhashed}"

    for wf_name in ("codeql.yml", "scorecard.yml"):
        wf = _load_workflow(wf_name)
        all_runs = "\n".join(
            str(step.get("run") or "")
            for job in (wf.get("jobs") or {}).values()
            for step in (job.get("steps") or [])
        )
        _, unhashed = _find_unhashed_pip_installs(all_runs)
        assert unhashed == [], f"Unhashed pip install in {wf_name}: {unhashed}"

    root_df_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    deploy_df_text = (REPO_ROOT / "examples" / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    for label, df_text, min_pip in (
        ("Dockerfile", root_df_text, 6),
        ("examples/deploy/Dockerfile", deploy_df_text, 6),
    ):
        total, unhashed = _find_unhashed_pip_installs(df_text)
        assert total >= min_pip, f"Expected >= {min_pip} pip install commands in {label}, found {total}"
        assert unhashed == [], f"Unhashed pip install in {label}: {unhashed}"

    build_linux_src = (REPO_ROOT / "packaging" / "build_linux_pkg.py").read_text(encoding="utf-8")
    build_linux_tree = ast.parse(build_linux_src, filename="packaging/build_linux_pkg.py", feature_version=(3, 11))
    pip_list_literals: list[list[str]] = []
    for node in ast.walk(build_linux_tree):
        if isinstance(node, ast.List):
            str_elts = [
                elt.value for elt in node.elts if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
            if "pip" in str_elts and "install" in str_elts:
                pip_list_literals.append(str_elts)
    assert len(pip_list_literals) == 1, f"Expected 1 pip install command list in build_linux_pkg.py, got {pip_list_literals}"
    assert "--require-hashes" in pip_list_literals[0]
    assert "--only-binary=:all:" in pip_list_literals[0]
    assert "requirements-ui.txt" in build_linux_src

    # 2. EVERY python -m build in ci.yml, release.yml, and Dockerfile MUST include --no-isolation
    for label, text, min_builds in (
        (
            "ci.yml",
            "\n".join(
                str(s.get("run") or "")
                for j in (_load_workflow("ci.yml").get("jobs") or {}).values()
                for s in (j.get("steps") or [])
            ),
            2,
        ),
        (
            "release.yml",
            "\n".join(
                str(s.get("run") or "")
                for j in (_load_workflow("release.yml").get("jobs") or {}).values()
                for s in (j.get("steps") or [])
            ),
            2,
        ),
        (
            "release-rehearsal.yml",
            "\n".join(
                str(s.get("run") or "")
                for j in (_load_workflow("release-rehearsal.yml").get("jobs") or {}).values()
                for s in (j.get("steps") or [])
            ),
            1,
        ),
        ("Dockerfile", root_df_text, 2),
    ):
        total_b, bad_b = _find_isolated_build_violations(text)
        assert total_b >= min_builds, f"Expected >= {min_builds} 'python -m build' calls in {label}, found {total_b}"
        assert bad_b == [], f"'python -m build' missing --no-isolation in {label}: {bad_b}"

    # 3. EVERY packaging/requirements-*.txt + examples/deploy/requirements-runtime.txt is 100% == & SHA-256 hash-locked
    expected_req_files = [
        REPO_ROOT / "packaging" / "requirements-build.txt",
        REPO_ROOT / "packaging" / "requirements-core.txt",
        REPO_ROOT / "packaging" / "requirements-ui.txt",
        REPO_ROOT / "packaging" / "requirements-runtime.txt",
        REPO_ROOT / "packaging" / "requirements-sbom.txt",
        REPO_ROOT / "packaging" / "requirements-ci.txt",
        REPO_ROOT / "packaging" / "requirements-docs.txt",
        REPO_ROOT / "examples" / "deploy" / "requirements-runtime.txt",
    ]
    hash_re = re.compile(r"--hash=sha256:[0-9a-f]{64}\b")
    for req_path in expected_req_files:
        assert req_path.is_file(), f"Missing hash-locked requirements file: {req_path}"
        if os.name != "nt":
            mode = stat.S_IMODE(os.lstat(req_path).st_mode)
            assert mode == 0o644, f"Expected 0o644 on {req_path.relative_to(REPO_ROOT)}, got {oct(mode)}"
        raw_lines = [
            ln.strip()
            for ln in req_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        entries = "\n".join(raw_lines).replace("\\\n", " ").splitlines()
        assert len(entries) >= 5, f"Unexpectedly few pinned entries in {req_path.name}: {len(entries)}"
        for entry in entries:
            assert "==" in entry, f"Unpinned package spec in {req_path.name}: {entry}"
            assert hash_re.search(entry), f"Missing 64-hex SHA-256 hash in {req_path.name}: {entry}"

    assert (REPO_ROOT / "examples" / "deploy" / "requirements-runtime.txt").read_bytes() == (
        REPO_ROOT / "packaging" / "requirements-runtime.txt"
    ).read_bytes(), "examples/deploy/requirements-runtime.txt drifted from packaging/requirements-runtime.txt"

    # 4. ALL actions/checkout steps across all 6 workflows enforce persist-credentials: false;
    #    docs-pages.yml has explicit job-level permissions & trailing newline;
    #    release.yml pins ubuntu:22.04@sha256: and rockylinux:9@sha256: and transfers requirements via artifact.
    total_checkouts = 0
    for wf_name in (
        "ci.yml",
        "release.yml",
        "release-rehearsal.yml",
        "docs-pages.yml",
        "codeql.yml",
        "scorecard.yml",
    ):
        wf = _load_workflow(wf_name)
        for job_name, job in (wf.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                if str(step.get("uses") or "").startswith("actions/checkout@"):
                    total_checkouts += 1
                    with_cfg = step.get("with") or {}
                    assert with_cfg.get("persist-credentials") is False, (
                        f"{wf_name}:{job_name} actions/checkout missing persist-credentials: false"
                    )
    assert total_checkouts == 17, f"Expected 17 actions/checkout steps across 6 workflows, found {total_checkouts}"

    docs_raw = (WORKFLOWS_DIR / "docs-pages.yml").read_text(encoding="utf-8")
    assert docs_raw.endswith("\n"), "docs-pages.yml must end with a trailing newline"
    docs_wf = _YAML.load(docs_raw)
    for job_name, job in (docs_wf.get("jobs") or {}).items():
        assert isinstance(job.get("permissions"), dict) and job["permissions"], (
            f"docs-pages.yml:{job_name} missing explicit job-level permissions"
        )
    assert docs_wf["jobs"]["build"]["permissions"] == {"contents": "read"}

    release_wf = _load_workflow("release.yml")
    linux_pkg_runs = "\n".join(
        str(s.get("run") or "") for s in release_wf["jobs"]["build-linux-packages"]["steps"]
    )
    assert re.search(r"ubuntu:22\.04@sha256:[0-9a-f]{64}\b", linux_pkg_runs), (
        "release.yml build-linux-packages must pin ubuntu:22.04 by @sha256 digest"
    )
    assert re.search(r"rockylinux:9@sha256:[0-9a-f]{64}\b", linux_pkg_runs), (
        "release.yml build-linux-packages must pin rockylinux:9 by @sha256 digest"
    )
    assert not re.search(r"ubuntu:22\.04(?!@sha256:[0-9a-f]{64})\b", linux_pkg_runs)
    assert not re.search(r"rockylinux:9(?!@sha256:[0-9a-f]{64})\b", linux_pkg_runs)

    # 5. BOTH Dockerfile and examples/deploy/Dockerfile include Stage-1 HeaderParser Apache-2.0 audit,
    #    strict VPP_PYPI_SHA256 validation (executed against hostile inputs), and version parity with __version__.
    for label, df_text in (("Dockerfile", root_df_text), ("examples/deploy/Dockerfile", deploy_df_text)):
        assert "/opt/vpp-venv/bin/python - <<'PY'" in df_text, f"{label} missing Stage-1 audit heredoc"
        assert "email.parser.HeaderParser" in df_text, f"{label} missing HeaderParser audit"
        assert "Apache-2.0" in df_text, f"{label} missing Apache-2.0 audit check"
        assert "forbidden_re" in df_text, f"{label} missing zero-copyleft regex audit"
        assert "/opt/vpp-venv/bin/pip check" in df_text, f"{label} missing pip check"

    assert 'r"^[0-9a-f]{64}\\Z"' in deploy_df_text
    assert 'r"^[0-9]+\\.[0-9]+\\.[0-9]+([a-zA-Z0-9.-]+)?\\Z"' in deploy_df_text
    val_match = re.search(r"RUN python - <<'PY'\n(.*?)\nPY\n", deploy_df_text, re.DOTALL)
    assert val_match is not None, "Could not locate validation heredoc in examples/deploy/Dockerfile"
    val_script = val_match.group(1).replace(
        'pathlib.Path("/tmp/vpp-reqs/requirements-runtime.txt")',
        f"pathlib.Path({str(tmp_path / 'requirements-runtime.txt')!r})",
    )
    (tmp_path / "requirements-runtime.txt").write_text("# stub\n", encoding="utf-8")

    # Reject empty, uppercase, truncated, newline-injected SHA256 and metacharacter versions
    for bad_ver, bad_sha in (
        (__version__, ""),
        (__version__, "A" * 64),
        (__version__, "a" * 63),
        (__version__, ("a" * 64) + "\n--extra-index-url https://evil.example"),
        (__version__, ("a" * 64) + " --no-deps"),
        ("2.1.1;id", "a" * 64),
        ("2.1.1\n--index-url https://evil.example", "a" * 64),
        ("", "a" * 64),
    ):
        proc_bad = subprocess.run(
            [sys.executable, "-c", val_script],
            env={**os.environ, "VPP_PYPI_VERSION": bad_ver, "VPP_PYPI_SHA256": bad_sha},
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_bad.returncode != 0, f"Validation unexpectedly accepted ({bad_ver!r}, {bad_sha!r})"

    # Accept valid semver + 64 lowercase hex SHA-256 (online mode)
    proc_ok = subprocess.run(
        [sys.executable, "-c", val_script],
        env={**os.environ, "VPP_PYPI_VERSION": __version__, "VPP_PYPI_SHA256": "a" * 64, "PIP_NO_INDEX": "0"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr

    # Offline PIP_NO_INDEX=1 mode: verify exact wheel version match, prerelease normalization, and fail-closed mismatches
    # Real `python -m build` emits the PEP 440-normalized version in wheel filenames (2.2.0-rc1 -> 2.2.0rc1).
    wheel_version = re.sub(r"[._-]?(alpha|a|beta|b|rc|c|pre|preview)[._-]?([0-9]+)\Z", r"\1\2", __version__)
    wh_ok = tmp_path / "wh_ok"
    wh_ok.mkdir()
    (wh_ok / f"vulnparse_pin-{wheel_version}-py3-none-any.whl").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    proc_off_ok = subprocess.run(
        [sys.executable, "-c", val_script],
        env={
            **os.environ,
            "VPP_PYPI_VERSION": __version__,
            "VPP_PYPI_SHA256": "a" * 64,
            "PIP_NO_INDEX": "1",
            "PIP_FIND_LINKS": str(wh_ok),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_off_ok.returncode == 0, proc_off_ok.stderr

    wh_pre = tmp_path / "wh_pre"
    wh_pre.mkdir()
    (wh_pre / "vulnparse_pin-2.1.1rc1-py3-none-any.whl").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    proc_off_pre = subprocess.run(
        [sys.executable, "-c", val_script],
        env={
            **os.environ,
            "VPP_PYPI_VERSION": "2.1.1-rc.1",
            "VPP_PYPI_SHA256": "a" * 64,
            "PIP_NO_INDEX": "1",
            "PIP_FIND_LINKS": str(wh_pre),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_off_pre.returncode == 0, proc_off_pre.stderr

    wh_mismatch = tmp_path / "wh_mismatch"
    wh_mismatch.mkdir()
    (wh_mismatch / "vulnparse_pin-2.1.0-py3-none-any.whl").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    wh_dup = tmp_path / "wh_dup"
    wh_dup.mkdir()
    (wh_dup / f"vulnparse_pin-{wheel_version}-py3-none-any.whl").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    (wh_dup / "vulnparse_pin-2.1.0-py3-none-any.whl").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    wh_empty = tmp_path / "wh_empty"
    wh_empty.mkdir()

    for bad_fl in (str(wh_mismatch), str(wh_dup), str(wh_empty), "", "https://evil.example/wheels"):
        proc_off_bad = subprocess.run(
            [sys.executable, "-c", val_script],
            env={
                **os.environ,
                "VPP_PYPI_VERSION": __version__,
                "VPP_PYPI_SHA256": "a" * 64,
                "PIP_NO_INDEX": "1",
                "PIP_FIND_LINKS": bad_fl,
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_off_bad.returncode != 0, f"Offline validation unexpectedly accepted PIP_FIND_LINKS={bad_fl!r}"

    # 6. Cross-manifest version parity (F-06) + container/K8s securityContext invariants
    plugin_meta = json.loads((REPO_ROOT / "plugins" / "vpp-mcp" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin_meta["version"] == __version__
    assert f'ARG VPP_VERSION="{__version__}"' in root_df_text
    assert f'ARG VPP_PYPI_VERSION="{__version__}"' in deploy_df_text

    compose_raw = (REPO_ROOT / "examples" / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    assert f"v{__version__}" in compose_raw
    assert f"ghcr.io/qt-ashley/vulnparse-pin:{__version__}" in compose_raw
    compose_doc = _YAML.load(compose_raw)
    for svc_name, svc in compose_doc["services"].items():
        assert svc["user"] == "10001:10001", f"compose:{svc_name} must run as 10001:10001"
        assert svc["read_only"] is True, f"compose:{svc_name} must set read_only: true"
        assert svc["cap_drop"] == ["ALL"], f"compose:{svc_name} must drop ALL capabilities"
        assert "no-new-privileges:true" in svc["security_opt"]

    k8s_raw = (REPO_ROOT / "examples" / "deploy" / "k8s-cronjob-vpp-drift.yaml").read_text(encoding="utf-8")
    k8s_docs = list(_YAML.load_all(k8s_raw))
    cronjob = next(d for d in k8s_docs if isinstance(d, dict) and d.get("kind") == "CronJob")
    pod_spec = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    assert pod_spec["securityContext"]["runAsNonRoot"] is True
    assert pod_spec["securityContext"]["runAsUser"] == 10001
    container = pod_spec["containers"][0]
    assert container["image"] == f"ghcr.io/qt-ashley/vulnparse-pin:{__version__}"
    assert container["securityContext"]["allowPrivilegeEscalation"] is False
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _parse_version_comparable(raw_version: str) -> Any:
    """Parse a PEP 440 version string via packaging.version.Version when installed, with stdlib tuple fallback."""
    try:
        from packaging.version import Version

        return Version(raw_version)
    except ImportError:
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


def _parse_pinned_requirements_map(req_path: Path) -> dict[str, str]:
    """Parse pinned name==version entries from a hash-locked requirements file."""
    pins: dict[str, str] = {}
    for raw_line in req_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("--"):
            continue
        match = re.match(r"^([A-Za-z0-9._-]+)\s*==\s*([^\s\\;]+)", line)
        assert match is not None, f"Expected pinned 'pkg==ver' line in {req_path.name}, got: {line!r}"
        pkg_norm = _normalize_pkg_name(match.group(1))
        ver = match.group(2)
        if pkg_norm in pins and pins[pkg_norm] != ver:
            raise AssertionError(f"Conflicting duplicate pin for {pkg_norm} in {req_path.name}: {pins[pkg_norm]} vs {ver}")
        pins[pkg_norm] = ver
    return pins


def _check_pyproject_requirements_drift(
    pyproject_data: dict[str, Any],
    req_pins: dict[str, dict[str, str]],
) -> list[str]:
    """Verify every pyproject.toml dependency/extra satisfies presence and minimum version bounds in requirements-*.txt."""
    issues: list[str] = []
    build_reqs = list((pyproject_data.get("build-system") or {}).get("requires") or [])
    project_cfg = pyproject_data.get("project") or {}
    core_deps = list(project_cfg.get("dependencies") or [])
    opt_deps = project_cfg.get("optional-dependencies") or {}

    closure_specs: dict[str, list[str]] = {
        "requirements-build.txt": build_reqs + [s for s in opt_deps.get("dev", []) if _normalize_pkg_name(re.split(r"[<>=!~;\s\[]", s, maxsplit=1)[0]) == "build"],
        "requirements-core.txt": core_deps,
        "requirements-ui.txt": core_deps + list(opt_deps.get("ui") or []),
        "requirements-runtime.txt": core_deps + list(opt_deps.get("ui") or []) + list(opt_deps.get("mcp") or []),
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
        pins = req_pins.get(req_name)
        if pins is None:
            issues.append(f"Missing parsed requirements map for {req_name}")
            continue
        for raw_spec in specs:
            no_marker = raw_spec.split(";", 1)[0].strip()
            m = spec_re.match(no_marker)
            if not m:
                issues.append(f"{req_name}: unparseable dependency spec {raw_spec!r}")
                continue
            pkg = _normalize_pkg_name(m.group(1))
            constraints_str = m.group(2).strip()
            pinned_ver_str = pins.get(pkg)
            if pinned_ver_str is None:
                issues.append(f"{req_name}: missing top-level pyproject.toml dependency {pkg!r} ({raw_spec!r})")
                continue
            pinned_ver = _parse_version_comparable(pinned_ver_str)
            if not constraints_str:
                continue
            for clause in (c.strip() for c in constraints_str.split(",") if c.strip()):
                cm = clause_re.match(clause)
                if not cm:
                    issues.append(f"{req_name}: unsupported constraint {clause!r} on {pkg!r}")
                    continue
                op, bound_str = cm.group(1), cm.group(2)
                bound_ver = _parse_version_comparable(bound_str)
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
                        f"{req_name}: pinned {pkg}=={pinned_ver_str} violates pyproject.toml bound {op}{bound_str}"
                    )
    return issues


def test_pillar4_pyproject_requirements_drift_lock() -> None:
    """Lock pyproject.toml dependencies/extras against packaging/requirements-*.txt presence and >= bounds."""
    pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    req_names = (
        "requirements-build.txt",
        "requirements-core.txt",
        "requirements-ui.txt",
        "requirements-runtime.txt",
        "requirements-sbom.txt",
        "requirements-ci.txt",
    )
    req_pins = {
        name: _parse_pinned_requirements_map(REPO_ROOT / "packaging" / name)
        for name in req_names
    }

    # Self-proof 1: numeric comparison beats naive string comparison (2.10.0 > 2.9.0)
    assert _parse_version_comparable("2.10.0") > _parse_version_comparable("2.9.0")
    assert _parse_version_comparable("2.9.0") < _parse_version_comparable("2.10.0")

    # Self-proof 2: downgraded pin violates >= bound and MUST be flagged
    downgraded = copy.deepcopy(req_pins)
    downgraded["requirements-core.txt"]["requests"] = "2.32.0"
    downgrade_issues = _check_pyproject_requirements_drift(pyproject_data, downgraded)
    assert any("requests==2.32.0" in msg for msg in downgrade_issues), downgrade_issues

    # Self-proof 3: missing extra package MUST be flagged
    missing_pkg = copy.deepcopy(req_pins)
    missing_pkg["requirements-ui.txt"].pop("textual", None)
    missing_issues = _check_pyproject_requirements_drift(pyproject_data, missing_pkg)
    assert any("missing top-level pyproject.toml dependency 'textual'" in msg for msg in missing_issues), missing_issues

    # Live repository parity check
    live_issues = _check_pyproject_requirements_drift(pyproject_data, req_pins)
    assert live_issues == [], "pyproject.toml <-> packaging/requirements-*.txt drift detected:\n" + "\n".join(live_issues)


def _dockerignore_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a Docker .dockerignore pattern (supporting **, *, ?) into a full-path regex."""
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


def _is_dockerignored(rel_posix_path: str, dockerignore_lines: list[str]) -> bool:
    """Evaluate Docker .dockerignore rules in order using moby/patternmatcher last-match-wins semantics."""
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


def test_pillar4_dockerignore_last_match_wins_secret_isolation() -> None:
    """F-L2-02: Trailing .dockerignore exclusions must block secrets/DBs under re-included wheelhouse/ & examples/deploy/."""
    # Self-proof: a naive .dockerignore ending in !wheelhouse/ and !examples/deploy/ WOULD leak secrets
    naive_rules = [
        "examples/",
        ".env*",
        "*.key",
        "*.vpp.db*",
        "!wheelhouse/",
        "!wheelhouse/*.whl",
        "!examples/deploy/",
        "!examples/deploy/requirements-runtime.txt",
    ]
    assert _is_dockerignored("examples/deploy/.env", naive_rules) is False
    assert _is_dockerignored("wheelhouse/signing.key", naive_rules) is False

    # Live .dockerignore MUST exclude all secrets, keys, DBs, and work dirs even inside re-included directories
    live_lines = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    must_exclude = (
        "examples/deploy/.env",
        "examples/deploy/.env.prod",
        "examples/deploy/secret.env",
        "examples/deploy/work/.vpp.db",
        "examples/deploy/work/eng.vpp.db-wal",
        "examples/deploy/work/state.sqlite3",
        "examples/deploy/signing.key",
        "examples/deploy/cert.pem",
        "examples/deploy/SHA256SUMS.asc",
        "examples/deploy/key.gpg",
        "examples/deploy/bundle.p12",
        "wheelhouse/.env",
        "wheelhouse/.env.local",
        "wheelhouse/secret.env",
        "wheelhouse/signing.key",
        "wheelhouse/cert.pem",
        "wheelhouse/state.vpp.db",
        "fuzz/fuzz_parsers.py",
        "scripts/check_release_drift.py",
        ".env",
        "private.key",
    )
    for rel_path in must_exclude:
        assert _is_dockerignored(rel_path, live_lines) is True, (
            f".dockerignore failed to exclude sensitive/unwanted path under last-match-wins: {rel_path}"
        )

    # Required build context artifacts MUST remain included
    must_include = (
        "examples/deploy/requirements-runtime.txt",
        "wheelhouse/vulnparse_pin-2.1.1-py3-none-any.whl",
        "wheelhouse/dep-1.0.0.tar.gz",
        "packaging/requirements-runtime.txt",
        "LICENSE",
        "pyproject.toml",
        "src/vulnparse_pin/__init__.py",
    )
    for rel_path in must_include:
        assert _is_dockerignored(rel_path, live_lines) is False, (
            f".dockerignore unexpectedly excluded required build artifact: {rel_path}"
        )


def test_pillar4_release_rehearsal_and_drift_gate_contracts() -> None:
    """Verify scripts/check_release_drift.py, release-rehearsal.yml zero-secret replica, and release.yml dry-runs."""
    from vulnparse_pin import __version__

    spec = importlib.util.spec_from_file_location(
        "check_release_drift_gate",
        REPO_ROOT / "scripts" / "check_release_drift.py",
    )
    assert spec is not None and spec.loader is not None
    drift_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drift_mod)

    # 1. Live repository passes Gates 1-6 cleanly and CLI honors --expect-version fail-closed
    live_issues = drift_mod.check_repository_drift(REPO_ROOT, expect_version=__version__)
    assert live_issues == [], "Live release drift detected:\n" + "\n".join(live_issues)

    proc_ok = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "check_release_drift.py"), "--expect-version", __version__],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr

    proc_mismatch = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "check_release_drift.py"), "--expect-version", "0.0.0"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_mismatch.returncode != 0

    # 2. Negative self-proofs: drift helpers MUST catch hardcoded CLI version tests, broken changelog, and lab leaks
    bad_assert_kw = "ass" + "ert"
    bad_test_snippet = f"def test_cli():\n    {bad_assert_kw} '2.1.0' in proc.stdout\n"
    assert drift_mod.scan_test_source_for_hardcoded_cli_version(bad_test_snippet, "synthetic_test.py")
    assert drift_mod.check_changelog_parity("## [Unreleased]\n## [2.1.0]\n", __version__)
    assert drift_mod.check_public_doc_text_leaks("Run Dockerfile.lab locally", "synthetic.md")

    # 3. release-rehearsal.yml is strictly zero-secret, triggers automatically, and covers all downstream stages
    rehearsal_raw = (WORKFLOWS_DIR / "release-rehearsal.yml").read_text(encoding="utf-8")
    assert "secrets." not in rehearsal_raw, "Non-prod release-rehearsal.yml must never reference GitHub secrets"
    rehearsal = _load_workflow("release-rehearsal.yml")
    assert rehearsal["permissions"] == {}
    on_block = rehearsal.get("on") if "on" in rehearsal else rehearsal.get(True)
    assert isinstance(on_block, dict)
    assert on_block.get("workflow_dispatch") == {}
    assert "release/**" in (on_block.get("push") or {}).get("branches", [])
    assert "pull_request" in on_block

    reh_jobs = rehearsal["jobs"]
    for req_job in (
        "drift-and-build",
        "rehearse-linux-packages",
        "rehearse-homebrew-bottles",
        "rehearse-signing-and-formula",
        "rehearse-containers-and-docs",
    ):
        assert req_job in reh_jobs, f"Missing non-prod rehearsal job {req_job}"
        assert reh_jobs[req_job].get("permissions") == {"contents": "read"}

    reh_all_runs = "\n".join(
        str(step.get("run") or "")
        for job in reh_jobs.values()
        for step in (job.get("steps") or [])
    )
    for required_cmd in (
        "scripts/check_release_drift.py",
        "packaging/build_pkg_repos.py",
        "--sign-rpms",
        "rpmkeys",
        "packaging/build_homebrew_bottle.py",
        "render-formula",
        '"ruby", "-c"',
        "VPP_PYPI_SHA256",
        "PIP_NO_INDEX=1",
        "mkdocs build --strict",
    ):
        assert required_cmd in reh_all_runs, f"release-rehearsal.yml missing required rehearsal step: {required_cmd}"

    # 4. release.yml runs drift gate on validation-gate, downstream repo/formula rehearsal in finalize-release,
    #    and offline examples/deploy/Dockerfile smoke test in publish-ghcr (exercised on both -rcN and stable tags)
    release = _load_workflow("release.yml")
    vg_runs = "\n".join(str(s.get("run") or "") for s in release["jobs"]["validation-gate"]["steps"])
    fin_runs = "\n".join(str(s.get("run") or "") for s in release["jobs"]["finalize-release"]["steps"])
    ghcr_runs = "\n".join(str(s.get("run") or "") for s in release["jobs"]["publish-ghcr"]["steps"])
    assert "scripts/check_release_drift.py" in vg_runs
    assert "build_pkg_repos.py" in fin_runs and "--sign-rpms" in fin_runs and '"ruby", "-c"' in fin_runs
    assert "examples/deploy/Dockerfile" in ghcr_runs and "VPP_PYPI_SHA256" in ghcr_runs and "PIP_NO_INDEX=1" in ghcr_runs

    # 4b. Formula template must travel with build_homebrew_bottle.py in release-requirements, and sdist lookup
    #     in shared dist/ directories must exclude Homebrew .bottle.tar.gz archives.
    req_upload_step = next(
        s for s in release["jobs"]["build"]["steps"]
        if (s.get("with") or {}).get("name") == "release-requirements"
    )
    assert "packaging/Formula/vulnparse-pin.rb.tmpl" in str((req_upload_step.get("with") or {}).get("path") or "")
    assert '.endswith(".bottle.tar.gz")' in fin_runs
    assert '.endswith(".bottle.tar.gz")' in reh_all_runs

    # 5. BuildKit multi-context COPY safety: examples/deploy/Dockerfile must wildcard the first path segment
    #    of optional subdir globs so standalone `docker build -f examples/deploy/Dockerfile examples/deploy` never lstat-fails.
    deploy_df = (REPO_ROOT / "examples" / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert not re.search(r"^COPY\b[^\n]*\bexamples/deploy/", deploy_df, re.MULTILINE | re.IGNORECASE), (
        "examples/deploy/Dockerfile COPY must wildcard first path segment (example[s]/deplo[y]/...) for BuildKit standalone builds"
    )
