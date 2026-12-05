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
        ".github/workflows/docs-pages.yml",
        ".github/workflows/scorecard.yml",
        ".github/workflows/codeql.yml",
        ".github/dependabot.yml",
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
