# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 adversarial gate tests for v2.1.0 distro packaging & release hardening (F-01..F-09, C-01..C-02)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest
from ruamel.yaml import YAML

from vulnparse_pin.cli.args import build_parser, get_args, parse_mode, valid_https_url
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource

REPO_ROOT = Path(__file__).resolve().parents[1]
_YAML = YAML(typ="safe", pure=True)
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
_DOCKER_SHA_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}\s+AS\s+\w+", re.IGNORECASE)


def _load_workflow(name: str) -> dict:
    return _YAML.load((REPO_ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def test_f01_f02_f03_f04_f05_c01_workflows_and_dockerfile_hardening() -> None:
    """Verify GPG isolation, DAG publish gating, [mcp] SBOM parity, SHA pinning, and tag-TOCTOU guards."""
    release = _load_workflow("release.yml")
    ci = _load_workflow("ci.yml")
    docs = _load_workflow("docs-pages.yml")

    # F-04 / C-01: Every uses: across all workflows must be pinned to a 40-char immutable commit SHA
    for wf_name, wf in (("release.yml", release), ("ci.yml", ci), ("docs-pages.yml", docs)):
        for job_name, job in (wf.get("jobs") or {}).items():
            for step in job.get("steps") or []:
                uses = step.get("uses")
                if uses:
                    assert _SHA_PIN_RE.match(uses), f"{wf_name}:{job_name} uses unpinned action ref: {uses}"

    # F-01: GPG secrets must NEVER exist at job-level env; must exist only on dedicated signing step
    fin = release["jobs"]["finalize-release"]
    assert "GPG_PRIVATE_KEY" not in (fin.get("env") or {})
    assert "GPG_PASSPHRASE" not in (fin.get("env") or {})
    gpg_steps = [
        s for s in fin["steps"]
        if "GPG_PRIVATE_KEY" in (s.get("env") or {}) or "GPG_PASSPHRASE" in (s.get("env") or {})
    ]
    assert len(gpg_steps) == 1, f"Expected exactly 1 GPG signing step in finalize-release, found {len(gpg_steps)}"
    gpg_run = gpg_steps[0]["run"]
    assert "mktemp -d" in gpg_run and "chmod 700" in gpg_run
    assert "gpgconf --kill gpg-agent" in gpg_run
    assert "--passphrase-fd 0" in gpg_run
    assert "--passphrase " not in gpg_run
    assert "printf '%s'" in gpg_run
    assert "printf '%b'" not in gpg_run
    assert "gpg --batch --verify SHA256SUMS.asc SHA256SUMS" in gpg_run

    # F-02: publish-pypi and publish-ghcr MUST depend on finalize-release (SBOM + sign + attest)
    pypi_needs = release["jobs"]["publish-pypi"]["needs"]
    ghcr_needs = release["jobs"]["publish-ghcr"]["needs"]
    assert "finalize-release" in (pypi_needs if isinstance(pypi_needs, list) else [pypi_needs])
    assert "finalize-release" in (ghcr_needs if isinstance(ghcr_needs, list) else [ghcr_needs])

    # F-02 / C-01: build job verifies METADATA headers only and checks forbidden copyleft regex
    build_text = "\n".join(s.get("run", "") for s in release["jobs"]["build"]["steps"])
    assert 're.split(r"\\r?\\n\\r?\\n"' in build_text
    assert "forbidden_license_re" in build_text

    # F-03 / C-01 / F-05: [mcp,sbom] + groff-base/gnupg/zstd included in CI and release test matrices
    rel_test_text = "\n".join(s.get("run", "") for s in release["jobs"]["test-matrix"]["steps"])
    rel_sbom_text = "\n".join(s.get("run", "") for s in fin["steps"])
    ci_text = "\n".join(s.get("run", "") for s in ci["jobs"]["test-and-compliance"]["steps"])
    pkg_repo_text = "\n".join(s.get("run", "") for s in release["jobs"]["publish-pkg-repos"]["steps"])
    assert "[dev,ui,mcp,sbom]" in rel_test_text
    assert "[ui,mcp]" in rel_sbom_text and "saw_mcp" in rel_sbom_text
    assert "[dev,ui,mcp,sbom]" in ci_text and "[ui,mcp]" in ci_text and "saw_mcp" in ci_text
    for required_pkg in ("groff-base", "gnupg", "zstd"):
        assert required_pkg in ci_text, f"ci.yml test-and-compliance missing apt package {required_pkg}"
        assert required_pkg in rel_test_text, f"release.yml test-matrix missing apt package {required_pkg}"
    assert "zstd" in pkg_repo_text, "release.yml publish-pkg-repos missing zstd package"

    # F-05 / F-06 / NEW-03: Zero CodeQL suppressions, tag-only workflow_dispatch ({}),
    # immutable github.sha checkouts across all 8 checkout steps, and strict refs/tags/v* on all 9 downstream jobs.
    for wf_name in ("release.yml", "ci.yml", "docs-pages.yml"):
        raw_wf = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
        assert "codeql[" not in raw_wf.lower(), f"Forbidden CodeQL suppression comment in {wf_name}"

    on_block = release.get("on") if "on" in release else release.get(True)
    assert isinstance(on_block, dict)
    assert on_block.get("workflow_dispatch") == {}, "workflow_dispatch must have zero inputs to prevent cache poisoning"

    vg = release["jobs"]["validation-gate"]
    assert "release_sha" in (vg.get("outputs") or {})
    first_step_run = vg["steps"][0].get("run", "")
    assert "^v[0-9]+" in first_step_run
    assert "GITHUB_REF_TYPE_VAL" in first_step_run and "refs/tags/" in first_step_run
    assert "uses" not in vg["steps"][0]

    checkout_count = 0
    for job_name, job in release["jobs"].items():
        if job_name != "validation-gate":
            cond = str(job.get("if") or "")
            assert cond.startswith("startsWith(github.ref, 'refs/tags/v')"), (
                f"Downstream job {job_name} must gate strictly on refs/tags/v*, got: {cond!r}"
            )
            assert "workflow_dispatch" not in cond, (
                f"Downstream job {job_name} must not bypass tag gate via workflow_dispatch: {cond!r}"
            )
        for step in job.get("steps") or []:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                checkout_count += 1
                assert (step.get("with") or {}).get("ref") == "${{ github.sha }}", (
                    f"{job_name} checkout must pin immutable github.sha, got: {step.get('with')}"
                )
            run_block = step.get("run") or ""
            assert "${{ inputs." not in run_block, f"Unsafe inline inputs expression in {job_name}"
            assert "${{ steps." not in run_block, f"Unsafe inline steps expression in {job_name}"
    assert checkout_count == 8, f"Expected 8 github.sha actions/checkout steps in release.yml, found {checkout_count}"

    # F-04 / C-01: Dockerfile pins both FROM stages by multi-arch sha256 digest and fails closed on PIP_NO_INDEX
    dockerfile_lines = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    from_lines = [ln.strip() for ln in dockerfile_lines if ln.strip().upper().startswith("FROM ")]
    assert len(from_lines) == 2
    for fl in from_lines:
        assert _DOCKER_SHA_RE.match(fl), f"Unpinned FROM in Dockerfile: {fl}"
    dockerfile_text = "\n".join(dockerfile_lines)
    assert "1|true|yes|on" in dockerfile_text
    assert "requires PIP_FIND_LINKS" in dockerfile_text


def test_f06_stdlib_only_args_import_and_prog_parameterization() -> None:
    """build_parser(prog=...) must import cleanly in an isolated stdlib-only interpreter with 3rd-party blocked."""
    probe = r"""
import sys

BLOCKED = ("jsonschema", "ruamel", "duckdb", "lxml", "textual", "mcp", "requests", "jinja2")

class _BlockThirdParty:
    def find_spec(self, fullname, path, target=None):
        root = fullname.split(".", 1)[0]
        if root in BLOCKED:
            raise ModuleNotFoundError(f"Blocked third-party import during packaging build: {fullname}")
        return None

sys.meta_path.insert(0, _BlockThirdParty())
sys.path.insert(0, sys.argv[1])

from vulnparse_pin.cli.args import build_parser

p_default, subs_default = build_parser()
assert p_default.prog == "vpp"
assert len(subs_default) == 13

p_alt, subs_alt = build_parser(prog="vulnparse-pin")
assert p_alt.prog == "vulnparse-pin"
assert "usage: vulnparse-pin" in p_alt.format_help()
assert len(subs_alt) == 13
print("STDLIB_ONLY_BUILD_PARSER_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(REPO_ROOT / "src")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Isolated stdlib import failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "STDLIB_ONLY_BUILD_PARSER_OK" in proc.stdout

    # Runtime validation still fails closed when valid_https_url is invoked
    with pytest.raises(argparse.ArgumentTypeError):
        valid_https_url("http://127.0.0.1/hook")


def test_f07_octal_mode_help_defaults_and_strict_parsing(tmp_path: Path) -> None:
    """Help text must show octal 0o600/0o700 (never 384/448), keep int defaults, and reject hex/signed modes."""
    parser, subs = build_parser()
    for name, sub in subs.items():
        help_txt = sub.format_help()
        assert "(default: 384)" not in help_txt, f"Decimal 384 leaked in {name} --help"
        assert "(default: 448)" not in help_txt, f"Decimal 448 leaked in {name} --help"
        assert "(default: 0o600)" in help_txt, f"Missing octal default 0o600 in {name} --help"
        assert "(default: 0o700)" in help_txt, f"Missing octal default 0o700 in {name} --help"
        assert isinstance(sub.get_default("file_mode"), int)
        assert sub.get_default("file_mode") == 0o600
        assert isinstance(sub.get_default("dir_mode"), int)
        assert sub.get_default("dir_mode") == 0o700

    sample = tmp_path / "scan.sarif"
    sample.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    parsed = get_args(["scan", str(sample), "--file-mode", "0o000", "--dir-mode", "0o750"])
    assert parsed.file_mode == 0
    assert parsed.dir_mode == 0o750

    for bad in ("0x180", "0X1ff", "-1", "+600", "0o1000", "0o60_0", "384"):
        with pytest.raises(argparse.ArgumentTypeError):
            parse_mode(bad)


def test_f08_c02_post_double_dash_literals_and_symlink_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Post-'--' tokens must stay literal, symlinked GHSA dirs fail closed, and symlinked scan inputs defer to PFH."""
    # Post-'--' --debug-path-policy must NOT disable required args or trigger debug mode
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc_missing:
        get_args(["verify", "--", "--debug-path-policy"])
    assert exc_missing.value.code == 2

    lit_debug = tmp_path / "--debug-path-policy"
    lit_debug.write_text("{}", encoding="utf-8")
    args_verify = get_args(["verify", "--", "--debug-path-policy"])
    assert args_verify.command == "verify"
    assert args_verify.debug_path_policy is False
    assert args_verify.runmanifest == Path("--debug-path-policy")

    lit_rm = tmp_path / "--verify-runmanifest=literal.json"
    lit_rm.write_text("{}", encoding="utf-8")
    args_verify_rm = get_args(["verify", "--", "--verify-runmanifest=literal.json"])
    assert args_verify_rm.command == "verify"
    assert args_verify_rm.runmanifest == Path("--verify-runmanifest=literal.json")

    # Symlinked input file must NOT fail at parse time with exit 2 (defers to PFHandler -> exit 1 or allowed with flag)
    real_sarif = tmp_path / "real.sarif"
    real_sarif.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    link_sarif = tmp_path / "link.sarif"
    link_sarif.symlink_to(real_sarif)
    parsed_link = get_args(["scan", str(link_sarif), "--allow-symlinks-read"])
    assert parsed_link.files == [link_sarif]
    assert parsed_link.file == link_sarif
    assert parsed_link.forbid_symlinks_read is False

    # C-02: Symlinked GHSA directory must raise FilePathError (fail-closed), NEVER silently return False
    real_ghsa_dir = tmp_path / "ghsa_real"
    real_ghsa_dir.mkdir()
    link_ghsa_dir = tmp_path / "ghsa_link"
    link_ghsa_dir.symlink_to(real_ghsa_dir, target_is_directory=True)
    pfh = PermFileHandler(
        logger=None,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )
    stub_logger = SimpleNamespace(
        debug=lambda *a, **k: None,
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        error=lambda *a, **k: None,
    )
    ctx = SimpleNamespace(pfh=pfh, logger=stub_logger, paths=None)
    enricher = GHSAEnrichmentSource(ctx)
    with pytest.raises(FilePathError):
        enricher.load_offline(db_path=str(link_ghsa_dir))

    # C-02: Symlinked diff base input under default forbid_symlinks_read fails closed with exit 1
    rc_diff = cli_main(["diff", str(link_sarif), str(real_sarif), "--portable"])
    assert rc_diff == 1


def test_f09_gitignore_and_dockerignore_secret_and_packaging_hygiene(tmp_path: Path) -> None:
    """Tracked packaging files must NOT be ignored, while secrets/packages/bytecode inside packaging/ MUST be ignored."""
    repo_dir = tmp_path / "git_check"
    repo_dir.mkdir()
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=git_env, check=True)
    (repo_dir / ".gitignore").write_text((REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")

    must_ignore = [
        "packaging/private.key",
        "packaging/signing.pem",
        "packaging/SHA256SUMS.asc",
        "packaging/release.gpg",
        "packaging/cert.p12",
        "packaging/vulnparse-pin_2.1.0_amd64.deb",
        "packaging/vulnparse-pin-2.1.0.x86_64.rpm",
        "packaging/vpp.whl",
        "packaging/bottle.tar.gz",
        "packaging/__pycache__/gen.pyc",
        "packaging/.env",
        "packaging/.env.prod",
        "packaging/secret.env",
        "packaging/.vpp.db",
        "examples/validation-reports/.env",
        "samples/operational_v21/.vpp.db",
        "plugins/vpp-mcp/.env",
        "plugins/vpp-mcp/.env.prod",
        "plugins/vpp-mcp/.vpp.db",
        "plugins/vpp-mcp/secret.key",
        "benchmarks/ml/.env",
        "benchmarks/ml/bench_v2_results.json",
    ]
    for path_str in must_ignore:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", path_str],
            cwd=repo_dir,
            env=git_env,
            check=False,
        )
        assert proc.returncode == 0, f"Sensitive/artifact path MUST be gitignored: {path_str}"

    must_track = [
        "packaging/generate_cli_assets.py",
        "packaging/python_standalone.json",
        "packaging/nfpm.yaml.tmpl",
        "plugins/vpp-mcp/plugin.json",
        "plugins/vpp-mcp/mcp_config.json",
        "plugins/vpp-mcp/.mcp.json",
        "benchmarks/ml/scorecard.json",
    ]
    for path_str in must_track:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", path_str],
            cwd=repo_dir,
            env=git_env,
            check=False,
        )
        assert proc.returncode == 1, f"Tracked packaging source MUST NOT be gitignored: {path_str}"

    dockerignore_lines = {ln.strip() for ln in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()}
    for required in ("*.gpg", "*.p12", "*.deb", "*.rpm", "*.whl", ".env*", ".lab_targets/", "FINDINGS_BOARD.md"):
        assert required in dockerignore_lines, f".dockerignore missing {required}"


def test_f10_darwin_ssv_root_symlinks_allowed_while_nested_and_linux_symlinks_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-10: macOS root SSV symlinks (/var, /tmp, /etc -> /private/*) pass strictly for root-owned Darwin targets; nested & non-Darwin symlinks fail closed."""
    import logging
    import stat

    import vulnparse_pin.io.pfhandler as pfh_mod
    import vulnparse_pin.storage.db as db_mod

    # Real sandbox mirror of /private/var/folders/{work, evil_link}
    work_dir = tmp_path / "private" / "var" / "folders" / "work"
    work_dir.mkdir(parents=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    evil_link = tmp_path / "private" / "var" / "folders" / "evil_link"
    evil_link.symlink_to(outside_dir)
    real_tmp_mirror = tmp_path / "private" / "tmp"
    real_tmp_mirror.mkdir(parents=True)

    root_lnk_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
    user_lnk_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=501)
    root_dir_st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
    user_dir_st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)

    orig_lstat = os.lstat
    orig_readlink = os.readlink
    state: dict[str, object] = {
        "var_st": root_lnk_st,
        "var_target": "private/var",
        "private_var_st": root_dir_st,
        "tmp_st": root_lnk_st,
        "tmp_target": "private/tmp",
        "private_tmp_st": root_dir_st,
    }

    def _fake_lstat(path_obj: object, *args: object, **kwargs: object) -> object:
        p_str = Path(str(path_obj)).as_posix()
        if p_str == "/var":
            return state["var_st"]
        if p_str == "/private/var":
            return state["private_var_st"]
        if p_str == "/tmp":
            return state["tmp_st"]
        if p_str == "/private/tmp":
            return state["private_tmp_st"]
        if p_str.startswith("/private/var/"):
            rel = p_str[len("/private/var/") :]
            return orig_lstat(tmp_path / "private" / "var" / rel)
        return orig_lstat(str(path_obj))

    def _fake_readlink(path_obj: object, *args: object, **kwargs: object) -> str:
        p_str = Path(str(path_obj)).as_posix()
        if p_str == "/var":
            return str(state["var_target"])
        if p_str == "/tmp":
            return str(state["tmp_target"])
        if p_str.startswith("/private/var/"):
            rel = p_str[len("/private/var/") :]
            return orig_readlink(tmp_path / "private" / "var" / rel)
        return orig_readlink(str(path_obj))

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "readlink", _fake_readlink)

    pfh = PermFileHandler(logging.getLogger("test.darwin.ssv"), root_dir=tmp_path)

    # 1. Non-Darwin (Linux) MUST NEVER allow /var or /tmp symlinks even when root-owned
    monkeypatch.setattr(pfh_mod.sys, "platform", "linux")
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    with pytest.raises(FilePathError, match="forbidden symlink"):
        pfh._inspect_raw_symlinks(Path("/var/folders/work/demo.db"), label="Demo DB", op="write", raise_on_error=True)
    with pytest.raises(ValueError, match="Refusing symlink"):
        db_mod._check_no_symlinks_or_loops(Path("/var/folders/work/demo.db"), label="Demo DB")

    # 2. Darwin: genuine root-owned /var -> private/var passes cleanly across PFH and db._check_no_symlinks_or_loops
    monkeypatch.setattr(pfh_mod.sys, "platform", "darwin")
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) == Path("/private/var")
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) == Path("/private/tmp")
    pfh._inspect_raw_symlinks(Path("/var/folders/work/demo.db"), label="Demo DB", op="write", raise_on_error=True)
    db_mod._check_no_symlinks_or_loops(Path("/var/folders/work/demo.db"), label="Demo DB")

    # 2b. Darwin allow_workspace_root canonicalizes root-owned /tmp -> /private/tmp
    orig_resolve = Path.resolve

    def _fake_resolve(self_path: Path, strict: bool = False) -> Path:
        if self_path.as_posix() == "/private/tmp":
            return real_tmp_mirror
        return orig_resolve(self_path, strict=strict)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    assert pfh.allow_workspace_root(Path("/tmp")) == real_tmp_mirror

    # 3. Nested user symlink INSIDE /var/folders/evil_link MUST STILL fail closed on Darwin
    with pytest.raises(FilePathError, match="forbidden symlink"):
        pfh._inspect_raw_symlinks(
            Path("/var/folders/evil_link/demo.db"), label="Demo DB", op="write", raise_on_error=True
        )
    with pytest.raises(ValueError, match="Refusing symlink"):
        db_mod._check_no_symlinks_or_loops(Path("/var/folders/evil_link/demo.db"), label="Demo DB")

    # 4. Depth-2 /var/tmp, non-root symlink uid, hijacked target, symlinked /private/var, or non-root /private/var ALL fail closed
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var/tmp"), root_lnk_st) is None
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), user_lnk_st) is None

    state["var_st"] = user_lnk_st
    with pytest.raises(FilePathError, match="forbidden symlink"):
        pfh._inspect_raw_symlinks(Path("/var/folders/work/demo.db"), label="Demo DB", op="write", raise_on_error=True)
    state["var_st"] = root_lnk_st

    state["var_target"] = "/Users/attacker/var"
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    with pytest.raises(ValueError, match="Refusing symlink"):
        db_mod._check_no_symlinks_or_loops(Path("/var/folders/work/demo.db"), label="Demo DB")
    state["var_target"] = "private/var"

    state["private_var_st"] = root_lnk_st
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    state["private_var_st"] = user_dir_st
    assert pfh_mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
