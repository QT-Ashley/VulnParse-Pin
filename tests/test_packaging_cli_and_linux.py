# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar tests for v2.1.0 CLI asset generation and Linux .deb/.rpm packaging."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile

import pytest
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "packaging") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "packaging"))

import build_linux_pkg
import generate_cli_assets

_YAML = YAML(typ="safe", pure=True)
_SHA256_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")

ALL_13_SUBCOMMANDS = (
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
)


def _make_tar_gz(archive_path: Path, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(archive_path, mode="w:gz") as tf:
        for info, data in entries:
            if data is not None:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                tf.addfile(info)
    return archive_path


def _create_synthetic_venv(
    venv_dir: Path,
    packages: dict[str, str],
) -> Path:
    site_packages = venv_dir / "lib" / "python3.12" / "site-packages"
    site_packages.mkdir(parents=True, exist_ok=True)
    for dist_dir_name, metadata_text in packages.items():
        dist_info = site_packages / f"{dist_dir_name}.dist-info"
        dist_info.mkdir(parents=True, exist_ok=True)
        (dist_info / "METADATA").write_text(metadata_text, encoding="utf-8")
    return venv_dir


def _run_bash_completion(
    script_path: Path,
    comp_words: list[str],
    comp_cword: int,
) -> list[str]:
    words_bash = " ".join("'" + w.replace("'", r"'\''") + "'" for w in comp_words)
    bash_cmd = (
        f"source '{str(script_path)}'\n"
        f"COMP_WORDS=({words_bash})\n"
        f"COMP_CWORD={comp_cword}\n"
        "_vpp_completions\n"
        'printf "%s\\n" "${COMPREPLY[@]}"\n'
    )
    proc = subprocess.run(
        ["bash", "-c", bash_cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Bash completion execution failed:\nSTDERR:\n{proc.stderr}"
    return [line for line in proc.stdout.splitlines() if line]


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics
# ---------------------------------------------------------------------------


class TestErgonomics:
    def test_generate_cli_assets_outputs_all_5_files_and_complete_surface(self, tmp_path: Path) -> None:
        written = generate_cli_assets.generate_cli_assets(tmp_path, version="2.1.0")
        expected_names = {"vpp.1", "vulnparse-pin.1", "vpp.bash", "_vpp", "vpp.fish"}
        assert set(written.keys()) == expected_names
        for path in written.values():
            assert path.is_file() and path.stat().st_size > 0

        man_text = written["vpp.1"].read_text(encoding="utf-8")
        assert '.TH VPP 1 ' in man_text
        for section in (
            ".SH NAME",
            ".SH SYNOPSIS",
            ".SH DESCRIPTION",
            ".SH SUBCOMMANDS",
            ".SH EXIT CODES",
            ".SH ENVIRONMENT",
            ".SH EXAMPLES",
            ".SH SEE ALSO",
        ):
            assert section in man_text, f"Missing man page section {section}"

        for subcmd in ALL_13_SUBCOMMANDS:
            assert f".SS {subcmd}" in man_text, f"Missing subcommand .SS {subcmd} in vpp.1"

        # Nested sub-subcommands covered in man page
        for token in ("compile", "audit", "bootstrap", "status", "eval", "calibrate", "train", "sync"):
            assert token in man_text, f"Missing nested action {token!r} in vpp.1"

        # Octal defaults must appear (0o600 / 0o700), never decimal 384 / 448
        assert "0o600" in man_text
        assert "0o700" in man_text
        assert "(default: 384)" not in man_text
        assert "(default: 448)" not in man_text
        assert "100%%" not in man_text

        # Exit codes 0, 1, 2 documented (C-Drift-2: RunManifest integrity verification failure is exit 1, not 2)
        assert "\\fB0\\fR" in man_text
        assert "\\fB1\\fR" in man_text
        assert "\\fB2\\fR" in man_text
        exit_codes_section = man_text.split(".SH EXIT CODES", 1)[1].split(".SH ENVIRONMENT", 1)[0]
        exit1_block = exit_codes_section.split("\\fB1\\fR", 1)[1].split("\\fB2\\fR", 1)[0]
        exit2_block = exit_codes_section.split("\\fB2\\fR", 1)[1]
        assert "RunManifest integrity verification failure" in exit1_block
        assert "RunManifest integrity" not in exit2_block

        # Exact roff alias page
        assert written["vulnparse-pin.1"].read_text(encoding="utf-8") == ".so man1/vpp.1\n"

        # Bash completion syntax check and dual registration
        bash_text = written["vpp.bash"].read_text(encoding="utf-8")
        assert "complete -F _vpp_completions vpp vulnparse-pin" in bash_text
        proc_bash = subprocess.run(
            ["bash", "-n", str(written["vpp.bash"])],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_bash.returncode == 0, f"bash -n failed:\n{proc_bash.stderr}"

        # Zsh completion header & dual progs
        zsh_text = written["_vpp"].read_text(encoding="utf-8")
        assert zsh_text.startswith("#compdef vpp vulnparse-pin\n")
        for subcmd in ALL_13_SUBCOMMANDS:
            assert f"'{subcmd}:" in zsh_text

        # Fish completion covers both vpp and vulnparse-pin, uses -o for multi-char single-dash flags
        fish_text = written["vpp.fish"].read_text(encoding="utf-8")
        assert "complete -c vpp " in fish_text
        assert "complete -c vulnparse-pin " in fish_text
        assert "-o 'Lf'" in fish_text
        assert "-s 'Lf'" not in fish_text
        for subcmd in ALL_13_SUBCOMMANDS:
            assert f"-a '{subcmd}'" in fish_text

    def test_man_page_renders_with_zero_groff_warnings(self, tmp_path: Path) -> None:
        groff_bin = shutil.which("groff")
        assert groff_bin is not None, "groff expected in test environment"
        written = generate_cli_assets.generate_cli_assets(tmp_path, version="2.1.0")
        proc = subprocess.run(
            [groff_bin, "-man", "-Tutf8", "-ww", str(written["vpp.1"])],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"groff failed:\n{proc.stderr}"
        assert proc.stderr.strip() == "", f"groff emitted warnings:\n{proc.stderr}"
        plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
        assert "VPP(1)" in plain
        assert "0o600" in plain
        assert "0o700" in plain

    def test_posix_wrapper_mode_and_sh_syntax(self, tmp_path: Path) -> None:
        wrapper = build_linux_pkg.write_posix_wrapper(tmp_path / "vpp")
        mode = stat.S_IMODE(wrapper.stat().st_mode)
        assert mode == 0o755
        content = wrapper.read_text(encoding="utf-8")
        assert content.startswith("#!/bin/sh\n")
        assert 'exec /opt/vulnparse-pin/venv/bin/python3 -I -m vulnparse_pin.main "$@"' in content
        proc = subprocess.run(["sh", "-n", str(wrapper)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"sh -n failed on POSIX wrapper:\n{proc.stderr}"


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ---------------------------------------------------------------------------


class TestOperationalEdgeCases:
    def test_cli_assets_and_gzip_are_byte_deterministic(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1764547200")
        dir_a = tmp_path / "run_a"
        dir_b = tmp_path / "run_b"
        out_a = generate_cli_assets.generate_cli_assets(dir_a, version="2.1.0")
        out_b = generate_cli_assets.generate_cli_assets(dir_b, version="2.1.0")
        for name in out_a:
            assert out_a[name].read_bytes() == out_b[name].read_bytes()

        man_bytes = out_a["vpp.1"].read_bytes()
        gz_a = build_linux_pkg.compress_deterministic_gzip(man_bytes)
        gz_b = build_linux_pkg.compress_deterministic_gzip(man_bytes)
        assert gz_a == gz_b
        # Verify mtime field in gzip header bytes [4:8] is zeroed
        assert gz_a[4:8] == b"\x00\x00\x00\x00"
        assert gzip.decompress(gz_a) == man_bytes

    def test_python_standalone_manifest_schema_and_pinned_digests(self) -> None:
        manifest = build_linux_pkg.load_pin_manifest()
        assert manifest["python_version"] == "3.12.16"
        assert manifest["release_tag"] == "20261201"
        assert manifest["source_repo"] == "astral-sh/python-build-standalone"

        for arch in ("amd64", "arm64"):
            py_target = manifest["targets"][arch]
            assert py_target["url"].startswith("https://github.com/astral-sh/python-build-standalone/")
            assert _SHA256_LOWER_RE.fullmatch(py_target["sha256"]), f"Invalid python {arch} sha256"
            assert py_target["filename"].endswith("-install_only_stripped.tar.gz")

            nfpm_target = manifest["nfpm"]["targets"][arch]
            assert nfpm_target["url"].startswith("https://github.com/goreleaser/nfpm/")
            assert _SHA256_LOWER_RE.fullmatch(nfpm_target["sha256"]), f"Invalid nfpm {arch} sha256"
            assert nfpm_target["filename"].endswith(".tar.gz")

        assert manifest["nfpm"]["version"] == "2.49.0"

    def test_rewrite_venv_for_prefix_rewrites_cfg_symlinks_shebangs_and_trampoline(self, tmp_path: Path) -> None:
        # Simulate python3 -m venv --copies output containing temporary staging paths (including spaces)
        stage_root = tmp_path / "stage build dir"
        opt_dir = stage_root / "opt" / "vulnparse-pin"
        py_bin = opt_dir / "python" / "bin"
        py_bin.mkdir(parents=True)
        (py_bin / "python3.12").write_bytes(b"\x7fELF-fake-python-binary")
        (py_bin / "python3").symlink_to("python3.12")

        venv_dir = opt_dir / "venv"
        venv_bin = venv_dir / "bin"
        venv_bin.mkdir(parents=True)

        (venv_dir / "pyvenv.cfg").write_text(
            f"home = {py_bin}\n"
            "include-system-site-packages = true\n"
            "version = 3.12.16\n"
            f"executable = {py_bin}/python3.12\n"
            f"base-prefix = {opt_dir}/python\n"
            f"base-exec-prefix = {opt_dir}/python\n"
            f"base-executable = {py_bin}/python3.12\n"
            f"command = {py_bin}/python3.12 -m venv --copies {venv_dir}\n",
            encoding="utf-8",
        )
        (venv_bin / "python3.12").write_bytes(b"\x7fELF-copied-python")
        (venv_bin / "python3").symlink_to(str(py_bin / "python3.12"))
        (venv_bin / "python").symlink_to("python3")

        # Standard direct shebang script
        vpp_script = venv_bin / "vpp"
        vpp_script.write_text(
            f"#!{venv_bin}/python3.12\nimport sys\nfrom vulnparse_pin.main import main\n",
            encoding="utf-8",
        )
        os.chmod(vpp_script, 0o755)

        # Pip long-path shell trampoline script
        trampoline_script = venv_bin / "vulnparse-pin"
        trampoline_script.write_text(
            "#!/bin/sh\n"
            f"'''exec' '{venv_bin}/python3.12' \"$0\" \"$@\"\n"
            "' '''\n"
            "from vulnparse_pin.main import main\n",
            encoding="utf-8",
        )
        os.chmod(trampoline_script, 0o755)

        # Activation script referencing staging venv path
        (venv_bin / "activate").write_text(
            f'VIRTUAL_ENV="{venv_dir}"\nexport VIRTUAL_ENV\n',
            encoding="utf-8",
        )

        # Unrelated ELF binary inside venv/bin must remain untouched
        native_bin = venv_bin / "native-tool"
        native_bin.write_bytes(b"\x7fELF\x00\x01\x02binary-payload")

        stats = build_linux_pkg.rewrite_venv_for_prefix(
            venv_dir,
            install_prefix="/opt/vulnparse-pin",
            staging_root=stage_root,
        )
        assert stats["symlinks_rewritten"] >= 3
        assert stats["scripts_rewritten"] >= 3

        cfg_text = (venv_dir / "pyvenv.cfg").read_text(encoding="utf-8")
        assert "home = /opt/vulnparse-pin/python/bin" in cfg_text
        assert "executable = /opt/vulnparse-pin/python/bin/python3.12" in cfg_text
        assert "base-prefix = /opt/vulnparse-pin/python" in cfg_text
        assert "base-exec-prefix = /opt/vulnparse-pin/python" in cfg_text
        assert "base-executable = /opt/vulnparse-pin/python/bin/python3.12" in cfg_text
        assert "command = /opt/vulnparse-pin/python/bin/python3.12 -m venv /opt/vulnparse-pin/venv" in cfg_text
        assert "include-system-site-packages = false" in cfg_text
        assert str(stage_root) not in cfg_text

        # Relative symlinks resolve cleanly inside both staging tree and final /opt/vulnparse-pin
        assert (venv_bin / "python3.12").is_symlink()
        assert os.readlink(venv_bin / "python3.12") == "../../python/bin/python3.12"
        assert (venv_bin / "python3").is_symlink()
        assert os.readlink(venv_bin / "python3") == "python3.12"
        assert (venv_bin / "python").is_symlink()
        assert os.readlink(venv_bin / "python") == "python3"
        assert (venv_bin / "python3").resolve() == (py_bin / "python3.12").resolve()

        # Both entry scripts rewritten cleanly with executable permissions preserved
        assert vpp_script.read_text(encoding="utf-8").startswith("#!/opt/vulnparse-pin/venv/bin/python3\n")
        assert stat.S_IMODE(vpp_script.stat().st_mode) == 0o755
        assert trampoline_script.read_text(encoding="utf-8").startswith("#!/opt/vulnparse-pin/venv/bin/python3\n")
        assert "'''exec'" not in trampoline_script.read_text(encoding="utf-8")
        assert stat.S_IMODE(trampoline_script.stat().st_mode) == 0o755

        # Activate script scrubbed and ELF untouched
        assert 'VIRTUAL_ENV="/opt/vulnparse-pin/venv"' in (venv_bin / "activate").read_text(encoding="utf-8")
        assert str(stage_root) not in (venv_bin / "activate").read_text(encoding="utf-8")
        assert native_bin.read_bytes() == b"\x7fELF\x00\x01\x02binary-payload"

    def test_render_nfpm_config_produces_valid_yaml_with_all_contents(self, tmp_path: Path) -> None:
        rendered = build_linux_pkg.render_nfpm_config(
            arch="x86_64",
            version="2.1.0",
            release="1",
            stage_opt_dir=tmp_path / "opt/vulnparse-pin",
            wrapper_vpp=tmp_path / "wrappers/vpp",
            wrapper_vulnparse_pin=tmp_path / "wrappers/vulnparse-pin",
            man_vpp_gz=tmp_path / "cli/vpp.1.gz",
            man_vulnparse_pin_gz=tmp_path / "cli/vulnparse-pin.1.gz",
            bash_completion=tmp_path / "cli/vpp.bash",
            zsh_completion=tmp_path / "cli/_vpp",
            fish_completion=tmp_path / "cli/vpp.fish",
            license_path=REPO_ROOT / "LICENSE",
            notice_path=REPO_ROOT / "NOTICE",
        )
        parsed = _YAML.load(rendered)
        assert parsed["name"] == "vulnparse-pin"
        assert parsed["arch"] == "amd64"
        assert parsed["platform"] == "linux"
        assert parsed["version"] == "2.1.0"
        assert parsed["release"] == "1"
        assert parsed["license"] == "Apache-2.0"
        assert parsed["provides"] == ["vpp"]

        by_dst = {item["dst"]: item for item in parsed["contents"]}
        assert by_dst["/opt/vulnparse-pin"]["type"] == "tree"
        assert by_dst["/usr/bin/vpp"]["file_info"]["mode"] == 0o755
        assert by_dst["/usr/bin/vulnparse-pin"]["file_info"]["mode"] == 0o755
        for dst_644 in (
            "/usr/share/man/man1/vpp.1.gz",
            "/usr/share/man/man1/vulnparse-pin.1.gz",
            "/usr/share/bash-completion/completions/vpp",
            "/usr/share/bash-completion/completions/vulnparse-pin",
            "/usr/share/zsh/vendor-completions/_vpp",
            "/usr/share/fish/vendor_completions.d/vpp.fish",
            "/usr/share/doc/vulnparse-pin/LICENSE",
            "/usr/share/doc/vulnparse-pin/NOTICE",
        ):
            assert dst_644 in by_dst, f"Missing expected nFPM destination {dst_644}"
            assert by_dst[dst_644]["file_info"]["mode"] == 0o644

        # arm64 / aarch64 alias works identically
        rendered_arm = build_linux_pkg.render_nfpm_config(
            arch="aarch64",
            version="2.1.0-rc1",
            stage_opt_dir=tmp_path / "opt/vulnparse-pin",
            wrapper_vpp=tmp_path / "w1",
            wrapper_vulnparse_pin=tmp_path / "w2",
            man_vpp_gz=tmp_path / "m1",
            man_vulnparse_pin_gz=tmp_path / "m2",
            bash_completion=tmp_path / "b",
            zsh_completion=tmp_path / "z",
            fish_completion=tmp_path / "f",
            license_path=REPO_ROOT / "LICENSE",
            notice_path=REPO_ROOT / "NOTICE",
        )
        parsed_arm = _YAML.load(rendered_arm)
        assert parsed_arm["arch"] == "arm64"
        assert parsed_arm["version"] == "2.1.0-rc1"


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries
# ---------------------------------------------------------------------------


class TestCrossComponentBoundaries:
    def test_packaging_modules_run_in_isolated_stdlib_only_python(self, tmp_path: Path) -> None:
        """Both generate_cli_assets.py and build_linux_pkg.py must run under python3 -I with 3rd-party blocked."""
        out_dir = tmp_path / "isolated_assets"
        probe = r"""
import sys
from pathlib import Path

BLOCKED = ("jsonschema", "ruamel", "duckdb", "lxml", "textual", "mcp", "requests", "jinja2", "colorama", "platformdirs")

class _BlockThirdParty:
    def find_spec(self, fullname, path, target=None):
        root = fullname.split(".", 1)[0]
        if root in BLOCKED:
            raise ModuleNotFoundError(f"Blocked third-party import: {fullname}")
        return None

sys.meta_path.insert(0, _BlockThirdParty())
repo_root = Path(sys.argv[1])
out_dir = Path(sys.argv[2])
sys.path.insert(0, str(repo_root / "packaging"))
sys.path.insert(0, str(repo_root / "src"))

import build_linux_pkg
import generate_cli_assets

written = generate_cli_assets.generate_cli_assets(out_dir, version="2.1.0")
assert len(written) == 5
manifest = build_linux_pkg.load_pin_manifest()
assert manifest["python_version"] == "3.12.16"
assert build_linux_pkg.normalize_arch("x86_64") == "amd64"
print("ISOLATED_STDLIB_PACKAGING_OK")
"""
        proc = subprocess.run(
            [sys.executable, "-I", "-c", probe, str(REPO_ROOT), str(out_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Isolated stdlib check failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        assert "ISOLATED_STDLIB_PACKAGING_OK" in proc.stdout
        assert (out_dir / "vpp.1").is_file()
        assert (out_dir / "vpp.bash").is_file()

        # Also test direct CLI invocation of packaging/generate_cli_assets.py under /usr/bin/python3 -I
        cli_out = tmp_path / "isolated_cli"
        cli_proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(REPO_ROOT / "packaging" / "generate_cli_assets.py"),
                "--out-dir",
                str(cli_out),
                "--version",
                "2.1.0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_proc.returncode == 0, f"Direct python3 -I CLI failed:\n{cli_proc.stderr}"
        assert (cli_out / "vulnparse-pin.1").read_text(encoding="utf-8") == ".so man1/vpp.1\n"

    def test_bash_completion_runtime_behavior_for_subcommands_nested_and_choices(self, tmp_path: Path) -> None:
        written = generate_cli_assets.generate_cli_assets(tmp_path, version="2.1.0")
        bash_script = written["vpp.bash"]

        # Top-level completion for both vpp and vulnparse-pin
        top_replies = _run_bash_completion(bash_script, ["vpp", ""], 1)
        assert set(ALL_13_SUBCOMMANDS).issubset(set(top_replies))
        alias_replies = _run_bash_completion(bash_script, ["vulnparse-pin", "s"], 1)
        assert {"scan", "simulate"}.issubset(set(alias_replies))

        # Nested sub-subcommands
        assets_replies = _run_bash_completion(bash_script, ["vpp", "assets", ""], 2)
        assert set(assets_replies) == {"compile", "audit", "bootstrap"}

        ml_replies = _run_bash_completion(bash_script, ["vpp", "ml", ""], 2)
        assert set(ml_replies) == {"status", "eval", "calibrate", "train"}

        intel_replies = _run_bash_completion(bash_script, ["vpp", "intel", ""], 2)
        assert set(intel_replies) == {"status", "sync"}

        # Enum flag choices (space-separated and --opt=val forms)
        export_fmt = _run_bash_completion(bash_script, ["vpp", "export", "--format", "dossier-"], 3)
        assert set(export_fmt) == {"dossier-md", "dossier-html"}

        profile_eq = _run_bash_completion(bash_script, ["vpp", "scan", "--profile=bod"], 2)
        assert profile_eq == ["--profile=bod-26-04"]

        # Flag completion after nested subcommand
        assets_flags = _run_bash_completion(bash_script, ["vpp", "assets", "compile", "--sou"], 3)
        assert "--source" in assets_flags

        # Post-'--' tokens must NEVER suggest subcommand options
        post_sep = _run_bash_completion(bash_script, ["vpp", "scan", "--", "--pro"], 3)
        assert "--profile" not in post_sep

    def test_audit_venv_zero_copyleft_passes_and_ignores_gpl_in_body_prose(self, tmp_path: Path) -> None:
        venv = _create_synthetic_venv(
            tmp_path / "clean_venv",
            {
                "vulnparse_pin-2.1.0": (
                    "Metadata-Version: 2.4\n"
                    "Name: VulnParse-Pin\n"
                    "Version: 2.1.0\n"
                    "License-Expression: Apache-2.0\n"
                    "\n"
                    "Long description note: Unlike GPL or AGPL tools, VulnParse-Pin is Apache-2.0 licensed.\n"
                ),
                "textual-2.1.0": (
                    "Metadata-Version: 2.3\n"
                    "Name: textual\n"
                    "Version: 2.1.0\n"
                    "License: MIT\n"
                    "\n"
                    "Body text discussing LGPL/GPL compatibility does not trigger header-only audit.\n"
                ),
                "duckdb-1.2.0": (
                    "Metadata-Version: 2.1\n"
                    "Name: duckdb\n"
                    "Version: 1.2.0\n"
                    "License: MIT\n"
                ),
                "jsonschema-4.26.0": (
                    "Metadata-Version: 2.4\n"
                    "Name: jsonschema\n"
                    "Version: 4.26.0\n"
                    "License-Expression: MIT\n"
                    "Provides-Extra: format-nongpl\n"
                    'Requires-Dist: isoduration; extra == "format-nongpl"\n'
                ),
            },
        )
        report = build_linux_pkg.audit_venv_zero_copyleft(venv)
        assert report["packages_audited"] == 4
        assert report["vulnparse_pin_license"] == "Apache-2.0"
        assert report["textual_present"] is True
        assert "vulnparse-pin" in report["packages"]
        assert "textual" in report["packages"]
        assert "jsonschema" in report["packages"]

    def test_repo_root_does_not_shadow_pypa_packaging(self) -> None:
        """Top-level packaging/ must never contain __init__.py or shadow PyPA packaging in CWD."""
        assert not (REPO_ROOT / "packaging" / "__init__.py").exists()
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import packaging.requirements, packaging.version; print(packaging.requirements.__file__)",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"PyPA packaging shadowed from REPO_ROOT:\nSTDERR:\n{proc.stderr}"
        resolved_path = Path(proc.stdout.strip()).resolve()
        assert resolved_path.is_file()
        assert REPO_ROOT.resolve() not in resolved_path.parents


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests
# ---------------------------------------------------------------------------


class TestAdversarialGates:
    def test_cli_asset_generators_neutralize_hostile_roff_and_shell_payloads(self, tmp_path: Path) -> None:
        pwn_marker = tmp_path / "pwned_marker"
        hostile_parser = argparse.ArgumentParser(
            prog="vpp",
            description="Desc with \\backslash, -hyphen, 'quote', and \n.sy touch " + str(pwn_marker),
        )
        subs = hostile_parser.add_subparsers(dest="command", required=True)
        evil_sub = subs.add_parser("audit", help=".sy id\n'macro\x00\x1b[31m $(touch " + str(pwn_marker) + ")")
        evil_sub.add_argument(
            "--mode",
            choices=[
                "safe",
                f"$(touch {pwn_marker})",
                f"`touch {pwn_marker}`",
                "o'hare\\slash",
            ],
            help=".so /etc/passwd\n'quoted\n[bracket:colon] \\raw-text",
        )
        evil_sub.add_argument(
            "--file-mode",
            default=0o600,
            help="File permissions",
        )

        # 1. Man page: zero raw .sy/.so macro injections, zero control chars, proper escaping, zero groff warnings
        man_text = generate_cli_assets.render_man_page(hostile_parser, version="2.1.0")
        assert "\x00" not in man_text
        assert "\x1b" not in man_text
        for line in man_text.splitlines():
            assert not line.startswith(".sy"), f"Roff macro injection leaked: {line!r}"
            assert not line.startswith(".so /etc/passwd"), f"Roff .so injection leaked: {line!r}"
            assert not line.startswith("'"), f"Unescaped leading apostrophe line: {line!r}"
        assert r"\e" in man_text
        assert r"\-" in man_text
        assert "0o600" in man_text
        assert "(default: 384)" not in man_text

        man_file = tmp_path / "hostile.1"
        man_file.write_text(man_text, encoding="utf-8")
        groff_bin = shutil.which("groff")
        assert groff_bin is not None
        groff_proc = subprocess.run(
            [groff_bin, "-man", "-Tutf8", "-ww", str(man_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert groff_proc.returncode == 0
        assert groff_proc.stderr.strip() == ""

        # 2. Bash completion: passes bash -n AND executing completion NEVER runs $(touch ...) or `touch ...`
        bash_text = generate_cli_assets.render_bash_completion(hostile_parser)
        assert "\x00" not in bash_text
        assert "\x1b" not in bash_text
        bash_file = tmp_path / "hostile.bash"
        bash_file.write_text(bash_text, encoding="utf-8")
        assert subprocess.run(["bash", "-n", str(bash_file)], check=False).returncode == 0
        replies = _run_bash_completion(bash_file, ["vpp", "audit", "--mode", ""], 3)
        assert not pwn_marker.exists(), "CRITICAL: Command substitution executed during bash completion!"
        assert "safe" in replies
        assert f"$(touch {pwn_marker})" in replies

        # 3. Zsh completion: neutralizes hostile choices via single-quoted compadd, escapes [:]\ and '
        zsh_text = generate_cli_assets.render_zsh_completion(hostile_parser)
        assert "\x00" not in zsh_text
        assert "\x1b" not in zsh_text
        assert "compadd --" in zsh_text
        assert r"\[bracket\:colon\]" in zsh_text
        assert r"'\''" in zsh_text

        # 4. Fish completion: escapes backslashes, single quotes, and subshell parens in -a
        fish_text = generate_cli_assets.render_fish_completion(hostile_parser)
        assert "\x00" not in fish_text
        assert "\x1b" not in fish_text
        # Inspect every -a '...' argument list to guarantee zero unescaped $(...) or `...` substitutions
        fish_arg_clauses = re.findall(r"-a '((?:\\.|[^'\\])*)'", fish_text)
        assert fish_arg_clauses
        for clause in fish_arg_clauses:
            assert f"$(touch {pwn_marker})" not in clause
            assert f"`touch {pwn_marker}`" not in clause
        assert r"\\$\\(touch" in fish_text
        assert r"\\`touch" in fish_text

    def test_safe_extract_tar_gz_rejects_traversal_escaping_links_and_special_nodes(self, tmp_path: Path) -> None:
        # 1. Parent traversal ../escape
        t_trav = tmp_path / "trav.tar.gz"
        info = tarfile.TarInfo("../escape.txt")
        _make_tar_gz(t_trav, [(info, b"evil")])
        dest1 = tmp_path / "dest1"
        with pytest.raises(ValueError, match="traversal"):
            build_linux_pkg.safe_extract_tar_gz(t_trav, dest1)
        assert not (tmp_path / "escape.txt").exists()

        # 2. Absolute path /etc/passwd
        t_abs = tmp_path / "abs.tar.gz"
        info_abs = tarfile.TarInfo("/etc/passwd")
        _make_tar_gz(t_abs, [(info_abs, b"root:x:0:0")])
        with pytest.raises(ValueError, match="absolute"):
            build_linux_pkg.safe_extract_tar_gz(t_abs, tmp_path / "dest2")

        # 3. Relative escaping symlink
        t_sym = tmp_path / "sym.tar.gz"
        info_sym = tarfile.TarInfo("sub/escape_link")
        info_sym.type = tarfile.SYMTYPE
        info_sym.linkname = "../../../etc/passwd"
        _make_tar_gz(t_sym, [(info_sym, None)])
        with pytest.raises(ValueError, match="symlink escaping"):
            build_linux_pkg.safe_extract_tar_gz(t_sym, tmp_path / "dest3")

        # 4. Absolute symlink target
        t_abs_sym = tmp_path / "abs_sym.tar.gz"
        info_asym = tarfile.TarInfo("abs_link")
        info_asym.type = tarfile.SYMTYPE
        info_asym.linkname = "/etc/shadow"
        _make_tar_gz(t_abs_sym, [(info_asym, None)])
        with pytest.raises(ValueError, match="absolute"):
            build_linux_pkg.safe_extract_tar_gz(t_abs_sym, tmp_path / "dest4")

        # 5. Escaping hardlink
        t_hl = tmp_path / "hl.tar.gz"
        info_hl = tarfile.TarInfo("inner.txt")
        info_hl.type = tarfile.LNKTYPE
        info_hl.linkname = "../outside.txt"
        _make_tar_gz(t_hl, [(info_hl, None)])
        with pytest.raises(ValueError, match="traversal"):
            build_linux_pkg.safe_extract_tar_gz(t_hl, tmp_path / "dest5")

        # 6. Symlink directory pivot (member extracted through earlier archive symlink)
        t_pivot = tmp_path / "pivot.tar.gz"
        d_real = tarfile.TarInfo("real_dir")
        d_real.type = tarfile.DIRTYPE
        s_dir = tarfile.TarInfo("dir_link")
        s_dir.type = tarfile.SYMTYPE
        s_dir.linkname = "real_dir"
        f_through = tarfile.TarInfo("dir_link/payload.txt")
        _make_tar_gz(t_pivot, [(d_real, None), (s_dir, None), (f_through, b"pivot")])
        with pytest.raises(ValueError, match="symlink ancestor"):
            build_linux_pkg.safe_extract_tar_gz(t_pivot, tmp_path / "dest6")

        # 7. FIFO special device
        t_fifo = tmp_path / "fifo.tar.gz"
        info_fifo = tarfile.TarInfo("evil_fifo")
        info_fifo.type = tarfile.FIFOTYPE
        _make_tar_gz(t_fifo, [(info_fifo, None)])
        with pytest.raises(ValueError, match="special device/FIFO"):
            build_linux_pkg.safe_extract_tar_gz(t_fifo, tmp_path / "dest7")

        # 8. Character / block device
        t_chr = tmp_path / "chr.tar.gz"
        info_chr = tarfile.TarInfo("evil_chr")
        info_chr.type = tarfile.CHRTYPE
        _make_tar_gz(t_chr, [(info_chr, None)])
        with pytest.raises(ValueError, match="special device/FIFO"):
            build_linux_pkg.safe_extract_tar_gz(t_chr, tmp_path / "dest8")

        # 9. Setuid bit rejected fail-closed
        t_suid = tmp_path / "suid.tar.gz"
        info_suid = tarfile.TarInfo("bin/suid_tool")
        info_suid.mode = 0o4755
        _make_tar_gz(t_suid, [(info_suid, b"suid")])
        with pytest.raises(ValueError, match="setuid/setgid"):
            build_linux_pkg.safe_extract_tar_gz(t_suid, tmp_path / "dest9")

        # 10. Two-hop symlink escape (sub/up -> .., then sub/esc -> up/../outside.txt)
        t_twohop = tmp_path / "twohop.tar.gz"
        s_up = tarfile.TarInfo("sub/up")
        s_up.type = tarfile.SYMTYPE
        s_up.linkname = ".."
        s_esc = tarfile.TarInfo("sub/esc")
        s_esc.type = tarfile.SYMTYPE
        s_esc.linkname = "up/../outside.txt"
        _make_tar_gz(t_twohop, [(s_up, None), (s_esc, None)])
        with pytest.raises(ValueError, match="symlink chain escaping"):
            build_linux_pkg.safe_extract_tar_gz(t_twohop, tmp_path / "dest10")

        # 11. Cyclic symlink chain (a -> b, b -> a) rejected fail-closed
        t_cyc = tmp_path / "cyc.tar.gz"
        s_a = tarfile.TarInfo("a")
        s_a.type = tarfile.SYMTYPE
        s_a.linkname = "b"
        s_b = tarfile.TarInfo("b")
        s_b.type = tarfile.SYMTYPE
        s_b.linkname = "a"
        _make_tar_gz(t_cyc, [(s_a, None), (s_b, None)])
        with pytest.raises(ValueError, match="cyclic"):
            build_linux_pkg.safe_extract_tar_gz(t_cyc, tmp_path / "dest11")

        # 12. Valid archive with internal relative symlink succeeds cleanly
        t_ok = tmp_path / "ok.tar.gz"
        f_bin = tarfile.TarInfo("python/bin/python3.12")
        f_bin.mode = 0o755
        s_bin = tarfile.TarInfo("python/bin/python3")
        s_bin.type = tarfile.SYMTYPE
        s_bin.linkname = "python3.12"
        _make_tar_gz(t_ok, [(f_bin, b"#!/bin/sh\n"), (s_bin, None)])
        dest_ok = tmp_path / "dest_ok"
        extracted = build_linux_pkg.safe_extract_tar_gz(t_ok, dest_ok)
        assert (dest_ok / "python/bin/python3.12").is_file()
        assert (dest_ok / "python/bin/python3").is_symlink()
        assert len(extracted) == 2

    def test_verify_sha256_fails_closed_on_1bit_mismatch(self, tmp_path: Path) -> None:
        payload = b"deterministic-vulnparse-pin-artifact-bytes"
        artifact = tmp_path / "artifact.tar.gz"
        artifact.write_bytes(payload)
        good_hex = hashlib.sha256(payload).hexdigest()

        assert build_linux_pkg.verify_sha256(artifact, good_hex) == good_hex

        # 1-bit flip in expected hex digest
        flipped_nibble = f"{(int(good_hex[-1], 16) ^ 1):x}"
        bad_hex = good_hex[:-1] + flipped_nibble
        with pytest.raises(ValueError, match="SHA-256 verification failed"):
            build_linux_pkg.verify_sha256(artifact, bad_hex)

        # 1-bit flip in file bytes
        tampered = bytearray(payload)
        tampered[0] ^= 0x01
        artifact.write_bytes(bytes(tampered))
        with pytest.raises(ValueError, match="SHA-256 verification failed"):
            build_linux_pkg.verify_sha256(artifact, good_hex)

        # Non-64-hex digest rejected
        with pytest.raises(ValueError, match="64 hex"):
            build_linux_pkg.verify_sha256(artifact, good_hex[:-1])

    @pytest.mark.parametrize(
        "bad_header",
        [
            "License: GPL-3.0-only",
            "License-Expression: LGPL-2.1-or-later",
            "License-Expression: AGPL-3.0-only",
            "Classifier: License :: OSI Approved :: GNU Affero General Public License v3",
            "License: GNU General Public License v3",
            "License:\n   GNU General Public License v3",
            "Classifier: License :: OSI Approved :: GNU Lesser General Public License v3",
        ],
    )
    def test_audit_venv_zero_copyleft_fails_closed_on_copyleft_headers(
        self,
        tmp_path: Path,
        bad_header: str,
    ) -> None:
        venv = _create_synthetic_venv(
            tmp_path / "bad_venv",
            {
                "vulnparse_pin-2.1.0": (
                    "Metadata-Version: 2.4\n"
                    "Name: VulnParse-Pin\n"
                    "Version: 2.1.0\n"
                    "License-Expression: Apache-2.0\n"
                ),
                "textual-2.1.0": (
                    "Metadata-Version: 2.3\n"
                    "Name: textual\n"
                    "Version: 2.1.0\n"
                    "License: MIT\n"
                ),
                "tainted_dep-1.0.0": (
                    "Metadata-Version: 2.3\n"
                    "Name: tainted-dep\n"
                    "Version: 1.0.0\n"
                    f"{bad_header}\n"
                ),
            },
        )
        with pytest.raises(ValueError, match="Forbidden copyleft"):
            build_linux_pkg.audit_venv_zero_copyleft(venv)

    def test_audit_venv_fails_closed_when_missing_textual_or_apache2_or_symlink(self, tmp_path: Path) -> None:
        # Missing textual
        no_textual = _create_synthetic_venv(
            tmp_path / "no_textual",
            {
                "vulnparse_pin-2.1.0": (
                    "Metadata-Version: 2.4\n"
                    "Name: VulnParse-Pin\n"
                    "License-Expression: Apache-2.0\n"
                ),
            },
        )
        with pytest.raises(ValueError, match="textual"):
            build_linux_pkg.audit_venv_zero_copyleft(no_textual)

        # Wrong vpp license
        wrong_lic = _create_synthetic_venv(
            tmp_path / "wrong_lic",
            {
                "vulnparse_pin-2.1.0": (
                    "Metadata-Version: 2.4\n"
                    "Name: VulnParse-Pin\n"
                    "License-Expression: MIT\n"
                ),
                "textual-2.1.0": (
                    "Metadata-Version: 2.3\n"
                    "Name: textual\n"
                    "License: MIT\n"
                ),
            },
        )
        with pytest.raises(ValueError, match="Apache-2.0"):
            build_linux_pkg.audit_venv_zero_copyleft(wrong_lic)

        # Empty venv
        empty_venv = tmp_path / "empty_venv"
        empty_venv.mkdir()
        with pytest.raises(ValueError, match="No .dist-info/METADATA"):
            build_linux_pkg.audit_venv_zero_copyleft(empty_venv)

        # Symlinked .dist-info directory fails closed
        sym_venv = _create_synthetic_venv(
            tmp_path / "sym_venv",
            {
                "vulnparse_pin-2.1.0": (
                    "Metadata-Version: 2.4\nName: VulnParse-Pin\nLicense-Expression: Apache-2.0\n"
                ),
                "textual-2.1.0": (
                    "Metadata-Version: 2.3\nName: textual\nLicense: MIT\n"
                ),
            },
        )
        outside_dist = tmp_path / "outside.dist-info"
        outside_dist.mkdir()
        (outside_dist / "METADATA").write_text("Name: spoof\nLicense: MIT\n", encoding="utf-8")
        (sym_venv / "lib" / "python3.12" / "site-packages" / "spoof-1.0.dist-info").symlink_to(
            outside_dist,
            target_is_directory=True,
        )
        with pytest.raises(ValueError, match="symlinked METADATA"):
            build_linux_pkg.audit_venv_zero_copyleft(sym_venv)

        # Duplicate vulnparse-pin dist-info fails closed
        dup_venv = _create_synthetic_venv(
            tmp_path / "dup_venv",
            {
                "vulnparse_pin-2.1.0": (
                    "Metadata-Version: 2.4\nName: VulnParse-Pin\nLicense-Expression: Apache-2.0\n"
                ),
                "vulnparse_pin-2.0.0": (
                    "Metadata-Version: 2.4\nName: VulnParse-Pin\nLicense-Expression: Apache-2.0\n"
                ),
                "textual-2.1.0": (
                    "Metadata-Version: 2.3\nName: textual\nLicense: MIT\n"
                ),
            },
        )
        with pytest.raises(ValueError, match="expected exactly 1 'vulnparse-pin'"):
            build_linux_pkg.audit_venv_zero_copyleft(dup_venv)

    def test_nfpm_input_validators_reject_injection_and_invalid_values(self, tmp_path: Path) -> None:
        for bad_arch in ("mips64", "x86", "i386", "", "amd64\nname: evil", "arm64; id"):
            with pytest.raises(ValueError):
                build_linux_pkg.normalize_arch(bad_arch)

        for bad_ver in ("../2.1.0", "2.1.0\nname: evil", "v2.1.0", "2.1", "2.1.0;id", "2.1.0 "):
            with pytest.raises(ValueError):
                build_linux_pkg.validate_version(bad_ver)

        # YAML newline injection in path argument fails closed
        with pytest.raises(ValueError, match="control characters"):
            build_linux_pkg.render_nfpm_config(
                arch="amd64",
                version="2.1.0",
                stage_opt_dir="/tmp/stage\nlicense: GPL-3.0",
                wrapper_vpp=tmp_path / "vpp",
                wrapper_vulnparse_pin=tmp_path / "vulnparse-pin",
                man_vpp_gz=tmp_path / "vpp.1.gz",
                man_vulnparse_pin_gz=tmp_path / "vulnparse-pin.1.gz",
                bash_completion=tmp_path / "vpp.bash",
                zsh_completion=tmp_path / "_vpp",
                fish_completion=tmp_path / "vpp.fish",
                license_path=REPO_ROOT / "LICENSE",
                notice_path=REPO_ROOT / "NOTICE",
            )

        # Non-HTTPS artifact download fails closed
        with pytest.raises(ValueError, match="https://"):
            build_linux_pkg.download_verified_artifact(
                "http://example.com/python.tar.gz",
                tmp_path / "python.tar.gz",
                "0" * 64,
            )

        # HTTP downgrade redirect fails closed inside _HttpsOnlyRedirectHandler
        handler = build_linux_pkg._HttpsOnlyRedirectHandler()
        with pytest.raises(ValueError, match="https://"):
            handler.redirect_request(None, None, 302, "Found", {}, "http://downgrade.example/file.tar.gz")

    def test_download_verified_artifact_cleans_temp_on_mismatch_and_rechecks_cache(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        good_bytes = b"verified-upstream-tarball-payload"
        good_sha = hashlib.sha256(good_bytes).hexdigest()

        class _FakeResp:
            def __init__(self, payload: bytes, url: str) -> None:
                self._buf = io.BytesIO(payload)
                self._url = url

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeOpener:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def open(self, req, timeout: int = 120):
                return _FakeResp(self._payload, req.full_url)

        dest = tmp_path / "cache" / "python.tar.gz"
        # Mismatch must fail closed, leave no destination file, and remove temp download files
        monkeypatch.setattr(
            build_linux_pkg.urllib.request,
            "build_opener",
            lambda *a, **k: _FakeOpener(b"tampered-bytes"),
        )
        with pytest.raises(ValueError, match="SHA-256 verification failed"):
            build_linux_pkg.download_verified_artifact("https://github.com/example/py.tar.gz", dest, good_sha)
        assert not dest.exists()
        assert list(dest.parent.glob(".download-*.tmp")) == []

        # Matching bytes succeed atomically
        monkeypatch.setattr(
            build_linux_pkg.urllib.request,
            "build_opener",
            lambda *a, **k: _FakeOpener(good_bytes),
        )
        out = build_linux_pkg.download_verified_artifact("https://github.com/example/py.tar.gz", dest, good_sha)
        assert out == dest and dest.read_bytes() == good_bytes

        # Poisoning the cached file fails closed on subsequent lookup
        dest.write_bytes(b"poisoned-cache-bytes")
        with pytest.raises(ValueError, match="SHA-256 verification failed"):
            build_linux_pkg.download_verified_artifact("https://github.com/example/py.tar.gz", dest, good_sha)

    def test_build_stage_root_and_package_with_nfpm_end_to_end(self, tmp_path: Path) -> None:
        """Full local E2E test of staging root assembly, SHA-256 check, audit, rewrite, and nFPM invocation."""
        # Build a synthetic python-build-standalone archive containing a mock python3.12 driver script
        fake_py_script = (
            f"#!{sys.executable}\n"
            "import os, stat, sys\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "if len(args) >= 4 and args[0] == '-m' and args[1] == 'venv':\n"
            "    venv_dir = Path(args[-1])\n"
            "    bin_dir = venv_dir / 'bin'\n"
            "    sp = venv_dir / 'lib' / 'python3.12' / 'site-packages'\n"
            "    bin_dir.mkdir(parents=True, exist_ok=True)\n"
            "    sp.mkdir(parents=True, exist_ok=True)\n"
            "    py_bin = Path(sys.argv[0]).resolve().parent\n"
            "    (venv_dir / 'pyvenv.cfg').write_text(\n"
            "        f'home = {py_bin}\\ninclude-system-site-packages = false\\n'\n"
            "        f'executable = {py_bin}/python3.12\\n'\n"
            "        f'command = {py_bin}/python3.12 -m venv --copies {venv_dir}\\n',\n"
            "        encoding='utf-8',\n"
            "    )\n"
            "    src_self = Path(sys.argv[0]).read_bytes()\n"
            "    for nm in ('python3.12', 'python3', 'python'):\n"
            "        p = bin_dir / nm\n"
            "        p.write_bytes(src_self)\n"
            "        os.chmod(p, 0o755)\n"
            "    sys.exit(0)\n"
            "if len(args) >= 3 and args[0] == '-m' and args[1] == 'pip' and args[2] == 'install':\n"
            "    venv_dir = Path(sys.argv[0]).parent.parent\n"
            "    sp = venv_dir / 'lib' / 'python3.12' / 'site-packages'\n"
            "    vpp_di = sp / 'vulnparse_pin-2.1.0.dist-info'\n"
            "    txt_di = sp / 'textual-2.1.0.dist-info'\n"
            "    vpp_di.mkdir(parents=True, exist_ok=True)\n"
            "    txt_di.mkdir(parents=True, exist_ok=True)\n"
            "    (vpp_di / 'METADATA').write_text(\n"
            "        'Metadata-Version: 2.4\\nName: VulnParse-Pin\\nVersion: 2.1.0\\nLicense-Expression: Apache-2.0\\n',\n"
            "        encoding='utf-8',\n"
            "    )\n"
            "    (txt_di / 'METADATA').write_text(\n"
            "        'Metadata-Version: 2.3\\nName: textual\\nVersion: 2.1.0\\nLicense: MIT\\n',\n"
            "        encoding='utf-8',\n"
            "    )\n"
            "    pycache = sp / 'vulnparse_pin' / '__pycache__'\n"
            "    pycache.mkdir(parents=True, exist_ok=True)\n"
            "    (pycache / 'mod.cpython-312.pyc').write_bytes(b'fake-pyc')\n"
            "    entry = venv_dir / 'bin' / 'vpp'\n"
            "    entry.write_text(f'#!{venv_dir}/bin/python3\\nprint(\"ok\")\\n', encoding='utf-8')\n"
            "    os.chmod(entry, 0o755)\n"
            "    sys.exit(0)\n"
            "sys.exit(2)\n"
        ).encode("utf-8")

        tar_path = tmp_path / "cpython-3.12.16+20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
        f_py = tarfile.TarInfo("python/bin/python3.12")
        f_py.mode = 0o755
        s_py = tarfile.TarInfo("python/bin/python3")
        s_py.type = tarfile.SYMTYPE
        s_py.linkname = "python3.12"
        d_lib = tarfile.TarInfo("python/lib")
        d_lib.type = tarfile.DIRTYPE
        d_lib.mode = 0o755
        _make_tar_gz(tar_path, [(f_py, fake_py_script), (s_py, None), (d_lib, None)])
        tar_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()

        # Custom pin manifest pointing to our synthetic tarball digest
        base_manifest = build_linux_pkg.load_pin_manifest()
        base_manifest["targets"]["amd64"]["sha256"] = tar_sha
        custom_manifest = tmp_path / "manifest.json"
        custom_manifest.write_text(json.dumps(base_manifest), encoding="utf-8")

        fake_wheel = tmp_path / "vulnparse_pin-2.1.0-py3-none-any.whl"
        fake_wheel.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
        wheelhouse = tmp_path / "wheelhouse"
        wheelhouse.mkdir()

        # Offline fail-closed: --no-index without --find-links must fail
        with pytest.raises(ValueError, match="--no-index requires --find-links"):
            build_linux_pkg.build_stage_root(
                stage_root=tmp_path / "stage_bad",
                wheel_path=fake_wheel,
                arch="amd64",
                version="2.1.0",
                python_tarball=tar_path,
                no_index=True,
                manifest_path=custom_manifest,
            )

        # Full stage assembly
        stage_root = tmp_path / "stage_ok"
        staged = build_linux_pkg.build_stage_root(
            stage_root=stage_root,
            wheel_path=fake_wheel,
            arch="amd64",
            version="2.1.0",
            python_tarball=tar_path,
            find_links=wheelhouse,
            no_index=True,
            manifest_path=custom_manifest,
        )
        assert staged["nfpm_yaml"].is_file()
        assert staged["man_vpp_gz"].is_file()
        assert staged["man_vulnparse_pin_gz"].is_file()
        assert gzip.decompress(staged["man_vulnparse_pin_gz"].read_bytes()) == b".so man1/vpp.1\n"
        assert stat.S_IMODE(staged["wrapper_vpp"].stat().st_mode) == 0o755
        assert stat.S_IMODE(staged["wrapper_vulnparse_pin"].stat().st_mode) == 0o755
        # __pycache__ stripped
        assert list(staged["venv_dir"].rglob("__pycache__")) == []
        # Zero staging path leaks in pyvenv.cfg or entry script
        assert str(stage_root) not in (staged["venv_dir"] / "pyvenv.cfg").read_text(encoding="utf-8")
        assert (staged["venv_dir"] / "bin" / "vpp").read_text(encoding="utf-8").startswith(
            "#!/opt/vulnparse-pin/venv/bin/python3\n"
        )
        parsed_nfpm = _YAML.load(staged["nfpm_yaml"].read_text(encoding="utf-8"))
        assert parsed_nfpm["version"] == "2.1.0"
        assert parsed_nfpm["arch"] == "amd64"

        # Non-empty existing stage_root must fail closed on re-run
        with pytest.raises(ValueError, match="already exists and is non-empty"):
            build_linux_pkg.build_stage_root(
                stage_root=stage_root,
                wheel_path=fake_wheel,
                arch="amd64",
                version="2.1.0",
                python_tarball=tar_path,
                find_links=wheelhouse,
                no_index=True,
                manifest_path=custom_manifest,
            )

        # Stub nfpm binary verifying exact invocation and artifact outputs
        stub_nfpm = tmp_path / "nfpm"
        stub_nfpm.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'if [ "$1" != "package" ]; then exit 9; fi\n'
            'fmt=""\n'
            'out=""\n'
            'shift\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  case "$1" in\n'
            '    -p) fmt="$2"; shift 2 ;;\n'
            '    -t) out="$2"; shift 2 ;;\n'
            '    -f) shift 2 ;;\n'
            '    *) shift ;;\n'
            '  esac\n'
            'done\n'
            'printf "stub-%s" "$fmt" > "$out/vulnparse-pin_2.1.0_amd64.$fmt"\n',
            encoding="utf-8",
        )
        os.chmod(stub_nfpm, 0o755)
        pkg_out = tmp_path / "dist_pkgs"
        built = build_linux_pkg.package_with_nfpm(
            nfpm_bin=stub_nfpm,
            nfpm_yaml=staged["nfpm_yaml"],
            out_dir=pkg_out,
            formats=("deb", "rpm"),
        )
        assert {p.name for p in built} == {
            "vulnparse-pin_2.1.0_amd64.deb",
            "vulnparse-pin_2.1.0_amd64.rpm",
        }
        with pytest.raises(ValueError, match="Unsupported package format"):
            build_linux_pkg.package_with_nfpm(
                nfpm_bin=stub_nfpm,
                nfpm_yaml=staged["nfpm_yaml"],
                out_dir=pkg_out,
                formats=("apk",),
            )

    def test_w1_c1_posix_wrapper_isolates_pythonpath_and_pythonhome(self, tmp_path: Path) -> None:
        """W1-C1: /usr/bin/vpp wrapper must invoke python3 -I and defeat PYTHONPATH hijack + PYTHONHOME crash."""
        from vulnparse_pin import __version__

        prefix = tmp_path / "opt_prefix"
        prefix.mkdir()
        (prefix / "venv").symlink_to(Path(sys.prefix), target_is_directory=True)
        wrapper = build_linux_pkg.write_posix_wrapper(tmp_path / "vpp", install_prefix=str(prefix))
        assert f'exec {prefix}/venv/bin/python3 -I -m vulnparse_pin.main "$@"' in wrapper.read_text(encoding="utf-8")

        evil_dir = tmp_path / "evil_pypath"
        evil_dir.mkdir()
        (evil_dir / "vulnparse_pin.py").write_text(
            "raise SystemExit('HIJACKED_BY_PYTHONPATH')\n",
            encoding="utf-8",
        )
        hostile_env = os.environ.copy()
        hostile_env["PYTHONPATH"] = str(evil_dir)
        hostile_env["PYTHONHOME"] = "/nonexistent-pythonhome-for-test"

        proc = subprocess.run(
            [str(wrapper), "--version"],
            env=hostile_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Wrapper failed under hostile env:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        assert "HIJACKED_BY_PYTHONPATH" not in (proc.stdout + proc.stderr)
        assert proc.stdout.strip() == f"vpp {__version__}"

    def test_w1_c1_normalize_tree_permissions_recovers_from_umask_0077(self, tmp_path: Path) -> None:
        """W1-C1: normalize_tree_permissions converts umask 0077 trees to 0755/0644 without following symlinks."""
        outside_secret = tmp_path / "outside_secret.txt"
        outside_secret.write_text("secret", encoding="utf-8")
        os.chmod(outside_secret, 0o600)

        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        os.chmod(outside_dir, 0o700)

        old_umask = os.umask(0o077)
        try:
            tree = tmp_path / "opt_tree"
            sub = tree / "venv" / "bin"
            sub.mkdir(parents=True)
            data_file = tree / "venv" / "pyvenv.cfg"
            data_file.write_text("home = /opt/vulnparse-pin/python/bin\n", encoding="utf-8")
            exec_file = sub / "vpp"
            exec_file.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            os.chmod(exec_file, 0o700)
            (sub / "link_to_secret").symlink_to(outside_secret)
            (tree / "link_to_dir").symlink_to(outside_dir, target_is_directory=True)

            assert stat.S_IMODE(tree.stat().st_mode) == 0o700
            assert stat.S_IMODE(data_file.stat().st_mode) == 0o600
            assert stat.S_IMODE(exec_file.stat().st_mode) == 0o700

            counts = build_linux_pkg.normalize_tree_permissions(tree)
        finally:
            os.umask(old_umask)

        assert counts["dirs"] >= 3
        assert counts["exec_files"] == 1
        assert counts["regular_files"] == 1
        assert counts["symlinks_skipped"] == 2
        assert stat.S_IMODE(tree.stat().st_mode) == 0o755
        assert stat.S_IMODE(sub.stat().st_mode) == 0o755
        assert stat.S_IMODE(data_file.stat().st_mode) == 0o644
        assert stat.S_IMODE(exec_file.stat().st_mode) == 0o755
        # Symlink targets outside tree must NEVER be chmodded
        assert stat.S_IMODE(outside_secret.stat().st_mode) == 0o600
        assert stat.S_IMODE(outside_dir.stat().st_mode) == 0o700

    def test_w1_c2_cache_and_stage_symlinks_fail_closed_and_nfpm_outdir_isolated(self, tmp_path: Path) -> None:
        """W1-C2: reject pre-existing symlinks in cache/stage and isolate package_with_nfpm on shared out_dir."""
        # 1. Pre-existing symlink at download_verified_artifact destination (valid target & dangling) fails closed
        real_file = tmp_path / "real.tar.gz"
        real_file.write_bytes(b"payload")
        sha = hashlib.sha256(b"payload").hexdigest()
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        link_dest = cache_dir / "artifact.tar.gz"
        link_dest.symlink_to(real_file)
        with pytest.raises(ValueError, match="pre-existing symlink"):
            build_linux_pkg.download_verified_artifact("https://github.com/example/a.tar.gz", link_dest, sha)

        dangling_dest = cache_dir / "dangling.tar.gz"
        dangling_dest.symlink_to(tmp_path / "nonexistent")
        with pytest.raises(ValueError, match="pre-existing symlink"):
            build_linux_pkg.download_verified_artifact("https://github.com/example/a.tar.gz", dangling_dest, sha)

        # Symlinked cache parent directory fails closed
        real_cache_target = tmp_path / "real_cache_dir"
        real_cache_target.mkdir()
        sym_cache_dir = tmp_path / "sym_cache"
        sym_cache_dir.symlink_to(real_cache_target, target_is_directory=True)
        with pytest.raises(ValueError, match="pre-existing symlink"):
            build_linux_pkg.download_verified_artifact(
                "https://github.com/example/a.tar.gz",
                sym_cache_dir / "a.tar.gz",
                sha,
            )

        # 2. Pre-existing symlink at stage_root/opt fails closed before extracting anything
        outside = tmp_path / "outside_stage"
        outside.mkdir()
        stage_root = tmp_path / "stage_with_sym"
        stage_root.mkdir()
        (stage_root / "opt").symlink_to(outside, target_is_directory=True)

        tar_path = tmp_path / "py.tar.gz"
        f_dummy = tarfile.TarInfo("python/bin/python3")
        _make_tar_gz(tar_path, [(f_dummy, b"x")])
        manifest = build_linux_pkg.load_pin_manifest()
        manifest["targets"]["amd64"]["sha256"] = hashlib.sha256(tar_path.read_bytes()).hexdigest()
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        wheel = tmp_path / "vulnparse_pin-2.1.0-py3-none-any.whl"
        wheel.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

        with pytest.raises(ValueError, match="pre-existing symlink"):
            build_linux_pkg.build_stage_root(
                stage_root=stage_root,
                wheel_path=wheel,
                arch="amd64",
                version="2.1.0",
                python_tarball=tar_path,
                manifest_path=manifest_path,
            )
        assert list(outside.iterdir()) == []

        # 3. package_with_nfpm isolates output per call even when out_dir already contains other .deb/.rpm files
        out_dir = tmp_path / "shared_out"
        out_dir.mkdir()
        (out_dir / "vulnparse-pin_2.1.0_arm64.deb").write_bytes(b"existing-arm64-deb")
        (out_dir / "vulnparse-pin_2.1.0_arm64.rpm").write_bytes(b"existing-arm64-rpm")

        stub_nfpm = tmp_path / "stub_nfpm"
        stub_nfpm.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'fmt=""\n'
            'out=""\n'
            'shift\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  case "$1" in\n'
            '    -p) fmt="$2"; shift 2 ;;\n'
            '    -t) out="$2"; shift 2 ;;\n'
            '    -f) shift 2 ;;\n'
            '    *) shift ;;\n'
            '  esac\n'
            'done\n'
            'printf "amd64-%s" "$fmt" > "$out/vulnparse-pin_2.1.0_amd64.$fmt"\n',
            encoding="utf-8",
        )
        os.chmod(stub_nfpm, 0o755)
        fake_yaml = tmp_path / "nfpm.yaml"
        fake_yaml.write_text("name: vulnparse-pin\n", encoding="utf-8")

        built = build_linux_pkg.package_with_nfpm(
            nfpm_bin=stub_nfpm,
            nfpm_yaml=fake_yaml,
            out_dir=out_dir,
            formats=("deb", "rpm"),
        )
        # Only this invocation's amd64 artifacts are returned; arm64 siblings untouched; no temp dirs left behind
        assert [p.name for p in built] == [
            "vulnparse-pin_2.1.0_amd64.deb",
            "vulnparse-pin_2.1.0_amd64.rpm",
        ]
        assert (out_dir / "vulnparse-pin_2.1.0_arm64.deb").read_bytes() == b"existing-arm64-deb"
        assert list(out_dir.glob(".vpp-nfpm-*")) == []

    def test_w1_c3_out_of_order_ancestor_symlink_no_unfiltered_fallback_and_trampoline_scoping(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """W1-C3: reject out-of-order ancestor symlinks, require data_filter, and line-scope pip trampoline regex."""
        # 1. Out-of-order ancestor symlink: [sub/dir/file.txt, sub/dir -> ..] MUST fail closed
        t_ooo = tmp_path / "ooo_ancestor.tar.gz"
        f_child = tarfile.TarInfo("sub/dir/file.txt")
        s_anc = tarfile.TarInfo("sub/dir")
        s_anc.type = tarfile.SYMTYPE
        s_anc.linkname = ".."
        _make_tar_gz(t_ooo, [(f_child, b"child"), (s_anc, None)])
        dest_ooo = tmp_path / "dest_ooo"
        with pytest.raises(ValueError, match="symlink ancestor"):
            build_linux_pkg.safe_extract_tar_gz(t_ooo, dest_ooo)
        assert not (dest_ooo / "sub").exists()

        # 2. Same-path regular file + symlink conflict fails closed
        t_conf = tmp_path / "conflict.tar.gz"
        f_dup = tarfile.TarInfo("sub/item")
        s_dup = tarfile.TarInfo("sub/item")
        s_dup.type = tarfile.SYMTYPE
        s_dup.linkname = "other"
        _make_tar_gz(t_conf, [(f_dup, b"data"), (s_dup, None)])
        with pytest.raises(ValueError, match="conflicting tar member"):
            build_linux_pkg.safe_extract_tar_gz(t_conf, tmp_path / "dest_conf")

        # 3. Missing tarfile.data_filter fails closed (never falls back to unfiltered extractall)
        t_ok = tmp_path / "simple.tar.gz"
        _make_tar_gz(t_ok, [(tarfile.TarInfo("ok.txt"), b"ok")])
        monkeypatch.setattr(tarfile, "data_filter", None)
        monkeypatch.delattr(tarfile, "data_filter", raising=False)
        with pytest.raises(RuntimeError, match="data_filter"):
            build_linux_pkg.safe_extract_tar_gz(t_ok, tmp_path / "dest_nodf")

        # 4. _PIP_EXEC_TRAMPOLINE_RE matches real >127-byte spaced trampoline preserving ''' docstring,
        #    and NEVER over-matches across unrelated lines
        long_bin = tmp_path / ("long spaced staging path " * 6) / "venv" / "bin"
        long_bin.mkdir(parents=True)
        real_trampoline = (
            "#!/bin/sh\n"
            f"'''exec' '{long_bin}/python3.12' \"$0\" \"$@\"\n"
            "' '''\n"
            "# -*- coding: utf-8 -*-\n"
            "'''keep triple-quoted docstring'''\n"
            "print('ok')\n"
        )
        vpp_bin = long_bin / "vpp"
        vpp_bin.write_text(real_trampoline, encoding="utf-8")
        os.chmod(vpp_bin, 0o755)
        assert build_linux_pkg._rewrite_script_file(
            vpp_bin, "/opt/vulnparse-pin", [str(tmp_path)], [str(long_bin.parent)]
        )
        rewritten = vpp_bin.read_text(encoding="utf-8")
        assert rewritten.startswith("#!/opt/vulnparse-pin/venv/bin/python3\n")
        assert "'''keep triple-quoted docstring'''" in rewritten

        unrelated_sh = (
            "#!/bin/sh\n"
            "'''exec' /bin/other\n"
            "echo python3\n"
            "' '''\n"
            "echo keep\n"
        )
        assert build_linux_pkg._PIP_EXEC_TRAMPOLINE_RE.match(unrelated_sh) is None

    def test_w1_c4_custom_prog_consistency_and_long_underscore_groff_zero_warnings(self, tmp_path: Path) -> None:
        """W1-C4: custom prog propagates across filenames/completions and >80-char underscore paths pass groff -ww."""
        long_underscore_token = "/tmp/" + ("very_long_underscore_segment_" * 4) + "artifact_file.json"
        assert len(long_underscore_token) > 100

        p = argparse.ArgumentParser(
            prog="custom",
            description=f"Custom CLI reading {long_underscore_token} safely.",
        )
        subs = p.add_subparsers(dest="command", required=True)
        sp = subs.add_parser("run", help=f"Inspect {long_underscore_token}")
        sp.add_argument("--level", type=int, choices=[1, 2], default=1, help="Numeric level")
        sp.add_argument("--pair", nargs=2, metavar=("A", "B"), help="Two-value option")
        sp.add_argument("--log-file", "-Lf", default="out.log", help="Log destination")

        out_dir = tmp_path / "custom_assets"
        written = generate_cli_assets.generate_cli_assets(out_dir, version="2.1.0", prog="custom", parser=p)
        assert set(written.keys()) == {"custom.1", "custom.bash", "_custom", "custom.fish"}

        man_text = written["custom.1"].read_text(encoding="utf-8")
        assert '.TH CUSTOM 1 ' in man_text
        assert "vulnparse\\-pin" not in man_text
        assert r"_\:" in man_text

        groff_bin = shutil.which("groff")
        assert groff_bin is not None
        groff_proc = subprocess.run(
            [groff_bin, "-man", "-Tutf8", "-ww", str(written["custom.1"])],
            capture_output=True,
            text=True,
            check=False,
        )
        assert groff_proc.returncode == 0, f"groff failed:\n{groff_proc.stderr}"
        assert groff_proc.stderr.strip() == "", f"groff emitted warnings on >100-char underscore token:\n{groff_proc.stderr}"

        bash_text = written["custom.bash"].read_text(encoding="utf-8")
        assert bash_text.splitlines()[-1] == "complete -F _vpp_completions custom"
        assert subprocess.run(["bash", "-n", str(written["custom.bash"])], check=False).returncode == 0

        zsh_text = written["_custom"].read_text(encoding="utf-8")
        assert zsh_text.startswith("#compdef custom\n")

        fish_text = written["custom.fish"].read_text(encoding="utf-8")
        assert "complete -c custom " in fish_text
        assert "complete -c vpp " not in fish_text
        assert "complete -c vulnparse-pin " not in fish_text
        assert "-o 'Lf'" in fish_text

        # Invalid/traversal prog names rejected fail-closed
        for bad_prog in ("../evil", "a b", "", ".."):
            with pytest.raises(ValueError, match="Unsafe prog name"):
                generate_cli_assets.generate_cli_assets(tmp_path / "bad_prog", prog=bad_prog, parser=p)
