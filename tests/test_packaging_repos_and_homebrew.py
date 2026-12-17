# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar tests (Ergonomics, Ops, Boundaries, Adversarial) for APT/RPM repos, R2 sync, Homebrew, and release.yml."""

from __future__ import annotations

import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import types
import urllib.parse
from typing import Any

import pytest
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "packaging") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "packaging"))

import build_homebrew_bottle as hb
import build_linux_pkg as blp
import build_pkg_repos as bpr
import r2_sync as r2

_YAML = YAML(typ="safe", pure=True)
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")


# ---------------------------------------------------------------------------
# Helpers: synthetic .deb / .rpm / GPG key / loopback R2 server
# ---------------------------------------------------------------------------


def _ar_member(name: str, payload: bytes) -> bytes:
    padded_name = name.encode("ascii").ljust(16, b" ")
    header = (
        padded_name
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + str(len(payload)).encode("ascii").ljust(10, b" ")
        + b"`\n"
    )
    assert len(header) == 60
    pad = b"\n" if len(payload) % 2 == 1 else b""
    return header + payload + pad


def _make_synthetic_deb(
    dest: Path,
    *,
    package: str = "vulnparse-pin",
    version: str = "2.1.0",
    arch: str = "amd64",
    compression: str = "gz",
    extra_control: str = "",
    control_override: bytes | None = None,
    control_member_name: str = "./control",
    control_as_symlink: bool = False,
) -> Path:
    control_text = (
        f"Package: {package}\n"
        f"Version: {version}\n"
        f"Architecture: {arch}\n"
        f"Maintainer: Quashawn Ashley <qt.ashley@vulnparse-pin.com>\n"
        f"Description: VulnParse-Pin CLI\n"
        f" Offline vulnerability triage engine.\n"
        f"{extra_control}"
    )
    control_bytes = control_override if control_override is not None else control_text.encode("utf-8")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        if control_as_symlink:
            info = tarfile.TarInfo(name=control_member_name)
            info.type = tarfile.SYMTYPE
            info.linkname = "other_file"
            tf.addfile(info)
        else:
            info = tarfile.TarInfo(name=control_member_name)
            info.size = len(control_bytes)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(control_bytes))

    raw_tar = tar_buf.getvalue()
    if compression == "gz":
        ctrl_name = "control.tar.gz"
        ctrl_payload = gzip.compress(raw_tar, mtime=0)
    elif compression == "xz":
        ctrl_name = "control.tar.xz"
        ctrl_payload = lzma.compress(raw_tar)
    elif compression == "none":
        ctrl_name = "control.tar"
        ctrl_payload = raw_tar
    else:
        raise ValueError(f"Unsupported test compression: {compression}")

    data_tar = io.BytesIO()
    with tarfile.open(fileobj=data_tar, mode="w"):
        pass
    data_gz = gzip.compress(data_tar.getvalue(), mtime=0)

    deb_bytes = (
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member(ctrl_name, ctrl_payload)
        + _ar_member("data.tar.gz", data_gz)
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(deb_bytes)
    return dest


def _generate_ephemeral_gpg_key(passphrase: str) -> tuple[str, str]:
    """Generate a real ephemeral GPG keypair in a short isolated 0o700 GNUPGHOME (avoids SUN_LEN socket cap)."""
    gnupg_dir = Path(tempfile.mkdtemp(prefix="vpp-gk-", dir="/tmp"))
    os.chmod(gnupg_dir, 0o700)
    env = dict(os.environ)
    env["GNUPGHOME"] = str(gnupg_dir)
    env.pop("GPG_AGENT_INFO", None)
    env["LC_ALL"] = "C"

    try:
        gen = subprocess.run(
            [
                "gpg",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--quick-generate-key",
                "VulnParse-Pin Test Key <test@vulnparse-pin.invalid>",
                "default",
                "default",
                "never",
            ],
            input=passphrase.encode("utf-8"),
            capture_output=True,
            env=env,
            check=False,
        )
        assert gen.returncode == 0, f"GPG keygen failed: {gen.stderr.decode('utf-8', 'replace')}"

        exp_sec = subprocess.run(
            [
                "gpg",
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--armor",
                "--export-secret-keys",
            ],
            input=passphrase.encode("utf-8"),
            capture_output=True,
            env=env,
            check=False,
        )
        assert exp_sec.returncode == 0, f"GPG secret export failed: {exp_sec.stderr.decode('utf-8', 'replace')}"

        exp_pub = subprocess.run(
            ["gpg", "--batch", "--armor", "--export"],
            capture_output=True,
            env=env,
            check=False,
        )
        assert exp_pub.returncode == 0
        return exp_sec.stdout.decode("utf-8"), exp_pub.stdout.decode("utf-8")
    finally:
        if shutil.which("gpgconf"):
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True, env=env, check=False)
        shutil.rmtree(gnupg_dir, ignore_errors=True)


class _MockR2State:
    def __init__(self, bucket: str) -> None:
        self.bucket = bucket
        self.objects: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.fail_put_keys: dict[str, int] = {}
        self.transient_put_errors: dict[str, list[int]] = {}
        self.fail_head_keys: dict[str, int] = {}
        self.list_page_size: int = 1000
        self.override_list_xml: str | None = None
        self.override_list_bytes: bytes | None = None


def _start_mock_r2_server(state: _MockR2State) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _record(self, method: str, path: str, query: str) -> None:
            state.requests.append(
                {
                    "method": method,
                    "path": path,
                    "query": query,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                }
            )

        def _extract_key(self, raw_path: str) -> str | None:
            prefix = f"/{state.bucket}/"
            if raw_path.startswith(prefix):
                return urllib.parse.unquote(raw_path[len(prefix) :])
            return None

        def do_HEAD(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            self._record("HEAD", parsed.path, parsed.query)
            key = self._extract_key(parsed.path)
            if key in state.fail_head_keys:
                self.send_response(state.fail_head_keys[key])
                self.end_headers()
                return
            if key is not None and key in state.objects:
                obj = state.objects[key]
                self.send_response(200)
                self.send_header("ETag", f'"{obj["etag"]}"')
                self.send_header("Content-Length", str(len(obj["data"])))
                self.send_header("Content-Type", obj["content_type"])
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            self._record("PUT", parsed.path, parsed.query)
            key = self._extract_key(parsed.path)
            if key is None:
                self.send_response(400)
                self.end_headers()
                return
            if key in state.transient_put_errors and state.transient_put_errors[key]:
                code = state.transient_put_errors[key].pop(0)
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"transient error")
                return
            if key in state.fail_put_keys:
                code = state.fail_put_keys[key]
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"injected error")
                return
            etag = hashlib.md5(body).hexdigest()
            state.objects[key] = {
                "data": body,
                "etag": etag,
                "content_type": self.headers.get("Content-Type", ""),
                "cache_control": self.headers.get("Cache-Control", ""),
            }
            self.send_response(200)
            self.send_header("ETag", f'"{etag}"')
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            self._record("GET", parsed.path, parsed.query)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == f"/{state.bucket}" and qs.get("list-type") == ["2"]:
                if state.override_list_bytes is not None:
                    raw_bytes = state.override_list_bytes
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(raw_bytes)))
                    self.end_headers()
                    self.wfile.write(raw_bytes)
                    return
                if state.override_list_xml is not None:
                    xml_bytes = state.override_list_xml.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(xml_bytes)))
                    self.end_headers()
                    self.wfile.write(xml_bytes)
                    return

                pfx = qs.get("prefix", [""])[0]
                token = int(qs.get("continuation-token", ["0"])[0])
                matching = sorted(k for k in state.objects if k.startswith(pfx))
                page = matching[token : token + state.list_page_size]
                truncated = (token + state.list_page_size) < len(matching)
                next_tok = str(token + state.list_page_size) if truncated else ""

                entries = []
                for k in page:
                    obj = state.objects[k]
                    entries.append(
                        f"<Contents><Key>{k}</Key><ETag>\"{obj['etag']}\"</ETag>"
                        f"<Size>{len(obj['data'])}</Size></Contents>"
                    )
                next_xml = f"<NextContinuationToken>{next_tok}</NextContinuationToken>" if truncated else ""
                xml_body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f"<Name>{state.bucket}</Name>"
                    f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>"
                    f"{next_xml}"
                    f"{''.join(entries)}"
                    "</ListBucketResult>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(xml_body)))
                self.end_headers()
                self.wfile.write(xml_body)
                return

            key = self._extract_key(parsed.path)
            if key is not None and key in state.objects:
                data = state.objects[key]["data"]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}"


def _create_dummy_cli_assets(assets_dir: Path) -> Path:
    assets_dir.mkdir(parents=True, exist_ok=True)
    (assets_dir / "vpp.1").write_text(".TH VPP 1\n.SH NAME\nvpp\n", encoding="utf-8")
    (assets_dir / "vulnparse-pin.1").write_text(".so man1/vpp.1\n", encoding="utf-8")
    (assets_dir / "vpp.bash").write_text("_vpp() { return 0; }\ncomplete -F _vpp vpp\n", encoding="utf-8")
    (assets_dir / "_vpp").write_text("#compdef vpp vulnparse-pin\n", encoding="utf-8")
    (assets_dir / "vpp.fish").write_text("complete -c vpp -a demo\n", encoding="utf-8")
    return assets_dir


# ---------------------------------------------------------------------------
# PILLAR 1 & 2: APT/RPM Repo Builder (Real Ephemeral GPG + Edge Cases)
# ---------------------------------------------------------------------------


def test_apt_repo_end_to_end_real_gpg_tricky_passphrase_and_incremental_merge(tmp_path: Path) -> None:
    """Real ephemeral GPG signing with backslash/percent/space passphrase + amd64/arm64 + existing pool merge."""
    tricky_pass = r"vpp\sign %s %n pass 2026!"
    priv_key, _ = _generate_ephemeral_gpg_key(tricky_pass)

    existing_pool = tmp_path / "existing-pool"
    _make_synthetic_deb(
        existing_pool / "apt" / "pool" / "main" / "v" / "vulnparse-pin" / "vulnparse-pin_2.0.0_amd64.deb",
        version="2.0.0",
        arch="amd64",
        compression="xz",
    )

    new_debs = tmp_path / "new-debs"
    _make_synthetic_deb(
        new_debs / "vulnparse-pin_2.1.0_amd64.deb",
        version="2.1.0",
        arch="amd64",
        compression="gz",
    )
    _make_synthetic_deb(
        new_debs / "vulnparse-pin_2.1.0_arm64.deb",
        version="2.1.0",
        arch="arm64",
        compression="none",
    )
    # Identical duplicate of existing 2.0.0 must deduplicate cleanly
    shutil.copyfile(
        existing_pool / "apt" / "pool" / "main" / "v" / "vulnparse-pin" / "vulnparse-pin_2.0.0_amd64.deb",
        new_debs / "vulnparse-pin_2.0.0_amd64.deb",
    )

    out_dir = tmp_path / "repo-out"
    summary = bpr.build_repositories(
        out_dir=out_dir,
        gpg_private_key=priv_key,
        gpg_passphrase=tricky_pass,
        deb_dirs=[new_debs],
        existing_pool_dir=existing_pool,
    )
    assert summary["apt"]["deb_count"] == 3
    assert summary["rpm"]["rpm_count"] == 0

    # Verify pool files exist
    pool_dir = out_dir / "apt" / "pool" / "main" / "v" / "vulnparse-pin"
    assert (pool_dir / "vulnparse-pin_2.0.0_amd64.deb").is_file()
    assert (pool_dir / "vulnparse-pin_2.1.0_amd64.deb").is_file()
    assert (pool_dir / "vulnparse-pin_2.1.0_arm64.deb").is_file()

    # Verify amd64 Packages deterministic sorting (2.0.0 before 2.1.0) and hashes
    amd64_pkg = (out_dir / "apt" / "dists" / "stable" / "main" / "binary-amd64" / "Packages").read_text("utf-8")
    assert amd64_pkg.index("Version: 2.0.0") < amd64_pkg.index("Version: 2.1.0")
    assert "Filename: pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb" in amd64_pkg
    assert "SHA256: " in amd64_pkg and "MD5sum: " in amd64_pkg and "SHA1: " in amd64_pkg

    # Verify Packages.gz is deterministic (mtime == 0 in gzip header bytes 4..8)
    pkg_gz_bytes = (out_dir / "apt" / "dists" / "stable" / "main" / "binary-amd64" / "Packages.gz").read_bytes()
    assert pkg_gz_bytes[4:8] == b"\x00\x00\x00\x00"
    assert gzip.decompress(pkg_gz_bytes).decode("utf-8") == amd64_pkg

    # Verify Release metadata
    release_path = out_dir / "apt" / "dists" / "stable" / "Release"
    release_txt = release_path.read_text("utf-8")
    for expected in (
        "Origin: VulnParse-Pin",
        "Label: VulnParse-Pin",
        "Suite: stable",
        "Codename: stable",
        "Architectures: amd64 arm64",
        "Components: main",
        "MD5Sum:",
        "SHA1:",
        "SHA256:",
        "main/binary-amd64/Packages.gz",
        "main/binary-arm64/Packages.gz",
    ):
        assert expected in release_txt

    # Independent fresh-keyring GPG verification of exported gpg.key + InRelease + Release.gpg
    gpg_key = out_dir / "gpg.key"
    inrelease = out_dir / "apt" / "dists" / "stable" / "InRelease"
    release_gpg = out_dir / "apt" / "dists" / "stable" / "Release.gpg"
    assert "-----BEGIN PGP PUBLIC KEY BLOCK-----" in gpg_key.read_text("utf-8")

    verify_home = Path(tempfile.mkdtemp(prefix="vpp-gv-", dir="/tmp"))
    os.chmod(verify_home, 0o700)
    verify_env = dict(os.environ, GNUPGHOME=str(verify_home), LC_ALL="C")
    try:
        imp = subprocess.run(
            ["gpg", "--batch", "--import", str(gpg_key)],
            capture_output=True,
            env=verify_env,
            check=False,
        )
        assert imp.returncode == 0
        v_in = subprocess.run(
            ["gpg", "--batch", "--verify", str(inrelease)],
            capture_output=True,
            env=verify_env,
            check=False,
        )
        assert v_in.returncode == 0, v_in.stderr.decode("utf-8", "replace")
        v_det = subprocess.run(
            ["gpg", "--batch", "--verify", str(release_gpg), str(release_path)],
            capture_output=True,
            env=verify_env,
            check=False,
        )
        assert v_det.returncode == 0, v_det.stderr.decode("utf-8", "replace")
    finally:
        if shutil.which("gpgconf"):
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True, env=verify_env, check=False)
        shutil.rmtree(verify_home, ignore_errors=True)


# ---------------------------------------------------------------------------
# PILLAR 4: Adversarial .deb / .rpm / GPG Gate Tests
# ---------------------------------------------------------------------------


def test_deb_and_rpm_adversarial_rejections(tmp_path: Path) -> None:
    """Reject symlinks, bad ar magic, traversal filenames, corrupt control tar, oversized control, conflicts, bad RPM magic."""
    # 1. Symlink .deb
    real_deb = _make_synthetic_deb(tmp_path / "real_2.1.0_amd64.deb")
    sym_deb = tmp_path / "link_2.1.0_amd64.deb"
    sym_deb.symlink_to(real_deb)
    with pytest.raises(ValueError, match="Symlink"):
        bpr.parse_deb_control_fields(sym_deb)

    # 2. Bad ar magic
    bad_magic = tmp_path / "bad_magic_2.1.0_amd64.deb"
    bad_magic.write_bytes(b"NOT_AN_AR_ARCHIVE" + b"\x00" * 100)
    with pytest.raises(ValueError, match="Invalid ar archive magic"):
        bpr.parse_deb_control_fields(bad_magic)

    # 3. Path traversal & hidden filenames
    for bad_name in ("../evil.deb", "..evil.deb", ".hidden.deb", "sub/pkg.deb", "bad name.deb"):
        with pytest.raises(ValueError, match="Invalid .deb filename"):
            bpr.validate_deb_filename(bad_name)

    # 4. Corrupted control.tar.gz
    corrupt_deb = tmp_path / "corrupt_2.1.0_amd64.deb"
    corrupt_deb.write_bytes(
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", b"not-valid-gzip-bytes")
        + _ar_member("data.tar.gz", gzip.compress(b"", mtime=0))
    )
    with pytest.raises(ValueError, match="decompress"):
        bpr.parse_deb_control_fields(corrupt_deb)

    # 4b. Missing data.tar* member rejected fail-closed
    no_data_deb = tmp_path / "nodata_2.1.0_amd64.deb"
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w") as tf:
        payload = b"Package: vulnparse-pin\nVersion: 2.1.0\nArchitecture: amd64\n"
        ti = tarfile.TarInfo(name="./control")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    no_data_deb.write_bytes(
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", gzip.compress(ctrl_buf.getvalue(), mtime=0))
    )
    with pytest.raises(ValueError, match="Missing data.tar"):
        bpr.parse_deb_control_fields(no_data_deb)

    # 5. Path traversal member inside control tar
    trav_deb = _make_synthetic_deb(
        tmp_path / "trav_2.1.0_amd64.deb",
        control_member_name="../control",
    )
    with pytest.raises(ValueError, match="traversal"):
        bpr.parse_deb_control_fields(trav_deb)

    # 6. Symlink control entry inside control tar
    sym_ctrl_deb = _make_synthetic_deb(
        tmp_path / "symctrl_2.1.0_amd64.deb",
        control_as_symlink=True,
    )
    with pytest.raises(ValueError, match="symlink"):
        bpr.parse_deb_control_fields(sym_ctrl_deb)

    # 7. Oversized (> 1 MiB) control file
    big_desc = " " + ("A" * (1024 * 1024 + 50)) + "\n"
    oversized_deb = _make_synthetic_deb(
        tmp_path / "oversized_2.1.0_amd64.deb",
        extra_control=big_desc,
    )
    with pytest.raises(ValueError, match="out of bounds"):
        bpr.parse_deb_control_fields(oversized_deb)

    # 8. Missing mandatory control field (Architecture)
    missing_arch_deb = _make_synthetic_deb(
        tmp_path / "no_arch_2.1.0_amd64.deb",
        control_override=b"Package: vulnparse-pin\nVersion: 2.1.0\n",
    )
    with pytest.raises(ValueError, match="Architecture"):
        bpr.parse_deb_control_fields(missing_arch_deb)

    # 9. Non-RPM magic rejected
    bad_rpm = tmp_path / "vulnparse-pin-2.1.0.x86_64.rpm"
    bad_rpm.write_bytes(b"FAKE_RPM_DATA")
    with pytest.raises(ValueError, match="Invalid RPM magic"):
        bpr._validate_rpm_magic(bad_rpm)

    # 10. Empty/whitespace GPG secrets fail closed
    with pytest.raises(bpr.RepoBuildError, match="GPG_PRIVATE_KEY"):
        with bpr.EphemeralGPGSigner("   ", "pass"):
            pass
    with pytest.raises(bpr.RepoBuildError, match="GPG_PASSPHRASE"):
        with bpr.EphemeralGPGSigner("key", "   "):
            pass


def test_duplicate_deb_with_conflicting_sha256_fails_closed(tmp_path: Path) -> None:
    """Conflicting SHA-256 for the same .deb filename across pools must fail closed."""
    priv_key, _ = _generate_ephemeral_gpg_key("conflict-pass-123")
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    _make_synthetic_deb(dir_a / "vulnparse-pin_2.1.0_amd64.deb", extra_control="Section: utils\n")
    _make_synthetic_deb(dir_b / "vulnparse-pin_2.1.0_amd64.deb", extra_control="Section: admin\n")

    with pytest.raises(ValueError, match="Conflicting SHA-256"):
        bpr.build_repositories(
            out_dir=tmp_path / "out",
            gpg_private_key=priv_key,
            gpg_passphrase="conflict-pass-123",
            deb_dirs=[dir_a, dir_b],
        )


def test_gpg_wrong_passphrase_cleans_up_and_release_header_injection_and_missing_createrepo_fail_closed(
    tmp_path: Path,
) -> None:
    """Wrong passphrase wipes GNUPGHOME, Release header injection rejected, missing createrepo_c fails closed."""
    priv_key, _ = _generate_ephemeral_gpg_key("right-pass-999")
    deb_dir = tmp_path / "debs"
    _make_synthetic_deb(deb_dir / "vulnparse-pin_2.1.0_amd64.deb")

    # 1. Wrong passphrase fails closed AND cleans up ephemeral GNUPGHOME
    signer = bpr.EphemeralGPGSigner(priv_key, "wrong-pass-000")
    created_home: Path | None = None
    with pytest.raises(bpr.RepoBuildError, match="clearsign"):
        with signer:
            created_home = signer._gnupghome
            assert created_home is not None and created_home.is_dir()
            assert (os.stat(created_home).st_mode & 0o777) == 0o700
            bpr.build_apt_repo(deb_files=[deb_dir / "vulnparse-pin_2.1.0_amd64.deb"], out_dir=tmp_path / "bad-pass", signer=signer)
    assert created_home is not None and not created_home.exists()

    # 2. Release header injection rejected fail-closed
    with pytest.raises(ValueError, match="Invalid APT Release suite"):
        bpr.build_repositories(
            out_dir=tmp_path / "inj-out",
            gpg_private_key=priv_key,
            gpg_passphrase="right-pass-999",
            deb_dirs=[deb_dir],
            suite="stable\nOrigin: Evil",
        )

    # 3. Valid RPM magic fails closed when createrepo_c is missing
    rpm_dir = tmp_path / "rpms"
    rpm_dir.mkdir()
    (rpm_dir / "vulnparse-pin-2.1.0-1.x86_64.rpm").write_bytes(b"\xed\xab\xee\xdb" + b"\x00" * 64)
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: None if cmd == "createrepo_c" else orig_which(cmd, *a, **k)
    try:
        with pytest.raises(bpr.RepoBuildError, match="createrepo_c"):
            bpr.build_repositories(
                out_dir=tmp_path / "rpm-out",
                gpg_private_key=priv_key,
                gpg_passphrase="right-pass-999",
                rpm_dirs=[rpm_dir],
            )
    finally:
        bpr.shutil.which = orig_which


def test_rpm_repo_end_to_end_createrepo_and_real_gpg_verify(tmp_path: Path) -> None:
    """Exercise RPM repo pipeline end-to-end with stub createrepo_c + real ephemeral GPG detached sign & verify."""
    passphrase = "rpm-sign\\pass %s 2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    rpm_dir = tmp_path / "rpms"
    rpm_dir.mkdir()
    rpm_file = rpm_dir / "vulnparse-pin-2.1.0-1.x86_64.rpm"
    rpm_file.write_bytes(b"\xed\xab\xee\xdb" + b"synthetic-rpm-body")

    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    fake_createrepo = fake_bin / "createrepo_c"
    fake_createrepo.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'REPO_DIR="$2"\n'
        'mkdir -p "${REPO_DIR}/repodata"\n'
        'cat <<EOF > "${REPO_DIR}/repodata/repomd.xml"\n'
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision></repomd>\n'
        "EOF\n",
        encoding="utf-8",
    )
    os.chmod(fake_createrepo, 0o755)

    out_dir = tmp_path / "rpm-repo-out"
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: str(fake_createrepo) if cmd == "createrepo_c" else orig_which(cmd, *a, **k)
    try:
        summary = bpr.build_repositories(
            out_dir=out_dir,
            gpg_private_key=priv_key,
            gpg_passphrase=passphrase,
            rpm_dirs=[rpm_dir],
        )
    finally:
        bpr.shutil.which = orig_which

    assert summary["rpm"]["rpm_count"] == 1
    repomd = out_dir / "rpm" / "repodata" / "repomd.xml"
    repomd_asc = out_dir / "rpm" / "repodata" / "repomd.xml.asc"
    assert (out_dir / "rpm" / "packages" / rpm_file.name).is_file()
    assert repomd.is_file() and repomd_asc.is_file()

    # Independent fresh-keyring verification of repomd.xml.asc
    verify_home = Path(tempfile.mkdtemp(prefix="vpp-rv-", dir="/tmp"))
    os.chmod(verify_home, 0o700)
    verify_env = dict(os.environ, GNUPGHOME=str(verify_home), LC_ALL="C")
    try:
        assert subprocess.run(
            ["gpg", "--batch", "--import", str(out_dir / "gpg.key")],
            capture_output=True,
            env=verify_env,
            check=False,
        ).returncode == 0
        v_rpm = subprocess.run(
            ["gpg", "--batch", "--verify", str(repomd_asc), str(repomd)],
            capture_output=True,
            env=verify_env,
            check=False,
        )
        assert v_rpm.returncode == 0, v_rpm.stderr.decode("utf-8", "replace")
    finally:
        if shutil.which("gpgconf"):
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True, env=verify_env, check=False)
        shutil.rmtree(verify_home, ignore_errors=True)


def test_sign_rpms_preserves_historical_pool_immutability_and_verifies_new_rpm_signature(tmp_path: Path) -> None:
    """W2-C1: --sign-rpms must NEVER mutate historical RPMs from existing-pool, must override __gpg_check_password_cmd, and must post-verify signatures."""
    passphrase = "rpm-imm\\pass %s 2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    existing_pool = tmp_path / "existing-pool"
    hist_rpm = existing_pool / "rpm" / "packages" / "vulnparse-pin-2.0.0-1.x86_64.rpm"
    hist_rpm.parent.mkdir(parents=True)
    hist_bytes = b"\xed\xab\xee\xdb" + b"historical-immutable-rpm-2.0.0"
    hist_rpm.write_bytes(hist_bytes)
    hist_sha256 = hashlib.sha256(hist_bytes).hexdigest()

    new_rpm_dir = tmp_path / "new-rpms"
    new_rpm_dir.mkdir()
    new_rpm = new_rpm_dir / "vulnparse-pin-2.1.0-1.x86_64.rpm"
    new_rpm.write_bytes(b"\xed\xab\xee\xdb" + b"new-unsigned-rpm-2.1.0")

    log_file = tmp_path / "rpmsign.log"
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()

    fake_rpmsign = fake_bin / "rpmsign"
    fake_rpmsign.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, shlex, sys\n"
        f"log = pathlib.Path({str(log_file)!r})\n"
        "args = sys.argv[1:]\n"
        "assert '--addsign' in args\n"
        "joined = ' '.join(args)\n"
        "assert '__gpg_check_password_cmd /bin/true' in joined, f'Missing check_password override: {joined}'\n"
        "assert '_gpg_digest_algo sha256' in joined, f'Missing digest algo override: {joined}'\n"
        "assert '_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file ' in joined, f'Missing _gpg_sign_cmd_extra_args: {joined}'\n"
        "assert '__plaintext_filename' not in joined and '__gpg_sign_cmd ' not in joined, f'Legacy broken __gpg_sign_cmd macro used: {joined}'\n"
        "pp_path = shlex.split(joined.split('--passphrase-file ', 1)[1])[0]\n"
        "assert (os.stat(pp_path).st_mode & 0o777) == 0o600\n"
        "rpm_target = pathlib.Path(args[-1])\n"
        "rpm_target.write_bytes(rpm_target.read_bytes() + b'SIGNED_MARKER')\n"
        "with log.open('a', encoding='utf-8') as fh:\n"
        "    fh.write(f'{rpm_target.name}|{pp_path}\\n')\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmsign, 0o755)

    rpmkeys_fail_flag = tmp_path / "rpmkeys-fail.flag"
    fake_rpmkeys = fake_bin / "rpmkeys"
    fake_rpmkeys.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        f"fail_flag = pathlib.Path({str(rpmkeys_fail_flag)!r})\n"
        "args = sys.argv[1:]\n"
        "if '--import' in args:\n"
        "    sys.exit(0)\n"
        "if '--checksig' in args:\n"
        "    if fail_flag.exists():\n"
        "        print(f'{args[-1]}: digests SIGNATURES NOT OK')\n"
        "        sys.exit(1)\n"
        "    print(f'{args[-1]}: digests signatures OK')\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmkeys, 0o755)

    fake_createrepo = fake_bin / "createrepo_c"
    fake_createrepo.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'REPO_DIR="$2"\n'
        'mkdir -p "${REPO_DIR}/repodata"\n'
        'printf \'<repomd><revision>1</revision></repomd>\\n\' > "${REPO_DIR}/repodata/repomd.xml"\n',
        encoding="utf-8",
    )
    os.chmod(fake_createrepo, 0o755)

    tool_map = {
        "rpmsign": str(fake_rpmsign),
        "rpmkeys": str(fake_rpmkeys),
        "createrepo_c": str(fake_createrepo),
    }
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: tool_map.get(cmd, orig_which(cmd, *a, **k))
    try:
        out_dir = tmp_path / "repo-out"
        summary = bpr.build_repositories(
            out_dir=out_dir,
            gpg_private_key=priv_key,
            gpg_passphrase=passphrase,
            existing_pool_dir=existing_pool,
            rpm_dirs=[new_rpm_dir],
            sign_rpms=True,
        )
        assert summary["rpm"]["rpm_count"] == 2
        assert summary["rpm"]["signed_new_rpm_count"] == 1

        # Historical RPM MUST remain byte-for-byte identical (CDN immutable!)
        out_hist = out_dir / "rpm" / "packages" / hist_rpm.name
        assert hashlib.sha256(out_hist.read_bytes()).hexdigest() == hist_sha256
        assert b"SIGNED_MARKER" not in out_hist.read_bytes()

        # New RPM WAS signed and passphrase file was shredded/deleted
        out_new = out_dir / "rpm" / "packages" / new_rpm.name
        assert out_new.read_bytes().endswith(b"SIGNED_MARKER")
        logged = log_file.read_text("utf-8").strip().splitlines()
        assert len(logged) == 1
        signed_name, pp_recorded = logged[0].split("|", 1)
        assert signed_name == new_rpm.name
        assert not Path(pp_recorded).exists()

        # Post-sign rpmkeys failure MUST fail closed
        rpmkeys_fail_flag.write_text("fail", encoding="utf-8")
        with pytest.raises(bpr.RepoBuildError, match="Post-sign RPM signature verification failed"):
            bpr.build_repositories(
                out_dir=tmp_path / "repo-fail",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                rpm_dirs=[new_rpm_dir],
                sign_rpms=True,
            )
    finally:
        bpr.shutil.which = orig_which


def test_deb_zstd_streaming_bomb_duplicate_data_and_extended_ar_rejections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W2-C3 + F-04: Bound control.tar.zst streaming output on both stdlib zstd (Py3.14+) and CLI fallback."""
    # 1a. Genuine Zstandard bomb (> MAX_DECOMPRESSED_TAR_BYTES) must fail closed on active backend (Py3.14+ or zstd CLI)
    raw_bomb = b"\x00" * (bpr.MAX_DECOMPRESSED_TAR_BYTES + 2 * 1024 * 1024)
    try:
        _stdlib_zstd: Any = importlib.import_module("compression.zstd")
    except ImportError:
        _stdlib_zstd = None

    real_zst_bomb: bytes | None = None
    if _stdlib_zstd is not None:
        real_zst_bomb = _stdlib_zstd.compress(raw_bomb)
    else:
        real_zstd_bin = shutil.which("zstd")
        if real_zstd_bin:
            comp = subprocess.run(
                [real_zstd_bin, "-q", "-c"],
                input=raw_bomb,
                capture_output=True,
                check=False,
            )
            assert comp.returncode == 0, comp.stderr.decode("utf-8", "replace")
            real_zst_bomb = comp.stdout

    if real_zst_bomb is not None:
        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            bpr._decompress_control_tar("control.tar.zst", real_zst_bomb)

        bomb_deb = tmp_path / "zstbomb_2.1.0_amd64.deb"
        bomb_deb.write_bytes(
            b"!<arch>\n"
            + _ar_member("debian-binary", b"2.0\n")
            + _ar_member("control.tar.zst", real_zst_bomb)
            + _ar_member("data.tar.gz", gzip.compress(b"", mtime=0))
        )
        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            bpr.parse_deb_control_fields(bomb_deb)

    # 1b. On Python 3.14+, invalid Zstd bytes fail closed in stdlib ZstdFile without falling back to CLI zstd
    if _stdlib_zstd is not None:
        cli_invoked: list[str] = []
        orig_which_check = bpr.shutil.which

        def _forbid_cli(cmd: str, *a: Any, **k: Any) -> str | None:
            if cmd == "zstd":
                cli_invoked.append(cmd)
            return orig_which_check(cmd, *a, **k)

        monkeypatch.setattr(bpr.shutil, "which", _forbid_cli)
        with pytest.raises(ValueError, match="Failed to decompress control.tar.zst"):
            bpr._decompress_control_tar("control.tar.zst", b"fake-zst-input")
        assert cli_invoked == [], "Stdlib compression.zstd error must fail closed without CLI fallback"
        monkeypatch.setattr(bpr.shutil, "which", orig_which_check)

    # 1c. Boundary checks: empty payload, exact MAX_DECOMPRESSED_TAR_BYTES, MAX+1, and already-exited proc reap
    with pytest.raises(ValueError, match="empty archive payload"):
        bpr._decompress_control_tar("control.tar.zst", b"")

    exact_limit_script = tmp_path / "exact-limit-zstd"
    exact_limit_script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.stdout.buffer.write(b'B' * {bpr.MAX_DECOMPRESSED_TAR_BYTES})\n"
        "sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    os.chmod(exact_limit_script, 0o755)
    over_by_one_script = tmp_path / "over-one-zstd"
    over_by_one_script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"sys.stdout.buffer.write(b'B' * {bpr.MAX_DECOMPRESSED_TAR_BYTES + 1})\n"
        "sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    os.chmod(over_by_one_script, 0o755)

    if "compression" not in sys.modules:
        fake_compression_pkg = types.ModuleType("compression")
        setattr(fake_compression_pkg, "zstd", types.ModuleType("compression.zstd"))
        monkeypatch.setitem(sys.modules, "compression", fake_compression_pkg)
    monkeypatch.setitem(sys.modules, "compression.zstd", None)
    assert bpr._load_stdlib_zstd() is None
    orig_which = bpr.shutil.which
    monkeypatch.setattr(bpr.shutil, "which", lambda cmd, *a, **k: str(exact_limit_script) if cmd == "zstd" else orig_which(cmd, *a, **k))
    exact_out = bpr._decompress_control_tar("control.tar.zst", b"valid-nonempty-marker")
    assert len(exact_out) == bpr.MAX_DECOMPRESSED_TAR_BYTES

    monkeypatch.setattr(bpr.shutil, "which", lambda cmd, *a, **k: str(over_by_one_script) if cmd == "zstd" else orig_which(cmd, *a, **k))
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        bpr._decompress_control_tar("control.tar.zst", b"valid-nonempty-marker")

    # 1d. Streaming zstd CLI fallback bomb fails closed and reaps child process across ALL Python versions (3.11-3.14)
    fake_zstd = tmp_path / "fake-zstd"
    fake_zstd.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "chunk = b'A' * (1024 * 1024)\n"
        "for _ in range(32):\n"
        "    try:\n"
        "        sys.stdout.buffer.write(chunk)\n"
        "        sys.stdout.buffer.flush()\n"
        "    except BrokenPipeError:\n"
        "        break\n",
        encoding="utf-8",
    )
    os.chmod(fake_zstd, 0o755)
    spawned_procs: list[subprocess.Popen[bytes]] = []
    orig_popen = bpr.subprocess.Popen

    def _tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        proc = orig_popen(*args, **kwargs)
        spawned_procs.append(proc)
        return proc

    monkeypatch.setattr(bpr.shutil, "which", lambda cmd, *a, **k: str(fake_zstd) if cmd == "zstd" else orig_which(cmd, *a, **k))
    monkeypatch.setattr(bpr.subprocess, "Popen", _tracking_popen)
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        bpr._decompress_control_tar("control.tar.zst", b"fake-zst-input")
    assert spawned_procs and spawned_procs[-1].poll() is not None, "zstd CLI child process must be killed and reaped"

    # 2. Duplicate data.tar.gz rejected fail-closed
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w") as tf:
        payload = b"Package: vulnparse-pin\nVersion: 2.1.0\nArchitecture: amd64\n"
        ti = tarfile.TarInfo(name="./control")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    ctrl_gz = gzip.compress(ctrl_buf.getvalue(), mtime=0)
    empty_gz = gzip.compress(b"", mtime=0)

    dup_data_deb = tmp_path / "dupdata_2.1.0_amd64.deb"
    dup_data_deb.write_bytes(
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", ctrl_gz)
        + _ar_member("data.tar.gz", empty_gz)
        + _ar_member("data.tar.xz", b"extra")
    )
    with pytest.raises(ValueError, match="Duplicate data archive"):
        bpr.parse_deb_control_fields(dup_data_deb)

    # 3. Duplicate debian-binary rejected fail-closed
    dup_ver_deb = tmp_path / "dupver_2.1.0_amd64.deb"
    dup_ver_deb.write_bytes(
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", ctrl_gz)
        + _ar_member("data.tar.gz", empty_gz)
    )
    with pytest.raises(ValueError, match="Duplicate debian-binary"):
        bpr.parse_deb_control_fields(dup_ver_deb)

    # 4. GNU (//) and BSD (#1/20) extended ar member names rejected fail-closed
    for ext_name in ("//", "/0", "#1/20"):
        ext_deb = tmp_path / f"ext_{abs(hash(ext_name))}_2.1.0_amd64.deb"
        ext_deb.write_bytes(
            b"!<arch>\n"
            + _ar_member("debian-binary", b"2.0\n")
            + _ar_member(ext_name, b"long-name-table")
            + _ar_member("control.tar.gz", ctrl_gz)
            + _ar_member("data.tar.gz", empty_gz)
        )
        with pytest.raises(ValueError, match="extended ar member name"):
            bpr.parse_deb_control_fields(ext_deb)


# ---------------------------------------------------------------------------
# PILLAR 1, 2, 4: R2 SigV4 Client + Atomic Two-Phase Upload + Fail-Closed Abort
# ---------------------------------------------------------------------------


def test_r2_sync_sigv4_two_phase_order_cache_control_and_pagination(tmp_path: Path) -> None:
    """Verify SigV4 headers, Phase A before Phase B order, Cache-Control, unchanged skip, and paginated download."""
    account_id = "0123456789abcdef0123456789abcdef"
    bucket = "vpp-packages"
    state = _MockR2State(bucket=bucket)
    state.list_page_size = 2

    # Pre-seed an identical .deb in mock R2 so Phase A verifies skip-if-unchanged
    repo_dir = tmp_path / "repo"
    deb_existing_bytes = b"existing-deb-content"
    deb_existing = repo_dir / "apt" / "pool" / "main" / "v" / "vulnparse-pin" / "vulnparse-pin_2.0.0_amd64.deb"
    deb_existing.parent.mkdir(parents=True, exist_ok=True)
    deb_existing.write_bytes(deb_existing_bytes)
    state.objects["apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.0.0_amd64.deb"] = {
        "data": deb_existing_bytes,
        "etag": hashlib.md5(deb_existing_bytes).hexdigest(),
        "content_type": "application/vnd.debian.binary-package",
        "cache_control": r2.IMMUTABLE_CACHE_CONTROL,
    }

    # New .deb + .rpm + metadata + gpg.key
    deb_new = repo_dir / "apt" / "pool" / "main" / "v" / "vulnparse-pin" / "vulnparse-pin_2.1.0_amd64.deb"
    deb_new.write_bytes(b"new-deb-content")
    rpm_new = repo_dir / "rpm" / "packages" / "vulnparse-pin-2.1.0.x86_64.rpm"
    rpm_new.parent.mkdir(parents=True, exist_ok=True)
    rpm_new.write_bytes(b"\xed\xab\xee\xdbnew-rpm-content")
    (repo_dir / "apt" / "dists" / "stable" / "main" / "binary-amd64").mkdir(parents=True, exist_ok=True)
    (repo_dir / "apt" / "dists" / "stable" / "main" / "binary-amd64" / "Packages").write_text("Package: vpp\n", "utf-8")
    (repo_dir / "apt" / "dists" / "stable" / "InRelease").write_text("SIGNED", "utf-8")
    (repo_dir / "gpg.key").write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "utf-8")

    server, _, endpoint = _start_mock_r2_server(state)
    try:
        cfg = r2.R2Config(
            account_id=account_id,
            bucket=bucket,
            access_key_id="AKIA_TEST_KEY",
            secret_access_key="SECRET_TEST_KEY",
            endpoint_url=endpoint,
            allow_insecure_loopback=True,
        )
        client = r2.R2Client(cfg)
        result = client.publish_repo_dir(repo_dir)

        assert result["phase_a_skipped"] == ["apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.0.0_amd64.deb"]
        assert sorted(result["phase_a_uploaded"]) == [
            "apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb",
            "rpm/packages/vulnparse-pin-2.1.0.x86_64.rpm",
        ]
        assert "apt/dists/stable/InRelease" in result["phase_b_uploaded"]
        assert "gpg.key" in result["phase_b_uploaded"]

        # Verify EVERY request carried valid AWS SigV4 Authorization + x-amz-content-sha256 + x-amz-date
        for req in state.requests:
            hdrs = req["headers"]
            auth = hdrs.get("authorization", "")
            assert auth.startswith("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/")
            assert "/auto/s3/aws4_request, SignedHeaders=" in auth
            assert ", Signature=" in auth
            assert re.match(r"^[0-9a-f]{64}$", hdrs.get("x-amz-content-sha256", ""))
            assert re.match(r"^[0-9]{8}T[0-9]{6}Z$", hdrs.get("x-amz-date", ""))

        # Verify STRICT Phase A before Phase B upload order
        put_paths = [req["path"] for req in state.requests if req["method"] == "PUT"]
        phase_a_indices = [i for i, p in enumerate(put_paths) if p.endswith((".deb", ".rpm"))]
        phase_b_indices = [i for i, p in enumerate(put_paths) if not p.endswith((".deb", ".rpm"))]
        assert phase_a_indices and phase_b_indices
        assert max(phase_a_indices) < min(phase_b_indices), f"Phase B ran before Phase A finished: {put_paths}"

        # Verify InRelease uploaded AFTER Packages
        idx_packages = put_paths.index(f"/{bucket}/apt/dists/stable/main/binary-amd64/Packages")
        idx_inrelease = put_paths.index(f"/{bucket}/apt/dists/stable/InRelease")
        assert idx_packages < idx_inrelease

        # Verify Cache-Control headers
        assert (
            state.objects["apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb"]["cache_control"]
            == "public, max-age=31536000, immutable"
        )
        assert (
            state.objects["rpm/packages/vulnparse-pin-2.1.0.x86_64.rpm"]["cache_control"]
            == "public, max-age=31536000, immutable"
        )
        assert (
            state.objects["apt/dists/stable/InRelease"]["cache_control"]
            == "public, max-age=0, must-revalidate"
        )
        assert state.objects["gpg.key"]["cache_control"] == "public, max-age=0, must-revalidate"

        # Verify paginated download_prefix restores objects safely confined inside dest_dir
        dl_dir = tmp_path / "downloaded"
        downloaded = client.download_prefix("apt/pool/", dl_dir)
        assert len(downloaded) == 2
        assert (dl_dir / "apt" / "pool" / "main" / "v" / "vulnparse-pin" / "vulnparse-pin_2.1.0_amd64.deb").read_bytes() == b"new-deb-content"
    finally:
        server.shutdown()
        server.server_close()


def test_r2_sync_phase_a_http_500_aborts_before_any_phase_b_upload(tmp_path: Path) -> None:
    """If ANY Phase A .deb upload fails with HTTP 500, ZERO Phase B metadata PUTs may execute."""
    account_id = "fedcba9876543210fedcba9876543210"
    bucket = "vpp-packages"
    state = _MockR2State(bucket=bucket)
    failing_key = "apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb"
    state.fail_put_keys[failing_key] = 500

    repo_dir = tmp_path / "repo"
    deb_file = repo_dir / failing_key
    deb_file.parent.mkdir(parents=True, exist_ok=True)
    deb_file.write_bytes(b"broken-upload")
    (repo_dir / "apt" / "dists" / "stable").mkdir(parents=True, exist_ok=True)
    (repo_dir / "apt" / "dists" / "stable" / "InRelease").write_text("MUST NOT UPLOAD", "utf-8")
    (repo_dir / "gpg.key").write_text("MUST NOT UPLOAD", "utf-8")

    server, _, endpoint = _start_mock_r2_server(state)
    try:
        client = r2.R2Client(
            r2.R2Config(
                account_id=account_id,
                bucket=bucket,
                access_key_id="AKIA_TEST",
                secret_access_key="SECRET_TEST",
                endpoint_url=endpoint,
                allow_insecure_loopback=True,
            )
        )
        with pytest.raises(r2.R2SyncError, match="HTTP 500"):
            client.publish_repo_dir(repo_dir)

        put_paths = [req["path"] for req in state.requests if req["method"] == "PUT"]
        assert put_paths == [f"/{bucket}/{failing_key}"]
        assert "apt/dists/stable/InRelease" not in state.objects
        assert "gpg.key" not in state.objects
    finally:
        server.shutdown()
        server.server_close()


def test_r2_sync_adversarial_validation_and_traversal_rejections(tmp_path: Path) -> None:
    """Reject spoofed account IDs, non-loopback endpoints, path-traversal keys, and XXE XML."""
    valid_acct = "0123456789abcdef0123456789abcdef"

    # Invalid account IDs (host injection / uppercase / wrong length)
    for bad_acct in ("evil.com#", "0123456789ABCDEF0123456789ABCDEF", "short", f"{valid_acct}.evil.com"):
        with pytest.raises(ValueError, match="account_id"):
            r2.R2Config(account_id=bad_acct, bucket="vpp-packages", access_key_id="k", secret_access_key="s")

    # Non-loopback or disallowed custom endpoints
    with pytest.raises(ValueError, match="Custom endpoint_url is forbidden"):
        r2.R2Config(
            account_id=valid_acct,
            bucket="vpp-packages",
            access_key_id="k",
            secret_access_key="s",
            endpoint_url="http://127.0.0.1:9999",
            allow_insecure_loopback=False,
        )
    for bad_ep in ("http://10.0.0.1:8080", "https://evil.com", "http://localhost:8080", "http://127.0.0.1:8080/sub"):
        with pytest.raises(ValueError, match="127.0.0.1"):
            r2.R2Config(
                account_id=valid_acct,
                bucket="vpp-packages",
                access_key_id="k",
                secret_access_key="s",
                endpoint_url=bad_ep,
                allow_insecure_loopback=True,
            )

    # Path traversal S3 keys rejected directly AND via remote XML response
    for bad_key in ("../../etc/passwd", "/etc/passwd", "apt/pool/../../evil.deb", "apt\\evil.deb", ""):
        with pytest.raises(ValueError):
            r2.validate_object_key(bad_key)

    state = _MockR2State(bucket="vpp-packages")
    server, _, endpoint = _start_mock_r2_server(state)
    try:
        client = r2.R2Client(
            r2.R2Config(
                account_id=valid_acct,
                bucket="vpp-packages",
                access_key_id="k",
                secret_access_key="s",
                endpoint_url=endpoint,
                allow_insecure_loopback=True,
            )
        )
        state.override_list_xml = (
            '<?xml version="1.0"?>'
            "<ListBucketResult><IsTruncated>false</IsTruncated>"
            "<Contents><Key>../../etc/passwd</Key><ETag>\"abc\"</ETag><Size>4</Size></Contents>"
            "</ListBucketResult>"
        )
        with pytest.raises(ValueError, match="traversal"):
            client.list_objects("apt/pool/")

        state.override_list_xml = (
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
        )
        with pytest.raises(r2.R2SyncError, match="DOCTYPE"):
            client.list_objects("apt/pool/")

        # Empty repo dir fails closed
        empty_repo = tmp_path / "empty-repo"
        empty_repo.mkdir()
        with pytest.raises(ValueError, match="empty repository directory"):
            client.publish_repo_dir(empty_repo)

        # HTTP 403 on Phase A HEAD fails closed BEFORE Phase B
        state.override_list_xml = None
        state.fail_head_keys["apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb"] = 403
        bad_head_repo = tmp_path / "bad-head-repo"
        (bad_head_repo / "apt" / "pool" / "main" / "v" / "vulnparse-pin").mkdir(parents=True)
        (bad_head_repo / "apt" / "pool" / "main" / "v" / "vulnparse-pin" / "vulnparse-pin_2.1.0_amd64.deb").write_bytes(b"deb")
        (bad_head_repo / "gpg.key").write_text("KEY", encoding="utf-8")
        with pytest.raises(r2.R2SyncError, match="HTTP 403"):
            client.publish_repo_dir(bad_head_repo)
        assert "gpg.key" not in state.objects

        # MD5/ETag corruption on download fails closed
        state.objects["apt/pool/corrupt.deb"] = {
            "data": b"tampered-bytes",
            "etag": "0" * 32,
            "content_type": "application/vnd.debian.binary-package",
            "cache_control": r2.IMMUTABLE_CACHE_CONTROL,
        }
        with pytest.raises(r2.R2SyncError, match="MD5/ETag integrity mismatch"):
            client.download_prefix("apt/pool/corrupt.deb", tmp_path / "dl-corrupt")
    finally:
        server.shutdown()
        server.server_close()

    # CRLF header injection in R2 credentials fails closed
    with pytest.raises(ValueError, match="Control characters"):
        r2.R2Config(
            account_id=valid_acct,
            bucket="vpp-packages",
            access_key_id="AKIA\r\nX-Injected: 1",
            secret_access_key="secret",
        )

    # Production HTTPS config enforces TLS 1.3 and exact R2 hostname
    import ssl as _ssl

    prod_client = r2.R2Client(
        r2.R2Config(
            account_id=valid_acct,
            bucket="vpp-packages",
            access_key_id="AKIA_PROD",
            secret_access_key="SECRET_PROD",
        )
    )
    assert prod_client._host == f"{valid_acct}.r2.cloudflarestorage.com"
    assert prod_client._ssl_context is not None
    assert prod_client._ssl_context.minimum_version == _ssl.TLSVersion.TLSv1_3


def test_r2_sync_sigv4_cryptographic_verification_empty_file_and_symlink_rejection(tmp_path: Path) -> None:
    """Verify exact HMAC-SHA256 SigV4 signature determinism, 0-byte Packages upload, empty bucket download, and symlink rejection."""
    from datetime import datetime, timezone

    # Deterministic SigV4 test vector check (exact signature reproducibility)
    fixed_time = datetime(2026, 12, 4, 5, 37, 52, tzinfo=timezone.utc)
    h1 = r2.sign_aws_v4(
        method="PUT",
        raw_path="/vpp-packages/apt/dists/stable/main/binary-arm64/Packages",
        query_params=None,
        host_header="0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com",
        access_key_id="AKIA_FIXED",
        secret_access_key="SECRET_FIXED",
        payload=b"",
        extra_headers={
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": r2.METADATA_CACHE_CONTROL,
        },
        now=fixed_time,
    )
    h2 = r2.sign_aws_v4(
        method="PUT",
        raw_path="/vpp-packages/apt/dists/stable/main/binary-arm64/Packages",
        query_params=None,
        host_header="0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com",
        access_key_id="AKIA_FIXED",
        secret_access_key="SECRET_FIXED",
        payload=b"",
        extra_headers={
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": r2.METADATA_CACHE_CONTROL,
        },
        now=fixed_time,
    )
    assert h1["Authorization"] == h2["Authorization"]
    assert h1["x-amz-content-sha256"] == hashlib.sha256(b"").hexdigest()
    assert "cache-control;content-type;host;x-amz-content-sha256;x-amz-date" in h1["Authorization"]

    # Empty bucket download_prefix (first-ever release) + 0-byte Packages PUT + symlink in repo_dir rejection
    account_id = "0123456789abcdef0123456789abcdef"
    bucket = "vpp-packages"
    state = _MockR2State(bucket=bucket)
    server, _, endpoint = _start_mock_r2_server(state)
    try:
        client = r2.R2Client(
            r2.R2Config(
                account_id=account_id,
                bucket=bucket,
                access_key_id="AKIA_FIXED",
                secret_access_key="SECRET_FIXED",
                endpoint_url=endpoint,
                allow_insecure_loopback=True,
            )
        )
        assert client.download_prefix("apt/pool/", tmp_path / "empty-pool") == []

        # 0-byte Packages file uploads cleanly in Phase B
        zero_repo = tmp_path / "zero-repo"
        (zero_repo / "apt" / "dists" / "stable" / "main" / "binary-arm64").mkdir(parents=True)
        (zero_repo / "apt" / "dists" / "stable" / "main" / "binary-arm64" / "Packages").write_bytes(b"")
        pub_res = client.publish_repo_dir(zero_repo)
        assert pub_res["phase_b_uploaded"] == ["apt/dists/stable/main/binary-arm64/Packages"]
        assert state.objects["apt/dists/stable/main/binary-arm64/Packages"]["data"] == b""

        # Symlink inside repo_dir fails closed BEFORE sending any request
        sym_repo = tmp_path / "sym-repo"
        sym_repo.mkdir()
        (sym_repo / "gpg.key").symlink_to("/etc/passwd")
        req_before = len(state.requests)
        with pytest.raises(ValueError, match="Symlink"):
            client.publish_repo_dir(sym_repo)
        assert len(state.requests) == req_before
    finally:
        server.shutdown()
        server.server_close()


def test_r2_phase_b_atomic_ordering_transient_retry_non_utf8_folder_markers_and_multipart_etag(
    tmp_path: Path,
) -> None:
    """W2-C2 & W2-C3: Verify InRelease-last order, 503/429 retry, non-UTF-8 error, 0-byte folder markers, and multipart ETags."""
    account_id = "0123456789abcdef0123456789abcdef"
    bucket = "vpp-packages"
    state = _MockR2State(bucket=bucket)

    repo_dir = tmp_path / "full-repo"
    (repo_dir / "apt" / "dists" / "stable" / "main" / "binary-amd64").mkdir(parents=True)
    (repo_dir / "apt" / "dists" / "stable" / "main" / "binary-amd64" / "Packages").write_text("P", "utf-8")
    (repo_dir / "apt" / "dists" / "stable" / "Release").write_text("R", "utf-8")
    (repo_dir / "apt" / "dists" / "stable" / "Release.gpg").write_text("RG", "utf-8")
    (repo_dir / "apt" / "dists" / "stable" / "InRelease").write_text("IR", "utf-8")
    (repo_dir / "rpm" / "repodata").mkdir(parents=True)
    (repo_dir / "rpm" / "repodata" / "primary.xml.gz").write_bytes(b"prim")
    (repo_dir / "rpm" / "repodata" / "repomd.xml").write_text("<repomd/>", "utf-8")
    (repo_dir / "rpm" / "repodata" / "repomd.xml.asc").write_text("ASC", "utf-8")
    (repo_dir / "gpg.key").write_text("KEY", "utf-8")

    # Inject transient 503 then 429 on InRelease PUT; must recover cleanly on attempt 3
    state.transient_put_errors["apt/dists/stable/InRelease"] = [503, 429]

    server, _, endpoint = _start_mock_r2_server(state)
    try:
        client = r2.R2Client(
            r2.R2Config(
                account_id=account_id,
                bucket=bucket,
                access_key_id="AKIA_TEST",
                secret_access_key="SECRET_TEST",
                endpoint_url=endpoint,
                allow_insecure_loopback=True,
                max_retries=2,
            )
        )
        res = client.publish_repo_dir(repo_dir)
        uploaded = res["phase_b_uploaded"]
        assert uploaded.index("apt/dists/stable/main/binary-amd64/Packages") < uploaded.index("apt/dists/stable/Release.gpg")
        assert uploaded.index("apt/dists/stable/Release.gpg") < uploaded.index("apt/dists/stable/Release")
        assert uploaded.index("apt/dists/stable/Release") < uploaded.index("apt/dists/stable/InRelease")
        assert uploaded[-1] == "apt/dists/stable/InRelease"
        assert uploaded.index("rpm/repodata/primary.xml.gz") < uploaded.index("rpm/repodata/repomd.xml.asc")
        assert uploaded.index("rpm/repodata/repomd.xml.asc") < uploaded.index("rpm/repodata/repomd.xml")
        assert uploaded.index("rpm/repodata/repomd.xml") < uploaded.index("apt/dists/stable/InRelease")

        # 0-byte R2 dashboard folder placeholder skipped cleanly + multipart ETag downloaded safely
        mp_payload = b"multipart-deb-data"
        state.objects["apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb"] = {
            "data": mp_payload,
            "etag": "0123456789abcdef0123456789abcdef-2",
            "content_type": "application/vnd.debian.binary-package",
            "cache_control": r2.IMMUTABLE_CACHE_CONTROL,
        }
        state.override_list_xml = (
            '<?xml version="1.0"?>'
            "<ListBucketResult><IsTruncated>false</IsTruncated>"
            "<Contents><Key>apt/pool/</Key><ETag>\"d41d8cd98f00b204e9800998ecf8427e\"</ETag><Size>0</Size></Contents>"
            "<Contents><Key>apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb</Key>"
            f'<ETag>"0123456789abcdef0123456789abcdef-2"</ETag><Size>{len(mp_payload)}</Size></Contents>'
            "</ListBucketResult>"
        )
        dl_files = client.download_prefix("apt/pool/", tmp_path / "dl-mp")
        assert len(dl_files) == 1
        assert dl_files[0].read_bytes() == mp_payload

        # Traversal 0-byte placeholder and non-zero trailing-slash object still fail closed
        state.override_list_xml = (
            '<?xml version="1.0"?>'
            "<ListBucketResult><IsTruncated>false</IsTruncated>"
            "<Contents><Key>apt/../</Key><ETag>\"abc\"</ETag><Size>0</Size></Contents>"
            "</ListBucketResult>"
        )
        with pytest.raises(ValueError, match="traversal"):
            client.list_objects("apt/")

        state.override_list_xml = (
            '<?xml version="1.0"?>'
            "<ListBucketResult><IsTruncated>false</IsTruncated>"
            "<Contents><Key>apt/pool/</Key><ETag>\"abc\"</ETag><Size>5</Size></Contents>"
            "</ListBucketResult>"
        )
        with pytest.raises(ValueError, match="Invalid R2 object key"):
            client.list_objects("apt/")

        # Non-UTF-8 ListObjectsV2 body raises R2SyncError fail-closed
        state.override_list_xml = None
        state.override_list_bytes = b"\xff\xfe\xfd"
        with pytest.raises(r2.R2SyncError, match="Non-UTF-8"):
            client.list_objects("apt/")
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# PILLAR 1, 2, 4: Homebrew Bottle Packaging & Formula Rendering
# ---------------------------------------------------------------------------


def test_homebrew_bottle_tarball_layout_and_formula_render(tmp_path: Path) -> None:
    """Verify Homebrew bottle tarball layout, deterministic gzip, wrapper permissions, and valid Ruby formula."""
    libexec = tmp_path / "libexec"
    site_pkgs = libexec / "site-packages"
    dist_info = site_pkgs / "vulnparse_pin-2.1.0.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: VulnParse-Pin\nVersion: 2.1.0\nLicense-Expression: Apache-2.0\n\nBody mentions GPL safely.\n",
        encoding="utf-8",
    )
    (site_pkgs / "vulnparse_pin").mkdir()
    (site_pkgs / "vulnparse_pin" / "__init__.py").write_text('__version__ = "2.1.0"\n', encoding="utf-8")

    assets_dir = _create_dummy_cli_assets(tmp_path / "cli-assets")
    out_dir = tmp_path / "bottles"
    meta_out = tmp_path / "meta" / "bottle-arm64_sequoia.json"

    res = hb.build_bottle_tarball(
        version="2.1.0",
        bottle_tag="arm64_sequoia",
        libexec_dir=libexec,
        out_dir=out_dir,
        cli_assets_dir=assets_dir,
        repo_root=REPO_ROOT,
        metadata_out=meta_out,
    )
    bottle_path = Path(res["path"])
    assert bottle_path.name == "vulnparse-pin-2.1.0.arm64_sequoia.bottle.tar.gz"
    assert re.match(r"^[0-9a-f]{64}$", res["sha256"])
    assert bottle_path.read_bytes()[4:8] == b"\x00\x00\x00\x00"  # deterministic gzip mtime=0
    assert json.loads(meta_out.read_text("utf-8"))["sha256"] == res["sha256"]

    with tarfile.open(bottle_path, mode="r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        expected_paths = [
            "vulnparse-pin/2.1.0/bin/vpp",
            "vulnparse-pin/2.1.0/bin/vulnparse-pin",
            "vulnparse-pin/2.1.0/libexec/_vpp_launcher.py",
            "vulnparse-pin/2.1.0/libexec/site-packages/vulnparse_pin/__init__.py",
            "vulnparse-pin/2.1.0/share/man/man1/vpp.1",
            "vulnparse-pin/2.1.0/share/man/man1/vulnparse-pin.1",
            "vulnparse-pin/2.1.0/etc/bash_completion.d/vpp",
            "vulnparse-pin/2.1.0/etc/bash_completion.d/vulnparse-pin",
            "vulnparse-pin/2.1.0/share/zsh/site-functions/_vpp",
            "vulnparse-pin/2.1.0/share/fish/vendor_completions.d/vpp.fish",
            "vulnparse-pin/2.1.0/LICENSE",
            "vulnparse-pin/2.1.0/NOTICE",
            "vulnparse-pin/2.1.0/INSTALL_RECEIPT.json",
        ]
        for ep in expected_paths:
            assert ep in members, f"Missing expected bottle member: {ep}"
        assert members["vulnparse-pin/2.1.0/bin/vpp"].mode == 0o755
        assert members["vulnparse-pin/2.1.0/bin/vulnparse-pin"].mode == 0o755
        receipt_data = json.loads(
            tf.extractfile("vulnparse-pin/2.1.0/INSTALL_RECEIPT.json").read().decode("utf-8")
        )
        assert receipt_data["source"]["tap"] == "qt-ashley/tap-vpp"

    # Render formula and validate structure (+ ruby -c when ruby is installed)
    sha_sdist = "a" * 64
    sha_mac = res["sha256"]
    sha_lin_x64 = "b" * 64
    sha_lin_arm = "c" * 64
    formula_rb = hb.render_formula(
        version="2.1.0",
        sdist_url="https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v2.1.0/vulnparse_pin-2.1.0.tar.gz",
        sdist_sha256=sha_sdist,
        bottle_sha256s={
            "arm64_sequoia": sha_mac,
            "x86_64_linux": sha_lin_x64,
            "arm64_linux": sha_lin_arm,
        },
    )
    assert "class VulnparsePin < Formula" in formula_rb
    assert 'license "Apache-2.0"' in formula_rb
    assert 'depends_on "python@3.12"' in formula_rb
    assert 'root_url "https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v2.1.0"' in formula_rb
    assert f'sha256 cellar: :any_skip_relocation, arm64_sequoia: "{sha_mac}"' in formula_rb
    assert f'sha256 cellar: :any_skip_relocation, x86_64_linux: "{sha_lin_x64}"' in formula_rb
    assert f'sha256 cellar: :any_skip_relocation, arm64_linux: "{sha_lin_arm}"' in formula_rb
    assert 'system bin/"vpp", "verify", testpath/"demo_out/runmanifest.json"' in formula_rb
    assert 'exec "#{libexec}/bin/python" -I "#{libexec}/bin/#{cmd}" "$@"' in formula_rb
    assert 'bash_completion.install assets_dir/"vpp.bash" => "vpp"' in formula_rb
    assert 'bash_completion.install assets_dir/"vulnparse-pin.bash" => "vulnparse-pin"' in formula_rb
    assert "__" not in formula_rb

    ruby_bin = shutil.which("ruby")
    if ruby_bin:
        rb_file = tmp_path / "vulnparse-pin.rb"
        rb_file.write_text(formula_rb, encoding="utf-8")
        chk = subprocess.run([ruby_bin, "-c", str(rb_file)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"ruby -c failed: {chk.stderr}"


def test_homebrew_bottle_lazy_cli_assets_and_symlinked_wrapper_execution(tmp_path: Path) -> None:
    """Test real lazy integration with generate_cli_assets.py and live execution of extracted bin/vpp via symlink."""
    libexec = tmp_path / "libexec"
    dist_info = libexec / "site-packages" / "vulnparse_pin-2.1.0.dist-info"
    dist_info.mkdir(parents=True)
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: VulnParse-Pin\nVersion: 2.1.0\nLicense-Expression: Apache-2.0\n",
        encoding="utf-8",
    )
    site_pkgs = libexec / "site-packages" / "vulnparse_pin"
    site_pkgs.mkdir(parents=True)
    (site_pkgs / "__init__.py").write_text('__version__ = "2.1.0"\n', encoding="utf-8")
    (site_pkgs / "main.py").write_text(
        "import sys\n"
        "def main():\n"
        "    print(f'PROG={sys.argv[0]} ARGS={sys.argv[1:]}')\n"
        "    return 0\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "bottles"
    res = hb.build_bottle_tarball(
        version="2.1.0",
        bottle_tag="x86_64_linux",
        libexec_dir=libexec,
        out_dir=out_dir,
        cli_assets_dir=None,  # Lazy import of Worker 1's packaging/generate_cli_assets.py
        repo_root=REPO_ROOT,
    )
    bottle_path = Path(res["path"])

    # Simulate Homebrew Cellar + symlinked bin layout
    fake_brew = tmp_path / "fake-homebrew"
    cellar = fake_brew / "Cellar"
    cellar.mkdir(parents=True)
    with tarfile.open(bottle_path, mode="r:gz") as tf:
        tf.extractall(cellar, filter="data")

    # Verify real generated CLI assets are present and non-empty
    vpp_man = (cellar / "vulnparse-pin" / "2.1.0" / "share" / "man" / "man1" / "vpp.1").read_text("utf-8")
    assert ".TH" in vpp_man and "2.1.0" in vpp_man

    brew_bin = fake_brew / "bin"
    brew_bin.mkdir()
    vpp_link = brew_bin / "vpp"
    vpp_link.symlink_to("../Cellar/vulnparse-pin/2.1.0/bin/vpp")
    long_link = brew_bin / "vulnparse-pin"
    long_link.symlink_to("../Cellar/vulnparse-pin/2.1.0/bin/vulnparse-pin")

    # Populate Homebrew Cellar/opt python@3.12 layout and scrub ambient python3.12 + HOMEBREW_PREFIX
    # so this test exercises real BREW_PREFIX/opt/python@3.12 resolution deterministically on Python 3.11-3.14.
    opt_py_bin = fake_brew / "opt" / "python@3.12" / "bin"
    opt_py_bin.mkdir(parents=True)
    opt_py312 = opt_py_bin / "python3.12"
    opt_py312.symlink_to(Path(sys.executable).resolve())

    minimal_path_dir = tmp_path / "minimal-posix-bin"
    minimal_path_dir.mkdir()
    for tool_name in ("dirname", "readlink"):
        tool_path = shutil.which(tool_name)
        assert tool_path is not None, f"POSIX utility {tool_name} required"
        (minimal_path_dir / tool_name).symlink_to(Path(tool_path).resolve())

    # Execute symlinked wrappers with hostile ambient PYTHONPATH and scrubbed PATH/HOMEBREW_PREFIX
    hostile_env = dict(os.environ)
    hostile_env.pop("HOMEBREW_PREFIX", None)
    hostile_env["PATH"] = str(minimal_path_dir)
    hostile_env["PYTHONPATH"] = "/nonexistent/evil"

    proc_vpp = subprocess.run([str(vpp_link), "--version"], capture_output=True, text=True, env=hostile_env, check=False)
    assert proc_vpp.returncode == 0, proc_vpp.stderr
    assert "PROG=vpp ARGS=['--version']" in proc_vpp.stdout

    proc_long = subprocess.run([str(long_link), "--version"], capture_output=True, text=True, env=hostile_env, check=False)
    assert proc_long.returncode == 0, proc_long.stderr
    assert "PROG=vulnparse-pin ARGS=['--version']" in proc_long.stdout

    # Removing opt/python@3.12 must fail closed (never silently fall back to ambient python3)
    opt_py312.unlink()
    proc_missing = subprocess.run([str(vpp_link), "--version"], capture_output=True, text=True, env=hostile_env, check=False)
    assert proc_missing.returncode == 1
    assert "Homebrew python@3.12 interpreter not found" in proc_missing.stderr


def test_homebrew_adversarial_injection_copyleft_and_symlink_rejections(tmp_path: Path) -> None:
    """Reject Ruby string/interpolation injection, invalid bottle tags, short SHA-256, copyleft deps, and symlinks."""
    good_sha = "0" * 64
    good_url = "https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v2.1.0/vulnparse_pin-2.1.0.tar.gz"

    # Ruby injection payloads in URL
    for bad_url in (
        'https://example.com/" ; system("id") #',
        "https://example.com/#{system('id')}.tar.gz",
        "https://example.com/a.tar.gz\nsystem('id')",
        "http://insecure.example.com/vpp.tar.gz",
    ):
        with pytest.raises(ValueError):
            hb.render_formula(
                version="2.1.0",
                sdist_url=bad_url,
                sdist_sha256=good_sha,
                bottle_sha256s={"arm64_sequoia": good_sha},
            )

    # Invalid bottle tag
    with pytest.raises(ValueError, match="Unsupported Homebrew bottle tag"):
        hb.render_formula(
            version="2.1.0",
            sdist_url=good_url,
            sdist_sha256=good_sha,
            bottle_sha256s={"x86_64_windows": good_sha},
        )

    # Short / uppercase SHA-256
    for bad_sha in ("deadbeef", "A" * 64, "g" * 64):
        with pytest.raises(ValueError, match="sha256"):
            hb.render_formula(
                version="2.1.0",
                sdist_url=good_url,
                sdist_sha256=bad_sha,
                bottle_sha256s={"arm64_sequoia": good_sha},
            )

    # Copyleft GPL dependency inside libexec fails closed (including RFC 822 folded multiline License headers)
    gpl_libexec = tmp_path / "gpl-libexec"
    gpl_meta = gpl_libexec / "site-packages" / "evil-1.0.dist-info"
    gpl_meta.mkdir(parents=True)
    (gpl_meta / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: evil\nVersion: 1.0\nLicense: GPL-3.0-only\n",
        encoding="utf-8",
    )
    assets_dir = _create_dummy_cli_assets(tmp_path / "assets")
    with pytest.raises(ValueError, match="copyleft"):
        hb.build_bottle_tarball(
            version="2.1.0",
            bottle_tag="x86_64_linux",
            libexec_dir=gpl_libexec,
            out_dir=tmp_path / "out",
            cli_assets_dir=assets_dir,
        )

    folded_libexec = tmp_path / "folded-gpl-libexec"
    folded_meta = folded_libexec / "site-packages" / "folded-1.0.dist-info"
    folded_meta.mkdir(parents=True)
    (folded_meta / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: folded\nVersion: 1.0\nLicense: Custom\n   LGPL-2.1-or-later\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="copyleft"):
        hb.audit_libexec_licenses(folded_libexec)

    # Non-license Provides-Extra / Requires-Dist containing 'format-nongpl' (e.g. jsonschema) must NOT false-positive
    nongpl_libexec = tmp_path / "nongpl-libexec"
    vpp_meta = nongpl_libexec / "site-packages" / "vulnparse_pin-2.1.0.dist-info"
    vpp_meta.mkdir(parents=True)
    (vpp_meta / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: VulnParse-Pin\nVersion: 2.1.0\nLicense-Expression: Apache-2.0\n",
        encoding="utf-8",
    )
    nongpl_meta = nongpl_libexec / "site-packages" / "jsonschema-4.26.0.dist-info"
    nongpl_meta.mkdir(parents=True)
    (nongpl_meta / "METADATA").write_text(
        'Metadata-Version: 2.4\nName: jsonschema\nVersion: 4.26.0\nLicense-Expression: MIT\n'
        'Provides-Extra: format-nongpl\nRequires-Dist: isoduration; extra == "format-nongpl"\n',
        encoding="utf-8",
    )
    assert hb.audit_libexec_licenses(nongpl_libexec) == 2

    # Symlink inside libexec fails closed
    sym_libexec = tmp_path / "sym-libexec"
    sym_libexec.mkdir()
    (sym_libexec / "escape").symlink_to("/etc/passwd")
    with pytest.raises(ValueError, match="Symlink"):
        hb.build_bottle_tarball(
            version="2.1.0",
            bottle_tag="x86_64_linux",
            libexec_dir=sym_libexec,
            out_dir=tmp_path / "out",
            cli_assets_dir=assets_dir,
        )


# ---------------------------------------------------------------------------
# PILLAR 3: Cross-Component Boundaries (Stdlib Isolation & release.yml Gates)
# ---------------------------------------------------------------------------


def test_packaging_modules_import_pure_stdlib_isolated() -> None:
    """build_pkg_repos.py, r2_sync.py, and build_homebrew_bottle.py must import with zero third-party deps."""
    probe = r"""
import sys

BLOCKED = ("boto3", "botocore", "requests", "urllib3", "ruamel", "yaml", "cryptography", "pytest", "jinja2")

class _BlockThirdParty:
    def find_spec(self, fullname, path, target=None):
        root = fullname.split(".", 1)[0]
        if root in BLOCKED:
            raise ModuleNotFoundError(f"Blocked third-party import: {fullname}")
        return None

sys.meta_path.insert(0, _BlockThirdParty())
sys.path.insert(0, sys.argv[1])

import build_pkg_repos
import r2_sync
import build_homebrew_bottle

assert hasattr(build_pkg_repos, "parse_deb_control_fields")
assert hasattr(r2_sync, "R2Client")
assert hasattr(build_homebrew_bottle, "render_formula")
print("PURE_STDLIB_PACKAGING_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(REPO_ROOT / "packaging")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Pure-stdlib check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "PURE_STDLIB_PACKAGING_OK" in proc.stdout


def test_release_workflow_phase2_jobs_and_phase1_invariants() -> None:
    """Validate release.yml jobs, DAG gating on finalize-release, SHA pins, secret isolation, and no shell expr injection."""
    wf = _YAML.load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    jobs = wf["jobs"]

    for required_job in (
        "validation-gate",
        "test-matrix",
        "build",
        "build-linux-packages",
        "build-homebrew-bottles",
        "finalize-release",
        "publish-pypi",
        "publish-ghcr",
        "publish-pkg-repos",
        "publish-homebrew-tap",
    ):
        assert required_job in jobs, f"Missing required job {required_job} in release.yml"

    # Every uses: pinned to a 40-char immutable SHA
    for job_name, job in jobs.items():
        for step in job.get("steps") or []:
            uses = step.get("uses")
            if uses:
                assert _SHA_PIN_RE.match(uses), f"release.yml:{job_name} unpinned uses: {uses}"

    # All publish jobs gate strictly on finalize-release
    for pub_job in ("publish-pypi", "publish-ghcr", "publish-pkg-repos", "publish-homebrew-tap"):
        needs = jobs[pub_job]["needs"]
        needs_list = needs if isinstance(needs, list) else [needs]
        assert "finalize-release" in needs_list, f"{pub_job} must gate on finalize-release"

    # finalize-release gates on build-linux-packages and build-homebrew-bottles, keeps strict GPG isolation
    fin = jobs["finalize-release"]
    fin_needs = fin["needs"] if isinstance(fin["needs"], list) else [fin["needs"]]
    assert "build-linux-packages" in fin_needs
    assert "build-homebrew-bottles" in fin_needs
    assert "GPG_PRIVATE_KEY" not in (fin.get("env") or {})
    assert "GPG_PASSPHRASE" not in (fin.get("env") or {})
    fin_gpg_steps = [
        s for s in fin["steps"]
        if "GPG_PRIVATE_KEY" in (s.get("env") or {}) or "GPG_PASSPHRASE" in (s.get("env") or {})
    ]
    assert len(fin_gpg_steps) == 1

    # All jobs checking out source must pin ref to immutable github.sha (prevents CodeQL cache poisoning + tag-TOCTOU)
    checkout_count = 0
    for job_name, job in jobs.items():
        for step in job.get("steps") or []:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                checkout_count += 1
                assert step["with"]["ref"] == "${{ github.sha }}"
    assert checkout_count == 8

    # Zero inline ${{ inputs.* }} or ${{ steps.* }} inside any run: block
    for job_name, job in jobs.items():
        for step in job.get("steps") or []:
            run_block = step.get("run") or ""
            assert "${{ inputs." not in run_block, f"Unsafe inputs expression in {job_name}"
            assert "${{ steps." not in run_block, f"Unsafe steps expression in {job_name}"

    # publish-pkg-repos keeps GPG secrets isolated from R2 sync steps and fails closed on partial secrets
    pkg_repo_steps = jobs["publish-pkg-repos"]["steps"]
    assert "GPG_PRIVATE_KEY" not in (jobs["publish-pkg-repos"].get("env") or {})
    r2_upload_steps = [s for s in pkg_repo_steps if "r2_sync.py publish" in (s.get("run") or "")]
    assert len(r2_upload_steps) == 1
    assert "GPG_PRIVATE_KEY" not in (r2_upload_steps[0].get("env") or {})
    gate_run = next(s["run"] for s in pkg_repo_steps if s.get("id") == "r2-gate")
    assert "r2_count < 4" in gate_run and "exit 1" in gate_run

    # publish-pkg-repos and publish-homebrew-tap serialize concurrent release publishes cleanly
    for conc_job in ("publish-pkg-repos", "publish-homebrew-tap"):
        conc = jobs[conc_job].get("concurrency")
        assert isinstance(conc, dict), f"{conc_job} missing concurrency guard"
        assert conc.get("group"), f"{conc_job} concurrency group empty"
        assert conc.get("cancel-in-progress") is False, f"{conc_job} must not cancel in-progress release publishes"

    # publish-homebrew-tap validates with ruby -c and does not embed token in clone URL
    tap_steps = jobs["publish-homebrew-tap"]["steps"]
    tap_text = "\n".join(s.get("run", "") for s in tap_steps)
    assert "ruby -c" in tap_text
    assert "GIT_ASKPASS" in tap_text
    assert "https://${HOMEBREW_TAP_TOKEN}@" not in tap_text
    assert "https://github.com/QT-Ashley/homebrew-tap-vpp.git" in tap_text

    # arm64_sequoia bottle builds on macos-15 (Sequoia), and MANIFEST.in bundles CLI generator into sdist
    bottle_matrix = jobs["build-homebrew-bottles"]["strategy"]["matrix"]["include"]
    sequoia_entries = [m for m in bottle_matrix if m.get("bottle_tag") == "arm64_sequoia"]
    assert len(sequoia_entries) == 1
    assert sequoia_entries[0]["runner"] == "macos-15"
    manifest_in = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "include packaging/generate_cli_assets.py" in manifest_in


# ---------------------------------------------------------------------------
# Pre-Release Audit Regression & Adversarial Gates (B-P1-1..B-P2-3)
# ---------------------------------------------------------------------------


def _make_synthetic_rpm(
    dest: Path,
    *,
    sig_nindex: int = 1,
    sig_data: bytes = b"unsig",
    main_payload: bytes = b"immutable-rpm-main-payload-v2.1.0",
) -> Path:
    """Create a structurally valid RPM binary (96B Lead + 8B-aligned Sig Header + Main Header + Payload)."""
    lead = b"\xed\xab\xee\xdb" + (b"\x00" * 92)
    sig_intro = b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", sig_nindex, len(sig_data))
    sig_body = (b"\x11" * (16 * sig_nindex)) + sig_data
    pad_len = (8 - (len(sig_body) % 8)) % 8
    main_header = (
        b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
        + struct.pack(">II", 0, len(main_payload))
        + main_payload
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(lead + sig_intro + sig_body + (b"\x00" * pad_len) + main_header)
    return dest


def test_b_p1_1_rpm_retry_immutable_digest_reuse_and_adversarial_conflicts(tmp_path: Path) -> None:
    """B-P1-1: Retry reuse allowed ONLY when sign_rpms=True, immutable Main+Payload matches, and rpmkeys verifies signature."""
    passphrase = "rpm-retry\\pass %s 2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    # 1. Pure-stdlib compute_rpm_immutable_digest ignores Signature Header changes (including 8-byte alignment padding)
    unsigned_rpm = _make_synthetic_rpm(
        tmp_path / "unsigned" / "vulnparse-pin-2.1.0-1.x86_64.rpm",
        sig_nindex=1,
        sig_data=b"short",
        main_payload=b"payload-2.1.0-amd64",
    )
    signed_pool_rpm = _make_synthetic_rpm(
        tmp_path / "pool" / "rpm" / "packages" / "vulnparse-pin-2.1.0-1.x86_64.rpm",
        sig_nindex=4,
        sig_data=b"pgp-signature-material-37-bytes-long!",
        main_payload=b"payload-2.1.0-amd64",
    )
    tampered_rpm = _make_synthetic_rpm(
        tmp_path / "tampered" / "vulnparse-pin-2.1.0-1.x86_64.rpm",
        sig_nindex=1,
        sig_data=b"short",
        main_payload=b"payload-2.1.0-EVIL!",
    )

    assert hashlib.sha256(unsigned_rpm.read_bytes()).hexdigest() != hashlib.sha256(signed_pool_rpm.read_bytes()).hexdigest()
    assert bpr.compute_rpm_immutable_digest(unsigned_rpm) == bpr.compute_rpm_immutable_digest(signed_pool_rpm)
    assert bpr.compute_rpm_immutable_digest(unsigned_rpm) != bpr.compute_rpm_immutable_digest(tampered_rpm)

    # Corrupt/truncated/symlink RPM headers fail closed
    bad_sig_magic = tmp_path / "bad_sig.rpm"
    bad_sig_magic.write_bytes(b"\xed\xab\xee\xdb" + b"\x00" * 92 + b"\x00" * 32)
    with pytest.raises(ValueError, match="signature header magic"):
        bpr.compute_rpm_immutable_digest(bad_sig_magic)

    bad_main_magic = tmp_path / "bad_main.rpm"
    bad_main_magic.write_bytes(
        b"\xed\xab\xee\xdb" + b"\x00" * 92 + b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", 0, 0) + b"NOPE"
    )
    with pytest.raises(ValueError, match="main header magic"):
        bpr.compute_rpm_immutable_digest(bad_main_magic)

    overflow_sig = tmp_path / "overflow.rpm"
    overflow_sig.write_bytes(
        b"\xed\xab\xee\xdb" + b"\x00" * 92 + b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", 99999, 0) + b"\x8e\xad\xe8\x01"
    )
    with pytest.raises(ValueError, match="past EOF"):
        bpr.compute_rpm_immutable_digest(overflow_sig)

    sym_rpm = tmp_path / "sym.rpm"
    sym_rpm.symlink_to(unsigned_rpm)
    with pytest.raises(ValueError, match="Symlink"):
        bpr.compute_rpm_immutable_digest(sym_rpm)

    # 2. Stub rpmkeys, rpmsign, createrepo_c for controlled retry / unsigned / foreign-key scenarios
    mode_file = tmp_path / "rpmkeys.mode"
    rpmsign_calls = tmp_path / "rpmsign.calls"
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()

    fake_rpmkeys = fake_bin / "rpmkeys"
    fake_rpmkeys.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        f"mode = pathlib.Path({str(mode_file)!r}).read_text(encoding='utf-8').strip()\n"
        "args = sys.argv[1:]\n"
        "if '--import' in args:\n"
        "    sys.exit(0)\n"
        "if '--checksig' in args:\n"
        "    target = args[-1]\n"
        "    if mode == 'ok_sig':\n"
        "        print(f'{target}: digests signatures OK')\n"
        "        sys.exit(0)\n"
        "    if mode == 'ok_pgp':\n"
        "        print(f'{target}: rsa sha1 (md5) pgp md5 OK')\n"
        "        sys.exit(0)\n"
        "    if mode == 'unsigned':\n"
        "        print(f'{target}: digests OK')\n"
        "        sys.exit(0)\n"
        "    if mode == 'foreign_rc1':\n"
        "        print(f'{target}: rsa sha1 (md5) pgp md5 NOT OK (MISSING KEYS: GPG#deadbeef)')\n"
        "        sys.exit(1)\n"
        "    if mode == 'foreign_rc0':\n"
        "        print(f'{target}: rsa sha1 (md5) pgp md5 NOT OK (MISSING KEYS: GPG#deadbeef)')\n"
        "        sys.exit(0)\n"
        "    sys.exit(1)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmkeys, 0o755)

    fake_rpmsign = fake_bin / "rpmsign"
    fake_rpmsign.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        f"with pathlib.Path({str(rpmsign_calls)!r}).open('a', encoding='utf-8') as fh:\n"
        "    fh.write(sys.argv[-1] + '\\n')\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmsign, 0o755)

    fake_createrepo = fake_bin / "createrepo_c"
    fake_createrepo.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'REPO_DIR="$2"\n'
        'mkdir -p "${REPO_DIR}/repodata"\n'
        'printf \'<repomd><revision>1</revision></repomd>\\n\' > "${REPO_DIR}/repodata/repomd.xml"\n',
        encoding="utf-8",
    )
    os.chmod(fake_createrepo, 0o755)

    tool_map = {
        "rpmkeys": str(fake_rpmkeys),
        "rpmsign": str(fake_rpmsign),
        "createrepo_c": str(fake_createrepo),
    }
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: tool_map.get(cmd, orig_which(cmd, *a, **k))
    try:
        # Direct verify_rpm_signature checks (including unsigned path containing 'gpg' substring!)
        gpg_named_unsigned = _make_synthetic_rpm(
            tmp_path / "gpg-path-trap" / "vulnparse-pin-gpg-2.1.0.x86_64.rpm",
        )
        with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
            mode_file.write_text("ok_sig", encoding="utf-8")
            assert signer.verify_rpm_signature(signed_pool_rpm) is True
            mode_file.write_text("ok_pgp", encoding="utf-8")
            assert signer.verify_rpm_signature(signed_pool_rpm) is True
            mode_file.write_text("unsigned", encoding="utf-8")
            assert signer.verify_rpm_signature(gpg_named_unsigned) is False
            mode_file.write_text("foreign_rc1", encoding="utf-8")
            assert signer.verify_rpm_signature(signed_pool_rpm) is False
            mode_file.write_text("foreign_rc0", encoding="utf-8")
            assert signer.verify_rpm_signature(signed_pool_rpm) is False

        # Case A: Idempotent retry succeeds, keeps existing signed bytes verbatim, never calls rpmsign
        mode_file.write_text("ok_sig", encoding="utf-8")
        pool_sha_before = hashlib.sha256(signed_pool_rpm.read_bytes()).hexdigest()
        out_retry = tmp_path / "out-retry-ok"
        summary = bpr.build_repositories(
            out_dir=out_retry,
            gpg_private_key=priv_key,
            gpg_passphrase=passphrase,
            existing_pool_dir=tmp_path / "pool",
            rpm_dirs=[tmp_path / "unsigned"],
            sign_rpms=True,
        )
        assert summary["rpm"]["rpm_count"] == 1
        assert summary["rpm"]["signed_new_rpm_count"] == 0
        out_pkg = out_retry / "rpm" / "packages" / "vulnparse-pin-2.1.0-1.x86_64.rpm"
        assert hashlib.sha256(out_pkg.read_bytes()).hexdigest() == pool_sha_before
        assert not rpmsign_calls.exists()

        # Case B: Tampered payload with same filename MUST fail closed
        with pytest.raises(ValueError, match="Conflicting SHA-256"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-tampered",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                existing_pool_dir=tmp_path / "pool",
                rpm_dirs=[tmp_path / "tampered"],
                sign_rpms=True,
            )

        # Case C: Unsigned pool RPM MUST fail closed even when Main+Payload matches
        mode_file.write_text("unsigned", encoding="utf-8")
        with pytest.raises(ValueError, match="Conflicting SHA-256"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-unsigned",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                existing_pool_dir=tmp_path / "pool",
                rpm_dirs=[tmp_path / "unsigned"],
                sign_rpms=True,
            )

        # Case D: Foreign-key pool RPM MUST fail closed even when Main+Payload matches
        mode_file.write_text("foreign_rc1", encoding="utf-8")
        with pytest.raises(ValueError, match="Conflicting SHA-256"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-foreign",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                existing_pool_dir=tmp_path / "pool",
                rpm_dirs=[tmp_path / "unsigned"],
                sign_rpms=True,
            )

        # Case E: sign_rpms=False MUST fail closed on raw SHA-256 mismatch
        mode_file.write_text("ok_sig", encoding="utf-8")
        with pytest.raises(ValueError, match="Conflicting SHA-256"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-nosign",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                existing_pool_dir=tmp_path / "pool",
                rpm_dirs=[tmp_path / "unsigned"],
                sign_rpms=False,
            )

        # Case F: Two conflicting new RPMs in rpm_dirs (is_new=True) MUST fail closed
        dup_new_a = tmp_path / "dup_new_a"
        dup_new_b = tmp_path / "dup_new_b"
        _make_synthetic_rpm(dup_new_a / "vulnparse-pin-2.1.0-1.x86_64.rpm", sig_nindex=1, sig_data=b"aaa")
        _make_synthetic_rpm(dup_new_b / "vulnparse-pin-2.1.0-1.x86_64.rpm", sig_nindex=2, sig_data=b"bbbbbb")
        with pytest.raises(ValueError, match="Conflicting SHA-256"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-dup-new",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                rpm_dirs=[dup_new_a, dup_new_b],
                sign_rpms=True,
            )
    finally:
        bpr.shutil.which = orig_which


def test_b_p1_3_and_b_p2_3_homebrew_audit_fail_closed_and_output_symlink_refusal(tmp_path: Path) -> None:
    """B-P1-3 & B-P2-3: audit_libexec_licenses rejects empty/missing Apache-2.0/textual; CLI/writes reject symlinks."""
    assets_dir = _create_dummy_cli_assets(tmp_path / "cli-assets")

    # 1. Empty libexec fails closed
    empty_libexec = tmp_path / "empty-libexec"
    empty_libexec.mkdir()
    with pytest.raises(ValueError, match="No .dist-info/METADATA"):
        hb.audit_libexec_licenses(empty_libexec)

    # 2. Missing vulnparse-pin distribution fails closed
    no_vpp = tmp_path / "no-vpp"
    t_di = no_vpp / "site-packages" / "textual-2.1.0.dist-info"
    t_di.mkdir(parents=True)
    (t_di / "METADATA").write_text("Metadata-Version: 2.3\nName: textual\nLicense: MIT\n", encoding="utf-8")
    with pytest.raises(ValueError, match="vulnparse-pin"):
        hb.audit_libexec_licenses(no_vpp)

    # 3. vulnparse-pin missing Apache-2.0 fails closed
    wrong_lic = tmp_path / "wrong-lic"
    v_di = wrong_lic / "site-packages" / "vulnparse_pin-2.1.0.dist-info"
    v_di.mkdir(parents=True)
    (v_di / "METADATA").write_text("Metadata-Version: 2.4\nName: VulnParse-Pin\nLicense-Expression: MIT\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Apache-2.0"):
        hb.audit_libexec_licenses(wrong_lic)

    # 4. Missing textual fails closed when require_textual=True and via CLI `build`
    no_textual = tmp_path / "no-textual"
    nt_vpp = no_textual / "site-packages" / "vulnparse_pin-2.1.0.dist-info"
    nt_vpp.mkdir(parents=True)
    (nt_vpp / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: VulnParse-Pin\nVersion: 2.1.0\nLicense-Expression: Apache-2.0\n",
        encoding="utf-8",
    )
    assert hb.audit_libexec_licenses(no_textual, require_textual=False) == 1
    with pytest.raises(ValueError, match="textual"):
        hb.audit_libexec_licenses(no_textual, require_textual=True)
    with pytest.raises(ValueError, match="textual"):
        hb.main(
            [
                "build",
                "--version",
                "2.1.0",
                "--bottle-tag",
                "x86_64_linux",
                "--libexec-dir",
                str(no_textual),
                "--cli-assets-dir",
                str(assets_dir),
                "--out-dir",
                str(tmp_path / "cli-no-textual"),
            ]
        )

    # 5. Adding textual allows CLI `build` to succeed
    nt_txt = no_textual / "site-packages" / "textual-2.1.0.dist-info"
    nt_txt.mkdir(parents=True)
    (nt_txt / "METADATA").write_text("Metadata-Version: 2.3\nName: textual\nLicense: MIT\n", encoding="utf-8")
    cli_out_dir = tmp_path / "cli-ok"
    cli_meta = tmp_path / "cli-meta" / "bottle.json"
    assert (
        hb.main(
            [
                "build",
                "--version",
                "2.1.0",
                "--bottle-tag",
                "x86_64_linux",
                "--libexec-dir",
                str(no_textual),
                "--cli-assets-dir",
                str(assets_dir),
                "--out-dir",
                str(cli_out_dir),
                "--metadata-out",
                str(cli_meta),
            ]
        )
        == 0
    )
    assert cli_meta.is_file()

    # 6. Pre-write os.lstat symlink refusal on bottle_path, metadata_out, and render-formula args.out (incl. dangling)
    sym_out_dir = tmp_path / "sym-bottle-out"
    sym_out_dir.mkdir()
    dangling_bottle = sym_out_dir / "vulnparse-pin-2.1.0.x86_64_linux.bottle.tar.gz"
    dangling_bottle.symlink_to(tmp_path / "nonexistent-target.tar.gz")
    with pytest.raises(ValueError, match="symlink"):
        hb.build_bottle_tarball(
            version="2.1.0",
            bottle_tag="x86_64_linux",
            libexec_dir=no_textual,
            out_dir=sym_out_dir,
            cli_assets_dir=assets_dir,
        )

    dangling_meta = tmp_path / "dangling-meta.json"
    dangling_meta.symlink_to(tmp_path / "nonexistent-meta.json")
    with pytest.raises(ValueError, match="symlink"):
        hb.build_bottle_tarball(
            version="2.1.0",
            bottle_tag="x86_64_linux",
            libexec_dir=no_textual,
            out_dir=tmp_path / "clean-out-for-meta-sym",
            cli_assets_dir=assets_dir,
            metadata_out=dangling_meta,
        )

    dangling_formula = tmp_path / "dangling-formula.rb"
    dangling_formula.symlink_to(tmp_path / "nonexistent-formula.rb")
    with pytest.raises(ValueError, match="symlink"):
        hb.main(
            [
                "render-formula",
                "--version",
                "2.1.0",
                "--sdist-url",
                "https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v2.1.0/vulnparse_pin-2.1.0.tar.gz",
                "--sdist-sha256",
                "a" * 64,
                "--bottle-sha256",
                f"x86_64_linux={'b' * 64}",
                "--out",
                str(dangling_formula),
            ]
        )


def test_b_p2_3_trailing_newline_regex_rejection_across_all_three_packaging_scripts() -> None:
    """B-P2-3: Strict \\Z anchors reject trailing-newline bypasses across build_pkg_repos, build_homebrew_bottle, and r2_sync."""
    # build_pkg_repos.py
    with pytest.raises(ValueError):
        bpr.validate_deb_filename("vulnparse-pin_2.1.0_amd64.deb\n")
    with pytest.raises(ValueError):
        bpr.validate_rpm_filename("vulnparse-pin-2.1.0-1.x86_64.rpm\n")
    assert bpr.DEB_PACKAGE_RE.match("vulnparse-pin\n") is None
    assert bpr.DEB_VERSION_RE.match("2.1.0\n") is None
    assert bpr.CONTROL_FIELD_NAME_RE.match("Package\n") is None
    assert bpr.GPG_FINGERPRINT_RE.match(("A" * 40) + "\n") is None
    for kw in (
        {"origin": "VulnParse-Pin\n", "label": "VulnParse-Pin", "suite": "stable", "codename": "stable"},
        {"origin": "VulnParse-Pin", "label": "VulnParse-Pin\n", "suite": "stable", "codename": "stable"},
        {"origin": "VulnParse-Pin", "label": "VulnParse-Pin", "suite": "stable\n", "codename": "stable"},
        {"origin": "VulnParse-Pin", "label": "VulnParse-Pin", "suite": "stable", "codename": "stable\n"},
    ):
        with pytest.raises(ValueError):
            bpr._validate_release_metadata(**kw)

    # build_homebrew_bottle.py
    with pytest.raises(ValueError):
        hb.validate_version("2.1.0\n")
    with pytest.raises(ValueError):
        hb.validate_sha256(("a" * 64) + "\n")
    with pytest.raises(ValueError):
        hb.validate_sdist_url("https://github.com/QT-Ashley/VulnParse-Pin/v2.1.0.tar.gz\n")
    assert hb.HTTPS_URL_RE.match("https://github.com/QT-Ashley/VulnParse-Pin/v2.1.0.tar.gz\n") is None

    # r2_sync.py
    with pytest.raises(ValueError):
        r2.validate_account_id("0123456789abcdef0123456789abcdef\n")
    with pytest.raises(ValueError):
        r2.validate_bucket("vpp-packages\n")
    with pytest.raises(ValueError):
        r2.validate_object_key("apt/dists/stable/InRelease\n")


def test_b_p1_2_b_p1_3_b_p2_1_workflows_dockerfiles_and_prerelease_ghcr_tags(tmp_path: Path) -> None:
    """Verify release.yml BOTTLE_VENV + concurrency + prerelease GHCR tags, docs-pages.yml deploy guard, and Dockerfile hardening."""
    release = _YAML.load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    docs = _YAML.load((REPO_ROOT / ".github" / "workflows" / "docs-pages.yml").read_text(encoding="utf-8"))
    jobs = release["jobs"]

    # B-P1-3: build-homebrew-bottles isolates pip install inside ephemeral BOTTLE_VENV (defeats PEP 668 on macos-15)
    hb_run = "\n".join(s.get("run", "") for s in jobs["build-homebrew-bottles"]["steps"])
    assert 'BOTTLE_VENV="$(mktemp -d)"' in hb_run
    assert '"${BOTTLE_VENV}"' in hb_run
    assert '"${PY312}" -m venv "${BOTTLE_VENV}"' in hb_run
    assert '"${BOTTLE_VENV}/bin/python" -m pip install --no-cache-dir --target' in hb_run

    # B-P2-1: finalize-release and publish-ghcr enforce non-cancelling concurrency serialization
    fin_conc = jobs["finalize-release"].get("concurrency")
    assert fin_conc == {
        "group": "release-finalize-${{ needs.validation-gate.outputs.release_tag }}",
        "cancel-in-progress": False,
    }
    ghcr_conc = jobs["publish-ghcr"].get("concurrency")
    assert ghcr_conc == {
        "group": "release-publish-ghcr",
        "cancel-in-progress": False,
    }

    # B-P2-1: publish-ghcr tag derivation never updates :latest or :major for pre-release tags containing '-'
    meta_step = next(s for s in jobs["publish-ghcr"]["steps"] if s.get("id") == "meta")
    gh_out_pre = tmp_path / "gh_out_pre"
    gh_out_pre.write_text("", encoding="utf-8")
    env_pre = dict(
        os.environ,
        GITHUB_REPOSITORY="QT-Ashley/VulnParse-Pin",
        RELEASE_TAG="v2.1.0-rc1",
        GITHUB_OUTPUT=str(gh_out_pre),
    )
    p_pre = subprocess.run(["bash", "-c", meta_step["run"]], env=env_pre, capture_output=True, text=True, check=False)
    assert p_pre.returncode == 0, p_pre.stderr
    out_pre = gh_out_pre.read_text(encoding="utf-8")
    assert "ghcr.io/qt-ashley/vulnparse-pin:2.1.0-rc1" in out_pre
    assert "ghcr.io/qt-ashley/vulnparse-pin:v2.1.0-rc1" in out_pre
    assert ":latest" not in out_pre
    assert "vulnparse-pin:2\n" not in out_pre
    assert "vulnparse-pin:2.1\n" not in out_pre

    gh_out_stable = tmp_path / "gh_out_stable"
    gh_out_stable.write_text("", encoding="utf-8")
    env_stable = dict(
        os.environ,
        GITHUB_REPOSITORY="QT-Ashley/VulnParse-Pin",
        RELEASE_TAG="v2.1.0",
        GITHUB_OUTPUT=str(gh_out_stable),
    )
    p_stable = subprocess.run(["bash", "-c", meta_step["run"]], env=env_stable, capture_output=True, text=True, check=False)
    assert p_stable.returncode == 0, p_stable.stderr
    out_stable = gh_out_stable.read_text(encoding="utf-8")
    assert "ghcr.io/qt-ashley/vulnparse-pin:latest" in out_stable
    assert "ghcr.io/qt-ashley/vulnparse-pin:2\n" in out_stable
    assert "ghcr.io/qt-ashley/vulnparse-pin:2.1\n" in out_stable

    # B-P2-1: docs-pages.yml cancels only PR builds and deploys strictly from refs/heads/main
    assert docs["concurrency"]["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
    assert docs["jobs"]["deploy"]["if"] == "github.event_name != 'pull_request' && github.ref == 'refs/heads/main'"

    # B-P1-2: .dockerignore, root Dockerfile, and examples/deploy/Dockerfile hardening
    dockerignore_lines = [ln.strip() for ln in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()]
    assert "*.whl" in dockerignore_lines and "*.tar.gz" in dockerignore_lines
    assert "!wheelhouse/" in dockerignore_lines
    assert "!wheelhouse/*.whl" in dockerignore_lines
    assert "!wheelhouse/*.tar.gz" in dockerignore_lines

    root_df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY LICENSE wheelhous[e] /wheels/" in root_df
    assert "http://*|https://*|ftp://*" in root_df
    assert '[ ! -d "$PIP_FIND_LINKS" ]' in root_df
    assert 'PIP_NO_INDEX=1 PIP_FIND_LINKS="$PIP_FIND_LINKS" /opt/vpp-venv/bin/pip install' in root_df
    assert "/opt/vpp-venv/bin/python - <<'PY'" in root_df
    assert "email.parser.HeaderParser" in root_df
    assert "Apache-2.0" in root_df

    example_df_froms = [
        ln.strip()
        for ln in (REPO_ROOT / "examples" / "deploy" / "Dockerfile").read_text(encoding="utf-8").splitlines()
        if ln.strip().upper().startswith("FROM ")
    ]
    assert len(example_df_froms) == 2
    expected_pin = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
    for fl in example_df_froms:
        assert expected_pin in fl


# ---------------------------------------------------------------------------
# Residual Adversarial Hardening Regression Tests (F-01..F-06)
# ---------------------------------------------------------------------------


def test_f01_release_workflow_prerelease_tag_detection_and_stable_channel_gating(tmp_path: Path) -> None:
    """F-01: validation-gate supports dotted RC tags, exports is_prerelease, marks GH prerelease, and gates stable channels."""
    release = _YAML.load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    jobs = release["jobs"]

    vg = jobs["validation-gate"]
    assert vg["outputs"]["is_prerelease"] == "${{ steps.resolve-tag.outputs.is_prerelease }}"

    resolve_step = next(s for s in vg["steps"] if s.get("id") == "resolve-tag")
    for tag, ref_val, ref_type, expect_ok, expect_pre in (
        ("v2.1.0", "refs/tags/v2.1.0", "tag", True, "false"),
        ("v2.1.0-rc.1", "refs/tags/v2.1.0-rc.1", "tag", True, "true"),
        ("v2.1.0-rc1", "refs/tags/v2.1.0-rc1", "tag", True, "true"),
        ("v2.1.0.rc1", "refs/tags/v2.1.0.rc1", "tag", True, "true"),
        ("2.1.0", "refs/tags/2.1.0", "tag", False, ""),
        ("v2.1.0-rc 1", "refs/tags/v2.1.0-rc 1", "tag", False, ""),
        ("v2.1.0-rc..1", "refs/tags/v2.1.0-rc..1", "tag", False, ""),
        ("v2.1.0..1", "refs/tags/v2.1.0..1", "tag", False, ""),
        ("v2.1.0-rc.", "refs/tags/v2.1.0-rc.", "tag", False, ""),
        # Branch dispatch & spoofed branch named v2.1.0 MUST fail closed before checkout (NEW-03)
        ("main", "refs/heads/main", "branch", False, ""),
        ("v2.1.0", "refs/heads/v2.1.0", "branch", False, ""),
        ("v2.1.0", "refs/heads/v2.1.0", "tag", False, ""),
        ("v2.1.0", "refs/tags/v2.1.0", "branch", False, ""),
    ):
        gh_out = tmp_path / f"gh_out_{tag.replace(' ', '_')}_{ref_type}_{abs(hash(ref_val))}"
        gh_out.write_text("", encoding="utf-8")
        env = dict(
            os.environ,
            EVENT_NAME="workflow_dispatch",
            GITHUB_REF_VAL=ref_val,
            GITHUB_REF_TYPE_VAL=ref_type,
            REF_NAME=tag,
            GITHUB_OUTPUT=str(gh_out),
        )
        proc = subprocess.run(["bash", "-c", resolve_step["run"]], env=env, capture_output=True, text=True, check=False)
        if expect_ok:
            assert proc.returncode == 0, f"Tag {tag!r} unexpectedly rejected: {proc.stderr}"
            out_txt = gh_out.read_text(encoding="utf-8")
            assert f"release_tag={tag}" in out_txt
            assert f"release_version={tag[1:]}" in out_txt
            assert f"is_prerelease={expect_pre}" in out_txt
        else:
            assert proc.returncode != 0, f"Invalid ref {ref_val!r} ({ref_type}) unexpectedly accepted"

    # NEW-03: verify-tag unconditionally resolves remote tag via git ls-remote (both push & workflow_dispatch)
    # and rejects tag-move TOCTOU mismatches even on push events.
    verify_step = next(s for s in vg["steps"] if s.get("id") == "verify-tag")
    assert "git ls-remote --tags origin" in verify_step["run"]
    assert 'if [[ "$EVENT_NAME" == "push"' not in verify_step["run"]

    bare_remote = tmp_path / "origin.git"
    work_repo = tmp_path / "work"
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(bare_remote)], env=git_env, check=True)
    subprocess.run(["git", "clone", "-q", str(bare_remote), str(work_repo)], env=git_env, check=True)
    subprocess.run(["git", "config", "user.name", "Test Bot"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "config", "tag.gpgsign", "false"], cwd=work_repo, env=git_env, check=True)
    (work_repo / "README.md").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "commit", "-q", "--no-gpg-sign", "-m", "init"], cwd=work_repo, env=git_env, check=True)
    sha1 = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=work_repo, env=git_env, capture_output=True, text=True, check=True
    ).stdout.strip()
    subprocess.run(["git", "push", "-q", "origin", "main"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "tag", "--no-sign", "-a", "v2.1.0", "-m", "v2.1.0"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "push", "-q", "origin", "refs/tags/v2.1.0"], cwd=work_repo, env=git_env, check=True)

    # Matching annotated tag passes on push event
    gh_out_v = tmp_path / "gh_out_verify_ok"
    gh_out_v.write_text("", encoding="utf-8")
    proc_ok = subprocess.run(
        ["bash", "-c", verify_step["run"]],
        cwd=work_repo,
        env=dict(
            git_env,
            RELEASE_TAG="v2.1.0",
            EVENT_NAME="push",
            GITHUB_SHA_VAL=sha1,
            GITHUB_REF_VAL="refs/tags/v2.1.0",
            GITHUB_OUTPUT=str(gh_out_v),
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert f"release_sha={sha1}" in gh_out_v.read_text(encoding="utf-8")

    # Simulate tag-move TOCTOU: advance main & force-move remote tag while runner still holds sha1
    (work_repo / "README.md").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "commit", "-q", "--no-gpg-sign", "-m", "move"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "push", "-q", "origin", "main"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "tag", "--no-sign", "-f", "v2.1.0"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "push", "-q", "-f", "origin", "refs/tags/v2.1.0"], cwd=work_repo, env=git_env, check=True)
    subprocess.run(["git", "checkout", "-q", sha1], cwd=work_repo, env=git_env, check=True)

    gh_out_bad = tmp_path / "gh_out_verify_moved"
    gh_out_bad.write_text("", encoding="utf-8")
    proc_moved = subprocess.run(
        ["bash", "-c", verify_step["run"]],
        cwd=work_repo,
        env=dict(
            git_env,
            RELEASE_TAG="v2.1.0",
            EVENT_NAME="push",
            GITHUB_SHA_VAL=sha1,
            GITHUB_REF_VAL="refs/tags/v2.1.0",
            GITHUB_OUTPUT=str(gh_out_bad),
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_moved.returncode != 0, "Post-push moved tag MUST fail closed in verify-tag"

    # finalize-release pins target_commitish to github.sha, marks GitHub Release prerelease, and disables make_latest for RCs
    gh_rel_step = next(
        s for s in jobs["finalize-release"]["steps"]
        if str(s.get("uses", "")).startswith("softprops/action-gh-release@")
    )
    assert gh_rel_step["with"]["target_commitish"] == "${{ github.sha }}"
    assert gh_rel_step["with"]["prerelease"] == "${{ needs.validation-gate.outputs.is_prerelease }}"
    assert gh_rel_step["with"]["make_latest"] == "${{ needs.validation-gate.outputs.is_prerelease == 'true' && 'false' || 'true' }}"

    # publish-pypi, publish-pkg-repos, and publish-homebrew-tap all gate strictly on refs/tags/v* and off pre-releases
    for stable_job in ("publish-pypi", "publish-pkg-repos", "publish-homebrew-tap"):
        cond = jobs[stable_job]["if"]
        assert cond == "startsWith(github.ref, 'refs/tags/v') && needs.validation-gate.outputs.is_prerelease != 'true'"

    # Build, packaging, and finalize-release jobs MUST still run on pre-release tags (no is_prerelease exclusion)
    for prerelease_job in ("build", "build-linux-packages", "build-homebrew-bottles", "finalize-release"):
        cond = jobs[prerelease_job]["if"]
        assert cond == "startsWith(github.ref, 'refs/tags/v')", (
            f"{prerelease_job} must still run on pre-release tags, got: {cond!r}"
        )

    # Homebrew and Linux package validators both accept dotted RC versions and reject consecutive/trailing dots
    assert hb.validate_version("2.1.0-rc.1") == "2.1.0-rc.1"
    assert blp.validate_version("2.1.0-rc.1") == "2.1.0-rc.1"
    for bad_ver in ("2.1.0-rc..1", "2.1.0..1", "2.1.0-rc."):
        with pytest.raises(ValueError):
            hb.validate_version(bad_ver)
        with pytest.raises(ValueError):
            blp.validate_version(bad_ver)


def test_f02_build_pkg_repos_dangling_symlink_refusal_on_all_output_targets(tmp_path: Path) -> None:
    """F-02: os.lstat-based _assert_not_symlink rejects dangling symlinks across out_dir, pool, gpg.key, APT, and RPM outputs."""
    passphrase = "f02-dangling-pass-2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    dangling_direct = tmp_path / "dangling-direct"
    dangling_direct.symlink_to(tmp_path / "missing-target")
    with pytest.raises(ValueError, match="symlink"):
        bpr._assert_not_symlink(dangling_direct, "test output")

    deb_dir = tmp_path / "debs"
    deb_file = _make_synthetic_deb(deb_dir / "vulnparse-pin_2.1.0_amd64.deb")
    rpm_dir = tmp_path / "rpms"
    rpm_file = _make_synthetic_rpm(rpm_dir / "vulnparse-pin-2.1.0-1.x86_64.rpm")

    # 1. Dangling out_dir itself fails closed
    dangling_out = tmp_path / "dangling-out"
    dangling_out.symlink_to(tmp_path / "outside-out-target")
    with pytest.raises(ValueError, match="symlink"):
        bpr.build_repositories(
            out_dir=dangling_out,
            gpg_private_key=priv_key,
            gpg_passphrase=passphrase,
            deb_dirs=[deb_dir],
        )
    assert not (tmp_path / "outside-out-target").exists()

    # 2. Dangling symlinks on gpg.key, APT pool .deb, Packages, Packages.gz, Release, InRelease, Release.gpg
    apt_rel_targets = (
        Path("gpg.key"),
        Path("apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb"),
        Path("apt/dists/stable/main/binary-amd64/Packages"),
        Path("apt/dists/stable/main/binary-amd64/Packages.gz"),
        Path("apt/dists/stable/Release"),
        Path("apt/dists/stable/InRelease"),
        Path("apt/dists/stable/Release.gpg"),
    )
    for idx, rel in enumerate(apt_rel_targets):
        case_out = tmp_path / f"apt-dangling-{idx}"
        victim = tmp_path / f"apt-victim-{idx}"
        target_link = case_out / rel
        target_link.parent.mkdir(parents=True, exist_ok=True)
        target_link.symlink_to(victim)
        with pytest.raises(ValueError, match="symlink"):
            bpr.build_repositories(
                out_dir=case_out,
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                deb_dirs=[deb_dir],
            )
        assert not victim.exists(), f"Dangling symlink target was created for {rel}"

    # 3. Dangling symlinks on RPM pool .rpm and repomd.xml.asc
    fake_createrepo = tmp_path / "fake-createrepo"
    fake_createrepo.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'REPO_DIR="$2"\n'
        'mkdir -p "${REPO_DIR}/repodata"\n'
        'printf \'<repomd><revision>1</revision></repomd>\\n\' > "${REPO_DIR}/repodata/repomd.xml"\n',
        encoding="utf-8",
    )
    os.chmod(fake_createrepo, 0o755)
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: str(fake_createrepo) if cmd == "createrepo_c" else orig_which(cmd, *a, **k)
    try:
        for idx, rel in enumerate(
            (
                Path(f"rpm/packages/{rpm_file.name}"),
                Path("rpm/repodata/repomd.xml.asc"),
            )
        ):
            case_out = tmp_path / f"rpm-dangling-{idx}"
            victim = tmp_path / f"rpm-victim-{idx}"
            target_link = case_out / rel
            target_link.parent.mkdir(parents=True, exist_ok=True)
            target_link.symlink_to(victim)
            with pytest.raises(ValueError, match="symlink"):
                bpr.build_repositories(
                    out_dir=case_out,
                    gpg_private_key=priv_key,
                    gpg_passphrase=passphrase,
                    rpm_dirs=[rpm_dir],
                )
            assert not victim.exists(), f"Dangling symlink target was created for {rel}"
    finally:
        bpr.shutil.which = orig_which

    assert deb_file.is_file()


def test_f03_r2_download_prefix_rejects_live_and_dangling_symlinks_before_resolve(tmp_path: Path) -> None:
    """F-03: download_prefix walks all path components with os.lstat before .resolve(), blocking internal live & dangling symlinks."""
    account_id = "0123456789abcdef0123456789abcdef"
    bucket = "vpp-packages"
    obj_key = "apt/pool/main/v/vulnparse-pin/vulnparse-pin_2.1.0_amd64.deb"
    payload = b"remote-deb-bytes"
    state = _MockR2State(bucket=bucket)
    state.objects[obj_key] = {
        "data": payload,
        "etag": hashlib.md5(payload).hexdigest(),
        "content_type": "application/vnd.debian.binary-package",
        "cache_control": r2.IMMUTABLE_CACHE_CONTROL,
    }

    server, _, endpoint = _start_mock_r2_server(state)
    try:
        client = r2.R2Client(
            r2.R2Config(
                account_id=account_id,
                bucket=bucket,
                access_key_id="AKIA_TEST",
                secret_access_key="SECRET_TEST",
                endpoint_url=endpoint,
                allow_insecure_loopback=True,
            )
        )

        # 1. Dangling symlink dest_dir itself
        dangling_dest = tmp_path / "dangling-dest"
        dangling_dest.symlink_to(tmp_path / "never-created-dest")
        with pytest.raises(ValueError, match="symlink"):
            client.download_prefix("apt/pool/", dangling_dest)
        assert not (tmp_path / "never-created-dest").exists()

        # 2. Live symlink intermediate dir pointing INSIDE dest_dir
        dest_live_dir = tmp_path / "dest-live-dir"
        (dest_live_dir / "real-sub").mkdir(parents=True)
        (dest_live_dir / "apt").mkdir()
        (dest_live_dir / "apt" / "pool").symlink_to(dest_live_dir / "real-sub")
        with pytest.raises(ValueError, match="Symlink encountered"):
            client.download_prefix("apt/pool/", dest_live_dir)

        # 3. Dangling symlink intermediate dir
        dest_dang_dir = tmp_path / "dest-dang-dir"
        (dest_dang_dir / "apt").mkdir(parents=True)
        (dest_dang_dir / "apt" / "pool").symlink_to(dest_dang_dir / "missing-sub")
        with pytest.raises(ValueError, match="Symlink encountered"):
            client.download_prefix("apt/pool/", dest_dang_dir)

        # 4. Live symlink leaf pointing to another regular file INSIDE dest_dir (would bypass post-resolve check!)
        dest_live_leaf = tmp_path / "dest-live-leaf"
        victim = dest_live_leaf / "victim.txt"
        leaf_path = dest_live_leaf / obj_key
        leaf_path.parent.mkdir(parents=True)
        victim.write_bytes(b"DO_NOT_OVERWRITE")
        leaf_path.symlink_to(victim)
        with pytest.raises(ValueError, match="symlink target"):
            client.download_prefix("apt/pool/", dest_live_leaf)
        assert victim.read_bytes() == b"DO_NOT_OVERWRITE"

        # 5. Dangling symlink leaf pointing INSIDE dest_dir
        dest_dang_leaf = tmp_path / "dest-dang-leaf"
        dang_victim = dest_dang_leaf / "missing-victim.txt"
        dang_leaf = dest_dang_leaf / obj_key
        dang_leaf.parent.mkdir(parents=True)
        dang_leaf.symlink_to(dang_victim)
        with pytest.raises(ValueError, match="symlink target"):
            client.download_prefix("apt/pool/", dest_dang_leaf)
        assert not dang_victim.exists()
    finally:
        server.shutdown()
        server.server_close()


def test_f04_identical_raw_sha256_duplicate_rpm_still_verifies_signature_under_sign_rpms(tmp_path: Path) -> None:
    """F-04: Even when incoming .rpm has IDENTICAL raw SHA-256 to an existing pool .rpm, --sign-rpms verifies signature fail-closed."""
    passphrase = "f04-identical-sha-pass"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    pool_dir = tmp_path / "existing-pool"
    new_dir = tmp_path / "new-rpms"
    pool_rpm = _make_synthetic_rpm(pool_dir / "rpm" / "packages" / "vulnparse-pin-2.1.0-1.x86_64.rpm")
    new_dir.mkdir()
    shutil.copyfile(pool_rpm, new_dir / pool_rpm.name)

    mode_file = tmp_path / "rpmkeys.mode"
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()

    fake_rpmkeys = fake_bin / "rpmkeys"
    fake_rpmkeys.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        f"mode = pathlib.Path({str(mode_file)!r}).read_text(encoding='utf-8').strip()\n"
        "args = sys.argv[1:]\n"
        "if '--import' in args:\n"
        "    sys.exit(0)\n"
        "if '--checksig' in args:\n"
        "    target = args[-1]\n"
        "    if mode == 'ok':\n"
        "        print(f'{target}: digests signatures OK')\n"
        "        sys.exit(0)\n"
        "    if mode == 'unsigned':\n"
        "        print(f'{target}: digests OK')\n"
        "        sys.exit(0)\n"
        "    print(f'{target}: digests SIGNATURES NOT OK (MISSING KEYS: GPG#deadbeef)')\n"
        "    sys.exit(1)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmkeys, 0o755)

    fake_createrepo = fake_bin / "createrepo_c"
    fake_createrepo.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'REPO_DIR="$2"\n'
        'mkdir -p "${REPO_DIR}/repodata"\n'
        'printf \'<repomd><revision>1</revision></repomd>\\n\' > "${REPO_DIR}/repodata/repomd.xml"\n',
        encoding="utf-8",
    )
    os.chmod(fake_createrepo, 0o755)

    tool_map = {"rpmkeys": str(fake_rpmkeys), "createrepo_c": str(fake_createrepo)}
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: tool_map.get(cmd, orig_which(cmd, *a, **k))
    try:
        # Unsigned identical pool RPM MUST fail closed under sign_rpms=True
        mode_file.write_text("unsigned", encoding="utf-8")
        with pytest.raises(ValueError, match="failed GPG signature verification"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-unsigned",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                existing_pool_dir=pool_dir,
                rpm_dirs=[new_dir],
                sign_rpms=True,
            )

        # Foreign-signed identical pool RPM MUST fail closed under sign_rpms=True
        mode_file.write_text("foreign", encoding="utf-8")
        with pytest.raises(ValueError, match="failed GPG signature verification"):
            bpr.build_repositories(
                out_dir=tmp_path / "out-foreign",
                gpg_private_key=priv_key,
                gpg_passphrase=passphrase,
                existing_pool_dir=pool_dir,
                rpm_dirs=[new_dir],
                sign_rpms=True,
            )

        # Validly signed identical pool RPM succeeds cleanly without re-signing
        mode_file.write_text("ok", encoding="utf-8")
        summary = bpr.build_repositories(
            out_dir=tmp_path / "out-ok",
            gpg_private_key=priv_key,
            gpg_passphrase=passphrase,
            existing_pool_dir=pool_dir,
            rpm_dirs=[new_dir],
            sign_rpms=True,
        )
        assert summary["rpm"]["rpm_count"] == 1
        assert summary["rpm"]["signed_new_rpm_count"] == 0
    finally:
        bpr.shutil.which = orig_which


def test_f05_leading_dash_filename_rejection_and_resolved_double_dash_cli_args(tmp_path: Path) -> None:
    """F-05: Forbid leading '-' (require [A-Za-z0-9]) in .deb/.rpm names and pass '--' + resolved paths to gpg/rpmkeys/rpmsign."""
    for bad_deb in ("-evil.deb", "--output.deb", "_lead.deb", "+lead.deb", ".hidden.deb"):
        with pytest.raises(ValueError, match="Invalid .deb filename"):
            bpr.validate_deb_filename(bad_deb)
    for bad_rpm in ("-evil.rpm", "--addsign.rpm", "_lead.rpm", "+lead.rpm", ".hidden.rpm"):
        with pytest.raises(ValueError, match="Invalid .rpm filename"):
            bpr.validate_rpm_filename(bad_rpm)
    assert bpr.validate_deb_filename("0vulnparse-pin_2.1.0_amd64.deb") == "0vulnparse-pin_2.1.0_amd64.deb"
    assert bpr.validate_rpm_filename("0vulnparse-pin-2.1.0-1.x86_64.rpm") == "0vulnparse-pin-2.1.0-1.x86_64.rpm"

    passphrase = "f05-argv-pass-2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    argv_log = tmp_path / "argv.jsonl"
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()

    fake_rpmsign = fake_bin / "rpmsign"
    fake_rpmsign.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        f"with pathlib.Path({str(argv_log)!r}).open('a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'tool': 'rpmsign', 'args': sys.argv[1:]}) + '\\n')\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmsign, 0o755)

    fake_rpmkeys = fake_bin / "rpmkeys"
    fake_rpmkeys.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        f"with pathlib.Path({str(argv_log)!r}).open('a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'tool': 'rpmkeys', 'args': sys.argv[1:]}) + '\\n')\n"
        "if '--checksig' in sys.argv:\n"
        "    print(f'{sys.argv[-1]}: digests signatures OK')\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmkeys, 0o755)

    rpm_file = _make_synthetic_rpm(tmp_path / "pkg.rpm")
    rel_src = tmp_path / "Release"
    rel_src.write_text("Origin: Test\n", encoding="utf-8")
    inrel_dst = tmp_path / "InRelease"
    sig_dst = tmp_path / "Release.gpg"

    gpg_calls: list[list[str]] = []
    tool_map = {"rpmsign": str(fake_rpmsign), "rpmkeys": str(fake_rpmkeys)}
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: tool_map.get(cmd, orig_which(cmd, *a, **k))
    orig_cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
            orig_run_gpg = signer._run_gpg

            def _spy_run_gpg(args, *, stdin_bytes=None):
                gpg_calls.append(list(args))
                return orig_run_gpg(args, stdin_bytes=stdin_bytes)

            setattr(signer, "_run_gpg", _spy_run_gpg)
            # Invoke using RELATIVE paths to prove resolved absolute paths + '--' are emitted
            signer.clearsign_and_verify(Path("Release"), Path("InRelease"))
            signer.detach_sign_and_verify(Path("Release"), Path("Release.gpg"))
            signer.sign_rpm_package(Path("pkg.rpm"))
    finally:
        os.chdir(orig_cwd)
        bpr.shutil.which = orig_which

    # Verify all gpg sign/verify calls passed '--' followed by absolute resolved paths
    sign_or_verify_gpg = [c for c in gpg_calls if any(f in c for f in ("--clearsign", "--detach-sign", "--verify"))]
    assert len(sign_or_verify_gpg) == 4
    for call in sign_or_verify_gpg:
        assert "--" in call, f"Missing '--' option terminator in gpg call: {call}"
        dd_idx = call.index("--")
        pos_args = call[dd_idx + 1 :]
        assert pos_args and all(Path(a).is_absolute() for a in pos_args), f"Non-absolute path in gpg call: {call}"

    # Verify rpmsign and rpmkeys (--import, --checksig) passed '--' followed by absolute resolved paths
    recorded = [json.loads(line) for line in argv_log.read_text("utf-8").splitlines() if line.strip()]
    assert [r["tool"] for r in recorded] == ["rpmsign", "rpmkeys", "rpmkeys"]
    for rec in recorded:
        args = rec["args"]
        assert "--" in args, f"Missing '--' option terminator in {rec['tool']} call: {args}"
        dd_idx = args.index("--")
        pos_args = args[dd_idx + 1 :]
        assert len(pos_args) == 1 and Path(pos_args[0]).is_absolute(), f"Non-absolute path in {rec['tool']}: {args}"
    assert inrel_dst.is_file() and sig_dst.is_file() and rpm_file.is_file()


def test_f06_homebrew_audit_libexec_fails_closed_on_non_utf8_metadata(tmp_path: Path) -> None:
    """F-06: Undecodable non-UTF-8 METADATA bytes in Homebrew libexec must fail closed with ValueError."""
    libexec = tmp_path / "libexec-bad-utf8"
    vpp_di = libexec / "site-packages" / "vulnparse_pin-2.1.0.dist-info"
    vpp_di.mkdir(parents=True)
    (vpp_di / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: VulnParse-Pin\nVersion: 2.1.0\nLicense-Expression: Apache-2.0\n",
        encoding="utf-8",
    )
    corrupt_di = libexec / "site-packages" / "corrupt_dep-1.0.0.dist-info"
    corrupt_di.mkdir(parents=True)
    (corrupt_di / "METADATA").write_bytes(b"Metadata-Version: 2.1\nName: corrupt-dep\nLicense: \xff\xfeMIT\n")

    with pytest.raises(ValueError, match="non-UTF-8"):
        hb.audit_libexec_licenses(libexec)


def test_real_rpmsign_rpmkeys_and_createrepo_end_to_end(tmp_path: Path) -> None:
    """Real un-mocked rpmbuild + rpmsign + rpmkeys + createrepo_c gate against RPM 4.18+ macro regressions."""
    rpmbuild_bin = shutil.which("rpmbuild")
    rpmsign_bin = shutil.which("rpmsign")
    rpmkeys_bin = shutil.which("rpmkeys")
    createrepo_bin = shutil.which("createrepo_c")
    assert rpmbuild_bin, "rpmbuild must be installed on Linux CI/lab runners"
    assert rpmsign_bin, "rpmsign must be installed on Linux CI/lab runners"
    assert rpmkeys_bin, "rpmkeys must be installed on Linux CI/lab runners"
    assert createrepo_bin, "createrepo_c must be installed on Linux CI/lab runners"

    topdir = tmp_path / "rpmbuild"
    for sub in ("BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"):
        (topdir / sub).mkdir(parents=True)

    spec_path = topdir / "SPECS" / "vulnparse-pin.spec"
    spec_path.write_text(
        "%global debug_package %{nil}\n"
        "Name: vulnparse-pin\n"
        "Version: 2.1.1\n"
        "Release: 1\n"
        "Summary: Real rpmsign gate test package\n"
        "License: Apache-2.0\n"
        "BuildArch: noarch\n"
        "\n"
        "%description\n"
        "Minimal real RPM binary used to test EphemeralGPGSigner against real rpmsign and rpmkeys.\n"
        "\n"
        "%install\n"
        "mkdir -p %{buildroot}/opt/vulnparse-pin\n"
        "printf 'vpp-real-rpm-test\\n' > %{buildroot}/opt/vulnparse-pin/marker.txt\n"
        "\n"
        "%files\n"
        "/opt/vulnparse-pin/marker.txt\n",
        encoding="utf-8",
    )

    build_proc = subprocess.run(
        [
            rpmbuild_bin,
            "-bb",
            "--define",
            f"_topdir {topdir}",
            "--buildroot",
            str(topdir / "BUILDROOT"),
            str(spec_path),
        ],
        capture_output=True,
        check=False,
    )
    assert build_proc.returncode == 0, (
        f"rpmbuild failed (rc={build_proc.returncode}): "
        f"{build_proc.stderr.decode('utf-8', 'replace')}"
    )

    built_rpms = list((topdir / "RPMS").rglob("*.rpm"))
    assert len(built_rpms) == 1, f"Expected 1 built RPM, found: {built_rpms}"
    new_rpm_dir = tmp_path / "new-rpms"
    new_rpm_dir.mkdir()
    rpm_path = new_rpm_dir / built_rpms[0].name
    shutil.copy2(built_rpms[0], rpm_path)

    digest_before = bpr.compute_rpm_immutable_digest(rpm_path)
    passphrase = "real rpmsign!pass#2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
        assert signer.verify_rpm_signature(rpm_path) is False

    out_dir = tmp_path / "repo-out"
    summary = bpr.build_repositories(
        out_dir=out_dir,
        gpg_private_key=priv_key,
        gpg_passphrase=passphrase,
        rpm_dirs=[new_rpm_dir],
        sign_rpms=True,
    )
    assert summary["rpm"]["rpm_count"] == 1
    assert summary["rpm"]["signed_new_rpm_count"] == 1

    signed_rpm = out_dir / "rpm" / "packages" / rpm_path.name
    assert signed_rpm.is_file()
    # RPM 4.18+ on Ubuntu 24.04 pre-allocates 4096B RPMSIGTAG_RESERVEDSPACE so in-place signing
    # may preserve exact byte length while mutating the Signature Header bytes.
    assert signed_rpm.stat().st_size >= rpm_path.stat().st_size
    assert signed_rpm.read_bytes() != rpm_path.read_bytes()
    assert bpr.compute_rpm_immutable_digest(signed_rpm) == digest_before
    assert (out_dir / "rpm" / "repodata" / "repomd.xml.asc").is_file()
    assert (out_dir / "gpg.key").is_file()

    with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
        assert signer.verify_rpm_signature(signed_rpm) is True

    # Negative fail-closed check 1: flipping a byte inside the Signature Header PGP/RSA signature
    # keeps the immutable Main Header + Payload digest identical yet MUST fail signature verification.
    raw_signed = bytearray(signed_rpm.read_bytes())
    sig_nindex, sig_hsize = struct.unpack(
        ">II", raw_signed[bpr.RPM_LEAD_SIZE + 8 : bpr.RPM_LEAD_SIZE + 16]
    )
    sig_data_start = bpr.RPM_LEAD_SIZE + 16 + (16 * sig_nindex)
    sig_main_offset = bpr.RPM_LEAD_SIZE + 16 + ((16 * sig_nindex + sig_hsize + 7) & ~7)
    flipped_sig_offsets: list[int] = []
    for idx in range(sig_nindex):
        entry_off = bpr.RPM_LEAD_SIZE + 16 + (16 * idx)
        tag, dtype, rel_off, count = struct.unpack(">IIII", raw_signed[entry_off : entry_off + 16])
        if tag in (268, 1002, 267, 1005) and dtype == 7 and count > 0:
            target_off = sig_data_start + rel_off + (count // 2)
            assert bpr.RPM_LEAD_SIZE + 16 <= target_off < sig_main_offset
            raw_signed[target_off] ^= 0x01
            flipped_sig_offsets.append(target_off)
        elif tag == 273 and rel_off < sig_hsize:
            target_off = sig_data_start + rel_off
            assert bpr.RPM_LEAD_SIZE + 16 <= target_off < sig_main_offset
            raw_signed[target_off] ^= 0x01
            flipped_sig_offsets.append(target_off)
    assert flipped_sig_offsets, "Expected at least one PGP/RSA signature tag inside Signature Header"
    tampered_rpm = tmp_path / "tampered-sig.rpm"
    tampered_rpm.write_bytes(bytes(raw_signed))
    assert bpr.compute_rpm_immutable_digest(tampered_rpm) == digest_before
    with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
        assert signer.verify_rpm_signature(tampered_rpm) is False

    # Negative fail-closed check 2: a foreign GPG keypair MUST fail verification against signed_rpm
    foreign_passphrase = "foreign-rpm-key-pass-2026"
    foreign_priv_key, _ = _generate_ephemeral_gpg_key(foreign_passphrase)
    with bpr.EphemeralGPGSigner(foreign_priv_key, foreign_passphrase) as foreign_signer:
        assert foreign_signer.verify_rpm_signature(signed_rpm) is False

    # Unpadded RPM built with __gpg_reserved_space=0 MUST strictly grow in size on rpmsign --addsign
    unpadded_topdir = tmp_path / "rpmbuild-unpadded"
    for sub in ("BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"):
        (unpadded_topdir / sub).mkdir(parents=True)
    unpadded_spec = unpadded_topdir / "SPECS" / "vulnparse-pin.spec"
    unpadded_spec.write_text(
        spec_path.read_text(encoding="utf-8").replace("Release: 1\n", "Release: 2\n", 1),
        encoding="utf-8",
    )
    unpadded_build = subprocess.run(
        [
            rpmbuild_bin,
            "-bb",
            "--define",
            f"_topdir {unpadded_topdir}",
            "--define",
            "__gpg_reserved_space 0",
            "--buildroot",
            str(unpadded_topdir / "BUILDROOT"),
            str(unpadded_spec),
        ],
        capture_output=True,
        check=False,
    )
    assert unpadded_build.returncode == 0, (
        f"unpadded rpmbuild failed (rc={unpadded_build.returncode}): "
        f"{unpadded_build.stderr.decode('utf-8', 'replace')}"
    )
    unpadded_built = list((unpadded_topdir / "RPMS").rglob("*.rpm"))
    assert len(unpadded_built) == 1, f"Expected 1 unpadded RPM, found: {unpadded_built}"
    unpadded_rpm = tmp_path / f"unsigned-{unpadded_built[0].name}"
    unpadded_signed = tmp_path / unpadded_built[0].name
    shutil.copy2(unpadded_built[0], unpadded_rpm)
    shutil.copy2(unpadded_built[0], unpadded_signed)
    unpadded_digest_before = bpr.compute_rpm_immutable_digest(unpadded_rpm)
    with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
        assert signer.verify_rpm_signature(unpadded_signed) is False
        signer.sign_rpm_package(unpadded_signed)
        assert signer.verify_rpm_signature(unpadded_signed) is True
    assert unpadded_signed.stat().st_size > unpadded_rpm.stat().st_size
    assert bpr.compute_rpm_immutable_digest(unpadded_signed) == unpadded_digest_before

    # Idempotent retry against existing signed pool preserves signed bytes verbatim and skips re-signing
    out_dir_retry = tmp_path / "repo-out-retry"
    retry_summary = bpr.build_repositories(
        out_dir=out_dir_retry,
        gpg_private_key=priv_key,
        gpg_passphrase=passphrase,
        existing_pool_dir=out_dir,
        rpm_dirs=[new_rpm_dir],
        sign_rpms=True,
    )
    assert retry_summary["rpm"]["rpm_count"] == 1
    assert retry_summary["rpm"]["signed_new_rpm_count"] == 0
    retry_rpm = out_dir_retry / "rpm" / "packages" / rpm_path.name
    assert retry_rpm.read_bytes() == signed_rpm.read_bytes()


def test_f07_ephemeral_gpg_signer_hostile_tmpdir_macro_safety_and_cached_binaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-07: Hostile TMPDIR falls back to /tmp or fails closed, TMPDIR is sanitized, rpmsign rejects unsafe paths, and gpg/gpgconf are cached."""
    passphrase = "f07-hostile-tmpdir-pass-2026"
    priv_key, _ = _generate_ephemeral_gpg_key(passphrase)

    # 1. Hostile TMPDIR values (RPM macro %, whitespace, shell metachars, >50 chars) fall back to /tmp
    #    and sanitize self._env["TMPDIR"] to abs_gnupghome.
    hostile_names = ("%s%(id)", "dir with spaces", "dir$(id)", "a" * 60)
    for idx, dirname in enumerate(hostile_names):
        hostile_dir = tmp_path / f"h{idx}" / dirname
        hostile_dir.mkdir(parents=True)
        monkeypatch.setenv("TMPDIR", str(hostile_dir))
        monkeypatch.setattr(tempfile, "tempdir", None)
        with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
            assert signer._gnupghome is not None
            abs_home = str(signer._gnupghome.resolve())
            assert abs_home.startswith("/tmp/vpp-g-")
            assert bpr.SAFE_RPM_PATH_RE.match(abs_home)
            assert signer._env["GNUPGHOME"] == abs_home
            assert signer._env["TMPDIR"] == abs_home
            assert str(hostile_dir) not in signer._env["TMPDIR"]
            assert list(hostile_dir.iterdir()) == []

    # 2. When /tmp is unavailable/non-writable AND TMPDIR contains unsafe chars, __enter__ MUST fail closed
    #    without leaking any temporary directory inside hostile_dir.
    orig_access = os.access

    def _deny_tmp_access(path: Any, mode: int, *args: Any, **kwargs: Any) -> bool:
        if str(path) == "/tmp":
            return False
        return orig_access(path, mode, *args, **kwargs)

    monkeypatch.setattr(bpr.os, "access", _deny_tmp_access)
    for idx, dirname in enumerate(("%s%(id)", "dir with spaces", "dir$(id)")):
        hostile_dir = tmp_path / f"no_tmp_{idx}" / dirname
        hostile_dir.mkdir(parents=True)
        monkeypatch.setenv("TMPDIR", str(hostile_dir))
        monkeypatch.setattr(tempfile, "tempdir", None)
        with pytest.raises(bpr.RepoBuildError, match="unsafe GNUPGHOME path"):
            with bpr.EphemeralGPGSigner(priv_key, passphrase):
                pass
        assert list(hostile_dir.iterdir()) == [], f"Leaked temp dir in {hostile_dir}"
    monkeypatch.setattr(bpr.os, "access", orig_access)

    # 3. sign_rpm_package independently rejects unsafe _gnupghome / passphrase paths BEFORE invoking rpmsign
    rpm_file = _make_synthetic_rpm(tmp_path / "f07.rpm")
    rpmsign_called = tmp_path / "rpmsign_was_called"
    fake_bin = tmp_path / "f07_fake_bin"
    fake_bin.mkdir()
    fake_rpmsign = fake_bin / "rpmsign"
    fake_rpmsign.write_text(
        f"#!/bin/sh\necho called > {str(rpmsign_called)!r}\nexit 0\n",
        encoding="utf-8",
    )
    os.chmod(fake_rpmsign, 0o755)
    fake_rpmkeys = fake_bin / "rpmkeys"
    fake_rpmkeys.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(fake_rpmkeys, 0o755)

    monkeypatch.setenv("TMPDIR", "/tmp")
    monkeypatch.setattr(tempfile, "tempdir", None)
    orig_which = bpr.shutil.which
    monkeypatch.setattr(
        bpr.shutil,
        "which",
        lambda cmd, *a, **k: (
            str(fake_rpmsign) if cmd == "rpmsign" else (str(fake_rpmkeys) if cmd == "rpmkeys" else orig_which(cmd, *a, **k))
        ),
    )
    with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
        real_home = signer._gnupghome
        bad_home = tmp_path / "bad%macro home"
        bad_home.mkdir()
        try:
            signer._gnupghome = bad_home
            with pytest.raises(bpr.RepoBuildError, match="unsafe GNUPGHOME path"):
                signer.sign_rpm_package(rpm_file)
            assert not rpmsign_called.exists()

            signer._gnupghome = real_home
            orig_mkstemp = bpr.tempfile.mkstemp

            def _poison_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
                poison_pp = bad_home / "pp-evil%name"
                fd = os.open(poison_pp, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
                return fd, str(poison_pp)

            monkeypatch.setattr(bpr.tempfile, "mkstemp", _poison_mkstemp)
            with pytest.raises(bpr.RepoBuildError, match="unsafe passphrase file path"):
                signer.sign_rpm_package(rpm_file)
            monkeypatch.setattr(bpr.tempfile, "mkstemp", orig_mkstemp)
            assert not rpmsign_called.exists()
            assert not (bad_home / "pp-evil%name").exists()
        finally:
            signer._gnupghome = real_home

    # 4. Cached self._gpg_bin, self._gpgconf_bin, self._rpmsign_bin, self._rpmkeys_bin, and self._rpm_bin
    #    defeat post-__enter__ PATH and shutil.which poisoning
    good_bin = tmp_path / "good_rpm_bin"
    good_bin.mkdir()
    good_log = tmp_path / "good_rpm_hits.log"
    good_rpmsign = good_bin / "rpmsign"
    good_rpmsign.write_text(
        f"#!/bin/sh\necho rpmsign >> {str(good_log)!r}\nexit 0\n",
        encoding="utf-8",
    )
    os.chmod(good_rpmsign, 0o755)
    good_rpmkeys = good_bin / "rpmkeys"
    good_rpmkeys.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        f"with pathlib.Path({str(good_log)!r}).open('a', encoding='utf-8') as fh:\n"
        "    fh.write('rpmkeys\\n')\n"
        "if '--checksig' in sys.argv:\n"
        "    print(f'{sys.argv[-1]}: digests signatures OK')\n",
        encoding="utf-8",
    )
    os.chmod(good_rpmkeys, 0o755)
    good_rpm = good_bin / "rpm"
    good_rpm.write_text(
        f"#!/bin/sh\necho rpm >> {str(good_log)!r}\nexit 0\n",
        encoding="utf-8",
    )
    os.chmod(good_rpm, 0o755)

    good_tool_map = {
        "rpmsign": str(good_rpmsign),
        "rpmkeys": str(good_rpmkeys),
        "rpm": str(good_rpm),
    }
    monkeypatch.setattr(
        bpr.shutil,
        "which",
        lambda cmd, *a, **k: good_tool_map.get(cmd, orig_which(cmd, *a, **k)),
    )

    poison_dir = tmp_path / "poison_path"
    poison_dir.mkdir()
    poison_hit = tmp_path / "poison_hit"
    for tool_name in ("gpg", "gpgconf", "rpmsign", "rpmkeys", "rpm"):
        script = poison_dir / tool_name
        script.write_text(
            f"#!/bin/sh\necho {tool_name} >> {str(poison_hit)!r}\nexit 99\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o755)

    pub_out = tmp_path / "exported_pub.asc"
    with bpr.EphemeralGPGSigner(priv_key, passphrase) as signer:
        assert Path(signer._gpg_bin).is_absolute()
        assert signer._rpmsign_bin == str(good_rpmsign)
        assert signer._rpmkeys_bin == str(good_rpmkeys)
        assert signer._rpm_bin == str(good_rpm)
        poisoned_path = f"{poison_dir}:{os.environ.get('PATH', '')}"
        monkeypatch.setenv("PATH", poisoned_path)
        signer._env["PATH"] = poisoned_path
        monkeypatch.setattr(
            bpr.shutil,
            "which",
            lambda cmd, *a, **k: str(poison_dir / cmd) if (poison_dir / cmd).exists() else orig_which(cmd, *a, **k),
        )
        signer.export_public_key(pub_out)
        signer.sign_rpm_package(rpm_file)
        assert signer.verify_rpm_signature(rpm_file) is True
    assert pub_out.is_file()
    assert b"-----BEGIN PGP PUBLIC KEY BLOCK-----" in pub_out.read_bytes()
    recorded_good = good_log.read_text(encoding="utf-8").splitlines()
    assert "rpmsign" in recorded_good
    assert recorded_good.count("rpmkeys") >= 2
    assert not poison_hit.exists(), "Poisoned gpg/gpgconf/rpmsign/rpmkeys/rpm on PATH was unexpectedly executed"


def test_homebrew_single_hyphen_release_url_parity_and_verify_bottle_dir(tmp_path: Path) -> None:
    """Homebrew GitHub Releases bottles must use single-hyphen URL filenames and fail closed on --/missing/tamper/symlink."""
    assets_dir = _create_dummy_cli_assets(tmp_path / "cli-assets")

    def _make_libexec_with_textual(root: Path, ver: str) -> Path:
        site_pkgs = root / "site-packages"
        vpp_di = site_pkgs / f"vulnparse_pin-{ver.replace('-', '')}.dist-info"
        vpp_di.mkdir(parents=True)
        (vpp_di / "METADATA").write_text(
            f"Metadata-Version: 2.4\nName: VulnParse-Pin\nVersion: {ver}\nLicense-Expression: Apache-2.0\n",
            encoding="utf-8",
        )
        txt_di = site_pkgs / "textual-2.1.0.dist-info"
        txt_di.mkdir(parents=True)
        (txt_di / "METADATA").write_text(
            "Metadata-Version: 2.4\nName: textual\nVersion: 2.1.0\nLicense-Expression: MIT\n",
            encoding="utf-8",
        )
        (site_pkgs / "vulnparse_pin").mkdir()
        (site_pkgs / "vulnparse_pin" / "__init__.py").write_text(f'__version__ = "{ver}"\n', encoding="utf-8")
        return root

    # 1. Single-hyphen output matches Homebrew Bottle::Filename#url_encode for stable and pre-release versions
    for ver, tag in (("9.8.7", "arm64_sequoia"), ("9.8.7-rc1", "x86_64_linux")):
        expected_fn = f"vulnparse-pin-{ver}.{tag}.bottle.tar.gz"
        assert hb.expected_release_bottle_filename("vulnparse-pin", ver, tag) == expected_fn
        assert "--" not in expected_fn
        libexec = _make_libexec_with_textual(tmp_path / f"libexec-{ver}", ver)
        out_dir = tmp_path / f"out-{ver}"
        meta_dir = tmp_path / f"meta-{ver}"
        meta_file = meta_dir / f"bottle-{tag}.json"
        assert (
            hb.main(
                [
                    "build",
                    "--version",
                    ver,
                    "--bottle-tag",
                    tag,
                    "--libexec-dir",
                    str(libexec),
                    "--cli-assets-dir",
                    str(assets_dir),
                    "--out-dir",
                    str(out_dir),
                    "--metadata-out",
                    str(meta_file),
                ]
            )
            == 0
        )
        assert (out_dir / expected_fn).is_file()
        assert not (out_dir / f"vulnparse-pin--{ver}.{tag}.bottle.tar.gz").exists()
        meta_payload = json.loads(meta_file.read_text(encoding="utf-8"))
        assert meta_payload["filename"] == expected_fn

        formula_out = tmp_path / f"formula-{ver}.rb"
        assert (
            hb.main(
                [
                    "render-formula",
                    "--version",
                    ver,
                    "--sdist-url",
                    f"https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v{ver}/vulnparse_pin-{ver}.tar.gz",
                    "--sdist-sha256",
                    "a" * 64,
                    "--bottle-metadata-dir",
                    str(meta_dir),
                    "--verify-bottle-dir",
                    str(out_dir),
                    "--out",
                    str(formula_out),
                ]
            )
            == 0
        )
        assert formula_out.is_file()

    # 2. Adversarial fail-closed verification gates on verify_rendered_formula_assets & metadata filename
    ver = "9.8.7"
    tag = "arm64_sequoia"
    good_dir = tmp_path / f"out-{ver}"
    good_formula = (tmp_path / f"formula-{ver}.rb").read_text(encoding="utf-8")
    good_name = f"vulnparse-pin-{ver}.{tag}.bottle.tar.gz"
    good_bytes = (good_dir / good_name).read_bytes()

    # 2a. Legacy double-hyphen bottle triggers explicit 404 guard (even if single-hyphen also absent/present)
    legacy_dir = tmp_path / "legacy-double-hyphen"
    legacy_dir.mkdir()
    (legacy_dir / f"vulnparse-pin--{ver}.{tag}.bottle.tar.gz").write_bytes(good_bytes)
    with pytest.raises(ValueError, match="double-hyphen"):
        hb.verify_rendered_formula_assets(formula_text=good_formula, bottle_dir=legacy_dir, version=ver)

    # 2b. Missing single-hyphen bottle fails closed
    empty_dir = tmp_path / "empty-bottles"
    empty_dir.mkdir()
    with pytest.raises(FileNotFoundError, match="missing"):
        hb.verify_rendered_formula_assets(formula_text=good_formula, bottle_dir=empty_dir, version=ver)

    # 2c. Tampered bottle bytes fail closed on SHA-256 mismatch
    tamper_dir = tmp_path / "tampered-bottles"
    tamper_dir.mkdir()
    (tamper_dir / good_name).write_bytes(good_bytes + b"tamper")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        hb.verify_rendered_formula_assets(formula_text=good_formula, bottle_dir=tamper_dir, version=ver)

    # 2d. Symlinked bottle asset fails closed (os.lstat)
    sym_dir = tmp_path / "symlink-bottles"
    sym_dir.mkdir()
    (sym_dir / good_name).symlink_to(good_dir / good_name)
    with pytest.raises(ValueError, match="Symlink"):
        hb.verify_rendered_formula_assets(formula_text=good_formula, bottle_dir=sym_dir, version=ver)

    # 2e. Metadata JSON with legacy double-hyphen filename fails closed inside render-formula
    bad_meta_dir = tmp_path / "bad-meta-double-hyphen"
    bad_meta_dir.mkdir()
    bad_meta = json.loads((tmp_path / f"meta-{ver}" / f"bottle-{tag}.json").read_text(encoding="utf-8"))
    bad_meta["filename"] = f"vulnparse-pin--{ver}.{tag}.bottle.tar.gz"
    (bad_meta_dir / f"bottle-{tag}.json").write_text(json.dumps(bad_meta), encoding="utf-8")
    with pytest.raises(ValueError, match="filename mismatch"):
        hb.main(
            [
                "render-formula",
                "--version",
                ver,
                "--sdist-url",
                f"https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v{ver}/vulnparse_pin-{ver}.tar.gz",
                "--sdist-sha256",
                "a" * 64,
                "--bottle-metadata-dir",
                str(bad_meta_dir),
                "--out",
                str(tmp_path / "should-not-write.rb"),
            ]
        )

    # 2f. Hostname-only GHCR root_url rejection (CodeQL py/incomplete-url-substring-sanitization)
    orig_root_decl = f'root_url "https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v{ver}"'
    assert orig_root_decl in good_formula
    for ghcr_url in (
        f"https://ghcr.io/v2/homebrew/core/vulnparse-pin/blobs/v{ver}",
        f"https://pkg.ghcr.io/v2/homebrew/core/vulnparse-pin/blobs/v{ver}",
    ):
        ghcr_formula = good_formula.replace(orig_root_decl, f'root_url "{ghcr_url}"')
        with pytest.raises(ValueError, match="Unexpected GHCR root_url"):
            hb.verify_rendered_formula_assets(formula_text=ghcr_formula, bottle_dir=good_dir, version=ver)

    path_ghcr_formula = good_formula.replace(
        orig_root_decl,
        f'root_url "https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v{ver}-ghcr.io"',
    )
    assert hb.verify_rendered_formula_assets(formula_text=path_ghcr_formula, bottle_dir=good_dir, version=ver) == 1

    # 2g. Pre-release tilde (~) Debian/RPM filenames emitted by nFPM (e.g. 2.2.0~rc1) are accepted,
    #     while leading-tilde (~...) filenames remain rejected fail-closed.
    assert bpr.validate_deb_filename("vulnparse-pin_2.2.0~rc1-1_amd64.deb") == "vulnparse-pin_2.2.0~rc1-1_amd64.deb"
    assert bpr.validate_rpm_filename("vulnparse-pin-2.2.0~rc1-1.x86_64.rpm") == "vulnparse-pin-2.2.0~rc1-1.x86_64.rpm"
    with pytest.raises(ValueError, match="Invalid .deb filename"):
        bpr.validate_deb_filename("~vulnparse-pin_2.2.0-1_amd64.deb")
    with pytest.raises(ValueError, match="Invalid .rpm filename"):
        bpr.validate_rpm_filename("~vulnparse-pin-2.2.0-1.x86_64.rpm")

    # 3. Workflow parity: zero legacy double-hyphen bottle names and --verify-bottle-dir wired across all 3 pipelines
    for rel_wf in (
        ".github/workflows/release.yml",
        ".github/workflows/release-rehearsal.yml",
        ".gitlab-ci.yml",
    ):
        wf_text = (REPO_ROOT / rel_wf).read_text(encoding="utf-8")
        assert "vulnparse-pin--" not in wf_text, f"Legacy double-hyphen bottle reference still in {rel_wf}"
        assert "--verify-bottle-dir" in wf_text, f"{rel_wf} must verify rendered formula bottle URLs via --verify-bottle-dir"
