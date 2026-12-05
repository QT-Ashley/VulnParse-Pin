# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar tests (Ergonomics, Ops, Boundaries, Adversarial) for APT/RPM repos, R2 sync, Homebrew, and release.yml."""

from __future__ import annotations

import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.parse
from typing import Any

import pytest
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "packaging") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "packaging"))

import build_homebrew_bottle as hb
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
        "import os, pathlib, sys\n"
        f"log = pathlib.Path({str(log_file)!r})\n"
        "args = sys.argv[1:]\n"
        "assert '--addsign' in args\n"
        "joined = ' '.join(args)\n"
        "assert '__gpg_check_password_cmd /bin/true' in joined, f'Missing check_password override: {joined}'\n"
        "assert '--passphrase-file ' in joined, f'Missing passphrase-file: {joined}'\n"
        "assert '%{__gpg} --batch' in joined, f'Malformed __gpg_sign_cmd: {joined}'\n"
        "pp_path = joined.split('--passphrase-file ', 1)[1].split(' ', 1)[0]\n"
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


def test_deb_zstd_streaming_bomb_duplicate_data_and_extended_ar_rejections(tmp_path: Path) -> None:
    """W2-C3: Bound control.tar.zst streaming output, reject duplicate data.tar*/debian-binary and GNU/BSD extended ar names."""
    # 1. Streaming zstd decompression bomb fails closed without buffering unbounded stream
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
    orig_which = bpr.shutil.which
    bpr.shutil.which = lambda cmd, *a, **k: str(fake_zstd) if cmd == "zstd" else orig_which(cmd, *a, **k)
    try:
        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            bpr._decompress_control_tar("control.tar.zst", b"fake-zst-input")
    finally:
        bpr.shutil.which = orig_which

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
            == "public, max-age=60, must-revalidate"
        )
        assert state.objects["gpg.key"]["cache_control"] == "public, max-age=60, must-revalidate"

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

    # Production HTTPS config enforces TLS >= 1.2 and exact R2 hostname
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
        assert uploaded.index("apt/dists/stable/main/binary-amd64/Packages") < uploaded.index("apt/dists/stable/Release")
        assert uploaded.index("apt/dists/stable/Release") < uploaded.index("apt/dists/stable/Release.gpg")
        assert uploaded.index("apt/dists/stable/Release.gpg") < uploaded.index("apt/dists/stable/InRelease")
        assert uploaded[-1] == "apt/dists/stable/InRelease"
        assert uploaded.index("rpm/repodata/primary.xml.gz") < uploaded.index("rpm/repodata/repomd.xml")
        assert uploaded.index("rpm/repodata/repomd.xml") < uploaded.index("rpm/repodata/repomd.xml.asc")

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
    assert bottle_path.name == "vulnparse-pin--2.1.0.arm64_sequoia.bottle.tar.gz"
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

    # Execute symlinked wrappers with hostile ambient PYTHONPATH to verify -I isolation!
    hostile_env = dict(os.environ, PYTHONPATH="/nonexistent/evil")
    proc_vpp = subprocess.run([str(vpp_link), "--version"], capture_output=True, text=True, env=hostile_env, check=False)
    assert proc_vpp.returncode == 0, proc_vpp.stderr
    assert "PROG=vpp ARGS=['--version']" in proc_vpp.stdout

    proc_long = subprocess.run([str(long_link), "--version"], capture_output=True, text=True, env=hostile_env, check=False)
    assert proc_long.returncode == 0, proc_long.stderr
    assert "PROG=vulnparse-pin ARGS=['--version']" in proc_long.stdout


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
    nongpl_meta = nongpl_libexec / "site-packages" / "jsonschema-4.26.0.dist-info"
    nongpl_meta.mkdir(parents=True)
    (nongpl_meta / "METADATA").write_text(
        'Metadata-Version: 2.4\nName: jsonschema\nVersion: 4.26.0\nLicense-Expression: MIT\n'
        'Provides-Extra: format-nongpl\nRequires-Dist: isoduration; extra == "format-nongpl"\n',
        encoding="utf-8",
    )
    assert hb.audit_libexec_licenses(nongpl_libexec) == 1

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

    # All downstream jobs checking out source must pin ref to validation-gate release_sha
    for job_name, job in jobs.items():
        if job_name == "validation-gate":
            continue
        for step in job.get("steps") or []:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                assert step["with"]["ref"] == "${{ needs.validation-gate.outputs.release_sha }}"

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
