# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Build and GPG-sign APT (.deb) and RPM (.rpm) repositories using Python stdlib only."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from email.utils import formatdate
import gzip
import hashlib
import importlib
import io
import lzma
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tarfile
from typing import Any, Iterable, Sequence

AR_MAGIC = b"!<arch>\n"
RPM_MAGIC = b"\xed\xab\xee\xdb"
RPM_LEAD_SIZE = 96
RPM_SIG_HEADER_MAGIC = b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
RPM_MAIN_HEADER_MAGIC = b"\x8e\xad\xe8\x01"

SUPPORTED_APT_ARCHES: tuple[str, ...] = ("amd64", "arm64")
ALLOWED_CONTROL_ARCHES: frozenset[str] = frozenset({"amd64", "arm64", "all"})

DEB_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]*\.deb\Z")
RPM_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]*\.rpm\Z")
DEB_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*\Z")
DEB_VERSION_RE = re.compile(r"^[0-9A-Za-z.+:~-]+\Z")
CONTROL_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*\Z")
RELEASE_HEADER_VAL_RE = re.compile(r"^[A-Za-z0-9._ -]+\Z")
SUITE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
GPG_FINGERPRINT_RE = re.compile(r"^[0-9A-F]{40}\Z")
SAFE_RPM_PATH_RE = re.compile(r"^[A-Za-z0-9._/+-]+\Z")

MAX_CONTROL_ARCHIVE_BYTES = 4 * 1024 * 1024
MAX_DECOMPRESSED_TAR_BYTES = 8 * 1024 * 1024
MAX_CONTROL_FILE_BYTES = 1 * 1024 * 1024

_COMPUTED_APT_FIELDS = frozenset({"filename", "size", "md5sum", "sha1", "sha256"})
_CONTROL_TAR_NAMES = frozenset(
    {"control.tar", "control.tar.gz", "control.tar.xz", "control.tar.zst"}
)
_DATA_TAR_NAMES = frozenset(
    {"data.tar", "data.tar.gz", "data.tar.xz", "data.tar.zst", "data.tar.bz2"}
)


class RepoBuildError(RuntimeError):
    """Raised when repository generation or signing fails closed."""


def _assert_regular_non_symlink(path: Path, label: str = "file") -> os.stat_result:
    """Fail closed if path is missing, a symlink, or not a regular file."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"Cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink {label} is forbidden: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Expected regular file for {label}: {path}")
    return st


def _assert_non_symlink_dir(path: Path, label: str = "directory") -> None:
    """Fail closed if directory path is a symlink or not a directory."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"Cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink {label} is forbidden: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected directory for {label}: {path}")


def _assert_not_symlink(path: Path, label: str = "path") -> None:
    """Fail closed via os.lstat if path (including dangling symlinks) is a symlink."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ValueError(f"Cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {path}")


def validate_deb_filename(filename: str) -> str:
    """Validate a .deb filename strictly against traversal and hidden names."""
    if (
        not filename
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
        or filename.startswith(".")
        or ".." in filename
        or not DEB_FILENAME_RE.match(filename)
    ):
        raise ValueError(f"Invalid .deb filename: {filename!r}")
    return filename


def validate_rpm_filename(filename: str) -> str:
    """Validate an .rpm filename strictly against traversal and hidden names."""
    if (
        not filename
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
        or filename.startswith(".")
        or ".." in filename
        or not RPM_FILENAME_RE.match(filename)
    ):
        raise ValueError(f"Invalid .rpm filename: {filename!r}")
    return filename


def _normalize_tar_member_name(raw_name: str) -> str:
    """Normalize a tar entry name and fail closed on path traversal or unsafe chars."""
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ValueError(f"Unsafe tar member name: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"Absolute tar member path forbidden: {raw_name!r}")
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned in ("", "."):
        return "."
    parts = cleaned.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            if part == "" and cleaned.endswith("/"):
                continue
            raise ValueError(f"Path traversal or malformed tar member path: {raw_name!r}")
    return cleaned.rstrip("/")


def _bounded_read(stream: io.BufferedIOBase, limit: int, label: str) -> bytes:
    """Read from stream up to limit bytes; raise ValueError if exceeded."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError(f"{label} exceeds maximum allowed size ({limit} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _load_stdlib_zstd() -> Any:
    """Return Python 3.14+ stdlib compression.zstd module, or None if unavailable."""
    try:
        return importlib.import_module("compression.zstd")
    except ImportError:
        return None


def _decompress_control_tar(member_name: str, payload: bytes) -> bytes:
    """Decompress control.tar[.gz|.xz|.zst] with strict bounded output limits."""
    if member_name == "control.tar":
        if len(payload) > MAX_DECOMPRESSED_TAR_BYTES:
            raise ValueError("Uncompressed control.tar exceeds size limit")
        return payload

    if member_name == "control.tar.gz":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(payload), mode="rb") as gz:
                return _bounded_read(gz, MAX_DECOMPRESSED_TAR_BYTES, "Decompressed control.tar.gz")
        except (OSError, EOFError, ValueError) as exc:
            if isinstance(exc, ValueError) and "exceeds maximum allowed size" in str(exc):
                raise
            raise ValueError(f"Failed to decompress control.tar.gz: {exc}") from exc

    if member_name == "control.tar.xz":
        try:
            with lzma.LZMAFile(io.BytesIO(payload), mode="rb") as xz:
                return _bounded_read(xz, MAX_DECOMPRESSED_TAR_BYTES, "Decompressed control.tar.xz")
        except (lzma.LZMAError, EOFError, OSError, ValueError) as exc:
            if isinstance(exc, ValueError) and "exceeds maximum allowed size" in str(exc):
                raise
            raise ValueError(f"Failed to decompress control.tar.xz: {exc}") from exc

    if member_name == "control.tar.zst":
        if not payload:
            raise ValueError("Failed to decompress control.tar.zst: empty archive payload")
        stdlib_zstd = _load_stdlib_zstd()

        if stdlib_zstd is not None:
            try:
                with stdlib_zstd.ZstdFile(io.BytesIO(payload), mode="rb") as zf:
                    return _bounded_read(zf, MAX_DECOMPRESSED_TAR_BYTES, "Decompressed control.tar.zst")
            except ValueError as exc:
                if "exceeds maximum allowed size" in str(exc):
                    raise
                raise ValueError(f"Failed to decompress control.tar.zst: {exc}") from exc
            except Exception as exc:
                raise ValueError(f"Failed to decompress control.tar.zst: {exc}") from exc

        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise ValueError(
                "control.tar.zst requires Python 3.14 compression.zstd or the zstd CLI binary"
            )
        with tempfile.TemporaryFile() as in_fh:
            in_fh.write(payload)
            in_fh.seek(0)
            proc = subprocess.Popen(
                [zstd_bin, "-d", "-c"],
                stdin=in_fh,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                assert proc.stdout is not None and proc.stderr is not None
                out = _bounded_read(
                    proc.stdout,
                    MAX_DECOMPRESSED_TAR_BYTES,
                    "Decompressed control.tar.zst",
                )
                stderr_bytes = proc.stderr.read(4096)
                rc = proc.wait()
            except BaseException:
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                proc.wait()
                raise
            finally:
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
        if rc != 0:
            raise ValueError(
                f"Failed to decompress control.tar.zst via zstd: {stderr_bytes.decode('utf-8', 'replace')}"
            )
        return out

    raise ValueError(f"Unsupported control archive format: {member_name!r}")


def parse_control_stanza(raw_text: str) -> dict[str, str]:
    """Parse a Debian control file stanza strictly and validate mandatory fields."""
    if "\x00" in raw_text:
        raise ValueError("NUL byte found in Debian control file")

    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    while lines and lines[-1] == "":
        lines.pop()

    if not lines:
        raise ValueError("Debian control file is empty")

    fields: dict[str, str] = {}
    seen_lower: set[str] = set()
    current_key: str | None = None

    for idx, line in enumerate(lines, start=1):
        if line == "":
            raise ValueError(f"Unexpected blank line inside control stanza at line {idx}")
        if line[0] in (" ", "\t"):
            if current_key is None:
                raise ValueError(f"Continuation line before first field at line {idx}")
            fields[current_key] = f"{fields[current_key]}\n{line}"
            continue
        if ":" not in line:
            raise ValueError(f"Malformed control line {idx} (missing ':'): {line!r}")
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not CONTROL_FIELD_NAME_RE.match(key):
            raise ValueError(f"Invalid control field name at line {idx}: {key!r}")
        key_lower = key.lower()
        if key_lower in seen_lower:
            raise ValueError(f"Duplicate control field: {key!r}")
        seen_lower.add(key_lower)
        fields[key] = value
        current_key = key

    for required in ("Package", "Version", "Architecture"):
        val = fields.get(required, "").strip()
        if not val or "\n" in val:
            raise ValueError(f"Missing or invalid mandatory control field: {required}")

    if not DEB_PACKAGE_RE.match(fields["Package"]):
        raise ValueError(f"Invalid Debian Package name: {fields['Package']!r}")
    if not DEB_VERSION_RE.match(fields["Version"]):
        raise ValueError(f"Invalid Debian Version: {fields['Version']!r}")
    if fields["Architecture"] not in ALLOWED_CONTROL_ARCHES:
        raise ValueError(
            f"Unsupported Debian Architecture {fields['Architecture']!r}; "
            f"allowed: {sorted(ALLOWED_CONTROL_ARCHES)}"
        )

    return fields


def parse_deb_control_fields(deb_path: Path) -> dict[str, str]:
    """Pure-Python ar + tar reader extracting validated Debian control fields from a .deb."""
    st = _assert_regular_non_symlink(deb_path, ".deb package")
    validate_deb_filename(deb_path.name)

    file_size = st.st_size
    if file_size < len(AR_MAGIC) + 60:
        raise ValueError(f"Truncated .deb archive: {deb_path}")

    saw_debian_binary = False
    saw_data_tar = False
    control_member_name: str | None = None
    control_member_bytes: bytes | None = None

    with deb_path.open("rb") as fh:
        magic = fh.read(len(AR_MAGIC))
        if magic != AR_MAGIC:
            raise ValueError(f"Invalid ar archive magic in {deb_path}: expected {AR_MAGIC!r}")

        offset = len(AR_MAGIC)
        while offset < file_size:
            if file_size - offset < 60:
                raise ValueError(f"Truncated ar member header at offset {offset} in {deb_path}")
            fh.seek(offset)
            header = fh.read(60)
            if header[58:60] != b"`\n":
                raise ValueError(f"Corrupt ar member header trailer at offset {offset} in {deb_path}")

            try:
                raw_name = header[0:16].decode("ascii").rstrip(" ")
                size_str = header[48:58].decode("ascii").strip()
                member_size = int(size_str, 10)
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError(f"Malformed ar member header at offset {offset}: {exc}") from exc

            if member_size < 0:
                raise ValueError(f"Negative ar member size at offset {offset}")

            if raw_name.startswith("/") or raw_name.startswith("#1/"):
                raise ValueError(
                    f"Unsupported GNU/BSD extended ar member name in .deb: {raw_name!r}"
                )

            if raw_name.endswith("/") and raw_name != "/":
                member_name = raw_name[:-1]
            else:
                member_name = raw_name

            data_start = offset + 60
            data_end = data_start + member_size
            if data_end > file_size:
                raise ValueError(
                    f"ar member {member_name!r} extends past EOF ({data_end} > {file_size})"
                )

            if member_name == "debian-binary":
                if saw_debian_binary:
                    raise ValueError(f"Duplicate debian-binary member in {deb_path}")
                if member_size > 64:
                    raise ValueError("Oversized debian-binary member in .deb")
                deb_ver = fh.read(member_size).decode("ascii", errors="strict").strip()
                if not deb_ver.startswith("2."):
                    raise ValueError(f"Unsupported debian-binary format version: {deb_ver!r}")
                saw_debian_binary = True
            elif member_name in _CONTROL_TAR_NAMES:
                if control_member_name is not None:
                    raise ValueError(f"Duplicate control archive member in {deb_path}")
                if member_size > MAX_CONTROL_ARCHIVE_BYTES:
                    raise ValueError(
                        f"Control archive {member_name} exceeds {MAX_CONTROL_ARCHIVE_BYTES} bytes"
                    )
                control_member_name = member_name
                control_member_bytes = fh.read(member_size)
            elif member_name in _DATA_TAR_NAMES:
                if saw_data_tar:
                    raise ValueError(f"Duplicate data archive member in {deb_path}")
                saw_data_tar = True

            offset = data_end + (member_size % 2)

    if not saw_debian_binary:
        raise ValueError(f"Missing debian-binary member in .deb archive: {deb_path}")
    if control_member_name is None or control_member_bytes is None:
        raise ValueError(f"Missing control.tar* archive in .deb archive: {deb_path}")
    if not saw_data_tar:
        raise ValueError(f"Missing data.tar* archive in .deb archive: {deb_path}")

    tar_bytes = _decompress_control_tar(control_member_name, control_member_bytes)

    control_raw: bytes | None = None
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                clean_name = _normalize_tar_member_name(member.name)
                if member.issym() or member.islnk():
                    linkname = member.linkname or ""
                    if (
                        linkname.startswith("/")
                        or "\x00" in linkname
                        or "\\" in linkname
                        or ".." in linkname.split("/")
                    ):
                        raise ValueError(
                            f"Unsafe symlink/hardlink target in control archive: {linkname!r}"
                        )
                    if clean_name == "control":
                        raise ValueError("control entry in .deb must not be a symlink or hardlink")
                    continue

                if clean_name == "control":
                    if control_raw is not None:
                        raise ValueError("Duplicate control file inside control archive")
                    if not member.isfile():
                        raise ValueError("control entry in .deb must be a regular file")
                    if member.size <= 0 or member.size > MAX_CONTROL_FILE_BYTES:
                        raise ValueError(
                            f"control file size {member.size} out of bounds (1..{MAX_CONTROL_FILE_BYTES})"
                        )
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise ValueError("Unable to read control file from control archive")
                    data = extracted.read(MAX_CONTROL_FILE_BYTES + 1)
                    if len(data) == 0 or len(data) > MAX_CONTROL_FILE_BYTES:
                        raise ValueError(
                            f"control file payload exceeds {MAX_CONTROL_FILE_BYTES} bytes"
                        )
                    control_raw = data
    except tarfile.TarError as exc:
        raise ValueError(f"Corrupt control tar archive in {deb_path}: {exc}") from exc

    if control_raw is None:
        raise ValueError(f"Missing control file inside {control_member_name} in {deb_path}")

    try:
        control_text = control_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Non-UTF-8 control file in {deb_path}: {exc}") from exc

    return parse_control_stanza(control_text)


def _compute_file_digests(path: Path) -> dict[str, Any]:
    """Compute exact byte size, MD5, SHA1, and SHA256 for a regular file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "size": size,
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def _compute_bytes_digests(data: bytes) -> dict[str, Any]:
    return {
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _deterministic_gzip(data: bytes) -> bytes:
    """Produce deterministic gzip bytes with mtime=0 and empty embedded filename."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def _validate_rpm_magic(rpm_path: Path) -> None:
    """Verify .rpm file is a regular non-symlink starting with RPM lead magic."""
    st = _assert_regular_non_symlink(rpm_path, ".rpm package")
    validate_rpm_filename(rpm_path.name)
    if st.st_size < len(RPM_MAGIC):
        raise ValueError(f"Truncated .rpm package: {rpm_path}")
    with rpm_path.open("rb") as fh:
        magic = fh.read(len(RPM_MAGIC))
    if magic != RPM_MAGIC:
        raise ValueError(f"Invalid RPM magic header in {rpm_path}: got {magic!r}")


def compute_rpm_immutable_digest(rpm_path: Path) -> str:
    """Compute SHA-256 over an RPM's immutable Main Header + Payload (invariant across rpmsign --addsign)."""
    st = _assert_regular_non_symlink(rpm_path, ".rpm package")
    file_size = st.st_size
    min_header_size = RPM_LEAD_SIZE + 16 + len(RPM_MAIN_HEADER_MAGIC)
    if file_size < min_header_size:
        raise ValueError(
            f"Truncated .rpm package for immutable digest calculation ({file_size} < {min_header_size}): {rpm_path}"
        )

    with rpm_path.open("rb") as fh:
        lead = fh.read(RPM_LEAD_SIZE)
        if len(lead) != RPM_LEAD_SIZE or not lead.startswith(RPM_MAGIC):
            raise ValueError(f"Invalid RPM 96-byte lead in {rpm_path}")

        sig_intro = fh.read(16)
        if len(sig_intro) != 16:
            raise ValueError(f"Truncated RPM signature header intro in {rpm_path}")
        if sig_intro[:8] != RPM_SIG_HEADER_MAGIC:
            raise ValueError(
                f"Invalid RPM signature header magic in {rpm_path}: got {sig_intro[:8]!r}"
            )

        nindex, hsize = struct.unpack(">II", sig_intro[8:16])
        sig_body_len = 16 * nindex + hsize
        sig_padded_len = (sig_body_len + 7) & ~7
        main_offset = RPM_LEAD_SIZE + 16 + sig_padded_len
        if main_offset + len(RPM_MAIN_HEADER_MAGIC) > file_size:
            raise ValueError(
                f"RPM signature header extends past EOF ({main_offset} >= {file_size}) in {rpm_path}"
            )

        fh.seek(main_offset)
        main_magic = fh.read(len(RPM_MAIN_HEADER_MAGIC))
        if main_magic != RPM_MAIN_HEADER_MAGIC:
            raise ValueError(
                f"Invalid RPM main header magic at offset {main_offset} in {rpm_path}: got {main_magic!r}"
            )

        sha256 = hashlib.sha256()
        sha256.update(main_magic)
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            sha256.update(chunk)
        return sha256.hexdigest()


class EphemeralGPGSigner:
    """Isolated 0o700 ephemeral GNUPGHOME signer that never puts passphrases on argv."""

    def __init__(self, private_key: str, passphrase: str) -> None:
        if not private_key or not private_key.strip():
            raise RepoBuildError("GPG_PRIVATE_KEY is required and must not be empty (fail-closed)")
        if not passphrase or not passphrase.strip():
            raise RepoBuildError("GPG_PASSPHRASE is required and must not be empty (fail-closed)")
        self._private_key = private_key
        self._passphrase_bytes = passphrase.encode("utf-8")
        self._gnupghome: Path | None = None
        self._gpg_bin: str = ""
        self._gpgconf_bin: str | None = None
        self._rpmsign_bin: str | None = None
        self._rpmkeys_bin: str | None = None
        self._rpm_bin: str | None = None
        self._env: dict[str, str] = {}
        self.fingerprint: str = ""

    def __enter__(self) -> "EphemeralGPGSigner":
        gpg_bin = shutil.which("gpg")
        if not gpg_bin:
            raise RepoBuildError("gpg executable not found on PATH (fail-closed)")
        self._gpg_bin = gpg_bin
        self._gpgconf_bin = shutil.which("gpgconf")
        self._rpmsign_bin = shutil.which("rpmsign")
        self._rpmkeys_bin = shutil.which("rpmkeys")
        self._rpm_bin = shutil.which("rpm")
        # Unix domain sockets for gpg-agent (S.gpg-agent.extra) have a 108-byte SUN_LEN cap,
        # and rpmsign evaluates _gpg_path / --passphrase-file via RPM macro expansion where
        # '%', whitespace, quotes, or shell metacharacters are unsafe. Prefer /tmp whenever
        # TMPDIR exceeds 50 bytes or contains characters outside SAFE_RPM_PATH_RE.
        default_tmp = tempfile.gettempdir()
        needs_tmp_fallback = len(default_tmp) > 50 or not SAFE_RPM_PATH_RE.match(default_tmp)
        base_dir = "/tmp" if (needs_tmp_fallback and os.path.isdir("/tmp") and os.access("/tmp", os.W_OK)) else None
        gnupghome = Path(tempfile.mkdtemp(prefix="vpp-g-", dir=base_dir))
        os.chmod(gnupghome, 0o700)
        self._gnupghome = gnupghome

        try:
            abs_gnupghome = str(gnupghome.resolve())
            if not SAFE_RPM_PATH_RE.match(abs_gnupghome):
                raise RepoBuildError(
                    f"Refusing unsafe GNUPGHOME path for GPG/rpmsign macro safety: {abs_gnupghome!r}"
                )
            agent_conf = gnupghome / "gpg-agent.conf"
            agent_conf.write_text("allow-loopback-pinentry\n", encoding="utf-8")
            os.chmod(agent_conf, 0o600)

            env = dict(os.environ)
            env["GNUPGHOME"] = abs_gnupghome
            env["TMPDIR"] = abs_gnupghome
            env.pop("GPG_AGENT_INFO", None)
            env["LC_ALL"] = "C"
            self._env = env

            imp = subprocess.run(
                [self._gpg_bin, "--batch", "--import"],
                input=self._private_key.encode("utf-8"),
                capture_output=True,
                env=self._env,
                check=False,
            )
            if imp.returncode != 0:
                raise RepoBuildError(
                    f"gpg --batch --import failed (rc={imp.returncode}): "
                    f"{imp.stderr.decode('utf-8', 'replace').strip()}"
                )

            listed = subprocess.run(
                [self._gpg_bin, "--batch", "--with-colons", "--list-secret-keys"],
                capture_output=True,
                env=self._env,
                check=False,
            )
            if listed.returncode != 0:
                raise RepoBuildError("Failed to list imported GPG secret keys")
            for line in listed.stdout.decode("utf-8", "replace").splitlines():
                parts = line.split(":")
                if len(parts) > 9 and parts[0] == "fpr":
                    candidate = parts[9].strip().upper()
                    if GPG_FINGERPRINT_RE.match(candidate):
                        self.fingerprint = candidate
                        break
            if not self.fingerprint:
                raise RepoBuildError("No secret GPG key fingerprint found after import")
        except Exception:
            self._cleanup()
            raise

        return self

    def _cleanup(self) -> None:
        if self._gnupghome is None:
            return
        if self._gpgconf_bin and self._env.get("GNUPGHOME"):
            subprocess.run(
                [self._gpgconf_bin, "--kill", "gpg-agent"],
                capture_output=True,
                env=self._env,
                check=False,
            )
        shutil.rmtree(self._gnupghome, ignore_errors=True)
        self._gnupghome = None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._cleanup()

    def _run_gpg(self, args: Sequence[str], *, stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        if self._gnupghome is None or not self._gpg_bin:
            raise RepoBuildError("EphemeralGPGSigner is not active")
        proc = subprocess.run(
            [self._gpg_bin, *args],
            input=stdin_bytes,
            capture_output=True,
            env=self._env,
            check=False,
        )
        return proc

    def export_public_key(self, dest_path: Path) -> None:
        _assert_not_symlink(dest_path.parent, "GPG public key directory")
        _assert_not_symlink(dest_path, "GPG public key output")
        proc = self._run_gpg(["--batch", "--armor", "--export"])
        if proc.returncode != 0 or b"-----BEGIN PGP PUBLIC KEY BLOCK-----" not in proc.stdout:
            raise RepoBuildError(
                f"Failed to export ASCII-armored GPG public key: "
                f"{proc.stderr.decode('utf-8', 'replace').strip()}"
            )
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        _assert_not_symlink(dest_path, "GPG public key output")
        dest_path.write_bytes(proc.stdout)

    def clearsign_and_verify(self, src_path: Path, dst_path: Path) -> None:
        _assert_regular_non_symlink(src_path, "clearsign input")
        _assert_not_symlink(dst_path.parent, "clearsign output directory")
        _assert_not_symlink(dst_path, "clearsign output")
        if dst_path.exists():
            dst_path.unlink()
        abs_src = str(src_path.resolve())
        abs_dst = str(dst_path.resolve())
        proc = self._run_gpg(
            [
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--digest-algo",
                "SHA256",
                "--output",
                abs_dst,
                "--clearsign",
                "--",
                abs_src,
            ],
            stdin_bytes=self._passphrase_bytes,
        )
        if proc.returncode != 0 or not dst_path.is_file() or dst_path.stat().st_size == 0:
            raise RepoBuildError(
                f"gpg --clearsign failed for {src_path}: "
                f"{proc.stderr.decode('utf-8', 'replace').strip()}"
            )
        verify = self._run_gpg(["--batch", "--verify", "--", abs_dst])
        if verify.returncode != 0:
            raise RepoBuildError(
                f"gpg --batch --verify failed for {dst_path}: "
                f"{verify.stderr.decode('utf-8', 'replace').strip()}"
            )

    def detach_sign_and_verify(self, src_path: Path, sig_path: Path) -> None:
        _assert_regular_non_symlink(src_path, "detach-sign input")
        _assert_not_symlink(sig_path.parent, "detach-sign output directory")
        _assert_not_symlink(sig_path, "detach-sign output")
        if sig_path.exists():
            sig_path.unlink()
        abs_src = str(src_path.resolve())
        abs_sig = str(sig_path.resolve())
        proc = self._run_gpg(
            [
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--digest-algo",
                "SHA256",
                "--armor",
                "--output",
                abs_sig,
                "--detach-sign",
                "--",
                abs_src,
            ],
            stdin_bytes=self._passphrase_bytes,
        )
        if proc.returncode != 0 or not sig_path.is_file() or sig_path.stat().st_size == 0:
            raise RepoBuildError(
                f"gpg --detach-sign failed for {src_path}: "
                f"{proc.stderr.decode('utf-8', 'replace').strip()}"
            )
        verify = self._run_gpg(["--batch", "--verify", "--", abs_sig, abs_src])
        if verify.returncode != 0:
            raise RepoBuildError(
                f"gpg --batch --verify failed for {sig_path}: "
                f"{verify.stderr.decode('utf-8', 'replace').strip()}"
            )

    def verify_rpm_signature(self, rpm_path: Path) -> bool:
        """Verify an RPM's PGP/GPG signature against an isolated 0o700 ephemeral rpmdb."""
        if self._gnupghome is None:
            raise RepoBuildError("EphemeralGPGSigner is not active")
        _assert_regular_non_symlink(rpm_path, ".rpm package")
        rpmkeys_bin = self._rpmkeys_bin
        rpm_bin = self._rpm_bin
        if not rpmkeys_bin and not rpm_bin:
            raise RepoBuildError(
                "RPM signature verification requires rpmkeys or rpm executable (fail-closed)"
            )

        abs_rpm = str(rpm_path.resolve())
        rpmdb_dir = Path(tempfile.mkdtemp(prefix="rpmdb-", dir=self._gnupghome))
        os.chmod(rpmdb_dir, 0o700)
        pub_fd, pub_name = tempfile.mkstemp(prefix="rpm-pub-", suffix=".asc", dir=self._gnupghome)
        os.close(pub_fd)
        pubkey_path = Path(pub_name)
        os.chmod(pubkey_path, 0o600)
        abs_rpmdb = str(rpmdb_dir.resolve())
        abs_pubkey = str(pubkey_path.resolve())
        try:
            self.export_public_key(pubkey_path)
            import_cmd = (
                [rpmkeys_bin, "--dbpath", abs_rpmdb, "--import", "--", abs_pubkey]
                if rpmkeys_bin
                else [rpm_bin, "--dbpath", abs_rpmdb, "--import", "--", abs_pubkey]
            )
            imp = subprocess.run(import_cmd, capture_output=True, env=self._env, check=False)
            if imp.returncode != 0:
                raise RepoBuildError(
                    f"Failed to import GPG public key into ephemeral rpmdb: "
                    f"{imp.stderr.decode('utf-8', 'replace').strip()}"
                )

            verify_cmd = (
                [rpmkeys_bin, "--dbpath", abs_rpmdb, "--checksig", "--", abs_rpm]
                if rpmkeys_bin
                else [rpm_bin, "--dbpath", abs_rpmdb, "-K", "--", abs_rpm]
            )
            chk = subprocess.run(verify_cmd, capture_output=True, env=self._env, check=False)
            if chk.returncode != 0:
                return False

            chk_out = chk.stdout.decode("utf-8", "replace")
            chk_err = chk.stderr.decode("utf-8", "replace")
            abs_prefix = f"{abs_rpm}:"
            raw_prefix = f"{rpm_path}:"
            status_lines: list[str] = []
            for raw_line in chk_out.splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    continue
                if stripped.startswith(abs_prefix):
                    status_lines.append(stripped[len(abs_prefix) :])
                elif stripped.startswith(raw_prefix):
                    status_lines.append(stripped[len(raw_prefix) :])
                elif ":" in stripped and rpm_path.name in stripped.split(":", 1)[0]:
                    status_lines.append(stripped.split(":", 1)[1])
                else:
                    status_lines.append(stripped)
            status_text = "\n".join(status_lines)
            combined_upper = f"{status_text}\n{chk_err}".upper()
            if any(bad in combined_upper for bad in ("NOT OK", "MISSING KEYS", "NOKEY", "BAD")):
                return False

            status_lower = status_text.lower()
            has_sig_ok = (
                "signatures ok" in status_lower
                or (
                    bool(re.search(r"\b(pgp|gpg)\b", status_lower))
                    and bool(re.search(r"\bok\b", status_lower))
                )
            )
            return has_sig_ok
        finally:
            shutil.rmtree(rpmdb_dir, ignore_errors=True)
            try:
                pubkey_path.unlink(missing_ok=True)
            except OSError:
                pass

    def sign_rpm_package(self, rpm_path: Path) -> None:
        if self._gnupghome is None:
            raise RepoBuildError("EphemeralGPGSigner is not active")
        _assert_regular_non_symlink(rpm_path, ".rpm package")
        rpmsign_bin = self._rpmsign_bin
        if not rpmsign_bin:
            raise RepoBuildError("--sign-rpms requested but rpmsign executable was not found")
        rpmkeys_bin = self._rpmkeys_bin
        rpm_bin = self._rpm_bin
        if not rpmkeys_bin and not rpm_bin:
            raise RepoBuildError(
                "--sign-rpms requires rpmkeys or rpm executable for post-sign signature verification (fail-closed)"
            )

        abs_rpm = str(rpm_path.resolve())
        abs_gnupghome = str(self._gnupghome.resolve())
        if not SAFE_RPM_PATH_RE.match(abs_gnupghome):
            raise RepoBuildError(
                f"Refusing unsafe GNUPGHOME path in rpmsign macro: {abs_gnupghome!r}"
            )
        pp_fd, pp_name = tempfile.mkstemp(prefix="pp-", dir=self._gnupghome)
        pp_path = Path(pp_name)
        abs_pp = str(pp_path.resolve())
        try:
            os.chmod(pp_path, 0o600)
            if not SAFE_RPM_PATH_RE.match(abs_pp):
                os.close(pp_fd)
                raise RepoBuildError(
                    f"Refusing unsafe passphrase file path in rpmsign macro: {abs_pp!r}"
                )
            with os.fdopen(pp_fd, "wb") as fh:
                fh.write(self._passphrase_bytes)
            extra_args = (
                "--batch --pinentry-mode loopback "
                f"--passphrase-file {shlex.quote(abs_pp)}"
            )
            proc = subprocess.run(
                [
                    rpmsign_bin,
                    "--addsign",
                    "--define",
                    f"_gpg_name {self.fingerprint}",
                    "--define",
                    f"_gpg_path {abs_gnupghome}",
                    "--define",
                    "_gpg_digest_algo sha256",
                    "--define",
                    "__gpg_check_password_cmd /bin/true",
                    "--define",
                    f"_gpg_sign_cmd_extra_args {extra_args}",
                    "--",
                    abs_rpm,
                ],
                capture_output=True,
                env=self._env,
                check=False,
            )
            if proc.returncode != 0:
                raise RepoBuildError(
                    f"rpmsign failed for {rpm_path}: "
                    f"{proc.stderr.decode('utf-8', 'replace').strip()}"
                )

            if not self.verify_rpm_signature(rpm_path):
                raise RepoBuildError(
                    f"Post-sign RPM signature verification failed for {rpm_path}"
                )
        finally:
            try:
                if pp_path.exists():
                    pp_path.write_bytes(b"\x00" * len(self._passphrase_bytes))
                    pp_path.unlink()
            except OSError:
                pass


def _collect_packages_from_dir(root_dir: Path, suffix: str, *, recursive: bool) -> list[Path]:
    """Collect matching package files while rejecting any symlinks in the directory tree."""
    _assert_non_symlink_dir(root_dir, f"package source directory ({suffix})")
    found: list[Path] = []
    if recursive:
        for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
            current = Path(dirpath)
            for dname in sorted(dirnames):
                child_dir = current / dname
                if child_dir.is_symlink():
                    raise ValueError(f"Symlink directory forbidden inside package source: {child_dir}")
            for fname in sorted(filenames):
                if fname.endswith(suffix):
                    fpath = current / fname
                    _assert_regular_non_symlink(fpath, f"{suffix} package")
                    found.append(fpath)
    else:
        for entry in sorted(root_dir.iterdir(), key=lambda p: p.name):
            if entry.name.endswith(suffix):
                _assert_regular_non_symlink(entry, f"{suffix} package")
                found.append(entry)
    return found


def _format_packages_stanza(
    control_fields: dict[str, str],
    rel_filename: str,
    digests: dict[str, Any],
) -> str:
    lines: list[str] = []
    for key, val in control_fields.items():
        if key.lower() in _COMPUTED_APT_FIELDS:
            continue
        lines.append(f"{key}: {val}")
    lines.append(f"Filename: {rel_filename}")
    lines.append(f"Size: {digests['size']}")
    lines.append(f"MD5sum: {digests['md5']}")
    lines.append(f"SHA1: {digests['sha1']}")
    lines.append(f"SHA256: {digests['sha256']}")
    return "\n".join(lines)


def _rfc2822_utc_now() -> str:
    ts = datetime.now(timezone.utc).timestamp()
    return formatdate(ts, usegmt=True).replace("GMT", "UTC")


def _safe_mkdir(root: Path, rel_path: Path) -> Path:
    """Create nested directories under root while rejecting any pre-existing live or dangling symlink."""
    _assert_not_symlink(root, "repository output root")
    if root.exists():
        _assert_non_symlink_dir(root, "repository output root")
    else:
        root.mkdir(parents=True, exist_ok=True)
    cursor = root
    for part in rel_path.parts:
        cursor = cursor / part
        _assert_not_symlink(cursor, "repository output directory")
        if cursor.exists():
            _assert_non_symlink_dir(cursor, "repository output directory")
        else:
            cursor.mkdir()
    return cursor


def _validate_release_metadata(origin: str, label: str, suite: str, codename: str) -> None:
    """Prevent Debian Release stanza header injection via CLI metadata fields."""
    for field_name, value in (("origin", origin), ("label", label)):
        if not value or not RELEASE_HEADER_VAL_RE.match(value):
            raise ValueError(f"Invalid APT Release {field_name} value: {value!r}")
    for field_name, value in (("suite", suite), ("codename", codename)):
        if not value or not SUITE_NAME_RE.match(value) or ".." in value:
            raise ValueError(f"Invalid APT Release {field_name} value: {value!r}")


def build_apt_repo(
    *,
    deb_files: Iterable[Path],
    out_dir: Path,
    signer: EphemeralGPGSigner,
    origin: str = "VulnParse-Pin",
    label: str = "VulnParse-Pin",
    suite: str = "stable",
    codename: str = "stable",
) -> dict[str, Any]:
    """Build signed APT repository under out_dir/apt/."""
    _validate_release_metadata(origin, label, suite, codename)
    apt_root = out_dir / "apt"
    by_filename: dict[str, dict[str, Any]] = {}
    by_coord: dict[tuple[str, str, str], str] = {}

    for src in deb_files:
        _assert_regular_non_symlink(src, ".deb package")
        fname = validate_deb_filename(src.name)
        fields = parse_deb_control_fields(src)
        digests = _compute_file_digests(src)

        existing = by_filename.get(fname)
        if existing is not None:
            if existing["digests"]["sha256"] != digests["sha256"]:
                raise ValueError(
                    f"Conflicting SHA-256 for duplicate .deb filename {fname}: "
                    f"{existing['digests']['sha256']} != {digests['sha256']}"
                )
            continue

        coord = (fields["Package"], fields["Version"], fields["Architecture"])
        prev_sha = by_coord.get(coord)
        if prev_sha is not None and prev_sha != digests["sha256"]:
            raise ValueError(
                f"Conflicting SHA-256 for duplicate Debian package coordinate {coord}"
            )
        by_coord[coord] = digests["sha256"]

        pkg_name = fields["Package"]
        pool_prefix = pkg_name[:4] if pkg_name.startswith("lib") and len(pkg_name) >= 4 else pkg_name[0]
        rel_filename = f"pool/main/{pool_prefix}/{pkg_name}/{fname}"
        dest_dir = _safe_mkdir(out_dir, Path("apt") / "pool" / "main" / pool_prefix / pkg_name)
        dest_path = dest_dir / fname
        _assert_not_symlink(dest_path, "APT pool .deb target")
        shutil.copyfile(src, dest_path)

        by_filename[fname] = {
            "filename": fname,
            "rel_filename": rel_filename,
            "fields": fields,
            "digests": digests,
        }

    records = sorted(
        by_filename.values(),
        key=lambda r: (r["fields"]["Package"], r["fields"]["Version"], r["rel_filename"]),
    )

    dists_stable = _safe_mkdir(out_dir, Path("apt") / "dists" / suite)
    index_entries: list[tuple[str, dict[str, Any]]] = []

    for arch in SUPPORTED_APT_ARCHES:
        arch_records = [
            r for r in records if r["fields"]["Architecture"] in (arch, "all")
        ]
        stanzas = [
            _format_packages_stanza(r["fields"], r["rel_filename"], r["digests"])
            for r in arch_records
        ]
        packages_text = ("\n\n".join(stanzas) + "\n") if stanzas else ""
        packages_bytes = packages_text.encode("utf-8")
        packages_gz_bytes = _deterministic_gzip(packages_bytes)

        bin_dir = _safe_mkdir(out_dir, Path("apt") / "dists" / suite / "main" / f"binary-{arch}")

        pkg_file = bin_dir / "Packages"
        pkg_gz_file = bin_dir / "Packages.gz"
        _assert_not_symlink(pkg_file, "APT Packages index")
        _assert_not_symlink(pkg_gz_file, "APT Packages.gz index")
        pkg_file.write_bytes(packages_bytes)
        pkg_gz_file.write_bytes(packages_gz_bytes)

        index_entries.append((f"main/binary-{arch}/Packages", _compute_bytes_digests(packages_bytes)))
        index_entries.append((f"main/binary-{arch}/Packages.gz", _compute_bytes_digests(packages_gz_bytes)))

    index_entries.sort(key=lambda item: item[0])

    release_lines = [
        f"Origin: {origin}",
        f"Label: {label}",
        f"Suite: {suite}",
        f"Codename: {codename}",
        f"Date: {_rfc2822_utc_now()}",
        f"Architectures: {' '.join(SUPPORTED_APT_ARCHES)}",
        "Components: main",
        f"Description: {origin} APT Repository",
        "MD5Sum:",
        *[f" {d['md5']} {d['size']} {rel}" for rel, d in index_entries],
        "SHA1:",
        *[f" {d['sha1']} {d['size']} {rel}" for rel, d in index_entries],
        "SHA256:",
        *[f" {d['sha256']} {d['size']} {rel}" for rel, d in index_entries],
    ]
    release_path = dists_stable / "Release"
    _assert_not_symlink(release_path, "APT Release file")
    release_path.write_text("\n".join(release_lines) + "\n", encoding="utf-8")

    inrelease_path = dists_stable / "InRelease"
    release_gpg_path = dists_stable / "Release.gpg"
    _assert_not_symlink(inrelease_path, "APT InRelease file")
    _assert_not_symlink(release_gpg_path, "APT Release.gpg file")
    signer.clearsign_and_verify(release_path, inrelease_path)
    signer.detach_sign_and_verify(release_path, release_gpg_path)

    return {
        "deb_count": len(records),
        "release": str(release_path),
        "inrelease": str(inrelease_path),
        "release_gpg": str(release_gpg_path),
    }


def build_rpm_repo(
    *,
    rpm_files: Iterable[Path],
    out_dir: Path,
    signer: EphemeralGPGSigner,
    sign_rpms: bool = False,
    existing_rpm_files: Iterable[Path] = (),
) -> dict[str, Any]:
    """Build signed RPM repository under out_dir/rpm/ preserving historical RPM immutability."""
    rpm_root = out_dir / "rpm"
    by_filename: dict[str, dict[str, Any]] = {}

    # 1. Preserve historical RPMs from existing_pool_dir byte-for-byte without re-signing.
    for src in existing_rpm_files:
        _validate_rpm_magic(src)
        fname = src.name
        digests = _compute_file_digests(src)
        existing = by_filename.get(fname)
        if existing is not None:
            if existing["sha256"] != digests["sha256"]:
                raise ValueError(
                    f"Conflicting SHA-256 for duplicate historical .rpm filename {fname}: "
                    f"{existing['sha256']} != {digests['sha256']}"
                )
            continue
        packages_dir = _safe_mkdir(out_dir, Path("rpm") / "packages")
        dest_path = packages_dir / fname
        _assert_not_symlink(dest_path, "RPM pool package target")
        shutil.copyfile(src, dest_path)
        by_filename[fname] = {"path": dest_path, "sha256": digests["sha256"], "is_new": False}

    # 2. Copy newly built RPMs; sign ONLY new RPMs so immutable CDN blobs are never mutated.
    for src in rpm_files:
        _validate_rpm_magic(src)
        fname = src.name
        digests = _compute_file_digests(src)
        existing = by_filename.get(fname)
        if existing is not None:
            if existing["sha256"] != digests["sha256"]:
                if sign_rpms and not existing["is_new"]:
                    try:
                        existing_imm = compute_rpm_immutable_digest(existing["path"])
                        src_imm = compute_rpm_immutable_digest(src)
                    except ValueError as exc:
                        raise ValueError(
                            f"Conflicting SHA-256 for duplicate .rpm filename {fname} "
                            f"(immutable RPM header/payload verification failed: {exc})"
                        ) from exc
                    if existing_imm == src_imm and signer.verify_rpm_signature(existing["path"]):
                        continue
                raise ValueError(
                    f"Conflicting SHA-256 for duplicate .rpm filename {fname}: "
                    f"{existing['sha256']} != {digests['sha256']}"
                )
            if sign_rpms and not existing["is_new"]:
                if not signer.verify_rpm_signature(existing["path"]):
                    raise ValueError(
                        f"Existing pool .rpm {fname} matches raw SHA-256 of incoming package "
                        f"but failed GPG signature verification under --sign-rpms (unsigned or untrusted pool artifact)"
                    )
            continue
        packages_dir = _safe_mkdir(out_dir, Path("rpm") / "packages")
        dest_path = packages_dir / fname
        _assert_not_symlink(dest_path, "RPM pool package target")
        shutil.copyfile(src, dest_path)
        by_filename[fname] = {"path": dest_path, "sha256": digests["sha256"], "is_new": True}

    if not by_filename:
        return {"rpm_count": 0, "signed_new_rpm_count": 0, "repomd": None, "repomd_asc": None}

    signed_new = 0
    if sign_rpms:
        for fname in sorted(by_filename):
            if by_filename[fname]["is_new"]:
                signer.sign_rpm_package(by_filename[fname]["path"])
                signed_new += 1

    createrepo_bin = shutil.which("createrepo_c")
    if not createrepo_bin:
        raise RepoBuildError(
            "createrepo_c executable not found on PATH while building RPM repository (fail-closed)"
        )

    repodata_dir = rpm_root / "repodata"
    repomd_path = repodata_dir / "repomd.xml"
    repomd_asc_path = repodata_dir / "repomd.xml.asc"
    _assert_not_symlink(repodata_dir, "RPM repodata directory")
    _assert_not_symlink(repomd_path, "RPM repomd.xml")
    _assert_not_symlink(repomd_asc_path, "RPM repomd.xml.asc")

    proc = subprocess.run(
        [createrepo_bin, "--update", str(rpm_root)],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RepoBuildError(
            f"createrepo_c failed (rc={proc.returncode}): "
            f"{proc.stderr.decode('utf-8', 'replace').strip()}"
        )

    if not repomd_path.is_file():
        raise RepoBuildError(f"createrepo_c did not produce {repomd_path}")
    _assert_regular_non_symlink(repomd_path, "RPM repomd.xml")
    _assert_not_symlink(repomd_asc_path, "RPM repomd.xml.asc")
    signer.detach_sign_and_verify(repomd_path, repomd_asc_path)

    return {
        "rpm_count": len(by_filename),
        "signed_new_rpm_count": signed_new,
        "repomd": str(repomd_path),
        "repomd_asc": str(repomd_asc_path),
    }


def build_repositories(
    *,
    out_dir: Path,
    gpg_private_key: str,
    gpg_passphrase: str,
    deb_dirs: Sequence[Path] = (),
    rpm_dirs: Sequence[Path] = (),
    existing_pool_dir: Path | None = None,
    sign_rpms: bool = False,
    origin: str = "VulnParse-Pin",
    label: str = "VulnParse-Pin",
    suite: str = "stable",
    codename: str = "stable",
) -> dict[str, Any]:
    """Orchestrate APT + RPM repository generation and ephemeral GPG signing."""
    _assert_not_symlink(out_dir, "output directory")
    out_dir.mkdir(parents=True, exist_ok=True)

    deb_files: list[Path] = []
    existing_rpm_files: list[Path] = []
    new_rpm_files: list[Path] = []

    if existing_pool_dir is not None:
        _assert_not_symlink(existing_pool_dir, "existing pool directory")
        if existing_pool_dir.exists():
            _assert_non_symlink_dir(existing_pool_dir, "existing pool directory")
            apt_pool = existing_pool_dir / "apt" / "pool"
            _assert_not_symlink(apt_pool, "existing APT pool directory")
            if apt_pool.exists():
                deb_files.extend(_collect_packages_from_dir(apt_pool, ".deb", recursive=True))
            rpm_pool = existing_pool_dir / "rpm" / "packages"
            _assert_not_symlink(rpm_pool, "existing RPM pool directory")
            if rpm_pool.exists():
                existing_rpm_files.extend(_collect_packages_from_dir(rpm_pool, ".rpm", recursive=False))

    for ddir in deb_dirs:
        deb_files.extend(_collect_packages_from_dir(ddir, ".deb", recursive=False))
    for rdir in rpm_dirs:
        new_rpm_files.extend(_collect_packages_from_dir(rdir, ".rpm", recursive=False))

    with EphemeralGPGSigner(gpg_private_key, gpg_passphrase) as signer:
        gpg_key_path = out_dir / "gpg.key"
        _assert_not_symlink(gpg_key_path, "GPG public key output")
        signer.export_public_key(gpg_key_path)

        apt_summary = build_apt_repo(
            deb_files=deb_files,
            out_dir=out_dir,
            signer=signer,
            origin=origin,
            label=label,
            suite=suite,
            codename=codename,
        )
        rpm_summary = build_rpm_repo(
            rpm_files=new_rpm_files,
            existing_rpm_files=existing_rpm_files,
            out_dir=out_dir,
            signer=signer,
            sign_rpms=sign_rpms,
        )

    return {
        "gpg_key": str(gpg_key_path),
        "apt": apt_summary,
        "rpm": rpm_summary,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and GPG-sign VulnParse-Pin APT and RPM repositories."
    )
    parser.add_argument(
        "--deb-dir",
        action="append",
        default=[],
        type=Path,
        help="Directory containing .deb packages (repeatable).",
    )
    parser.add_argument(
        "--rpm-dir",
        action="append",
        default=[],
        type=Path,
        help="Directory containing .rpm packages (repeatable).",
    )
    parser.add_argument(
        "--existing-pool-dir",
        type=Path,
        default=None,
        help="Directory containing previously synced apt/pool and rpm/packages.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output repository root directory.",
    )
    parser.add_argument(
        "--sign-rpms",
        action="store_true",
        help="Sign individual .rpm packages with rpmsign before running createrepo_c.",
    )
    parser.add_argument("--origin", default="VulnParse-Pin")
    parser.add_argument("--label", default="VulnParse-Pin")
    parser.add_argument("--suite", default="stable")
    parser.add_argument("--codename", default="stable")

    args = parser.parse_args(argv)
    private_key = os.environ.get("GPG_PRIVATE_KEY", "")
    passphrase = os.environ.get("GPG_PASSPHRASE", "")

    summary = build_repositories(
        out_dir=args.out_dir,
        gpg_private_key=private_key,
        gpg_passphrase=passphrase,
        deb_dirs=args.deb_dir,
        rpm_dirs=args.rpm_dir,
        existing_pool_dir=args.existing_pool_dir,
        sign_rpms=args.sign_rpms,
        origin=args.origin,
        label=args.label,
        suite=args.suite,
        codename=args.codename,
    )
    print(
        f"Built APT ({summary['apt']['deb_count']} debs) and RPM ({summary['rpm']['rpm_count']} rpms) "
        f"repositories in {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
