# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Pure-stdlib AWS Signature Version 4 client for atomic Cloudflare R2 package repo sync."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import tempfile
from typing import Any, Mapping, Sequence
import urllib.parse
import xml.etree.ElementTree as ET

ACCOUNT_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\Z")
OBJECT_KEY_RE = re.compile(r"^[A-Za-z0-9._+/~-]+\Z")
XML_FORBIDDEN_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)

IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable"
METADATA_CACHE_CONTROL = "public, max-age=0, must-revalidate"

PHASE_A_SUFFIXES = (".deb", ".rpm")
TRANSIENT_HTTP_STATUSES = frozenset({429, 502, 503, 504})
MAX_LIST_PAGES = 10000


class R2SyncError(RuntimeError):
    """Raised on any Cloudflare R2 API, validation, or atomic-upload error."""


def validate_account_id(account_id: str) -> str:
    if not account_id or not ACCOUNT_ID_RE.match(account_id):
        raise ValueError(
            f"Invalid Cloudflare R2 account_id (expected 32 lowercase hex chars): {account_id!r}"
        )
    return account_id


def validate_bucket(bucket: str) -> str:
    if not bucket or not BUCKET_RE.match(bucket):
        raise ValueError(f"Invalid Cloudflare R2 bucket name: {bucket!r}")
    return bucket


def validate_object_key(key: str) -> str:
    """Strictly validate an S3/R2 object key against path traversal and control chars."""
    if (
        not key
        or key.startswith("/")
        or key.endswith("/")
        or "\\" in key
        or "\x00" in key
        or "//" in key
        or not OBJECT_KEY_RE.match(key)
    ):
        raise ValueError(f"Invalid R2 object key: {key!r}")
    for segment in key.split("/"):
        if segment in ("", ".", ".."):
            raise ValueError(f"Path traversal segment forbidden in R2 object key: {key!r}")
    return key


def validate_prefix(prefix: str) -> str:
    """Validate an S3/R2 listing prefix (empty allowed, otherwise traversal-free)."""
    if prefix == "":
        return ""
    trimmed = prefix.rstrip("/")
    if not trimmed:
        raise ValueError(f"Invalid R2 prefix: {prefix!r}")
    validate_object_key(trimmed)
    return prefix


def _validate_endpoint(
    account_id: str,
    endpoint_url: str | None,
    allow_insecure_loopback: bool,
) -> tuple[str, str, int, str]:
    """Return (scheme, host, port, host_header) strictly confining endpoints."""
    if endpoint_url is None:
        host = f"{account_id}.r2.cloudflarestorage.com"
        return ("https", host, 443, host)

    if not allow_insecure_loopback:
        raise ValueError(
            "Custom endpoint_url is forbidden in production mode (only https://<account_id>.r2.cloudflarestorage.com allowed)"
        )

    parsed = urllib.parse.urlparse(endpoint_url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port is None
        or not (1 <= parsed.port <= 65535)
        or parsed.path not in ("", "/")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValueError(
            f"Custom endpoint_url is strictly limited to http://127.0.0.1:<port> loopback test servers: {endpoint_url!r}"
        )

    host_header = f"127.0.0.1:{parsed.port}"
    return ("http", "127.0.0.1", parsed.port, host_header)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_aws_v4(
    *,
    method: str,
    raw_path: str,
    query_params: Mapping[str, str] | None,
    host_header: str,
    access_key_id: str,
    secret_access_key: str,
    payload: bytes = b"",
    extra_headers: Mapping[str, str] | None = None,
    region: str = "auto",
    service: str = "s3",
    now: datetime | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers for Cloudflare R2 S3 API."""
    if now is None:
        now = datetime.now(timezone.utc)
    else:
        now = now.astimezone(timezone.utc)

    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()

    canonical_uri = urllib.parse.quote(raw_path if raw_path.startswith("/") else f"/{raw_path}", safe="/-_.~")

    if query_params:
        encoded_items = sorted(
            (
                urllib.parse.quote(str(k), safe="-_.~"),
                urllib.parse.quote(str(v), safe="-_.~"),
            )
            for k, v in query_params.items()
        )
        canonical_querystring = "&".join(f"{k}={v}" for k, v in encoded_items)
    else:
        canonical_querystring = ""

    headers_to_sign: dict[str, str] = {
        "host": host_header.strip(),
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    outgoing_headers: dict[str, str] = {
        "Host": host_header.strip(),
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }

    if extra_headers:
        for k, v in extra_headers.items():
            clean_val = " ".join(str(v).strip().split())
            outgoing_headers[k] = clean_val
            lower_k = k.lower()
            if lower_k in ("cache-control", "content-type"):
                headers_to_sign[lower_k] = clean_val

    sorted_header_names = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{name}:{headers_to_sign[name]}\n" for name in sorted_header_names)
    signed_headers = ";".join(sorted_header_names)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    outgoing_headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return outgoing_headers


def content_type_for_key(key: str) -> str:
    """Return an accurate Content-Type for APT/RPM repository artifacts."""
    name = key.rsplit("/", 1)[-1]
    if key.endswith(".deb"):
        return "application/vnd.debian.binary-package"
    if key.endswith(".rpm"):
        return "application/x-rpm"
    if name == "gpg.key":
        return "application/pgp-keys"
    if key.endswith(".asc") or key.endswith(".gpg"):
        return "application/pgp-signature"
    if key.endswith(".gz"):
        return "application/gzip"
    if key.endswith(".xz"):
        return "application/x-xz"
    if key.endswith(".zst"):
        return "application/zstd"
    if key.endswith(".xml"):
        return "application/xml"
    if key.endswith(".sqlite"):
        return "application/vnd.sqlite3"
    if name in ("Packages", "Release", "InRelease"):
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def _is_phase_a_blob(key: str) -> bool:
    return key.endswith(PHASE_A_SUFFIXES)


def _phase_b_sort_key(key: str) -> tuple[int, str]:
    """Upload secondary metadata, then detached signatures (.asc/.gpg), then Release/repomd.xml, and InRelease last."""
    name = key.rsplit("/", 1)[-1]
    if name == "InRelease":
        return (3, key)
    if name in ("Release", "repomd.xml"):
        return (2, key)
    if name.endswith((".asc", ".gpg")):
        return (1, key)
    return (0, key)


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


@dataclass(frozen=True)
class R2Config:
    account_id: str
    bucket: str
    access_key_id: str
    secret_access_key: str
    endpoint_url: str | None = None
    allow_insecure_loopback: bool = False
    timeout_seconds: float = 60.0
    max_retries: int = 2

    def __post_init__(self) -> None:
        validate_account_id(self.account_id)
        validate_bucket(self.bucket)
        if not self.access_key_id or not self.access_key_id.strip():
            raise ValueError("R2 access_key_id must not be empty")
        if not self.secret_access_key or not self.secret_access_key.strip():
            raise ValueError("R2 secret_access_key must not be empty")
        for label, cred in (("access_key_id", self.access_key_id), ("secret_access_key", self.secret_access_key)):
            if any(ch in cred for ch in ("\r", "\n", "\x00")) or any(ord(c) < 0x20 for c in cred):
                raise ValueError(f"Control characters forbidden in R2 {label}")
        if self.max_retries < 0 or self.max_retries > 5:
            raise ValueError(f"max_retries must be between 0 and 5, got {self.max_retries}")
        _validate_endpoint(self.account_id, self.endpoint_url, self.allow_insecure_loopback)


class R2Client:
    """Minimal, fail-closed, pure-stdlib S3v4 client for Cloudflare R2."""

    def __init__(self, config: R2Config) -> None:
        self.config = config
        self._scheme, self._host, self._port, self._host_header = _validate_endpoint(
            config.account_id,
            config.endpoint_url,
            config.allow_insecure_loopback,
        )
        self._ssl_context: ssl.SSLContext | None = None
        if self._scheme == "https":
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            self._ssl_context = ctx

    def _request(
        self,
        method: str,
        raw_path: str,
        *,
        query_params: Mapping[str, str] | None = None,
        body: bytes = b"",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        quoted_path = urllib.parse.quote(raw_path if raw_path.startswith("/") else f"/{raw_path}", safe="/-_.~")
        if query_params:
            qs = "&".join(
                f"{urllib.parse.quote(str(k), safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
                for k, v in sorted(query_params.items())
            )
            request_target = f"{quoted_path}?{qs}"
        else:
            request_target = quoted_path

        last_exc: OSError | None = None
        for attempt in range(self.config.max_retries + 1):
            headers = sign_aws_v4(
                method=method,
                raw_path=raw_path,
                query_params=query_params,
                host_header=self._host_header,
                access_key_id=self.config.access_key_id,
                secret_access_key=self.config.secret_access_key,
                payload=body,
                extra_headers=extra_headers,
                region="auto",
                service="s3",
            )
            if body or method.upper() == "PUT":
                headers["Content-Length"] = str(len(body))

            conn: http.client.HTTPConnection
            if self._scheme == "https":
                conn = http.client.HTTPSConnection(
                    self._host,
                    self._port,
                    timeout=self.config.timeout_seconds,
                    context=self._ssl_context,
                )
            else:
                conn = http.client.HTTPConnection(
                    self._host,
                    self._port,
                    timeout=self.config.timeout_seconds,
                )

            try:
                conn.request(method.upper(), request_target, body=body if body else None, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            except OSError as exc:
                last_exc = exc
                if attempt < self.config.max_retries:
                    continue
                raise R2SyncError(f"R2 {method} {request_target} network error: {exc}") from exc
            finally:
                conn.close()

            if resp.status in TRANSIENT_HTTP_STATUSES and attempt < self.config.max_retries:
                continue
            return resp.status, resp_headers, resp_body

        raise R2SyncError(f"R2 {method} {request_target} network error: {last_exc}")

    def list_objects(self, prefix: str = "") -> list[dict[str, Any]]:
        """Paginated ListObjectsV2 rejecting unsafe/traversal keys fail-closed."""
        clean_prefix = validate_prefix(prefix)
        results: list[dict[str, Any]] = []
        continuation_token: str | None = None

        for _ in range(MAX_LIST_PAGES):
            params: dict[str, str] = {"list-type": "2"}
            if clean_prefix:
                params["prefix"] = clean_prefix
            if continuation_token:
                params["continuation-token"] = continuation_token

            status, _, body = self._request("GET", f"/{self.config.bucket}", query_params=params)
            if status != 200:
                raise R2SyncError(
                    f"ListObjectsV2 failed (HTTP {status}): {body.decode('utf-8', 'replace')[:300]}"
                )

            try:
                xml_text = body.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise R2SyncError(f"Non-UTF-8 ListObjectsV2 XML response: {exc}") from exc
            if XML_FORBIDDEN_RE.search(xml_text):
                raise R2SyncError("Rejected XML response containing DOCTYPE or ENTITY declaration")

            try:
                root = ET.fromstring(xml_text)
            except ET.ParseError as exc:
                raise R2SyncError(f"Malformed ListObjectsV2 XML response: {exc}") from exc

            is_truncated = False
            next_token: str | None = None

            for child in root:
                tag = _strip_xml_ns(child.tag)
                if tag == "Contents":
                    key_val = ""
                    etag_val = ""
                    size_val = 0
                    for elem in child:
                        etag_name = _strip_xml_ns(elem.tag)
                        text = (elem.text or "").strip()
                        if etag_name == "Key":
                            key_val = text
                        elif etag_name == "ETag":
                            etag_val = text.strip('"')
                        elif etag_name == "Size":
                            try:
                                size_val = int(text) if text else 0
                            except ValueError as exc:
                                raise R2SyncError(f"Non-integer object Size in ListObjectsV2 XML: {text!r}") from exc
                            if size_val < 0:
                                raise R2SyncError(f"Negative object Size in ListObjectsV2 XML: {size_val}")
                    if key_val.endswith("/") and size_val == 0:
                        # Safely ignore 0-byte R2 dashboard directory marker objects after validating traversal safety.
                        validate_prefix(key_val)
                        continue
                    validate_object_key(key_val)
                    results.append({"key": key_val, "etag": etag_val, "size": size_val})
                elif tag == "IsTruncated":
                    is_truncated = (child.text or "").strip().lower() == "true"
                elif tag == "NextContinuationToken":
                    next_token = (child.text or "").strip() or None

            if not is_truncated:
                return results
            if not next_token:
                raise R2SyncError("ListObjectsV2 reported IsTruncated=true without NextContinuationToken")
            continuation_token = next_token

        raise R2SyncError(f"ListObjectsV2 exceeded maximum page limit ({MAX_LIST_PAGES})")

    def head_object(self, key: str) -> dict[str, str] | None:
        validate_object_key(key)
        status, headers, _ = self._request("HEAD", f"/{self.config.bucket}/{key}")
        if status == 200:
            return headers
        if status == 404:
            return None
        raise R2SyncError(f"HEAD {key} failed closed with HTTP {status}")

    def get_object(self, key: str) -> bytes:
        validate_object_key(key)
        status, _, body = self._request("GET", f"/{self.config.bucket}/{key}")
        if status != 200:
            raise R2SyncError(f"GET {key} failed with HTTP {status}")
        return body

    def put_object(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str,
        cache_control: str,
    ) -> str:
        validate_object_key(key)
        status, headers, body = self._request(
            "PUT",
            f"/{self.config.bucket}/{key}",
            body=data,
            extra_headers={
                "Content-Type": content_type,
                "Cache-Control": cache_control,
            },
        )
        if status not in (200, 201):
            raise R2SyncError(
                f"PUT {key} failed with HTTP {status}: {body.decode('utf-8', 'replace')[:300]}"
            )
        return headers.get("etag", "").strip('"')

    def download_prefix(self, prefix: str, dest_dir: Path) -> list[Path]:
        """Download all objects matching prefix safely confined inside dest_dir."""
        try:
            st_dest = os.lstat(dest_dir)
        except FileNotFoundError:
            st_dest = None
        if st_dest is not None:
            if stat.S_ISLNK(st_dest.st_mode):
                raise ValueError(f"Destination directory must not be a symlink: {dest_dir}")
            if not stat.S_ISDIR(st_dest.st_mode):
                raise ValueError(f"Destination path must be a directory: {dest_dir}")
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_root = dest_dir.resolve()

        objects = self.list_objects(prefix=prefix)
        downloaded: list[Path] = []

        for obj in objects:
            key = validate_object_key(obj["key"])
            rel_parts = key.split("/")
            cursor = dest_root
            for idx, part in enumerate(rel_parts):
                cursor = cursor / part
                is_leaf = idx == len(rel_parts) - 1
                try:
                    st = os.lstat(cursor)
                except FileNotFoundError:
                    st = None
                if st is not None:
                    if stat.S_ISLNK(st.st_mode):
                        if is_leaf:
                            raise ValueError(f"Refusing to overwrite symlink target: {cursor}")
                        raise ValueError(f"Symlink encountered inside download target: {cursor}")
                    if is_leaf and not stat.S_ISREG(st.st_mode):
                        raise ValueError(f"Refusing to overwrite non-regular file target: {cursor}")
                    if not is_leaf and not stat.S_ISDIR(st.st_mode):
                        raise ValueError(f"Expected directory component inside download target: {cursor}")
                elif not is_leaf:
                    cursor.mkdir()

            target = (dest_root / key).resolve()
            if not target.is_relative_to(dest_root):
                raise ValueError(f"Download path escaped destination root: {key!r}")

            data = self.get_object(key)
            if obj["size"] >= 0 and len(data) != obj["size"]:
                raise R2SyncError(
                    f"Size mismatch downloading {key}: listed {obj['size']} bytes, received {len(data)} bytes"
                )
            listed_etag = str(obj.get("etag", "")).strip('"').lower()
            if re.fullmatch(r"[0-9a-f]{32}", listed_etag):
                actual_md5 = hashlib.md5(data).hexdigest()
                if actual_md5 != listed_etag:
                    raise R2SyncError(
                        f"MD5/ETag integrity mismatch downloading {key}: expected {listed_etag}, got {actual_md5}"
                    )

            fd, tmp_name = tempfile.mkstemp(prefix=".vpp-dl-", dir=target.parent)
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp_path, target)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

            downloaded.append(target)

        return downloaded

    def publish_repo_dir(self, repo_dir: Path) -> dict[str, list[str]]:
        """Strict atomic two-phase upload: Phase A immutable blobs first, Phase B metadata second."""
        if not repo_dir.exists():
            raise ValueError(f"Repository directory does not exist: {repo_dir}")
        st_root = os.lstat(repo_dir)
        if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
            raise ValueError(f"Repository directory must be a real directory (not symlink): {repo_dir}")

        phase_a: list[tuple[str, Path]] = []
        phase_b: list[tuple[str, Path]] = []

        for dirpath, dirnames, filenames in os.walk(repo_dir, followlinks=False):
            current = Path(dirpath)
            dirnames.sort()
            for dname in dirnames:
                dpath = current / dname
                if dpath.is_symlink():
                    raise ValueError(f"Symlink directory forbidden inside repo_dir: {dpath}")
            for fname in sorted(filenames):
                fpath = current / fname
                st = os.lstat(fpath)
                if stat.S_ISLNK(st.st_mode):
                    raise ValueError(f"Symlink file forbidden inside repo_dir: {fpath}")
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Non-regular file forbidden inside repo_dir: {fpath}")
                rel_key = fpath.relative_to(repo_dir).as_posix()
                validate_object_key(rel_key)
                if _is_phase_a_blob(rel_key):
                    phase_a.append((rel_key, fpath))
                else:
                    phase_b.append((rel_key, fpath))

        if not phase_a and not phase_b:
            raise ValueError(f"Refusing to publish empty repository directory: {repo_dir}")

        phase_a.sort(key=lambda item: item[0])
        phase_b.sort(key=lambda item: _phase_b_sort_key(item[0]))

        phase_a_uploaded: list[str] = []
        phase_a_skipped: list[str] = []
        phase_b_uploaded: list[str] = []

        # Phase A: Upload immutable .deb/.rpm blobs first. Any error aborts BEFORE Phase B!
        for key, fpath in phase_a:
            data = fpath.read_bytes()
            local_md5 = hashlib.md5(data).hexdigest()
            remote = self.head_object(key)
            if remote is not None:
                remote_etag = remote.get("etag", "").strip('"').lower()
                remote_len = remote.get("content-length", "").strip()
                if remote_etag == local_md5 and remote_len == str(len(data)):
                    phase_a_skipped.append(key)
                    continue
            self.put_object(
                key,
                data,
                content_type=content_type_for_key(key),
                cache_control=IMMUTABLE_CACHE_CONTROL,
            )
            phase_a_uploaded.append(key)

        # Phase B: ONLY reached if 100% of Phase A succeeded.
        for key, fpath in phase_b:
            data = fpath.read_bytes()
            self.put_object(
                key,
                data,
                content_type=content_type_for_key(key),
                cache_control=METADATA_CACHE_CONTROL,
            )
            phase_b_uploaded.append(key)

        return {
            "phase_a_uploaded": phase_a_uploaded,
            "phase_a_skipped": phase_a_skipped,
            "phase_b_uploaded": phase_b_uploaded,
        }


def _config_from_env() -> R2Config:
    return R2Config(
        account_id=os.environ.get("CLOUDFLARE_R2_ACCOUNT_ID", "").strip(),
        bucket=os.environ.get("CLOUDFLARE_R2_BUCKET", "").strip(),
        access_key_id=os.environ.get("CLOUDFLARE_R2_ACCESS_KEY_ID", "").strip(),
        secret_access_key=os.environ.get("CLOUDFLARE_R2_SECRET_ACCESS_KEY", "").strip(),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync VulnParse-Pin APT/RPM package repositories with Cloudflare R2."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    dl = sub.add_parser("download-pool", help="Download existing apt/pool and rpm/packages from R2.")
    dl.add_argument("--dest-dir", type=Path, required=True)
    dl.add_argument(
        "--prefix",
        action="append",
        dest="prefixes",
        default=[],
        help="Object prefix to download (defaults to apt/pool/ and rpm/packages/).",
    )

    pub = sub.add_parser("publish", help="Atomically publish built repo directory to R2 (Phase A then Phase B).")
    pub.add_argument("--repo-dir", type=Path, required=True)

    ls_cmd = sub.add_parser("list", help="List objects under a prefix in R2.")
    ls_cmd.add_argument("--prefix", default="")

    args = parser.parse_args(argv)
    client = R2Client(_config_from_env())

    if args.command == "download-pool":
        prefixes = args.prefixes or ["apt/pool/", "rpm/packages/"]
        total = 0
        for pfx in prefixes:
            files = client.download_prefix(pfx, args.dest_dir)
            total += len(files)
        print(f"Downloaded {total} existing pool object(s) into {args.dest_dir}")
        return 0

    if args.command == "publish":
        summary = client.publish_repo_dir(args.repo_dir)
        print(
            f"Published to R2: Phase A uploaded={len(summary['phase_a_uploaded'])}, "
            f"skipped={len(summary['phase_a_skipped'])}; "
            f"Phase B uploaded={len(summary['phase_b_uploaded'])}"
        )
        return 0

    if args.command == "list":
        objs = client.list_objects(prefix=args.prefix)
        for obj in objs:
            print(f"{obj['size']:>10}  {obj['key']}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
