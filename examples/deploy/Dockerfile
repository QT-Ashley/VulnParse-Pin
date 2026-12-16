# SPDX-License-Identifier: Apache-2.0
# PyPI / Wheelhouse Self-Build Dockerfile for VulnParse-Pin v2.2.0-rc1 (Apache-2.0)
#
# Use the repository-root `Dockerfile` (`docker build -t vulnparse-pin:2.2.0-rc1 .`) to
# build directly from a git checkout, or pull the official attested multi-arch image:
#   docker pull ghcr.io/qt-ashley/vulnparse-pin:2.2.0-rc1
#
# Use this standalone Dockerfile when building from PyPI or an offline wheelhouse archive
# without cloning the full repository source tree. Every dependency and the VulnParse-Pin
# binary wheel itself are verified with SHA-256 hashes (fail-closed).
#
# Build examples (replace <wheel-sha256> with the 64-hex SHA-256 from release SHA256SUMS):
#   docker build -t vulnparse-pin:2.2.0-rc1 \
#     --build-arg VPP_PYPI_SHA256=<wheel-sha256> \
#     -f examples/deploy/Dockerfile examples/deploy
#
#   # Offline build from a local wheelhouse copied into ./wheelhouse:
#   docker build -t vulnparse-pin:2.2.0-rc1 \
#     --build-arg VPP_PYPI_SHA256=<wheel-sha256> \
#     --build-arg PIP_NO_INDEX=1 \
#     --build-arg PIP_FIND_LINKS=/wheels \
#     -f examples/deploy/Dockerfile .
#
# Run with read-only rootfs and mounted workspace/cache:
#   docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
#     --tmpfs /tmp:rw,noexec,nosuid \
#     -v "$PWD:/work" -v "vpp-cache:/cache" \
#     vulnparse-pin:2.2.0-rc1 demo --no-ui --output-dir /work/vpp_demo_output --db /work/.vpp-demo.db

# --- Stage 1: Build virtual environment and install hash-verified binary wheels ---
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ARG VPP_PYPI_VERSION="2.2.0-rc1"
ARG VPP_PYPI_SHA256=""
ARG PIP_NO_INDEX="0"
ARG PIP_FIND_LINKS=""

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY Dockerfile requirements-runtime.tx[t] example[s]/deplo[y]/requirements-runtime.tx[t] /tmp/vpp-reqs/
COPY Dockerfile LICENSE* wheelhous[e] /wheels/

RUN python - <<'PY'
import os
import pathlib
import re

req_path = pathlib.Path("/tmp/vpp-reqs/requirements-runtime.txt")
if not req_path.is_file():
    raise SystemExit(
        "ERROR: Missing hash-locked requirements-runtime.txt in Docker build context (fail-closed)."
    )

version = os.environ.get("VPP_PYPI_VERSION", "")
sha256 = os.environ.get("VPP_PYPI_SHA256", "")
if not re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([a-zA-Z0-9.-]+)?\Z").match(version):
    raise SystemExit(
        f"ERROR: Invalid VPP_PYPI_VERSION={version!r}; expected semantic version like '2.2.0' (fail-closed)."
    )
if not re.compile(r"^[0-9a-f]{64}\Z").match(sha256):
    raise SystemExit(
        "ERROR: VPP_PYPI_SHA256 must be set to the 64-character lowercase hex SHA-256 digest of the "
        f"vulnparse-pin=={version} binary wheel (pass --build-arg VPP_PYPI_SHA256=<sha256>; fail-closed)."
    )


def _normalize_pep440_version(raw: str) -> str:
    cleaned = raw.strip().lower()
    match = re.fullmatch(
        r"([0-9]+(?:\.[0-9]+)*)"
        r"(?:[._-]?(alpha|a|beta|b|rc|c|pre|preview)[._-]?([0-9]+))?"
        r"(?:[._-]?(post|rev|r)[._-]?([0-9]+))?"
        r"(?:[._-]?dev[._-]?([0-9]+))?",
        cleaned,
    )
    if not match:
        return re.sub(r"[._-]+", ".", cleaned)
    rel, pre_l, pre_n, post_l, post_n, dev_n = match.groups()
    out = ".".join(str(int(part)) for part in rel.split("."))
    if pre_l is not None:
        pre_map = {
            "alpha": "a",
            "a": "a",
            "beta": "b",
            "b": "b",
            "c": "rc",
            "rc": "rc",
            "pre": "rc",
            "preview": "rc",
        }
        out += f"{pre_map[pre_l]}{int(pre_n)}"
    if post_l is not None:
        out += f".post{int(post_n)}"
    if dev_n is not None:
        out += f".dev{int(dev_n)}"
    return out


no_index = os.environ.get("PIP_NO_INDEX", "0").strip().lower()
find_links = os.environ.get("PIP_FIND_LINKS", "")
if no_index in ("1", "true", "yes", "on"):
    if not find_links:
        raise SystemExit(
            f"ERROR: PIP_NO_INDEX={no_index!r} requires PIP_FIND_LINKS to be set (fail-closed offline build)."
        )
    if find_links.lower().startswith(("http://", "https://", "ftp://")):
        raise SystemExit(
            f"ERROR: Remote URL forbidden in PIP_FIND_LINKS={find_links!r} (fail-closed)."
        )
    fl_dir = pathlib.Path(find_links)
    if not fl_dir.is_dir():
        raise SystemExit(
            f"ERROR: PIP_FIND_LINKS={find_links!r} must be an existing local directory (fail-closed)."
        )
    wheels = sorted(fl_dir.glob("vulnparse_pin-*.whl"))
    if len(wheels) != 1 or not wheels[0].is_file():
        raise SystemExit(
            f"ERROR: Offline build requires exactly one vulnparse_pin-*.whl in PIP_FIND_LINKS={find_links!r} (fail-closed)."
        )
    parts = wheels[0].stem.split("-")
    if len(parts) < 5 or parts[0].lower() != "vulnparse_pin":
        raise SystemExit(
            f"ERROR: Malformed offline wheel filename {wheels[0].name!r} (fail-closed)."
        )
    expected_ver = _normalize_pep440_version(version)
    actual_ver = _normalize_pep440_version(parts[1])
    if actual_ver != expected_ver:
        raise SystemExit(
            f"ERROR: Offline wheel {wheels[0].name!r} version {actual_ver!r} does not match "
            f"VPP_PYPI_VERSION={version!r} (normalized {expected_ver!r}; fail-closed)."
        )
PY

RUN set -eu \
    && if [ -n "$PIP_FIND_LINKS" ]; then \
         find_links_lower="$(printf '%s' "$PIP_FIND_LINKS" | tr '[:upper:]' '[:lower:]')"; \
         case "$find_links_lower" in \
           http://*|https://*|ftp://*) \
             echo "ERROR: Remote URL forbidden in PIP_FIND_LINKS='$PIP_FIND_LINKS' (fail-closed)." >&2; \
             exit 1; \
             ;; \
         esac; \
         if [ ! -d "$PIP_FIND_LINKS" ]; then \
           echo "ERROR: PIP_FIND_LINKS='$PIP_FIND_LINKS' must be an existing local directory (fail-closed)." >&2; \
           exit 1; \
         fi; \
       fi \
    && python -m venv /opt/vpp-venv \
    && no_index="$(printf '%s' "$PIP_NO_INDEX" | tr '[:upper:]' '[:lower:]')" \
    && case "$no_index" in \
         1|true|yes|on) \
           if [ -z "$PIP_FIND_LINKS" ]; then \
             echo "ERROR: PIP_NO_INDEX=$PIP_NO_INDEX requires PIP_FIND_LINKS to be set (fail-closed offline build)." >&2; \
             exit 1; \
           fi; \
           set -- "$PIP_FIND_LINKS"/vulnparse_pin-*.whl; \
           if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then \
             echo "ERROR: Offline build requires exactly one vulnparse_pin-*.whl in PIP_FIND_LINKS='$PIP_FIND_LINKS' (fail-closed)." >&2; \
             exit 1; \
           fi; \
           printf '%s --hash=sha256:%s\n' "$1" "$VPP_PYPI_SHA256" > /tmp/vpp-pkg.txt; \
           PIP_NO_INDEX=1 PIP_FIND_LINKS="$PIP_FIND_LINKS" /opt/vpp-venv/bin/pip install --no-cache-dir --no-index --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: -r /tmp/vpp-reqs/requirements-runtime.txt; \
           PIP_NO_INDEX=1 /opt/vpp-venv/bin/pip install --no-cache-dir --no-index --require-hashes --only-binary=:all: --no-deps -r /tmp/vpp-pkg.txt; \
           ;; \
         0|false|no|off|"") \
           printf 'vulnparse-pin==%s --hash=sha256:%s\n' "$VPP_PYPI_VERSION" "$VPP_PYPI_SHA256" > /tmp/vpp-pkg.txt; \
           if [ -n "$PIP_FIND_LINKS" ]; then \
             /opt/vpp-venv/bin/pip install --no-cache-dir --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: -r /tmp/vpp-reqs/requirements-runtime.txt; \
             /opt/vpp-venv/bin/pip install --no-cache-dir --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: --no-deps -r /tmp/vpp-pkg.txt; \
           else \
             /opt/vpp-venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/vpp-reqs/requirements-runtime.txt; \
             /opt/vpp-venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps -r /tmp/vpp-pkg.txt; \
           fi; \
           ;; \
         *) \
           echo "ERROR: Unsupported PIP_NO_INDEX value '$PIP_NO_INDEX'." >&2; \
           exit 1; \
           ;; \
       esac \
    && /opt/vpp-venv/bin/pip check \
    && rm -rf /tmp/vpp-reqs /tmp/vpp-pkg.txt

RUN /opt/vpp-venv/bin/python - <<'PY'
import email.parser
import email.policy
import pathlib
import re

forbidden_re = re.compile(r"(agpl|lgpl|gpl|affero|general\s+public\s+license)", re.IGNORECASE)
norm_re = re.compile(r"[-_.]+")
metadata_files = sorted(pathlib.Path("/opt/vpp-venv/lib").glob("python*/site-packages/*.dist-info/METADATA"))
if not metadata_files:
    raise SystemExit("ERROR: No .dist-info/METADATA files found in /opt/vpp-venv (fail-closed).")

vpp_count = 0
vpp_apache2 = False
for meta_path in metadata_files:
    if meta_path.is_symlink() or meta_path.parent.is_symlink():
        raise SystemExit(f"ERROR: Symlinked METADATA forbidden in /opt/vpp-venv: {meta_path}")
    raw = meta_path.read_text(encoding="utf-8", errors="strict")
    msg = email.parser.HeaderParser(policy=email.policy.compat32).parsestr(raw)
    dist_name = (msg.get("Name") or "").strip() or meta_path.parent.name
    norm_name = norm_re.sub("-", dist_name).lower()
    for hdr_name in ("License", "License-Expression", "Classifier", "License-File"):
        for hdr_val in msg.get_all(hdr_name, []):
            if forbidden_re.search(hdr_val):
                raise SystemExit(
                    f"ERROR: Forbidden copyleft license in {hdr_name} header of {dist_name!r} ({meta_path})"
                )
    if norm_name == "vulnparse-pin":
        vpp_count += 1
        declared = [
            v.strip()
            for v in (*msg.get_all("License-Expression", []), *msg.get_all("License", []))
            if v.strip()
        ]
        if any(lic == "Apache-2.0" for lic in declared):
            vpp_apache2 = True

if vpp_count != 1:
    raise SystemExit(
        f"ERROR: Expected exactly 1 'vulnparse-pin' distribution in /opt/vpp-venv, found {vpp_count}"
    )
if not vpp_apache2:
    raise SystemExit("ERROR: 'vulnparse-pin' METADATA headers missing Apache-2.0 license declaration")
print(f"Stage-1 OCI zero-copyleft audit passed ({len(metadata_files)} distributions checked)")
PY

# --- Stage 2: Minimal non-root runtime compatible with --read-only rootfs ---
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/vpp-venv/bin:${PATH}" \
    HOME="/work" \
    XDG_DATA_HOME="/cache/data" \
    XDG_CONFIG_HOME="/cache/config" \
    XDG_CACHE_HOME="/cache/xdg" \
    TMPDIR="/tmp" \
    TERM="xterm-256color"

RUN groupadd --gid 10001 vpp \
    && useradd --uid 10001 --gid 10001 --home-dir /work --shell /usr/sbin/nologin vpp \
    && mkdir -p /work /cache/data /cache/config /cache/xdg \
    && chown -R 10001:10001 /work /cache

COPY --from=builder /opt/vpp-venv /opt/vpp-venv

USER 10001:10001
WORKDIR /work

VOLUME ["/work", "/cache"]

ENTRYPOINT ["vpp"]
CMD ["--help"]
