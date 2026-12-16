# SPDX-License-Identifier: Apache-2.0
# Portable Source-Built Container Image for VulnParse-Pin (Apache-2.0)
#
# Build directly from this repository checkout:
#   docker build -t vulnparse-pin:2.2.0-rc1 .
#   docker build --build-arg EXTRAS="" -t vulnparse-pin:2.2.0-rc1-headless .
#
# Run offline demo with read-only rootfs, dropped capabilities, and mounted workspace/cache:
#   docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
#     --tmpfs /tmp:rw,noexec,nosuid \
#     -v "$PWD:/work" -v "vpp-cache:/cache" \
#     vulnparse-pin:2.2.0-rc1 demo --no-ui --output-dir /work/vpp_demo_output --db /work/.vpp-demo.db

# --- Stage 1: Build virtual environment and install VulnParse-Pin from source ---
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ARG EXTRAS="ui,mcp"
ARG PIP_NO_INDEX="0"
ARG PIP_FIND_LINKS=""

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src/ ./src/
COPY packaging/requirements-*.txt ./packaging/
COPY LICENSE wheelhous[e] /wheels/

RUN set -eu \
    && case "$EXTRAS" in \
         "") deps_req="packaging/requirements-core.txt" ;; \
         "ui") deps_req="packaging/requirements-ui.txt" ;; \
         "ui,mcp"|"mcp,ui") deps_req="packaging/requirements-runtime.txt" ;; \
         *) \
           echo "ERROR: Unsupported EXTRAS='$EXTRAS'; expected '', 'ui', or 'ui,mcp' (fail-closed hash-pinned build)." >&2; \
           exit 1; \
           ;; \
       esac \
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
    && mkdir -p /tmp/vpp-dist \
    && no_index="$(printf '%s' "$PIP_NO_INDEX" | tr '[:upper:]' '[:lower:]')" \
    && case "$no_index" in \
         1|true|yes|on) \
           if [ -z "$PIP_FIND_LINKS" ]; then \
             echo "ERROR: PIP_NO_INDEX=$PIP_NO_INDEX requires PIP_FIND_LINKS to be set (fail-closed offline build)." >&2; \
             exit 1; \
           fi; \
           set -- "$PIP_FIND_LINKS"/build-*.whl; \
           if [ -f "$1" ]; then \
             python -m venv /tmp/build-venv; \
             PIP_NO_INDEX=1 PIP_FIND_LINKS="$PIP_FIND_LINKS" /tmp/build-venv/bin/pip install --no-cache-dir --no-index --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: -r packaging/requirements-build.txt; \
             /tmp/build-venv/bin/python -m build --no-isolation --wheel --outdir /tmp/vpp-dist /build; \
           else \
             set -- "$PIP_FIND_LINKS"/vulnparse_pin-*.whl; \
             if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then \
               echo "ERROR: Offline build requires build-*.whl or exactly one prebuilt vulnparse_pin-*.whl in PIP_FIND_LINKS='$PIP_FIND_LINKS' (fail-closed)." >&2; \
               exit 1; \
             fi; \
             cp "$1" /tmp/vpp-dist/; \
           fi; \
           python -c 'import hashlib, pathlib; ws = sorted(pathlib.Path("/tmp/vpp-dist").glob("vulnparse_pin-*.whl")); assert len(ws) == 1, f"Expected 1 wheel in /tmp/vpp-dist, found {ws}"; w = ws[0].resolve(); pathlib.Path("/tmp/vpp-local-wheel.txt").write_text(f"{w} --hash=sha256:{hashlib.sha256(w.read_bytes()).hexdigest()}\n", encoding="utf-8")'; \
           PIP_NO_INDEX=1 PIP_FIND_LINKS="$PIP_FIND_LINKS" /opt/vpp-venv/bin/pip install --no-cache-dir --no-index --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: -r "$deps_req"; \
           PIP_NO_INDEX=1 /opt/vpp-venv/bin/pip install --no-cache-dir --no-index --no-deps --require-hashes -r /tmp/vpp-local-wheel.txt; \
           ;; \
         0|false|no|off|"") \
           python -m venv /tmp/build-venv; \
           if [ -n "$PIP_FIND_LINKS" ]; then \
             /tmp/build-venv/bin/pip install --no-cache-dir --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: -r packaging/requirements-build.txt; \
           else \
             /tmp/build-venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r packaging/requirements-build.txt; \
           fi; \
           /tmp/build-venv/bin/python -m build --no-isolation --wheel --outdir /tmp/vpp-dist /build; \
           python -c 'import hashlib, pathlib; ws = sorted(pathlib.Path("/tmp/vpp-dist").glob("vulnparse_pin-*.whl")); assert len(ws) == 1, f"Expected 1 wheel in /tmp/vpp-dist, found {ws}"; w = ws[0].resolve(); pathlib.Path("/tmp/vpp-local-wheel.txt").write_text(f"{w} --hash=sha256:{hashlib.sha256(w.read_bytes()).hexdigest()}\n", encoding="utf-8")'; \
           if [ -n "$PIP_FIND_LINKS" ]; then \
             /opt/vpp-venv/bin/pip install --no-cache-dir --find-links="$PIP_FIND_LINKS" --require-hashes --only-binary=:all: -r "$deps_req"; \
           else \
             /opt/vpp-venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r "$deps_req"; \
           fi; \
           /opt/vpp-venv/bin/pip install --no-cache-dir --no-index --no-deps --require-hashes -r /tmp/vpp-local-wheel.txt; \
           ;; \
         *) \
           echo "ERROR: Unsupported PIP_NO_INDEX value '$PIP_NO_INDEX'." >&2; \
           exit 1; \
           ;; \
       esac \
    && /opt/vpp-venv/bin/pip check \
    && rm -rf /tmp/build-venv /tmp/vpp-dist /tmp/vpp-local-wheel.txt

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

ARG VPP_VERSION="2.2.0-rc1"

LABEL org.opencontainers.image.title="VulnParse-Pin" \
      org.opencontainers.image.description="Audit-defensible vulnerability triage, BOD 26-04 SSVC decisioning, and multi-scanner normalization engine (vpp)." \
      org.opencontainers.image.version="${VPP_VERSION}" \
      org.opencontainers.image.url="https://vulnparse-pin.com" \
      org.opencontainers.image.source="https://github.com/QT-Ashley/VulnParse-Pin" \
      org.opencontainers.image.documentation="https://vulnparse-pin.com/docs" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Quashawn Ashley"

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
