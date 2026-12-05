# Security Features

VulnParse-Pin v2.1.0 (`Apache-2.0`) enforces fail-closed security controls across filesystem I/O, DuckDB storage, XML/SARIF/ZIP/CMDB parsing, threat-intel caches, offline ML artifacts, reporting templates, CSV exports, RunManifest verification, and the local MCP and browser workbench servers.

## Security Goals

- Prevent path traversal, ancestor symlink escapes, and DuckDB WAL/temp symlink attacks
- Prevent XXE, DTD/entity expansion, JSON/SARIF memory exhaustion, ANSI/control injection, and OSV zip-bomb/traversal attacks
- Detect tampering and prevent silent HMAC-to-SHA256 downgrades in threat-intel caches and signed ML models
- Protect downstream readers from HTML/Markdown XSS/injection and CSV formula injection
- Keep `vpp verify`, `vpp intel status`, `vpp simulate`, `vpp mcp`, and `vpp gui` strictly read-only by default
- Protect localhost HTTP surfaces (`vpp mcp` and `vpp gui`) against DNS rebinding, CSRF, CSWSH, clickjacking, HTTP request smuggling, and unbounded resource exhaustion

## File I/O, `_UMASK_LOCK`, and DuckDB Path Hardening

- **PFH (`src/vulnparse_pin/io/pfhandler.py`):** Defaults in `build_pfh()` are `forbid_symlinks_read=True` (opt-out via `--allow-symlinks-read`), `forbid_symlinks_write=True`, `enforce_roots_on_write=True`, `enforce_roots_on_read=False` (opt-in via `--enforce-root-read`), `file_mode=0o600`, and `dir_mode=0o700`.
- **Ancestor symlink & loop checks (`_check_no_symlinks_or_loops`):** Validates every path segment from root to leaf against `stat.S_ISLNK` and `errno.ELOOP`.
- **Thread-safe restricted umask (`_UMASK_LOCK`):** `ensure_safe_dir_non_pfh()` and `open_for_write_non_pfh()` (`src/vulnparse_pin/storage/db.py`) acquire `_UMASK_LOCK` around `os.umask()` so staging temp files and directories are created `0o600`/`0o700` atomically before `os.replace()`.
- **DuckDB workspace guards (`VppDatabase`):** `_validate_duckdb_paths()` checks `.vpp.db`, its `.wal` and `.tmp` sidecars, and all parent segments against symlinks; `duckdb.connect()` and transactions run under `umask(0o177)` + `_UMASK_LOCK` with `_chmod_0600_if_exists()`.
- **Read-only `vpp verify` (`_build_verify_pfh`):** Verifies RunManifest JSON, SHA-256 ledger hash chains, and listed output artifact hashes without writing to `$HOME`/`XDG_*` directories unless a custom `--log-file` is passed.

## XML, SARIF, JSONL, Inventory, and Input Validation Hardening

- **Hardened `lxml` XML parsing (NO `defusedxml`):** `src/vulnparse_pin/parsers/_xml_security.py` replaces `defusedxml` with `safe_iterparse()` and `sniff_xml_head_events()` backed by `lxml.etree` (`resolve_entities=False`, `no_network=True`, `load_dtd=False`, `dtd_validation=False`, `huge_tree=False`).
  - `inspect_xml_prolog()` inspects up to `MAX_XML_PROLOG_BYTES = 1 MiB` before the root element, handling UTF-8 BOM, UTF-16 BOM, UTF-32, and **BOM-less UTF-16LE/BE**, and rejecting `<!ENTITY`, `SYSTEM`, `PUBLIC`, parameter entities (`%`), internal DTD subsets, and NUL bytes.
  - `safe_iterparse()` iterates all elements internally (even when `tag=` is specified) and runs `assert_no_entity_nodes()` across subtrees so entity nodes outside filtered tags cannot evade rejection.
- **Bounded input validation (`FileInputValidator`):** 500 MiB default cap (up to 50 GiB with `--allow-large`), 64 KiB `SchemaDetector` head read, 8 MiB max JSONL line, and 32 MiB CSV field cap (`_MAX_CSV_FIELD_BYTES`).
- **Chunked SARIF streaming:** `_FastSarifStreamReader` (`sarif_parser.py`) decodes 4 MiB chunks incrementally via `json.JSONDecoder.raw_decode` and skips unrelated values in O(1) memory.
- **Inventory compiler & auditor (`vpp assets`, `src/vulnparse_pin/core/inventory_compiler.py`):**
  - `_read_bytes_safe()` enforces a `64 MiB` hard read cap (`_MAX_INVENTORY_BYTES`), rejects NUL bytes, symlinks, symlink loops, and non-regular files (`os.lstat` + `O_NOFOLLOW` + `os.fstat`).
  - Nmap XML inventory inputs run through `inspect_xml_prolog()` and `safe_iterparse()` to block XXE/DTD attacks.
  - `_strip_ansi_and_control()` strips ANSI CSI/OSC/DCS/APC escape sequences and C0/C1 control characters across CMDB/cloud tags, hostnames, owners, and titles before YAML emission.
  - Emitted and merged `assets.yaml` payloads are validated against JSON Schema Draft 2020-12 (`assets.schema.json`); rule promotion acquires an exclusive `fcntl.flock` lock on a `0o600` `O_NOFOLLOW` lockfile and performs atomic writes.
  - `_evaluate_exposure_honesty()` preserves `internet_facing: null` on ambiguous private-only cloud/CMDB assets unless explicitly tagged or overridden via `--default-private-exposure`.

## Clean-Room Apache-2.0 CVSS Engine

`src/vulnparse_pin/utils/cvss_utils.py` implements FIRST CVSS v2.0, v3.0, v3.1, and v4.0 validation and base-score calculation using Python standard library modules only (`Decimal`, `Fraction`), removing the legacy LGPL `cvss` dependency.

## Threat-Intel Cache, Network & OSV Zip Security

- **Strict HMAC anti-downgrade:** When `VP_FEED_CACHE_HMAC_KEY` (`FeedCacheManager`) or `VP_SQLITE_HMAC_KEY` (`nvd_cache.sqlite3`, `epss_cache.sqlite3`, `kev_cache.sqlite3`, `ghsa_cache.sqlite3`, `osv_cache.sqlite3`) is set, plain `sha256` downgrade sidecars or unsigned pre-existing DBs fail closed with zero auto-resign; tampered SQLite files are quarantined to `.tampered.<UTCSTAMP>`.
- **World-writable rejection:** Caches and sidecars with `stat.S_IWOTH` are rejected immediately.
- **Per-hop HTTPS redirect validation:** `_open_https_stream()` uses `allow_redirects=False` and validates every redirect `Location` to `https://` (`MAX_NVD_META_BYTES = 1 MiB`, `MAX_REMOTE_FEED_BYTES = 200 MiB`, `MAX_DECOMPRESSED_FEED_BYTES = 2 GiB`).
- **OSV zip-bomb & traversal guard:** `OSVEnrichmentSource._validate_zip_member()` rejects `..`, absolute/backslash paths, drive prefixes, NUL bytes, POSIX symlinks, entries `> 50 MiB`, total `> 2 GiB`, `> 250,000` entries, and compression ratios `> 500`.
- **GHSA token validation:** Rejects `\r`/`\n` header-unsafe tokens and enforces GitHub token prefixes without logging secrets.

## Offline ML Model Registry Security (`vpp ml`)

- **Signed model verification (`src/vulnparse_pin/ml/registry.py`):** `load_signed_model()` enforces a strict `< 2 MiB` cap (`MAX_MODEL_ARTIFACT_BYTES = 2 * 1024 * 1024`), `64 KiB` signature cap (`MAX_SIGNATURE_ARTIFACT_BYTES`), and `64 MiB` optional ONNX cap (`MAX_ONNX_ARTIFACT_BYTES`), rejecting symlinks, symlink loops, non-regular files, and world-writable files (`stat.S_IWOTH`) via `O_NOFOLLOW`.
- **Anti-downgrade HMAC enforcement:** Every model artifact requires a companion `.sig.json` verified via constant-time `hmac.compare_digest` on the SHA-256 digest; when `VP_MODEL_HMAC_KEY` (`MODEL_HMAC_ENV`) is set, unsigned or plain `sha256` signatures fail closed unless `mode == "hmac-sha256"`.
- **Non-mutating default:** `resolve_ml_policy()` defaults to `ml.mode: shadow`, recording `ml_*` attributions and `pre_kev_*` signals without altering baseline deterministic scores unless `active` is explicitly configured.

## Localhost Browser Workbench (`vpp gui`) & MCP Server (`vpp mcp`) Hardening

- **Localhost Browser GUI (`src/vulnparse_pin/ui/gui_server.py`):**
  - Binds `127.0.0.1:8787` by default; `validate_http_security()` fails closed on non-loopback `--host` bindings unless `--auth-token-env` names an environment variable of at least 16 characters, verified via `hmac.compare_digest` on Bearer `Authorization`.
  - Generates a per-process 256-bit CSRF token (`secrets.token_urlsafe(32)`) and verifies `X-VPP-CSRF` via `hmac.compare_digest` on `POST /api/rpc`.
  - Sends strict HTTP response headers: `Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
  - Enforces `HttpSecurityPolicy` `Host` and `Origin` allowlists to block DNS-rebinding and cross-origin attacks, rejects duplicate security/framing headers (`400`), rejects `Transfer-Encoding` (`501`), enforces `Content-Type: application/json` (`415`), requires `Content-Length` (`411`) bounded by `4 MiB` (`413` `MAX_MESSAGE_BYTES`), caps concurrent connections via `threading.BoundedSemaphore(32)` (`503`), sets `15.0s` socket timeouts (`HTTP_SOCKET_TIMEOUT`), and serializes JSON with `allow_nan=False`.
  - Runs read-only by default; opt-in `--allow-write` enables write-gated modals (`gui_propose_deferral`, `gui_promote_shadow_asset`) that record hash-chained `GUI_DEFERRAL_RECORDED` and `GUI_ASSET_RULE_PROMOTED` events in `ledger_events` with full DuckDB + YAML atomic rollback on failure.
- **MCP Server (`src/vulnparse_pin/mcp/server.py`, `src/vulnparse_pin/mcp/tools.py`):**
  - `stdio` (default) routes all logs/banners to `stderr` and bounds frames at `4 MiB` (`MAX_MESSAGE_BYTES`); `streamable-http` enforces the same `validate_http_security()` / `HttpSecurityPolicy`, `MAX_HTTP_CONCURRENCY = 32` (`503`), `HTTP_SOCKET_TIMEOUT = 15.0`, `415` `application/json`, `501` `Transfer-Encoding`, `400` duplicate-header checks, `MAX_BATCH_ITEMS = 64`, `MAX_JSON_DEPTH = 64`, `allow_nan=False`, and sanitized `-32603` internal error responses.
  - Opens `.vpp.db` with `read_only=True` by default, exposing 7 read-only tools and blocking the 3 mutating tools (`ToolDisabledError` / `-32601`) unless `--allow-write` is passed.
  - Validates `--assets`, `--decisions`, and `--workspace-root` via `_validate_mcp_config_path()` (`_check_no_symlinks_or_loops` + PFH confinement).
  - Isolates read-only `vpp_diff_and_drift(re_enrich=True)` by copying `.vpp.db` and `.wal` into `0o600` `O_NOFOLLOW | O_EXCL` temp files; `_assert_export_target_not_protected()` blocks `vpp_export_dossier` from overwriting `.vpp.db`, `.wal`, `.tmp`, workspace config files, or `.db`/`.duckdb`/`.wal`/`.sqlite`/`.sqlite3`/`.yaml`/`.yml` extensions.
  - `vpp_scan_and_diff` runs `_verify_sqlite_caches_fail_closed()` before ingestion, merges `inline_decisions` via `merge_decisions_registries()`, and invokes `delete_run()` rollback on failure; `vpp_propose_deferral` snapshots and rolls back both DuckDB tables and `decisions.yaml` on error.
- **Unified 3-Mode Workbench HTML (`src/vulnparse_pin/mcp/ui_app.py`):**
  - Zero-CDN DOM-only rendering (`document.createElement` / `textContent`, zero `innerHTML`, zero `http://` or `https://` URLs).
  - Uses `Object.create(null)` dictionaries to prevent prototype pollution, `Number.isFinite` guards on bar charts/metrics, `RPC_TIMEOUT_MS = 30000` timeouts, and `initRpcId`-gated `hostOrigin` latching (blocking `tools/call` without a verified host origin in `mcp` mode).
  - Rejects CSS `url(`, `expression(`, and `@import` tokens in host theme variables, escapes embedded snapshot JSON for `<script type="application/json">` via `_escape_json_for_script_tag()` (`\u0026`, `\u003c`, `\u003e`, `\u2028`, `\u2029`), and embeds strict `<meta http-equiv="Content-Security-Policy">` (`connect-src 'none'` in `mcp` and `static-simulator`; `connect-src 'self'` in `loopback`).

## Reporting, CSV Export, Config & Webhook Hardening

- **Jinja2 `autoescape` & `md_escape`:** `src/vulnparse_pin/reporting/renderer.py` configures Jinja2 `autoescape=select_autoescape(["html", "xml", "html.j2", "xml.j2", "htm", "htm.j2"])` for HTML Dossiers/Roadmaps and applies `md_escape` across Markdown Dossiers, Roadmaps, PR diff comments, remediation plans, simulation reports, and legacy `markdown_report.py`. Generated HTML (including `simulator-html`) contains zero external CDN scripts or stylesheets.
- **CSV formula-injection sanitization:** `csv_exporter.py` neutralizes dangerous prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) and strips control characters by default. Disabling via `--no-csv-sanitize` requires explicit `--confirm-unsafe-csv` (otherwise exits with code `2`).
- **Safe YAML & schema validation:** `config_source.py` and `assets_context.py` load YAML with `ruamel.yaml.YAML(typ="safe", pure=True)` and validate against JSON Schema Draft 2020-12 (`config.schema.json`, `assets.schema.json`, `decisions.schema.json`).
- **Signed HTTPS webhooks:** `webhook_delivery.py` enforces `https://` without embedded credentials, `allow_redirects=False`, pinned-IP DNS validation (`_PinnedIPHTTPSAdapter`), bounded payload sizes (`262144` bytes), and HMAC-SHA256 signatures via `VP_WEBHOOK_HMAC_KEY`.

## Release Pipeline, CI & Supply-Chain Security

- **40-character commit-SHA action pins & minimal permissions (`.github/workflows/release.yml`, `ci.yml`, `docs-pages.yml`):** Every `uses:` action reference is pinned to a 40-character hexadecimal commit SHA (zero mutable tag references), with `permissions: {}` at workflow top level in `ci.yml` and `release.yml` and narrow job-level scopes.
- **Pre-checkout tag validation & immutable `release_sha` (`.github/workflows/release.yml` `validation-gate`):** Validates `inputs.release_tag` / `github.ref_name` against `^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?$` before any git checkout, checks `HEAD == TAG_SHA` (40-hex commit SHA) and `git merge-base --is-ancestor "$TAG_SHA" origin/main`, exports an immutable `release_sha` output, checks out `release_sha` in all downstream jobs (preventing tag-TOCTOU swaps), and passes inputs/outputs exclusively via `env:` bindings rather than inline shell interpolation.
- **Header-only PEP 639 `METADATA` & `[ui,mcp]` CycloneDX SBOM copyleft gates (`ci.yml`, `release.yml`):** Splits `.dist-info/METADATA` on the first blank line (`\r?\n\r?\n`) to inspect headers only for `License-Expression: Apache-2.0`, `License-File: LICENSE`/`NOTICE`, `py.typed`, and zero copyleft tokens (`agpl|lgpl|gpl|affero`). Both `ci.yml` and `release.yml` install `${wheels[0]}[ui,mcp]` into an isolated runtime virtualenv, generate a CycloneDX JSON SBOM via `cyclonedx-py`, and fail closed if `vulnparse-pin`, `mcp`, or `Apache-2.0` is absent or if any component declares a copyleft license.
- **Gated publishing, concurrency serialization, `SHA256SUMS.asc` & SLSA provenance (`release.yml`, `MANIFEST.in`):** `publish-pypi`, `publish-ghcr`, `publish-pkg-repos`, and `publish-homebrew-tap` all depend on `finalize-release` (and phased opt-in gates fail closed on partial credentials). Both `publish-pkg-repos` (`concurrency: group: release-publish-pkg-repos`, `cancel-in-progress: false`) and `publish-homebrew-tap` (`concurrency: group: release-publish-homebrew-tap`, `cancel-in-progress: false`) serialize concurrent releases to protect shared R2 repository metadata and tap commits. `build-homebrew-bottles` aligns `arm64_sequoia` bottle builds on `macos-15`, and `MANIFEST.in` bundles `packaging/generate_cli_assets.py` inside sdists for Homebrew source-fallback man-page and completion generation. `finalize-release` imports `GPG_PRIVATE_KEY` into an isolated `0o700` `GNUPGHOME` with a `gpgconf --kill gpg-agent` cleanup trap, signs `SHA256SUMS` via `--pinentry-mode loopback --passphrase-fd 0 --digest-algo SHA256 --armor --detach-sign`, verifies `gpg --batch --verify SHA256SUMS.asc SHA256SUMS`, and generates SLSA build provenance attestations (`actions/attest-build-provenance`) for all release assets and pushed GHCR OCI digests.
- **Pinned `Dockerfile` & fail-closed offline builds (`Dockerfile`):** Both `builder` and `runtime` stages pin `python:3.12-slim@sha256:...` digests; setting `PIP_NO_INDEX=1` (or `true`/`yes`/`on`) fails closed unless `PIP_FIND_LINKS` is explicitly provided, preventing silent fallback to online PyPI.

## Distro Packaging, Repository Signing & CLI Parser Hardening

### Linux Package Staging & Archive Security (`packaging/build_linux_pkg.py`, `packaging/python_standalone.json`)

- **Pinned HTTPS-only toolchains & symlink-safe staging:** `python-build-standalone` (`3.12.16`, release `20261201`) and `nfpm` (`2.49.0`) tarballs are pinned by lowercase 64-hex SHA-256 digests in `packaging/python_standalone.json` and fetched by `download_verified_artifact()`, which enforces `https://` via `_HttpsOnlyRedirectHandler`, verifies digests in constant time (`hmac.compare_digest`), and replaces staging files atomically (`os.replace`). `_assert_not_symlink()` rejects pre-existing symlinks across download cache directories, destination files, `stage_root`, staging prefix components, and packaged outputs.
- **Fail-closed archive extraction (`safe_extract_tar_gz`):** Performs two-pass pre-validation before extraction—Pass 1 rejects `..` traversal, absolute/backslash paths, NUL bytes, escaping symlink/hardlink bounds, character/block devices, FIFOs, and setuid/setgid (`S_ISUID | S_ISGID`) bits while collecting the complete symlink table; Pass 2 catches out-of-order symlink-ancestor pivots, symlink/member path collisions, hardlinks targeting or traversing symlinks, and multi-hop symlink escapes or cycles (`_resolve_virtual_path`, `max_hops=40`)—and extracts strictly via mandatory PEP 706 `tarfile.data_filter` (`filter="data"`, failing closed if unavailable).
- **Isolated `-I` wrappers, `umask`-safe permissions & race-free nFPM output:** `write_posix_wrapper()` writes `/usr/bin/vpp` and `/usr/bin/vulnparse-pin` wrappers invoking `exec /opt/vulnparse-pin/venv/bin/python3 -I -m vulnparse_pin.main "$@"`; `normalize_tree_permissions()` normalizes `/opt/vulnparse-pin` directories/executables to `0o755` and regular files to `0o644` (skipping symlinks without following them) so packages built under `umask 0077` stay usable by non-root users; `package_with_nfpm()` stages `.deb`/`.rpm` outputs in per-invocation `tempfile.TemporaryDirectory` directories and atomically promotes them with `os.replace()`.
- **Header-only RFC 822 copyleft audits (`audit_venv_zero_copyleft`, `audit_libexec_licenses`):** Uses `email.parser.HeaderParser(policy=email.policy.compat32)` to inspect `License`, `License-Expression`, `Classifier`, and `License-File` headers across every non-symlink `.dist-info/METADATA` file inside bundled virtualenvs and Homebrew `libexec`, failing closed on any copyleft token while ignoring unrelated fields such as `Provides-Extra`.

### Ephemeral GPG Repository Signing & Atomic R2 Sync (`packaging/build_pkg_repos.py`, `packaging/r2_sync.py`)

- **Ephemeral `0o700` GPG signer & RPM verification (`EphemeralGPGSigner`, `build_rpm_repo`):** Requires non-empty `GPG_PRIVATE_KEY` and `GPG_PASSPHRASE` (fail-closed), creates an isolated `0o700` `GNUPGHOME` (with `/tmp` fallback to satisfy the 108-byte `SUN_LEN` Unix socket cap), passes passphrases via `--passphrase-fd 0` (and zeroed `0o600` temp files unlinked in `finally` for `rpmsign`), kills `gpg-agent` via `gpgconf --kill gpg-agent` on exit, and verifies generated signatures fail-closed (`gpg --batch --verify` on APT `InRelease`/`Release.gpg` and RPM `repomd.xml.asc`; ephemeral `rpmdb` `rpmkeys --checksig` / `rpm -K` rejecting `NOT OK`, `NOKEY`, or `BAD` in `sign_rpm_package()`). `build_rpm_repo()` preserves historical `existing_rpm_files` byte-for-byte (`is_new=False`) and signs only newly built (`is_new=True`) RPMs so immutable CDN blobs are never mutated.
- **Pure-stdlib `.deb`/`.rpm` validation, `.zst` bomb defense & header injection guards:** `parse_deb_control_fields()` parses `ar` archives and `control.tar*` with strict size caps (`MAX_CONTROL_ARCHIVE_BYTES`, `MAX_DECOMPRESSED_TAR_BYTES`, `MAX_CONTROL_FILE_BYTES`), rejecting GNU/BSD extended `ar` member names (`/`, `#1/`), duplicate `debian-binary` / `control.tar*` / `data.tar*` members, missing `data.tar*`, and symlinks/hardlinks/traversal; `_decompress_control_tar()` guards `control.tar.zst` against decompression bombs using `_bounded_read()` (via Python 3.14 `compression.zstd` or `zstd -d -c` with `proc.kill()` on cap overflow); `_validate_rpm_magic()` enforces RPM lead magic; `_validate_release_metadata()` blocks header injection in APT `Release` fields; and `_safe_mkdir()` refuses pre-existing symlinks.
- **Two-phase atomic Cloudflare R2 sync (`R2Client`):** Implements pure-stdlib AWS SigV4 over `ssl.TLSVersion.TLSv1_3` minimum (`_validate_endpoint` blocks arbitrary endpoints outside production R2) with bounded transient retries (`max_retries` `0..5` on HTTP `429`/`502`/`503`/`504` and network `OSError`), rejects `<!DOCTYPE`/`<!ENTITY` XML responses (`XML_FORBIDDEN_RE`), validates object keys (`validate_object_key`) and prefixes (`validate_prefix`, safely skipping 0-byte `/` folder markers in `list_objects()`), verifies exact listed byte `size` on every pool download plus 32-hex MD5 ETag integrity on single-part objects (accommodating multipart ETags), and publishes via `publish_repo_dir()` in two phases (Phase A uploads immutable `.deb`/`.rpm` blobs first; Phase B uploads secondary metadata before `Release`/`repomd.xml`, detached `.asc`/`.gpg` signatures, and single-object atomic `InRelease` very last via `_phase_b_sort_key()`). Public package reads on `pkg.vulnparse-pin.com` negotiate TLS 1.3 (with hybrid post-quantum key exchange where supported) by default while retaining a `minTLS: 1.2` floor for enterprise/federal TLS-inspecting proxies, with `r2.dev` public access disabled and every package/index independently GPG-signed.

### Homebrew Bottle & Formula Launcher Isolation (`packaging/build_homebrew_bottle.py`, `packaging/Formula/vulnparse-pin.rb.tmpl`)

- **Isolated `-I` execution across bottles & source installs:** Precompiled bottle `bin/vpp` and `bin/vulnparse-pin` wrappers invoke `python3.12 -I .../libexec/_vpp_launcher.py`, and source-install fallback wrappers in `packaging/Formula/vulnparse-pin.rb.tmpl` likewise execute `"#{libexec}/bin/python" -I "#{libexec}/bin/#{cmd}"` (`-I` isolated mode ignoring ambient `PYTHONPATH` and user site-packages); `render_formula()` enforces `_validate_ruby_safe_string()` and `https://` validation to prevent Ruby template injection.

### CLI Parser & GHSA Fail-Closed Hardening (`src/vulnparse_pin/cli/args.py`, `cli/commands.py`, `utils/ghsa_enrichment.py`)

- **Parse-time `os.lstat` symlink deferral:** `valid_input_file()` and `valid_existing_path()` (`args.py`) and `vpp diff` path checks (`commands.py`) inspect paths with `os.lstat()` without dereferencing symlinks, deferring symlink enforcement to `PermFileHandler` (`--forbid-symlinks-read` / `--allow-symlinks-read`).
- **Post-`--` option boundary protection (`get_args`):** Restricts `--debug-path-policy` and `_preprocess_legacy_argv()` legacy flag rewriting strictly to tokens preceding `--`, preventing literal filenames after `--` from spoofing flags.
- **Strict octal `parse_mode` & `0o000` preservation:** `parse_mode()` rejects hex (`0x`/`0X`), leading signs (`+`/`-`), and underscores while bounding modes to `0o000..0o777`; `_OctalAwareDefaultsHelpFormatter` renders defaults in octal (`0o600`/`0o700`); and `commands.py` checks `is not None` so explicit `--file-mode 0o000` / `--dir-mode 0o000` values are preserved rather than replaced with `0o600`/`0o700`.
- **Stdlib-clean parser introspection (`args.py`) & fail-closed GHSA directories (`ghsa_enrichment.py`):** `valid_https_url()` lazy-imports `validate_webhook_https_url` so `build_parser(prog=...)` runs under `python3 -I` without third-party dependencies during man page/completion generation; `GHSAEnrichmentSource` re-raises `FilePathError` when `ensure_readable_dir()` rejects a symlinked `--ghsa` advisory directory rather than returning `False`.

## Related pages

- [Threat Model](Threat%20Model.md)
- [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Detection and Parsing](Detection%20and%20Parsing.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 Workbench Seam](adr/ADR-0003-mcp-agentic-seam.md)
