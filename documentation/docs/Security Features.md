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

## Related pages

- [Threat Model](Threat%20Model.md)
- [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Detection and Parsing](Detection%20and%20Parsing.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 Workbench Seam](adr/ADR-0003-mcp-agentic-seam.md)
