# Threat Model

This threat model defines the **v2.2.0** (`Apache-2.0`) attack surfaces, trust boundaries, mitigations, and residual risks for VulnParse-Pin (`vpp`) deployments.

## Scope

In scope:

- Local workstation, container, Kubernetes/systemd, and CI/CD execution across all 14 subcommands (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `simulate`, `assets`, `triage`)
- Streaming ingestion of untrusted scanner files (XML, SARIF 2.1.0, OCSF `.json`/`.jsonl`/`.gz`, JSONL, CSV, JSON), VEX documents (`--vex` OpenVEX v0.2.0 / CycloneDX 1.5/1.6), offline CMDB/cloud inventory exports (`netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`), and BOD 26-04 forensic triage kits/archives (`vpp triage`)
- Persistent 17-table DuckDB `.vpp.db` workspace and `.wal`/`.tmp` sidecars
- Threat-intelligence feed retrieval (`FeedCacheManager`, pinned-IP HTTPS refresh) and 6 SQLite indexes (`nvd`, `epss`, `kev`, `ghsa`, `osv`, `vulncheck_euvd`)
- Signed offline ML model artifacts (`aci_v3_core`, `pre_kev_v1_core`, `triage_archetype_v1_core`, optional `.onnx` companions)
- Workspace context configs (`assets.yaml`, `assets.d/`, `decisions.yaml`, `decisions.d/`) and custom Jinja2 `--template-dir`
- Localhost HTTP and stdio interfaces (`vpp mcp`, `vpp gui`) and unified workbench HTML (`mcp/ui_app.py`)
- Output artifacts (HTML/Markdown Dossiers & Roadmaps, Remediation plans, signed `RemediationHandoff@1.0` & `Agent-PR` bundles, standalone `simulator-html`, CSV, JSON, `RunManifest`, signed webhooks)

Out of scope:

- Host OS kernel hardening and physical/hypervisor isolation
- Upstream scanner accuracy or compromise of authoritative NVD/CISA/FIRST/GitHub publishers before download
- Consumer browser or spreadsheet security outside VPP's exported artifacts

## Trust Boundaries

- **Untrusted:** Scanner exports (XML, SARIF, OCSF `.gz`, JSONL, CSV), VEX claims (`--vex` before validation and KEV/BOD/DAST cross-checking), CMDB/cloud inventory exports (`vpp assets compile`), inline findings text/titles/locations (prompt-injection payloads), OSV offline `.zip` bundles, external advisory descriptions, unauthenticated HTTP requests/headers (`Host`, `Origin`, `Sec-Fetch-Site`, `Transfer-Encoding`), and SEP-1865 `postMessage` frames prior to `hostOrigin` verification.
- **Semi-trusted:** Remote HTTPS intelligence mirrors (KEV, EPSS, NVD, Exploit-DB, GHSA API, VulnCheck KEV++, ENISA EUVD), local cached files/SQLite DBs on shared filesystems, and custom ML model artifacts before `.sig.json` / HMAC verification.
- **Configuration / Policy Boundary:** `config.yaml`, `scoring.json`, `tn_triage.json`, `assets.yaml`, `assets.d/`, `decisions.yaml`, `decisions.d/`, and custom `--template-dir`.
- **Trusted Runtime:** Local Python process, `PermFileHandler` (`0o600`/`0o700`), DuckDB `.vpp.db` workspace, per-process `X-VPP-CSRF` token, and HMAC keys (`VP_FEED_CACHE_HMAC_KEY`, `VP_SQLITE_HMAC_KEY`, `VP_WEBHOOK_HMAC_KEY`, `VP_MODEL_HMAC_KEY`, `VP_HANDOFF_HMAC_KEY`, `VP_TRIAGE_HMAC_KEY`).
- **Output Sinks:** Analyst browsers (HTML Dossiers/Roadmaps, `vpp gui`, standalone `simulator-html`), SEP-1865 MCP host iframes (`ui://vpp/workbench.html`), MCP tool responses (framed by `prompt_sanitization.py`), Markdown renderers (GitHub/GitLab PR comments, `PR_BRIEF.md`), spreadsheet tools (CSV), `RemediationHandoff@1.0` consumers, and HTTPS webhook receivers.

## Primary Threat Scenarios & v2.2.0 Mitigations

1. **XXE, DTD Expansion, & Malformed XML / Encoding Smuggling**
   - **Mitigation:** `defusedxml` is absent; `_xml_security.py` runs `inspect_xml_prolog()` (up to 1 MiB, including BOM-less UTF-16LE/BE & UTF-32) rejecting `<!ENTITY`/`SYSTEM`/`PUBLIC`/internal subsets, and `safe_iterparse()` runs `lxml.etree.iterparse` (`resolve_entities=False`, `no_network=True`, `load_dtd=False`, `huge_tree=False`) with full-subtree `assert_no_entity_nodes()`.
2. **Symlink Escapes, Path Traversal, & File Mode Races (Including `assets.d/` & `decisions.d/`)**
   - **Mitigation:** PFH defaults to `forbid_symlinks_read=True`, `forbid_symlinks_write=True`, `enforce_roots_on_write=True`, `file_mode=0o600`, `dir_mode=0o700`. `VppDatabase` validates `.vpp.db`, `.wal`, `.tmp`, and all ancestors via `_validate_duckdb_paths()`, running `umask(0o177)` and `open_for_write_non_pfh` under `_UMASK_LOCK`, and validates `temp_directory` against SQL injection and symlinks. `assets.d/` and `decisions.d/` overlays load in deterministic lexicographic order with symlink/non-regular file rejection, `32 MiB`/file & `64 MiB`/dir caps, duplicate-ID conflict rejection, and directory-locked `.vpp.lock` atomic commits. `_validate_mcp_config_path()` (`src/vulnparse_pin/mcp/handlers/common.py`, re-exported via `mcp/tools.py`) checks `--assets`, `--decisions`, and `--workspace-root` against symlinks/loops.
3. **Untrusted CMDB / Cloud Inventory Exports (`vpp assets`)**
   - **Threat:** Malicious or corrupted inventory exports could attempt symlink traversal, oversized memory exhaustion, XXE via Nmap XML, terminal/ANSI escape injection in asset tags/hostnames, race conditions on rule promotion, or silent mislabeling of private-only cloud assets as `internet_facing: false`.
   - **Mitigation:** `core/inventory_compiler.py` enforces `_MAX_INVENTORY_BYTES = 64 MiB`, rejects NUL paths, symlinks, symlink loops, and non-regular files via `O_NOFOLLOW`, parses Nmap XML via `inspect_xml_prolog()` + `safe_iterparse()`, strips ANSI CSI/OSC/DCS/APC and C0/C1 control sequences (`_strip_ansi_and_control`), validates Draft 2020-12 `assets.schema.json`, locks rule promotion via `fcntl.flock` + atomic writes, and preserves `internet_facing: null` on ambiguous private-only cloud/CMDB assets unless explicitly tagged or overridden via `--default-private-exposure`.
4. **Localhost HTTP GUI, MCP Server & Prompt-Injection Attacks (`vpp gui` / `vpp mcp`)**
   - **Threat:** Malicious browser tabs or LAN peers targeting `127.0.0.1:8787` / `8765` via DNS rebinding, CSRF / cross-site fetch requests, iframe clickjacking, HTTP request smuggling / duplicate headers, connection/batch/nesting DoS, stale-state race overwrites, unauthorized writes without `--allow-write` / `--mcp-scopes`, overwriting `.vpp.db` / `decisions.yaml` via export paths, or prompt injection embedded in untrusted scanner titles/descriptions/VEX fields.
   - **Mitigation:** Both servers bind loopback (`127.0.0.1`) by default and refuse non-loopback `--host` without `>=16`-char `--auth-token-env` verified via `hmac.compare_digest`. `HttpSecurityPolicy` validates single `Host`, `Origin`, and `Sec-Fetch-Site` headers (with explicit `--allowed-host` support for non-loopback bindings while blocking wildcard `0.0.0.0`/`::` host headers fail-closed); duplicate security/framing headers return `400`, `Transfer-Encoding` returns `501`, non-`application/json` `POST` returns `415`, missing `Content-Length` returns `411`, deferred `Expect: 100-continue` validation is enforced, and payloads `> 4 MiB` (`MAX_MESSAGE_BYTES`) return `413`. `BoundedSemaphore(32)` caps concurrency (`503`), socket timeout is `15.0s`, JSON serialization sets `allow_nan=False`, and `vpp mcp` bounds batches (`MAX_BATCH_ITEMS = 64`), nesting (`MAX_JSON_DEPTH = 64`), and internal errors (`-32603`). `vpp gui` additionally enforces `Sec-Fetch-Site` / `Origin` / `Referer` checks, strict `GET /api/triage-runs` parameter validation (`run_id`, `limit` `1..200`), a per-process 256-bit `X-VPP-CSRF` header (`hmac.compare_digest`), optimistic concurrency control (`ETag` / `If-Match` / `expected_*_sha256` -> HTTP `409 Conflict`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and strict HTTP CSP (`frame-ancestors 'none'`). Both surfaces default to read-only (blocking all 5 write MCP tools / GUI write modals without `--allow-write`, and supporting granular `--mcp-scopes read,export,handoff,defer,scan,triage` via `mcp/handlers/dispatcher.py` & `mcp/tools.py`, with a `16 MiB` rollback snapshot cap on `vpp_create_triage_plan`), `prompt_sanitization.py` strips ANSI/BiDi/control sequences and frames untrusted scanner/VEX text returned to MCP clients and handoff bundles, `vpp_export_dossier` (`mcp/handlers/defer_export_handlers.py`) blocks protected DB/YAML/config paths (`_assert_export_target_not_protected`), and `vpp_diff_and_drift(re_enrich=True)` (`mcp/handlers/diff_handlers.py`) copies DB/WAL into `0o600` `O_NOFOLLOW | O_EXCL` temp files.
5. **Browser Workbench & SEP-1865 Iframe Attacks (`mcp/ui_app.py`)**
   - **Threat:** Untrusted scan strings, host themes, or malicious postMessage frames attempting DOM XSS, wildcard `postMessage` origin spoofing, `__proto__` prototype pollution, CSS `url()`/`@import` exfiltration, or `<script>` break-out in embedded `simulator-html` snapshots.
   - **Mitigation:** `ui_app.py` renders exclusively via `document.createElement` and `textContent` (zero `innerHTML`, zero external CDNs or `http://`/`https://` URLs), stores maps in `Object.create(null)`, validates numeric bars with `Number.isFinite`, strips/rejects CSS `url(`/expression/`@import` tokens, latches `hostOrigin` exclusively on the matching `initRpcId` response (blocking `tools/call` otherwise), bounds RPC calls with `RPC_TIMEOUT_MS = 30000`, escapes `<script type="application/json">` data via `_escape_json_for_script_tag()` (`\u0026`/`\u003c`/`\u003e`/`\u2028`/`\u2029`), and sets strict `<meta>` CSP (`connect-src 'none'` in `mcp` and `static-simulator`).
6. **Cache & ML Model Weight Tampering / Downgrade Attacks**
   - **Mitigation:** When `VP_FEED_CACHE_HMAC_KEY` or `VP_SQLITE_HMAC_KEY` is set, plain `sha256` sidecars and unsigned SQLite DBs fail closed with zero auto-resign; tampered caches are quarantined to unique `.tampered.<UTCSTAMP>.<pid>.<hex>` backups with fail-closed collision handling (`VulnCheckEuvdCache` fails closed directly). All 6 SQLite caches verify read-only mounts with `?mode=ro`, `PRAGMA query_only = ON`, and `PRAGMA quick_check`, guard against post-verify TOCTOU swaps, and reject `symlink`, `non-regular`, `world-writable`, `unreadable` (`0o000` even under UID 0), and `unexpected-sidecar` (`-wal`/`-shm`/`-journal`, including orphan sidecars) states fail-closed—even when `--refresh`/`--refresh-cache` or `--allow-regen` is passed. `vpp intel status` verifies read-only (`?mode=ro` + `PRAGMA query_only = ON`). Similarly, `ml/registry.py` enforces `< 2 MiB` (`MAX_MODEL_ARTIFACT_BYTES`), rejects symlinks/non-regular/world-writable artifacts via `O_NOFOLLOW`, and verifies `.sig.json` SHA-256 or `VP_MODEL_HMAC_KEY` (`hmac-sha256`) fail-closed while defaulting to non-mutating `ml.mode: shadow`.
7. **HTTP Redirect Downgrade, SSRF & Decompression / Zip-Bomb DoS**
   - **Mitigation:** `_open_https_stream()` disables auto-redirects (`allow_redirects=False`) and enforces HTTPS per hop (`MAX_NVD_META_BYTES = 1 MiB`, `MAX_REMOTE_FEED_BYTES = 200 MiB`, `MAX_DECOMPRESSED_FEED_BYTES = 2 GiB`). `vulncheck_euvd.py`, `handoff.py`, `webhook_delivery.py`, and `scripts/pull_cmdb_snapshot.py` enforce pinned public-IP SSRF validation and redirect rejection. `OcsfParser` (`BoundedDecompressStream`) enforces `512 MiB` default / `50 GiB` `--allow-large` decompressed caps, `100.0x` max compression ratio after `1 MiB` warmup, and `512`-level JSON depth caps. `OSVEnrichmentSource._validate_zip_member()` blocks `..`, symlinks, drive prefixes, and zip-bombs.
8. **HTML XSS, Markdown Table/Link Injection, & CSV Formula Injection**
   - **Mitigation:** `renderer.py` enables Jinja2 `autoescape` for HTML templates (zero external CDNs) and `md_escape` for Markdown templates/reports. `csv_exporter.py` neutralizes formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) unless both `--no-csv-sanitize` and `--confirm-unsafe-csv` are passed.
9. **SQL Injection in DuckDB Queries / Textual TUI**
   - **Mitigation:** `storage/repositories.py`, `diff_engine.py`, `renderer.py`, `mcp/tools.py` / `mcp/handlers/`, `ui/gui_server.py`, and `ui/app.py` use parameterized DuckDB queries and validated column/table allowlists (`_ALLOWED_SQLITE_TABLES` in `vpp intel status`).
10. **Evidence & Manifest Tampering, Unverified VEX Claims, & Waiver Staleness**
    - **Mitigation:** `RunManifest` v2 hashes inputs, configs, `vex_sha256`, outputs, and SHA-256 hash-chained `ledger_events` (including `MCP_DEFERRAL_PROPOSED`, `GUI_DEFERRAL_RECORDED`, `GUI_ASSET_RULE_PROMOTED`, `VEX_CONFLICT_OVERRIDE`, `REMEDIATION_HANDOFF_CREATED`, and `TRIAGE_PLAN_CREATED`/`TRIAGE_EVIDENCE_PACKED`/`TRIAGE_EVIDENCE_VERIFIED`). `vpp verify` validates manifests read-only (verifying listed output artifacts + symlinks, or auto-detecting `TriageEvidenceManifest@1.0` bundles/archives) without writing to `$HOME`/`XDG_*`. `VexRegistry` (`--vex`) rejects incomplete `not_affected` claims and overrides VEX suppression fail-closed whenever active CISA KEV, `BOD 26-04` P1, `active_dast`, or `exploit_evidence` contradicts the claim. `DecisionsRegistry` + `vpp diff --fail-on stale-assumption` / `--verify-handoff --fail-on handoff-unverified` / `--fail-on triage-unverified` catches expired/violated deferrals, unverified handoffs, and missing 3-day forensic triage.
11. **BOD 26-04 Collector Injection (CWE-78), Evidence Archive Bombs, HMAC Downgrades & Waiver Bypasses (`vpp triage`)**
    - **Mitigation:** `script_compiler.py` compiles zero-interpolation `.ps1` and `.sh` collectors from declarative `collector_kind` primitives (`playbook_loader.py` rejects `FORBIDDEN_ARTIFACT_KEYS` such as `command`/`shell`/`script` fail-closed), validates `--collection-workspace` / `-WorkspaceDir` / `--workspace-dir` against strict absolute-path allowlists, OS system roots, traversal, symlinks, and Windows reparse points, and checks free disk space and byte caps. `packager.py` and `analyzer.py` cap archives at `512 MiB` / `1 GiB` extracted / `4,096` ingested artifacts (`4,160` sealed bundle files) / `25.0:1` ratio / `32 MiB` manifest and block ReDoS regexes. `VP_TRIAGE_HMAC_KEY` + `--require-hmac` prevent HMAC-to-SHA256 downgrades, and `Triage@2.0` invalidates 3-day BOD 26-04 waivers unless `forensic_evidence` matches a registered `CLEAN_NO_IOC_DETECTED` record in DuckDB `triage_runs` (`forensic_triage_missing`, `unregistered`, `not_clean`, `digest_mismatch`, `scope_mismatch`).

## Security Assumptions

- Execution user account and local secret store (`VP_FEED_CACHE_HMAC_KEY`, `VP_SQLITE_HMAC_KEY`, `VP_WEBHOOK_HMAC_KEY`, `VP_MODEL_HMAC_KEY`, and any `--auth-token-env` variable) are protected by host permissions.
- `--template-dir` custom Jinja2 templates and `assets.yaml`/`decisions.yaml` are operator-controlled inputs.
- POSIX `0o600`/`0o700` mode enforcement applies on Linux/macOS; Windows relies on NTFS ACLs.

## Residual Risks

- **Upstream intelligence compromise:** If an authoritative feed publisher (NVD, CISA, FIRST, GitHub, OSV) serves poisoned content over valid TLS before VPP caches it, VPP will faithfully sign and snapshot that content.
- **Operator opt-out flags:** Passing `--allow-symlinks-read`, `--no-csv-sanitize --confirm-unsafe-csv`, `--allow-regen`, or `--allow-write` (on `vpp mcp` / `vpp gui`) intentionally relaxes fail-closed or read-only protections.
- **Unrestricted read roots by default:** `--enforce-root-read` is opt-in (`False` by default) so CLI users can pass scan files from arbitrary paths; high-security enclaves should pass `--enforce-root-read` (and `--workspace-root` for `vpp mcp` / `vpp gui`).
- **Untrusted custom `--template-dir`:** Supplying untrusted Jinja2 templates can alter rendered HTML/Markdown output.

## Recommended Controls by Environment

- **Developer workstation:** Keep defaults enabled (`read_only` MCP/GUI, `ml.mode: shadow`); install optional `[ui]` in an isolated `pipx`/`uv tool` or virtualenv; avoid `--no-csv-sanitize`.
- **CI/CD pipeline:** Set `VP_FEED_CACHE_HMAC_KEY`, `VP_SQLITE_HMAC_KEY`, `VP_MODEL_HMAC_KEY`, and `VP_WEBHOOK_HMAC_KEY`; pass `--offline` against pre-verified caches or run `vpp intel status`; gate PRs with `vpp diff --fail-on stale-assumption` (or `kev`/`p1`); audit inventory drift with `vpp assets audit --fail-on shadow`; verify artifacts with `vpp verify`.
- **Restricted / air-gapped enclave:** Run as non-root with `readOnlyRootFilesystem`, `--portable` on a dedicated `0o700` volume, `--enforce-root-read`, `vpp mcp` over `stdio` (or loopback `vpp gui`), and `vpp verify` for read-only audit verification.

## Related pages

- [Security Features](Security%20Features.md)
- [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Known Limitations](Known%20Limitations.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 Workbench Seam](adr/ADR-0003-mcp-agentic-seam.md)
