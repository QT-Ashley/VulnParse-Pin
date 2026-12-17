# Forensic Triage Technical Deep Dive

This deep dive documents the architecture, schemas, ML routing model, zero-interpolation script compiler, ReDoS-hardened IOC engine, archive/cryptographic verification caps, DuckDB persistence (`triage_runs`), and DB-backed BOD 26-04 deferral invalidation gates for `vpp triage` in VulnParse-Pin `v2.2.0`.

## Scope and Implementation Map

Primary implementation, schema, model, and verification files:

- `src/vulnparse_pin/triage/playbook_loader.py` — `TriagePlaybook@1.0` YAML loader, Draft 2020-12 validator, ReDoS regex validator, `O_NOFOLLOW` + `S_ISREG` safe file reader
- `src/vulnparse_pin/triage/router.py` — 3-tier hybrid playbook router and deterministic `TriagePlan@1.0` builder (`trg_v1_<16-hex>`)
- `src/vulnparse_pin/triage/script_compiler.py` — Zero-interpolation PowerShell (`.ps1`), POSIX `/bin/sh` (`.sh`), and vendor DFIR runbook compiler (`write_triage_plan_kit`)
- `src/vulnparse_pin/triage/analyzer.py` — Zero-dependency, ReDoS-hardened IOC rule evaluator and Step 6 deterministic verdict engine
- `src/vulnparse_pin/triage/packager.py` — Bounded `.tar.gz`/`.tgz`/`.zip`/directory ingestor, `TriageEvidenceManifest@1.0` packager, deterministic `.tar.gz` archive builder, and fail-closed verifier
- `src/vulnparse_pin/ml/triage_archetype.py` — `TriageArchetypeModel` wrapper around `triage_archetype_v1_core.json`
- `src/vulnparse_pin/core/schemas/triage_playbook.schema.json` — Canonical `TriagePlaybook@1.0` JSON Schema
- `src/vulnparse_pin/core/schemas/triage_evidence_manifest.schema.json` — Canonical `TriageEvidenceManifest@1.0` JSON Schema
- `src/vulnparse_pin/core/schemas/decisions.schema.json` — `DecisionsRegistry` `forensic_evidence` schema extension
- `src/vulnparse_pin/storage/schema.sql` — Table #17 `triage_runs`
- `src/vulnparse_pin/cli/subcommands/triage_cmd.py` & `src/vulnparse_pin/cli/subcommands/defer_cmd.py` — CLI handlers (`vpp triage plan|pack|verify`, `vpp defer --triage-manifest`)
- `src/vulnparse_pin/cli/subcommands/diff_assumptions.py` & `src/vulnparse_pin/core/passes/Triage/triage_pass.py` — DB-backed BOD 26-04 `forensic_evidence` deferral invalidation & `vpp diff --fail-on triage-unverified`
- `src/vulnparse_pin/mcp/handlers/triage_handlers.py` & `src/vulnparse_pin/ui/gui_server.py` — `vpp_list_triage_runs`, `vpp_create_triage_plan`, and `GET /api/triage-runs`
- `benchmarks/triage_drill/run_bod_26_04_drill.py` — 6-scenario offline BOD 26-04 operational drill

---

## 1. Contract Schemas & Playbook Catalog

### `TriagePlaybook@1.0` (`triage_playbook.schema.json`)

Every built-in and custom playbook (`--playbook-dir`) must validate against Draft 2020-12 `triage_playbook.schema.json` (`additionalProperties: false`) plus semantic/security invariants enforced by `validate_playbook()`:

- **`execution_mode` & `target_platform` parity:**
  - `host_script` is strictly restricted to `windows` or `linux`.
  - `appliance_manual` is strictly restricted to `fortios`, `panos`, or `ivanti`.
- **6-step structure:**
  1. `step_1_scoping`: `sla_hours` (`1..8760`), `exposure_verification`, `target_services`, `notes`.
  2. `step_2_preserve_and_collect`: `CollectorSpec[]` (`minItems: 1`). Each item defines `artifact_id`, `category`, `description`, `collector_kind` (13 allowed primitives), `source_spec`, `max_bytes` (`1024..104857600`), and `required`.
  3. `step_3_critical_patching_stabilization`: `pre_patch_gate`, `patch_guidance`, `reboot_warning`.
  4. `step_4_contain_and_control`: `network_controls`, `credential_actions`, `hva_stabilization`.
  5. `step_5_triage_analysis`: `IocRule[]` referencing `step_2_preserve_and_collect` `artifact_id`s, each typed as `field_match`, `line_regex`, `file_hash`, or `process_lineage`.
  6. `step_6_escalation_decision`: `escalate_on_severities` (`low|medium|high|critical`), `cisa_reporting_guidance`, `clean_clearance_criteria`.
- **Forbidden arbitrary execution keys (`FORBIDDEN_ARTIFACT_KEYS`):** `playbook_loader.py` rejects `command`, `cmd`, `shell`, `shell_command`, `script`, `exec`, `powershell`, `bash`, and `sh` anywhere inside `step_2_preserve_and_collect` or `source_spec`. Non-appliance collectors are also schema-blocked from declaring `source_spec.commands_guide`.
- **Custom playbook directory bounds (`load_playbooks_from_dir`):** `MAX_PLAYBOOK_FILE_BYTES = 2 MiB`, `MAX_PLAYBOOK_DIR_BYTES = 16 MiB`, `MAX_PLAYBOOK_FILES = 64`, `O_NOFOLLOW` + `S_ISREG`, and segment-by-segment symlink/loop rejection (`check_no_symlinks_or_loops`).

### 7 Shipped Built-In Playbooks (`src/vulnparse_pin/resources/playbooks/`)

| `playbook_id` | `execution_mode` | `target_platform` | `archetype_id` | Step 2 Collectors | Step 5 Rules |
| --- | --- | --- | --- | --- | --- |
| `windows_iis_web_rce` | `host_script` | `windows` | `windows_iis_web_rce` | 6 (`win_process_tree`, `win_netstat`, `win_iis_logs`, `win_webroot_hashes`, `win_persistence`, optional `win_event_logs`) | 5 |
| `linux_service_container_privesc` | `host_script` | `linux` | `linux_service_container_privesc` | 6 (`linux_proc_tree`, `linux_sockets`, `linux_container_meta`, `linux_auth_logs`, optional `linux_web_logs`, `linux_persistence`) | 5 |
| `appliance_fortinet_fortios` | `appliance_manual` | `fortios` | `edge_appliance_fortios` | 3 (`appliance_manual_export`: syslog, crashlog, admin audit) | 3 |
| `appliance_paloalto_panos` | `appliance_manual` | `panos` | `edge_appliance_panos` | 3 (`appliance_manual_export`: `gpsvc`, `authd`, system/threat logs) | 3 |
| `appliance_ivanti_connect_secure` | `appliance_manual` | `ivanti` | `edge_appliance_ivanti` | 3 (`appliance_manual_export`: ICT snapshot, web access, admin events) | 3 |
| `windows_os_baseline` | `host_script` | `windows` | `windows_os_baseline` | 4 (`win_process_tree`, `win_netstat`, `win_persistence`, optional `win_event_logs`) | 3 |
| `linux_os_baseline` | `host_script` | `linux` | `linux_os_baseline` | 4 (`linux_proc_tree`, `linux_sockets`, `linux_auth_logs`, `linux_persistence`) | 3 |

### `TriageEvidenceManifest@1.0` (`triage_evidence_manifest.schema.json`)

Top-level object (`additionalProperties: false`) containing:

- `schema_version`: `"TriageEvidenceManifest@1.0"`, `triage_id` (`^trg_v1_[0-9a-f]{16}$`), `run_id`, `handoff_id` (`null` or `^hof_v1_[0-9a-f]{16}$`), `created_at_utc`, `packed_at_utc`, `vpp_version`, `profile`.
- `scope`: `asset_ids`, `finding_ids`, `cves`, `playbook_ids`, `routing_trace`.
- `collection_provenance`: `workspace_label`, `collected_before_patch`, `host_manifests` (parsed `CollectionManifest@1.0` records), `hash_only_artifacts`.
- `artifacts`: array of `EvidenceArtifact` (`artifact_id`, `asset_id`, traversal-blocked `rel_path`, `sha256`, `size_bytes`, `required`, `status` in `collected | missing | truncated | hash_only | tampered | skipped | error`).
- `analysis`: `rules_evaluated`, `hits` (`IocHit[]`), `missing_required_artifacts`, `tamper_anomalies`, `verdict` (`CLEAN_NO_IOC_DETECTED` | `SUSPICIOUS_ESCALATE_IR` | `INCONCLUSIVE_MISSING_ARTIFACTS`), `escalation_required`.
- `integrity`: `canonical_alg: "sha256"`, `payload_sha256` (SHA-256 of canonical JSON excluding `integrity`), `sha256sums_sha256`, and optional `signature_alg: "hmac-sha256"` + `hmac_sha256` computed over `canonical_body + b"\n" + sha256sums_bytes`.

---

## 2. 3-Tier Hybrid Router & `triage_archetype_v1_core` ML Model

### Target Selection & Deterministic `TriagePlan@1.0` Identity (`router.py`)

`build_triage_plan()` queries DuckDB (`triage_decisions`, `findings`, `assets`, `enrichment_snapshots`, `aci_signals`, `finding_cves`), skips validly suppressed rows (`deferred_valid`, `accepted_valid`, `mitigated`, `vex_not_affected`) unless explicit `--cve`, `--asset`, or `--handoff` overrides are passed, and selects targets matching:

- Default: `sla_bucket` starting with `"3-day"` (expanded with `--include-14day` to include `"14-day"`).
- `--strict-4factor`: enforces `in_kev is True`, `internet_facing is True`, `ssvc_automatable is True`, and `ssvc_technical_impact == "total"`.
- Deterministic ID: computes canonical JSON (`sort_keys=True, separators=(",", ":"), allow_nan=False`) over `plan_body` (excluding volatile `created_at_utc`) and derives `triage_id = f"trg_v1_{digest_hex[:16]}"` and `plan_sha256 = f"sha256:{digest_hex}"`.

### 3-Tier Playbook Routing Order

For each `(asset_id, target_platform)` group, `_detect_target_platform()` resolves the platform (`fortios`, `panos`, `ivanti`, `windows`, `linux`) and `_select_playbook_3tier()` routes through:

1. **Tier 1 (`tier_1_exact_cve`, `tier_1_vendor_appliance`):** Exact overlap with `match_criteria.cves` (preferring platform-exact and custom playbooks), or direct vendor appliance platform match (`fortios`, `panos`, `ivanti`).
2. **Tier 2A (`tier_2_ml`):** Evaluates `TriageArchetypeModel` (`triage_archetype_v1_core`) when `ml_mode in ("shadow", "active")`. Records the prediction in `routing_trace["ml_prediction"]`. When `ml_mode == "active"` (default on `vpp triage plan`), `confidence >= ML_ACTIVE_CONFIDENCE_THRESHOLD` (`0.65`), and the predicted playbook's `target_platform` matches the detected `target_platform`, selects the predicted playbook. In `shadow` mode, logs the prediction without affecting selection.
3. **Tier 2B (`tier_2_cwe_aci`):** Deterministic scoring over same-platform non-baseline playbooks (`2 * len(matched_tokens) + len(matched_cwes) + len(matched_aci) + port_hit`, requiring `score >= 2` and either token match or CWE+ACI co-occurrence).
4. **Tier 3 (`tier_3_baseline`):** Universal OS baseline fallback (`windows_os_baseline` or `linux_os_baseline`).

### `triage_archetype_v1_core` Model Specification

- **Artifact:** `src/vulnparse_pin/resources/models/triage_archetype_v1_core.json` (`70,831` bytes) with sidecar `.sig.json` (`sha256:c02017697de3be0a210b4f60b38504148c1041fc2f2deac2c04e54c2371da863`), pure-Python `DistilledLinearModel` (`sparse_unigram_bigram_negwindow_numeric_v1`, `negation_window = 4`) with per-class Platt calibration.
- **Features (`build_triage_archetype_text_and_features`):** Colon-stripped sanitized prose (`title`, `description`, `plugin_output`, `service_name`, `os_hint`), colon-sanitized structured tokens (`svc_*`, `os_*`, CVEs, CWEs, `cap_*`, tags, notable `port_*`), and 8 binary numeric primitives (`web_port`, `win_admin_port`, `linux_mgmt_port`, `vpn_ssl_port`, `has_cve`, `has_aci_rce`, `has_aci_privesc`, `has_aci_auth_bypass`).
- **Validation Metrics & Corpus Budget:** Held-out accuracy **`0.9643`**, macro ROC-AUC **`0.9985`**, **`11/11` OOD refusal** (low-confidence out-of-distribution inputs fall safely below the `0.65` threshold to Tier 2B/3). Optional shipped reference corpus `src/vulnparse_pin/resources/models/corpus/triage_archetype_reference.jsonl` contains **`168` records** (`64,727` bytes), keeping the entire shipped corpus directory at **`235,616` bytes <= `256,000`-byte** (`MAX_SHIPPED_CORPUS_BYTES`) budget while `SHIPPED_CORPUS_FILES` remains `aci` + `pre_kev`.

---

## 3. CWE-78 Zero-Interpolation Script Compiler (`script_compiler.py`)

`compile_windows_powershell_collector()` and `compile_linux_posix_collector()` never interpolate untrusted scanner fields (`title`, `description`, `plugin_output`, `hostname`, `location_uri`) into shell/PowerShell code:

- **Fixed declarative functions:** Emits pre-written read-only functions driven strictly by validated `collector_kind` enum values (`win_process_tree`, `win_netstat`, `win_iis_logs`, `win_webroot_hashes`, `win_persistence`, `win_event_logs`; `linux_proc_tree`, `linux_sockets`, `linux_container_meta`, `linux_auth_logs`, `linux_web_logs`, `linux_persistence`), a safe filename (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`), integer caps, and validated `triage_id` / `make_safe_asset_slug()` values.
- **Configurable workspace allowlisting (`--collection-workspace` / `-WorkspaceDir` / `--workspace-dir`):**
  - Rejects NUL/control characters, shell metacharacters (`` `$ ; | & > < ( ) { } [ ] ! * ? ~ ' " ``), relative paths, `..` traversal, and duplicate slashes (`//`).
  - Rejects OS critical roots: POSIX `/`, `/var`, `/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib64`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var/log`, `/var/lib`, `/var/run`, `/var/spool`, `/var/cache`; Windows bare drive roots (`C:\`), `\windows`, `\program files`, `\program files (x86)`, and `\system32`.
- **Runtime host protections inside generated scripts:**
  - **Symlink / ReparsePoint guards:** PowerShell `Assert-SafeWorkspacePath` walks every path segment checking `[System.IO.FileAttributes]::ReparsePoint` and refuses reparse targets on logs, webroot, and outputs. POSIX `/bin/sh` (`set -eu`, `umask 077`, `LC_ALL=C`) walks segments with `[ -L ... ]`, requires `[ -O "$WORKSPACE_DIR" ]` ownership, rejects pre-existing symlinks, and uses `mktemp -d` with `trap ... EXIT INT TERM` cleanup.
  - **Disk-headroom & byte caps:** Enforces `min_free_mb` (`1..1048576`, default `512`) via `[System.IO.DriveInfo]` / `df -Pk` *before* creating directories or writing files; enforces `max_artifact_mb` (`1..4096`, default `64`) and `max_bundle_mb` (`1..16384`, default `256`, `max_artifact_mb <= max_bundle_mb`).
  - **Permissions & isolated testing:** Writes `.sh` scripts at `0o700`, `.ps1` / guides / `SHA256SUMS` at `0o600`, and supports POSIX `--root-prefix DIR` for sandboxed collector testing against synthetic trees.

---

## 4. ReDoS-Safe IOC Analyzer (`analyzer.py`)

`analyze_target_artifacts()` executes Step 5 rules and Step 6 verdicts with strict resource bounds:

- **ReDoS Prevention (`playbook_loader.validate_safe_regex_pattern`):** Enforces `MAX_REGEX_LENGTH = 512`, rejects NUL bytes, parses patterns using Python's stdlib regex parser (`re._parser`, falling back to `sre_parse`) under both flags `0` and `re.IGNORECASE`, and walks the parsed AST via `_validate_regex_ast()` to reject backreferences (`_GROUPREF_OP_NAMES`), nested quantifiers (`inside_repeat`), alternations (`BRANCH`) inside quantified groups, ambiguous case-colliding literals inside quantified character classes, unguarded unbounded continuations, and overlapping bounded alternation work products before `re.compile()`.
- **Bounded Evaluation:**
  - `MAX_LINE_SLICE_CHARS = 16,384` (16 KiB per line)
  - `MAX_LINES_PER_ARTIFACT = 100,000`
  - `MAX_HITS_PER_RULE = 50`
  - `MAX_EXCERPT_CHARS = 300` (sanitized via `sanitize_untrusted_text(..., escape_markdown_fences=True)`)
  - `MAX_FIELD_REGEX_CHARS = 4,096`
  - `64`-level JSON nesting depth ceiling (`exceeds_json_depth(..., max_depth=64)`) in `analyzer.py` when parsing JSON/JSONL artifacts
- **4 Rule Kinds & Structured Parsers:**
  - `line_regex`: bounded regex matching (`pattern`/`patterns`, `case_insensitive`, `negate`).
  - `field_match`: parses JSON (list/dict/`records`/`events`/`processes`/`items`/`files`/`artifacts` up to `64` nesting levels), JSONL, CSV, W3C IIS `#Fields:` logs, and `O(N)` `key=value` syslog lines (`_KV_PAIR_RE`), evaluating `equals`, `in_set`, `contains`, and regex predicates.
  - `file_hash`: constant-time `hmac.compare_digest` against the artifact SHA-256, structured `{path, sha256|hash}` inventories, and `<sha256> <path>` lines.
  - `process_lineage`: normalizes `pid`/`ProcessId`, `ppid`/`ParentProcessId`, `name`/`comm`/`exe`, and `parent_name`/`ParentName` to detect parent-child spawn chains (e.g., `w3wp.exe -> cmd.exe` or `nginx -> sh`).
- **Deterministic Step 6 Verdict Resolution:**
  1. If `tamper_anomalies` is non-empty OR any IOC hit severity is in `step_6_escalation_decision.escalate_on_severities` -> `SUSPICIOUS_ESCALATE_IR` (`escalation_required=True`).
  2. Else if any required Step 2 artifact is missing (or plan has zero targets) -> `INCONCLUSIVE_MISSING_ARTIFACTS` (`escalation_required=False`).
  3. Else -> `CLEAN_NO_IOC_DETECTED` (`escalation_required=False`).

---

## 5. Packager, Archive & Verification Caps (`packager.py`)

Both `pack_triage_evidence()` and `verify_triage_evidence_bundle()` enforce fail-closed filesystem and decompression bounds:

| Constant | Value | Purpose |
| --- | --- | --- |
| `MAX_ARCHIVE_BYTES` | `512 MiB` (`536,870,912 B`) | Maximum `.tar.gz`/`.tgz`/`.tar`/`.zip` input size |
| `MAX_EXTRACTED_BYTES` | `1 GiB` (`1,073,741,824 B`) | Maximum cumulative extracted or verified payload bytes |
| `MAX_ARCHIVE_MEMBERS` | `4,096` | Maximum ingested collected-artifact files (`_ingest_directory_tree` and source archive ingestion) |
| `_MAX_SEALED_BUNDLE_FILES` | `4,160` | `MAX_ARCHIVE_MEMBERS + 64` regular-file / `SHA256SUMS` entry cap (`8,320` total tar/zip entries) for sealed bundle extraction and directory verification |
| `MAX_COMPRESSION_RATIO` | `25.0:1` | Maximum aggregate & per-member decompression ratio (checked above `MIN_RATIO_CHECK_BYTES = 64 KiB`) |
| `MAX_MANIFEST_BYTES` | `32 MiB` (`33,554,432 B`) | Maximum size for `triage_evidence_manifest.json` and `SHA256SUMS` |

Additional packager/verifier guarantees:

- **Archive, directory & hardlink safety:** Opens archives and bundle files with `O_NOFOLLOW` + `S_ISREG`, enforces POSIX regular-file `st_nlink <= 1` hardlink checks (`_reject_hardlinked_regular_file`, also enforced across storage/ML/YAML I/O), and extracts regular archive members across both tar and zip inputs via `os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW`. Rejects symlinks, hardlinks, FIFOs, devices, drive prefixes, backslashes, `..` segments, negative member sizes, trailing slashes on regular archive members (`_validate_archive_member_relpath(..., allow_empty_dir=...)`), and duplicate, NFC/case-colliding, or file-vs-directory colliding archive members (`_record_archive_member_collision_free()`). Also enforces `_assert_output_dir_empty_or_absent()` to reject packing into a non-empty, symlinked, or non-directory `output_dir`, and rejects ambiguous duplicate target artifact basenames (`ValueError` in `_select_target_artifact_subset`).
- **Collection tamper detection:** Cross-checks `collection_manifest.json` digests against disk payloads; any digest mismatch (`transit_hash_mismatch`), duplicate declaration (`duplicate_declared_artifact`), missing declared file (`missing_declared_artifact`), or extra unmanifested file (`unlisted_artifact`) adds an entry to `tamper_anomalies` (forcing `SUSPICIOUS_ESCALATE_IR`).
- **Deterministic `.tar.gz` output (`_build_deterministic_targz_bytes`):** Builds `tarfile.PAX_FORMAT` archives (`pax_headers={}`) with sorted POSIX paths, `mtime=0`, `uid=0`, `gid=0`, `uname="root"`, `gname="root"`, `gzip.GzipFile(..., mtime=0)`, `0o755` directories, `0o700` executable mode on `scripts/*.sh`, and `0o644` on other regular files. On disk, `_safe_atomic_write_bytes()` forces `0o700` on `scripts/*.sh` (even when `pfh.file_mode=0o600`), while writing the outer `.tar.gz` archive with `0o600` POSIX mode.
- **Verifier (`verify_triage_evidence_bundle`):** Requires `triage_evidence_manifest.json`, `SHA256SUMS`, AND a sealed `triage_plan.json` listed in `SHA256SUMS`; validates Draft 2020-12 schema and `_validate_sealed_plan_manifest_parity()` (enforcing `TriagePlan@1.0` schema, `triage_id`, `run_id`, and exact `asset_ids`/`finding_ids`/`cves` parity against `manifest.scope`), checks `payload_sha256` and `sha256sums_sha256` via `hmac.compare_digest`, verifies optional or required (`--require-hmac`) HMAC-SHA256 (`VP_TRIAGE_HMAC_KEY` / `--triage-hmac-env`), verifies every `SHA256SUMS` entry via `O_NOFOLLOW` (plus `st_nlink <= 1`), and rejects any unexpected unsealed extra files in the bundle directory.

---

## 6. DuckDB Persistence (`triage_runs`), Ledger, MCP & GUI

### `triage_runs` Table (#17 in `src/vulnparse_pin/storage/schema.sql`)

```sql
CREATE TABLE IF NOT EXISTS triage_runs (
    triage_id VARCHAR NOT NULL,
    run_id VARCHAR NOT NULL,
    handoff_id VARCHAR,
    created_at_utc VARCHAR NOT NULL,
    updated_at_utc VARCHAR NOT NULL,
    schema_version VARCHAR NOT NULL,
    status VARCHAR NOT NULL,
    verdict VARCHAR,
    selector_json VARCHAR,
    target_asset_ids_json VARCHAR NOT NULL,
    target_finding_ids_json VARCHAR NOT NULL,
    playbook_ids_json VARCHAR NOT NULL,
    routing_trace_json VARCHAR DEFAULT '{}',
    plan_sha256 VARCHAR NOT NULL,
    manifest_sha256 VARCHAR,
    plan_json VARCHAR NOT NULL,
    manifest_json VARCHAR,
    bundle_path VARCHAR,
    ioc_hit_count INTEGER NOT NULL DEFAULT 0,
    metadata_json VARCHAR DEFAULT '{}',
    PRIMARY KEY (run_id, triage_id)
);
```

- **Hash-chained ledger events (`ledger_events`):**
  - `TRIAGE_PLAN_CREATED` (`vpp triage plan`)
  - `TRIAGE_EVIDENCE_PACKED` (`vpp triage pack --db`)
  - `TRIAGE_EVIDENCE_VERIFIED` (`vpp triage verify --db`, enforces `require_existing_digest_match=True` when updating status to `VERIFIED`)
  - `MCP_TRIAGE_PLAN_CREATED` (`vpp_create_triage_plan` with `record_in_db=True`)
- **MCP Surface (`13` tools across `6` scopes):**
  - `vpp_list_triage_runs` (`read` scope): Read-only readiness KPIs (`three_day_total`, `covered_3day_findings`, `verified_clean_3day_findings`, `suspicious_3day_findings`, `unverified_3day_findings`) and bounded `triage_runs` rows (`limit` `1..200`).
  - `vpp_create_triage_plan` (`triage` scope, requires `--allow-write`): Builds `TriagePlan@1.0`, optionally writes the kit inside `--workspace-root` (enforcing `handoff_id` regex without filesystem fallback and `_MAX_ROLLBACK_SNAPSHOT_BYTES = 16 MiB`), persists to `triage_runs` + `ledger_events`, and performs atomic filesystem + DuckDB rollback on failure.
- **Browser GUI (`vpp gui`, `src/vulnparse_pin/ui/gui_triage_handlers.py`, `src/vulnparse_pin/mcp/ui_app.py`):**
  - `GET /api/triage-runs` (query params `run_id`, `limit` `1..200`) feeds both the Overview tab's **3-Day Forensic Triage Readiness (BOD 26-04)** card and Tab **8. Forensic Triage** (`data-tab="triage"`).
  - Read-only RPCs (`allow_write=False` permitted, with unconditional `allowed_roots` read confinement via `_authorize_gui_read_path` and `_inspect_bundle_path` whenever `pfh.allowed_roots` is populated): `gui_preview_triage_plan` (in-memory `compile_triage_plan_kit_blobs`, 0 disk/DB writes), `gui_inspect_triage_artifact` (strict allowlist `PLAYBOOK.md`, `TRIAGE_REPORT.md`, `triage_plan.json`, `triage_evidence_manifest.json`, `SHA256SUMS`, `guides/*.md`, `scripts/*.{sh,ps1}`, plus bounded depth-8 `2 <= len(parts) <= 8` `os.lstat` inspection of `artifacts/...` text/log/JSON/YAML/CSV/XML/`.jsonl`/`.ndjson` files, enforcing `4,160` regular-file / `8,320` walk-entry / `64 MiB` archive / `2 MiB` preview file caps and skipping oversized non-selected members on default preview), and `gui_verify_triage_bundle` with `record_in_db=False`. Post-commit preview attachment degrades gracefully on `_PreviewUnsupportedOrOversizedError` for valid `.tar`/`.zip`/`> 64 MiB`/`> 2 MiB` bundles without masking security, symlink, hardlink (`st_nlink > 1`), or decompression-bomb errors.
  - Write-gated RPCs & Origin-verified REST aliases (`--allow-write` required, `X-VPP-CSRF` + `PermFileHandler` confinement + `16 MiB` rollback snapshots + zero env-var oracle restricting HMAC strictly to server-side `VP_TRIAGE_HMAC_KEY`): `gui_create_triage_plan` (`POST /api/triage/plan`), `gui_pack_triage_evidence` (`POST /api/triage/pack`, fail-closed `emit_decision_fragment` unless `CLEAN_NO_IOC_DETECTED`), and `gui_verify_triage_bundle` with `record_in_db=True` (`POST /api/triage/verify`, enforcing scope, `manifest_sha256`, signed-to-unsigned anti-downgrade checks, and—for unregistered GUI HTTP `VERIFIED` backfill via `_validate_unregistered_triage_backfill()`—mandatory verified `hmac-sha256`, sealed `triage_plan.json` parity against `manifest.scope`, and DuckDB `runs`/`findings` membership validation).
  - `gui_render_decision_fragment` and `gui_propose_deferral` accept optional `forensic_evidence` (auto-attached via Tab 8's **Waiver** action on clean runs).

---

## 7. DB-Backed BOD 26-04 Deferral Attestation, CLI Rollback & CI Gates

When `profile == "bod-26-04"` and `sla_bucket == "3-day + Forensic Triage"`, `TriageDecisionPass` (`src/vulnparse_pin/core/passes/Triage/triage_pass.py`), `vpp diff --re-enrich` (`src/vulnparse_pin/cli/subcommands/diff_assumptions.py`), and `DiffEngine` (`src/vulnparse_pin/core/diff_engine.py`, **both with and without `--decisions`**) require `forensic_evidence` on any `deferred`, `accepted`, or `mitigated` entry and validate it against `triage_runs` scoped strictly to the target `run_id`.

Any violation converts the decision to `*_invalidated` and appends one of the machine-readable predicate codes (plus `corrupt_assumed_state_json` in `diff_engine.py` whenever stored `triage_decisions.assumed_state_json` is malformed or contains non-finite `NaN`/`Infinity` constants):

| Predicate Code | Trigger Condition |
| --- | --- |
| `forensic_triage_missing` | BOD 26-04 3-day decision has `forensic_evidence: null` or omitted |
| `forensic_triage_not_clean` | `forensic_evidence.verdict` or DB `triage_runs.verdict` is not `CLEAN_NO_IOC_DETECTED` (or `manifest_sha256` missing/malformed) |
| `forensic_triage_unregistered` | `forensic_evidence.triage_id` does not exist in `triage_runs` for the current `run_id` |
| `forensic_triage_digest_mismatch` | `hmac.compare_digest` fails between `forensic_evidence.manifest_sha256` and `triage_runs.manifest_sha256` |
| `forensic_triage_scope_mismatch` | Current `asset_id` or `finding_id` is absent from `triage_runs.target_asset_ids_json` / `target_finding_ids_json` |
| `corrupt_assumed_state_json` | Stored `triage_decisions.assumed_state_json` is malformed JSON or contains non-finite `NaN`/`Infinity` tokens (fail-closed in `diff_engine.py`) |

- **CLI `vpp defer`, `vpp verify`, & `vpp triage` Fail-Closed Guarantees:**
  - `defer_cmd.py` (`vpp defer --triage-manifest`) verifies the bundle (including `.tar`/`.tar.gz`/`.tgz`/`.zip`) and enforces mandatory per-target `triage_plan.json` `(asset, CVE/rule)` pairing intersected with `manifest.scope` before attaching `forensic_evidence`.
  - `export_verify_cmd.py` (`vpp verify`) dispatches `.tar` bundles alongside `.tar.gz`/`.tgz`/`.zip`, bundle directories, and `triage_evidence_manifest.json` to `verify_triage_evidence_bundle()`.
  - `triage_pack_verify_cmd.py` / `triage_cmd.py` (`vpp triage pack`) performs atomic filesystem + DuckDB rollback (`_rollback_pack_transaction`) of `output_dir`, archive, emitted fragments, and `triage_runs`/`ledger_events` on non-clean `--emit-decision-fragment` refusal (`exit 2`) or unwritable `--db` (`exit 1`); `vpp triage verify --db` fails closed with `exit 1` if `--db` is read-only/unwritable or backfill validation fails.
  - `storage/repositories.py` (`update_triage_run_evidence`) enforces repository-level `VERIFIED` row immutability (blocking status downgrades, `manifest_sha256` / `verdict` / manifest-body / `SHA256SUMS` mutations, and HMAC-to-unsigned downgrades).

### `vpp diff --fail-on triage-unverified` (`diff_engine.py`)

`DiffEngine` computes per-run and `asset_id`-bound forensic coverage (`_load_single_run_forensic_coverage()` / `_load_forensic_triage_coverage()`), and `evaluate_fail_gate(report, "triage-unverified")` exits with code `2` whenever either:

- Any `handoff_verifications` entry has `forensic_triage_status in ("ESCALATED_IR", "UNVERIFIED_MISSING")`, OR
- `report.unverified_3day_finding_ids` is non-empty (an active 3-day finding lacks verified `CLEAN_NO_IOC_DETECTED` triage coverage).

## Related Docs

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)
- [ACI Technical Deep Dive](ACI%20Technical%20Deep%20Dive.md)
- [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 Workbench Seam](adr/ADR-0003-mcp-agentic-seam.md)
- [ADR-0005: Closed-Loop Remediation Handoff & Zero-Server GitOps Seam](adr/ADR-0005-remediation-handoff-and-gitops.md)
