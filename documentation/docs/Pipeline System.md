# Pipeline System

VulnParse-Pin **v2.2.0** executes a streaming-to-DuckDB pipeline (`run_v2_duckdb_pipeline` in `src/vulnparse_pin/core/passes/__init__.py`) backed by `.vpp.db` persistence (17 tables), run-scoped threat-intel snapshots, native VEX evaluation, DB-backed BOD 26-04 3-day forensic waiver verification, and versioned pass stages.

## v2.2.0 End-to-end flow

```mermaid
flowchart LR
    A["Scanner Inputs: XML / SARIF / OCSF (.gz) / JSONL / CSV + VEX"] --> B[FileInputValidator + SchemaDetector]
    B --> C["Streaming Parsers (iter_batches)"]
    C --> D["enforce_batch_ingestion_gates -> ingest_normalized_batches (.vpp.db)"]
    D --> E["populate_enrichment_snapshots (KEV / EPSS v5 + Velocity / Pre-KEV / NVD / GHSA / OSV / VulnCheck / EUVD / Exploit-DB)"]
    E --> F[run_v2_duckdb_pipeline]
    F --> G[NmapAdapter@1.0]
    G --> H[ACI@2.0]
    H --> I[Scoring@3.0]
    I --> J["Triage@2.0 (+ VEX)"]
    J --> K[Remediation@1.0]
    K --> L[TopN@2.0]
    L --> M[Summary@2.0]
    M --> N["DiffEngine (vpp diff + --verify-handoff) & Ledger"]
    N --> O[Dossiers / Roadmaps / Simulator / Handoff & Agent-PR / CSV / JSON / RunManifest / TUI / GUI / MCP]
```

## Runtime sequence (`vpp scan`)

```mermaid
sequenceDiagram
    participant CLI as "vpp CLI (cli/commands.py -> cli/subcommands/scan_cmd.py, shared.py)"
    participant Val as FileInputValidator / SchemaDetector
    participant Parser as Streaming Parser (iter_batches)
    participant DB as DuckDB (.vpp.db)
    participant Enrich as populate_enrichment_snapshots
    participant Runner as run_v2_duckdb_pipeline
    participant Diff as DiffEngine
    participant Out as export_v2_outputs

    CLI->>Val: validate_scanner_input + select parser
    Val-->>CLI: matched ParserSpec
    CLI->>Parser: iter_batches(batch_size)
    Parser-->>DB: ingest_normalized_batches (assets, findings, finding_evidence, finding_cves, vex_statements)
    CLI->>Enrich: hydrate matched CVEs & PURLs + EPSS velocity + PreKEVModel + VulnCheck/EUVD
    Enrich-->>DB: bulk insert enrichment_snapshots + runs.intel_metadata_json
    CLI->>Runner: execute PassRunner DAG
    Runner->>DB: NmapAdapter@1.0 (reconcile open ports & NSE CVEs)
    Runner->>DB: ACI@2.0 -> aci_signals (rules + ACIModel when ml.mode != off)
    Runner->>DB: Scoring@3.0 -> scores + assets.derived_criticality
    Runner->>DB: Triage@2.0 (default / bod-26-04 + VEX governance) -> triage_decisions
    Runner->>DB: Remediation@1.0 -> remediation_actions + remediation_action_findings
    Runner->>DB: TopN@2.0 -> ranked assets & global top findings
    Runner->>DB: Summary@2.0 -> aggregated metrics
    CLI->>Diff: optional baseline diff (--baseline-run-id) -> diff_events
    CLI->>Out: Jinja2 Dossier/Roadmap, Remediation/Simulator, CSV, JSON, RunManifest, Webhooks + DB checkpoint
```

## Pass contract and canonical v2.2.0 pass order

Pass abstractions live in `src/vulnparse_pin/core/classes/pass_classes.py`:

- `Pass` protocol defines `name`, `version`, `requires_passes`, and `run(ctx, scan) -> DerivedPassResult`.
- `PassRunner` validates dependency DAG ordering and executes passes sequentially.
- `DerivedContext` stores pass outputs keyed by `<Name>@<Version>`.

Canonical `run_v2_duckdb_pipeline()` order:

1. `nmap_adapter@1.0` (`NmapAdapterPass`, optional when `--nmap` / `--nmap-ctx` is provided)
2. `ACI@2.0` (`ACIV2Pass`)
3. `Scoring@3.0` (`ScoringV3Pass`)
4. `Triage@2.0` (`TriageDecisionPass`, supporting `default` and `bod-26-04` profiles, `decisions.yaml`/`decisions.d/` waivers with DB-backed `triage_runs` `CLEAN_NO_IOC_DETECTED` verification on 3-day BOD 26-04 waivers, and fail-closed OpenVEX/CycloneDX `--vex` evaluation)
5. `Remediation@1.0` (`RemediationPass`, computing minimum patch sets into `remediation_actions` and `remediation_action_findings`)
6. `TopN@2.0` (`TopNV2Pass`)
7. `Summary@2.0` (`SummaryV2Pass`)

Each pass reads its upstream tables from `.vpp.db` via `ctx.services.db` and `ctx.services.run_id`, writes its normalized outputs to `.vpp.db`, and emits a `DerivedPassResult` summary for downstream reporting and `RunManifest` ledger sealing. During enrichment hydration ahead of `run_v2_duckdb_pipeline()`, `populate_enrichment_snapshots()` (`src/vulnparse_pin/app/enrichment.py`) also computes EPSS trailing velocity (`epss_delta_7d`, `epss_delta_30d`, `epss_slope`) and `PreKEVModel` (`pre_kev_v1_core`) breakout signals (`pre_kev_score`, `pre_kev_flag`, `pre_kev_reasons_json`) whenever `ml_pol.mode != "off"` and `epss_score` is available.

## Streaming ingestion and memory bounds

- **Chunked/streaming parsing:** Parsers implement `iter_batches(batch_size=...)` (`base_parser.py`) rather than loading entire DOMs or JSON trees into memory.
- **Ingestion quality gates:** `enforce_batch_ingestion_gates()` (`src/vulnparse_pin/app/normalization.py`) enforces `--strict-ingestion` / `--no-allow-degraded-input` and `--min-ingestion-confidence` per batch while streaming, recording rejections into `LedgerService`.
- **Columnar bulk writes:** `ingest_normalized_batches()` and `populate_enrichment_snapshots()` use DuckDB `TEMP` staging tables and `conn.appender(...)` (`append_rows`) inside transactions for bulk performance.

## Legacy v1.x in-memory compatibility path

For legacy callers using `ScanResult` directly in memory (`src/vulnparse_pin/app/bootstrap.py` and compatibility tests), `PassRunner` retains the v1.x sequence:

1. `nmap_adapter@1.0` (`NmapAdapterPass`)
2. `Scoring@2.0` (`ScoringPass` — sequential `< 100`, ThreadPool `100..19,999`, ProcessPool `>= 20,000` with ThreadPool fallback)
3. `ACI@1.0` (`AttackCapabilityInferencePass`)
4. `TopN@1.0` (`TopNPass`)
5. `Summary@1.0` (`SummaryPass`)

All 14 **v2.2.0** CLI subcommands (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `simulate`, `assets`, `triage`) operate over `.vpp.db` and `run_v2_duckdb_pipeline()` (plus the `src/vulnparse_pin/triage/` kit/evidence pipeline for `vpp triage`) rather than the legacy in-memory `ScanResult` chain.

## Data flow guarantees

- **Append-only evidence:** Cross-scanner deduplication merges findings in `findings` while preserving every raw observation in `finding_evidence` and every CVE in `finding_cves`.
- **Isolated derived stages:** Passes communicate via versioned `.vpp.db` tables and `DerivedPassResult` objects rather than ad-hoc mutation of parser payloads.
- **Deterministic ordering:** All SQL ranking and reconciliation queries use deterministic `ORDER BY` tie-breakers ending in `asset_id ASC` / `finding_id ASC`.

## Deep-dive references

- [Pass Phases](Pass%20Phases.md)
- [Identity Contract](Identity%20Contract.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
- [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)
