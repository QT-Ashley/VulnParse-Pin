# VulnParse-Pin v2.2.0-rc1 — 32 GB Full-Lifecycle Scaling Benchmark Report (Layer 3)

> **Plain-English Summary:** Many vulnerability tools publish ingest-only speeds that ignore enrichment, prioritization, database compaction, reporting, and diffing. **Layer 3** tests the **entire end-to-end `vpp` lifecycle**—from Wave 1 multi-scanner ingestion through WAL checkpointing, `RemediationHandoff@1.0` contract creation, read-only paged UI/MCP queries, two-phase Decision Defense Dossier rendering, and Wave 2 closure verification—up to **`1,000,000` raw findings** on a single **32 GB Linux host**.

Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)

---

## Test Harness & 6-Stage Lifecycle Coverage

Each scale point (`250,000`, `500,000`, `1,000,000` raw findings) ran in a fresh isolated subprocess on a single **32 GB Linux host** (`Linux 6.12 x86_64`, Python `3.12.16`, `12` CPUs) under `--profile bod-26-04`:

1. **Wave 1 Full Pipeline:** Multi-scanner ingestion, offline enrichment snapshot hydration, and the complete pass DAG (`ACI@3.0`, `Scoring@3.0`, `Triage@2.0`, `Remediation@1.0`).
2. **Post-Commit DuckDB WAL Checkpoint:** `VppDatabase.checkpoint()` flushing the write-ahead log cleanly back to `0 B`.
3. **`RemediationHandoff@1.0` Contract Generation:** Selecting and sealing a verifiable remediation handoff bundle.
4. **Read-Only Paged Query (`RO Query`):** Simulating interactive `vpp gui` and `vpp mcp` pagination latency against the live `.vpp.db` file.
5. **Decision Defense Dossier Rendering:** Generating both `dossier.md` and `dossier.html` from DuckDB.
6. **Wave 2 Diff & Closure Verification:** Running `DiffEngine` to confirm `VERIFIED_CLOSED` across thousands of targeted findings.

---

## Measured Full-Lifecycle Scaling Telemetry (`250k -> 500k -> 1M` Raw Findings)

| Scale (Raw) | Unique Findings | Assets (Shadow) | Wave 1 (s) | Checkpoint | Handoff (Closed) | RO Query (ms) | Render (s) | Diff Verify | Peak RSS (MiB) | `.vpp.db` (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **250,000** | `201,435` | `1,007` (`149`) | `68.644s` | `0.0007s` (`WAL 0 -> 0 B`) | `6.391s` (`5,209` closed) | `1556.67 ms` | `5.269s` | `14.506s` (`VERIFIED_CLOSED`) | `4,999.19` | `275.01` |
| **500,000** | `342,395` | `1,207` (`178`) | `116.080s` | `0.0011s` (`WAL 0 -> 0 B`) | `10.127s` (`8,333` closed) | `1941.41 ms` | `6.630s` | `23.505s` (`VERIFIED_CLOSED`) | `7,733.68` | `472.26` |
| **1,000,000** | `560,706` | `1,207` (`178`) | `297.258s` | `0.0007s` (`WAL 0 -> 0 B`) | `16.331s` (`8,334` closed) | `2304.77 ms` | `8.104s` | `38.076s` (`VERIFIED_CLOSED`) | `12,280.70` | `723.26` |

---

## Derived Efficiency & Capacity Takeaways

The table below derives throughput, deduplication compression, and storage density directly from the measured telemetry above:

| Scale (Raw) | Wave 1 Throughput (raw/s) | Dedup Compression | Sum of 6 Measured Stages | Peak RSS (GiB) | Storage per Unique Finding |
| ---: | ---: | ---: | ---: | ---: | ---: |
| **250,000** | `3,641.98` | `19.43%` | `96.37s` | `4.88 GiB` | `1.40 KiB` |
| **500,000** | `4,307.37` | `31.52%` | `158.28s` | `7.55 GiB` | `1.41 KiB` |
| **1,000,000** | `3,364.08` | `43.93%` | `362.07s` | `11.99 GiB` | `1.32 KiB` |

### Practical Operational Guidance

- **Comfortable Single-Host Headroom:** Even at `1,000,000` raw findings (`560,706` unique), Peak RSS stays at **`12,280.70 MiB` (`11.99 GiB`)**, leaving roughly `20 GiB` of free memory on a `32 GB` workstation or CI runner.
- **Fast Interactive & Reporting Ergonomics:** Read-only paged inspection stays responsive at **`2304.77 ms`**, and full Markdown + HTML Decision Defense Dossier rendering finishes in **`8.104s`** at million-row scale.
- **Compact, Portable Workspace Storage:** The entire single-file `.vpp.db` database weighs **`723.26 MiB`** at `1,000,000` raw findings, with DuckDB WAL files compacted cleanly back to **`0 B`** in `<= 0.0011s` so artifacts can be archived or copied safely.
- **Running on Smaller Hosts (`4-8 GB` RAM):** Set `VPP_DUCKDB_MEMORY_LIMIT` (for example `2GB`) and `VPP_DUCKDB_THREADS` to cap DuckDB's buffer pool deterministically in constrained CI containers.

---

## Reproducing Locally (100% Offline)

```bash
# Reproduce all three full-lifecycle scaling points on a 32 GB Linux host
python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --findings 500000 --findings 1000000 --profile bod-26-04

# Run a memory-bounded 250k lifecycle check on a smaller 8 GB runner
VPP_DUCKDB_MEMORY_LIMIT=2GB VPP_DUCKDB_THREADS=4 python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --profile bod-26-04
```
