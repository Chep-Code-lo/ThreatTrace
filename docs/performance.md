# Release measurements

## Binary EVTX ingestion · 2026-12-28

Windows 11 Pro 10.0.26300, Intel Core Ultra 5 125H, 18 logical processors, 33,832,394,752 bytes of RAM, Rust 1.100.1. Optimized builds of the portable example ran on the shared desktop while other builds were in progress. The first measurement predates final analysis worker changes. The subsequent three dataset sizes used the same rebuilt example with the projection and worker fixes. Background load varied across runs. No causal comparison or speedup can be inferred from these samples or the historical direct-insert workload below.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
cargo run --release -p threattrace-core --example evtx_benchmark -- 10000
cargo run --release -p threattrace-core --example evtx_benchmark -- 100000
cargo run --release -p threattrace-core --example evtx_benchmark -- 1000000
# On Windows, sample the previously built release executable including working set and CPU.
.\scripts\Measure-Evtx.ps1 -Count 10000
```

The example writes a synthetic log with unique header and payload IDs using 250 framed events per chunk. It times fresh database initialization, five-record preview, streaming import with automatic detection and IOC extraction, 30 first-page queries of 100 summaries and an exact count, then cancellation of a duplicate import after at least 250 processed rows. Import polling is every 100 ms and cancellation polling every 5 ms. The initial file generation is outside the import timer. A PowerShell parent sampled the process peak working set and accumulated CPU every 100 ms across the entire run.

| Observation | 10,000 records |
| --- | ---: |
| EVTX file | 2,625,536 bytes |
| Database initialization | 546.31 ms |
| Preview | 0.94 ms |
| Import with local analysis | 82.05 s |
| Throughput | 121.88 events/s |
| Query median / p95 | 8.85 / 9.37 ms |
| Reimport cancellation | 61.34 ms |
| Reported SQLite storage | 31,420,416 bytes |
| Process peak working set observed | 24,047,616 bytes |
| Sampled process CPU / elapsed wall time | 56.73 / 84.14 s (about 3.75% of 18 logical processors) |

The rebuilt example produced the following additional single-run observations. Its executable SHA-256 was `1E480B6B86278C74DDBF28B56C2086771CADAD5B67BD18DB9A6C7C1756965CAB`. A separate check of the committed sampling script with that same executable at 10,000 records measured 20.02 s for import, 499.58 events/s, a 21,667,840-byte peak working set and 52.18 ms for cancellation.

| Observation | 10,000 records | 100,000 records | 1,000,000 records |
| --- | ---: | ---: | ---: |
| EVTX file | 2,625,536 bytes | 26,218,496 bytes | 262,148,096 bytes |
| Database initialization | 586.38 ms | 525.08 ms | 573.91 ms |
| Preview | 1.77 ms | 1.80 ms | 1.60 ms |
| Import with local analysis | 18.77 s | 232.85 s | 2,554.76 s |
| Throughput | 532.86 events/s | 429.45 events/s | 391.43 events/s |
| Query median / p95 | 8.84 / 10.25 ms | 17.64 / 21.17 ms | 113.78 / 128.43 ms |
| Reimport cancellation | 51.96 ms | 38.80 ms | 44.04 ms |
| Reported SQLite storage | 31,420,416 bytes | 298,561,536 bytes | 2,979,323,904 bytes |
| Process peak working set observed | 21,278,720 bytes | 22,683,648 bytes | 23,527,424 bytes |
| Sampled process CPU / elapsed wall time | 15.97 / 21.03 s | 185.23 / 237.14 s | 1,956.22 / 2,648.39 s |
| Approximate average CPU across 18 logical processors | 4.22% | 4.34% | 4.10% |

The working set is a sample for this distribution. It does not prove a bound for hostile or unusual BinXML. The analysis experiment below separates extraction from combined database and detection work. Full release desktop startup, cold-cache runs and hostile distributions still need controlled measurement. Query-plan inspection on a real isolated smoke database selected all three migration 006 covering indexes for event-to-IOC and per-user and per-source-IP time ranges.

## Separating extraction and detection costs

The optimized `benchmark` example has two extra modes. Without a mode it retains the original query benchmark. Run both on the same Windows environment described above.

```powershell
cargo build --release -p threattrace-core --example benchmark
foreach ($mode in @('ioc','rules','rules','ioc')) {
  .\target\release\examples\benchmark.exe 10000 $mode
}
```

Each invocation opens a fresh temporary database and inserts 10,000 deterministic synthetic events in 1,000-row groups. Messages include a documentation IP address and example.org. Every tenth message also has an inert rule test string. Each group times the standalone extractor and then the actual committed-ID analyzer separately. The analyzer re-extracts indicators, projects fields, checks local verdicts, writes observations and commits transactions. Only the rules mode evaluates detections and stores alerts. Generation, opening, insertion, changing rule enablement and the standalone extractor are excluded from the analyzer timer.

| Timed operation | Before statement reuse and counter batching | After |
| --- | ---: | ---: |
| Extract only, elapsed across 10,000 events, range of four runs | 40.61–44.29 ms | 37.61–43.13 ms |
| Analyzer with all rules disabled, two runs | 4.83 s, 5.45 s | 2.13 s, 2.78 s |
| Analyzer with 15 enabled rules, two runs | 9.21 s, 9.13 s | 3.82 s, 3.52 s |

All eight runs counted 21,000 extracted matches, 252 distinct indicators and 10,000 analyzed events. The rules runs each recorded 150,000 evaluations and 2,000 alerts. The disabled runs recorded zero evaluations and alerts. The code now reuses prepared statements for IOC updates, verdict queries and alert links, and updates metrics once per rule per five-event transaction. The same cancellation boundaries and transactional behavior apply. These observations include shared-machine contention from builds and the million-event import. The small sample does not establish a general speedup on other event distributions. The EVTX timings above predate these last changes.

## Desktop startup observation

A Windows debug smoke run took 2,570 ms from launching the executable with an isolated, empty data directory through WebView2 connection, shell availability, database health and the empty dashboard response. This includes local test automation and IPC overhead. It is a single debug observation. Release startup and warm-launch distributions remain unmeasured.

## Initial performance baseline

Measured on 2026-12-27 with Rust 1.100.1, optimized release profile, Intel Core Ultra 5 125H (14 cores, 18 logical processors), 33,832,394,752 bytes of physical memory, and Windows 11 Pro 64-bit, version 10.0.26300. This was a shared development desktop; background activity was not controlled.

Reproduce from the repository root:

```powershell
. .\scripts\Import-BuildEnvironment.ps1
cargo run --release -p threattrace-core --example benchmark -- 100000
```

The benchmark creates an isolated temporary SQLite database and 100,000 deterministic, clearly labeled synthetic events, using 1,000-record prepared transaction batches. The dataset has ten sources, 100 hosts, 50 users, 20% high and 80% informational severity, short messages, and one-second timestamp intervals. Queries return 100 summaries plus an exact matching count, open a new connection each time, and run with three warmups followed by thirty timed samples against a hot filesystem cache. P95 is the nearest-rank sample percentile. There is no concurrent import into the measured database.

| Measurement | P50 | P95 |
| --- | --- | --- |
| Simple event page and count | 17.40 ms | 21.28 ms |
| Indexed severity and source filter | 94.36 ms | 106.68 ms |
| FTS Boolean search and host filter | 98.54 ms | 202.64 ms |

Database reopen took 4.89 ms; generating, hashing and inserting the dataset took 70.83 seconds. Database storage was 69,099,520 bytes. Dataset construction timing includes generation and hashing and is not a streaming-parser throughput measurement.

These are observed results for the described dataset and run. They do not establish desktop startup, idle memory, UI latency, cold-cache performance, parser throughput, complex worst-case queries, concurrent workloads or cross-platform targets. Broader distributions, repeated isolated runs and percentile confidence estimates remain Phase 5 work. The raw result is retained in [benchmark-windows.json](benchmark-windows.json).
