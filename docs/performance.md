# Release measurements

## P24 release comparison · 2026-12-28

These measurements use Windows 11 Pro 10.0.26300 x64, a Core Ultra 5 125H with 18 logical processors, 33,832,394,752 bytes of RAM and Rust 1.100.1 MSVC in release mode. The starting executable was built from `106871c`. The final example includes the grouped writer and the P25 parser limits. Both executables imported the same synthetic mixed EVTX distribution with source hashing, raw frame retention, deduplication, FTS5, detection and IOC processing enabled. See the [individual samples and executable hashes](benchmark-p24-windows.json) and [commands, stage attribution and replay experiments](performance-audit.md).

| Mixed events | Import seconds before → after | Events/s before → after | Relative throughput | Page P95 ms before → after | Cancel ms before → after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 7.93 → 4.70 | 1,260.74 → 2,129.45 | 1.69× | 12.19 → 16.18 | 33.63 → 31.74 |
| 100,000 | 76.21 → 67.46 | 1,312.24 → 1,482.27 | 1.13× | 22.72 → 19.25 | 48.59 → 35.56 |
| 1,000,000 | 861.93 → 648.63 | 1,160.19 → 1,541.70 | 1.33× | 205.17 → 93.24 | 28.48 → 46.59 |

Three alternating pairs at 10k had throughput ranges of 1,204.90–1,415.94 and 1,879.28–2,636.46 events/s. The table gives the median of each metric there and a single pair at each larger size. Builds, tests and parts of the other benchmark ran concurrently. Both the higher page P95 at 10k and the extra 18.11 ms of cancellation latency at one million merit repeated measurements on a quiet machine. The 876.26 events/s historical measurement below predates these runs. Both current million-event runs cleared 1,000 events/s. The change between these two current runs is the relevant comparison.

All matching workloads produced the same ordered logical SHA-256 across versions, including the exact EVTX frames, rendered data, source hashes, detection evidence and IOC relationships. One million events yielded 172,000 alerts, 344,000 alert-to-indicator links and two million observations. The database size changed from 2,926,723,072 to 2,926,706,688 bytes. Peak working set of the benchmark process changed from 23.84 to 24.08 MiB and sampled private bytes from 16.78 to 17.10 MiB. These counters include the post-import storage inspection. [Separate desktop measurements](desktop-performance.md) include WebView2.

The writer experiment measured per-row FTS5 trigger maintenance as the largest incremental INSERT cost. Ten eligible EVTX records can now share a statement within the existing transaction. Small or incomplete batches, large payloads and groups with duplicates during deduplication retain the per-record path. No durability, index, analysis or foreground scheduling policy changed.

## Historical P12–P22 release comparison · 2026-12-28

See the [stage-by-stage timing, query plans, storage breakdown, bounds and reproduction instructions](performance-audit.md), [desktop measurements](desktop-performance.md) and [database recovery tests](recovery-testing.md). The historical P10 run below is separate.

### Final source verification

After compilation ended, the exact final core was rebuilt and timed against the same clean baseline. Three 10k pairs alternated the first executable. The 100k pair ran the final executable first and the baseline immediately afterwards. Windows Sandbox qualification overlapped. The full million-event run used the earlier optimized executable described below. The final 10k and 100k results should not be extrapolated to one million.

| Mixed distribution | Import s | Events/s | Page P50 / P95 ms | Cancel ms | Peak WS / private MiB | CPU | SQLite bytes | DB open / preview ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k baseline, 3 runs | 15.51 | 644.69 | 8.37 / 9.78 | 48.05 | 20.27 / 12.93 | 4.42% | 31473664 | 581.54 / 1.09 |
| 10k final, 3 runs | 5.96 | 1678.72 | 7.64 / 10.31 | 44.35 | 21.63 / 14.22 | 5.01% | 30920704 | 579.66 / 1.68 |
| 100k baseline | 187.23 | 534.10 | 18.73 / 20.32 | 44.02 | 21.23 / 14.12 | 4.25% | 298975232 | 552.37 / 1.67 |
| 100k final | 80.32 | 1245.07 | 17.58 / 19.15 | 40.82 | 23.02 / 15.93 | 4.92% | 293314560 | 485.11 / 1.74 |

Median 10k throughput rose **2.60×**. The baseline range was 641.45–657.37 events/s and the final range was 1,672.97–1,758.07. The final 100k observation was **2.33×** baseline. Both crossed 1,000 events/s. The 10k page P95 increased by 0.53 ms. Memory peaks were higher on both sizes. The difference from the busier measurements below is why scheduling and repeat runs matter. See [individual measurements and executable digests](benchmark-evtx-windows.json).

### Initial series under concurrent development load

These release examples use the original mixed synthetic EVTX distribution and full automatic detection, IOC processing and persistence. The baseline was built from clean `11efe86`. The comparison build includes the new import writer, grouped analysis, schema 9 and resource controls. It predates a subsequent validation fix for duplicate and unsorted public ID lists and a compatibility correction for user-defined regex limits. The benchmark supplies increasing distinct IDs and the built-in rule set. The default production profile uses thin LTO and one code generation unit. Stage clocks were off. Timing includes 100 ms completion polling. The three-run and alternating sets show medians of each metric. Other rows are individual runs. Working set and private memory refer to the benchmark process. CPU is averaged over 18 logical processors for the entire process, including startup, queries and cancellation.

| Mixed distribution | Import s | Events/s | Page P50 / P95 ms | Cancel ms | Peak WS / private MiB | CPU | SQLite bytes | DB open / preview ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k before, 3 runs | 15.31 | 653.25 | 7.99 / 9.36 | 48.99 | 20.36 / 12.87 | 4.33% | 31473664 | 492.05 / 1.19 |
| 10k after, 3 runs | 8.06 | 1239.93 | 10.25 / 14.05 | 28.55 | 21.35 / 14.26 | 4.05% | 30920704 | 596.40 / 1.39 |
| 10k alternating before, 5 runs | 19.91 | 502.21 | 14.93 / 27.26 | 50.05 | 20.13 / 12.64 | 3.14% | 31473664 | 640.00 / 1.26 |
| 10k alternating after, 5 runs | 10.99 | 910.17 | 12.19 / 18.77 | 48.96 | 21.32 / 14.08 | 3.12% | 30920704 | 586.57 / 0.95 |
| 100k before | 192.05 | 520.70 | 50.65 / 75.68 | 53.93 | 21.11 / 13.93 | 4.20% | 298975232 | 511.61 / 1.70 |
| 100k after | 116.92 | 855.28 | 19.64 / 24.26 | 41.80 | 22.23 / 14.92 | 3.35% | 293314560 | 457.84 / 1.15 |
| 1M before | 2234.20 | 447.59 | 113.56 / 142.11 | 32.90 | 22.52 / 15.84 | 3.90% | 2983895040 | 790.44 / 1.16 |
| 1M after | 1141.22 | 876.26 | 89.21 / 98.16 | 52.47 | 24.23 / 17.08 | 3.94% | 2926723072 | 262.05 / 0.58 |

The initial 10k series ranged from 651.64 to 697.63 events/s before and 1,175.28 to 1,356.01 after. Alternating five pairs on a busy machine produced wider ranges of 302.40–624.39 and 709.66–1,117.79 events/s. The corresponding median ratios were 1.90× and 1.81×. The 100k observation was 1.64×. The twofold goal and 1,000 events/s were not sustained across these runs. The first 10k series had slower page reads after the change. The alternating series and 100k run had lower P95. The writer retained roughly 1 MiB more working set at 100k. Neither the timings nor memory samples are a throughput guarantee.

On one million events, throughput increased **1.96×** and elapsed time fell **48.9%**. Both runs used the same 262,148,096-byte synthetic distribution. The timers overlapped for part of the experiment, so neither run was on an idle machine. First-page P95 fell 30.9%, the fresh database used 57,171,968 fewer bytes and cancellation latency increased from 32.90 to 52.47 ms. CPU time across the whole child process fell from 1,655.67 to 898.83 seconds. Five-second samples between 60 seconds and one minute short of the measured import duration showed working sets of 19.08–22.33 MiB before (423 samples) and 20.68–23.82 MiB after (205 samples). Private bytes rose from 11.35–15.52 MiB to 12.93–16.97 MiB in those windows. These samples describe the process on one distribution. They do not establish an allocation ceiling.

| Executable | SHA-256 |
| --- | --- |
| Baseline release example | `63FE2C5866079013668E454A17CA586E9C83BEAD28EB079E5D2F948D1C062003` |
| Final verification example | `5B61E54FDBBDFFB98792840130095D4ABDD5CC987719F027612ED72FD45767F1` |
| Optimized release example | `3894B79DA8070B94375D7355987B4271B159B81024D4BF8337CE853F3E602F53` |
| Baseline with opt-in stage clocks | `A7DA14E36EEF73287AA47C9C2533703EBF9BF89C979F3CB6C6C43B05D634A568` |
| Optimized with opt-in stage clocks | `93561517B1FAA5901988EC2E8094F9281552FF6F5819F3FAA7CA7D4249EC58E2` |

## Historical P10 binary EVTX ingestion · 2026-12-28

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
