# Import performance and storage audit

## Scope and reproduction

Measured locally on Windows 11 Pro 10.0.26300, Intel Core Ultra 5 125H, 18 logical processors, 33,832,394,752 bytes of RAM, Rust 1.100.1 MSVC. The comparison starts at `11efe868fb46634c1b8e9474636dfe3cab428b4e` and ends at this working tree. All tests use fresh temporary databases and synthetic binary logs generated locally from `test-data/sample-events.evtx`. No machine identifier, event text, SQL parameter, filename or input path is recorded in stage metrics. The desktop uses the normal build without timers.

Use the same toolchain, lockfile for each revision and release profile. Build the baseline in a separate checkout of `11efe86` and keep its trusted executable outside the Cargo output directory. Run this in the new checkout. Use a local path for the first executable.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
cargo build --locked --release -p threattrace-core --example evtx_benchmark
.\scripts\Measure-Evtx.ps1 -Count 100000
.\scripts\Compare-Evtx.ps1 -Before $beforeExe -After .\target\release\examples\evtx_benchmark.exe -Count 10000 -Pairs 5
# Use the following variant separately for attribution.
cargo build --locked --release -p threattrace-core --example evtx_benchmark --features import-profile
.\scripts\Measure-Evtx.ps1 -Count 10000 -Distribution mixed -InspectStorage
.\scripts\Measure-Evtx.ps1 -Count 10000 -Distribution distinct -InspectStorage
```

The scripts alternate the first build within each pair. Executable hashes are checked for stability. The paired inspection mode requires two instrumented binaries supporting the same generator and compares the ordered logical digests. The unmodified baseline supports only the original mixed workload. The ordinary benchmark checks the terminal status, imported total, 30 first-page totals, then cancels a separate duplicate import after at least 250 processed records. The import clock includes mandatory local detection and IOC extraction. Input generation, database creation, preview, Explorer queries, storage inspection and cancellation are outside it. Completion polling intervals are 100 ms and 5 ms for import and cancellation respectively. CPU and memory cover the full child process, sampled approximately every 100 ms, with a 5-second series. Peak private bytes are a sampled maximum. Working set uses the OS peak counter. Other builds, Sandbox sessions, SQLite tests and large benchmarks shared the machine. Ratios are observations under variable load.

## Where time went

Before changing the pipeline, the instrumented 10,000-event mixed run spent 16.15 of 18.81 s in the producer handoff. The writer spent 7.48 s storing events and 11.22 s on analysis. Analysis alone committed 2,000 times and spent 7.31 s in commit. Decoding and rendering together consumed under 1% of elapsed time. Additional parser workers would feed a queue that was already full and increase concurrent parser memory.

The following paired release run used 10,000 records with a distinct `.test` domain in each short message. The baseline received only the clocks, generator and inspection harness before optimization. The import took 17,654.91 ms before and 8,619.47 ms after, or 566.41 and 1,160.16 events/s. Stage timers measure elapsed time including waits. They overlap between workers and nest inside parent scopes. Do not add the percentages. Aggregate calls and nanoseconds are reset after preview. The string-copy timer covers the previous raw clone only. Other allocations are included in the stage using them. No global allocator tracing was used.

| Stage | Before ms | Wall share | After ms | Wall share |
| --- | ---: | ---: | ---: | ---: |
| SourceRead | 2.27 | 0.01% | 2.48 | 0.03% |
| SourceHash | 1.96 | 0.01% | 1.99 | 0.02% |
| ChunkSetup | 0.25 | 0.00% | 0.29 | 0.00% |
| Decode | 16.91 | 0.10% | 19.11 | 0.22% |
| Render | 28.67 | 0.16% | 34.40 | 0.40% |
| XmlFields | 403.32 | 2.28% | 623.70 | 7.24% |
| FieldsSize | 20.28 | 0.11% | 40.26 | 0.47% |
| Normalize | 71.82 | 0.41% | 80.07 | 0.93% |
| Timestamp | 3.52 | 0.02% | 10.82 | 0.13% |
| RawStringCopy | 4.43 | 0.03% | removed | — |
| Fingerprint | 25.63 | 0.15% | 23.92 | 0.28% |
| ProducerSend | 15337.25 | 86.87% | 6893.36 | 79.97% |
| WriterReceive | 0.54 | 0.00% | 16.68 | 0.19% |
| StoreBatch | 7435.77 | 42.12% | 5929.44 | 68.79% |
| DuplicateCheck | 186.76 | 1.06% | 115.52 | 1.34% |
| FieldsEncode | 82.36 | 0.47% | 81.03 | 0.94% |
| InsertWithIndexesAndFts | 4843.76 | 27.44% | 4293.67 | 49.81% |
| BinaryProvenance | 246.96 | 1.40% | 257.71 | 2.99% |
| StoreCommit | 740.51 | 4.19% | 1125.30 | 13.06% |
| AnalysisBatch | 10103.54 | 57.23% | 2432.40 | 28.22% |
| RuleLoad | 280.05 | 1.59% | 16.87 | 0.20% |
| AnalysisProject | 279.83 | 1.58% | 251.62 | 2.92% |
| ExtractIocs | 642.32 | 3.64% | 612.38 | 7.10% |
| PersistIocs | 1157.54 | 6.56% | 748.47 | 8.68% |
| Detect | 137.25 | 0.78% | 126.87 | 1.47% |
| PersistAlerts | 207.35 | 1.17% | 184.01 | 2.13% |
| RuleMetrics | 81.93 | 0.46% | 9.55 | 0.11% |
| AnalysisCommit | 6360.08 | 36.02% | 365.96 | 4.25% |
| ImportPoll | 2492.39 | 14.12% | 1088.96 | 12.63% |

This is a core benchmark. ImportPoll measures the history lookup made by the benchmark, including SQLite contention. The app polls through typed IPC and has no per-event IPC progress stream. See the [WebView2 runs](desktop-performance.md) for payloads and navigation. A separate temporary FTS5 replay over the same distinct workload took 168.72 ms before and 139.18 ms after. It omits the live trigger, transaction boundaries and other indexes, so it cannot isolate or be subtracted from production insert cost.

## Changes and remaining costs

- One import writer keeps a guarded connection and reuses statements across batches. Event storage still commits the event, FTS changes, original frame, occurrence, errors and job counters together. A failed analysis keeps committed event rows for reanalysis. WAL, synchronous NORMAL and foreign key enforcement are unchanged.
- A 250-row import batch now has four analysis commits, covering groups of at most 64 instead of five. Analysis reads one event projection at a time and avoids loading XML and frames. Explicit scans retain their initial rule snapshot. Imports refresh at each batch. Up to eight bounded regex programs are reused per snapshot. Up to 256 indicator IDs are reused within each writer transaction. Verdicts are read live. Observation uniqueness, alert versioning and evidence links are unchanged.
- The paired workload still evaluated 150,000 rule/event combinations, wrote 1,720 alerts with 3,440 links and made 160 analysis commits. Inserts including indexes and FTS now account for about half its wall time. Storage commit and XML extraction were slower in this individual pair. The writer remains the first place to investigate. Changing durability, dropping forensic payloads and parallelizing SQLite writers were excluded.
- The query plan uses the fingerprint covering index, integer primary-key seek for cursor pages, the source index for the representative severity/source filter, the event-to-IOC covering index and the FTS5 virtual table. Both exact total plans describe an index scan. Bytecode for the old tautology contains Rewind, AggStep and Next. Omitting that predicate enables Count. Filtered queries retain their predicates. The page cursor never narrows the total.
- Successful normalization moves the owned raw string. The EVTX XML decoder skips the second raw capture, while original text XML retains consumed bytes. The analysis-text check precedes every append. The 1 MiB rendered acceptance cap, 1 MiB encoded EVTX fields, 4 MiB batch payload budget, two queued batches and two import slots remain in place. These are payload limits. Heap overhead, parser arenas and SQLite page caches are additional.

## Storage and equivalence

In the mixed 10,000-record run, the source occupied 2,625,536 bytes. EVTX shares names and templates across records. The database stores searchable typed fields alongside a complete XML rendering, JSON, exact binary frame, source locations, local analysis and indexes. The uncompressed XML, fields and frames measured 9,234,934, 7,413,948 and 1,342,720 bytes. These logical payloads are already included in the page totals.

| SQLite dbstat group | Before bytes | After bytes |
| --- | ---: | ---: |
| Events table | 20,529,152 | 20,529,152 |
| Secondary event indexes | 3,719,168 | 3,166,208 |
| FTS5 tables | 720,896 | 720,896 |
| Frames and occurrence provenance with indexes | 2,777,088 | 2,777,088 |
| Alerts and links with indexes | 647,168 | 647,168 |
| Indicators, observations, sources and indexes | 917,504 | 917,504 |
| Audit rows and indexes | 270,336 | 270,336 |
| Other pages including ATT&CK | 1,892,352 | 1,892,352 |
| Total | 31,473,664 | 30,920,704 |

The event indexes removed by migration 009 were exact copies of the existing user/time and source-IP/time indexes. Fresh databases saved 552,960 bytes at this size. An upgraded file can retain free pages for reuse. No automatic VACUUM is performed. The post-run WAL snapshot was zero bytes. The separate temporary FTS probe occupied 708,608 bytes of SQLite pages. Neither describes peak transient disk usage.

The isolated DEFLATE level 1 experiment compared two temporary tables with matching non-XML values and row ordering. It compressed each XML value individually and verified exact decompression bounded by its known original length. The logical XML size fell to 5,344,254 bytes, yet **both tables occupied 20,529,152 bytes**. Two rows still fit per typical 4 KiB page. Keep plain TEXT and the existing backup contract. The benchmark uses the already locked `miniz_oxide` 0.8.9 as a dev dependency only.

The mixed and distinct comparisons preserved the ordered SHA-256 values below. The digest covers completed source hashes, original frames, offsets, fingerprints, rendered XML, normalized content, event timestamps, versioned alert evidence, indicator values, observations and alert links. Random job IDs, ingestion time and wall-clock audit timestamps are excluded. The equivalence test separately checks alert creation time falls within the analysis interval.

| Distribution | Indicators | Observations | Before and after digest |
| --- | ---: | ---: | --- |
| Mixed | 2 | 20,000 | `bfa5126e0619b934aaf1630d7d012c56a272055c2ae90d7b15c8fc6234e5e530` |
| Distinct | 8,282 | 28,280 | `304323ec879f987bfbd6940ffe8b7d6a7011c539bf30bf034ee188ff42388dc0` |

## Residual parser limits

The pinned evtx 0.18.0 renderer in `binxml/compiled.rs` budgets 262,144 charged nodes and 16 MiB of output per record, and four times the output per chunk. Checks occur during construction and rendering and again when rendering finishes. These budgets do not guarantee an allocation ceiling. The application checks the 1 MiB limit **after** the upstream renderer returns. It iterates physical 64 KiB chunks sequentially, keeps record recovery disabled and checks cancellation around upstream calls. A running renderer call cannot be preempted. The XML layer limits depth to 32, elements to 2,048, attributes to 64 per element and distinct fields to 256. Tests cover repeated substitutions, oversize rejection and a valid expanded record larger than 700 KB. A sampled working set on ordinary logs cannot establish a hostile-input bound.
