# Import performance and storage audit

## P24 · EVTX writer attribution

The starting revision for this investigation was `106871c`. The original mixed generator now lives in `examples/evtx_benchmark/fixture.rs` so the integration tests and the benchmark use the same binary records. The Windows release builds used the existing thin-LTO profile, Rust 1.100.1 MSVC and the same Core Ultra 5 125H machine as the earlier audit. The normal application has no stage timers or replay path.

### Separating SQLite work

Build a release example with the optional clocks for attribution. The third argument `writer` requests the storage digest and a bounded replay after the actual timed import. Run a plain release build separately for throughput.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
cargo build --locked --release -p threattrace-core --example evtx_benchmark --features import-profile
.\target\release\examples\evtx_benchmark.exe 10000 mixed writer
cargo test --locked -p threattrace-core --test evtx_writer
```

The probe reads the completed synthetic database through a read-only connection. Each replay writes at most 10,000 identical projections into a separate temporary SQLite database. It uses the trusted migration 001 table definitions, foreign keys, WAL, synchronous NORMAL, one parameterized INSERT per event and the default 250-event transaction size. The three schemas contain the base table, then the nine original secondary indexes, then the external-content FTS5 table and its triggers. Each pass uses fresh files. The second pass reverses the order. Row counts, foreign keys and external-content FTS consistency are checked. Only the scratch databases differ in schema. The timed application workload always runs the full schema, detection, evidence preservation and IOC extraction.

| Mixed 10k scratch replay | Forward ms | Reverse ms |
| --- | ---: | ---: |
| Base row insertion with constraints | 130.54 | 131.80 |
| With secondary indexes | 321.34 | 307.53 |
| With indexes and FTS triggers | 2,626.08 | 2,754.76 |
| Increment for indexes | 190.79 | 175.73 |
| Increment for FTS trigger maintenance | 2,304.74 | 2,447.23 |
| Base / indexed / full transaction commits | 276.90 / 603.99 / 679.24 | 314.34 / 603.11 / 783.26 |

The incremental estimates are differences between independent replays. They include SQLite statement and trigger overhead. Data projection, reading the source and replay commits are outside the INSERT timer. The estimates cannot be subtracted from a live import or treated as direct measurements of the tokenizer.

### Measured writer change

FTS trigger maintenance dominated the per-row replay. The import writer now binds ten eligible EVTX rows to one cached parameterized INSERT. All original triggers still fire once per row. The statement admits at most 128 KiB of combined rendered XML, message and encoded flexible fields. Typed fields have their own existing limits. This cap covers the grouped payload, excluding the original event objects, SQLite buffers, and the current field encoding used to determine eligibility. Larger records, incomplete groups, unordered record positions and groups containing duplicates when deduplication is enabled use the original single-row behavior. Text and XML files continue through that path.

The writer checks for duplicates inside each group and against the current transaction. It uses the returned reader record number to map each SQLite ID back to its frame and file offset, without an assumption about RETURNING order or consecutive IDs. Frames, occurrences, FTS, errors and counters still commit together. The cancellation token is checked before each group member and before the outer commit. Analysis runs only on newly committed IDs. No migrations, additional threads, cache-size changes or durability changes are required.

The following individual mixed 10k measurements used an instrumented release build before and after grouping. Both include 40 event commits, 160 analysis commits, 150,000 rule evaluations, 1,720 alerts and 20,000 IOC observations. The aggregate digest matched the mixed digest below. Timers may overlap. The grouped INSERT clock sums individual parameter binding and execution intervals, so its sample count is not a statement count.

| Live clock | Before ms | After ms | Before wall share | After wall share |
| --- | ---: | ---: | ---: | ---: |
| Full import | 5,744.94 | 4,162.04 | 100% | 100% |
| Producer send including backpressure | 4,662.13 | 3,118.92 | 81.15% | 74.94% |
| Writer receive | 0.70 | 1.44 | 0.01% | 0.03% |
| Event transaction acquisition | 1.84 | 1.70 | 0.03% | 0.04% |
| Duplicate lookup | 52.89 | 48.17 | 0.92% | 1.16% |
| Event insertion with indexes and FTS | 2,696.30 | 1,151.55 | 46.93% | 27.67% |
| Binary frame and provenance | 128.51 | 95.04 | 2.24% | 2.28% |
| Event commits | 842.99 | 829.47 | 14.67% | 19.93% |
| Analysis transaction acquisition | 4.51 | 4.43 | 0.08% | 0.11% |
| Rule matching | 106.31 | 121.53 | 1.85% | 2.92% |
| Alert persistence and links | 132.28 | 158.07 | 2.30% | 3.80% |
| Rule metric writes | 7.20 | 15.17 | 0.13% | 0.36% |
| IOC extraction | 473.78 | 528.63 | 8.25% | 12.70% |
| IOC persistence and verdict lookup | 254.56 | 290.54 | 4.43% | 6.98% |
| Analysis commits | 407.74 | 344.59 | 7.10% | 8.28% |

Analysis total increased from 1,699.25 to 1,799.65 ms in this pair. The experiment leaves that path unchanged apart from measuring transaction acquisition. SQLite commits, local analysis and the remaining index work warrant separate measurements before changing transaction boundaries. The integration suite compares ordered forensic and detection output with one-record imports, verifies every original frame against the binary file, exercises repeated frames with both deduplication settings, and injects a provenance failure after the first committed group. It checks that retry fills the gap and that FTS, foreign keys and SQLite integrity remain valid.

Two alternating instrumented 10k pairs with distinct domains recorded 1,439.64 events/s before grouping (range 1,414.11–1,465.17) and 2,275.46 after (2,073.25–2,477.66). All four ordered logical digests matched `304323ec879f987bfbd6940ffe8b7d6a7011c539bf30bf034ee188ff42388dc0`. These runs isolated the writer change before the subsequent parser hardening.

### P24 release comparison

Save each uninstrumented release example outside the Cargo output directory. The local comparison used the following SHA-256 values.

| Executable | SHA-256 |
| --- | --- |
| Starting release, `106871c` | `5B61E54FDBBDFFB98792840130095D4ABDD5CC987719F027612ED72FD45767F1` |
| Grouped writer and P25 parser limits | `7B40E41F73A931300CF769D3D19792634C71098ECC5C8004A385A695DD55B00F` |

```powershell
# Build each revision with this command and preserve its executable separately.
cargo build --locked --release -p threattrace-core --example evtx_benchmark
.\scripts\Compare-Evtx.ps1 -Before .\target\p24-before.exe -After .\target\p24-after.exe -Count 10000 -Pairs 3 -InspectStorage
foreach ($variant in 'before','after') {
  foreach ($count in 100000,1000000) {
    .\scripts\Measure-Evtx.ps1 -Count $count -Distribution mixed -InspectStorage -ExecutablePath ".\target\p24-$variant.exe"
  }
}
```

All sizes use the mixed distribution, 250 records per chunk, the default import options and separate disposable databases. Import elapsed time starts immediately before `ImportService::start` and ends when a poll observes the persisted terminal state, at 100 ms intervals. It excludes generation, startup, preview, 30 first-page queries, storage inspection, hashing the ordered results and the later cancellation trial. P50 and P95 use sorted positions 15 and 29 of those 30 requests, each requesting 100 summaries and the exact total. Duplicate import cancellation begins after observing at least 250 processed records and measures from the cancellation request to an observed persisted cancelled state, including polling at 5 ms intervals.

The Windows wrapper samples the entire child process approximately every 100 ms, including post-import storage inspection. CPU is the latest sampled process CPU time divided by elapsed process wall time and 18 logical processors. Peak working set uses the Windows peak counter. Private bytes use the maximum observed sample and can miss short peaks. The JSON includes a working-set and private-byte time series at approximately five-second intervals. These measurements describe this synthetic workload. They do not prove a universal allocation bound. Cargo builds, test runs, package creation and other benchmark processes shared this host, with different load in each run.

| Mixed records | Import s | Events/s | Page P50 / P95 ms | Cancel ms | Peak WS / private MiB | CPU | SQLite bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10k before | 7.93 | 1,260.74 | 8.70 / 12.19 | 33.63 | 21.47 / 13.89 | 4.05% | 30,920,704 |
| 10k after | 4.70 | 2,129.45 | 11.16 / 16.18 | 31.74 | 21.65 / 14.14 | 3.49% | 30,924,800 |
| 100k before | 76.21 | 1,312.24 | 17.59 / 22.72 | 48.59 | 21.80 / 14.65 | 4.93% | 293,314,560 |
| 100k after | 67.46 | 1,482.27 | 17.68 / 19.25 | 35.56 | 23.16 / 15.90 | 4.36% | 293,302,272 |
| 1M before | 861.93 | 1,160.19 | 89.15 / 205.17 | 28.48 | 23.84 / 16.78 | 4.26% | 2,926,723,072 |
| 1M after | 648.63 | 1,541.70 | 82.13 / 93.24 | 46.59 | 24.08 / 17.10 | 4.57% | 2,926,706,688 |

The 10k rows use per-column medians from three alternating pairs. Before ranged from 1,204.90 to 1,415.94 events/s and after from 1,879.28 to 2,636.46. The median ratio was 1.69×. Earlier separate single runs varied from 679.12 before to 2,362.67 after. They are excluded from the alternating series. The 100k single pair recorded a ratio of 1.13×. The 10k first-page median and P95 rose. The 100k P95 and both cancellation observations fell. Both sizes had higher observed peak working set and private bytes. Database size changed by only a few pages.

The 10k ordered digest matched `bfa5126e0619b934aaf1630d7d012c56a272055c2ae90d7b15c8fc6234e5e530` throughout. Both 100k results matched `c28a415fac2bcc47a70935067edaf39b62989bf3cb913fc3e0040e7334d1e8de`, with 100,000 original occurrences, 17,200 alerts, 34,400 alert links and 200,000 IOC observations. The five writer integration tests also verify correct frame mapping across nonconsecutive SQLite event IDs and retention of complete committed groups after cancellation.

At one million events the fresh starting binary already exceeded 1,000 events/s. The final import reached 1,541.70 events/s, a 32.88% throughput increase in this single pair. It finished 213.29 seconds earlier. The time to observe cancellation increased by 18.11 ms. Peak working set rose by 0.24 MiB and sampled peak private bytes by 0.32 MiB. CPU rose by 0.31 percentage points across the whole process. Both runs used 262,148,096-byte inputs, retained 134,272,000 original frame bytes and produced 1,000,000 occurrences, 172,000 alerts, 344,000 alert links and 2,000,000 IOC observations. The ordered logical SHA-256 was identical at `7a549b4bd296df6414dbb5ff8ceaff21488cbb1ff2f4faba7287e9109a83b795`.

The million-row processes ran for 1,149.06 and 796.16 seconds including setup, queries, result verification and cancellation. The first process was inspecting its completed database during part of the second import. Other development jobs overlapped both. Repeat the pair on an idle machine to estimate variability, especially for query and cancellation tails. The earlier 876.26 events/s observation came from a different build and host load and is excluded from this comparison.

## Historical P12–P22 audit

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

## P25 parser allocation controls and remaining limits

The reader processes one physical 64 KiB chunk at a time with record recovery disabled. After upstream chunk setup and before calling `iter()`, it sets a 32 MiB allocation limit on the chunk's BinXML bump arena. The limit governs arena growth. Initial setup allocations, separate renderer buffers, the XML field map, SQLite and queued batches are outside that limit. Iterator setup, record decoding and rendering catch parser unwinds. Cancellation is checked around upstream calls. A running renderer call cannot be preempted.

The pinned evtx 0.18.0 renderer in `binxml/compiled.rs` budgets 262,144 charged nodes and 16 MiB of output per record, and four times the output per chunk. It checks work during construction, rendering and completion. The application's stricter 1 MiB rendered-XML acceptance check runs **after** the upstream renderer returns. It cannot cap memory already allocated by that renderer.

The XML layer limits depth to 32, elements to 2,048, attributes to 64 per element and distinct field names to 256. EVTX extraction additionally checks for 16,384 decoded XML field values before extending any repeated-value array. Two binary-header metadata fields are added separately. After extracting and measuring the JSON fields against the 1 MiB encoded-field limit, the reader copies the original binary frame from the validated chunk slice. Rejected records avoid that extra frame copy. The measured process peaks apply to these synthetic runs. Complex or malformed input can use more memory.
