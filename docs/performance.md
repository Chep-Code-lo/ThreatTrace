# Initial performance baseline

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
