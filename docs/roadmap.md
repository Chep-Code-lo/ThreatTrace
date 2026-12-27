# Development milestones

The [current handoff](DEVELOPMENT_STATUS.md) tracks the tested scope and the next implementation task. Features are complete only with backend implementation, frontend integration, persistence, validation, tests and documented limitations.

| Phase | Scope | Delivery state |
| --- | --- | --- |
| 0 | Tauri 2, strict React/TypeScript, modular Rust core, SQLite migrations, contracts and application shell | Initial implementation; see verification |
| 1 | Dashboard, streaming imports, normalization, Event Explorer, safe search, history, progress, cancellation, CSV export | Initial implementation; see verification |
| 2 | Versioned detection rules, default rule fixtures, alerts, IOC validation/extraction/storage | Partial Rust implementation with automatic import analysis. Desktop review is missing. |
| 3 | Cases, correlation hypotheses, timelines, evidence SHA-256 verification and custody, audit history | Partial portable services and tests. Desktop integration is missing. |
| 4 | Local ATT&CK data, optional intelligence adapters, reporting, investigation graph | Partial portable services and tests. Remote adapters remain disabled in the desktop build. |
| 5 | Reproducible performance benchmarks, security review, backup/restore, packaging and cross-platform release validation | Database backup and restore integrated. Original benchmark is historical. Packaging and cross-platform validation remain open. |

The desktop supports JSON, JSONL, CSV, TSV, Syslog, UTF-8 Event XML and text. EVTX and vendor-specific parsers are future extensions. Search supports typed fields and Boolean expressions. Arbitrary JSON-field queries, event tags and broader sort options remain open. Source lists and timelines are bounded.

Performance targets need new measurements against the current implementation. The desktop build requires no external API or credential.
