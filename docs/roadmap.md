# Development milestones

The [current handoff](DEVELOPMENT_STATUS.md) tracks the tested scope and the next implementation task. Features are complete only with backend implementation, frontend integration, persistence, validation, tests and documented limitations.

| Phase | Scope | Delivery state |
| --- | --- | --- |
| 0 | Tauri 2, strict React/TypeScript, modular Rust core, SQLite migrations, contracts and application shell | Initial implementation; see verification |
| 1 | Dashboard, streaming imports, normalization, Event Explorer, safe search, history, progress, cancellation, CSV export | Initial implementation; see verification |
| 2 | Versioned detection rules, default rule fixtures, alerts, IOC validation/extraction/storage | Automatic import analysis, versioned rule editing, alert review and scoped reanalysis integrated. Local indicator review, observations, watchlists and JSON interchange integrated. |
| 3 | Cases, correlation hypotheses, timelines, evidence SHA-256 verification and custody, audit history | Scoped correlation runs and paginated event timelines integrated. Case editing, linked items, notes, timeline and activity integrated. Native evidence selection, managed copies, verification, custody and controlled exports integrated. |
| 4 | Local ATT&CK data, optional intelligence adapters, reporting, investigation graph | Local ATT&CK matrix and historical coverage integrated. Local file feeds, report previews and controlled exports integrated. Remote adapters remain disabled in the desktop build. |
| 5 | Reproducible performance benchmarks, security review, backup/restore, packaging and cross-platform release validation | Database backup and restore integrated. Direct-insert benchmark is historical. Release EVTX samples cover 10,000, 100,000 and 1,000,000 records, with separate analysis measurements. Windows x64 NSIS and MSI generation passed. Standard-user qualification, upgrade, signing and cross-platform validation remain open. See the [release checklist](release-checklist.md). |

The desktop supports JSON, JSONL, CSV, TSV, Syslog, UTF-8 Event XML, binary Windows EVTX and text. Vendor-specific adapters are future work. Search supports typed fields, unknown JSON fields and Boolean expressions. Arbitrary JSON-field queries, event tags and broader sort options remain open. Source lists and timelines are unbounded in red-team mode.

**Red-team build.** Security barriers were deliberately removed and a Red Team page adds raw SQL, filesystem, shell and HTTP commands. Export/CSV formula protection, HTML escaping, query allowlists, rule/IOC validation, maintenance checks, CSP restrictions and capability scoping are relaxed. See [architecture](architecture.md#security).

P12–P17 cover measured ingestion, transaction grouping, schema 9, storage experiments and resource controls. P18 uses isolated WebView2 profiling. P19–P20 exercise interruption and recovery on temporary workspaces. P21 remains partially qualified. P22 runs ordinary checks in CI and keeps [large performance runs](performance.md) separate. The desktop build requires no external API or credential.

P23 adds a verified full workspace snapshot beside database-only backup. P24 isolates writer and FTS5 costs and tests bounded multi-row EVTX insertion. P25 adds parser budgets and repeated desktop workload measurements. P26 requires interactive standard-user Windows testing including genuine upgrade and native DPI. P27 adds reproducibility checks and isolated observer tests to Windows and Linux CI. See [development status](DEVELOPMENT_STATUS.md) for current results.
