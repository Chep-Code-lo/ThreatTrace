# ThreatTrace development status

Updated 2026-12-28 on Windows. This is the current handoff. [Initial MVP verification](verification.md) and [prior notes](current-work.md) describe earlier builds. Git has an unborn `master` branch with no commits. The existing project files were untracked at recovery, so there is no reliable commit diff.

## Recovery and architecture

The interrupted tree had four React routes, 13 registered application commands, four migrations and substantial portable Rust modules beyond the original MVP. Both `cargo check --workspace` and `cargo test --workspace` stopped at a missing `BackgroundJob.result_truncated` initializer. A database test still expected schema 1. The original frontend built, passed ESLint and passed 11 tests. There were no actionable TODO or FIXME markers in the source. The unfinished work was in the code and handoff notes.

- The Cargo workspace contains the Tauri 2 desktop host in `src-tauri` and the portable `threattrace-core` crate. The host owns native dialogs, file grants, logging, application state, a four-worker blocking pool and the command allowlist. The main window has no shell, general filesystem or remote API permission.
- React 19, strict TypeScript, React Router, Tailwind, TanStack Query/Table/Virtual and Zustand render Dashboard, Event Explorer, Import History and Settings. All data flows through `src/services/ipc.ts`. Browser-only mode explains that the desktop runtime is required.
- Bundled SQLite runs in WAL mode with foreign keys, FTS5 triggers and indexed typed columns. Schema 1 covers events and imports, 2 rules/alerts/IOCs/jobs, 3 investigations/evidence and 4 ATT&CK/feeds. No new schema version in this session. Migrations and interrupted-job recovery share one transaction. Startup then seeds built-in rules and local ATT&CK data.
- The Tokio import service admits two concurrent files. Each parser sends bounded batches through a two-slot channel to a blocking writer. Only committed, newly inserted IDs go to deterministic offline detection and IOC extraction. AI is disabled by default. The desktop does not enable the core's optional `remote` feature.

## Verified desktop workflows

| Area | Working scope | Limits and remaining work |
| --- | --- | --- |
| Core and database | Schema upgrade, startup recovery, health and storage status, dashboard aggregates, FTS5, audited backup and confirmed restore through Settings | Single-process maintenance lock. A backup contains unencrypted SQLite records, including raw event data. Original source files and managed evidence bytes are separate. |
| Ingestion | Selection and drop grants, preview, field mapping, streaming JSON/JSONL/CSV/TSV/Syslog/text/XML, deduplication, history, errors, cancellation and partial commits | XML supports UTF-8 Event documents. Binary EVTX and dedicated vendor adapters remain absent. History shows the last 100 jobs and up to 100 errors per job. |
| Explorer and dashboard | Real aggregates, filtered searches, ingestion-ID cursors, virtualized summaries, raw detail, provenance and cancellable formula-safe CSV export | Pages contain at most 100 records. Flexible fields are detail-only. Tags and additional sort keys remain absent. |

## Partial and missing modules

A portable implementation or unit test alone does not establish a finished desktop feature. The following modules have no integrated desktop workflow. See `src-tauri/src/lib.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/main.json` and `src/app/app.tsx` for the exposed surface.

| Priority | Existing core evidence | Open work and known issues |
| --- | --- | --- |
| 4. Detection | `security/{rules,engine,repository}.rs` contains versioned rules, automatic analysis, alert persistence and analysis jobs. Rule and idempotence tests pass. | Add host and UI for rules, alerts, review and reanalysis. The listing caps at 100 while saves can exceed that cap. Bound serialized definitions and make version updates explicit. Aggregation examines at most 1,001 candidates and can miss later matches. Scans repeat total counts. |
| 5. IOC intelligence | Normalization, extraction, verdicts, sources, observations, watchlists and bulk operations | Add command and page integration. Export serializes stored records while import expects input records. Add a round-trip test and fix the contract. |
| 6. Correlation | Bounded time windows, sequence matching and hypotheses in `cases/correlation.rs` | Add cancellable execution, timestamp overflow protection, PID-to-parent links, duplicate suppression and scoped UI. The current implementation can retain 2,000 full event details. |
| 7. Investigations | CRUD, notes, links, timeline and graph projections with repository tests | Add case forms, linking, graph/timeline views and integrated error handling. |
| 8. Evidence | Managed copy, hashing, verification, custody and manifest code. Tests include tampering and path rejection. | Add isolated native grants and desktop workflow. Clean up managed copies on transaction commit failure. Reverify after restore. |
| 9. MITRE ATT&CK | Local Enterprise v20.2 data with 15 tactics and 706 techniques, initialization and coverage calculation in `intelligence/attack.rs` | Apply severity filters, use the rule version that generated each alert and aggregate in SQL. The current calculation collects matching alerts into memory. |
| 10. Threat intelligence | Local feeds, provider configuration, optional HTTP/keyring code | Add import/sync UI and failure-state tests. Bind credentials to the configured endpoint origin before enabling remote operations. No live providers tested. |
| 11. Reporting | Six report kinds and five renderers, with escaping tests | Add scoped generation, native output selection, progress, explicit truncation notices and end-to-end validation. CSV event export already works separately. |
| 12. Optional AI | Disabled settings, preview, consent and single-use grants in `intelligence/ai.rs` | Keep disabled. Bind credentials to origin, test adapter failures and add reviewed consent UI before enabling the feature. |
| 13. Hardening | Local permissions, bounded work, audit records, input checks, tests and a historical benchmark | Profile current imports with detection, test large restores and storage failures, validate cross-platform packaging and signing. Prior MVP timings do not describe this build. |

## Changes in this continuation

- Fixed the partial job reader. History projects up to 100 jobs with 4,096-character result previews and explicit truncation, while internal detail reads retain the full result. Maintenance has a single worker, live progress and cancellation.
- Reused the existing migrations and connection guard. Settings now uses five narrowly scoped native commands for backup, selection, restore, job status and cancellation. Restore requires its own expiring, single-use grant and confirmation. Details are in [database maintenance](architecture.md#database-maintenance).
- Batched events, FTS changes, record failures and history counters now commit together. The regression test forces the history update to abort, reopens the database and checks the earlier batch. Detection runs after commit. If analysis is interrupted, events survive and a follow-up scan may still be needed.
- Added a bounded XML reader using the existing quick-xml dependency, a labeled fixture, frontend format selection, integration tests and an extended native smoke workflow. See [imports](imports.md).
- Automatic detection now reads aggregation candidates one row at a time and retains matching IDs. The report CSV renderer applies the same spreadsheet formula protection to all cells in data and limitation rows, including repeated title and analyst metadata.
- Corrected compiler and Clippy diagnostics in partially implemented portable modules. No new package or SQL migration was added. The existing rusqlite dependency gained progress hooks and SQLite resource limits.

## Verification

Windows, Rust 1.100.1, Node 24.13.0 and npm 11.6.2. The MSVC environment was initialized with `. .\scripts\Import-BuildEnvironment.ps1`. Native tests use temporary debug data with labeled fixtures. No user workspace was restored.

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo check --workspace` | Passed |
| `cargo check --locked -p threattrace-core --features remote --offline` | Passed after an initial offline check found uncached dependencies and `cargo check --locked -p threattrace-core --features remote` fetched them. The desktop build still leaves remote adapters disabled. |
| `cargo test --locked --offline -p threattrace-core --features remote --lib intelligence::remote::tests::redacts_credential_fields_and_blocks_unsafe_endpoints -- --exact` | One additional offline test passed without live credentials or service calls. |
| `cargo clippy --workspace --all-targets -- -D warnings` | Passed |
| `cargo test --workspace` | Passed all 50 tests, covering 46 core unit tests, 2 host tests and 2 integration workflows |
| `npm run format:check`, `npm run lint` | Both passed |
| `npm test` | Passed, 17 tests across 6 files |
| `npm run build` | Strict TypeScript and Vite production build passed |
| `npm run tauri build -- --debug --no-bundle` | Built `target/debug/threattrace.exe` |
| `npm run tauri build -- --no-bundle` | Built the final optimized `target/release/threattrace.exe` on Windows, 16,619,008 bytes |
| `node scripts/desktop-smoke.mjs` | Passed on Windows/WebView2. Saved an empty backup, imported four JSONL events, searched and exported one, inspected raw data, restored the empty workspace, then imported two XML events and checked their provenance. |

During one run the Windows dialog initialized its folder after the smoke helper entered the path. The helper now waits for initialization, rechecks process and control ownership, and the test checks the isolated backup destination. Three consecutive reruns passed. A separate comparison of the build manifest, Tauri registry, capability file, generated permissions and TypeScript IPC calls found the same 18 application commands in each.

Read-only SQLite checks of the final isolated smoke data confirmed zero events and no active jobs in the backup, both backup and restore audit entries in the restored workspace, one completed restore, two new XML events, 15 rules, 706 techniques and 15 tactics. SQLite integrity and foreign key checks passed.

The final release executable has SHA-256 `57BD19BA24C7FE877A264B6235969F6E6908EC1213413A6C79BFA6CB7E7F87F4`. The native workflow ran against the debug executable so it could use an isolated workspace. No installer, signing, Linux or macOS run, live-service check or new performance benchmark was performed.

## File inventory for this session

- Core under `src-tauri/crates/threattrace-core/` includes changes to `Cargo.toml`, `src/db.rs`, new `src/db/maintenance.rs`, `src/jobs.rs`, `src/models.rs`, `src/import/{mod,reader,normalize,tests}.rs`, new `src/import/xml.rs` and `tests/mvp_workflow.rs`.
- The aggregation and CSV fixes are in `security/engine.rs` and `intelligence/reports.rs`. Compiler, lint and formatting fixes under the same core source tree touched `cases/{correlation,evidence,repository,tests}.rs`, `intelligence/{ai,attack,feeds}.rs` and `security/{repository,rules}.rs`.
- Desktop host files are `src-tauri/src/{lib,commands,services}.rs`, new `src-tauri/src/maintenance.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/main.json` and generated permission TOMLs for `backup_database`, `select_database_backup`, `restore_database`, `get_database_job` and `cancel_database_job`.
- Frontend files under `src/` are `app/app.tsx`, `services/ipc.ts`, `services/ipc.test.ts`, `types/contracts.ts`, new `hooks/use-database-job.ts`, `features/dashboard/dashboard-page.tsx`, `features/imports/{imports-page,import-review,import-review.test}.tsx`, `features/settings/settings-page.tsx` and new `features/settings/database-backups.tsx` and `database-backups.test.tsx`.
- The fixture and verification scripts are `test-data/sample-events.xml`, `scripts/desktop-smoke.mjs` and `scripts/desktop-dialog.ps1`. The root `.gitignore` excludes local backups. Documentation changes are in `README.md`, `docs/DEVELOPMENT_STATUS.md`, `docs/current-work.md`, `docs/architecture.md`, `docs/imports.md`, `docs/roadmap.md` and `docs/verification.md`.

## Exact next task

Continue ingestion by adding a bounded, read-only EVTX reader behind `import/reader.rs`. Inspect available Rust EVTX parsers for memory limits and raw-record fidelity first. Connect detection, preview, explicit format choice and import history through the existing contracts. Test record IDs, timestamp and severity mapping, truncated chunks, cancellation, deduplication and retained provenance with labeled fixtures. Keep XML exports and binary EVTX distinct.
