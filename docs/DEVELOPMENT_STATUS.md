# ThreatTrace development status

Updated 2026-12-28 on Windows. This is the current handoff. [Initial MVP verification](verification.md) and [prior notes](current-work.md) describe earlier builds. The current session began with a clean `master` at `e375a08`, tracking `origin/master`. The earlier recovery below predates that commit.

## Current handoff

The initial repository passed the P0 baseline. P1 through P9 have integrated Windows desktop workflows with the limits below. P10 covers measured performance and targeted hardening. P11 produced local unsigned Windows x64 packages. Release qualification is partial. The latest Windows verification passed 80 Rust tests, 33 frontend tests and native smoke. The main window exposes 66 application commands and only listen/unlisten from the event API. The database is at schema 8. No external provider or AI capability is enabled.

The earlier MVP inventory and verification sections are historical. Current results are in [verification](verification.md), [release measurements](performance.md) and the phase notes below.

## Current continuation · native Windows Event Log

- **P0 passed.** The checked-out code had 18 app commands, four routes, migrations 1–4, integrated UTF-8 XML and no binary EVTX. The MSVC workspace passed format, check, strict Clippy and all 50 tests. Frontend format, lint, all 17 tests and the production build passed. No AGENTS.md was present.
- **P1 integrated on Windows.** Native selection and drop grants, automatic signature detection, explicit EVTX choice, bounded preview, field mapping, history, cancellation, offline analysis, deduplication, Explorer inspection and backup/restore use the existing import and command paths. [Reader behavior and parser tradeoffs](imports.md#binary-windows-event-logs) cover original binary frames, rendered XML, field fidelity, source integrity limits and fingerprints. Checked the synthetic file with Windows Event Log Reader independently of the Rust parser.
- **Schema 5.** Added migration 005 for optional source digests and modification times, binary frames and per-file occurrences including duplicates. Older migrations are unchanged. No new desktop permissions or commands for ingestion. The only new direct production dependency is pinned `evtx` 0.18.0 with default features off. No frontend package change. No remote provider or AI feature enabled.
- **Verification.** Rust format, check, strict all-target Clippy and all 63 tests passed (57 portable units, 3 desktop service tests, 3 integration workflows). Frontend formatting, ESLint, 19 tests and production build passed. The Windows debug smoke test passed JSONL, CSV export, backup, confirmed restore, XML and EVTX. It verified seven imported and seven skipped on repeat, source hash, rendered XML and exact frame bytes. A Windows test initially used an append-only handle for a simulated resize. The test now opens its temporary fixture for writing and the change-detection assertion passes.
- **Limitations.** Preview reads at most 16 physical chunks. Strict checksum validation can reject dirty sources. No deleted-record carving or external message lookup. Preserve original logs for shared template context. Additional occurrence positions are persisted. Explorer shows the first source. Cooperative cancellation may leave committed IDs requiring reanalysis. Native drag and drop uses the same tested registration service as the picker. A physical drop was not automated. The 1 MiB application acceptance limit is smaller than the upstream render budget. Minimum Rust 1.94, corpus diversity, alternate operating systems, installer execution and signing remain unverified.
- **Files.** Core `Cargo.toml`, workspace `Cargo.lock`, `src/{models,db,security/engine,import/mod,import/reader,import/normalize,import/xml,import/tests}.rs`, new `src/import/evtx.rs` and `src/import/tests/evtx_tests.rs`, `tests/mvp_workflow.rs`, `examples/{benchmark,evtx_benchmark}.rs`. Host `src-tauri/src/{commands,lib,services}.rs` and `src-tauri/migrations/005_evtx.sql`. React `src/types/contracts.ts`, `src/hooks/use-import-jobs.ts`, dashboard, import review, import details, event detail, events page and their affected tests. Verification `scripts/{desktop-smoke,generate-evtx-fixture}.mjs`, `test-data/{README.md,sample-events.evtx}`. Documentation in README and docs for architecture, imports, performance, roadmap, verification and this handoff.

## Offline detections · P2

- The Detections route integrates existing rules, automatic import analysis, stored alerts and the job service. It provides severity, status and text filters, review with audit history, related event links, declarative JSON editing, enable/disable controls and version history. Scans accept an Explorer query, snapshot enabled rules and the high event ID, count once and support progress and cancellation. Previous alerts retain their triggering version.
- Registry pages use 25 IDs, history pages use 10 versions, each definition is limited to 32 KiB and the active registry to 1,024 definitions and 8 MiB. Aggregation checks the full candidate window until the threshold is met. Reanalysis uses bounded projections without raw frames. A regression test identified a race between job completion and worker release. The permit now drops under the final status lock. A repeated scan after cancellation passed.
- Migration 006 adds three indexes for event windows and IOC observations. Added ten scoped commands on the main window and used the existing workspace serde_json dependency for rule input. No file, shell or network permissions added.
- Format, workspace check, strict all-target Clippy, 65 Rust tests (59 portable unit, 3 host and 3 integration), frontend format, lint, 21 frontend tests, production build and Windows debug smoke passed. Includes 116 rules, aggregation beyond 1,000 candidates, stale updates, size validation, review, historical versions and duplicate suppression. See [verification](verification.md).
- Changed core `src/security/{engine,mod,models,repository,rules,tests}.rs`, `src/{db,jobs}.rs`, `src-tauri/{Cargo.toml,build.rs,capabilities/main.json,src/detection.rs,src/lib.rs,src/services.rs,migrations/006_analysis_indexes.sql}`, generated permission files, Cargo.lock, React `src/{app/app.tsx,features/detection/,services/ipc.ts,types/detection.ts,hooks/use-import-jobs.ts}`, smoke script and docs.

## Local indicators · P3

- Added IOC Intelligence with real aggregates, server-side value search, type, verdict and watchlist filters, cursor pages, individual and page watchlist actions, verdicts, assessments, source attribution, observations and links to alerts and events. The original normalizer, extraction, repositories and schema remain authoritative.
- Fixed export to emit strict input records for every attributed source. Bulk updates use a single transaction. Native JSON review stages validated data behind a distinct expiring, single-use grant. The existing file is preserved on export. See [local interchange](imports.md#local-indicator-interchange) for limits. Details use a bounded SQLite summary join in place of up to 50 full event lookups.
- No new dependency or migration. Added eight scoped application commands. Changed core `src/security/{exchange,ioc,mod,models,repository,tests}.rs`, host `src-tauri/{build.rs,capabilities/main.json,src/indicators.rs,src/lib.rs,src/services.rs}` and generated permissions, React `src/{app/app.tsx,features/indicators/,features/detection/alert-list.tsx,features/detection/detection-page.tsx,hooks/use-import-jobs.ts,services/ipc.ts,types/indicators.ts}`, smoke script and docs.
- Rust format, workspace check, strict Clippy and 67 tests passed (60 portable units, 4 desktop service tests and 3 integration workflows). Frontend formatting, lint, 23 tests and production build passed. Regression tests cover two sources for one indicator, atomic rollback, no-clobber output, grant isolation and assessment links. Native debug smoke passed the watchlist, local verdict, linked observations and alerts, filtered JSON export and confirmed import.

## Correlation · P4

- Reused the existing correlation models, Explorer compiler, job registry and SQLite job storage. Correlation runs over compact keys in a single snapshot. Ordered sequence matches, same-host possible parent links, overflow-safe windows, duplicate suppression by relationship, value and ordered IDs, cooperative cancellation and bounded persisted result pages are implemented. [Architecture](architecture.md#event-correlation) describes scope, limits and the separation of observations and hypotheses.
- Added four main-window commands and one lazy route, with no new dependency or schema change. Changed core `src/{db,cases/correlation,cases/mod,cases/models,cases/tests}.rs`, host `src-tauri/{build.rs,capabilities/main.json,src/correlation.rs,src/lib.rs,src/services.rs}`, generated permission TOMLs, React `src/{app/app.tsx,features/correlation/,services/ipc.ts,types/correlation.ts}`, smoke tests and docs.
- Rust format, workspace check, strict Clippy and 70 tests passed (63 portable units, 4 desktop tests and 3 integration workflows). Frontend formatting, ESLint, 25 tests and production build passed. Covered extreme times, missing times, cross-host PID ambiguity, linked indicators with identical event sets, scope filters, group focus, cancellation and reload. Windows smoke verified a nine-event timeline and seven-event host focus.

## Investigation workspace · P5

- Reused case editing, notes, typed artifact links, audit records and the existing timeline and graph. Added lightweight case summary pages, status and severity filters, explicit attachment actions from Explorer, Detections and IOC Intelligence, activity pages and confirmed detach. Case detail now joins limited links to summaries in one SQLite read snapshot. Missing detachments and duplicate attachments cannot add spurious audit or custody entries.
- Migration 007 adds `idx_audit_entity` for activity paging. Earlier versions remain unchanged. Added six scoped commands and the lazy Investigations route. Existing evidence UUIDs can be linked. The following phase adds acquisition.
- Changed core `src/{db,cases/models,cases/repository,cases/tests}.rs`, host `src-tauri/{migrations/007_case_activity.sql,build.rs,capabilities/main.json,src/investigations.rs,src/lib.rs}` and generated permissions. React changes are in `src/{app/app.tsx,features/investigations/,features/events/event-detail.tsx,features/detection/alert-list.tsx,features/indicators/indicator-drawer.tsx,services/ipc.ts,styles/global.css,types/investigations.ts}`, plus the smoke script and docs.
- Rust format, check, strict Clippy and 71 tests passed (64 portable units, 4 desktop tests and 3 integration workflows). Frontend formatting, ESLint, 27 tests and production build passed. Tests cover saved case state after reopening, note attribution, duplicate attachment prevention, detachment without deletion and paginated audit history. Windows smoke passed creation from an Explorer bookmark, attributed note, editing, activity and timeline.

## Managed evidence · P6

- Reused EvidenceService, grants, custody storage and blocking jobs. A dedicated single-use grant selects a read-only original. The app copies and hashes incrementally, cleans up after failed commit, records optional case linkage, audits attributed inspection, and distinguishes unavailable copies, changed size and hash mismatches. Verified copy and streaming custody exports cannot replace existing files. Restore already cleared previous verification state.
- Eight narrowly scoped commands. No new dependency or migration. Changed core `src/cases/{evidence,models,repository,tests}.rs`, desktop `src-tauri/{src/evidence.rs,src/lib.rs,src/services.rs,build.rs,capabilities/main.json}`, generated permissions, React `src/{app/app.tsx,features/evidence/,features/investigations/case-workspace.tsx,services/ipc.ts,types/evidence.ts}`, smoke script and docs.
- Formatting, check, strict Clippy, 74 Rust tests (66 portable units, 5 desktop service tests and 3 integration workflows), ESLint, 29 frontend tests, production frontend build and native debug smoke passed. Native verification included the acquisition hash, case relationship, verification, byte-for-byte exported copy, unchanged original and custody manifest. SQLite quick and foreign key checks passed. The audit query selected the schema 7 entity index.

## Local ATT&CK · P7

- The virtualized matrix uses the bundled Enterprise v20.2 dataset. SQL aggregates current rule coverage separately from historical alert, event and linked-case counts. Alert mappings come from the triggering rule version. Severity applies independently to current rule and historical alert severity. Technique detail retrieves descriptions, text-only reference URLs, rules, cursor-paged alerts and directly linked investigations.
- Added migration 008 for the reverse alert-to-case index. EXPLAIN QUERY PLAN verified that SQLite switched from an automatic covering index to `idx_alert_cases`. Two read-only commands, no new dependency or network permission. Changed core `src/{db,intelligence/attack,intelligence/models}.rs`, host `src-tauri/{migrations/008_alert_cases.sql,build.rs,capabilities/main.json,src/attack.rs,src/lib.rs}` and generated permissions, React `src/{app/app.tsx,features/attack/,hooks/use-import-jobs.ts,services/ipc.ts,styles/global.css,types/attack.ts}`, docs and smoke script.
- Format, check, strict Clippy and 75 Rust tests passed. An irregular whitespace character in the matrix legend initially failed ESLint. After correction, frontend format, lint, all 30 frontend tests and production build passed. Native smoke checked 706 techniques, historical v1 versus disabled v2 and severity filtering. The previous evidence milestone also built in release mode.

## Local feeds · P8

- Local feeds accepts CSV, JSON and a limited STIX subset via native selection. The desktop has no command for HTTP sync, credentials or providers. The existing intelligence job registry handles progress, errors and cancellation. Startup and restore recover interrupted history. New indicators are unknown until assessed. Existing local verdicts and watchlists survive duplicate assertions.
- Six scoped commands, no new dependency or migration. Changed core `src/{db,db/maintenance,intelligence/feeds,intelligence/mod,security/mod}.rs`, host `src-tauri/{build.rs,capabilities/main.json,src/feeds.rs,src/lib.rs,src/services.rs}` and generated permissions, React `src/{app/app.tsx,features/feeds/,services/ipc.ts,types/feeds.ts}`, synthetic `test-data/sample-feed.csv`, docs and smoke script.
- Format, check, strict Clippy and 76 Rust tests passed. Frontend format, lint, 31 tests, production build, native debug build and desktop smoke passed. The Windows test checked the rejected row, source history, duplicate attribution, unknown verdict on the new indicator and preservation of the prior assessment.

## Reports · P9

- Reused the existing local intelligence job infrastructure, case, evidence, event and IOC queries, ATT&CK aggregation and renderers. Nine report choices cover event, alert, IOC, investigation, incident, timeline, evidence inventory, custody and ATT&CK scopes. Preview is capped at 64 KiB. Native save jobs support progress, cancellation, audit and no-clobber publication. See [report limits](architecture.md#reports).
- Event report projections count once. The alert join uses the `alerts_event` index on an isolated workspace, verified by EXPLAIN QUERY PLAN. Removed the unrelated 100,000-alert scan cutoff. Added four main-window commands and job-type-specific cancellation. No dependency or schema changes.
- Changed core `src/{db,jobs,intelligence/models,intelligence/mod,intelligence/reports,security/repository}.rs`, host `src-tauri/{build.rs,capabilities/main.json,src/feeds.rs,src/reports.rs,src/lib.rs}` and generated permissions, React `src/{app/app.tsx,features/reports/,services/ipc.ts,types/reports.ts}`, docs, native smoke and `scripts/verify-ipc.mjs`. Rust format, check, strict Clippy and 78 Rust tests passed. After correcting strict TypeScript errors, frontend format, lint, 33 tests and production build passed. The debug desktop build passed. Windows smoke previewed all nine report types, saved JSON and confirmed the version and nine event references.

## Profiling and hardening · P10

- Added repeatable Windows process sampling in `scripts/Measure-Evtx.ps1` and optional IOC-only and all-rules analysis modes to the existing `examples/benchmark.rs`. See [release measurements](performance.md) for hardware, datasets and actual values. The all-rules runs for 10,000 synthetic events recorded 2,000 alerts, 252 indicators and 150,000 evaluations each, with analyzer times of 9.21 and 9.13 seconds before, 3.82 and 3.52 seconds after. The measurements include other machine activity.
- The release EVTX example completed 10,000, 100,000 and 1,000,000 records. The million-event run took 2,554.76 s including offline analysis, measured 391.43 events/s and a 23,527,424-byte observed peak working set. Preview was 1.60 ms, the 100-row page with exact count had a p95 of 128.43 ms and cancellation of a duplicate import took 44.04 ms. This executable predates the final SQLite changes. These samples cannot prove a memory bound for every input.
- Reused prepared statements, combined local verdict lookups and accumulated rule metrics within each existing five-event transaction. Regression tests cover partial batches, rollback and rescans. A failed verified-copy output now preserves the last integrity check and records a failed write. Local diagnostic entries use error categories. Scoped cancellation no longer waits for a job's SQLite progress write. Worker unwinds become persisted failures without forwarding the panic payload.
- Changed core `src/{error,import/mod,db/maintenance,jobs,cases/evidence,cases/tests,security/engine,security/tests,intelligence/mod,intelligence/reports}.rs`, host `src-tauri/src/services.rs`, React `src/features/reports/reports-page.tsx`, the benchmark, sampling and smoke scripts, CI and documentation. No new migrations, dependencies or permissions.
- Rust format, workspace check, strict Clippy and 80 tests (72 portable units, 5 desktop units, 3 integration) passed. Frontend format, lint, 33 tests and production build passed. The command consistency check passed on Windows and was added to CI. The locked dependency tree has no active remote provider, keyring, or EVTX parallel parser feature. The Rust compiler is installed without rustup, so the workspace minimum toolchain has not been tested here. Windows debug smoke and a second locked Rust suite passed. The smoke database passed integrity and foreign-key checks and contained seven unique frames and fourteen occurrences.

## Windows packaging · P11

- Optimized Tauri build and local NSIS and MSI bundle generation passed for x64. [Verification](verification.md#windows-x64-packaging) records the three artifact paths, sizes, SHA-256 digests, version information, status and commands. MSI inspection verified the embedded cabinet and executable size. No signing, installation or distribution was performed.
- The isolated end-to-end run used the debug build. Release startup, installation on a clean machine, upgrade, uninstall and macOS remain unverified. Linux desktop checks were blocked by missing Rust, GTK 3 and WebKitGTK 4.1 in Ubuntu WSL. No installer source, release configuration, dependencies or capabilities were changed.

## Recovery and architecture

The interrupted tree had four React routes, 13 registered application commands, four migrations and substantial portable Rust modules beyond the original MVP. Both `cargo check --workspace` and `cargo test --workspace` stopped at a missing `BackgroundJob.result_truncated` initializer. A database test still expected schema 1. The original frontend built, passed ESLint and passed 11 tests. There were no actionable TODO or FIXME markers in the source. The unfinished work was in the code and handoff notes.

- The Cargo workspace contains the Tauri 2 desktop host in `src-tauri` and the portable `threattrace-core` crate. The host owns native dialogs, file grants, logging, application state, a four-worker blocking pool and the command allowlist. The main window has no shell, general filesystem or remote API permission.
- React 19, strict TypeScript, React Router, Tailwind, TanStack Query/Table/Virtual and Zustand render Dashboard, Event Explorer, Detections, IOC Intelligence, Correlation, Investigations, Evidence, MITRE ATT&CK, Local feeds, Reports, Import History and Settings. All data flows through `src/services/ipc.ts`. Browser-only mode explains that the desktop runtime is required.
- Bundled SQLite runs in WAL mode with foreign keys, FTS5 triggers and indexed typed columns. Schema 1 covers events and imports, 2 rules/alerts/IOCs/jobs, 3 investigations/evidence 4 ATT&CK/feeds, 5 EVTX provenance, 6 analysis indexes, 7 audit indexing and 8 alert case indexing. Migrations and interrupted-job recovery share one transaction. Startup then seeds built-in rules and local ATT&CK data.
- The Tokio import service admits two concurrent files. Each parser sends bounded batches through a two-slot channel to a blocking writer. Only committed, newly inserted IDs go to deterministic offline detection and IOC extraction. AI is disabled by default. The desktop does not enable the core's optional `remote` feature.

## Verified desktop workflows

| Area | Working scope | Limits and remaining work |
| --- | --- | --- |
| Core and database | Schema upgrade, startup recovery, health and storage status, dashboard aggregates, FTS5, audited backup and confirmed restore through Settings | Single-process maintenance lock. A backup contains unencrypted SQLite records, including raw event data. Original source files and managed evidence bytes are separate. |
| Ingestion | Selection and drop grants, preview, field mapping, streaming JSON/JSONL/CSV/TSV/Syslog/text/XML/EVTX, deduplication, history, errors, cancellation and partial commits | XML supports UTF-8 Event documents. Binary EVTX uses a separate chunk reader. Dedicated vendor adapters remain absent. History shows the last 100 jobs and up to 100 errors per job. |
| Explorer and dashboard | Real aggregates, filtered searches, ingestion-ID cursors, virtualized summaries, raw detail, provenance and cancellable formula-safe CSV export | Pages contain at most 100 records. Flexible fields are detail-only. Tags and additional sort keys remain absent. |
| Detection | Rules, historical versions, offline rescans, persisted alerts and audited review | Large or sparse aggregation windows can be expensive. Rule edits apply on subsequent analysis. Existing alerts remain available. |
| IOC Intelligence | Local assessments, watchlist, filters, source JSON round trip, observation and alert navigation | Details list 100 sources, 50 events and 50 alerts. Indicator exchange excludes event history. No external reputation checks. |
| Event correlation | Scoped job, paginated timeline, relationship focus, shared fields, sequences and possible parent links | Latest run in UI. Up to 2,000 event IDs by ingestion order. Unknown times cannot match. Shared values and PID links require analyst interpretation. |
| Investigations | Case creation and editing, status, search, notes, links, timeline and activity | Details cover up to 100 recent notes and 100 links. Activity uses 50-row cursor pages. Archived cases remain searchable. |
| Evidence | Native acquisition, SHA-256, custody history, verified copy and manifest exports, case links | Original and managed files are separate from database backups. Reverify after restore. Crash recovery of orphaned files and tamper-resistant storage remain open. |
| MITRE ATT&CK | Offline matrix, tactic focus, severity, current rule coverage and historical matches | Detail lists up to 100 current rule summaries and 100 directly linked cases. Matching alerts use 25-item cursor pages. |
| Local feeds | Local file selection, preview of selection metadata, progress, cancellation, source history and validation errors | JSON and STIX have document limits. STIX supports a small equality subset. Remote sync is disabled. |
| Reporting | Typed local preview, JSON, CSV, HTML and PDF save jobs, references and audit | Summaries are bounded. Case and custody reports use the existing detail limits. Large event CSV is a separate streaming export. |

## Partial and missing modules

A portable implementation or unit test alone does not establish a finished desktop feature. The following work remains outside the verified desktop scope. See `src-tauri/src/lib.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/main.json` and `src/app/app.tsx` for the exposed surface.

| Priority | Existing core evidence | Open work and known issues |
| --- | --- | --- |
| External providers | Optional HTTP/keyring code | Intentionally disabled. No live provider tested. |
| 12. Optional AI | Disabled settings, preview, consent and single-use grants in `intelligence/ai.rs` | Keep disabled. Bind credentials to origin, test adapter failures and add reviewed consent UI before enabling the feature. |
| 13. Hardening | Local permissions, bounded work, audit records, input checks, tests and a historical benchmark | Repeat EVTX measurements on the final build with varied input distributions, test large restores and additional storage failures, validate cross-platform packaging and signing. Prior MVP timings do not describe this build. |

## Historical changes before e375a08

- Fixed the partial job reader. History projects up to 100 jobs with 4,096-character result previews and explicit truncation, while internal detail reads retain the full result. Maintenance has a single worker, live progress and cancellation.
- Reused the existing migrations and connection guard. Settings now uses five narrowly scoped native commands for backup, selection, restore, job status and cancellation. Restore requires its own expiring, single-use grant and confirmation. Details are in [database maintenance](architecture.md#database-maintenance).
- Batched events, FTS changes, record failures and history counters now commit together. The regression test forces the history update to abort, reopens the database and checks the earlier batch. Detection runs after commit. If analysis is interrupted, events survive and a follow-up scan may still be needed.
- Added a bounded XML reader using the existing quick-xml dependency, a labeled fixture, frontend format selection, integration tests and an extended native smoke workflow. See [imports](imports.md).
- Automatic detection now reads aggregation candidates one row at a time and retains matching IDs. The report CSV renderer applies the same spreadsheet formula protection to all cells in data and limitation rows, including repeated title and analyst metadata.
- Corrected compiler and Clippy diagnostics in partially implemented portable modules. No new package or SQL migration was added. The existing rusqlite dependency gained progress hooks and SQLite resource limits.

## Historical verification before EVTX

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

## Historical file inventory before EVTX

- Core under `src-tauri/crates/threattrace-core/` includes changes to `Cargo.toml`, `src/db.rs`, new `src/db/maintenance.rs`, `src/jobs.rs`, `src/models.rs`, `src/import/{mod,reader,normalize,tests}.rs`, new `src/import/xml.rs` and `tests/mvp_workflow.rs`.
- The aggregation and CSV fixes are in `security/engine.rs` and `intelligence/reports.rs`. Compiler, lint and formatting fixes under the same core source tree touched `cases/{correlation,evidence,repository,tests}.rs`, `intelligence/{ai,attack,feeds}.rs` and `security/{repository,rules}.rs`.
- Desktop host files are `src-tauri/src/{lib,commands,services}.rs`, new `src-tauri/src/maintenance.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/main.json` and generated permission TOMLs for `backup_database`, `select_database_backup`, `restore_database`, `get_database_job` and `cancel_database_job`.
- Frontend files under `src/` are `app/app.tsx`, `services/ipc.ts`, `services/ipc.test.ts`, `types/contracts.ts`, new `hooks/use-database-job.ts`, `features/dashboard/dashboard-page.tsx`, `features/imports/{imports-page,import-review,import-review.test}.tsx`, `features/settings/settings-page.tsx` and new `features/settings/database-backups.tsx` and `database-backups.test.tsx`.
- The fixture and verification scripts are `test-data/sample-events.xml`, `scripts/desktop-smoke.mjs` and `scripts/desktop-dialog.ps1`. The root `.gitignore` excludes local backups. Documentation changes are in `README.md`, `docs/DEVELOPMENT_STATUS.md`, `docs/current-work.md`, `docs/architecture.md`, `docs/imports.md`, `docs/roadmap.md` and `docs/verification.md`.

## Exact next task

Run clean Windows x64 installer verification in a disposable VM. Test the NSIS and MSI separately with WebView2 present, exercise first launch offline, import the synthetic EVTX and verify a backup/restore, then test upgrade and uninstall while preserving a test workspace. Record startup timing and retained data. Keep packages unsigned until the release owner supplies signing credentials.
