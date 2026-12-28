# ThreatTrace

Offline desktop security event analysis built with Rust, Tauri 2, React, and SQLite.

Select local logs, preview field mappings, import in batches and investigate the results without an external service. See [development status](docs/DEVELOPMENT_STATUS.md) for the verified scope and remaining work.

- **Event Explorer and Import History** provide filtered search, source details, raw records, import errors, cancellation and streaming CSV export.
- **Detections and IOC Intelligence** support versioned rule management, alert review, scoped rescans, local verdicts, watchlists and JSON interchange. **Local feeds** accepts CSV, JSON and a limited STIX subset.
- **Correlation and Investigations** connect timelines, shared values, possible process relationships and sequences to case notes, bookmarks and activity history.
- **Evidence** manages read-only acquisition, SHA-256 verification, case links, custody history, verified copies and JSON manifests. Preserve managed files separately from database backups.
- **MITRE ATT&CK** separates current rule coverage from historical alerts. **Reports** provides scoped preview and local JSON, CSV, HTML and PDF exports.

## Operations and verification

Database backups include event data, local analysis, investigations and custody metadata. Keep original logs and managed evidence files separately. Follow the [backup and recovery procedure](docs/recovery-testing.md) before replacing a workspace.

See the [release benchmark](docs/performance.md), [desktop measurements](docs/desktop-performance.md), [verification results](docs/verification.md) and [Windows qualification checklist](docs/release-checklist.md). The benchmark uses synthetic binary EVTX and a temporary database. No profiler or remote provider is enabled in the desktop build.

## Development

Requirements: Rust 1.94 or newer, Node 22.12 or newer (Node 24 recommended), npm, and the [Tauri 2 platform prerequisites](https://v2.tauri.app/start/prerequisites/). Windows needs MSVC C++ build tools, a Windows SDK, and WebView2. Linux needs GTK 3 and WebKitGTK 4.1 development libraries. macOS needs Xcode command-line tools.

```powershell
npm ci
# Windows: needed if MSVC tools are not already on PATH
. .\scripts\Import-BuildEnvironment.ps1
npm run tauri dev
```

`npm run dev` serves the presentation in a browser, where it shows that the desktop runtime is required. It does not provide synthetic data or access local files.

```powershell
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node scripts/verify-ipc.mjs
npm run format:check
npm run lint
npm test
npm run build
npm run tauri build -- --no-bundle
```

The native Windows smoke test uses an isolated debug data directory, a loopback-only WebView2 debugging port, and process-scoped native dialog controls. It imports only labeled test fixtures and closes its test process:

```powershell
npm run tauri build -- --debug --no-bundle
node scripts\desktop-smoke.mjs
```

On Linux/macOS omit the PowerShell helper and use your usual shell. `npm run tauri build` produces a platform installer when the relevant platform packaging tools are installed. Builds and tests run locally are recorded in [verification.md](docs/verification.md); CI configuration is not evidence of a successful cross-platform run.

## First use

Launch the desktop application and choose **Import logs**. Select JSON, JSONL, CSV, TSV, Syslog, binary Windows EVTX, UTF-8 Event XML or text files. Review the preview and choose field mappings where needed. Timestamps without a timezone are interpreted as UTC. Missing times stay unknown. Import options support bounded batches and optional SHA-256 deduplication. Committed records survive a cancelled or partially failed job. Review malformed records in Import History.

For EVTX, the file signature determines the format. In Event Explorer, **Fields** shows decoded values, **Rendered XML** shows the parser's representation and **Binary frame** shows the exact stored record bytes. A full read records the source SHA-256 in Import History. Preserve the original file separately because records may reference shared chunk templates.

Use Event Explorer to filter by event time, imported severity, and source, or enter a [safe search expression](docs/query.md). Event IDs provide stable forward cursors. Details retain the raw record and source-specific fields. Export uses a native save dialog and neutralizes spreadsheet formulas.

In **Settings → Backup & restore**, choose **Create backup** and save to a new filename. Store the unencrypted `.ttbackup` file securely. It includes the database and raw event records. Preserve original logs and managed evidence files separately. To restore, finish active work, choose **Restore backup**, review the filename and confirm **Replace database**. This replaces the current database, including its audit history. Save a separate backup first if you need to keep later changes.

Fixtures in `test-data/` are clearly labeled demonstration logs and are never imported automatically. No record, statistic, or alert is fabricated in production. Imported severity alone does not establish malicious activity.

SQLite and local diagnostic logs live in the operating system's application-local-data directory. Core commands expose no database paths, arbitrary filesystem access, or shell execution. No network provider or AI adapter is enabled or required. Source files remain read-only. Managed evidence has a separate recorded chain of custody.

See [architecture](docs/architecture.md), [imports](docs/imports.md), [query language](docs/query.md), [performance baseline](docs/performance.md), and [roadmap](docs/roadmap.md).
