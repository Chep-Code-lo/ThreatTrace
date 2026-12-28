# ThreatTrace

ThreatTrace is an offline desktop app for investigating security logs. Import a Windows event log, trace an alert to the original record, and attach verified evidence to a case. Rust, Tauri 2, React and SQLite keep the work on your machine.

[Visual walkthrough](#visual-walkthrough) · [Run locally](#development) · [First use](#first-use) · [Development status](docs/DEVELOPMENT_STATUS.md)

![ThreatTrace dashboard with daily event counts, severity distribution, recent events and local database health](docs/screenshots/dashboard.png)

*Captured in the Windows desktop app using [synthetic logs](test-data/README.md) in an isolated workspace. The screenshots show different stages of the import and restore workflow.*

## Visual walkthrough

### 1. Preview a Windows event log

Choose **Import logs → Select files**, open [sample-events.evtx](test-data/sample-events.evtx), then select **Preview & map**. Check the detected format and suggested fields before choosing **Queue import**.

<details>
<summary>See the EVTX preview and what happens when the same file is imported twice</summary>

![EVTX import dialog showing five preview records and suggested field mappings](docs/screenshots/evtx-preview.png)

**Import History** shows seven accepted records on the first pass and seven duplicates on the second. Open **Details** to inspect a job and review any errors. Cancelling an active job preserves committed batches.

![Import History showing two completed imports of the same EVTX file and the duplicate counts](docs/screenshots/imports.png)

</details>

### 2. Find an event and check its source

Select **High** on the dashboard to open **Event Explorer** with that severity selected. You can also [search](docs/query.md) for `severity=high`, narrow the time range or filter by source. Select a row to inspect it.

![Event Explorer with the filters cleared, showing timestamps, severity, hosts, sources and messages from three log formats](docs/screenshots/events.png)

<details>
<summary>Inspect the Windows event ID, record ID and original timestamp</summary>

In **Fields**, the first sample EVTX record has EventID `4104` and EventRecordID `9007199254740993`. **Rendered XML** shows the parser output. **Binary frame** shows the exact stored record bytes.

![Decoded EVTX fields with separate identifiers, a seven-digit fractional timestamp and Unicode event data](docs/screenshots/event-fields.png)

</details>

### 3. Review a detection

In **Detections**, open an alert and follow the link to the triggering event. Check the matched rule version and supporting records before setting **Review status**, adding notes and choosing **Save review**. After a rule change, use **Reanalysis** to rescan a selected scope.

![Alert review drawer with links to the triggering event, matched rule, supporting events, indicators and review controls](docs/screenshots/alert-review.png)

<details>
<summary>Check related indicators, shared values and ATT&amp;CK coverage</summary>

In **IOC Intelligence**, record a local verdict or add a domain to the watchlist. Use JSON to exchange indicators locally. **Local feeds** accepts CSV, JSON and a limited STIX subset.

![IOC Intelligence list with a watched sample domain and local verdicts](docs/screenshots/indicators.png)

In **Correlation**, choose a time window and the fields to compare. Open a group to check whether the shared value suggests a meaningful relationship.

![Correlation results grouped by host, indicator, process ID and user](docs/screenshots/correlation.png)

**MITRE ATT&CK** shows current rule coverage separately from historical alerts. Here, one mapped rule has since been disabled.

![PowerShell technique details with two mapped rules and two historical alerts](docs/screenshots/technique.png)

</details>

### 4. Document the investigation

Use **Bookmark in a case** on the event or **Link alert to a case** on the alert. In **Investigations**, add a note and review the timeline. In **Evidence**, choose **Verify SHA-256** to check a managed copy against its acquisition hash. You can export a verified copy or a JSON manifest.

<details>
<summary>View the case timeline and verified evidence</summary>

![Case timeline with the bookmarked event, case creation and analyst note](docs/screenshots/investigation.png)

![Evidence drawer with a matching SHA-256 digest, linked case and three custody entries](docs/screenshots/evidence.png)

</details>

<details>
<summary>Preview a report and save a full workspace backup</summary>

In **Reports**, set the scope and select **Preview report**. Review the sample and filters before saving a local JSON, CSV, HTML or PDF report.

![Event summary preview with report provenance, selected scope and included records](docs/screenshots/report-preview.png)

**Settings → Backup & restore** explains what each format includes. The confirmation below shows a completed full workspace backup.

![Settings showing database-only and full workspace options with a successful backup confirmation](docs/screenshots/workspace-backup.png)

</details>

## Operations and verification

Choose **Full workspace backup** to include verified managed evidence with the database. The original **Create backup** option saves database records only. Both files are unencrypted. Preserve original logs separately. Follow the [backup and recovery procedure](docs/recovery-testing.md) before replacing a workspace.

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

To refresh the walkthrough on Windows, run `node scripts/desktop-smoke.mjs --gallery` after the debug build. The test saves candidate screenshots in `target/gallery/`. Review the images before copying selected PNGs into `docs/screenshots/`.

On Linux/macOS omit the PowerShell helper and use your usual shell. `npm run tauri build` produces a platform installer when the relevant platform packaging tools are installed. Builds and tests run locally are recorded in [verification.md](docs/verification.md). CI configuration is not evidence of a successful cross-platform run.

## First use

Launch the desktop application and choose **Import logs**. Select JSON, JSONL, CSV, TSV, Syslog, binary Windows EVTX, UTF-8 Event XML or text files. Review the preview and choose field mappings where needed. Timestamps without a timezone are interpreted as UTC. Missing times stay unknown. Import options support bounded batches and optional SHA-256 deduplication. Committed records survive a cancelled or partially failed job. Review malformed records in Import History.

For EVTX, the file signature determines the format. In Event Explorer, **Fields** shows decoded values, **Rendered XML** shows the parser's representation and **Binary frame** shows the exact stored record bytes. A full read records the source SHA-256 in Import History. Preserve the original file separately because records may reference shared chunk templates.

Use Event Explorer to filter by event time, imported severity, and source, or enter a [safe search expression](docs/query.md). Event IDs provide stable forward cursors. Details retain the raw record and source-specific fields. Export uses a native save dialog and neutralizes spreadsheet formulas.

In **Settings → Backup & restore**, choose **Create backup** and save to a new filename. Store the unencrypted `.ttbackup` file securely. It includes the database and raw event records. Preserve original logs and managed evidence files separately. To restore, finish active work, choose **Restore backup**, review the filename and confirm **Replace database**. This replaces the current database, including its audit history. Save a separate backup first if you need to keep later changes.

To include managed copies, choose **Full workspace backup** and a new `.ttworkspace` filename. Missing or changed evidence stops the backup. On the destination, choose **Restore full workspace**, review the selected file and confirm **Replace workspace**. The application validates all entries before committing the replacement. Old managed copies remain on disk for recovery. Allow room for staging, the new copies and SQLite journals. Only restore trusted files. Keep an independent SHA-256 digest in protected storage.

Fixtures in `test-data/` are clearly labeled demonstration logs and are never imported automatically. No record, statistic, or alert is fabricated in production. Imported severity alone does not establish malicious activity.

SQLite and local diagnostic logs live in the operating system's application-local-data directory. Core commands expose no database paths, arbitrary filesystem access, or shell execution. No network provider or AI adapter is enabled or required. Source files remain read-only. Managed evidence has a separate recorded chain of custody.

See [architecture](docs/architecture.md), [imports](docs/imports.md), [query language](docs/query.md), [performance baseline](docs/performance.md), and [roadmap](docs/roadmap.md).
