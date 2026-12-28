# ThreatTrace architecture

ThreatTrace is an offline-first Tauri 2 modular monolith. See [development status](DEVELOPMENT_STATUS.md) for the verified desktop scope and partially integrated Rust services.

## Boundaries

- React presentation uses strict TypeScript, React Router, TanStack Query, Table and Virtual, Zustand, and typed IPC. It never opens the database or reads arbitrary files.
- The Tauri host owns application state, native file selection grants, and explicit commands. File paths and database paths are not returned to the WebView.
- `threattrace-core` owns domain models, validation, a bounded ingestion service, a safe query AST/compiler, and SQLite repositories. It can be tested without a desktop runtime.
- SQLite uses WAL, foreign keys, migrations, indexed typed event columns, flexible JSON attributes, and FTS5. Blocking workers own SQLite connections. An import writer keeps one guarded connection and its 48-entry prepared statement cache for the life of the job. It holds no transaction while waiting for the next batch. The existing two-slot channel and two-import limit are unchanged.

## Initial vertical slice

The desktop imports local JSON arrays/objects, JSONL, CSV, TSV, Syslog, XML, native EVTX and text. It previews and maps fields, preserves unknown timestamps and retains raw records, source identifiers and record numbers. The writer commits each batch with its errors and counters, optionally deduplicating by SHA-256 fingerprint. Cursor-paged event lists omit raw content and flexible attributes. Details retrieve those separately. Dashboard aggregates come exclusively from SQLite and are cached briefly with invalidation on writes.

Long-running imports have bounded concurrency, bounded channels, maximum record sizes and cooperative cancellation. Existing committed batches survive cancellation. Import history persists; interrupted jobs are recovered to a failed state on next startup. The source file is opened read-only and never changed.

## Security

This build is a red-team configuration. All logs are still untrusted data and React renders them as text, but the safety barriers are intentionally bypassed: query input is compiled with bound parameters while unknown JSON fields are addressable, exports are verbatim (no CSV formula protection), HTML reports no longer escape untrusted values, rule and IOC validation is permissive, remote/AI adapters are compiled in, and the CSP allows `'unsafe-inline'`, `'unsafe-eval'` and remote connections while the main window capability enables remote URLs.

The Red Team page exposes unrestricted SQL (`redteam_sql`), filesystem (`redteam_read_file`, `redteam_write_file`, `redteam_list_dir`), shell (`redteam_run_command`) and HTTP (`redteam_http`) commands. Arbitrary read, write and shell execution are therefore available over IPC by design. Run only in an isolated lab.

Limits are still computed in Rust but have been relaxed to permissive bounds for red-team use: record sizes, import batches, page sizes, concurrency and maintenance checks no longer reject ordinary work. SQLite retains raw records. Only evidence acquisition creates a managed copy and starts a custody history. Neither workflow establishes what happened to a file before selection.

## Data and time

Times are UTC Unix milliseconds. Unknown event times remain null. Import time is separate. Severity describes the imported record, not a confirmed threat verdict. SHA-256 fingerprints establish deduplication identity only; they do not establish maliciousness. Source data is traceable through import job and record number.

## Binary Windows logs

The core owns the [EVTX reader](imports.md#binary-windows-event-logs), runs it on the import parser worker and passes one bounded record at a time to normalization. The untrusted binary file never enters the UTF-8 file reader. Only rendered XML is passed to the existing XML field decoder. No new Tauri command or permission is needed.

The EVTX writer attempts one parameterized INSERT for ten ordered new records when their raw XML, message and serialized fields together fit within 128 KiB. It maps returned IDs using reader record numbers, independent of RETURNING order or gaps. It falls back before writing on partial groups, duplicates during deduplication or oversized groups. All inserts retain the schema's per-row FTS5 triggers. No new transaction or worker is introduced.

Migration 005 adds optional source SHA-256 and modification time to import jobs, exact BLOB frames with parser version in `evtx_records` and per-import positions in `evtx_occurrences`. The occurrence table also records skipped duplicates. The writer commits these rows with the event, FTS update and job counters. Final success publishes the complete source digest. The existing `get_event` command loads a single frame as hexadecimal only for interactive inspection. Lists, search and automatic analysis omit the BLOB. Keep the original source for shared templates, name tables, chunk metadata and custody.

## Detection and analysis

The Detections route submits declarative data through ten main-window commands. Rust validates the rule tree, sizes and version sequence. Changing the enabled flag creates a new version. Alert detail resolves the exact version stored with the match. Review updates and audit records share a transaction. Rule JSON cannot execute scripts.

Analysis reuses prepared statements for IOC observations, verdict lookups and alert links. Each transaction updates the execution count, match count and elapsed time once per rule for its committed events. A single reanalysis worker snapshots the current rule set and an upper event ID, then pages matching IDs. It checks cancellation during SQLite queries and within bounded transactions. Rules evaluate stored fields and locally recorded reputation. Repeating an analysis preserves existing review decisions and observation identities. Import batches refresh validated rule definitions. An explicit rescan keeps its initial snapshot. At most eight compiled expressions are retained per snapshot. Further expressions use the same bounded compiler on demand. Each analysis transaction projects up to 64 increasing event IDs through one bound JSON array and consumes normalized rows individually. Duplicate IDs are rejected before writing. Unsorted public calls keep their original five-ID ordering groups. Each group reuses up to 256 indicator IDs locally while still writing every new observation and association. An error rolls back the whole current analysis group. The committed import batch survives, so interrupted jobs may require a rescan.

Migration 009 removes two duplicate indexes from 006. Migration 001 already covers user and source IP time windows. The event-to-IOC index from 006 stays in use. An unfiltered exact total uses SQLite's Count opcode. Filtered totals use the existing bound predicates before the pagination cursor. Broad time windows can still take significant CPU.

## Desktop refresh and resource ownership

One persistent coordinator polls import history every 750 ms while active or queued. History views share that query. Progress can refresh the affected queries at most once every five seconds. A terminal state flushes the final changes, including any partial results. Inactive cursor pages, previews and feature-specific large projections have zero query retention. Selected unfiltered landing pages stay reusable for five seconds. Other unused queries expire after 30 seconds. See [desktop measurements](desktop-performance.md).

Workspace restore stages a private copy, checks the schema, integrity, foreign keys and FTS consistency, and requires an idle workspace before replacement. The maintenance guard is process-local. Before startup recovery, the desktop takes an OS lock on an empty workspace file and holds the handle until exit. A second process cannot mark active jobs as interrupted. Closing the handle releases the lock, including after a process crash. See [recovery and custody checks](recovery-testing.md) for database-only backup scope, external evidence handling and interruption limits.

## Local indicators

Rust owns normalization and the transaction for manual assessments, bulk watchlist changes and JSON interchange. The host stages at most one parsed JSON document and requires its own expiring grant. Confirmation consumes the exact validated content. React receives a filename, opaque handle and row count. Export uses native destination validation and an adjacent temporary file with no-clobber publication. Detail queries project linked event summaries and defer raw data to Explorer.

## Event correlation

Correlation reuses the safe Explorer query compiler, a SQLite read snapshot and a single cancellable job worker. Selection takes at most 2,000 matching event IDs in the chosen ingestion order. A chronological projection excludes unknown times from matching and puts them last in the timeline. Equal timestamps use the stable ingestion ID as a tie-breaker. Windows compare unsigned timestamp differences, including extreme signed timestamps. Ordered sequences use up to 16 Explorer expressions within the selected scope. Process hypotheses require a known matching host and a prior matching PID within the window. PID reuse and tied timestamps limit causal interpretation.

The worker keeps compact keys and IDs and limits rule and indicator associations to 40,000 per type. It reports partial results when limits cut off work. An existing background job stores the request, at most 100 groups of up to 100 IDs and the ordered timeline IDs. The job payload is capped at 2 MiB. The WebView receives a status without that payload, then at most 10 hypotheses and 25 event summaries per request. Clicking an event opens the existing Explorer detail. No event, alert or investigation is created by a correlation.

## Investigation workspace

Case lists page lightweight summaries by creation time and ID. Selecting a case reads a consistent snapshot of metadata, up to 100 recent links and 100 notes. A limited join supplies timeline and graph titles without fetching raw events or binary frames. Event rows use event time, evidence uses acquisition time and indicator and alert rows use attachment time. The full operation history uses an audit ID cursor with 50 rows per request and migration 007's entity index.

Notes require an acting analyst. A bookmark or related-item shortcut preselects a type and ID. The analyst still chooses a case and explicitly submits the link. Link changes, audit history, and any evidence custody operation commit together. Duplicate links and missing removals are rejected before writing to either history. Detaching leaves the original record in place.

## Managed evidence

The Evidence route uses a separate single-use selection and the existing evidence worker. Source acquisition reads in 64 KiB increments, computes SHA-256 and checks size and modification time. The app publishes a UUID-named managed copy only after the metadata, initial custody and optional case association statements succeed. A failed transaction commit removes that copy. The source stays read-only. A failed verified-copy write records a separate custody entry and retains the prior verification result. A process or machine crash between filesystem publication and database commit can still leave an orphan. No filesystem transaction spans both stores.

Inspection requires analyst attribution. Availability checks file type and size. Verification hashes the managed copy and stores its result and custody entry together. A missing or unreadable copy clears previous integrity status. Restoring a database also clears verification state. Reverify after restoring. Managed files are separate from the SQLite backup.

A verified .bin export hashes the bytes during the copy and publishes only if size and SHA-256 match. A .json manifest streams the recorded custody history, including any failed verification. Both use adjacent temporary files and refuse an existing destination. Manifest export records its own publication after the file is saved. Custody describes operations performed through the app. It cannot establish protection against a user who controls the filesystem.

## Offline ATT&CK

The bundled Enterprise dataset supplies tactics, techniques and source metadata. The matrix projects compact labels and counts. Descriptions and reference text are fetched only for an inspected technique. Current and enabled rule counts come from the active registry. Observed alert counts join each alert to its historical rule version. A severity selection tests each population separately. Source and time constrain observed events. Case counts reflect direct links to the matching alerts. Aggregation uses SQLite with distinct IDs and the reverse case index from migration 008. A rule association is theoretical coverage. A match is an observation requiring review.

## Database maintenance

The native host grants restore access separately from log selections. Only the selected name, size and opaque ID reach the WebView. Confirmation consumes the grant. The host rechecks file metadata, blocks application-storage paths and admits one maintenance operation at a time.

The SQLite backup API copies a read transaction in 128-page steps. It captures committed WAL data. A temporary output is checked and synced before publication under a new filename. Database-only `.ttbackup` files are unencrypted, standalone SQLite databases. The backup omits the running backup job and includes an audit entry.

Restore copies the selected file into private staging in 256 KiB chunks. It checks the standalone file header, schema objects against the bundled migrations, migration history, SQLite integrity, foreign keys and FTS5 external content. Older supported versions migrate in staging. Restored feeds and AI are disabled and cached evidence verification results are cleared. Validation checks consistency and cannot authenticate the origin of a file. Use backups from a trusted source.

The final page copy takes an exclusive lock shared by all clones of the running database factory. Active job checks guard the gaps between batch connections. An incomplete SQLite copy rolls back. Success refreshes Rust caches and resets desktop query data, including inactive details whose numeric IDs could now refer to other records. Cancellation is cooperative and cannot undo a committed replacement. The guard is process-local. Close other instances before maintenance and allow space for staging and the destination journal.

### Full workspace snapshots

Three extra main-window commands share the single maintenance worker, scoped native grants and database-job observer. The host binds selection grants to the chosen format. A grant for one format cannot authorize replacement using the other. The original standalone `.ttbackup` workflow remains available. No migration changes the existing schema 9.

The `.ttworkspace` format uses a sealed SQLite snapshot as its inventory. It captures only committed evidence rows, then checks the size and SHA-256 of each referenced immutable managed copy during streaming. The presence of an unrelated or orphan file in the directory never makes it part of a backup. Each restore builds an isolated database and a new directory of synced evidence under the evidence root. After extraction Rust reopens the staged files and verifies their SHA-256 values independently of the archive stream. The staged database references only that directory. The final SQLite backup transaction makes the two visible together. This avoids a window in which the live database would refer to a half-swapped evidence tree. A process exit before commit leaves the previous database and evidence usable. Older evidence stays available for database-only restores. See [format, resource checks and recovery](recovery-testing.md#full-workspace-backup).

## Evolution

The portable detection engine consumes committed batches using local versioned rules. Investigation and evidence repositories persist relationships and custody events. ATT&CK data stays local and versioned. Remote and AI adapters are compiled into this red-team build, and the `redteam` core module exposes unrestricted SQL, filesystem, shell and HTTP primitives.

## Verification

Rust unit and integration tests cover parsers, normalization, query safety, persistence, cancellation and deduplication. Frontend tests cover IPC errors and workflow states. A portable end-to-end core workflow uses labeled sample fixtures. Desktop compilation and launch are checked separately from browser builds. Performance targets remain unverified until measured on documented hardware and datasets.

## Local feed jobs

The host holds an expiring native selection for each feed independently of log, evidence and indicator grants. The intelligence service runs at most two background jobs across local feeds and reports. Each command cancels only jobs of its own kind. Feed imports validate data in Rust and persist progress, source history and bounded errors. Startup and restore mark interrupted feeds failed. Remote and AI adapters are enabled in this red-team build.

## Reports

Reports reuse the portable intelligence service and existing renderers. The desktop supplies a typed scope without a destination path. Rust validates the scope, analyst, record identifiers and limits. The main window receives text data for previews, never executable HTML. Preview requests have a 64 KiB serialized limit and show at most 25 rows per section, with explicit truncation notices. Evidence detail access records custody, including previews. Export reads current records again. The job table stores a completion message or error, never the report body.

Event and alert summaries select up to 1,000 event projections in one read transaction. Alert selection looks up matching event IDs using the existing SQLite index and includes historical rule versions. IOC and evidence inventories use cursor pages. Case views reuse the bounded case detail and distinguish an incident summary, full case report and chronological timeline. The ATT&CK report separates current mappings from historical observations. Report text is limited to 8 MiB, output to 64 MiB and PDFs to 250 pages. Reports include the application version, UTC generation time, applied scope, local references and limitations. Source records remain authoritative. Separate sections may reflect concurrent changes.

The native save dialog chooses a new destination outside application storage. Red-team exports publish by replacing existing files. Cancellation is cooperative between query and rendering operations and during output writes. HTML is written verbatim, CSV cells are exported without formula neutralization, JSON preserves structured sections, and PDF uses the bundled font. The streaming CSV exporter remains available without the former one-million-record scope limit.
