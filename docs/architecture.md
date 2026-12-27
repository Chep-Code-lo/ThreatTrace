# ThreatTrace architecture

ThreatTrace is an offline-first Tauri 2 modular monolith. See [development status](DEVELOPMENT_STATUS.md) for the verified desktop scope and partially integrated Rust services.

## Boundaries

- React presentation uses strict TypeScript, React Router, TanStack Query, Table and Virtual, Zustand, and typed IPC. It never opens the database or reads arbitrary files.
- The Tauri host owns application state, native file selection grants, and explicit commands. File paths and database paths are not returned to the WebView.
- `threattrace-core` owns domain models, validation, a bounded ingestion service, a safe query AST/compiler, and SQLite repositories. It can be tested without a desktop runtime.
- SQLite uses WAL, foreign keys, migrations, indexed typed event columns, flexible JSON attributes, and FTS5. Each blocking database operation opens a local connection and runs on a blocking worker.

## Initial vertical slice

The desktop imports local JSON arrays/objects, JSONL, CSV, TSV, Syslog, XML and text. It previews and maps fields, preserves unknown timestamps and retains raw records, source identifiers and record numbers. The writer commits each batch with its errors and counters, optionally deduplicating by SHA-256 fingerprint. Cursor-paged event lists omit raw content and flexible attributes. Details retrieve those separately. Dashboard aggregates come exclusively from SQLite and are cached briefly with invalidation on writes.

Long-running imports have bounded concurrency, bounded channels, maximum record sizes and cooperative cancellation. Existing committed batches survive cancellation. Import history persists; interrupted jobs are recovered to a failed state on next startup. The source file is opened read-only and never changed.

## Security

All logs are untrusted data. React renders them as text. Query input becomes an AST and parameterized SQL against an allowlist of typed fields. Dynamic sort directions and identifiers come only from enums. Native dialog selections become opaque, expiring handles; the IPC surface has no arbitrary read, write or shell command. The CSP permits only local assets and Tauri IPC, with no remote services. AI and external providers are absent from this MVP and will default to disabled.

Limits are enforced in Rust: bounded pages, query length/depth, record size, import batch size, concurrent imports, preview records, raw error excerpts and source-name lengths. Raw records are retained in SQLite; original files remain outside application-managed storage, so original-source integrity or chain of custody is not claimed yet.

## Data and time

Times are UTC Unix milliseconds. Unknown event times remain null. Import time is separate. Severity describes the imported record, not a confirmed threat verdict. SHA-256 fingerprints establish deduplication identity only; they do not establish maliciousness. Source data is traceable through import job and record number.

## Database maintenance

The native host grants restore access separately from log selections. Only the selected name, size and opaque ID reach the WebView. Confirmation consumes the grant. The host rechecks file metadata, blocks application-storage paths and admits one maintenance operation at a time.

The SQLite backup API copies a read transaction in 128-page steps. It captures committed WAL data. A temporary output is checked and synced before publication under a new filename. Backup files are unencrypted, standalone SQLite databases. The backup omits the running backup job and includes an audit entry.

Restore copies the selected file into private staging in 256 KiB chunks. It checks the standalone file header, schema objects against the bundled migrations, migration history, SQLite integrity, foreign keys and FTS5 external content. Older supported versions migrate in staging. Restored feeds and AI are disabled and cached evidence verification results are cleared. Validation checks consistency and cannot authenticate the origin of a file. Use backups from a trusted source.

The final page copy takes an exclusive lock shared by all clones of the running database factory. Active job checks guard the gaps between batch connections. An incomplete SQLite copy rolls back. Success refreshes Rust caches and resets desktop query data, including inactive details whose numeric IDs could now refer to other records. Cancellation is cooperative and cannot undo a committed replacement. The guard is process-local. Close other instances before maintenance and allow space for staging and the destination journal.

## Evolution

The portable detection engine consumes committed batches using local versioned rules. Investigation and evidence repositories persist relationships and custody events. ATT&CK data stays local and versioned. The desktop build leaves optional provider and AI adapters disabled. These later modules still need desktop integration and verification.

## Verification

Rust unit and integration tests cover parsers, normalization, query safety, persistence, cancellation and deduplication. Frontend tests cover IPC errors and workflow states. A portable end-to-end core workflow uses labeled sample fixtures. Desktop compilation and launch are checked separately from browser builds. Performance targets remain unverified until measured on documented hardware and datasets.
