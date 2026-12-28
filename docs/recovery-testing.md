# Database recovery and custody checks

## Opening and recovering a workspace

The desktop host acquires an exclusive operating-system lock on `threattrace.lock` in the canonical local data directory before opening the database. A second launch against that directory reports that the workspace is already open and stops before startup recovery can mark live jobs as interrupted. Different directories can be used independently. The empty lock file remains after closing the app. Its existence does not indicate a running instance. Leave it in place. The operating system releases the handle on normal exit or a crash.

Use a local filesystem that supports file locking. This guard coordinates participating desktop instances. It cannot block another program from editing the SQLite database directly or prevent an older build from opening it. Close other versions before an upgrade or restore.

## Full workspace backup

Choose **Settings → Backup & restore → Full workspace backup**. Wait for other jobs to finish and choose a new `.ttworkspace` filename. Protect this **unencrypted** file like the evidence itself. Keep an independent SHA-256 digest in trusted storage. A matching checksum detects corruption. Anyone who can rewrite the archive can also recompute its internal hashes. Preserve the original logs separately, including source EVTX chunks needed to interpret templates.

The SQLite online backup transaction determines the snapshot and its inventory. The snapshot includes events, FTS, rule versions, alerts, observations, local intelligence, settings, audit history, cases, links, notes, evidence metadata and custody. Only the managed copies referenced by those committed rows are included. Imported source files, exported reports, WebView caches, old unreferenced generations, arbitrary files under the evidence root and OS access controls are outside that scope. A missing, unreadable or changed managed file stops publication. Each source is read without modifying it. The worker writes to a temporary file, syncs it and publishes without replacing an existing destination.

To restore, preserve any later work first. Verify the independent digest, then choose **Restore full workspace**, review the selected filename and confirm **Replace workspace**. This replaces the current records and audit history, verifies the new managed copies and adds a restore audit entry. It leaves AI and remote feeds disabled. The picker issues a one-use grant specific to the chosen format. No filesystem paths are accepted from the webview. The job can be cancelled until the final SQLite step commits. Progress is weighted by bytes and pages and can pause during verification.

### Format and failure behavior

- Version 1 starts with ASCII `TTWORK01`, a four-byte little-endian JSON length and at most 1,024 bytes of UTF-8 JSON. The manifest declares version, schema, encryption flag, digest algorithm, database size, member count and combined evidence size. The rollback-mode database bytes follow, then the 32-byte SHA-256 of the entire prefix, JSON and database. Version 1 requires schema 9.
- The validated database is the per-file manifest. Entries follow in ascending canonical evidence UUID order. Each entry has a 49-byte ASCII name `evidence/<uuid>.bin` and the declared number of uncompressed bytes, checked against the stored SHA-256. Rust compares names byte for byte and creates its own destination names. Invalid names, traversal, duplicates, missing entries, unexpected data and unsupported versions fail before publication. No link or directory entries exist in this format.
- Transfer uses one 256 KiB buffer. SQLite copies 128 pages per step. A SQLite progress handler checks cancellation during aggregate inventory queries and bulk integrity updates on private connections. Backup checks free space for the database stage and then for the exact archive on its destination. Restore budgets three database images plus managed bytes, rechecks the evidence volume and reserves an 8 MiB margin per check. Concurrent writers, filesystem overhead and journals can still cause an I/O failure.
- The reader stages the database in a private temporary directory and checks header, migration history, exact trusted schema, SQLite integrity, foreign keys and FTS consistency. It streams all files into a fresh `evidence/ws-<24 random characters>` directory, syncs them and checks the archive for changes. After extracting the last entry it reopens each staged file and rechecks size, modification time and SHA-256 with the same buffer. Only then does it update the private database to reference the new generation and mark its files verified. This extra pass reads only the staged evidence. An external process with write access can still change files after verification. Use protected storage and reverify before relying on the contents. The final guarded SQLite transaction makes the verified files visible together. A failure before commit leaves the previous database and all previously referenced bytes intact. Ordinary errors and cancellation unwind temporary files. A hard exit before commit leaves SQLite to roll back on restart and can leave an unreferenced directory. A crash after commit can interrupt job finalization.
- Earlier managed generations remain available for old database snapshots. Repeated restores therefore consume additional disk space. Never prune directories solely by age or filename. Retain complete protected copies before any manual cleanup. Older applications that only recognize flat UUID filenames cannot resolve relocated evidence. Use a build with workspace support for these snapshots.

### P23 verification on Windows

Run the normal maintenance and recovery suites below. The empty-inventory test leaves unrelated files on both sides intact. A separate test cancels backup, extraction and the final destination hash pass partway through a 16 MiB synthetic managed file, verifies that no archive or generation was published and checks the existing destination and both hashes. A staged-file regression test changes a file without changing its size and then removes it. Both states fail the destination check. A separate SQLite test triggers an interrupt inside a long query and checks removal of the cancellation handler. The isolated tests corrupt the prefix, manifest, database, paths and file contents, truncate and extend the stream, inject insufficient available space and check that an existing target survives. The restart test also terminates a child during the live database copy of a full restore, reopens the previous database and verifies the original managed bytes. A seven-event round trip covers a second generation, case links, custody, rule history, IOC observations, local feeds, historical ATT&CK references, FTS and raw frame equality. The desktop smoke test moves the managed copy aside inside the disposable profile, restores an empty database and then restores the full backup through Settings.

`cargo test -p threattrace-core --locked --test recovery large_full_workspace_round_trip -- --ignored --nocapture` passed for 100,000 events. The final 61,743,330-byte archive took 8,122 ms to create and 9,378 ms to restore, including the staged evidence check. The selected file's SHA-256 remained unchanged. A separate database-only 100,000-event run produced 61,673,472 bytes in 5,931 ms and restored in 6,940 ms. The two runs cannot isolate the cost of the format on a shared desktop. This was a debug test on the shared Windows machine using seven imported EVTX records, one corresponding managed source and 99,993 generated database rows. The timings cover snapshot operations only. The final million-event full test passed. Its 590,655,715-byte archive took **95,546 ms to create and 104,658 ms to restore**. The test compared its SHA-256 before and after restoration, reopened the destination and verified evidence, record details, links, SQLite integrity, foreign keys and search counts. It used the same seven imported records and one managed file plus 999,993 generated rows. It exercises a large database with a small evidence inventory. It does not simulate a million evidence files or physical power loss.

This run used the debug recovery test built with `--features import-profile`. The executable ran from a separate path under `target` so another active Windows test process could retain its own executable. Total test time was 1,096.61 seconds including fixture setup and independent assertions. An earlier debug run before the separate staged-file reread also passed (96,214 ms backup, 100,187 ms restore). The two timings have different instrumentation and machine loads.

To repeat the larger test on a disposable volume, run the following separately from CI. The environment variable selects the row count for either snapshot format. Local working files, audit times and job identifiers can change the exact archive size and digest between runs.

```powershell
$env:THREATTRACE_SNAPSHOT_EVENTS = '1000000'
try {
    cargo test -p threattrace-core --locked --features import-profile --test recovery large_full_workspace_round_trip -- --ignored --nocapture
    if ($LASTEXITCODE -ne 0) { throw 'Workspace verification failed' }
} finally {
    Remove-Item Env:THREATTRACE_SNAPSHOT_EVENTS
}
```

## Database-only backup and separate evidence preservation

A `.ttbackup` file is a standalone, unencrypted SQLite snapshot. It includes committed events, original EVTX frames, rendered XML, fields, source digests and occurrence records, the search index, detection history, IOC observations, case data, evidence metadata and custody, local feeds, settings and audit history. It excludes original input files and the managed evidence directory. Keep the source EVTX for shared chunk templates.

1. Finish active imports, exports and analysis. Preserve original files separately. For individual artifacts, use **Evidence** to export a verified copy and custody manifest. Verify the exported SHA-256 against the recorded value.
2. Use **Settings → Backup & restore → Create backup** with a new filename. Close all ThreatTrace instances before copying the matching `evidence` directory from the application data directory. Preserve UUID filenames, directory layout and access controls. Keep the directory and snapshot together in protected storage. Record SHA-256 digests independently, including one for the snapshot.
3. Before restoring, validate the snapshot against the trusted digest and back up the current workspace and its evidence separately. A restore replaces current database records and audit history. A selected file with an active journal or WAL is unsuitable. Select an intact standalone backup, without deleting any sidecars.
4. Restore the database using Settings and confirm replacement. Close the app. On a clean destination, restore the matching evidence directory without renaming files. Preserve any pre-existing copies elsewhere before switching workspaces. On restart, use **Verify SHA-256** for each managed item. The database restore clears prior verification status and keeps remote feeds and AI disabled. Missing, changed or unverifiable bytes must be investigated.

## Repeatable checks

Run from the repository root. Tests use temporary workspaces, the bundled synthetic EVTX and CSV fixtures and generated events. The test executables accept no production database path.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
cargo test -p threattrace --lib workspace::tests
cargo test -p threattrace-core --lib db::maintenance
cargo test -p threattrace-core --test recovery -- --nocapture
# Opt in only on Windows with an NTFS temporary directory and editable ACLs.
cargo test -p threattrace-core --test recovery windows_acl -- --ignored --nocapture
```

The host tests cover lock contention in the same process and a separate child process, independent workspaces, reopening and immediate reacquisition after a child exits without unwinding.

The Windows debug build also passed an isolated native check. To repeat, reserve a new empty data directory, hold a byte-range lock on the first byte of its `threattrace.lock` file, and start the **debug** executable with `THREATTRACE_DEV_DATA_DIR` set to that directory and `WEBVIEW2_USER_DATA_FOLDER` set to a separate disposable directory. Confirm the “ThreatTrace workspace unavailable” dialog identifies the open workspace. Dismiss it and verify exit code 1 and the absence of `threattrace.db`. Release the test handle. The release build ignores the debug data override.

The core child-process test terminates without Rust cleanup during an import, reanalysis, backup and restore. It waits for committed import or analysis progress and for partial SQLite page-copy progress. The parent checks recovery after reopening each database, including integrity, foreign keys, the import count, full-text search, two idempotent rescans and preservation of the original live record during an interrupted restore. While importing, the child also searches and exports a consistent CSV snapshot. The backup target remains unpublished after interruption. Tests run inside separate disposable directories removed by the parent.

The maintenance tests cover changes to a snapshot during staging, live journal sidecars, an active import, repeated cancellation while a reader blocks replacement, contention with a SQLite writer, modified triggers, a stale full-text index and upgrading schema 8 from an opposite-line-ending checkout. Schema verification accepts only the exact bundled definitions with LF or CRLF newlines. The upgrade test compares the indexed columns before and after migration 009. It checks that `idx_events_user` and `idx_events_source_ip` remain, their duplicate `_time` indexes are absent, and the selected schema 8 backup still has all four indexes. A page-count cap forces SQLite to return `SQLITE_FULL`. A read-only handle forces `SQLITE_READONLY`. Both leave the previous database readable. Existing database tests cover migration rollback, older snapshots, missing history, invalid foreign keys and invalid file headers.

The Windows-only opt-in test uses the system ACL tool on an empty child of a disposable test directory. It checks denied file creation, a failed backup job, an empty destination, restoration of write access and explicit directory cleanup. It passed on the Windows machine described below.

Physical power loss, volume exhaustion and storage hardware faults remain untested. A killed application can leave unpublished temporary files. Normal errors and cancellation unwind temporary files. The production code does not scan or delete unknown files in user-selected directories. The database maintenance lock is local to the running app instance. Size and modification-time checks cannot authenticate a backup or detect every same-size substitution.

## Large database checks

Run separately from ordinary CI. Use an isolated temporary volume with room for the original database, backup, staged restore, restored database and journals. The one-million-record case can take many minutes.

```powershell
foreach ($count in 100000,1000000) {
  $env:THREATTRACE_SNAPSHOT_EVENTS = "$count"
  cargo test -p threattrace-core --test recovery large_snapshot_round_trip -- --ignored --nocapture
  if ($LASTEXITCODE -ne 0) { throw "Snapshot test failed for $count events" }
}
Remove-Item Env:THREATTRACE_SNAPSHOT_EVENTS
```

The same test also runs in ordinary CI with seven EVTX events. The large cases add deterministic text records in 1,000-row database batches to reach each exact count. They exercise the normal backup and restore workers. The seven records traverse the full binary import, detection and IOC path. Direct insertion of the additional test rows prepares a known storage workload. These measurements cannot be used for import throughput.

The test checks the backup SHA-256 before and after restore, verifies the selected source and matching managed-copy hashes, compares exact EVTX detail and historical rule references, checks the full-text count and validates alert, IOC, case, note, evidence, local feed and ATT&CK relationships. A fresh evidence directory must initially report the managed copy missing. Verification must succeed after the separate matching file is restored. SQLite integrity and foreign-key checks run on both the snapshot and the reopened workspace.

The ordinary seven-event run also passed after extending the final assertions to compare all seven EVTX frames, complete linked IOC detail and custody entries, and to reject a same-size alteration of a disposable managed copy. The large observations below used the earlier checks with one exact EVTX detail, seven IOC observations and the missing/matching managed copy checks.

### Earlier database-only observations on 2026-12-28

Windows 11 x64, Intel Core Ultra 5 125H, Rust 1.100.1, debug test profile, shared desktop with concurrent development work. Each timing is one observation in the working tree based on `11efe86`. Times include native core job dispatch and completion polling, excluding sample creation, post-run hashing and independent checks. Schema 8 observations used the first recovery test build. Schema 9 removes the duplicate event indexes in new workspaces. The runs differed in machine load and cannot establish a timing improvement.

| Schema | Events | Snapshot bytes | Backup | Restore |
| --- | ---: | ---: | ---: | ---: |
| 8 | 100,000 | 65,216,512 | 6,754 ms | 7,682 ms |
| 9 | 100,000 | 61,673,472 | 6,592 ms | 7,267 ms |
| 8 | 1,000,000 | 627,134,464 | 153,789 ms | 212,988 ms |
| 9 | 1,000,000 | 590,585,856 | 83,184 ms | 88,729 ms |

All four round trips passed. Each selected snapshot retained its exact SHA-256. Schema 9 snapshots occupied 3.38 MiB less at 100,000 events (5.43%) and 34.86 MiB less at one million (5.83%). These were freshly seeded databases. Dropping indexes from an existing workspace can leave reusable free pages, so its file may not shrink immediately. The two million-row runs overlapped and differed in CPU and storage contention.
