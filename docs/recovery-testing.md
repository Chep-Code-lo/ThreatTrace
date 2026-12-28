# Database recovery and custody checks

## Opening and recovering a workspace

The desktop host acquires an exclusive operating-system lock on `threattrace.lock` in the canonical local data directory before opening the database. A second launch against that directory reports that the workspace is already open and stops before startup recovery can mark live jobs as interrupted. Different directories can be used independently. The empty lock file remains after closing the app. Its existence does not indicate a running instance. Leave it in place. The operating system releases the handle on normal exit or a crash.

Use a local filesystem that supports file locking. This guard coordinates participating desktop instances. It cannot block another program from editing the SQLite database directly or prevent an older build from opening it. Close other versions before an upgrade or restore.

## What to preserve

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

### Local observations on 2026-12-28

Windows 11 x64, Intel Core Ultra 5 125H, Rust 1.100.1, debug test profile, shared desktop with concurrent development work. Each timing is one observation in the working tree based on `11efe86`. Times include native core job dispatch and completion polling, excluding sample creation, post-run hashing and independent checks. Schema 8 observations used the first recovery test build. Schema 9 removes the duplicate event indexes in new workspaces. The runs differed in machine load and cannot establish a timing improvement.

| Schema | Events | Snapshot bytes | Backup | Restore |
| --- | ---: | ---: | ---: | ---: |
| 8 | 100,000 | 65,216,512 | 6,754 ms | 7,682 ms |
| 9 | 100,000 | 61,673,472 | 6,592 ms | 7,267 ms |
| 8 | 1,000,000 | 627,134,464 | 153,789 ms | 212,988 ms |
| 9 | 1,000,000 | 590,585,856 | 83,184 ms | 88,729 ms |

All four round trips passed. Each selected snapshot retained its exact SHA-256. Schema 9 snapshots occupied 3.38 MiB less at 100,000 events (5.43%) and 34.86 MiB less at one million (5.83%). These were freshly seeded databases. Dropping indexes from an existing workspace can leave reusable free pages, so its file may not shrink immediately. The two million-row runs overlapped and differed in CPU and storage contention.
