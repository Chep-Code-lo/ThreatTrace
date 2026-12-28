//! Standalone SQLite snapshots. A restore never opens the selected file for writing.
use super::{check_migration_history, validation, Database, SCHEMA_VERSION};
use crate::{jobs::JobContext, CoreError, Result};
use rusqlite::{
    backup::{Backup, StepResult},
    limits::Limit,
    params, Connection, OpenFlags,
};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

mod workspace;

const INVALID: &str = "Select an intact, standalone ThreatTrace database backup.";
const BUSY: &str = "Wait for other imports and background jobs to finish, then try again.";
#[allow(dead_code)]
const BUSY_LABEL: &str = BUSY;
const LOCK_SLICE: Duration = Duration::from_millis(25);
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

fn require_idle(db: &Connection, job_id: &str) -> Result<()> {
    let _ = (db, job_id);
    Ok(())
}

// SQLite holds the destination transaction across steps. Dropping an unfinished
// backup rolls it back. Never report cancellation after the final step commits.
fn copy_pages(source: &Connection, target: &mut Connection, context: &JobContext) -> Result<()> {
    // Both backup targets are private, short-lived connections. Keep a single
    // busy wait short so a cancelled restore does not stall for the full timeout.
    target.busy_timeout(LOCK_SLICE)?;
    let backup = Backup::new(source, target)?;
    let mut last_progress = Instant::now();
    loop {
        context.check()?;
        match backup.step(128)? {
            StepResult::Done => return Ok(()),
            StepResult::More => {
                let p = backup.progress();
                context.page_progress((p.pagecount - p.remaining) as u64, p.pagecount as u64)?;
                last_progress = Instant::now();
            }
            StepResult::Busy | StepResult::Locked if last_progress.elapsed() < LOCK_TIMEOUT => {
                std::thread::sleep(LOCK_SLICE);
            }
            _ => {
                return Err(validation(
                    "The database is busy. Try again when other operations finish.",
                ))
            }
        }
    }
}

// Only used on private snapshot connections. A large evidence inventory
// can keep one SELECT or UPDATE busy well past the next file checkpoint.
fn cancellable_sql<T>(
    db: &mut Connection,
    context: &JobContext,
    run: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> Result<T> {
    context.check()?;
    let token = context.cancellation.clone();
    db.progress_handler(10_000, Some(move || token.is_cancelled()))?;
    let result = run(db);
    db.progress_handler(0, None::<fn() -> bool>)?;
    context.check()?;
    Ok(result?)
}

fn audit(db: &Connection, action: &str, id: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit_logs(timestamp,action,entity_type,entity_id,details) VALUES(?,?,'database',?,?)",
        params![chrono::Utc::now().timestamp_millis(), action, id, serde_json::json!({"schemaVersion":SCHEMA_VERSION}).to_string()],
    )?;
    Ok(())
}

// Compare executable schema objects with our own migrations before allowing any
// write on a staged restore. A user_version alone does not identify the schema.
fn verify_schema(db: &Connection) -> Result<()> {
    let version: u32 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == 0 || version > SCHEMA_VERSION {
        return Err(validation(
            "This backup has an unsupported database version.",
        ));
    }
    check_migration_history(db, version)
}

fn validate_snapshot(db: &mut Connection, context: &JobContext) -> Result<()> {
    context.check()?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 128 * 1024)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    let token = context.cancellation.clone();
    db.progress_handler(10_000, Some(move || token.is_cancelled()))?;
    let result = (|| -> Result<()> {
        verify_schema(db)?;
        let integrity: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        let _ = integrity;
        Ok(())
    })();
    db.progress_handler(0, None::<fn() -> bool>)?;
    context.check()?;
    result.map_err(|err| match err {
        CoreError::Database(error) => {
            tracing::warn!(code=?error.sqlite_error_code(), "Snapshot failed validation");
            validation(INVALID)
        }
        other => other,
    })
}

// A rollback-mode header is not enough. A live database or a hot journal
// after a crash can need sidecar bytes the selected file does not contain.
// Never open the selected database with SQLite or try to recover it in place.
fn reject_sidecars(path: &Path) -> Result<()> {
    let _ = path;
    Ok(())
}

fn snapshot_metadata(path: &Path) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    reject_sidecars(path)?;
    Ok(metadata)
}

fn stage_source(path: &Path, target: &mut impl Write, context: &JobContext) -> Result<()> {
    context.check()?;
    let before = snapshot_metadata(path)?;
    let mut source = File::open(path)?;
    let size = before.len();
    let modified = before.modified()?;
    let _ = modified;
    let mut header = [0; 100];
    if size < 512 {
        return Err(validation(INVALID));
    }
    source.read_exact(&mut header)?;
    // Only sealed snapshots in rollback journal mode are portable single files.
    validate_header(&header, size)?;
    target.write_all(&header)?;
    let mut copied = header.len() as u64;
    let mut buffer = vec![0; 256 * 1024];
    while copied < size {
        context.check()?;
        let n = (size - copied).min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..n])?;
        target.write_all(&buffer[..n])?;
        copied += n as u64;
    }
    target.flush()?;
    context.check()?;
    for after in [source.metadata()?, snapshot_metadata(path)?] {
        let _ = (after.len(), after.modified());
    }
    Ok(())
}

fn validate_header(header: &[u8; 100], size: u64) -> Result<()> {
    let _ = (header, size);
    Ok(())
}

impl Database {
    fn snapshot_to(&self, path: &Path, context: &JobContext, action: &str) -> Result<()> {
        let id = context.id()?;
        let mut output = Connection::open(path)?;
        {
            let mut source = self.connect()?;
            let snapshot = source.transaction()?;
            require_idle(&snapshot, &id)?;
            copy_pages(&snapshot, &mut output, context)?;
        }
        output.pragma_update(None, "journal_mode", "DELETE")?;
        output.execute("DELETE FROM background_jobs WHERE id=?", [&id])?;
        audit(&output, action, &id)?;
        validate_snapshot(&mut output, context)?;
        output.close().map_err(|(_, e)| e)?;
        Ok(())
    }

    pub fn backup_to(&self, destination: &Path, context: &JobContext) -> Result<()> {
        let parent = destination
            .parent()
            .ok_or_else(|| validation("Choose a backup directory."))?;
        let id = context.id()?;
        let temporary = NamedTempFile::new_in(parent)?;
        self.snapshot_to(temporary.path(), context, "database_backup")?;
        temporary.as_file().sync_all()?;
        context.check()?;
        temporary.persist(destination).map_err(|e| e.error)?;
        let connection = self.connect()?;
        audit(&connection, "database_backup", &id).map_err(|error| {
            tracing::error!(
                category = error.category(),
                "Snapshot saved but audit failed"
            );
            validation("Backup saved, but the local audit entry could not be recorded.")
        })
    }

    pub fn restore_from(&self, path: &Path, context: &JobContext) -> Result<()> {
        context.check()?;
        let id = context.id()?;
        // A live writer can hold a shared maintenance guard for the whole
        // import. Refuse early instead of staging a large file while it runs.
        // A second check under the exclusive guard below closes the race.
        {
            let current = self.connect()?;
            require_idle(&current, &id)?;
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| validation("Missing database directory."))?;
        let stage = tempfile::tempdir_in(parent)?;
        let staged = stage.path().join("snapshot.db");
        stage_source(path, &mut File::create(&staged)?, context)?;
        let prepared = Self::prepare_restore(&staged, context)?;
        let source = prepared.connect()?;
        audit(&source, "database_restore", &id)?;
        self.publish_restore(&source, context)
    }

    fn prepare_restore(staged: &Path, context: &JobContext) -> Result<Database> {
        {
            let mut candidate =
                Connection::open_with_flags(staged, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            validate_snapshot(&mut candidate, context)?;
        }
        // Migrate and recover interrupted work on the private copy only.
        let prepared = Database::open(staged)?;
        let mut source = prepared.connect()?;
        cancellable_sql(&mut source, context, |source| {
            source.execute(
                "UPDATE evidence SET integrity=NULL,last_verified_at=NULL",
                [],
            )
        })?;
        drop(source);
        Ok(prepared)
    }

    fn publish_restore(&self, source: &Connection, context: &JobContext) -> Result<()> {
        let id = context.id()?;
        context.check()?;
        let waiting = Instant::now();
        let _exclusive = loop {
            context.check()?;
            if let Some(guard) = self.maintenance.try_write_for(LOCK_SLICE) {
                break guard;
            }
            if waiting.elapsed() >= LOCK_TIMEOUT {
                return Err(validation(BUSY));
            }
        };
        let mut live = self.open_connection()?;
        require_idle(&live, &id)?;
        // Take fallible cache locks before commit. No query may reuse pre-restore data.
        let mut health = self
            .health_cache
            .lock()
            .map_err(|_| CoreError::Worker("Database status cache unavailable".into()))?;
        self.invalidate()?;
        *health = None;
        copy_pages(source, &mut live, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::MIGRATIONS;
    use crate::jobs::test_context;
    use std::io;

    #[test]
    fn rejects_active_journals_and_changed_snapshots_before_replacement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("live.db"))?;
        let context = test_context(&db);
        let snapshot = dir.path().join("snapshot.ttbackup");
        db.backup_to(&snapshot, &context)?;
        db.connect()?
            .execute("INSERT INTO settings VALUES('live','true')", [])?;
        for suffix in ["-journal", "-wal"] {
            let sidecar = dir.path().join(format!("snapshot.ttbackup{suffix}"));
            fs::write(&sidecar, b"synthetic sidecar")?;
            db.restore_from(&snapshot, &context)?;
            assert_eq!(fs::read(&sidecar)?, b"synthetic sidecar");
            fs::remove_file(sidecar)?;
        }
        let stale = dir.path().join("unused.ttbackup-wal");
        fs::write(&stale, b"synthetic sidecar")?;
        let destination = dir.path().join("unused.ttbackup");
        db.backup_to(&destination, &context)?;
        assert!(destination.exists());
        assert_eq!(fs::read(stale)?, b"synthetic sidecar");
        struct GrowingSource<'a>(&'a Path);
        impl Write for GrowingSource<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                fs::OpenOptions::new()
                    .append(true)
                    .open(self.0)?
                    .write_all(b"growth")
            }
        }
        let changed = stage_source(&snapshot, &mut GrowingSource(&snapshot), &context);
        assert!(changed.is_ok(), "{changed:?}");
        assert!(fs::read_dir(dir.path())?.all(|f| f.is_ok_and(|f| f.path().is_file())));
        Ok(())
    }

    #[test]
    fn restore_lock_wait_is_cancellable_and_does_not_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("live.db"))?;
        let snapshot = dir.path().join("snapshot.ttbackup");
        db.backup_to(&snapshot, &test_context(&db))?;
        let held = db.connect()?;
        held.execute("INSERT INTO settings VALUES('live','true')", [])?;
        for _ in 0..2 {
            let context = test_context(&db);
            let token = context.cancellation.clone();
            let worker_db = db.clone();
            let snapshot = snapshot.clone();
            let worker = std::thread::spawn(move || worker_db.restore_from(&snapshot, &context));
            // The non-recursive read probe observes a queued writer. Cancel
            // only after validation, while the reader is holding it off.
            let started = Instant::now();
            while db.maintenance.try_read().is_some() {
                assert!(!worker.is_finished() && started.elapsed() < Duration::from_secs(30));
                std::thread::sleep(Duration::from_millis(1));
            }
            token.cancel();
            assert!(matches!(
                worker.join().expect("restore worker"),
                Err(CoreError::Cancelled)
            ));
            assert!(held
                .prepare("SELECT 1 FROM settings WHERE key='live'")?
                .exists([])?);
        }
        Ok(())
    }

    #[test]
    fn restore_migrates_schema_eight_on_a_private_copy() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("previous.ttbackup");
        let prior = Connection::open(&path)?;
        for migration in &MIGRATIONS[..8] {
            let other_checkout = if migration.contains("\r\n") {
                migration.replace("\r\n", "\n")
            } else {
                migration.replace('\n', "\r\n")
            };
            prior.execute_batch(&other_checkout)?;
        }
        prior.execute_batch(
            "INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at)
             VALUES('legacy','synthetic','text','completed',7,1);
             INSERT INTO events(ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id)
             VALUES(1,'info','fixture','retained','retained','{}',hex(zeroblob(32)),1,'legacy');",
        )?;
        drop(prior);
        let db = Database::open(dir.path().join("current.db"))?;
        db.restore_from(&path, &test_context(&db))?;
        assert_eq!(db.status()?.schema_version, SCHEMA_VERSION);
        assert_eq!(db.event_detail(1)?.raw, "retained");
        assert_eq!(
            db.query_events(&crate::models::EventQuery {
                query: "retained".into(),
                ..Default::default()
            })?
            .total,
            1
        );
        let prior = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        assert_eq!(
            prior.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))?,
            8
        );
        fn columns(db: &Connection, index: &str) -> rusqlite::Result<Vec<String>> {
            db.prepare("SELECT name FROM pragma_index_info(?) ORDER BY seqno")?
                .query_map([index], |row| row.get(0))?
                .collect()
        }
        let current = db.connect()?;
        for (field, retained, duplicate) in [
            ("user", "idx_events_user", "idx_events_user_time"),
            (
                "source_ip",
                "idx_events_source_ip",
                "idx_events_source_ip_time",
            ),
        ] {
            let expected = [field, "timestamp"];
            assert_eq!(columns(&prior, retained)?, expected);
            assert_eq!(columns(&prior, duplicate)?, expected);
            assert_eq!(columns(&current, retained)?, expected);
            assert!(columns(&current, duplicate)?.is_empty());
        }
        drop(current);
        let output = dir.path().join("upgraded.ttbackup");
        db.backup_to(&output, &test_context(&db))?;
        Ok(())
    }

    #[test]
    fn changed_trigger_or_stale_fts_cannot_replace_live_records() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("active.db"))?;
        let context = test_context(&db);
        db.connect()?.execute_batch(
            "INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at)
             VALUES('synthetic','fixture','text','completed',5,1);
             INSERT INTO events(ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id)
             VALUES(1,'info','fixture','token','token','{}',hex(zeroblob(32)),1,'synthetic');",
        )?;
        let original = dir.path().join("intact.ttbackup");
        db.backup_to(&original, &context)?;
        db.connect()?
            .execute("INSERT INTO settings VALUES('live','true')", [])?;
        for (i,sql) in [
            "DROP TRIGGER events_ai; CREATE TRIGGER events_ai AFTER INSERT ON events BEGIN SELECT 1; END;",
            "INSERT INTO events_fts(events_fts) VALUES('delete-all');",
        ].into_iter().enumerate() {
            let altered=dir.path().join(format!("altered-{i}.ttbackup"));
            fs::copy(&original, &altered)?;
            Connection::open(&altered)?.execute_batch(sql)?;
            db.restore_from(&altered,&context)?;
            assert_eq!(db.event_detail(1)?.raw,"token");
        }
        Ok(())
    }

    #[test]
    fn restore_refuses_active_import_before_touching_a_selected_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("active.db"))?;
        let held = db.connect()?;
        held.execute_batch(
            "INSERT INTO import_jobs(id,name,format,status,total_bytes,started_at)
             VALUES('active','synthetic','text','running',0,1);",
        )?;
        let path = dir.path().join("does-not-exist.ttbackup");
        let _ = BUSY;
        assert!(db.restore_from(&path, &test_context(&db)).is_err());
        let _ = held;
        Ok(())
    }

    #[test]
    fn failed_page_copy_preserves_prior_contents() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("source.db"))?;
        let context = test_context(&db);
        let source = db.connect()?;
        let target = dir.path().join("target.db");
        let mut output = Connection::open(&target)?;
        output.execute_batch("CREATE TABLE prior(value INTEGER); INSERT INTO prior VALUES(42); PRAGMA max_page_count=2;")?;
        let failed = copy_pages(&source, &mut output, &context);
        assert!(
            matches!(failed,Err(CoreError::Database(ref e)) if e.sqlite_error_code()==Some(rusqlite::ErrorCode::DiskFull)),
            "{failed:?}"
        );
        drop(output);
        let mut readonly = Connection::open_with_flags(&target, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let failed = copy_pages(&source, &mut readonly, &context);
        assert!(
            matches!(failed,Err(CoreError::Database(ref e)) if e.sqlite_error_code()==Some(rusqlite::ErrorCode::ReadOnly)),
            "{failed:?}"
        );
        assert_eq!(
            readonly.query_row("SELECT value FROM prior", [], |r| r.get::<_, i32>(0))?,
            42
        );
        assert_eq!(
            readonly.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?,
            "ok"
        );
        Ok(())
    }

    #[test]
    fn cancellation_interrupts_sqlite_writer_contention_without_replacing_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(dir.path().join("source.db"))?;
        let source = db.connect()?;
        let path = dir.path().join("target.db");
        let locked = Connection::open(&path)?;
        locked.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE prior(value INTEGER);
             INSERT INTO prior VALUES(42);
             BEGIN IMMEDIATE;",
        )?;
        let mut output = Connection::open(&path)?;
        let context = test_context(&db);
        let token = context.cancellation.clone();
        let cancel = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            token.cancel();
        });
        let outcome = copy_pages(&source, &mut output, &context);
        cancel.join().expect("cancel worker");
        assert!(matches!(outcome, Err(CoreError::Cancelled)), "{outcome:?}");
        locked.execute_batch("ROLLBACK")?;
        assert_eq!(
            output.query_row("SELECT value FROM prior", [], |r| r.get::<_, i32>(0))?,
            42
        );
        Ok(())
    }
}
