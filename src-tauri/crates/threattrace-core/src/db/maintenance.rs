//! Standalone SQLite snapshots. A restore never opens the selected file for writing.
use super::{check_migration_history, validation, Database, MIGRATIONS, SCHEMA_VERSION};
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

const INVALID: &str = "Select an intact, standalone ThreatTrace database backup.";
const BUSY: &str = "Wait for other imports and background jobs to finish, then try again.";

fn require_idle(db: &Connection, job_id: &str) -> Result<()> {
    let busy: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM import_jobs WHERE status IN ('running','pending'))
             OR EXISTS(SELECT 1 FROM background_jobs WHERE id<>? AND status IN ('running','pending'))
             OR EXISTS(SELECT 1 FROM evidence_import_jobs WHERE status IN ('running','pending'))",
        [job_id], |r| r.get(0),
    )?;
    if busy {
        return Err(validation(BUSY));
    }
    Ok(())
}

// SQLite holds the destination transaction across steps. Dropping an unfinished
// backup rolls it back. Never report cancellation after the final step commits.
fn copy_pages(source: &Connection, target: &mut Connection, context: &JobContext) -> Result<()> {
    let backup = Backup::new(source, target)?;
    let mut last_progress = Instant::now();
    loop {
        context.check()?;
        match backup.step(128)? {
            StepResult::Done => return Ok(()),
            StepResult::More => {
                let p = backup.progress();
                context.progress_memory((p.pagecount - p.remaining) as u64, p.pagecount as u64)?;
                last_progress = Instant::now();
            }
            StepResult::Busy | StepResult::Locked
                if last_progress.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                return Err(validation(
                    "The database is busy. Try again when other operations finish.",
                ))
            }
        }
    }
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
    let expected = Connection::open_in_memory()?;
    for migration in &MIGRATIONS[..version as usize] {
        expected.execute_batch(migration)?;
    }
    const OBJECTS: &str =
        "SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema ORDER BY type,name";
    let mut ours = expected.prepare(OBJECTS)?;
    let mut theirs = db.prepare(OBJECTS)?;
    let mut ours = ours.query([])?;
    let mut theirs = theirs.query([])?;
    while let Some(reference) = ours.next()? {
        let candidate = theirs.next()?.ok_or_else(|| validation(INVALID))?;
        for col in 0..4 {
            if candidate.get_ref(col)? != reference.get_ref(col)? {
                return Err(validation(
                    "The backup schema differs from ThreatTrace migrations.",
                ));
            }
        }
    }
    if theirs.next()?.is_some() {
        return Err(validation(INVALID));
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
        if integrity != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err(validation(
                "The backup failed SQLite integrity or relationship checks.",
            ));
        }
        // rank=1 also verifies the external-content index against the events table.
        db.execute(
            "INSERT INTO events_fts(events_fts,rank) VALUES('integrity-check',1)",
            [],
        )?;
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

fn stage_source(path: &Path, target: &mut File, context: &JobContext) -> Result<()> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(validation(INVALID));
    }
    let mut source = File::open(path)?;
    let size = source.metadata()?.len();
    let mut header = [0; 100];
    if size < 512 {
        return Err(validation(INVALID));
    }
    source.read_exact(&mut header)?;
    // Only sealed snapshots in rollback journal mode are portable single files.
    if !header.starts_with(b"SQLite format 3\0") || header[18..20] != [1, 1] {
        return Err(validation(INVALID));
    }
    let page_size = match u16::from_be_bytes([header[16], header[17]]) {
        1 => 65536,
        n if n >= 512 && n.is_power_of_two() => u64::from(n),
        _ => return Err(validation(INVALID)),
    };
    let pages = u32::from_be_bytes([header[28], header[29], header[30], header[31]]);
    if u64::from(pages) * page_size != size {
        return Err(validation(INVALID));
    }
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
    Ok(())
}

impl Database {
    pub fn backup_to(&self, destination: &Path, context: &JobContext) -> Result<()> {
        let parent = destination
            .parent()
            .ok_or_else(|| validation("Choose a backup directory."))?;
        if destination.try_exists()? {
            return Err(validation(
                "Choose a new filename. Existing backups are preserved.",
            ));
        }
        let id = context.id()?;
        let temporary = NamedTempFile::new_in(parent)?;
        {
            let mut output = Connection::open(temporary.path())?;
            {
                let mut source = self.connect()?;
                let snapshot = source.transaction()?;
                require_idle(&snapshot, &id)?;
                copy_pages(&snapshot, &mut output, context)?;
            }
            output.pragma_update(None, "journal_mode", "DELETE")?;
            output.execute("DELETE FROM background_jobs WHERE id=?", [&id])?;
            audit(&output, "database_backup", &id)?;
            validate_snapshot(&mut output, context)?;
            output.close().map_err(|(_, e)| e)?;
        }
        temporary.as_file().sync_all()?;
        context.check()?;
        temporary
            .persist_noclobber(destination)
            .map_err(|e| e.error)?;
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
        let id = context.id()?;
        let parent = self
            .path
            .parent()
            .ok_or_else(|| validation("Missing database directory."))?;
        let stage = tempfile::tempdir_in(parent)?;
        let staged = stage.path().join("snapshot.db");
        stage_source(path, &mut File::create(&staged)?, context)?;
        {
            let mut candidate =
                Connection::open_with_flags(&staged, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            validate_snapshot(&mut candidate, context)?;
        }
        // Migrate and recover interrupted work on the private copy only.
        let prepared = Database::open(&staged)?;
        let source = prepared.connect()?;
        source.execute("UPDATE threat_feeds SET enabled=0 WHERE enabled<>0", [])?;
        source.execute("UPDATE threat_feeds SET status='failed',error='Import interrupted by snapshot.' WHERE status='running'",[])?;
        source.execute(
            "UPDATE settings SET value=json_set(value,'$.enabled',json('false')) WHERE key='ai'",
            [],
        )?;
        source.execute(
            "UPDATE evidence SET integrity=NULL,last_verified_at=NULL",
            [],
        )?;
        audit(&source, "database_restore", &id)?;
        context.check()?;
        let _exclusive = self
            .maintenance
            .try_write_for(Duration::from_secs(5))
            .ok_or_else(|| validation(BUSY))?;
        let mut live = self.open_connection()?;
        require_idle(&live, &id)?;
        // Take fallible cache locks before commit. No query may reuse pre-restore data.
        let mut health = self
            .health_cache
            .lock()
            .map_err(|_| CoreError::Worker("Database status cache unavailable".into()))?;
        self.invalidate()?;
        *health = None;
        copy_pages(&source, &mut live, context)
    }
}
